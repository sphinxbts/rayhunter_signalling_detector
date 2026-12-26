//! SnoopSnitch-style CS session classifier. Only normalized, attributed
//! observations may enter this tracker. No live Rayhunter capture adapter
//! currently establishes the necessary evidence (see docs/null-paging.md).
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::analyzer::EventType;

pub const EVENT_ID: &str = "null_paging";
pub const EVENT_MESSAGE: &str = "Aborted incoming session consistent with null paging";
pub const LIVE_AVAILABLE: bool = false;
pub const MAX_SESSIONS: usize = 128;
// Conservative resource limit, not a detection threshold or network timer.
pub const MAX_SESSION_AGE_MS: u64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    GsmCs,
    UmtsCs,
    GsmPs,
    UmtsPs,
    LteNas,
    Ims,
    Unknown,
}

impl Transport {
    fn is_legacy_cs(self) -> bool {
        matches!(self, Self::GsmCs | Self::UmtsCs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attribution {
    ThisModem,
    OtherSubscriber,
    Unknown,
}

/// Positive adapter assertions, NOT flags inferred from absent packets.
/// At start, these describe capture-profile visibility; at finalization,
/// they attest complete, continuous observation of the entire session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub continuous: bool,
    pub call: bool,
    pub sms: bool,
    pub location_update: bool,
}

impl Coverage {
    fn complete(self) -> bool {
        self.continuous && self.call && self.sms && self.location_update
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Call,
    Sms,
    TypeZeroSms,
    LocationUpdate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Observation {
    /// A validated mobile-terminated session start, not just a broadcast page.
    Incoming {
        session_id: u64,
        transport: Transport,
        attribution: Attribution,
        coverage: Coverage,
    },
    /// An idle page or retransmission cannot establish a session by itself.
    Page {
        session_id: u64,
        attribution: Attribution,
    },
    Service {
        session_id: u64,
        service: Service,
    },
    /// Positive transaction-abort evidence, never ordinary release or timeout.
    ExplicitAbort {
        session_id: u64,
    },
    /// A validated adapter has seen the complete session, including late
    /// service evidence. Finalization is separate from detecting the abort.
    Finalize {
        session_id: u64,
        attribution: Attribution,
        coverage: Coverage,
    },
    UnexplainedRelease {
        session_id: u64,
    },
    Timeout {
        session_id: u64,
    },
    AttributionLost {
        session_id: u64,
    },
    Handover,
    Gap,
    Reset,
    RecordingRotation,
    EndOfRecording,
    Tick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Monotonic elapsed recording time, not wall-clock time.
    pub elapsed_ms: u64,
    pub observation: Observation,
}

/// Redacted finding. IDs are local, monotonically allocated session tokens,
/// never IMSIs, TMSIs, MSISDNs or other subscriber/network identifiers.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub event_id: &'static str,
    pub message: &'static str,
    pub severity: EventType,
    pub session_id: u64,
    pub transport: Transport,
    pub start_ms: u64,
    pub abort_ms: u64,
    pub finalized_ms: u64,
}

#[derive(Debug)]
struct Session {
    transport: Transport,
    started_ms: u64,
    abort_ms: Option<u64>,
    eligible: bool,
}

#[derive(Default)]
pub struct SessionTracker {
    sessions: HashMap<u64, Session>,
    // A validated adapter MUST allocate strictly increasing session tokens for
    // genuinely new starts across boundaries. A repeated/closed token may not
    // reopen, even when active state was dropped, expired or rejected at capacity.
    highest_seen: Option<u64>,
    last_ms: Option<u64>,
    ended: bool,
}

impl SessionTracker {
    fn retire(&mut self, session_id: u64) {
        self.sessions.remove(&session_id);
        self.highest_seen = Some(
            self.highest_seen
                .map_or(session_id, |last| last.max(session_id)),
        );
    }

    /// Consume in recording order. Only Finalize can return a finding; it
    /// requires complete evidence both at onset and at completion.
    pub fn observe(&mut self, record: Record) -> Option<Finding> {
        if self.ended {
            return None;
        }
        let now = record.elapsed_ms;
        if self.last_ms.is_some_and(|last| now < last) {
            // Clock regression breaks the replay ordering contract. Fail
            // closed for this recording rather than guessing a new epoch.
            self.sessions.clear();
            self.ended = true;
            return None;
        }
        self.last_ms = Some(now);
        self.sessions
            .retain(|_, session| now - session.started_ms < MAX_SESSION_AGE_MS);

        match record.observation {
            Observation::Incoming {
                session_id,
                transport,
                attribution,
                coverage,
            } => {
                if let Some(existing) = self.sessions.get_mut(&session_id) {
                    // Repeated starts cannot restore eligibility or reset age.
                    existing.eligible &= existing.transport == transport
                        && attribution == Attribution::ThisModem
                        && coverage.complete();
                } else if self.highest_seen.is_none_or(|last| session_id > last) {
                    self.highest_seen = Some(session_id);
                    if transport.is_legacy_cs()
                        && attribution == Attribution::ThisModem
                        && coverage.complete()
                        && self.sessions.len() < MAX_SESSIONS
                    {
                        self.sessions.insert(
                            session_id,
                            Session {
                                transport,
                                started_ms: now,
                                abort_ms: None,
                                eligible: true,
                            },
                        );
                    }
                }
            }
            Observation::Page {
                session_id,
                attribution,
            } => {
                // Never open an entry on a page. Only a conflicting attribution
                // for an existing token invalidates that session.
                if attribution != Attribution::ThisModem {
                    self.sessions.remove(&session_id);
                }
            }
            Observation::Service { session_id, .. } => {
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.eligible = false;
                } else {
                    self.retire(session_id);
                }
            }
            Observation::ExplicitAbort { session_id } => {
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.abort_ms.get_or_insert(now);
                } else {
                    self.retire(session_id);
                }
            }
            Observation::Finalize {
                session_id,
                attribution,
                coverage,
            } => {
                let session = self.sessions.remove(&session_id);
                self.retire(session_id);
                let session = session?;
                let abort_ms = session.abort_ms?;
                if session.eligible && attribution == Attribution::ThisModem && coverage.complete()
                {
                    return Some(Finding {
                        event_id: EVENT_ID,
                        message: EVENT_MESSAGE,
                        severity: EventType::Low,
                        session_id,
                        transport: session.transport,
                        start_ms: session.started_ms,
                        abort_ms,
                        finalized_ms: now,
                    });
                }
            }
            Observation::UnexplainedRelease { session_id }
            | Observation::Timeout { session_id }
            | Observation::AttributionLost { session_id } => {
                self.retire(session_id);
            }
            Observation::Handover
            | Observation::Gap
            | Observation::Reset
            | Observation::RecordingRotation => self.sessions.clear(),
            Observation::EndOfRecording => {
                self.sessions.clear();
                self.ended = true;
            }
            Observation::Tick => {}
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: Coverage = Coverage {
        continuous: true,
        call: true,
        sms: true,
        location_update: true,
    };

    fn record(
        t: &mut SessionTracker,
        elapsed_ms: u64,
        observation: Observation,
    ) -> Option<Finding> {
        t.observe(Record {
            elapsed_ms,
            observation,
        })
    }

    fn incoming(id: u64) -> Observation {
        Observation::Incoming {
            session_id: id,
            transport: Transport::GsmCs,
            attribution: Attribution::ThisModem,
            coverage: FULL,
        }
    }

    fn abort(id: u64) -> Observation {
        Observation::ExplicitAbort { session_id: id }
    }

    fn finish(id: u64) -> Observation {
        Observation::Finalize {
            session_id: id,
            attribution: Attribution::ThisModem,
            coverage: FULL,
        }
    }

    fn service(id: u64, kind: Service) -> Observation {
        Observation::Service {
            session_id: id,
            service: kind,
        }
    }

    #[test]
    fn aborted_session_emits_once_only_at_positive_finalization() {
        let mut t = SessionTracker::default();
        assert!(record(&mut t, 0, incoming(1)).is_none());
        assert!(record(&mut t, 1, abort(1)).is_none());
        assert!(record(&mut t, 2, abort(1)).is_none());
        let f = record(&mut t, 3, finish(1)).unwrap();
        assert_eq!(f.event_id, EVENT_ID);
        assert_eq!(f.message, EVENT_MESSAGE);
        assert_eq!(f.severity, EventType::Low);
        assert_eq!((f.start_ms, f.abort_ms, f.finalized_ms), (0, 1, 3));
        for observation in [incoming(1), abort(1), finish(1)] {
            assert!(record(&mut t, 4, observation).is_none());
        }
        record(&mut t, 5, incoming(2));
        record(&mut t, 6, abort(2));
        assert!(record(&mut t, 7, finish(2)).is_some());
    }

    #[test]
    fn late_arriving_sms_and_type_zero_suppress_even_after_abort() {
        for kind in [Service::Sms, Service::TypeZeroSms] {
            let mut t = SessionTracker::default();
            record(&mut t, 0, incoming(1));
            record(&mut t, 1, abort(1));
            record(&mut t, 2, service(1, kind));
            record(&mut t, 3, incoming(1));
            assert!(record(&mut t, 4, finish(1)).is_none());
        }
    }

    #[test]
    fn call_and_location_update_exclude_candidate() {
        for kind in [Service::Call, Service::LocationUpdate] {
            let mut t = SessionTracker::default();
            record(&mut t, 0, incoming(1));
            record(&mut t, 1, service(1, kind));
            record(&mut t, 2, abort(1));
            assert!(record(&mut t, 3, finish(1)).is_none());
        }
    }

    #[test]
    fn page_alone_other_subscriber_and_unknown_attribution_are_inconclusive() {
        for attribution in [
            Attribution::ThisModem,
            Attribution::OtherSubscriber,
            Attribution::Unknown,
        ] {
            let mut t = SessionTracker::default();
            record(
                &mut t,
                0,
                Observation::Page {
                    session_id: 1,
                    attribution,
                },
            );
            record(&mut t, 1, abort(1));
            assert!(record(&mut t, 2, finish(1)).is_none());
        }
        for attribution in [Attribution::OtherSubscriber, Attribution::Unknown] {
            let mut t = SessionTracker::default();
            record(
                &mut t,
                0,
                Observation::Incoming {
                    session_id: 1,
                    transport: Transport::GsmCs,
                    attribution,
                    coverage: FULL,
                },
            );
            record(&mut t, 1, incoming(1)); // Cannot repair ambiguous start.
            record(&mut t, 2, abort(1));
            assert!(record(&mut t, 3, finish(1)).is_none());
        }
    }

    #[test]
    fn repeated_page_and_overlapping_sessions_do_not_mix_service_evidence() {
        let mut t = SessionTracker::default();
        record(&mut t, 0, incoming(1));
        record(&mut t, 1, incoming(2));
        record(
            &mut t,
            2,
            Observation::Page {
                session_id: 1,
                attribution: Attribution::ThisModem,
            },
        );
        record(
            &mut t,
            3,
            Observation::Page {
                session_id: 9,
                attribution: Attribution::OtherSubscriber,
            },
        );
        record(&mut t, 4, service(2, Service::TypeZeroSms));
        record(&mut t, 5, abort(1));
        record(&mut t, 6, abort(2));
        assert_eq!(record(&mut t, 7, finish(1)).unwrap().session_id, 1);
        assert!(record(&mut t, 8, finish(2)).is_none());
    }

    #[test]
    fn all_coverage_flags_and_final_attribution_are_required() {
        for coverage in [
            Coverage {
                continuous: false,
                ..FULL
            },
            Coverage {
                call: false,
                ..FULL
            },
            Coverage { sms: false, ..FULL },
            Coverage {
                location_update: false,
                ..FULL
            },
        ] {
            let mut t = SessionTracker::default();
            record(
                &mut t,
                0,
                Observation::Incoming {
                    session_id: 1,
                    transport: Transport::GsmCs,
                    attribution: Attribution::ThisModem,
                    coverage,
                },
            );
            record(&mut t, 1, abort(1));
            assert!(record(&mut t, 2, finish(1)).is_none());
            record(&mut t, 3, incoming(2));
            record(&mut t, 4, abort(2));
            assert!(
                record(
                    &mut t,
                    5,
                    Observation::Finalize {
                        session_id: 2,
                        attribution: Attribution::ThisModem,
                        coverage
                    }
                )
                .is_none()
            );
        }
        let mut t = SessionTracker::default();
        record(&mut t, 0, incoming(1));
        record(&mut t, 1, abort(1));
        assert!(
            record(
                &mut t,
                2,
                Observation::Finalize {
                    session_id: 1,
                    attribution: Attribution::Unknown,
                    coverage: FULL
                }
            )
            .is_none()
        );
    }

    #[test]
    fn gaps_handover_reset_rotation_release_and_timeout_do_not_resurrect() {
        for boundary in [
            Observation::Gap,
            Observation::Reset,
            Observation::RecordingRotation,
            Observation::Handover,
            Observation::UnexplainedRelease { session_id: 1 },
            Observation::Timeout { session_id: 1 },
            Observation::AttributionLost { session_id: 1 },
        ] {
            let mut t = SessionTracker::default();
            record(&mut t, 0, incoming(1));
            record(&mut t, 1, abort(1));
            record(&mut t, 2, boundary);
            record(&mut t, 3, incoming(1));
            record(&mut t, 4, abort(1));
            assert!(record(&mut t, 5, finish(1)).is_none());
            record(&mut t, 6, incoming(2));
            record(&mut t, 7, abort(2));
            assert!(record(&mut t, 8, finish(2)).is_some());
        }
    }

    #[test]
    fn truncated_recording_and_unexplained_release_have_no_verdict() {
        let mut t = SessionTracker::default();
        record(&mut t, 0, incoming(1));
        record(&mut t, 1, abort(1));
        assert!(record(&mut t, 2, Observation::EndOfRecording).is_none());
        assert!(record(&mut t, 3, finish(1)).is_none());
        assert!(t.sessions.is_empty());
        let mut t = SessionTracker::default();
        record(&mut t, 0, incoming(1));
        assert!(record(&mut t, 1, finish(1)).is_none()); // No positive abort.
    }

    #[test]
    fn age_expiry_and_regressed_time_fail_closed() {
        let mut t = SessionTracker::default();
        record(&mut t, 0, incoming(1));
        record(&mut t, MAX_SESSION_AGE_MS - 1, incoming(1));
        record(&mut t, MAX_SESSION_AGE_MS, Observation::Tick);
        assert!(t.sessions.is_empty());
        record(&mut t, MAX_SESSION_AGE_MS + 1, incoming(1));
        record(&mut t, MAX_SESSION_AGE_MS + 2, abort(1));
        assert!(record(&mut t, MAX_SESSION_AGE_MS + 3, finish(1)).is_none());
        record(&mut t, MAX_SESSION_AGE_MS + 4, incoming(2));
        record(&mut t, 0, abort(2));
        assert!(record(&mut t, MAX_SESSION_AGE_MS + 5, finish(2)).is_none());
    }

    #[test]
    fn capacity_is_bounded_and_rejected_tokens_cannot_reopen() {
        let mut t = SessionTracker::default();
        for id in 1..=1024 {
            record(&mut t, 0, incoming(id));
        }
        assert_eq!(t.sessions.len(), MAX_SESSIONS);
        record(&mut t, 1, Observation::Timeout { session_id: 1 });
        record(&mut t, 2, incoming(1024));
        record(&mut t, 3, abort(1024));
        assert!(record(&mut t, 4, finish(1024)).is_none());
        record(&mut t, 5, incoming(1025));
        record(&mut t, 6, abort(1025));
        assert!(record(&mut t, 7, finish(1025)).is_some());
    }

    #[test]
    fn only_legacy_cs_is_eligible_even_if_fixture_claims_complete_coverage() {
        for transport in [
            Transport::GsmCs,
            Transport::UmtsCs,
            Transport::GsmPs,
            Transport::UmtsPs,
            Transport::LteNas,
            Transport::Ims,
            Transport::Unknown,
        ] {
            let mut t = SessionTracker::default();
            record(
                &mut t,
                0,
                Observation::Incoming {
                    session_id: 1,
                    transport,
                    attribution: Attribution::ThisModem,
                    coverage: FULL,
                },
            );
            record(&mut t, 1, abort(1));
            assert_eq!(
                record(&mut t, 2, finish(1)).is_some(),
                transport.is_legacy_cs()
            );
        }
    }
}
