//! Recording-local correlation. Do not infer a cross-protocol session from
//! time proximity alone. One LPP transaction (initiator + number + generation)
//! or one other packet is the largest grouping for which we have evidence.
use super::analyzer::EventType;
use super::lpp::{Initiator, LocationInput, LocationKind};
use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentObservation {
    /// First packet number for this recording-local incident; not an identity.
    pub incident_id: usize,
    pub packet_reference: usize,
    pub severity: EventType,
    /// Alert only for a new incident or actual severity increase.
    pub alert_severity: EventType,
    pub reason: String,
    pub positioning: Option<PositioningEvidence>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PositioningEvidence {
    pub kind: LocationKind,
    pub initiator: Option<String>,
    pub transaction_number: Option<u8>,
    pub sequence_number: Option<u8>,
    pub repeated_sequence: bool,
    pub ended: bool,
    pub requests_observed: u32,
    pub periodic_requests_observed: u32,
    pub response_messages_observed: u32,
    pub estimate_indications_observed: u32,
    pub method_indications_observed: u32,
    pub declines_observed: u32,
    /// The prefix decoder never establishes a fully decoded successful fix.
    /// Null is deliberately different from zero.
    pub successful_reports: Option<u32>,
}

#[derive(Default)]
struct Counts {
    requests: u32,
    periodic: u32,
    responses: u32,
    estimates: u32,
    methods: u32,
    declines: u32,
}
impl Counts {
    fn observe(&mut self, kind: LocationKind) {
        use LocationKind as K;
        match kind {
            K::Request => self.requests = self.requests.saturating_add(1),
            K::PeriodicRequested => {
                self.requests = self.requests.saturating_add(1);
                self.periodic = self.periodic.saturating_add(1);
            }
            K::EstimateIndicated
            | K::MethodReportIndicated
            | K::ResponseUnverified
            | K::Declined => {
                self.responses = self.responses.saturating_add(1);
                match kind {
                    K::EstimateIndicated => self.estimates = self.estimates.saturating_add(1),
                    K::MethodReportIndicated => self.methods = self.methods.saturating_add(1),
                    K::Declined => self.declines = self.declines.saturating_add(1),
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

struct Transaction {
    id: usize,
    last: DateTime<FixedOffset>,
    severity: EventType,
    ended: bool,
    counts: Counts,
    // Only sequence-bearing messages can be confidently identified as
    // retransmission candidates. Keep a bounded in-memory hash, never export
    // payload or hash. Unsequenced observations remain separate.
    recent: VecDeque<(u8, u64)>,
}

#[derive(Default)]
pub(super) struct IncidentTracker {
    transactions: HashMap<(Initiator, u8), Transaction>,
    last: Option<DateTime<FixedOffset>>,
}

impl IncidentTracker {
    pub fn clear(&mut self) {
        self.transactions.clear();
        self.last = None;
    }

    pub fn observe(
        &mut self,
        input: LocationInput<'_>,
        packet: usize,
        timestamp: DateTime<FixedOffset>,
        severity: EventType,
    ) -> IncidentObservation {
        if self.last.is_some_and(|last| timestamp < last) {
            self.clear();
        }
        self.last = Some(timestamp);
        self.transactions
            .retain(|_, t| timestamp.signed_duration_since(t.last).num_seconds() < 600);
        let summary = input.summary.as_ref();
        let key = summary.and_then(|s| s.transaction);
        let sequence = summary.and_then(|s| s.sequence_number);
        let ended = summary.is_some_and(|s| s.end_transaction)
            || matches!(input.kind, LocationKind::Error | LocationKind::Abort);
        let fingerprint = sequence.map(|seq| {
            let mut h = DefaultHasher::new();
            input.direction.hash(&mut h);
            input.bytes.hash(&mut h);
            (seq, h.finish())
        });
        let new_transaction = || Transaction {
            id: packet,
            last: timestamp,
            severity: EventType::Informational,
            ended: false,
            counts: Counts::default(),
            recent: VecDeque::new(),
        };
        let mut anonymous = new_transaction();
        let t = if let Some(key) = key {
            let t = self.transactions.entry(key).or_insert_with(new_transaction);
            // An ended number can be reused immediately. A sequence+payload
            // retransmission of a recently ended transaction retains the old
            // incident, except a fresh request following a different response.
            if t.ended
                && (fingerprint.is_none_or(|f| !t.recent.back().is_some_and(|last| *last == f)))
            {
                *t = new_transaction();
            }
            t
        } else {
            &mut anonymous
        };
        let duplicate = fingerprint.is_some_and(|f| t.recent.contains(&f));
        if !duplicate {
            if let Some(f) = fingerprint {
                if t.recent.len() == 32 {
                    t.recent.pop_front();
                }
                t.recent.push_back(f);
            }
            t.counts.observe(input.kind);
        }
        let alert = if !duplicate && severity > t.severity {
            severity
        } else {
            EventType::Informational
        };
        t.severity = t.severity.max(severity);
        t.ended |= ended;
        t.last = timestamp;
        let c = &t.counts;
        IncidentObservation {
            incident_id: t.id,
            packet_reference: packet,
            severity: t.severity,
            alert_severity: alert,
            reason: input.kind.reason().to_string(),
            positioning: Some(PositioningEvidence {
                kind: input.kind,
                initiator: key.map(|(i, _)| {
                    if i == Initiator::LocationServer {
                        "location_server".into()
                    } else {
                        "target_device".into()
                    }
                }),
                transaction_number: key.map(|(_, n)| n),
                sequence_number: sequence,
                repeated_sequence: duplicate,
                ended: t.ended,
                requests_observed: c.requests,
                periodic_requests_observed: c.periodic,
                response_messages_observed: c.responses,
                estimate_indications_observed: c.estimates,
                method_indications_observed: c.methods,
                declines_observed: c.declines,
                successful_reports: None,
            }),
        }
    }
}

impl IncidentObservation {
    pub(super) fn packet(packet: usize, severity: EventType) -> Self {
        Self {
            incident_id: packet,
            packet_reference: packet,
            severity,
            alert_severity: severity,
            reason: "Same-packet observations; no cross-packet session inferred".into(),
            positioning: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::lpp::{Direction, LppBody, LppSummary};
    use super::*;
    fn input(
        initiator: Initiator,
        sequence: u8,
        kind: LocationKind,
        ended: bool,
    ) -> LocationInput<'static> {
        LocationInput {
            summary: Some(LppSummary {
                transaction: Some((initiator, 5)),
                sequence_number: Some(sequence),
                end_transaction: ended,
                body: if matches!(
                    kind,
                    LocationKind::Request | LocationKind::PeriodicRequested
                ) {
                    LppBody::RequestLocationInformation
                } else {
                    LppBody::ProvideLocationInformation
                },
            }),
            kind,
            direction: if matches!(
                kind,
                LocationKind::Request | LocationKind::PeriodicRequested
            ) {
                Direction::Downlink
            } else {
                Direction::Uplink
            },
            bytes: b"synthetic",
            method: None,
        }
    }
    #[test]
    fn sequence_duplicates_and_initiator_namespaces_are_independent() {
        let mut t = IncidentTracker::default();
        let ts = crate::analysis::test_util::packet_time(0);
        let req = t.observe(
            input(Initiator::LocationServer, 1, LocationKind::Request, false),
            1,
            ts,
            EventType::Low,
        );
        let dup = t.observe(
            input(Initiator::LocationServer, 1, LocationKind::Request, false),
            2,
            ts,
            EventType::Low,
        );
        assert_eq!(dup.incident_id, req.incident_id);
        let ev = dup.positioning.unwrap();
        assert!(ev.repeated_sequence);
        assert_eq!(ev.requests_observed, 1);
        assert_eq!(dup.alert_severity, EventType::Informational);
        let other = t.observe(
            input(Initiator::TargetDevice, 1, LocationKind::Request, false),
            3,
            ts,
            EventType::Low,
        );
        assert_ne!(other.incident_id, req.incident_id);
        let response = t.observe(
            input(
                Initiator::LocationServer,
                1,
                LocationKind::EstimateIndicated,
                true,
            ),
            4,
            ts,
            EventType::Low,
        );
        assert_eq!(response.incident_id, req.incident_id);
        let ev = response.positioning.unwrap();
        assert_eq!(
            (
                ev.response_messages_observed,
                ev.estimate_indications_observed,
                ev.successful_reports
            ),
            (1, 1, None)
        );
        let new = t.observe(
            input(Initiator::LocationServer, 2, LocationKind::Request, false),
            5,
            ts,
            EventType::Low,
        );
        assert_ne!(new.incident_id, req.incident_id);
    }
}
