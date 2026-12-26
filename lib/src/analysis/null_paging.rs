//! SnoopSnitch-style session classification. The current capture pipeline lacks
//! trustworthy attribution, abort and service-coverage evidence. No live adapter
//! is enabled. These normalized inputs are for offline testing and a future
//! validated modem adapter, never inferred from an unanswered page.
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    AttributedIncoming,
    Service,
    ExplicitAbort,
    Gap,
    Reset,
    Timeout,
    Unattributed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Inconclusive,
    ConsistentWithNullPaging,
}

#[derive(Default)]
pub struct SessionTracker {
    sessions: HashMap<u64, bool>,
}
impl SessionTracker {
    /// session_id is an ephemeral local identifier from a validated decoder,
    /// and must never be a subscriber identifier. Complete coverage is a
    /// positive assertion from that decoder, never inferred by absence.
    pub fn observe(
        &mut self,
        session_id: u64,
        observation: Observation,
        complete_coverage: bool,
    ) -> Verdict {
        match observation {
            Observation::Gap | Observation::Reset => self.sessions.clear(),
            Observation::Timeout | Observation::Unattributed => {
                self.sessions.remove(&session_id);
            }
            Observation::AttributedIncoming => {
                if !self.sessions.contains_key(&session_id) && self.sessions.len() < 128 {
                    self.sessions.insert(session_id, complete_coverage);
                } else if !complete_coverage {
                    if let Some(eligible) = self.sessions.get_mut(&session_id) {
                        *eligible = false;
                    }
                }
            }
            Observation::Service => {
                if let Some(eligible) = self.sessions.get_mut(&session_id) {
                    *eligible = false;
                }
            }
            Observation::ExplicitAbort => {
                if self.sessions.remove(&session_id) == Some(true) && complete_coverage {
                    return Verdict::ConsistentWithNullPaging;
                }
            }
        }
        Verdict::Inconclusive
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_explicit_abort_and_complete_evidence() {
        let mut t = SessionTracker::default();
        for obstruction in [
            Observation::Service,
            Observation::Gap,
            Observation::Reset,
            Observation::Timeout,
            Observation::Unattributed,
        ] {
            t.observe(1, Observation::AttributedIncoming, true);
            t.observe(1, obstruction, true);
            assert_eq!(
                t.observe(1, Observation::ExplicitAbort, true),
                Verdict::Inconclusive
            );
        }
        t.observe(1, Observation::AttributedIncoming, false);
        assert_eq!(
            t.observe(1, Observation::ExplicitAbort, true),
            Verdict::Inconclusive
        );
        t.observe(1, Observation::AttributedIncoming, true);
        t.observe(2, Observation::AttributedIncoming, true);
        t.observe(2, Observation::Service, true);
        assert_eq!(
            t.observe(1, Observation::ExplicitAbort, true),
            Verdict::ConsistentWithNullPaging
        );
        assert_eq!(
            t.observe(1, Observation::ExplicitAbort, true),
            Verdict::Inconclusive
        );
        assert_eq!(
            t.observe(2, Observation::ExplicitAbort, true),
            Verdict::Inconclusive
        );
    }

    #[test]
    fn service_evidence_survives_repeated_page_and_capacity_is_bounded() {
        let mut t = SessionTracker::default();
        t.observe(1, Observation::AttributedIncoming, true);
        t.observe(1, Observation::Service, true);
        t.observe(1, Observation::AttributedIncoming, true);
        assert_eq!(
            t.observe(1, Observation::ExplicitAbort, true),
            Verdict::Inconclusive
        );
        for n in 0..1024 {
            t.observe(n, Observation::AttributedIncoming, true);
        }
        assert_eq!(t.sessions.len(), 128);
        assert_eq!(
            t.observe(1023, Observation::ExplicitAbort, true),
            Verdict::Inconclusive
        );
    }
}
