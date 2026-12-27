//! RACH timing-advance outlier (T-OR-135, upstream #756).
//!
//! The random access response (Msg2) tells the UE how far away the cell is:
//! its timing advance is the round-trip delay in steps of 16 Ts, about 78 m of
//! one-way distance each. A false base station is usually a portable
//! transmitter close to its target, so it answers with a timing advance near 0
//! while it is also the strongest signal around.
//!
//! This analyzer records, as Informational, a successful random access with a
//! timing advance of at most `CLOSE_RANGE_TA` (under about 160 m) on a serving
//! cell measured at `STRONG_RSRP_DBM` or stronger just before. A real small
//! cell, or a unit sitting next to a macro site, looks the same, so this only
//! corroborates other detectors. It needs both the MAC RACH attempt log
//! (`0xb062`) and the ML1 serving-cell measurements (`0xb17f`), which the
//! default `full` capture profile includes and `signalling` drops.

use std::borrow::Cow;
use std::collections::HashSet;

use chrono::{DateTime, FixedOffset, TimeDelta};

use super::analyzer::{Analyzer, Event, EventType};
use super::information_element::InformationElement;
use super::measurement::{METRES_PER_TA_STEP, Ml1Measurement, rsrp_in_range};

/// Largest timing advance treated as close range: 1 step, under about 160 m.
const CLOSE_RANGE_TA: u16 = 1;
/// Weakest serving-cell RSRP (dBm) treated as a dominant nearby transmitter.
const STRONG_RSRP_DBM: f32 = -70.0;
/// How recent the serving-cell measurement must be to describe the cell that
/// answered the random access (idle ML1 logs stop once connected).
const SERVING_FRESH_SECONDS: i64 = 10;
/// Reports per recording.
const MAX_REPORTS: usize = 16;

/// A serving cell as (EARFCN, PCI): compared, never reported.
type CellKey = (u32, u16);

#[derive(Default)]
pub struct RachTimingAdvanceAnalyzer {
    /// The last serving-cell measurement: cell, RSRP (dBm) and when.
    serving: Option<(CellKey, f32, DateTime<FixedOffset>)>,
    /// Cells already reported (one report per cell; bounded by `MAX_REPORTS`).
    reported: HashSet<CellKey>,
}

impl RachTimingAdvanceAnalyzer {
    fn close_range_event(ta: u16, rsrp: f32) -> Event {
        let metres = f32::from(ta) * METRES_PER_TA_STEP;
        Event {
            event_type: EventType::Informational,
            message: format!(
                "A random access was answered with a timing advance of {ta} (the cell is within \
                 about {:.0} m) by a serving cell measured at {rsrp:.0} dBm. A real small cell or a \
                 nearby site looks the same; a false base station is usually a strong transmitter \
                 this close",
                metres + METRES_PER_TA_STEP
            ),
        }
    }
}

impl Analyzer for RachTimingAdvanceAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::from("RACH timing advance")
    }

    fn get_description(&self) -> Cow<'_, str> {
        Cow::from(
            "Records, as Informational, a successful random access whose response gives a timing \
             advance of at most 1 (the cell is within about 160 m) from a serving cell measured \
             at -70 dBm or stronger in the preceding 10 seconds: the signature of a strong \
             transmitter very close by, as a false base station usually is. A real small cell or \
             a site next to the unit looks the same, so this only corroborates other detectors. \
             Once per cell, at most 16 per recording. Needs the default full capture profile \
             (RACH and ML1 logs). Off by default. Compares cell identities but never reports them.",
        )
    }

    fn get_version(&self) -> u32 {
        1
    }

    fn analyze_information_element(
        &mut self,
        _ie: &InformationElement,
        _packet_num: usize,
        _timestamp: DateTime<FixedOffset>,
    ) -> Option<Event> {
        None
    }

    fn report_measurement(
        &mut self,
        measurement: &Ml1Measurement,
        _packet_num: usize,
        timestamp: DateTime<FixedOffset>,
    ) -> Option<Event> {
        match measurement {
            Ml1Measurement::ServingCell(cell) => {
                // The latest report names the serving cell; one whose power is
                // out of range cannot vouch for its strength, so it clears the
                // cache rather than leaving an older cell's level in place.
                self.serving = rsrp_in_range(cell.rsrp_dbm).then_some((
                    (cell.earfcn, cell.pci),
                    cell.rsrp_dbm,
                    timestamp,
                ));
                None
            }
            Ml1Measurement::RachAttempt(rach) if rach.success => {
                let ta = rach.timing_advance.filter(|ta| *ta <= CLOSE_RANGE_TA)?;
                let (cell, rsrp, measured) = self.serving?;
                // Whole durations: DIAG timestamps carry milliseconds.
                let age = timestamp.signed_duration_since(measured);
                // ML1 and MAC are different DIAG subsystems whose logs can
                // arrive slightly out of order: allow 1 s before the report.
                if age < -TimeDelta::seconds(1)
                    || age > TimeDelta::seconds(SERVING_FRESH_SECONDS)
                    || rsrp < STRONG_RSRP_DBM
                {
                    return None;
                }
                if self.reported.len() >= MAX_REPORTS || !self.reported.insert(cell) {
                    return None;
                }
                Some(Self::close_range_event(ta, rsrp))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
// Synthetic cells only (EARFCN 1001/2002, PCI 101/102): never a real unit's cells.
mod tests {
    use super::*;
    use crate::analysis::measurement::{Ml1ServingCell, RachAttempt};
    use crate::analysis::test_util::packet_time;

    const CELL: (u32, u16) = (1001, 101);

    fn serving(a: &mut RachTimingAdvanceAnalyzer, cell: (u32, u16), rsrp: f32, t: i64) {
        let m = Ml1Measurement::ServingCell(Ml1ServingCell::new(cell.1, cell.0, rsrp));
        assert!(a.report_measurement(&m, 0, packet_time(t)).is_none());
    }

    fn rach(
        a: &mut RachTimingAdvanceAnalyzer,
        success: bool,
        ta: Option<u16>,
        t: i64,
    ) -> Option<Event> {
        let m = Ml1Measurement::RachAttempt(RachAttempt::new(success, ta));
        a.report_measurement(&m, 0, packet_time(t))
    }

    #[test]
    fn a_strong_cell_answering_at_close_range_is_recorded_once() {
        let mut a = RachTimingAdvanceAnalyzer::default();
        serving(&mut a, CELL, -60.0, 100);
        let ev = rach(&mut a, true, Some(0), 102).expect("close range on a strong cell");
        assert_eq!(ev.event_type, EventType::Informational);
        assert!(ev.message.contains("timing advance of 0"));
        assert!(ev.message.contains("within about 78 m"));
        assert!(!ev.message.contains("1001") && !ev.message.contains("101 "));
        // Same cell again: once per cell.
        serving(&mut a, CELL, -60.0, 200);
        assert!(rach(&mut a, true, Some(1), 201).is_none());
        // Another strong close cell is its own report.
        serving(&mut a, (2002, 102), -55.0, 300);
        assert!(rach(&mut a, true, Some(1), 301).is_some());
    }

    #[test]
    fn ordinary_attempts_are_not_recorded() {
        let mut a = RachTimingAdvanceAnalyzer::default();
        // The distances seen on a real unit (TA 3 and up) are not close range.
        serving(&mut a, CELL, -60.0, 100);
        assert!(rach(&mut a, true, Some(3), 101).is_none());
        // A weak serving cell at close range is not a dominant transmitter.
        serving(&mut a, CELL, -95.0, 200);
        assert!(rach(&mut a, true, Some(0), 201).is_none());
        // A failed attempt, or one with no decoded response, says nothing.
        serving(&mut a, CELL, -60.0, 300);
        assert!(rach(&mut a, false, Some(0), 301).is_none());
        assert!(rach(&mut a, true, None, 302).is_none());
        assert!(rach(&mut a, true, Some(65535), 303).is_none());
    }

    #[test]
    fn a_stale_or_missing_serving_measurement_is_not_used() {
        let mut a = RachTimingAdvanceAnalyzer::default();
        assert!(
            rach(&mut a, true, Some(0), 10).is_none(),
            "no serving cell yet"
        );
        serving(&mut a, CELL, -60.0, 100);
        assert!(rach(&mut a, true, Some(0), 100 + SERVING_FRESH_SECONDS + 1).is_none());
        // A clock step backwards makes the measurement unusable too.
        assert!(rach(&mut a, true, Some(0), 50).is_none());
    }

    #[test]
    fn an_out_of_range_serving_report_clears_the_cached_cell() {
        let mut a = RachTimingAdvanceAnalyzer::default();
        serving(&mut a, CELL, -60.0, 100);
        // The next report (another cell) carries an impossible power.
        serving(&mut a, (2002, 102), 50.0, 101);
        assert!(rach(&mut a, true, Some(0), 102).is_none());
    }

    #[test]
    fn the_freshness_window_is_compared_to_the_millisecond() {
        use crate::analysis::measurement::{Ml1ServingCell, RachAttempt};
        use crate::analysis::test_util::packet_time_ms;
        let m = Ml1Measurement::ServingCell(Ml1ServingCell::new(CELL.1, CELL.0, -60.0));
        let r = Ml1Measurement::RachAttempt(RachAttempt::new(true, Some(0)));
        let at = |rach_ms: i64| {
            let mut a = RachTimingAdvanceAnalyzer::default();
            a.report_measurement(&m, 0, packet_time_ms(100_000));
            a.report_measurement(&r, 0, packet_time_ms(rach_ms))
                .is_some()
        };
        assert!(!at(110_500), "10.5 s later is stale");
        assert!(at(110_000), "10 s later is still fresh");
        assert!(at(99_500), "0.5 s before is DIAG reordering");
        assert!(!at(98_500), "1.5 s before is too early");
    }

    #[test]
    fn reports_are_capped_per_recording() {
        let mut a = RachTimingAdvanceAnalyzer::default();
        let mut n = 0;
        for i in 0..(MAX_REPORTS as u16 + 5) {
            let t = i64::from(i) * 100;
            serving(&mut a, (1001, i), -60.0, t);
            n += usize::from(rach(&mut a, true, Some(0), t + 1).is_some());
        }
        assert_eq!(n, MAX_REPORTS);
    }
}
