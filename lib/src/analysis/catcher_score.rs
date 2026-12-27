//! Catcher score: several detectors firing together (T-OR-139).
//!
//! Each detector judges one kind of message, and most of them alone are weak
//! evidence: a real network sends an identity request now and then, rejects an
//! attach, or hands over to a much stronger cell. A false base station tends to
//! trip several of them within minutes. Following SnoopSnitch's aggregate score,
//! this analyzer weighs the other detectors' events in a sliding window and
//! warns when independent detectors add up.
//!
//! In a `WINDOW_SECONDS` window it keeps each other detector's most severe event
//! (Low 1, Medium 3, High 9; Informational 0) and adds them up. When the score
//! reaches `ALERT_SCORE` from at least `MIN_DETECTORS` different detectors, it
//! warns Medium, then not again until the window has passed with the score
//! below the alert. A single detector can never reach it alone.
//!
//! **Not validated on a live network.** The weights and threshold are a first
//! guess; calibration needs labelled captures (T-OR-157). Off by default.

use std::borrow::Cow;

use chrono::{DateTime, FixedOffset, TimeDelta};

use super::analyzer::{Analyzer, Event, EventType};
use super::information_element::InformationElement;

/// The window the score covers.
const WINDOW_SECONDS: i64 = 600;
/// Score that warns.
const ALERT_SCORE: u32 = 4;
/// Different detectors the score must come from.
const MIN_DETECTORS: usize = 2;
/// Warnings per recording.
const MAX_ALERTS: u32 = 8;

fn weight(event_type: EventType) -> u32 {
    match event_type {
        EventType::Informational => 0,
        EventType::Low => 1,
        EventType::Medium => 3,
        EventType::High => 9,
    }
}

/// A backward step of the message clock larger than this (a clock change, not
/// the sub-second reordering of DIAG subsystems) starts the window afresh.
const CLOCK_STEP_BACK_SECONDS: i64 = 60;

/// One detector's events in the window, as a newest-first monotonic list: each
/// entry is (when, weight) with weights strictly increasing towards older
/// entries, so the heaviest event still in the window is the oldest entry left.
/// Weights take three values, so the list never holds more than three entries.
#[derive(Default)]
struct Detector {
    events: Vec<(DateTime<FixedOffset>, u32)>,
}

impl Detector {
    fn add(&mut self, when: DateTime<FixedOffset>, weight: u32) {
        // A newer event at least as heavy supersedes the lighter older ones.
        self.events.retain(|(_, w)| *w > weight);
        self.events.push((when, weight));
    }

    fn expire(&mut self, window_start: DateTime<FixedOffset>) {
        self.events.retain(|(when, _)| *when > window_start);
    }

    fn heaviest(&self) -> u32 {
        self.events.iter().map(|(_, w)| *w).max().unwrap_or(0)
    }
}

#[derive(Default)]
pub struct CatcherScoreAnalyzer {
    /// Per detector (analyzer index), its events in the window.
    detectors: Vec<Detector>,
    /// The latest message time seen; the window ends here.
    high_water: Option<DateTime<FixedOffset>>,
    /// Whether the current run above the threshold has been reported.
    alerted: bool,
    alerts: u32,
}

impl CatcherScoreAnalyzer {
    /// The score now: each detector's heaviest event in the window, summed,
    /// and how many detectors contributed.
    fn score(&self) -> (u32, usize) {
        self.detectors
            .iter()
            .map(Detector::heaviest)
            .filter(|w| *w > 0)
            .fold((0, 0), |(sum, n), w| (sum + w, n + 1))
    }

    fn above_threshold(&self) -> bool {
        let (score, detectors) = self.score();
        score >= ALERT_SCORE && detectors >= MIN_DETECTORS
    }
}

impl Analyzer for CatcherScoreAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::from("Catcher score")
    }

    fn get_description(&self) -> Cow<'_, str> {
        Cow::from(
            "Fuses the other detectors: within any 10 minutes it adds up each evidence family’s most \
             severe event (Low 1, Medium 3, High 9) and warns Medium when the total reaches 4 \
             from at least two independent evidence families. Corroborating observations are not confirmation of a false base station. Not validated on a live network. Off by default.",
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

    fn observes_events(&self) -> bool {
        true
    }

    fn observe_events(
        &mut self,
        events: &[(usize, EventType)],
        timestamp: DateTime<FixedOffset>,
    ) -> Vec<Event> {
        // Advance the window's end; a large step back starts it afresh, a small
        // one (DIAG subsystems' reordering) keeps the high-water mark.
        let now = match self.high_water {
            Some(hw)
                if hw.signed_duration_since(timestamp)
                    > TimeDelta::seconds(CLOCK_STEP_BACK_SECONDS) =>
            {
                self.detectors.clear();
                timestamp
            }
            Some(hw) => hw.max(timestamp),
            None => timestamp,
        };
        self.high_water = Some(now);
        // Checked: a corrupt timestamp near the calendar's limits must not panic.
        let window_start = now
            .checked_sub_signed(TimeDelta::seconds(WINDOW_SECONDS))
            .unwrap_or(DateTime::<FixedOffset>::MIN_UTC.fixed_offset());
        for detector in &mut self.detectors {
            detector.expire(window_start);
        }
        // A run that has ended re-arms the alert before this message's events
        // are added, so a new run starting on the same message still warns.
        if !self.above_threshold() {
            self.alerted = false;
        }
        for &(index, event_type) in events {
            let w = weight(event_type);
            if w == 0 {
                continue;
            }
            if self.detectors.len() <= index {
                self.detectors.resize_with(index + 1, Detector::default);
            }
            self.detectors[index].add(now, w);
        }
        if !self.above_threshold() {
            self.alerted = false;
            return Vec::new();
        }
        if self.alerted || self.alerts >= MAX_ALERTS {
            return Vec::new();
        }
        self.alerted = true;
        self.alerts += 1;
        let (score, detectors) = self.score();
        vec![Event {
            event_type: EventType::Medium,
            message: format!(
                "{detectors} independent evidence families fired within 10 minutes (combined score \
                 {score}). These are corroborating observations, not confirmation of a false base station. Check the other warnings around this one"
            ),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::packet_time;

    fn observe(a: &mut CatcherScoreAnalyzer, t: i64, events: &[(usize, EventType)]) -> Vec<Event> {
        a.observe_events(events, packet_time(t))
    }

    #[test]
    fn two_detectors_together_warn_once() {
        let mut a = CatcherScoreAnalyzer::default();
        assert!(
            observe(&mut a, 0, &[(1, EventType::Medium)]).is_empty(),
            "one detector"
        );
        let ev = observe(&mut a, 60, &[(2, EventType::Low)]);
        assert_eq!(ev.len(), 1, "3 + 1 from two detectors");
        assert_eq!(ev[0].event_type, EventType::Medium);
        assert!(ev[0].message.starts_with("2 independent evidence families"));
        assert!(
            observe(&mut a, 90, &[(3, EventType::Low)]).is_empty(),
            "same run"
        );
    }

    #[test]
    fn one_detector_never_reaches_it_alone() {
        let mut a = CatcherScoreAnalyzer::default();
        for t in 0..20 {
            assert!(observe(&mut a, t * 10, &[(1, EventType::High)]).is_empty());
        }
    }

    #[test]
    fn informational_and_old_events_do_not_count() {
        let mut a = CatcherScoreAnalyzer::default();
        let info = [(1, EventType::Informational), (2, EventType::Informational)];
        assert!(observe(&mut a, 0, &info).is_empty());
        assert!(observe(&mut a, 0, &[(1, EventType::Medium)]).is_empty());
        // The Medium has left the 10-minute window.
        assert!(observe(&mut a, WINDOW_SECONDS + 1, &[(2, EventType::Low)]).is_empty());
    }

    #[test]
    fn a_new_run_warns_again_after_the_score_falls() {
        let mut a = CatcherScoreAnalyzer::default();
        observe(&mut a, 0, &[(1, EventType::Medium), (2, EventType::Low)]);
        assert!(
            observe(&mut a, WINDOW_SECONDS + 10, &[]).is_empty(),
            "window passed"
        );
        let again = observe(
            &mut a,
            WINDOW_SECONDS + 20,
            &[(1, EventType::Medium), (2, EventType::Low)],
        );
        assert_eq!(again.len(), 1);
    }

    #[test]
    fn a_new_run_on_the_message_that_ends_the_old_one_still_warns() {
        let mut a = CatcherScoreAnalyzer::default();
        let both = [(1, EventType::Medium), (2, EventType::Low)];
        assert_eq!(observe(&mut a, 0, &both).len(), 1);
        // No empty observation in between: the old run expires on this message.
        assert_eq!(observe(&mut a, WINDOW_SECONDS + 10, &both).len(), 1);
    }

    #[test]
    fn sub_second_reordering_does_not_wipe_the_window() {
        use crate::analysis::test_util::packet_time_ms;
        let mut a = CatcherScoreAnalyzer::default();
        a.observe_events(&[(1, EventType::Medium)], packet_time_ms(10_000));
        // A message 200 ms older arrives after it, carrying the second detector.
        let ev = a.observe_events(&[(2, EventType::Low)], packet_time_ms(9_800));
        assert_eq!(ev.len(), 1);
    }

    #[test]
    fn state_stays_bounded_under_a_flood_of_events() {
        let mut a = CatcherScoreAnalyzer::default();
        for t in 0..10_000 {
            let severity = [EventType::Low, EventType::Medium, EventType::High][t % 3];
            a.observe_events(&[(1, severity)], packet_time(t as i64 / 100));
        }
        assert!(a.detectors.iter().all(|d| d.events.len() <= 3));
    }

    #[test]
    fn timestamps_at_the_calendar_limits_do_not_panic() {
        let mut a = CatcherScoreAnalyzer::default();
        a.observe_events(
            &[(1, EventType::Medium)],
            DateTime::<FixedOffset>::MIN_UTC.fixed_offset(),
        );
        a.observe_events(
            &[(2, EventType::Low)],
            DateTime::<FixedOffset>::MAX_UTC.fixed_offset(),
        );
        a.observe_events(
            &[(1, EventType::Low)],
            DateTime::<FixedOffset>::MIN_UTC.fixed_offset(),
        );
    }

    #[test]
    fn alerts_are_capped_per_recording() {
        let mut a = CatcherScoreAnalyzer::default();
        let mut n = 0;
        for k in 0..(MAX_ALERTS as i64 + 4) {
            let t = k * (WINDOW_SECONDS + 10);
            n += observe(&mut a, t, &[]).len();
            n += observe(
                &mut a,
                t + 1,
                &[(1, EventType::Medium), (2, EventType::Low)],
            )
            .len();
        }
        assert_eq!(n, MAX_ALERTS as usize);
    }
}
