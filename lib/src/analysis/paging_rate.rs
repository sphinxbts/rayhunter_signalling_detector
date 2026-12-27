//! Experimental T-OR-136 cell-wide paging-rate anomaly. Only observation of
//! counts; no subscriber identifiers or attribution. Context from DIAG RRC
//! headers, not the truncated GSMTAP EARFCN. A learned, bounded in-recording
//! baseline, not a network-calibrated model.
use super::{
    analyzer::{Analyzer, Event, EventType, RadioContext},
    information_element::{InformationElement, LteInformationElement},
};
use chrono::{DateTime, FixedOffset, TimeDelta};
use std::{borrow::Cow, collections::VecDeque};
use telcom_parser::lte_rrc::{PCCH_MessageType, PCCH_MessageType_c1};
type Ts = DateTime<FixedOffset>;
const WINDOW: i64 = 60;
const BASE_WINDOWS: usize = 6;
#[derive(Default)]
pub struct PagingRateAnalyzer {
    ctx: Option<RadioContext>,
    last: Option<Ts>,
    window: Option<Ts>,
    count: u32,
    samples: u32,
    baseline: VecDeque<u32>,
    last_frame: Option<(u32, u8, Ts)>,
    alerted: bool,
}
impl PagingRateAnalyzer {
    fn observe(&mut self, n: u32, ts: Ts) -> Option<Event> {
        let ctx = self.ctx?;
        if self
            .last
            .is_some_and(|last| ts < last || ts - last > TimeDelta::seconds(30))
        {
            self.reset_context();
            self.ctx = Some(ctx);
        }
        if self.last_frame.is_some_and(|(frame, sub, at)| {
            frame == ctx.sfn
                && sub == ctx.subframe
                && ts >= at
                && ts - at < TimeDelta::milliseconds(150)
        }) {
            return None;
        }
        self.last_frame = Some((ctx.sfn, ctx.subframe, ts));
        self.last = Some(ts);
        let start = *self.window.get_or_insert(ts);
        if ts - start >= TimeDelta::seconds(WINDOW) {
            // Only a fully observed minute with >=3 PCCH occasions; gaps
            // aren't interpreted as quiet network periods.
            if ts - start < TimeDelta::seconds(WINDOW + 30) && self.samples >= 3 && !self.alerted {
                if self.baseline.len() == BASE_WINDOWS {
                    self.baseline.pop_front();
                }
                self.baseline.push_back(self.count);
            } else if self.samples < 3 {
                self.baseline.clear();
            }
            self.window = Some(ts);
            self.count = 0;
            self.samples = 0;
            self.alerted = false;
        }
        self.count = self.count.saturating_add(n);
        self.samples += 1;
        if self.baseline.len() != BASE_WINDOWS || self.alerted || self.samples < 3 {
            return None;
        }
        let mut base: Vec<_> = self.baseline.iter().copied().collect();
        base.sort_unstable();
        let median = (base[2] + base[3]) / 2;
        if self.count >= 30 && self.count >= median.saturating_mul(4).max(median.saturating_add(20))
        {
            self.alerted = true;
            return Some(Event {
                event_type: EventType::Low,
                message: format!(
                    "Elevated cell-wide paging record count: {} in current 60-second window, median {} in six previous observed windows (PCI {}, EARFCN {}). Traffic load, retries or network recovery can explain this; no subscriber attribution.",
                    self.count, median, ctx.pci, ctx.earfcn
                ),
            });
        }
        None
    }
}
impl Analyzer for PagingRateAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::Borrowed("Abnormal cell-wide paging frequency")
    }
    fn get_description(&self) -> Cow<'_, str> {
        Cow::Borrowed(
            "Experimental count-only PCCH anomaly using a six-minute same-cell baseline; no own IMSI collection, no claim of targeted paging. Gaps, handover and malformed context invalidate the baseline. Off by default.",
        )
    }
    fn get_version(&self) -> u32 {
        1
    }
    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        _: usize,
        ts: Ts,
    ) -> Option<Event> {
        let InformationElement::LTE(lte) = ie else {
            if matches!(
                ie,
                InformationElement::GSM
                    | InformationElement::UMTS
                    | InformationElement::FiveG
                    | InformationElement::GsmSignalling(_)
            ) {
                self.reset_context();
            }
            return None;
        };
        let LteInformationElement::PCCH(msg) = lte.as_ref() else {
            return None;
        };
        let PCCH_MessageType::C1(PCCH_MessageType_c1::Paging(page)) = &msg.message else {
            return None;
        };
        self.observe(
            page.paging_record_list
                .as_ref()
                .map_or(0, |r| r.0.len() as u32),
            ts,
        )
    }
    fn observe_radio_context(&mut self, ctx: RadioContext) {
        if ctx.pci > 503 || ctx.earfcn > 262143 || ctx.sfn > 1023 || ctx.subframe > 9 {
            self.reset_context();
            return;
        }
        if self
            .ctx
            .is_some_and(|old| old.pci != ctx.pci || old.earfcn != ctx.earfcn)
        {
            self.reset_context();
        }
        self.ctx = Some(ctx);
    }
    fn reset_context(&mut self) {
        *self = Self::default();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::packet_time;
    fn page(a: &mut PagingRateAnalyzer, time: i64, records: u32, pci: u16) -> Option<Event> {
        a.observe_radio_context(RadioContext {
            earfcn: 6300,
            pci,
            sfn: (time % 1024) as u32,
            subframe: 0,
        });
        a.observe(records, packet_time(time))
    }
    #[test]
    fn learns_and_alerts_once_then_resets_on_handover() {
        let mut a = PagingRateAnalyzer::default();
        for t in (0..360).step_by(10) {
            assert!(page(&mut a, t, 1, 1).is_none());
        }
        assert!(page(&mut a, 360, 16, 1).is_none());
        assert!(page(&mut a, 370, 16, 1).is_none());
        assert_eq!(page(&mut a, 380, 16, 1).unwrap().event_type, EventType::Low);
        assert!(page(&mut a, 390, 16, 1).is_none());
        assert!(page(&mut a, 400, 16, 2).is_none());
        assert!(a.baseline.is_empty());
    }
    #[test]
    fn duplicates_gap_and_no_context_are_not_rates() {
        let mut a = PagingRateAnalyzer::default();
        assert!(a.observe(16, packet_time(0)).is_none());
        page(&mut a, 0, 4, 1);
        page(&mut a, 0, 4, 1);
        assert_eq!(a.count, 4);
        page(&mut a, 50, 4, 1);
        assert_eq!(a.count, 4);
        assert!(a.baseline.is_empty());
    }
}
