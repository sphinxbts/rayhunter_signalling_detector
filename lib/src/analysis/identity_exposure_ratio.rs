//! Identity-exposure ratio over radio connections (T-OR-138; Marlin, Tucker
//! et al., NDSS 2025).
//!
//! A false base station has to make phones reveal their permanent identity
//! (IMSI/IMEI) to do its job, so it sends an identity-exposing message on
//! (nearly) every connection. A commercial network sends one only now and then:
//! Marlin measured a low single-digit median share of exposing connections on
//! live LTE networks, against about 100% for an open-source cell-site
//! simulator. The ratio is causal rather than a fingerprint, so a catcher that
//! clones a real cell's identity and power still shows up in it.
//!
//! This analyzer counts the RRC connections set up within the recording
//! (RRCConnectionSetup until RRCConnectionRelease, or the next setup) and
//! marks a connection exposing when it carries one of the LTE messages of the
//! Marlin catalog (`diagnostic::is_identity_exposing_nas`). Over the last
//! `WINDOW_CONNECTIONS` connections, once at least `MIN_CONNECTIONS` have ended
//! and at least `ALERT_PERCENT` of them were exposing, it warns Low, once per
//! recording.
//!
//! **Not validated on a live network.** The thresholds are a first guess from
//! the published separation; a per-operator baseline needs an active SIM
//! (T-OR-157, T-OR-167). A unit whose SIM is not activated is refused on every
//! attach with a cause from the catalog, so on such a unit every connection is
//! exposing and this fires; that is why it is off by default.

use std::borrow::Cow;
use std::collections::VecDeque;

use chrono::{DateTime, FixedOffset};
use telcom_parser::lte_rrc::{
    DL_CCCH_MessageType, DL_CCCH_MessageType_c1, DL_DCCH_MessageType, DL_DCCH_MessageType_c1,
};

use super::analyzer::{Analyzer, Event, EventType};
use super::diagnostic::is_identity_exposing_nas;
use super::information_element::{InformationElement, LteInformationElement};

/// Connections that must have ended before the ratio is judged.
const MIN_CONNECTIONS: u32 = 10;
/// The ratio covers the most recent connections only, so a long benign
/// stretch cannot dilute a later run of exposing connections.
const WINDOW_CONNECTIONS: usize = 20;
/// Share of exposing connections (percent) that warns.
const ALERT_PERCENT: u32 = 50;

#[derive(Default)]
pub struct IdentityExposureRatioAnalyzer {
    /// The open connection, if one was set up in this recording: whether it
    /// has carried an identity-exposing message so far.
    open: Option<bool>,
    /// Whether each of the last `WINDOW_CONNECTIONS` connections was exposing.
    recent: VecDeque<bool>,
    reported: bool,
}

impl IdentityExposureRatioAnalyzer {
    /// End the open connection, if any, and judge the ratio over the window.
    fn close(&mut self) -> Option<Event> {
        let exposing = self.open.take()?;
        if self.recent.len() == WINDOW_CONNECTIONS {
            self.recent.pop_front();
        }
        self.recent.push_back(exposing);
        let (connections, exposing) = self.counts();
        if self.reported
            || connections < MIN_CONNECTIONS
            || exposing * 100 < connections * ALERT_PERCENT
        {
            return None;
        }
        self.reported = true;
        let percent = exposing * 100 / connections;
        Some(Event {
            event_type: EventType::Low,
            message: format!(
                "{exposing} of the last {connections} radio connections ({percent}%) carried a \
                 message that makes a phone reveal its permanent identity (an identity request, \
                 or a reject or detach that forces a new attach by IMSI). Live networks do this \
                 on a few percent of connections; a false base station does it on nearly all. A \
                 SIM that is not activated is also refused on every attach"
            ),
        })
    }

    /// (connections, exposing) in the window.
    fn counts(&self) -> (u32, u32) {
        let exposing = self.recent.iter().filter(|e| **e).count();
        (self.recent.len() as u32, exposing as u32)
    }
}

impl Analyzer for IdentityExposureRatioAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::from("Identity-exposure ratio")
    }

    fn get_description(&self) -> Cow<'_, str> {
        Cow::from(
            "Counts the radio connections set up in the recording and how many carried an \
             identity-exposing message (an Identity Request, a network Detach, or an Attach, \
             Tracking Area Update or Service Reject whose cause forces a re-attach by IMSI; the \
             LTE part of the Marlin catalog). Warns Low, once, when at least half of the last 10 \
             to 20 connections were exposing: live networks expose on a few percent of connections, \
             a false base station on nearly all. Not validated on a live network; a SIM that is \
             not activated is refused on every attach, so it fires there. Off by default.",
        )
    }

    fn get_version(&self) -> u32 {
        1
    }

    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        _packet_num: usize,
        _timestamp: DateTime<FixedOffset>,
    ) -> Option<Event> {
        let InformationElement::LTE(lte) = ie else {
            return None;
        };
        match lte.as_ref() {
            LteInformationElement::DlCcch(msg) => match &msg.message {
                DL_CCCH_MessageType::C1(DL_CCCH_MessageType_c1::RrcConnectionSetup(_)) => {
                    // A setup without a release seen ends the previous connection.
                    let event = self.close();
                    self.open = Some(false);
                    event
                }
                _ => None,
            },
            LteInformationElement::DlDcch(msg) => match &msg.message {
                DL_DCCH_MessageType::C1(DL_DCCH_MessageType_c1::RrcConnectionRelease(_)) => {
                    self.close()
                }
                _ => None,
            },
            LteInformationElement::NAS(nas) => {
                if let Some(exposing) = self.open.as_mut()
                    && is_identity_exposing_nas(nas)
                {
                    *exposing = true;
                }
                None
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::{dl_dcch, emm_message, hex, lte_rrc, packet_time};
    use crate::gsmtap::LteRrcSubtype;

    // DL-CCCH RRCConnectionSetup-r8 and DL-DCCH RRCConnectionRelease-r8, as in
    // the pre_security_ue_info tests (checked against the decoder there).
    const SETUP: &str = "600000";
    const RELEASE: &str = "2801";
    const ATTACH_REJECT: u8 = 0x44;
    const IDENTITY_REQUEST: u8 = 0x55;

    fn feed(a: &mut IdentityExposureRatioAnalyzer, ie: InformationElement) -> Option<Event> {
        a.analyze_information_element(&ie, 0, packet_time(0))
    }

    /// One connection; `exposing` decides whether it carries an Attach Reject
    /// #3 (illegal UE, in the catalog). Returns the event at its release.
    fn connection(a: &mut IdentityExposureRatioAnalyzer, exposing: bool) -> Option<Event> {
        assert!(feed(a, lte_rrc(LteRrcSubtype::DlCcch, &hex(SETUP))).is_none());
        if exposing {
            assert!(feed(a, emm_message(ATTACH_REJECT, &[3])).is_none());
        }
        feed(a, dl_dcch(&hex(RELEASE)))
    }

    #[test]
    fn a_mostly_exposing_recording_warns_once_after_enough_connections() {
        let mut a = IdentityExposureRatioAnalyzer::default();
        for i in 0..MIN_CONNECTIONS - 1 {
            assert!(
                connection(&mut a, true).is_none(),
                "connection {i}: too few yet"
            );
        }
        let ev = connection(&mut a, true).expect("10 of 10 exposing");
        assert_eq!(ev.event_type, EventType::Low);
        assert!(
            ev.message
                .starts_with("10 of the last 10 radio connections (100%)")
        );
        for _ in 0..5 {
            assert!(connection(&mut a, true).is_none(), "once per recording");
        }
    }

    #[test]
    fn an_ordinary_share_of_exposing_connections_does_not_warn() {
        let mut a = IdentityExposureRatioAnalyzer::default();
        // 2 in 20 (10%), well above Marlin's benign median but below the alert.
        for i in 0..20 {
            assert!(connection(&mut a, i % 10 == 0).is_none());
        }
        assert_eq!(a.counts(), (20, 2));
    }

    #[test]
    fn an_identity_request_exposes_and_a_benign_reject_does_not() {
        let mut a = IdentityExposureRatioAnalyzer::default();
        feed(&mut a, lte_rrc(LteRrcSubtype::DlCcch, &hex(SETUP)));
        feed(&mut a, emm_message(IDENTITY_REQUEST, &[0x01]));
        feed(&mut a, dl_dcch(&hex(RELEASE)));
        feed(&mut a, lte_rrc(LteRrcSubtype::DlCcch, &hex(SETUP)));
        // #22 congestion is not in the catalog.
        feed(&mut a, emm_message(ATTACH_REJECT, &[22]));
        feed(&mut a, dl_dcch(&hex(RELEASE)));
        assert_eq!(a.counts(), (2, 1));
    }

    #[test]
    fn a_late_run_is_not_diluted_by_a_long_benign_start() {
        let mut a = IdentityExposureRatioAnalyzer::default();
        for _ in 0..200 {
            assert!(connection(&mut a, false).is_none());
        }
        // The last 20 connections now include 10 exposing ones: 50%.
        let events: Vec<_> = (0..10).filter_map(|_| connection(&mut a, true)).collect();
        assert_eq!(events.len(), 1);
        assert!(
            events[0]
                .message
                .starts_with("10 of the last 20 radio connections (50%)")
        );
    }

    #[test]
    fn messages_outside_a_known_connection_are_not_counted() {
        let mut a = IdentityExposureRatioAnalyzer::default();
        // Before any setup (the recording started mid-connection).
        feed(&mut a, emm_message(ATTACH_REJECT, &[3]));
        feed(&mut a, dl_dcch(&hex(RELEASE)));
        assert_eq!(a.counts(), (0, 0));
        // A setup with no release is ended by the next setup.
        feed(&mut a, lte_rrc(LteRrcSubtype::DlCcch, &hex(SETUP)));
        feed(&mut a, emm_message(ATTACH_REJECT, &[3]));
        feed(&mut a, lte_rrc(LteRrcSubtype::DlCcch, &hex(SETUP)));
        assert_eq!(a.counts(), (1, 1));
    }
}
