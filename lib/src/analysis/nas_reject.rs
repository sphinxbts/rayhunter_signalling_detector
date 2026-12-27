//! T-OR-108/128/171, adapted from Orbic-Rayhunter patches 0053/0062.
//! The decoded NAS log is not evidence of wire integrity. Correlation uses
//! only readable OTA copies; missing, ambiguous or encrypted copies stay unknown.
//! Never retain subscriber identity values.
use super::analyzer::{Analyzer, Event, EventType, HeuristicInput, RadioContext};
use super::information_element::{InformationElement, LteInformationElement};
use chrono::{DateTime, FixedOffset, TimeDelta};
use pycrate_rs::nas::generated::emm::emm_attach_reject::EMMCauseEMMCause as AttachRejectCause;
use pycrate_rs::nas::generated::emm::emm_service_reject::EMMCauseEMMCause as ServiceRejectCause;
use pycrate_rs::nas::generated::emm::emm_tracking_area_update_reject::EMMCauseEMMCause as TauRejectCause;
use pycrate_rs::nas::{NASMessage, emm::EMMMessage, mobile_identity::IdentityType};
use std::{borrow::Cow, collections::BTreeMap};

macro_rules! cause_number {
    ($cause:expr, $enum:ident) => {
        match $cause {
            $enum::IMSIUnknownInHSS => Some(2),
            $enum::IllegalUE => Some(3),
            $enum::IMEINotAccepted => Some(5),
            $enum::IllegalME => Some(6),
            $enum::EPSServicesNotAllowed => Some(7),
            $enum::EPSServicesAndNonEPSServicesNotAllowed => Some(8),
            $enum::UEIdentityCannotBeDerivedByTheNetwork => Some(9),
            $enum::ImplicitlyDetached => Some(10),
            $enum::PLMNNotAllowed => Some(11),
            $enum::TrackingAreaNotAllowed => Some(12),
            $enum::RoamingNotAllowedInThisTrackingArea => Some(13),
            $enum::EPSServicesNotAllowedInThisPLMN => Some(14),
            $enum::NoSuitableCellsInTrackingArea => Some(15),
            $enum::MSCTemporarilyNotReachable => Some(16),
            $enum::NetworkFailure => Some(17),
            $enum::CSDomainNotAvailable => Some(18),
            $enum::ESMFailure => Some(19),
            $enum::MACFailure => Some(20),
            $enum::SynchFailure => Some(21),
            $enum::Congestion => Some(22),
            $enum::UESecurityCapabilitiesMismatch => Some(23),
            $enum::SecurityModeRejectedUnspecified => Some(24),
            $enum::NotAuthorizedForThisCSG => Some(25),
            $enum::NonEPSAuthenticationUnacceptable => Some(26),
            $enum::RequestedServiceOptionNotAuthorizedInThisPLMN => Some(35),
            $enum::CSServiceTemporarilyNotAvailable => Some(39),
            $enum::NoEPSBearerContextActivated => Some(40),
            $enum::SevereNetworkFailure => Some(42),
            $enum::SemanticallyIncorrectMessage => Some(95),
            $enum::InvalidMandatoryInformation => Some(96),
            $enum::MessageTypeNonExistentOrNotImplemented => Some(97),
            $enum::MessageTypeNotCompatibleWithTheProtocolState => Some(98),
            $enum::InformationElementNonExistentOrNotImplemented => Some(99),
            $enum::ConditionalIEError => Some(100),
            $enum::MessageNotCompatibleWithTheProtocolState => Some(101),
            $enum::ProtocolErrorUnspecified => Some(111),
            $enum::Other => None,
        }
    };
}

/// Every EMM cause number the decoder names (the `cause_number!` arms). Any
/// other value arrives as `Other`, without its number.
pub const NAMED_CAUSES: &[u8] = &[
    2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 35,
    39, 40, 42, 95, 96, 97, 98, 99, 100, 101, 111,
];

/// What a cause means for detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CauseClass {
    /// Forces (#9) or invites (#10) a re-attach that can expose the IMSI.
    IdentityForcing,
    /// Pushes the UE off LTE, or off the network, until reset or for an area.
    DowngradeOrDenial,
    /// Sent by real networks in routine operation; recorded, no warning.
    Operational,
}

/// The catalog entry for an EMM cause: (class, default severity, 3GPP name).
/// Causes not listed here (and a value the decoder does not name) are
/// operational and Informational.
pub fn cause_catalog(cause: u8) -> (CauseClass, EventType, &'static str) {
    use CauseClass::*;
    use EventType::*;
    match cause {
        9 => (
            IdentityForcing,
            Medium,
            "UE identity cannot be derived by the network",
        ),
        10 => (IdentityForcing, Low, "implicitly detached"),
        3 => (DowngradeOrDenial, Low, "illegal UE"),
        6 => (DowngradeOrDenial, Low, "illegal ME"),
        7 => (DowngradeOrDenial, Low, "EPS services not allowed"),
        12 => (DowngradeOrDenial, Low, "tracking area not allowed"),
        14 => (
            DowngradeOrDenial,
            Low,
            "EPS services not allowed in this PLMN",
        ),
        35 => (
            DowngradeOrDenial,
            Low,
            "requested service option not authorized in this PLMN",
        ),
        2 => (Operational, Informational, "IMSI unknown in HSS"),
        5 => (Operational, Informational, "IMEI not accepted"),
        8 => (
            Operational,
            Informational,
            "EPS and non-EPS services not allowed",
        ),
        11 => (Operational, Informational, "PLMN not allowed"),
        13 => (
            Operational,
            Informational,
            "roaming not allowed in this tracking area",
        ),
        15 => (
            Operational,
            Informational,
            "no suitable cells in tracking area",
        ),
        16 => (Operational, Informational, "MSC temporarily not reachable"),
        17 => (Operational, Informational, "network failure"),
        18 => (Operational, Informational, "CS domain not available"),
        19 => (Operational, Informational, "ESM failure"),
        20 => (Operational, Informational, "MAC failure"),
        21 => (Operational, Informational, "synch failure"),
        22 => (Operational, Informational, "congestion"),
        23 => (
            Operational,
            Informational,
            "UE security capabilities mismatch",
        ),
        24 => (
            Operational,
            Informational,
            "security mode rejected, unspecified",
        ),
        25 => (Operational, Informational, "not authorized for this CSG"),
        26 => (
            Operational,
            Informational,
            "non-EPS authentication unacceptable",
        ),
        39 => (
            Operational,
            Informational,
            "CS service temporarily not available",
        ),
        40 => (
            Operational,
            Informational,
            "no EPS bearer context activated",
        ),
        42 => (Operational, Informational, "severe network failure"),
        95 => (Operational, Informational, "semantically incorrect message"),
        96 => (Operational, Informational, "invalid mandatory information"),
        97 => (
            Operational,
            Informational,
            "message type non-existent or not implemented",
        ),
        98 => (
            Operational,
            Informational,
            "message type not compatible with the protocol state",
        ),
        99 => (
            Operational,
            Informational,
            "information element non-existent or not implemented",
        ),
        100 => (Operational, Informational, "conditional IE error"),
        101 => (
            Operational,
            Informational,
            "message not compatible with the protocol state",
        ),
        111 => (Operational, Informational, "protocol error, unspecified"),
        _ => (Operational, Informational, "other cause"),
    }
}

/// Check one `nas_reject_cause_severity` entry: a cause number the decoder
/// names, and a severity word. Used both when the config loads (so a bad entry
/// is reported even with the analyzer off) and when the analyzer is built.
pub fn override_entry(key: &str, value: &str) -> Result<(u8, EventType), String> {
    let Ok(cause) = key.trim().parse::<u8>() else {
        return Err("expected a cause number 0-255".to_string());
    };
    let Some(severity) = parse_severity(value) else {
        return Err("expected info/low/medium/high".to_string());
    };
    if !NAMED_CAUSES.contains(&cause) {
        return Err(format!(
            "the decoder does not name cause #{cause}, so an override for it can never apply"
        ));
    }
    Ok((cause, severity))
}

/// Parse one `nas_reject_cause_severity` value.
fn parse_severity(value: &str) -> Option<EventType> {
    match value.trim().to_ascii_lowercase().as_str() {
        "info" | "informational" => Some(EventType::Informational),
        "low" => Some(EventType::Low),
        "medium" => Some(EventType::Medium),
        "high" => Some(EventType::High),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reject {
    kind: u8,
    cause: Option<u8>,
}
impl Reject {
    fn name(self) -> &'static str {
        match self.kind {
            68 => "Attach Reject",
            75 => "Tracking Area Update Reject",
            _ => "Service Reject",
        }
    }
}
fn reject_from_message(emm: &EMMMessage) -> Option<Reject> {
    let (kind, cause) = match emm {
        EMMMessage::EMMAttachReject(r) => {
            (68, cause_number!(&r.emm_cause.inner, AttachRejectCause))
        }
        EMMMessage::EMMTrackingAreaUpdateReject(r) => {
            (75, cause_number!(&r.emm_cause.inner, TauRejectCause))
        }
        EMMMessage::EMMServiceReject(r) => {
            (78, cause_number!(&r.emm_cause.inner, ServiceRejectCause))
        }
        _ => return None,
    };
    Some(Reject { kind, cause })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RejectWire {
    reject: Reject,
    header: u8,
}
impl RejectWire {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let first = *bytes.first()?;
        if first & 0xf != 7 {
            return None;
        }
        let header = first >> 4;
        // 1/3 are integrity-only envelopes; 2/4 are ciphered, and must not
        // be decoded as plaintext even if some ciphertext happens to parse.
        let inner = match header {
            0 => bytes,
            1 | 3 => bytes.get(6..)?,
            _ => return None,
        };
        if inner.first() != Some(&7) {
            return None;
        }
        let NASMessage::EMMMessage(emm) = NASMessage::parse(inner).ok()? else {
            return None;
        };
        let reject = reject_from_message(&emm)?;
        reject.cause?;
        Some(Self { reject, header })
    }
    fn description(self) -> &'static str {
        if self.header == 0 {
            "matching downlink OTA-log copy has plain NAS header (device format unverified)"
        } else {
            "matching downlink OTA-log copy has an integrity-only header (MAC validity not verified)"
        }
    }
}

#[derive(Clone, Copy)]
struct Seen<T> {
    value: T,
    ts: DateTime<FixedOffset>,
    packet: usize,
}
fn recent<T>(
    seen: Seen<T>,
    ts: DateTime<FixedOffset>,
    packet: usize,
    seconds: i64,
    max_packets: usize,
) -> bool {
    ts >= seen.ts
        && ts - seen.ts <= TimeDelta::seconds(seconds)
        && packet.saturating_sub(seen.packet) <= max_packets
}
#[derive(Default)]
pub struct NasRejectAnalyzer {
    overrides: BTreeMap<u8, EventType>,
    attach: Option<Seen<bool>>,
    retry: Option<Seen<Reject>>,
    raw: Option<Seen<RejectWire>>,
    rejected: Option<Seen<Reject>>,
    last: Option<Seen<Reject>>,
    last_ts: Option<DateTime<FixedOffset>>,
    cell: Option<(u32, u16)>,
}
impl NasRejectAnalyzer {
    pub fn with_cause_severity(overrides: &BTreeMap<String, String>) -> Self {
        Self {
            overrides: overrides
                .iter()
                .filter_map(|(k, v)| override_entry(k, v).ok())
                .collect(),
            ..Self::default()
        }
    }
    fn expire(&mut self, ts: DateTime<FixedOffset>, packet: usize) {
        if self
            .last_ts
            .is_some_and(|last| ts < last || ts - last > TimeDelta::seconds(30))
        {
            self.reset_context();
        }
        self.last_ts = Some(ts);
        self.attach = self.attach.filter(|s| recent(*s, ts, packet, 15, 500));
        self.retry = self.retry.filter(|s| recent(*s, ts, packet, 15, 500));
        self.raw = self.raw.filter(|s| recent(*s, ts, packet, 1, 50));
        self.rejected = self.rejected.filter(|s| recent(*s, ts, packet, 1, 50));
        self.last = self.last.filter(|s| recent(*s, ts, packet, 5, 500));
    }
    fn event(&self, reject: Reject, phase: &str) -> Event {
        let (_, severity, name) = cause_catalog(reject.cause.unwrap_or(0));
        let severity = reject
            .cause
            .and_then(|n| self.overrides.get(&n).copied())
            .unwrap_or(severity);
        let cause = reject
            .cause
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".into());
        Event {
            event_type: severity,
            message: format!(
                "{} with EMM cause #{} ({}); {}",
                reject.name(),
                cause,
                name,
                phase
            ),
        }
    }
    fn step(
        &mut self,
        ie: &InformationElement,
        packet: usize,
        ts: DateTime<FixedOffset>,
    ) -> Option<Event> {
        self.expire(ts, packet);
        let InformationElement::LTE(lte) = ie else {
            if let InformationElement::NasRejectWire(wire) = ie {
                if self.rejected.is_some_and(|s| s.value == wire.reject) {
                    self.rejected = None;
                    return Some(Event {
                        event_type: EventType::Informational,
                        message: format!("NAS reject security evidence: {}", wire.description()),
                    });
                }
                self.raw = Some(Seen {
                    value: *wire,
                    ts,
                    packet,
                });
            } else if matches!(
                ie,
                InformationElement::GSM
                    | InformationElement::GsmSignalling(_)
                    | InformationElement::UMTS
                    | InformationElement::FiveG
            ) {
                self.reset_context();
            }
            return None;
        };
        if let LteInformationElement::DlDcch(msg) = lte.as_ref()
            && matches!(
                &msg.message,
                telcom_parser::lte_rrc::DL_DCCH_MessageType::C1(
                    telcom_parser::lte_rrc::DL_DCCH_MessageType_c1::RrcConnectionRelease(_)
                )
            )
        {
            // Keep a recent identity-forcing reject across a release because the
            // following attach can be on a fresh connection, but never the wire copy.
            self.attach = None;
            self.raw = None;
            self.rejected = None;
            return None;
        }
        let LteInformationElement::NAS(NASMessage::EMMMessage(emm)) = lte.as_ref() else {
            return None;
        };
        match emm {
            EMMMessage::EMMAttachRequest(req) => {
                let ty = req.epsid.inner.identity_type();
                self.attach = Some(Seen {
                    value: matches!(ty, IdentityType::Imsi | IdentityType::Imei),
                    ts,
                    packet,
                });
                self.raw = None;
                self.rejected = None;
                let retry = self.retry.take();
                if ty == IdentityType::Imsi
                    && retry.is_some_and(|s| s.value.cause == Some(9) || s.value.cause == Some(10))
                {
                    return Some(Event { event_type: EventType::Informational,
                        message: "IMSI Attach Request observed shortly after an identity-forcing NAS reject; temporal association, not proof of cause or attack".into() });
                }
                None
            }
            EMMMessage::EMMSecurityModeCommand(_)
            | EMMMessage::EMMSecurityModeComplete(_)
            | EMMMessage::EMMAttachAccept(_) => {
                self.attach = None;
                self.retry = None;
                self.raw = None;
                self.rejected = None;
                None
            }
            _ => {
                let reject = reject_from_message(emm)?;
                let matched = self.raw.take().filter(|s| s.value.reject == reject);
                let phase = if let Some(raw) = matched {
                    raw.value.description()
                } else if reject.kind == 68 && self.attach.is_some_and(|s| s.value) {
                    "consistent with pre-security attach (permanent identity, no observed NAS Security Mode Command); wire protection unknown"
                } else {
                    "security phase unknown"
                };
                self.attach = None;
                if matches!(reject.cause, Some(9 | 10)) {
                    self.retry = Some(Seen {
                        value: reject,
                        ts,
                        packet,
                    });
                }
                self.rejected = if matched.is_none() {
                    Some(Seen {
                        value: reject,
                        ts,
                        packet,
                    })
                } else {
                    None
                };
                if self.last.is_some_and(|s| s.value == reject) {
                    return None;
                }
                self.last = Some(Seen {
                    value: reject,
                    ts,
                    packet,
                });
                Some(self.event(reject, phase))
            }
        }
    }
}
impl Analyzer for NasRejectAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::Borrowed("NAS Reject with identity-forcing cause")
    }
    fn get_description(&self) -> Cow<'_, str> {
        Cow::Borrowed(
            "Classifies all named LTE EMM reject causes; records operational causes without warnings, correlates short-lived security-envelope evidence and following IMSI attach. Missing evidence is unknown; subscription, roaming, congestion and normal retries can explain rejects. Off by default.",
        )
    }
    fn get_version(&self) -> u32 {
        3
    }
    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        packet: usize,
        ts: DateTime<FixedOffset>,
    ) -> Option<Event> {
        self.step(ie, packet, ts)
    }
    fn analyze_events(
        &mut self,
        input: &HeuristicInput,
        packet: usize,
        ts: DateTime<FixedOffset>,
    ) -> Vec<Event> {
        match input {
            HeuristicInput::InformationElement(ie) => {
                self.step(ie, packet, ts).into_iter().collect()
            }
            _ => {
                self.expire(ts, packet);
                vec![]
            }
        }
    }
    fn reset_context(&mut self) {
        self.attach = None;
        self.retry = None;
        self.raw = None;
        self.rejected = None;
        self.last = None;
        self.last_ts = None;
        self.cell = None;
    }
    fn observe_radio_context(&mut self, ctx: RadioContext) {
        let key = (ctx.earfcn, ctx.pci);
        if ctx.pci > 503 || self.cell.is_some_and(|old| old != key) {
            self.reset_context();
        }
        if ctx.pci <= 503 {
            self.cell = Some(key);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::{emm_message, packet_time};
    #[test]
    fn all_named_causes_classify_and_unknown_is_informational() {
        for kind in [68, 75, 78] {
            for &cause in NAMED_CAUSES {
                let mut a = NasRejectAnalyzer::default();
                let event = a
                    .step(&emm_message(kind, &[cause]), 0, packet_time(0))
                    .unwrap();
                assert_eq!(event.event_type, cause_catalog(cause).1);
                assert!(event.message.contains(&format!("#{}", cause)));
            }
            let mut a = NasRejectAnalyzer::default();
            assert_eq!(
                a.step(&emm_message(kind, &[200]), 0, packet_time(0))
                    .unwrap()
                    .event_type,
                EventType::Informational
            );
        }
    }
    #[test]
    fn wire_pair_both_orders_and_ciphertext_rejected() {
        let reject = emm_message(68, &[9]);
        let raw = InformationElement::NasRejectWire(
            RejectWire::decode(&[0x17, 0, 0, 0, 0, 1, 7, 68, 9]).unwrap(),
        );
        let mut a = NasRejectAnalyzer::default();
        assert!(a.step(&raw, 0, packet_time(0)).is_none());
        assert!(
            a.step(&reject, 1, packet_time(0))
                .unwrap()
                .message
                .contains("integrity-only")
        );
        let mut a = NasRejectAnalyzer::default();
        assert!(
            a.step(&reject, 0, packet_time(0))
                .unwrap()
                .message
                .contains("unknown")
        );
        assert_eq!(
            a.step(&raw, 1, packet_time(0)).unwrap().event_type,
            EventType::Informational
        );
        assert!(RejectWire::decode(&[0x27, 0, 0, 0, 0, 1, 7, 68, 9]).is_none());
        assert!(RejectWire::decode(&[0x17, 0, 0]).is_none());
        assert!(a.step(&reject, 2, packet_time(1)).is_none());
        a.reset_context();
        assert!(a.step(&reject, 0, packet_time(2)).is_some());
    }
    // Orbic patch 0062 synthetic attach vectors and real inactive-SIM reject
    // from prior donor regression. Only the mobile identity type is consumed.
    fn attach(imsi: bool) -> InformationElement {
        let hex = if imsi {
            "0208091010103254769802e0e00003010203"
        } else {
            "020bf600f1108001011234567802e0e00003010203"
        };
        emm_message(65, &crate::analysis::test_util::hex(hex))
    }
    #[test]
    fn real_orbic_inactive_sim_reject_remains_nonalerting() {
        let mut a = NasRejectAnalyzer::default();
        let event = a
            .step(
                &crate::analysis::test_util::nas_plain(&[0x07, 0x44, 0x08]),
                0,
                packet_time(0),
            )
            .unwrap();
        assert_eq!(event.event_type, EventType::Informational);
        assert!(event.message.contains("#8"));
    }
    #[test]
    fn permanent_identity_attach_context_and_retry_association() {
        let mut a = NasRejectAnalyzer::default();
        assert!(a.step(&attach(true), 0, packet_time(0)).is_none());
        let reject = a.step(&emm_message(68, &[9]), 1, packet_time(1)).unwrap();
        assert!(reject.message.contains("consistent with pre-security"));
        let reattach = a.step(&attach(true), 2, packet_time(2)).unwrap();
        assert_eq!(reattach.event_type, EventType::Informational);
        assert!(reattach.message.contains("IMSI Attach Request"));
        assert!(a.step(&attach(true), 3, packet_time(3)).is_none());
    }
    #[test]
    fn guti_attach_or_security_command_or_gap_precludes_phase_inference() {
        let mut a = NasRejectAnalyzer::default();
        a.step(&attach(false), 0, packet_time(0));
        assert!(
            a.step(&emm_message(68, &[9]), 1, packet_time(1))
                .unwrap()
                .message
                .contains("security phase unknown")
        );
        let mut a = NasRejectAnalyzer::default();
        a.step(&attach(true), 0, packet_time(0));
        a.step(
            &emm_message(93, &[0x33, 0, 2, 0xf0, 0x70, 0xc1]),
            1,
            packet_time(1),
        );
        assert!(
            a.step(&emm_message(68, &[9]), 2, packet_time(2))
                .unwrap()
                .message
                .contains("security phase unknown")
        );
        let mut a = NasRejectAnalyzer::default();
        a.step(&attach(true), 0, packet_time(0));
        assert!(
            a.step(&emm_message(68, &[9]), 1, packet_time(16))
                .unwrap()
                .message
                .contains("security phase unknown")
        );
    }
    #[test]
    fn unrelated_identity_request_and_handover_do_not_correlate() {
        let mut a = NasRejectAnalyzer::default();
        assert!(a.step(&emm_message(85, &[1]), 0, packet_time(0)).is_none());
        a.observe_radio_context(RadioContext {
            earfcn: 6300,
            pci: 1,
            sfn: 0,
            subframe: 0,
        });
        a.step(&emm_message(68, &[9]), 1, packet_time(1));
        a.observe_radio_context(RadioContext {
            earfcn: 6300,
            pci: 2,
            sfn: 0,
            subframe: 0,
        });
        assert!(a.step(&attach(true), 2, packet_time(2)).is_none());
    }
    #[test]
    fn late_copy_does_not_match_old_reject_and_overrides_work() {
        let mut a =
            NasRejectAnalyzer::with_cause_severity(&BTreeMap::from([("8".into(), "low".into())]));
        assert_eq!(
            a.step(&emm_message(68, &[8]), 0, packet_time(0))
                .unwrap()
                .event_type,
            EventType::Low
        );
        let raw = InformationElement::NasRejectWire(RejectWire::decode(&[7, 68, 8]).unwrap());
        assert!(a.step(&raw, 1, packet_time(2)).is_none());
    }
}
