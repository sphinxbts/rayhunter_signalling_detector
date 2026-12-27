//! Context-aware device identity disclosure (Orbic T-OR-232/233).
//! Adapted from doublegate/Orbic-Rayhunter patches 0085/0086.
//! Correlate the decrypted NAS response with the short-lived UL RRC copy.
//! Encrypted length-only correlation is evidence consistent with protection,
//! not cryptographic proof. Missing copies are inconclusive, not High proof.
use super::analyzer::{Analyzer, Event, EventType, HeuristicInput};
use super::information_element::{InformationElement, LteInformationElement};
use chrono::{DateTime, FixedOffset, TimeDelta};
use pycrate_rs::nas::{NASMessage, emm::EMMMessage, mobile_identity::IdentityType};
use std::borrow::Cow;
use telcom_parser::lte_rrc;

const MAX_WAIT: TimeDelta = TimeDelta::seconds(1);
const MAX_WAIT_PACKETS: usize = 50;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceIdentity {
    Imei = 2,
    Imeisv = 3,
}
impl DeviceIdentity {
    fn len(self) -> usize {
        match self {
            Self::Imei => 8,
            Self::Imeisv => 9,
        }
    }
    fn is_response(self, nas: &[u8]) -> bool {
        matches!(nas, [0x07, 0x56, len, identity @ ..] if usize::from(*len) == self.len() && identity.len() == self.len() && identity[0] & 7 == self as u8)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SentAs {
    Plain,
    IntegrityOnly,
    NullCiphered,
    CipherHeader,
}
fn sent_as(nas: &[u8], identity: DeviceIdentity) -> Option<SentAs> {
    if identity.is_response(nas) {
        return Some(SentAs::Plain);
    }
    let (&first, inner) = (nas.first()?, nas.get(6..)?);
    if first & 0x0f != 7 {
        return None;
    }
    match first >> 4 {
        1 if identity.is_response(inner) => Some(SentAs::IntegrityOnly),
        2 if identity.is_response(inner) => Some(SentAs::NullCiphered),
        2 if inner.len() == 3 + identity.len() => Some(SentAs::CipherHeader),
        _ => None,
    }
}

fn uplink_nas(msg: &lte_rrc::UL_DCCH_Message) -> Option<&[u8]> {
    use lte_rrc::{
        UL_DCCH_MessageType as M, UL_DCCH_MessageType_c1 as C1,
        ULInformationTransfer_r8_IEsDedicatedInfoType as Info,
        ULInformationTransferCriticalExtensions as Ext,
        ULInformationTransferCriticalExtensions_c1 as ExtC1,
    };
    let M::C1(C1::UlInformationTransfer(transfer)) = &msg.message else {
        return None;
    };
    let Ext::C1(ExtC1::UlInformationTransfer_r8(ies)) = &transfer.critical_extensions else {
        return None;
    };
    match &ies.dedicated_info_type {
        Info::DedicatedInfoNAS(nas) => Some(&nas.0),
        _ => None,
    }
}
struct Pending {
    identity: DeviceIdentity,
    since: DateTime<FixedOffset>,
    packets: usize,
}
#[derive(Default)]
pub struct IdentityDisclosureAnalyzer {
    pending: Option<Pending>,
}

fn device_event(sent: Option<SentAs>) -> Event {
    let (event_type, reason) = match sent {
        Some(SentAs::Plain) => (EventType::High, "matching uplink copy was plain"),
        Some(SentAs::IntegrityOnly) => (
            EventType::Medium,
            "matching uplink copy was integrity-protected but readable",
        ),
        Some(SentAs::NullCiphered) => (
            EventType::Medium,
            "matching uplink copy was readable despite cipher header",
        ),
        Some(SentAs::CipherHeader) => (
            EventType::Informational,
            "nearby uplink copy has a compatible length and ciphering header; consistent with routine equipment check, not proof of encryption",
        ),
        None => (
            EventType::Low,
            "protection unknown: matching uplink copy not observed",
        ),
    };
    Event {
        event_type,
        message: format!(
            "Identity Response disclosed the IMEI/IMEISV (permanent device identity); {reason}"
        ),
    }
}
impl IdentityDisclosureAnalyzer {
    fn events(&mut self, input: &HeuristicInput, timestamp: DateTime<FixedOffset>) -> Vec<Event> {
        let mut out = Vec::new();
        if let Some(p) = &mut self.pending {
            p.packets += 1;
            if p.packets > MAX_WAIT_PACKETS || timestamp < p.since || timestamp - p.since > MAX_WAIT
            {
                self.pending = None;
                out.push(device_event(None));
            }
        }
        let HeuristicInput::InformationElement(InformationElement::LTE(lte)) = input else {
            return out;
        };
        match lte.as_ref() {
            LteInformationElement::UlDcch(msg) => {
                if let Some(p) = &self.pending
                    && let Some(sent) = uplink_nas(msg).and_then(|nas| sent_as(nas, p.identity))
                {
                    self.pending = None;
                    out.push(device_event(Some(sent)));
                }
            }
            LteInformationElement::NAS(NASMessage::EMMMessage(emm)) => match emm {
                EMMMessage::EMMIdentityResponse(resp) => match resp.id.inner.identity_type() {
                    IdentityType::Imsi => out.push(Event {
                        event_type: EventType::Medium,
                        message:
                            "Identity Response disclosed the IMSI (permanent subscriber identity)"
                                .into(),
                    }),
                    id @ (IdentityType::Imei | IdentityType::Imeisv) => {
                        if self.pending.take().is_some() {
                            out.push(device_event(None));
                        }
                        self.pending = Some(Pending {
                            identity: if id == IdentityType::Imei {
                                DeviceIdentity::Imei
                            } else {
                                DeviceIdentity::Imeisv
                            },
                            since: timestamp,
                            packets: 0,
                        });
                    }
                    _ => {}
                },
                EMMMessage::EMMAttachRequest(req) => {
                    if self.pending.take().is_some() {
                        out.push(device_event(None));
                    }
                    if req.epsid.inner.identity_type() == IdentityType::Imsi {
                        out.push(Event { event_type: EventType::Low, message: "Attach Request used the IMSI as its EPS mobile identity instead of a GUTI".into() });
                    }
                }
                _ => {}
            },
            _ => {}
        }
        out
    }
}
impl Analyzer for IdentityDisclosureAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::Borrowed("Permanent identity disclosure")
    }
    fn get_description(&self) -> Cow<'_, str> {
        Cow::Borrowed(
            "Identity-response observations; device identity severity follows observed uplink NAS protection. Missing or ambiguous evidence is inconclusive. Off by default pending field validation.",
        )
    }
    fn get_version(&self) -> u32 {
        2
    }
    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        _packet: usize,
        timestamp: DateTime<FixedOffset>,
    ) -> Option<Event> {
        self.events(&HeuristicInput::InformationElement(ie), timestamp)
            .into_iter()
            .next()
    }
    fn analyze_events(
        &mut self,
        input: &HeuristicInput,
        _: usize,
        timestamp: DateTime<FixedOffset>,
    ) -> Vec<Event> {
        self.events(input, timestamp)
    }
    fn finish(&mut self) -> Vec<Event> {
        self.pending
            .take()
            .map(|_| device_event(None))
            .into_iter()
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::{emm_message, hex, packet_time};
    fn response() -> InformationElement {
        let raw = hex("3355140216325406f1");
        let mut body = vec![raw.len() as u8];
        body.extend(raw);
        emm_message(86, &body)
    }
    #[test]
    fn classify_plain_protected_null_and_cipher_header() {
        let plain = hex("0756093355140216325406f1");
        assert_eq!(sent_as(&plain, DeviceIdentity::Imeisv), Some(SentAs::Plain));
        let mut protected = vec![0x17, 0, 0, 0, 0, 1];
        protected.extend(&plain);
        assert_eq!(
            sent_as(&protected, DeviceIdentity::Imeisv),
            Some(SentAs::IntegrityOnly)
        );
        protected[0] = 0x27;
        assert_eq!(
            sent_as(&protected, DeviceIdentity::Imeisv),
            Some(SentAs::NullCiphered)
        );
        protected[6..].fill(0xa5);
        assert_eq!(
            sent_as(&protected, DeviceIdentity::Imeisv),
            Some(SentAs::CipherHeader)
        );
        assert_eq!(
            device_event(Some(SentAs::CipherHeader)).event_type,
            EventType::Informational
        );
        protected.pop();
        assert_eq!(sent_as(&protected, DeviceIdentity::Imeisv), None);
    }
    #[test]
    fn missing_copy_is_low_at_finish_only_once() {
        let mut a = IdentityDisclosureAnalyzer::default();
        assert!(
            a.analyze_events(
                &HeuristicInput::InformationElement(&response()),
                1,
                packet_time(0)
            )
            .is_empty()
        );
        let events = a.finish();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, EventType::Low);
        assert!(events[0].message.contains("unknown"));
        assert!(a.finish().is_empty());
    }
    #[test]
    fn expiry_does_not_drop_other_events() {
        let mut a = IdentityDisclosureAnalyzer::default();
        let _ = a.analyze_events(
            &HeuristicInput::InformationElement(&response()),
            1,
            packet_time(0),
        );
        let raw = hex("0910101032547698");
        let mut body = vec![raw.len() as u8];
        body.extend(raw);
        let imsi = emm_message(86, &body);
        let events = a.analyze_events(
            &HeuristicInput::InformationElement(&imsi),
            2,
            packet_time(2),
        );
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, EventType::Low);
        assert_eq!(events[1].event_type, EventType::Medium);
    }
}
