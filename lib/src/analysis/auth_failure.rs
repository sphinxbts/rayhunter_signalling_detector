//! T-OR-109: bounded authentication retry context. A response alone does not
//! prove authentication success. A new challenge/response followed by NAS
//! Security Mode Complete or Attach Accept is evidence of recovery, not
//! cryptographic verification by Rayhunter.
use super::analyzer::{Analyzer, Event, EventType, HeuristicInput, RadioContext};
use super::information_element::{InformationElement, LteInformationElement};
use chrono::{DateTime, FixedOffset, TimeDelta};
use pycrate_rs::nas::generated::emm::emm_authentication_failure::EMMCauseEMMCause as Cause;
use pycrate_rs::nas::{NASMessage, emm::EMMMessage};
use std::{borrow::Cow, collections::BTreeMap};

type Ts = DateTime<FixedOffset>;
#[derive(Default)]
pub struct AuthFailureAnalyzer {
    synch: Option<Ts>,
    challenge: bool,
    response: bool,
    security_command: bool,
    recovered: bool,
    last: BTreeMap<u8, Ts>,
    last_ts: Option<Ts>,
    cell: Option<(u32, u16)>,
}
fn warning(code: u8, severity: EventType, reason: &str) -> Event {
    Event {
        event_type: severity,
        message: match code {
            20 => format!("Authentication Failure #20 (MAC failure); {reason}"),
            21 => format!("Authentication Failure #21 (synch failure); {reason}"),
            26 => format!(
                "Authentication Failure #26 (non-EPS authentication unacceptable); {reason}"
            ),
            _ => format!("Authentication Reject received; {reason}"),
        },
    }
}
impl AuthFailureAnalyzer {
    fn clear_session(&mut self) {
        self.synch = None;
        self.challenge = false;
        self.response = false;
        self.security_command = false;
        self.recovered = false;
    }
    fn tick(&mut self, ts: Ts) -> Vec<Event> {
        if self
            .last_ts
            .is_some_and(|last| ts < last || ts - last > TimeDelta::seconds(30))
        {
            self.reset_context();
        }
        self.last_ts = Some(ts);
        if self
            .synch
            .is_some_and(|start| ts - start >= TimeDelta::seconds(5))
        {
            self.synch = None;
            self.challenge = false;
            self.response = false;
            self.security_command = false;
            self.recovered = false;
            self.last.insert(21, ts);
            return vec![warning(
                21,
                EventType::Low,
                "no complete recovery sequence observed within 5 seconds; cause inconclusive",
            )];
        }
        vec![]
    }
    fn event_once(&mut self, code: u8, ts: Ts, severity: EventType, reason: &str) -> Option<Event> {
        if self
            .last
            .get(&code)
            .is_some_and(|t| ts >= *t && ts - *t < TimeDelta::seconds(15))
        {
            return None;
        }
        self.last.insert(code, ts);
        Some(warning(code, severity, reason))
    }
    fn step(&mut self, input: &HeuristicInput, ts: Ts) -> Vec<Event> {
        let mut out = self.tick(ts);
        let HeuristicInput::InformationElement(ie) = input else {
            return out;
        };
        let InformationElement::LTE(lte) = ie else {
            if matches!(
                ie,
                InformationElement::GSM
                    | InformationElement::GsmSignalling(_)
                    | InformationElement::UMTS
                    | InformationElement::FiveG
            ) {
                self.reset_context();
            }
            return out;
        };
        if let LteInformationElement::DlDcch(msg) = lte.as_ref()
            && matches!(
                &msg.message,
                telcom_parser::lte_rrc::DL_DCCH_MessageType::C1(
                    telcom_parser::lte_rrc::DL_DCCH_MessageType_c1::RrcConnectionRelease(_)
                )
            )
        {
            self.clear_session();
            return out;
        }
        let LteInformationElement::NAS(NASMessage::EMMMessage(emm)) = lte.as_ref() else {
            return out;
        };
        match emm {
            EMMMessage::EMMAttachRequest(_) => {
                self.synch = None;
                self.challenge = false;
                self.response = false;
                self.security_command = false;
                self.recovered = false;
            }
            EMMMessage::EMMAuthenticationRequest(_) => {
                self.challenge = true;
                self.response = false;
                self.security_command = false;
                self.recovered = false;
            }
            EMMMessage::EMMAuthenticationResponse(_) if self.challenge => self.response = true,
            EMMMessage::EMMSecurityModeCommand(_) if self.challenge && self.response => {
                self.security_command = true
            }
            EMMMessage::EMMSecurityModeComplete(_) if self.security_command => {
                self.synch = None;
                self.recovered = true;
                self.challenge = false;
                self.response = false;
                self.security_command = false;
            }
            EMMMessage::EMMAttachAccept(_) if self.challenge && self.response => {
                self.synch = None;
                self.recovered = true;
                self.challenge = false;
                self.response = false;
                self.security_command = false;
            }
            EMMMessage::EMMAuthenticationFailure(f) => {
                let new_challenge = self.challenge;
                self.challenge = false;
                self.response = false;
                self.security_command = false;
                self.recovered = false;
                let code = match f.emm_cause.inner {
                    Cause::MACFailure => 20,
                    Cause::SynchFailure => 21,
                    Cause::NonEPSAuthenticationUnacceptable => 26,
                    _ => return out,
                };
                if code == 21 {
                    if self.synch.is_some() && new_challenge {
                        self.synch = None;
                        out.extend(self.event_once(21,ts,EventType::Medium,"repeated synchronization failure without observed recovery; may be a genuine SIM/network issue"));
                    } else if self.synch.is_none()
                        && !self
                            .last
                            .get(&21)
                            .is_some_and(|t| ts >= *t && ts - *t < TimeDelta::seconds(15))
                    {
                        self.synch = Some(ts);
                    }
                } else {
                    self.synch = None;
                    out.extend(self.event_once(
                        code,
                        ts,
                        if code == 20 {
                            EventType::High
                        } else {
                            EventType::Medium
                        },
                        "plausible authentication anomaly; SIM/network failures are possible",
                    ));
                }
            }
            EMMMessage::EMMAuthenticationReject(_) => {
                let reason = if self.synch.take().is_some() {
                    "explicit reject after synchronization failure"
                } else if self.recovered {
                    "after observed recovery; security context may have changed"
                } else {
                    "before observed authentication success; provisioning/roaming can explain this"
                };
                let severity = if self.recovered {
                    EventType::Informational
                } else {
                    EventType::High
                };
                out.extend(self.event_once(84, ts, severity, reason));
                self.challenge = false;
                self.response = false;
                self.security_command = false;
                self.recovered = false;
            }
            _ => {}
        }
        out
    }
}
impl Analyzer for AuthFailureAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::Borrowed("Authentication failure or reject")
    }
    fn get_description(&self) -> Cow<'_, str> {
        Cow::Borrowed(
            "Classifies EPS authentication failures/rejects, suppresses synchronization failures followed by an observed challenge-response and security completion or attach accept, deduplicates retries, and treats missing context as inconclusive. Off by default.",
        )
    }
    fn get_version(&self) -> u32 {
        2
    }
    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        _: usize,
        ts: Ts,
    ) -> Option<Event> {
        self.step(&HeuristicInput::InformationElement(ie), ts)
            .into_iter()
            .next()
    }
    fn analyze_events(&mut self, input: &HeuristicInput, _: usize, ts: Ts) -> Vec<Event> {
        self.step(input, ts)
    }
    fn report_skipped_packet(&mut self, ts: Ts) -> Option<Event> {
        self.tick(ts).into_iter().next()
    }
    fn reset_context(&mut self) {
        self.synch = None;
        self.challenge = false;
        self.response = false;
        self.security_command = false;
        self.recovered = false;
        self.last.clear();
        self.last_ts = None;
        self.cell = None;
    }
    fn observe_radio_context(&mut self, context: RadioContext) {
        let key = (context.earfcn, context.pci);
        if self.cell.is_some_and(|c| c != key) {
            self.reset_context();
        }
        self.cell = Some(key);
    }
    fn finish(&mut self) -> Vec<Event> {
        self.synch
            .take()
            .map(|_| {
                warning(
                    21,
                    EventType::Informational,
                    "recording ended before recovery could be established",
                )
            })
            .into_iter()
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::{emm_message, packet_time};
    fn input(a: &mut AuthFailureAnalyzer, kind: u8, body: &[u8], t: i64) -> Vec<Event> {
        a.step(
            &HeuristicInput::InformationElement(&emm_message(kind, body)),
            packet_time(t),
        )
    }
    #[test]
    fn direct_failure_and_storm_deduplicated() {
        let mut a = AuthFailureAnalyzer::default();
        assert_eq!(input(&mut a, 92, &[20], 0)[0].event_type, EventType::High);
        assert!(input(&mut a, 92, &[20], 1).is_empty());
        assert_eq!(input(&mut a, 92, &[26], 2)[0].event_type, EventType::Medium);
    }
    #[test]
    fn timeout_and_truncation_differ() {
        let mut a = AuthFailureAnalyzer::default();
        assert!(input(&mut a, 92, &[21], 0).is_empty());
        assert!(a.tick(packet_time(4)).is_empty());
        assert_eq!(a.tick(packet_time(5))[0].event_type, EventType::Low);
        let mut a = AuthFailureAnalyzer::default();
        input(&mut a, 92, &[21], 0);
        assert_eq!(a.finish()[0].event_type, EventType::Informational);
    }
    #[test]
    fn repeated_resync_and_explicit_reject() {
        let mut a = AuthFailureAnalyzer::default();
        input(&mut a, 92, &[21], 0);
        assert!(input(&mut a, 92, &[21], 1).is_empty()); // retransmission without challenge
        let mut request = vec![1];
        request.extend([0x11; 16]);
        request.push(16);
        request.extend([0x22; 16]);
        input(&mut a, 82, &request, 2);
        assert_eq!(input(&mut a, 92, &[21], 3)[0].event_type, EventType::Medium);
        assert!(input(&mut a, 92, &[21], 4).is_empty());
        let mut a = AuthFailureAnalyzer::default();
        input(&mut a, 92, &[21], 0);
        assert_eq!(input(&mut a, 84, &[], 1)[0].event_type, EventType::High);
    }
    #[test]
    fn auts_tlv_and_unrelated_messages_are_safe() {
        let mut a = AuthFailureAnalyzer::default();
        let mut body = vec![21, 0x30, 14];
        body.extend([0xab; 14]);
        assert!(input(&mut a, 92, &body, 0).is_empty());
        assert!(input(&mut a, 85, &[1], 1).is_empty());
        assert!(input(&mut a, 92, &[22], 2).is_empty());
        assert_eq!(a.tick(packet_time(5))[0].event_type, EventType::Low);
        assert!(
            a.step(
                &HeuristicInput::InformationElement(&InformationElement::GSM),
                packet_time(6)
            )
            .is_empty()
        );
    }
    #[test]
    fn reset_discards_unresolved_resync_and_response_alone_does_not_suppress() {
        let mut a = AuthFailureAnalyzer::default();
        input(&mut a, 92, &[21], 0);
        input(&mut a, 83, &[4, 1, 2, 3, 4], 1);
        assert!(a.synch.is_some());
        a.reset_context();
        assert!(a.finish().is_empty());
        input(&mut a, 92, &[21], 2);
        assert_eq!(a.tick(packet_time(7))[0].event_type, EventType::Low);
    }
    #[test]
    fn recovery_requires_more_than_response() {
        let mut a = AuthFailureAnalyzer::default();
        input(&mut a, 92, &[21], 0);
        // Real parser vector construction for the state transitions: a valid
        // request is 1-byte KSI + RAND (16) + AUTN length (16) + AUTN (16).
        let mut request = vec![1];
        request.extend([0x11; 16]);
        request.push(16);
        request.extend([0x22; 16]);
        input(&mut a, 82, &request, 1);
        input(&mut a, 83, &[4, 1, 2, 3, 4], 2);
        assert!(a.synch.is_some());
        // A matching security command is required before Security Mode Complete.
        assert!(input(&mut a, 93, &[0x33, 0, 2, 0xf0, 0x70, 0xc1], 3).is_empty());
        assert!(a.security_command);
        assert!(input(&mut a, 94, &[], 3).is_empty());
        assert!(a.synch.is_none());
        assert!(a.tick(packet_time(8)).is_empty());
        assert_eq!(
            input(&mut a, 84, &[], 9)[0].event_type,
            EventType::Informational
        );
    }
}
