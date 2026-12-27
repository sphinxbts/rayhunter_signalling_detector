//! Shared test helpers for analyzer unit tests: synthetic information-element
//! builders and an event-collection helper so each analyzer's tests do not
//! re-roll raw GSMTAP payloads or re-implement the run-and-collect loop.
//! Compiled only under `cfg(test)`; the per-analyzer vector builders grow here
//! as analyzers land.

pub(crate) const REAL_SYSTEM_INFORMATION: &str =
    "00025b30542fdb28c44605a28158000c032073bd156124000c026dd096af81c6892003c00310030000";

use chrono::{DateTime, FixedOffset, TimeDelta};
use deku::DekuReader;

use crate::analysis::analyzer::{Analyzer, Event};
use crate::analysis::information_element::InformationElement;
use crate::diag::diaglog::LogBody;
use crate::gsmtap::{GsmtapHeader, GsmtapMessage, GsmtapType, LteNasSubtype, LteRrcSubtype};

/// An ML1 serving-cell measurement-and-evaluation log body (`0xb17f`): PCI 214,
/// EARFCN 6300, RSRP -101.25 dBm. Shared with the diag `ml1.rs` parser tests.
pub(crate) const ML1_SERVING_V4: &str =
    "040100009C18D60AECC44E00E2244E00FFFCE30FFED80A0047AD56021D310100A2624100";

/// An ML1 neighbor-cells measurements log body (`0xb180`): one cell, PCI 131,
/// EARFCN 6300, RSRP -102.125 dBm.
pub(crate) const ML1_NEIGHBOR_V4: &str =
    "040100009C1847008348E44DDEA44C00CAB4CC32B6D8420300000000FF773301FF77330122020100";

/// Decode a DIAG [`LogBody`] from a hex payload under the given log id. The ML1
/// log variants read a fixed-shape struct and ignore the header-length context.
pub(crate) fn ml1_log_body(id: u16, payload_hex: &str) -> LogBody {
    let (_, mut reader) = crate::test_util::unhexlify(payload_hex);
    LogBody::from_reader_with_ctx(&mut reader, (id, 0u16)).expect("decodes")
}

/// Decode a hex string into bytes, for synthetic PDU test vectors. Operates on
/// ASCII bytes so a stray non-hex or multi-byte character fails with a clear
/// message rather than a UTF-8 boundary panic. Shared by every analyzer's tests.
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len() % 2, 0, "odd-length hex vector: {s:?}");
    (0..bytes.len())
        .step_by(2)
        .map(|i| {
            let hi = (bytes[i] as char).to_digit(16);
            let lo = (bytes[i + 1] as char).to_digit(16);
            match (hi, lo) {
                (Some(hi), Some(lo)) => (hi * 16 + lo) as u8,
                _ => panic!("invalid hex byte at offset {i} in vector {s:?}"),
            }
        })
        .collect()
}

/// A fixed, deterministic base time plus `seconds`, for sequencing packets
/// within a test without depending on the wall clock.
pub(crate) fn packet_time(seconds: i64) -> DateTime<FixedOffset> {
    DateTime::parse_from_rfc3339("2025-01-01T00:00:00+00:00").unwrap() + TimeDelta::seconds(seconds)
}

pub(crate) fn packet_time_ms(ms: i64) -> DateTime<FixedOffset> {
    packet_time(0) + chrono::TimeDelta::milliseconds(ms)
}

/// Build a plain (unciphered) LTE NAS [`InformationElement`] from a raw NAS
/// payload. The first octet carries the security-header-type and protocol
/// discriminator, the second the message type, then the message body. Takes a
/// borrowed slice so call sites avoid `vec![...]`; uplink/downlink direction and
/// security-protected NAS variants are added here when a detector first needs
/// them (the current detectors only need plain downlink NAS).
pub(crate) fn nas_plain(payload: &[u8]) -> InformationElement {
    InformationElement::try_from(&GsmtapMessage {
        header: GsmtapHeader::new(GsmtapType::LteNas(LteNasSubtype::Plain)),
        payload: payload.to_vec(),
    })
    .expect("valid synthetic NAS information element")
}

/// Build a plain (unciphered) EMM message: the plain-NAS EMM header byte
/// (security-header-type 0, protocol discriminator 7), the one-byte EMM message
/// type, then the message `body`. Lets a test construct, e.g., an Attach Reject
/// (`emm_message(68, &[cause])`) without hand-rolling the NAS header each time.
pub(crate) fn emm_message(message_type: u8, body: &[u8]) -> InformationElement {
    let mut payload = vec![0x07, message_type];
    payload.extend_from_slice(body);
    nas_plain(&payload)
}

/// Build an LTE RRC [`InformationElement`] from a raw RRC PDU on the given
/// logical channel, decoded through the same `lte_rrc` path the live pipeline
/// uses (`InformationElement::try_from` a GSMTAP message). This is the seam for
/// testing the RRC analyzers (connection-redirect, SIB, priority downgrade,
/// paging), which upstream ships with no unit tests and therefore no vector
/// pattern (T-OR-112). `payload` is the RRC message octets exactly as they
/// follow the GSMTAP header in a capture.
pub(crate) fn lte_rrc(subtype: LteRrcSubtype, payload: &[u8]) -> InformationElement {
    InformationElement::try_from(&GsmtapMessage {
        header: GsmtapHeader::new(GsmtapType::LteRrc(subtype)),
        payload: payload.to_vec(),
    })
    .expect("valid synthetic RRC information element")
}

/// A system-information block on BCCH-DL-SCH (SIB1 and the SIB container the
/// downgrade/SIB analyzers inspect).
pub(crate) fn bcch_dl_sch(payload: &[u8]) -> InformationElement {
    lte_rrc(LteRrcSubtype::BcchDlSch, payload)
}

/// A dedicated downlink message on DL-DCCH (RRC Connection Release/Reconfig, the
/// channel the connection-redirect and measurement analyzers inspect).
pub(crate) fn dl_dcch(payload: &[u8]) -> InformationElement {
    lte_rrc(LteRrcSubtype::DlDcch, payload)
}

/// Run `analyzer` over a sequence of `(information element, timestamp)` pairs and
/// collect every [`Event`] it emits, each paired with the 0-based index of the
/// element that produced it. Returning the index (rather than a bare
/// `Vec<Event>`) lets a test assert WHICH packet fired, which matters for a
/// stateful multi-packet analyzer that must only fire on a specific element in a
/// sequence. The index is also passed to the analyzer as its `packet_num`.
pub(crate) fn collect_events(
    analyzer: &mut dyn Analyzer,
    elements: &[(InformationElement, DateTime<FixedOffset>)],
) -> Vec<(usize, Event)> {
    elements
        .iter()
        .enumerate()
        .filter_map(|(packet_num, (ie, ts))| {
            analyzer
                .analyze_information_element(ie, packet_num, *ts)
                .map(|event| (packet_num, event))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::analyzer::EventType;
    use crate::analysis::information_element::LteInformationElement;
    use std::borrow::Cow;

    /// A trivial analyzer that emits one `Low` event per information element,
    /// used to exercise [`collect_events`].
    struct EveryElementAnalyzer;

    impl Analyzer for EveryElementAnalyzer {
        fn get_name(&self) -> Cow<'_, str> {
            Cow::Borrowed("every-element (test)")
        }
        fn get_description(&self) -> Cow<'_, str> {
            Cow::Borrowed("emits one event per information element")
        }
        fn analyze_information_element(
            &mut self,
            _ie: &InformationElement,
            _packet_num: usize,
            _timestamp: DateTime<FixedOffset>,
        ) -> Option<Event> {
            Some(Event {
                event_type: EventType::Low,
                message: "tick".to_string(),
            })
        }
        fn get_version(&self) -> u32 {
            0
        }
    }

    // Golden RRC vectors captured from the Orbic RC400L (T-OR-061) and chosen to
    // carry no subscriber or location identifiers, so they are safe to commit to
    // a public repo:
    //   - A BCCH-DL-SCH `SystemInformation` message (carries SIB2+ radio-resource
    //     parameters only; deliberately NOT a SIB1, which holds cellIdentity /
    //     PLMN / TAC = location). Verified identifier-free when selected.
    //   - A DL-DCCH `DLInformationTransfer` (a downlink NAS transport; its only
    //     payload here is a NAS reject cause -- no persistent identity).
    // Real PCCH paging always carries an S-TMSI/M-TMSI, so a paging vector is not
    // committed here; the IMSI-paging analyzer (T-OR-056) builds its own synthetic
    // paging via `lte_rrc(LteRrcSubtype::PCCH, ..)` with a test identity.

    const REAL_DL_INFORMATION_TRANSFER: &str = "0a00183a2040074408";

    fn lte_variant(b: &LteInformationElement) -> &'static str {
        match b {
            LteInformationElement::BcchDlSch(_) => "BcchDlSch",
            LteInformationElement::DlDcch(_) => "DlDcch",
            LteInformationElement::PCCH(_) => "PCCH",
            _ => "other",
        }
    }

    #[test]
    fn bcch_dl_sch_decodes_a_real_system_information() {
        // The builder wraps raw device RRC bytes and decodes them through the
        // live `lte_rrc` path into the BcchDlSch variant -- the seam the SIB and
        // downgrade analyzers need (T-OR-112).
        let ie = bcch_dl_sch(&hex(REAL_SYSTEM_INFORMATION));
        let InformationElement::LTE(lte) = ie else {
            panic!("expected an LTE information element");
        };
        assert_eq!(lte_variant(&lte), "BcchDlSch");
    }

    #[test]
    fn dl_dcch_decodes_a_real_dl_information_transfer() {
        let ie = dl_dcch(&hex(REAL_DL_INFORMATION_TRANSFER));
        let InformationElement::LTE(lte) = ie else {
            panic!("expected an LTE information element");
        };
        assert_eq!(lte_variant(&lte), "DlDcch");
    }

    #[test]
    fn an_rrc_analyzer_consumes_a_real_rrc_vector() {
        // End-to-end proof that the harness lets an RRC analyzer run over a real
        // captured message: IncompleteSibAnalyzer inspects BCCH-DL-SCH. On a plain
        // SystemInformation it simply does not fire -- the point is that the build
        // + decode + analyze path works without hand-encoding UPER.
        use crate::analysis::incomplete_sib::IncompleteSibAnalyzer;
        let ie = bcch_dl_sch(&hex(REAL_SYSTEM_INFORMATION));
        let mut analyzer = IncompleteSibAnalyzer {};
        let events = collect_events(&mut analyzer, &[(ie, packet_time(0))]);
        // Benign system information -> no event; asserting the call returns at all
        // is the harness check (it must decode and be analyzable, not panic).
        assert!(events.len() <= 1);
    }

    #[test]
    fn nas_plain_builds_an_lte_nas_information_element() {
        // A minimal NAS payload parses specifically into an LTE NAS element
        // (not just "some information element").
        let ie = nas_plain(&[0x07, 0x55, 0x01]);
        assert!(
            matches!(&ie, InformationElement::LTE(lte) if matches!(lte.as_ref(), LteInformationElement::NAS(_))),
            "nas_plain must produce an LTE NAS information element"
        );
    }

    // ---- T-OR-110: mobile identities decoded through the live path ----
    //
    // Identity analyzers (T-OR-054) need to tell an IMSI/IMEI from a temporary
    // identity, so the decoded IE must survive the GSMTAP -> InformationElement
    // path for both IE flavours: `ID` (TS 24.008, carried here by an Identity
    // Response) and `EPSID` (TS 24.301, carried by a TAU Request's old GUTI).
    // All identities below are synthetic: test PLMN 001/01, the published example
    // IMEI 490154203237518, and made-up IMEISV/TMSI/GUTI values.

    /// Decode a plain EMM message through `InformationElement::try_from`,
    /// returning the decode error instead of panicking.
    fn decode_emm(message_type: u8, body: &[u8]) -> Result<pycrate_rs::nas::NASMessage, String> {
        let mut payload = vec![0x07, message_type];
        payload.extend_from_slice(body);
        let ie = InformationElement::try_from(&GsmtapMessage {
            header: GsmtapHeader::new(GsmtapType::LteNas(LteNasSubtype::Plain)),
            payload,
        })
        .map_err(|e| format!("{e:?}"))?;
        match ie {
            InformationElement::LTE(lte) => match *lte {
                LteInformationElement::NAS(msg) => Ok(msg),
                _ => Err("not a NAS element".to_owned()),
            },
            _ => Err("not an LTE element".to_owned()),
        }
    }

    /// An Identity Response (0x56) whose mobile identity (`ID`) is `value`.
    fn identity_response_id(
        value: &[u8],
    ) -> Result<(pycrate_rs::nas::mobile_identity::MobileIdentity, String), String> {
        use pycrate_rs::nas::{NASMessage, emm::EMMMessage};
        let mut body = vec![value.len() as u8];
        body.extend_from_slice(value);
        match decode_emm(0x56, &body)? {
            NASMessage::EMMMessage(EMMMessage::EMMIdentityResponse(r)) => {
                let json = serde_json::to_string(&r).map_err(|e| e.to_string())?;
                let out = format!("{json} {r:?}");
                Ok((r.id.inner, out))
            }
            other => Err(format!("not an Identity Response: {other:?}")),
        }
    }

    /// A TAU Request (0x48) whose old GUTI (`EPSID`) is `value`.
    fn tau_request_epsid(
        value: &[u8],
    ) -> Result<(pycrate_rs::nas::mobile_identity::EpsMobileIdentity, String), String> {
        use pycrate_rs::nas::{NASMessage, emm::EMMMessage};
        // 0x61: EPS update type + NAS KSI half-octets, then the LV old GUTI.
        let mut body = vec![0x61, value.len() as u8];
        body.extend_from_slice(value);
        match decode_emm(0x48, &body)? {
            NASMessage::EMMMessage(EMMMessage::EMMTrackingAreaUpdateRequest(r)) => {
                let json = serde_json::to_string(&r).map_err(|e| e.to_string())?;
                let out = format!("{json} {r:?}");
                Ok((r.old_guti.inner, out))
            }
            other => Err(format!("not a TAU Request: {other:?}")),
        }
    }

    /// Everything that reaches logs, reports or JSON for one identity: its own
    /// Debug and Serialize plus those of the whole decoded message.
    fn rendered<T: std::fmt::Debug + serde::Serialize>(id: &T, message: &str) -> String {
        format!("{id:?} {} {message}", serde_json::to_string(id).unwrap())
    }

    fn assert_not_leaked(rendered: &str, forbidden: &[&str]) {
        for f in forbidden {
            assert!(
                !rendered.contains(f),
                "identity value {f:?} leaked: {rendered}"
            );
        }
    }

    #[test]
    fn each_identity_type_decodes_on_both_carriers_without_leaking() {
        use pycrate_rs::nas::mobile_identity::IdentityType as T;
        // (hex value, expected type, expected digits, values that must never render)
        let id_cases: &[(&str, T, Option<&str>, &[&str])] = &[
            (
                "0910101032547698",
                T::Imsi,
                Some("001010123456789"),
                &[
                    "001010123456789",
                    "123456789",
                    "00101",
                    "0910101032547698",
                    "32547698",
                    "[9, 16",
                ],
            ),
            (
                "4a09512430325781",
                T::Imei,
                Some("490154203237518"),
                &["490154203237518", "4a0951", "[74, 9"],
            ),
            (
                "3355140216325406f1",
                T::Imeisv,
                Some("3554120612345601"),
                &["3554120612345601", "12345601", "335514"],
            ),
            (
                "f4deadbeef",
                T::Tmsi,
                None,
                &["deadbeef", "DEADBEEF", "3735928559"],
            ),
        ];
        for (v_hex, ty, digits, forbidden) in id_cases {
            let (id, msg) = identity_response_id(&hex(v_hex)).expect(v_hex);
            assert_eq!(id.identity_type(), *ty, "{v_hex}");
            assert!(id.is_well_formed(), "{v_hex}");
            assert_eq!(id.digit_string().as_deref(), *digits, "{v_hex}");
            let out = rendered(&id, &msg);
            assert_not_leaked(&out, forbidden);
            assert!(out.contains(&format!("{ty:?}")), "type missing: {out}");
        }
        // EPSID: TS 24.301 numbers type 011 as IMEI (TS 24.008 calls it IMEISV).
        let eps_cases: &[(&str, T, Option<&str>, &[&str])] = &[
            (
                "0910101032547698",
                T::Imsi,
                Some("001010123456789"),
                &["001010123456789", "123456789", "00101", "32547698"],
            ),
            (
                "4b09512430325781",
                T::Imei,
                Some("490154203237518"),
                &["490154203237518", "4b0951"],
            ),
            (
                "f600f11080010112345678",
                T::Guti,
                None,
                &["12345678", "305419896"],
            ),
        ];
        for (v_hex, ty, digits, forbidden) in eps_cases {
            let (id, msg) = tau_request_epsid(&hex(v_hex)).expect(v_hex);
            assert_eq!(id.identity_type(), *ty, "{v_hex}");
            assert!(id.is_well_formed(), "{v_hex}");
            assert_eq!(id.digit_string().as_deref(), *digits, "{v_hex}");
            assert_not_leaked(&rendered(&id, &msg), forbidden);
        }
        // the GUTI's network part is exposed (it names the network, not the UE)
        let (guti, _) = tau_request_epsid(&hex("f600f11080010112345678")).unwrap();
        let g = guti.guti().expect("GUTI");
        assert_eq!(
            (g.mcc(), g.mnc(), g.mme_group_id(), g.mme_code()),
            ("001", "01", 0x8001, 0x01)
        );
        assert_eq!(g.m_tmsi(), 0x1234_5678);
    }

    #[test]
    fn malformed_mobile_identities_still_decode_the_message() {
        // Before T-OR-110 these IEs were empty structs that could not fail; the
        // decoder must keep that property so a malformed identity never drops
        // the message (which would blind every analyzer that reads it).
        let malformed: &[&[u8]] = &[
            &[],                 // length 0
            &[0x07],             // reserved type in both tables
            &[0x09, 0x1a],       // IMSI with a non-BCD digit
            &[0x01],             // IMSI, even digit count but no second octet
            &[0x01, 0x10, 0x01], // IMSI, even count with no 1111 filler
            &[0xf6, 0x13, 0x01], // truncated GUTI
            &[0xf4, 0xde, 0xad], // truncated TMSI
        ];
        for v in malformed {
            let (id, _) = identity_response_id(v).unwrap_or_else(|e| panic!("ID {v:02x?}: {e}"));
            let (eps, _) = tau_request_epsid(v).unwrap_or_else(|e| panic!("EPSID {v:02x?}: {e}"));
            assert!(!id.is_well_formed(), "ID {v:02x?} accepted");
            assert!(!eps.is_well_formed(), "EPSID {v:02x?} accepted");
        }
    }

    #[test]
    fn no_mobile_identity_value_panics_or_loses_the_message() {
        // Exhaustive over the identity-type octet and every length up to 12
        // (GUTI is 11), with varying payload bytes: decoding must neither panic
        // nor fail the surrounding message.
        for first in 0..=255u8 {
            for len in 0..=12usize {
                let v: Vec<u8> = (0..len)
                    .map(|i| {
                        if i == 0 {
                            first
                        } else {
                            (i as u8).wrapping_mul(37) ^ first
                        }
                    })
                    .collect();
                identity_response_id(&v).unwrap_or_else(|e| panic!("ID {v:02x?}: {e}"));
                tau_request_epsid(&v).unwrap_or_else(|e| panic!("EPSID {v:02x?}: {e}"));
            }
        }
    }

    #[test]
    fn collect_events_pairs_each_event_with_its_packet_index() {
        let mut analyzer = EveryElementAnalyzer;
        let elements = vec![
            (nas_plain(&[0x07, 0x55, 0x01]), packet_time(0)),
            (nas_plain(&[0x07, 0x55, 0x01]), packet_time(1)),
        ];
        let events = collect_events(&mut analyzer, &elements);
        // One event per element, each tagged with the index that produced it.
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, 0);
        assert_eq!(events[1].0, 1);
        assert!(events.iter().all(|(_, e)| e.event_type == EventType::Low));
    }
}
