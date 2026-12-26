//! Passive classification of SMS delivered in plain LTE NAS transport.
//! See TS 24.301, TS 24.011 and TS 23.040. No SMS bodies or addresses enter events.
use std::borrow::Cow;
use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};

use chrono::{DateTime, FixedOffset, TimeDelta};

use super::analyzer::{Analyzer, Event, EventType};
use super::information_element::InformationElement;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmsKind {
    TypeZero,
    MessageWaiting,
    Flash,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SmsMetadata {
    pub kind: SmsKind,
    // Hash of complete NAS message only for local bounded retransmission dedup.
    fingerprint: u64,
}

impl std::fmt::Debug for SmsMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmsMetadata")
            .field("kind", &self.kind)
            .finish()
    }
}

fn lv<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&n, rest) = data.split_first()?;
    let (value, remainder) = rest.split_at_checked(n as usize)?;
    *data = remainder;
    Some(value)
}

fn classify_deliver(tpdu: &[u8]) -> Option<SmsKind> {
    let first = *tpdu.first()?;
    if first & 0x03 != 0 {
        return None; // SMS-DELIVER only
    }
    let address_digits = *tpdu.get(1)? as usize;
    let toa = *tpdu.get(2)?;
    if address_digits > 20 || toa & 0x80 == 0 {
        return None;
    }
    // Address length is in useful semi-octets, also for alphanumeric addresses.
    let offset = 3 + address_digits.div_ceil(2);
    let pid = *tpdu.get(offset)?;
    let dcs = *tpdu.get(offset + 1)?;
    let timestamp = tpdu.get(offset + 2..offset + 9)?;
    if timestamp.iter().any(|b| b & 0x0f > 9 || (b >> 4) > 9) {
        return None;
    }
    let udl = *tpdu.get(offset + 9)? as usize;
    let user_data = tpdu.get(offset + 10..)?;
    let octets = match dcs {
        0x00..=0x3f if dcs & 0x20 == 0 => match (dcs >> 2) & 3 {
            0 => (udl * 7).div_ceil(8),
            1 | 2 => udl,
            _ => return None,
        },
        0xc0..=0xdf => (udl * 7).div_ceil(8),
        0xe0..=0xef => udl,
        0xf0..=0xf7 if dcs & 4 == 0 => (udl * 7).div_ceil(8),
        0xf4..=0xf7 => udl,
        _ => return None,
    };
    if octets != user_data.len() || octets > 140 {
        return None;
    }
    if first & 0x40 != 0 && (user_data.is_empty() || usize::from(user_data[0]) + 1 > octets) {
        return None;
    }
    if pid == 0x40 {
        Some(SmsKind::TypeZero)
    } else if (0xc0..=0xef).contains(&dcs) {
        Some(SmsKind::MessageWaiting)
    } else if (dcs < 0x40 && dcs & 0x13 == 0x10) || (0xf0..=0xf7).contains(&dcs) && dcs & 3 == 0 {
        Some(SmsKind::Flash)
    } else {
        Some(SmsKind::Other)
    }
}

/// Caller must have independently established downlink direction.
/// Conservative exact-length checks: unsupported or truncated containers give no event.
pub fn decode_dl_nas(nas: &[u8]) -> Option<SmsMetadata> {
    let mut outer = nas.strip_prefix(&[0x07, 0x62])?;
    let cp = lv(&mut outer)?;
    if !outer.is_empty() || cp.first()? & 0xf != 9 || *cp.get(1)? != 1 {
        return None;
    }
    let mut cp_rest = cp.get(2..)?;
    let rp = lv(&mut cp_rest)?;
    if !cp_rest.is_empty() || *rp.first()? != 1 {
        return None;
    }
    let mut rp_rest = rp.get(2..)?;
    lv(&mut rp_rest)?; // originating address, discarded
    lv(&mut rp_rest)?; // destination address, discarded
    let tpdu = lv(&mut rp_rest)?;
    if !rp_rest.is_empty() {
        return None;
    }
    let kind = classify_deliver(tpdu)?;
    let mut hash = DefaultHasher::new();
    nas.hash(&mut hash);
    Some(SmsMetadata {
        kind,
        fingerprint: hash.finish(),
    })
}

#[derive(Default)]
pub struct SilentSmsAnalyzer {
    seen: VecDeque<(u64, DateTime<FixedOffset>)>,
}

impl Analyzer for SilentSmsAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        "Silent Type 0 SMS".into()
    }
    fn get_description(&self) -> Cow<'_, str> {
        "Experimental LTE NAS SMS observation. A Type 0 message may be legitimate; does not identify SS7 origin or intent.".into()
    }
    fn get_version(&self) -> u32 {
        1
    }

    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        _packet_num: usize,
        timestamp: DateTime<FixedOffset>,
    ) -> Option<Event> {
        let InformationElement::Sms(sms) = ie else {
            return None;
        };
        if sms.kind != SmsKind::TypeZero {
            return None;
        }
        if self.seen.back().is_some_and(|(_, t)| timestamp < *t) {
            self.seen.clear();
        }
        self.seen
            .retain(|(_, t)| timestamp - *t <= TimeDelta::seconds(30));
        if self.seen.iter().any(|(f, _)| *f == sms.fingerprint) {
            return None;
        }
        if self.seen.len() >= 128 {
            self.seen.pop_front();
        }
        self.seen.push_back((sms.fingerprint, timestamp));
        Some(Event {
            event_type: EventType::Low,
            message: "Type 0 SMS observed in downlink LTE NAS (intent unknown)".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gsmtap::{GsmtapHeader, GsmtapMessage, GsmtapType, LteNasSubtype};

    // Synthetic, no real addresses or message body.
    fn fixture(pid: u8, dcs: u8, reference: u8) -> Vec<u8> {
        let mut rp = vec![1, reference, 0, 0];
        let tpdu = [0, 0, 0x81, pid, dcs, 0x62, 0x21, 0x62, 0, 0, 0, 0, 0];
        rp.push(tpdu.len() as u8);
        rp.extend(tpdu);
        let mut cp = vec![9, 1, rp.len() as u8];
        cp.extend(rp);
        let mut nas = vec![7, 0x62, cp.len() as u8];
        nas.extend(cp);
        nas
    }
    #[test]
    fn classification_and_truncation() {
        for (pid, dcs, expected) in [
            (0x40, 0, SmsKind::TypeZero),
            (0, 0, SmsKind::Other),
            (0, 0xc0, SmsKind::MessageWaiting),
            (0, 0x10, SmsKind::Flash),
        ] {
            let f = fixture(pid, dcs, 1);
            assert_eq!(decode_dl_nas(&f).unwrap().kind, expected);
            for n in 0..f.len() {
                assert!(decode_dl_nas(&f[..n]).is_none());
            }
        }
        let mut bad = fixture(0x40, 0, 1);
        bad[1] = 0x63;
        assert!(decode_dl_nas(&bad).is_none());
    }
    #[test]
    fn production_ie_direction_and_dedup() {
        let mut msg = GsmtapMessage {
            header: GsmtapHeader::new(GsmtapType::LteNas(LteNasSubtype::Plain)),
            payload: fixture(0x40, 0, 1),
        };
        let t = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap();
        let mut a = SilentSmsAnalyzer::default();
        let ie = InformationElement::try_from(&msg).unwrap();
        assert!(a.analyze_information_element(&ie, 1, t).is_some());
        assert!(a.analyze_information_element(&ie, 2, t).is_none());
        msg.payload = fixture(0x40, 0, 2);
        let ie = InformationElement::try_from(&msg).unwrap();
        assert!(a.analyze_information_element(&ie, 3, t).is_some());
        msg.header.uplink = true;
        assert!(!matches!(
            InformationElement::try_from(&msg),
            Ok(InformationElement::Sms(_))
        ));
    }
}
