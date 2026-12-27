//! Live LTE measurement panel, adapted from sphinxbts/rayhunter_LPP
//! 9d2535c3f8499ef527f64916b2c985a1985baea7 (GPL-3.0).
//! No subscriber identifiers, GPS, raw payload, or notification output.
//! PCI/EARFCN are local radio references, not tower identities.
use chrono::{DateTime, Utc};
use rayhunter::analysis::information_element::{InformationElement, LteInformationElement};
use rayhunter::analysis::measurement::{
    Ml1Measurement, rsrp_in_range, rsrq_in_range, rssi_in_range,
};
use rayhunter::diag::{Message, diaglog::LogBody};
use rayhunter::telcom_parser::lte_rrc::{BCCH_DL_SCH_MessageType, BCCH_DL_SCH_MessageType_c1};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

const MAX_AGE: Duration = Duration::from_secs(30);
const MAX_CHANNELS: usize = 16;
const MAX_HISTORY: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct CellIdentity {
    pub mcc: Option<String>,
    pub mnc: Option<String>,
    pub cell_id: Option<u32>,
    pub tac: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct CellMeasurement {
    pub pci: u16,
    pub earfcn: u32,
    pub band: Option<u16>,
    pub rsrp_dbm: Option<f32>,
    pub rsrq_db: Option<f32>,
    pub rssi_dbm: Option<f32>,
    #[cfg_attr(feature = "apidocs", schema(value_type = String))]
    pub last_seen: DateTime<Utc>,
}

impl CellMeasurement {
    fn new(pci: u16, earfcn: u32, rsrp: f32, rsrq: Option<f32>, rssi: Option<f32>) -> Self {
        Self {
            pci,
            earfcn,
            band: band_for_earfcn(earfcn),
            rsrp_dbm: rsrp_in_range(rsrp).then_some(rsrp),
            rsrq_db: rsrq.filter(|v| rsrq_in_range(*v)),
            rssi_dbm: rssi.filter(|v| rssi_in_range(*v)),
            last_seen: Utc::now(),
        }
    }
    fn key(&self) -> (u32, u16) {
        (self.earfcn, self.pci)
    }
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct ServingCell {
    #[serde(flatten)]
    pub radio: CellMeasurement,
    pub identity: Option<CellIdentity>,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct CellInfo {
    pub status: &'static str,
    pub serving: Option<ServingCell>,
    pub neighbors: Vec<CellMeasurement>,
    pub history: Vec<ServingCell>,
    pub neighbor_reports_observed: bool,
}

#[derive(Default)]
pub struct CellTracker {
    serving: Option<(Instant, ServingCell)>,
    neighbors: BTreeMap<u32, (Instant, Vec<CellMeasurement>)>,
    history: VecDeque<ServingCell>,
    saw_neighbors: bool,
}

pub fn band_for_earfcn(earfcn: u32) -> Option<u16> {
    const RANGES: &[(u32, u32, u16)] = &[
        (0, 599, 1),
        (600, 1199, 2),
        (1200, 1949, 3),
        (1950, 2399, 4),
        (2400, 2649, 5),
        (2750, 3449, 7),
        (3450, 3799, 8),
        (3800, 4149, 9),
        (4150, 4749, 10),
        (5010, 5179, 12),
        (5180, 5279, 13),
        (5280, 5379, 14),
        (5730, 5849, 17),
        (5850, 5999, 18),
        (6000, 6149, 19),
        (6150, 6449, 20),
        (6450, 6599, 21),
        (7500, 7699, 24),
        (7700, 8039, 25),
        (8040, 8689, 26),
        (8690, 9039, 27),
        (9040, 9209, 28),
        (9210, 9659, 29),
        (9770, 9869, 30),
        (9870, 9919, 31),
        (36000, 36199, 33),
        (36200, 36349, 34),
        (36350, 36949, 35),
        (36950, 37549, 36),
        (37550, 37749, 37),
        (37750, 38249, 38),
        (38250, 38649, 39),
        (38650, 39649, 40),
        (39650, 41589, 41),
        (41590, 43589, 42),
        (43590, 45589, 43),
        (45590, 46589, 44),
        (46590, 46789, 45),
        (46790, 54539, 46),
        (55240, 56739, 48),
        (56740, 58239, 49),
        (58240, 59089, 50),
        (59090, 59139, 51),
        (59140, 60139, 52),
        (60140, 60254, 53),
        (65536, 66435, 65),
        (66436, 67335, 66),
        (67336, 67535, 67),
        (67536, 67835, 68),
        (67836, 68335, 69),
        (68336, 68585, 70),
        (68586, 68935, 71),
    ];
    RANGES
        .iter()
        .find(|(lo, hi, _)| earfcn >= *lo && earfcn <= *hi)
        .map(|(_, _, band)| *band)
}

impl CellTracker {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn observe(&mut self, message: &Message) {
        let Message::Log { body, .. } = message else {
            return;
        };
        let now = Instant::now();
        self.expire(now);
        if let Some(measurement) = Ml1Measurement::from_log_body(body) {
            self.measurement(measurement, now);
            return;
        }
        // Only associate an identity with a fresh serving measurement whose
        // *complete* RRC header PCI and EARFCN agree. Never infer a neighbour's
        // ECGI. A missing or mismatched header leaves identity unknown.
        if let LogBody::LteRrcOtaMessage { packet, .. } = body
            && self.serving.as_ref().is_some_and(|(_, s)| {
                s.radio.key() == (packet.get_earfcn(), packet.get_physical_cell_id())
            })
            && let Ok(Some((_, tap))) = rayhunter::gsmtap::parser::parse(message.clone())
            && let Ok(ie) = InformationElement::try_from(&tap)
            && let Some(identity) = identity_from_information_element(&ie)
        {
            if let Some((_, serving)) = &mut self.serving {
                serving.identity = Some(identity);
                if let Some(h) = self.history.back_mut() {
                    *h = serving.clone();
                }
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        if self
            .serving
            .as_ref()
            .is_some_and(|(at, _)| now.duration_since(*at) >= MAX_AGE)
        {
            self.serving = None;
        }
        self.neighbors
            .retain(|_, (at, _)| now.duration_since(*at) < MAX_AGE);
    }

    fn measurement(&mut self, m: Ml1Measurement, now: Instant) {
        match m {
            Ml1Measurement::ServingCell(s) if s.pci <= 503 => {
                let radio =
                    CellMeasurement::new(s.pci, s.earfcn, s.rsrp_dbm, s.rsrq_db, s.rssi_dbm);
                let same = self
                    .serving
                    .as_ref()
                    .is_some_and(|(_, old)| old.radio.key() == radio.key());
                let identity = self
                    .serving
                    .as_ref()
                    .filter(|_| same)
                    .and_then(|(_, old)| old.identity.clone());
                if !same {
                    self.neighbors.clear();
                }
                let serving = ServingCell { radio, identity };
                if !same {
                    if self.history.len() >= MAX_HISTORY {
                        self.history.pop_front();
                    }
                    self.history.push_back(serving.clone());
                } else if let Some(last) = self.history.back_mut() {
                    *last = serving.clone();
                }
                self.serving = Some((now, serving));
            }
            Ml1Measurement::NeighborCells(n) => {
                self.saw_neighbors = true;
                if !self.neighbors.contains_key(&n.earfcn)
                    && self.neighbors.len() >= MAX_CHANNELS
                    && let Some(key) = self
                        .neighbors
                        .iter()
                        .min_by_key(|(_, (t, _))| *t)
                        .map(|(k, _)| *k)
                {
                    self.neighbors.remove(&key);
                }
                let mut cells = BTreeMap::new();
                for c in n.cells.into_iter().take(32).filter(|c| c.pci <= 503) {
                    cells.insert(
                        c.pci,
                        CellMeasurement::new(c.pci, n.earfcn, c.rsrp_dbm, c.rsrq_db, c.rssi_dbm),
                    );
                }
                self.neighbors
                    .insert(n.earfcn, (now, cells.into_values().collect()));
            }
            _ => {}
        }
    }

    pub fn snapshot(&self, recording: bool, measurements_enabled: bool) -> CellInfo {
        self.snapshot_at(recording, measurements_enabled, Instant::now())
    }

    fn snapshot_at(&self, recording: bool, measurements_enabled: bool, now: Instant) -> CellInfo {
        let active = recording && measurements_enabled;
        let serving = self
            .serving
            .as_ref()
            .filter(|(t, _)| active && now.duration_since(*t) < MAX_AGE)
            .map(|(_, s)| s.clone());
        let mut neighbors: Vec<_> = self
            .neighbors
            .values()
            .filter(|(t, _)| active && now.duration_since(*t) < MAX_AGE)
            .flat_map(|(_, cells)| cells.iter())
            .filter(|n| serving.as_ref().is_none_or(|s| s.radio.key() != n.key()))
            .cloned()
            .collect();
        neighbors.sort_by(|a, b| {
            b.rsrp_dbm
                .unwrap_or(f32::NEG_INFINITY)
                .total_cmp(&a.rsrp_dbm.unwrap_or(f32::NEG_INFINITY))
        });
        let status = if !measurements_enabled {
            "profile_disabled"
        } else if !recording {
            "paused"
        } else if serving.is_some() || !neighbors.is_empty() {
            "observed"
        } else if self.serving.is_some() || self.saw_neighbors || !self.history.is_empty() {
            "stale"
        } else {
            "waiting"
        };
        CellInfo {
            status,
            serving,
            neighbors,
            history: if active {
                self.history.iter().cloned().collect()
            } else {
                vec![]
            },
            neighbor_reports_observed: active
                && self
                    .neighbors
                    .values()
                    .any(|(t, _)| now.duration_since(*t) < MAX_AGE),
        }
    }
}

pub fn identity_from_information_element(ie: &InformationElement) -> Option<CellIdentity> {
    let InformationElement::LTE(lte) = ie else {
        return None;
    };
    let LteInformationElement::BcchDlSch(sch) = &**lte else {
        return None;
    };
    let BCCH_DL_SCH_MessageType::C1(c1) = &sch.message else {
        return None;
    };
    let BCCH_DL_SCH_MessageType_c1::SystemInformationBlockType1(sib1) = c1 else {
        return None;
    };

    let info = &sib1.cell_access_related_info;
    // SIB1 packs these as bit vectors of non byte aligned width (28 bits for
    // the cell identity, 16 for the tracking area), so they are folded a bit at
    // a time rather than read as an integer.
    let cell_id = info
        .cell_identity
        .0
        .iter()
        .fold(0u32, |acc, bit| (acc << 1) | (*bit as u32));
    let tac = info
        .tracking_area_code
        .0
        .iter()
        .fold(0u32, |acc, bit| (acc << 1) | (*bit as u32));

    // MCC is always three digits; MNC is two or three, and the length is
    // meaningful, so both are folded into a single number the same way they are
    // written down.
    let plmn = info.plmn_identity_list.0.first().map(|p| &p.plmn_identity);
    let mcc = plmn.and_then(|p| p.mcc.as_ref()).map(|mcc| {
        mcc.0
            .iter()
            .map(|d| char::from_digit(u32::from(d.0), 10).unwrap_or('?'))
            .collect::<String>()
    });
    let mnc = plmn.map(|p| {
        p.mnc
            .0
            .iter()
            .map(|d| char::from_digit(u32::from(d.0), 10).unwrap_or('?'))
            .collect::<String>()
    });

    Some(CellIdentity {
        mcc,
        mnc,
        cell_id: Some(cell_id),
        tac: Some(tac),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rayhunter::analysis::measurement::{Ml1NeighborCell, Ml1NeighborCells, Ml1ServingCell};
    fn serving(pci: u16, earfcn: u32) -> Ml1Measurement {
        Ml1Measurement::ServingCell(Ml1ServingCell::new(pci, earfcn, -95.).with_quality(-12., -75.))
    }
    fn neighbor(earfcn: u32, pci: u16) -> Ml1Measurement {
        Ml1Measurement::NeighborCells(Ml1NeighborCells::new(
            earfcn,
            vec![Ml1NeighborCell::new(pci, -100.)],
        ))
    }
    #[test]
    fn snapshot_expires_and_never_shows_paused_or_disabled_samples() {
        let mut tracker = CellTracker::default();
        let now = Instant::now();
        tracker.measurement(serving(12, 6300), now);
        tracker.measurement(neighbor(6300, 13), now);
        let live = tracker.snapshot_at(true, true, now);
        assert_eq!(live.serving.unwrap().radio.band, Some(20));
        assert_eq!(live.neighbors.len(), 1);
        assert_eq!(
            tracker.snapshot_at(true, true, now + MAX_AGE).status,
            "stale"
        );
        assert!(
            tracker
                .snapshot_at(true, true, now + MAX_AGE)
                .neighbors
                .is_empty()
        );
        assert!(tracker.snapshot_at(false, true, now).serving.is_none());
        assert_eq!(
            tracker.snapshot_at(true, false, now).status,
            "profile_disabled"
        );
    }
    #[test]
    fn per_carrier_replacement_and_handover_clear_old_neighbors() {
        let mut tracker = CellTracker::default();
        let now = Instant::now();
        tracker.measurement(serving(12, 6300), now);
        tracker.measurement(neighbor(6300, 13), now);
        tracker.measurement(neighbor(1200, 13), now);
        assert_eq!(tracker.snapshot_at(true, true, now).neighbors.len(), 2);
        tracker.measurement(
            Ml1Measurement::NeighborCells(Ml1NeighborCells::new(6300, vec![])),
            now,
        );
        assert_eq!(tracker.snapshot_at(true, true, now).neighbors.len(), 1);
        tracker.measurement(serving(13, 1200), now);
        let snapshot = tracker.snapshot_at(true, true, now);
        assert!(snapshot.neighbors.is_empty());
        assert!(snapshot.serving.unwrap().identity.is_none());
        assert_eq!(snapshot.history.len(), 2);
        tracker.reset();
        assert_eq!(tracker.snapshot_at(true, true, now).status, "waiting");
    }
    #[test]
    fn bounded_history_and_invalid_measurements() {
        let mut tracker = CellTracker::default();
        let now = Instant::now();
        for i in 0..100 {
            tracker.measurement(serving(i, 6300), now);
        }
        assert_eq!(tracker.history.len(), MAX_HISTORY);
        for i in 0..100 {
            tracker.measurement(neighbor(1000 + i, 1), now);
        }
        assert_eq!(tracker.neighbors.len(), MAX_CHANNELS);
        let bad = CellMeasurement::new(1, 1, f32::NAN, Some(99.), Some(99.));
        assert_eq!(
            (bad.rsrp_dbm, bad.rsrq_db, bad.rssi_dbm),
            (None, None, None)
        );
    }
}
