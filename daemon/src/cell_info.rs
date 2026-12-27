//! Live LTE measurement panel, adapted from sphinxbts/rayhunter_LPP
//! 9d2535c3f8499ef527f64916b2c985a1985baea7 (GPL-3.0).
//! No subscriber identifiers, GPS, raw payload, or notification output.
//! PCI/EARFCN are local radio references, not tower identities.
use chrono::{DateTime, Utc};
use rayhunter::analysis::information_element::{InformationElement, LteInformationElement};
use rayhunter::analysis::measurement::{
    Ml1Measurement, rsrp_in_range, rsrq_in_range, rssi_in_range,
};
use rayhunter::analysis::security_observation::{NasSecurityEvent, nas_security_event};
use rayhunter::diag::{Message, diaglog::LogBody};
use rayhunter::telcom_parser::lte_rrc::{
    self as rrc, BCCH_DL_SCH_MessageType, BCCH_DL_SCH_MessageType_c1,
};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

const MAX_AGE: Duration = Duration::from_secs(30);
const SECURITY_MAX_AGE: Duration = Duration::from_secs(300);
const RRC_CONTEXT_MAX_AGE: Duration = Duration::from_secs(120);
const SECURITY_RESPONSE_WINDOW: Duration = Duration::from_secs(10);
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
    pub source: &'static str,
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
            source: "idle_ml1",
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
    pub connected_report: bool,
    pub unmapped_neighbors: bool,
    pub security: CellSecurity,
}

/// A requested algorithm pair, never a claim about active encryption.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct SecuritySelection {
    pub ciphering: Option<u8>,
    pub integrity: Option<u8>,
    #[cfg_attr(feature = "apidocs", schema(value_type = String))]
    pub observed_at: DateTime<Utc>,
    pub response: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct RrcSecuritySelection {
    pub selection: SecuritySelection,
    pub earfcn: u32,
    pub pci: u16,
    pub matches_serving: bool,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct CellSecurity {
    pub rrc: Option<RrcSecuritySelection>,
    pub nas: Option<SecuritySelection>,
    pub rrc_status: &'static str,
    pub nas_status: &'static str,
}

struct TimedSecuritySelection {
    at: Instant,
    selection: SecuritySelection,
}

impl TimedSecuritySelection {
    fn new(ciphering: Option<u8>, integrity: Option<u8>, now: Instant) -> Self {
        Self {
            at: now,
            selection: SecuritySelection {
                ciphering,
                integrity,
                observed_at: Utc::now(),
                response: "not_observed",
            },
        }
    }

    fn observe_response(&mut self, response: &'static str, now: Instant) {
        if self.selection.response == "not_observed"
            && now.duration_since(self.at) <= SECURITY_RESPONSE_WINDOW
        {
            self.selection.response = response;
        }
    }
}

struct RrcSecuritySample {
    key: (u32, u16),
    transaction: u8,
    timed: TimedSecuritySelection,
}

#[derive(Default)]
pub struct CellTracker {
    serving: Option<(Instant, ServingCell)>,
    neighbors: BTreeMap<u32, (Instant, Vec<CellMeasurement>)>,
    history: VecDeque<ServingCell>,
    saw_neighbors: bool,
    connected: bool,
    rrc_cell: Option<(u32, u16)>,
    objects: BTreeMap<u8, u32>,
    meas_ids: BTreeMap<u8, (u8, u8)>,
    unmapped_neighbors: bool,
    pending_config: Option<(u8, Instant)>,
    config_ready: bool,
    last_rrc: Option<Instant>,
    rrc_security: Option<RrcSecuritySample>,
    nas_security: Option<TimedSecuritySelection>,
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
    pub fn invalidate_after_gap(&mut self) {
        self.clear_connected();
        self.nas_security = None;
        self.serving = None;
        self.neighbors.clear();
    }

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
        // Only plain EMM DIAG logs; never attempt to parse protected NAS as plaintext.
        if let LogBody::Nas4GMessage { log_type, .. } = body
            && matches!(*log_type, 0xb0ec | 0xb0ed)
        {
            if let Ok(Some((_, tap))) = rayhunter::gsmtap::parser::parse(message.clone())
                && let Ok(ie) = InformationElement::try_from(&tap)
            {
                if let Some(event) = nas_security_event(&ie, tap.header.uplink) {
                    self.observe_nas_event(event, now);
                }
            } else {
                // A missing decoded EMM message may have changed the context.
                self.nas_security = None;
            }
        }
        if let LogBody::LteRrcOtaMessage { packet, .. } = body {
            let Ok(Some((_, tap))) = rayhunter::gsmtap::parser::parse(message.clone()) else {
                self.clear_connected();
                return;
            };
            let key = (packet.get_earfcn(), packet.get_physical_cell_id());
            if let Ok(ie) = InformationElement::try_from(&tap) {
                self.observe_rrc(&ie, key, now);
                if self
                    .serving
                    .as_ref()
                    .is_some_and(|(_, s)| s.radio.key() == key)
                    && let Some(identity) = identity_from_information_element(&ie)
                    && let Some((_, serving)) = &mut self.serving
                {
                    serving.identity = Some(identity);
                    if let Some(h) = self.history.back_mut() {
                        *h = serving.clone();
                    }
                }
            } else {
                // An undecodable RRC message might have changed the MeasId map.
                self.clear_connected();
            }
        }
    }

    fn clear_connected(&mut self) {
        self.objects.clear();
        self.meas_ids.clear();
        self.rrc_cell = None;
        self.unmapped_neighbors = false;
        self.pending_config = None;
        self.config_ready = false;
        self.last_rrc = None;
        self.rrc_security = None;
        if self.connected {
            self.serving = None;
            self.neighbors.clear();
            self.connected = false;
        }
    }

    fn observe_nas_event(&mut self, event: NasSecurityEvent, now: Instant) {
        match event {
            NasSecurityEvent::Requested {
                ciphering,
                integrity,
            } => {
                self.nas_security = Some(TimedSecuritySelection::new(ciphering, integrity, now));
            }
            NasSecurityEvent::Complete | NasSecurityEvent::Reject => {
                if let Some(sample) = &mut self.nas_security {
                    let response = if event == NasSecurityEvent::Complete {
                        "completion_observed"
                    } else {
                        "failure_observed"
                    };
                    sample.observe_response(response, now);
                }
            }
            NasSecurityEvent::Invalidate => self.nas_security = None,
        }
    }

    fn observe_rrc_response(
        &mut self,
        key: (u32, u16),
        transaction: u8,
        response: &'static str,
        now: Instant,
    ) {
        if let Some(sample) = &mut self.rrc_security
            && sample.key == key
            && sample.transaction == transaction
        {
            sample.timed.observe_response(response, now);
        }
    }

    fn security_snapshot(
        &self,
        recording: bool,
        serving: Option<&ServingCell>,
        now: Instant,
    ) -> CellSecurity {
        let mut security = CellSecurity {
            rrc: None,
            nas: None,
            rrc_status: if recording { "unknown" } else { "paused" },
            nas_status: if recording { "unknown" } else { "paused" },
        };
        if !recording {
            return security;
        }
        if let Some(sample) = &self.rrc_security {
            if now.duration_since(sample.timed.at) >= SECURITY_MAX_AGE
                || self
                    .last_rrc
                    .is_none_or(|at| now.duration_since(at) >= RRC_CONTEXT_MAX_AGE)
            {
                security.rrc_status = "stale";
            } else if serving.is_some_and(|s| s.radio.key() != sample.key) {
                security.rrc_status = "unmatched";
            } else {
                security.rrc_status = "observed";
                security.rrc = Some(RrcSecuritySelection {
                    selection: sample.timed.selection.clone(),
                    earfcn: sample.key.0,
                    pci: sample.key.1,
                    matches_serving: serving.is_some(),
                });
            }
        }
        if let Some(sample) = &self.nas_security {
            if now.duration_since(sample.at) >= SECURITY_MAX_AGE {
                security.nas_status = "stale";
            } else {
                security.nas_status = "observed";
                security.nas = Some(sample.selection.clone());
            }
        }
        security
    }

    fn apply_meas_config(&mut self, config: &rrc::MeasConfig) {
        if let Some(list) = &config.meas_object_to_remove_list {
            for id in &list.0 {
                self.objects.remove(&id.0);
                self.meas_ids.retain(|_, (object, _)| *object != id.0);
            }
        }
        if let Some(list) = &config.report_config_to_remove_list {
            for id in &list.0 {
                self.meas_ids.retain(|_, (_, report)| *report != id.0);
            }
        }
        if let Some(list) = &config.meas_id_to_remove_list {
            for id in &list.0 {
                self.meas_ids.remove(&id.0);
            }
        }
        if let Some(list) = &config.meas_object_to_add_mod_list {
            for object in &list.0 {
                // Objects on other RATs and extended EARFCN are not treated as LTE.
                self.objects.remove(&object.meas_object_id.0);
                if let rrc::MeasObjectToAddModMeasObject::MeasObjectEUTRA(eutra) =
                    &object.meas_object
                    && eutra.carrier_freq.0 != u16::MAX
                {
                    self.objects
                        .insert(object.meas_object_id.0, u32::from(eutra.carrier_freq.0));
                }
            }
        }
        if let Some(list) = &config.meas_id_to_add_mod_list {
            for id in &list.0 {
                self.meas_ids
                    .insert(id.meas_id.0, (id.meas_object_id.0, id.report_config_id.0));
            }
        }
        // Configuration can replace carriers; don't retain previous neighbours.
        self.neighbors.clear();
        self.unmapped_neighbors = false;
    }

    fn observe_rrc(&mut self, ie: &InformationElement, key: (u32, u16), now: Instant) {
        let InformationElement::LTE(lte) = ie else {
            return;
        };
        if self
            .last_rrc
            .is_some_and(|at| now.duration_since(at) >= RRC_CONTEXT_MAX_AGE)
        {
            self.clear_connected();
        }
        if key.1 > 503 || key.0 > 262143 {
            self.clear_connected();
            return;
        }
        match lte.as_ref() {
            LteInformationElement::DlCcch(_) | LteInformationElement::UlCcch(_) => {
                self.clear_connected();
            }
            LteInformationElement::DlDcch(msg) => {
                if self.rrc_cell.is_some_and(|old| old != key) {
                    self.clear_connected();
                }
                self.rrc_cell = Some(key);
                self.last_rrc = Some(now);
                let rrc::DL_DCCH_MessageType::C1(c1) = &msg.message else {
                    return;
                };
                match c1 {
                    rrc::DL_DCCH_MessageType_c1::SecurityModeCommand(command) => {
                        self.rrc_security = None;
                        if let rrc::SecurityModeCommandCriticalExtensions::C1(
                            rrc::SecurityModeCommandCriticalExtensions_c1::SecurityModeCommand_r8(
                                ies,
                            ),
                        ) = &command.critical_extensions
                        {
                            let algo = &ies.security_config_smc.security_algorithm_config;
                            self.rrc_security = Some(RrcSecuritySample {
                                key,
                                transaction: command.rrc_transaction_identifier.0,
                                timed: TimedSecuritySelection::new(
                                    Some(algo.ciphering_algorithm.0),
                                    Some(algo.integrity_prot_algorithm.0),
                                    now,
                                ),
                            });
                        }
                    }
                    rrc::DL_DCCH_MessageType_c1::RrcConnectionRelease(_) => self.clear_connected(),
                    rrc::DL_DCCH_MessageType_c1::RrcConnectionReconfiguration(reconfig) => {
                        if let rrc::RRCConnectionReconfigurationCriticalExtensions::C1(
                            rrc::RRCConnectionReconfigurationCriticalExtensions_c1::RrcConnectionReconfiguration_r8(ies)
                        ) = &reconfig.critical_extensions {
                            if ies.security_config_ho.is_some() {
                                self.rrc_security = None;
                            }
                            if ies.mobility_control_info.is_some() || ies.non_critical_extension.is_some() {
                                // Handover / extension semantics are not fully mapped.
                                self.clear_connected();
                                self.rrc_cell = Some(key);
                                if ies.non_critical_extension.is_some() { return; }
                            }
                            if let Some(config) = &ies.meas_config { self.apply_meas_config(config); }
                        } else { self.clear_connected(); }
                    }
                    _ => {}
                }
            }
            LteInformationElement::UlDcch(msg) => {
                if self.rrc_cell.is_some_and(|old| old != key) {
                    self.clear_connected();
                }
                self.rrc_cell = Some(key);
                self.last_rrc = Some(now);
                if let rrc::UL_DCCH_MessageType::C1(c1) = &msg.message {
                    match c1 {
                        rrc::UL_DCCH_MessageType_c1::SecurityModeComplete(complete)
                            if matches!(
                                &complete.critical_extensions,
                                rrc::SecurityModeCompleteCriticalExtensions::SecurityModeComplete_r8(_)
                            ) =>
                        {
                            self.observe_rrc_response(
                                key,
                                complete.rrc_transaction_identifier.0,
                                "completion_observed",
                                now,
                            );
                        }
                        rrc::UL_DCCH_MessageType_c1::SecurityModeFailure(failure)
                            if matches!(
                                &failure.critical_extensions,
                                rrc::SecurityModeFailureCriticalExtensions::SecurityModeFailure_r8(_)
                            ) =>
                        {
                            self.observe_rrc_response(
                                key,
                                failure.rrc_transaction_identifier.0,
                                "failure_observed",
                                now,
                            );
                        }
                        _ => {}
                    }
                }
                if let rrc::UL_DCCH_MessageType::C1(rrc::UL_DCCH_MessageType_c1::RrcConnectionReconfigurationComplete(complete)) = &msg.message
                    && let Some((id, at)) = self.pending_config
                    && id == complete.rrc_transaction_identifier.0
                    && now.duration_since(at) <= Duration::from_secs(10)
                    && matches!(&complete.critical_extensions, rrc::RRCConnectionReconfigurationCompleteCriticalExtensions::RrcConnectionReconfigurationComplete_r8(_)) {
                    self.config_ready = true;
                    self.pending_config = None;
                }
                if let rrc::UL_DCCH_MessageType::C1(rrc::UL_DCCH_MessageType_c1::MeasurementReport(
                    report,
                )) = &msg.message
                    && let rrc::MeasurementReportCriticalExtensions::C1(
                        rrc::MeasurementReportCriticalExtensions_c1::MeasurementReport_r8(ies),
                    ) = &report.critical_extensions
                {
                    self.connected_measurement(
                        &ies.meas_results,
                        key,
                        now,
                        ies.non_critical_extension.is_none(),
                    );
                }
            }
            _ => {}
        }
    }

    fn connected_measurement(
        &mut self,
        results: &rrc::MeasResults,
        key: (u32, u16),
        now: Instant,
        base_only: bool,
    ) {
        if !self.connected {
            self.neighbors.clear();
        }
        self.connected = true;
        let radio = rrc_radio(
            key.1,
            key.0,
            Some(results.meas_result_p_cell.rsrp_result.0),
            Some(results.meas_result_p_cell.rsrq_result.0),
        );
        self.set_serving(radio, now);
        // A measurement ID refers to the configured object, not necessarily the
        // serving carrier. Incomplete maps never guess the neighbour frequency.
        let carrier = self
            .meas_ids
            .get(&results.meas_id.0)
            .and_then(|(object, _)| self.objects.get(object))
            .copied();
        if let Some(rrc::MeasResultsMeasResultNeighCells::MeasResultListEUTRA(list)) =
            &results.meas_result_neigh_cells
        {
            if let Some(earfcn) = carrier.filter(|_| base_only && self.config_ready) {
                self.saw_neighbors = true;
                self.unmapped_neighbors = false;
                let cells = list
                    .0
                    .iter()
                    .take(32)
                    .filter(|n| n.phys_cell_id.0 <= 503)
                    .map(|n| {
                        rrc_radio(
                            n.phys_cell_id.0,
                            earfcn,
                            n.meas_result.rsrp_result.as_ref().map(|v| v.0),
                            n.meas_result.rsrq_result.as_ref().map(|v| v.0),
                        )
                    })
                    .collect::<Vec<_>>();
                self.neighbors.insert(earfcn, (now, cells));
                while self.neighbors.len() > MAX_CHANNELS {
                    let oldest = self
                        .neighbors
                        .iter()
                        .min_by_key(|(_, (at, _))| *at)
                        .map(|(k, _)| *k)
                        .unwrap();
                    self.neighbors.remove(&oldest);
                }
            } else {
                self.unmapped_neighbors = true;
                self.neighbors.clear();
            }
        }
    }

    fn set_serving(&mut self, radio: CellMeasurement, now: Instant) {
        if self
            .rrc_security
            .as_ref()
            .is_some_and(|s| s.key != radio.key())
        {
            self.rrc_security = None;
        }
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
                if self.connected || self.rrc_security.is_some() {
                    self.clear_connected();
                }
                let radio =
                    CellMeasurement::new(s.pci, s.earfcn, s.rsrp_dbm, s.rsrq_db, s.rssi_dbm);
                self.set_serving(radio, now);
            }
            Ml1Measurement::NeighborCells(n) => {
                if self.connected {
                    return;
                } // do not mix stale idle neighbours with a connected report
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
        let active = recording && (measurements_enabled || self.connected);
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
        let status = if !recording {
            "paused"
        } else if serving.is_some() || !neighbors.is_empty() {
            "observed"
        } else if !measurements_enabled && !self.connected {
            "profile_disabled"
        } else if self.serving.is_some() || self.saw_neighbors || !self.history.is_empty() {
            "stale"
        } else {
            "waiting"
        };
        let security = self.security_snapshot(recording, serving.as_ref(), now);
        CellInfo {
            security,
            status,
            serving,
            neighbors,
            history: if active {
                self.history.iter().cloned().collect()
            } else {
                vec![]
            },
            connected_report: active && self.connected,
            unmapped_neighbors: active && self.connected && self.unmapped_neighbors,
            neighbor_reports_observed: active
                && self
                    .neighbors
                    .values()
                    .any(|(t, _)| now.duration_since(*t) < MAX_AGE),
        }
    }
}

/// LTE RRC reports are quantized measurement ranges, not raw ML1 readings.
fn rrc_radio(pci: u16, earfcn: u32, rsrp: Option<u8>, rsrq: Option<u8>) -> CellMeasurement {
    let power = rsrp
        .filter(|n| (1..=96).contains(n))
        .map(|n| f32::from(n) - 140.5);
    let quality = rsrq
        .filter(|n| (1..=33).contains(n))
        .map(|n| f32::from(n) * 0.5 - 19.75);
    let mut radio = CellMeasurement::new(pci, earfcn, power.unwrap_or(f32::NAN), quality, None);
    radio.source = "rrc_connected_report";
    radio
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
    fn report() -> InformationElement {
        let results = rrc::MeasResults {
            meas_id: rrc::MeasId(1),
            meas_result_p_cell: rrc::MeasResultsMeasResultPCell {
                rsrp_result: rrc::RSRP_Range(50),
                rsrq_result: rrc::RSRQ_Range(16),
            },
            meas_result_neigh_cells: Some(
                rrc::MeasResultsMeasResultNeighCells::MeasResultListEUTRA(
                    rrc::MeasResultListEUTRA(vec![rrc::MeasResultEUTRA {
                        phys_cell_id: rrc::PhysCellId(22),
                        cgi_info: None,
                        meas_result: rrc::MeasResultEUTRAMeasResult {
                            rsrp_result: Some(rrc::RSRP_Range(41)),
                            rsrq_result: None,
                        },
                    }]),
                ),
            ),
        };
        let message = rrc::UL_DCCH_Message {
            message: rrc::UL_DCCH_MessageType::C1(rrc::UL_DCCH_MessageType_c1::MeasurementReport(
                rrc::MeasurementReport {
                    critical_extensions: rrc::MeasurementReportCriticalExtensions::C1(
                        rrc::MeasurementReportCriticalExtensions_c1::MeasurementReport_r8(
                            rrc::MeasurementReport_r8_IEs {
                                meas_results: results,
                                non_critical_extension: None,
                            },
                        ),
                    ),
                },
            )),
        };
        let encoded = rayhunter::telcom_parser::encode(&message).unwrap();
        InformationElement::LTE(Box::new(LteInformationElement::UlDcch(
            rayhunter::telcom_parser::decode(&encoded).unwrap(),
        )))
    }
    #[test]
    fn connected_report_without_confirmed_mapping_never_guesses_earfcn() {
        let mut tracker = CellTracker::default();
        let now = Instant::now();
        tracker.observe_rrc(&report(), (6300, 12), now);
        let snapshot = tracker.snapshot_at(true, false, now);
        assert_eq!(snapshot.status, "observed");
        assert_eq!(snapshot.serving.unwrap().radio.rsrp_dbm, Some(-90.5));
        assert!(snapshot.connected_report && snapshot.unmapped_neighbors);
        assert!(snapshot.neighbors.is_empty());
        tracker.objects.insert(2, 1200);
        tracker.meas_ids.insert(1, (2, 3));
        // A received reconfiguration has not yet been acknowledged.
        tracker.pending_config = Some((1, now));
        tracker.observe_rrc(&report(), (6300, 12), now);
        assert!(tracker.snapshot_at(true, true, now).neighbors.is_empty());
        let complete = rrc::UL_DCCH_Message { message: rrc::UL_DCCH_MessageType::C1(rrc::UL_DCCH_MessageType_c1::RrcConnectionReconfigurationComplete(rrc::RRCConnectionReconfigurationComplete {
            rrc_transaction_identifier: rrc::RRC_TransactionIdentifier(1),
            critical_extensions: rrc::RRCConnectionReconfigurationCompleteCriticalExtensions::RrcConnectionReconfigurationComplete_r8(rrc::RRCConnectionReconfigurationComplete_r8_IEs { non_critical_extension:None })
        })) };
        tracker.observe_rrc(
            &InformationElement::LTE(Box::new(LteInformationElement::UlDcch(complete))),
            (6300, 12),
            now,
        );
        tracker.observe_rrc(&report(), (6300, 12), now);
        let mapped = tracker.snapshot_at(true, true, now);
        assert_eq!(mapped.neighbors.len(), 1);
        assert_eq!(mapped.neighbors[0].earfcn, 1200);
        assert_eq!(mapped.neighbors[0].source, "rrc_connected_report");
        assert_eq!(mapped.neighbors[0].rssi_dbm, None);
        tracker.observe_rrc(&report(), (6400, 13), now);
        assert!(tracker.snapshot_at(true, true, now).neighbors.is_empty());
        tracker.invalidate_after_gap();
        assert!(tracker.snapshot_at(true, true, now).serving.is_none());
    }
    fn security_command() -> InformationElement {
        // Reference pycrate DL-DCCH SecurityModeCommand selecting EIA2.
        let bytes = [0x30, 0x00, 0x20];
        InformationElement::LTE(Box::new(LteInformationElement::DlDcch(
            rayhunter::telcom_parser::decode(&bytes).unwrap(),
        )))
    }

    #[test]
    fn rrc_security_requires_cell_and_transaction_match() {
        let mut tracker = CellTracker::default();
        let now = Instant::now();
        let key = (6300, 12);
        tracker.measurement(serving(12, 6300), now);
        tracker.observe_rrc(&security_command(), key, now);
        let sample = tracker.snapshot_at(true, true, now).security.rrc.unwrap();
        assert_eq!(sample.selection.integrity, Some(2));
        assert_eq!(sample.selection.response, "not_observed");
        assert!(sample.matches_serving);
        let transaction = tracker.rrc_security.as_ref().unwrap().transaction;
        tracker.observe_rrc_response(key, (transaction + 1) % 4, "completion_observed", now);
        tracker.observe_rrc_response((6300, 13), transaction, "completion_observed", now);
        assert_eq!(
            tracker
                .snapshot_at(true, true, now)
                .security
                .rrc
                .unwrap()
                .selection
                .response,
            "not_observed"
        );
        tracker.observe_rrc_response(key, transaction, "completion_observed", now);
        assert_eq!(
            tracker
                .snapshot_at(true, true, now)
                .security
                .rrc
                .unwrap()
                .selection
                .response,
            "completion_observed"
        );
        tracker.measurement(serving(13, 6300), now);
        assert!(tracker.snapshot_at(true, true, now).security.rrc.is_none());
    }

    #[test]
    fn security_expires_and_is_cleared_on_gap_or_pause() {
        let mut tracker = CellTracker::default();
        let now = Instant::now();
        tracker.observe_rrc(&security_command(), (6300, 12), now);
        tracker.observe_nas_event(
            NasSecurityEvent::Requested {
                ciphering: Some(0),
                integrity: Some(2),
            },
            now,
        );
        // Signalling-only profile can show observations without claiming a cell match.
        let snapshot = tracker.snapshot_at(true, false, now).security;
        assert!(!snapshot.rrc.unwrap().matches_serving);
        assert_eq!(snapshot.nas.unwrap().ciphering, Some(0));
        let paused = tracker.snapshot_at(false, true, now).security;
        assert!(paused.rrc.is_none() && paused.nas.is_none());
        assert_eq!(paused.rrc_status, "paused");
        let expired = tracker
            .snapshot_at(true, false, now + SECURITY_MAX_AGE)
            .security;
        assert!(expired.rrc.is_none() && expired.nas.is_none());
        assert_eq!(expired.rrc_status, "stale");
        assert_eq!(expired.nas_status, "stale");
        tracker.invalidate_after_gap();
        let gap = tracker.snapshot_at(true, false, now).security;
        assert!(gap.rrc.is_none() && gap.nas.is_none());
    }

    #[test]
    fn nas_security_keeps_modem_context_separate_from_rrc() {
        let mut tracker = CellTracker::default();
        let now = Instant::now();
        tracker.observe_nas_event(NasSecurityEvent::Complete, now);
        assert!(tracker.snapshot_at(true, true, now).security.nas.is_none());
        tracker.observe_nas_event(
            NasSecurityEvent::Requested {
                ciphering: Some(2),
                integrity: Some(0),
            },
            now,
        );
        tracker.clear_connected();
        tracker.observe_nas_event(NasSecurityEvent::Reject, now);
        assert_eq!(
            tracker
                .snapshot_at(true, true, now)
                .security
                .nas
                .unwrap()
                .response,
            "failure_observed"
        );
        tracker.observe_nas_event(
            NasSecurityEvent::Requested {
                ciphering: Some(3),
                integrity: Some(3),
            },
            now,
        );
        let late = now + SECURITY_RESPONSE_WINDOW + Duration::from_secs(1);
        tracker.observe_nas_event(NasSecurityEvent::Complete, late);
        assert_eq!(
            tracker
                .snapshot_at(true, true, late)
                .security
                .nas
                .unwrap()
                .response,
            "not_observed"
        );
        tracker.observe_nas_event(NasSecurityEvent::Invalidate, late);
        assert!(tracker.snapshot_at(true, true, late).security.nas.is_none());
    }

    #[test]
    fn quantized_extreme_ranges_are_unknown_not_precise() {
        let clipped = rrc_radio(1, 6300, Some(0), Some(34));
        assert!(
            clipped.rsrp_dbm.is_none() && clipped.rsrq_db.is_none() && clipped.rssi_dbm.is_none()
        );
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
