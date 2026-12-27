use chrono::{DateTime, FixedOffset};
use log::debug;
use pcap_file_tokio::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

use crate::DeviceMetadata;
use crate::analysis::diagnostic::DiagnosticAnalyzer;
use crate::diag::{DiagParsingError, Message, MessagesContainer};
use crate::gsmtap::{GsmtapHeader, GsmtapMessage, GsmtapType, parser as gsmtap_parser};
use crate::util::RuntimeMetadata;

use super::{
    auth_failure::AuthFailureAnalyzer,
    catcher_score::CatcherScoreAnalyzer,
    cell_consistency::CellConsistencyAnalyzer,
    connection_redirect_downgrade::ConnectionRedirect2GDowngradeAnalyzer,
    identity_disclosure::IdentityDisclosureAnalyzer,
    identity_exposure_ratio::IdentityExposureRatioAnalyzer,
    imsi_paging::ImsiPagingAnalyzer,
    imsi_requested::ImsiRequestedAnalyzer,
    incomplete_sib::IncompleteSibAnalyzer,
    information_element::{InformationElement, InformationElementError},
    lpp::{LppLocationRequestAnalyzer, LppLocationTrackingAnalyzer},
    measurement::Ml1Measurement,
    nas_null_cipher::NasNullCipherAnalyzer,
    nas_reject::NasRejectAnalyzer,
    no_nas_messages::NoNasMessagesAnalyzer,
    null_cipher::NullCipherAnalyzer,
    null_integrity::NullIntegrityAnalyzer,
    pre_security_ue_info::PreSecurityUeInfoAnalyzer,
    priority_2g_downgrade::LteSib6And7DowngradeAnalyzer,
    propagation_fingerprint::PropagationFingerprintAnalyzer,
    rach_timing_advance::RachTimingAdvanceAnalyzer,
    rat_downgrade::RatDowngradeAnalyzer,
    rrc_null_integrity::RrcNullIntegrityAnalyzer,
    rrlp::RrlpLocationAnalyzer,
    silent_sms::SilentSmsAnalyzer,
    test_analyzer::TestAnalyzer,
};

/// A list of booleans which stores information about which analyzers are enabled
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct AnalyzerConfig {
    pub diagnostic_analyzer: bool,
    pub connection_redirect_2g_downgrade: bool,
    pub lte_sib6_and_7_downgrade: bool,
    pub null_cipher: bool,
    pub nas_null_cipher: bool,
    pub incomplete_sib: bool,
    pub test_analyzer: bool,
    pub imsi_requested: bool,
    pub no_nas_messages: bool,
    pub nas_reject_identity: bool,
    pub auth_failure: bool,
    pub null_integrity: bool,
    pub identity_disclosure: bool,
    pub rat_downgrade: bool,
    pub imsi_paging: bool,
    pub rrc_null_integrity: bool,
    pub pre_security_ue_info: bool,
    pub propagation_fingerprint: bool,
    pub identity_exposure_ratio: bool,
    pub rach_timing_advance: bool,
    pub catcher_score: bool,
    pub cell_consistency: bool,
    pub lpp_location_request: bool,
    pub lpp_location_tracking: bool,
    pub rrlp_location_request: bool,
    pub silent_sms: bool,
    pub abnormal_paging_rate: bool,
    #[serde(default, deserialize_with = "deserialize_cause_overrides")]
    pub nas_reject_cause_severity: std::collections::BTreeMap<String, String>,
}

fn deserialize_cause_overrides<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<std::collections::BTreeMap<String, String>, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    let mut out = std::collections::BTreeMap::new();
    if let serde_json::Value::Object(map) = value {
        for (key, value) in map {
            if let Some(v) = value.as_str()
                && let Ok((cause, severity)) = super::nas_reject::override_entry(&key, v)
            {
                out.insert(
                    cause.to_string(),
                    format!("{severity:?}").to_ascii_lowercase(),
                );
            } else {
                log::warn!("Ignoring invalid NAS reject severity override");
            }
        }
    }
    Ok(out)
}
impl Default for AnalyzerConfig {
    fn default() -> Self {
        AnalyzerConfig {
            imsi_requested: true,
            lpp_location_request: false,
            lpp_location_tracking: false,
            rrlp_location_request: false,
            silent_sms: false,
            abnormal_paging_rate: false,
            nas_reject_cause_severity: Default::default(),
            diagnostic_analyzer: true,
            connection_redirect_2g_downgrade: true,
            lte_sib6_and_7_downgrade: true,
            null_cipher: true,
            nas_null_cipher: true,
            incomplete_sib: true,
            test_analyzer: false,
            no_nas_messages: false,
            // Off by default: EMM cause #9/#10 also occurs benignly (MME restart,
            // GUTI/MME-pool mismatch, idle-timer implicit detach), so the
            // severity needs per-network false-positive calibration before use.
            nas_reject_identity: false,
            // Off by default: #21 (synch failure) fires on a genuine SQN resync
            // or a SIM swap, so the severity needs calibration first.
            auth_failure: false,
            // Off by default: EIA0 is legitimate for an unauthenticated emergency
            // call, so it needs per-network false-positive calibration.
            null_integrity: false,
            // Off by default: a UE with no stored GUTI discloses its IMSI on a
            // genuine first attach, so the severity needs per-network calibration.
            identity_disclosure: false,
            // Off by default: a genuine inter-RAT handover is a Handover command,
            // and SIB8 is legitimate where CDMA2000 still runs, so this needs
            // per-market calibration.
            rat_downgrade: false,
            // Off by default: paging by IMSI is a strong signal but needs
            // per-network false-positive calibration before enabling.
            imsi_paging: false,
            // Off by default: EIA0 is legitimate for an unauthenticated
            // emergency call, so it needs per-network calibration and
            // emergency-case suppression.
            rrc_null_integrity: false,
            pre_security_ue_info: false,
            propagation_fingerprint: false,
            identity_exposure_ratio: false,
            rach_timing_advance: false,
            catcher_score: false,
            cell_consistency: false,
        }
    }
}

pub const REPORT_VERSION: u32 = 4;

/// The severity level of an event.
///
/// Informational does not result in any alert on the display.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub enum EventType {
    Informational = 0,
    Low = 1,
    Medium = 2,
    High = 3,
}

impl<'de> Deserialize<'de> for EventType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        #[derive(Deserialize)]
        #[serde(tag = "type")]
        enum OldEventType {
            QualitativeWarning { severity: String },
            Informational,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum EventTypeHelper {
            New(String),
            Old(OldEventType),
        }

        match EventTypeHelper::deserialize(deserializer)? {
            EventTypeHelper::New(s) => match s.as_str() {
                "Informational" => Ok(EventType::Informational),
                "Low" => Ok(EventType::Low),
                "Medium" => Ok(EventType::Medium),
                "High" => Ok(EventType::High),
                _ => Err(D::Error::custom(format!("unknown EventType: {s}"))),
            },
            EventTypeHelper::Old(old) => match old {
                OldEventType::Informational => Ok(EventType::Informational),
                OldEventType::QualitativeWarning { severity } => match severity.as_str() {
                    "Low" => Ok(EventType::Low),
                    "Medium" => Ok(EventType::Medium),
                    "High" => Ok(EventType::High),
                    _ => Err(D::Error::custom(format!("unknown severity: {severity}"))),
                },
            },
        }
    }
}

/// Events are user-facing signals that can be emitted by an [Analyzer] upon a
/// message being received. They can be used to signifiy an IC detection
/// warning, or just to display some relevant information to the user.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Event {
    pub event_type: EventType,
    pub message: String,
}

/// An [Analyzer] represents one type of heuristic for detecting an IMSI Catcher
/// (IC). While maintaining some amount of state is useful, be mindful of how
/// much memory your [Analyzer] uses at runtime, since rayhunter may run for
/// many hours at a time with dozens of [Analyzers](Analyzer) working in parallel.
/// Input for analyzers that may emit more than one observation per packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioContext {
    pub earfcn: u32,
    pub pci: u16,
    pub sfn: u32,
    pub subframe: u8,
}

pub enum HeuristicInput<'a> {
    InformationElement(&'a InformationElement),
    Measurement(&'a Ml1Measurement),
    SkippedPacket,
}

pub trait Analyzer {
    /// Returns a user-friendly, concise name for your heuristic.
    fn get_name(&self) -> Cow<'_, str>;

    /// Returns a user-friendly description of what your heuristic looks for,
    /// the types of [Events](Event) it may return, as well as possible false-positive
    /// conditions that may trigger an [Event]. If different [Events](Event) have
    /// different false-positive conditions, consider including them in its
    /// `message` field.
    fn get_description(&self) -> Cow<'_, str>;

    /// Analyze a single [InformationElement], possibly returning an [Event] if your
    /// heuristic deems it relevant. `timestamp` is the timestamp of the packet
    /// that produced this element. Again, be mindful of any state your
    /// [Analyzer] updates per message, since it may be run over hundreds or
    /// thousands of them alongside many other [Analyzers](Analyzer).
    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        packet_num: usize,
        timestamp: DateTime<FixedOffset>,
    ) -> Option<Event>;

    /// Reports a skipped, unhandled, or otherwise unparsed packet to the analyzer.
    /// Time-based analyzers can also call this from [Self::analyze_information_element]
    /// to process the timestamp of a parsed packet. The default implementation does
    /// nothing.
    fn report_skipped_packet(&mut self, _timestamp: DateTime<FixedOffset>) -> Option<Event> {
        None
    }

    /// Reports a physical-layer (ML1) serving/neighbor cell measurement to the
    /// analyzer: PCI, EARFCN and RSRP, carrying no subscriber identity. These do
    /// not arrive as an [`InformationElement`] (they are not RRC/NAS), so an
    /// analyzer that correlates cell identity or signal strength over a recording
    /// consumes them here.
    ///
    /// The default implementation delegates to [`Self::report_skipped_packet`],
    /// so a time-based analyzer that does not care about measurements keeps
    /// advancing its clock on these packets with no extra work. An analyzer that
    /// DOES override this handles the ML1 packet exactly once; if it also needs
    /// the time tick it must call `self.report_skipped_packet(timestamp)` AND
    /// return the single resulting event itself (this method returns only one
    /// `Option<Event>`, so dropping that return value would silently drop a
    /// time-based alert).
    fn report_measurement(
        &mut self,
        _measurement: &Ml1Measurement,
        _packet_num: usize,
        timestamp: DateTime<FixedOffset>,
    ) -> Option<Event> {
        self.report_skipped_packet(timestamp)
    }

    fn analyze_events(
        &mut self,
        input: &HeuristicInput,
        packet_num: usize,
        timestamp: DateTime<FixedOffset>,
    ) -> Vec<Event> {
        match input {
            HeuristicInput::InformationElement(ie) => {
                self.analyze_information_element(ie, packet_num, timestamp)
            }
            HeuristicInput::Measurement(m) => self.report_measurement(m, packet_num, timestamp),
            HeuristicInput::SkippedPacket => self.report_skipped_packet(timestamp),
        }
        .into_iter()
        .collect()
    }

    /// Finalize pending observations once, with no assumed successful completion.
    fn reset_context(&mut self) {}
    fn observe_radio_context(&mut self, _context: RadioContext) {}

    fn observes_events(&self) -> bool {
        false
    }
    fn observe_events(
        &mut self,
        _events: &[(usize, EventType)],
        _timestamp: DateTime<FixedOffset>,
    ) -> Vec<Event> {
        Vec::new()
    }

    fn finish(&mut self) -> Vec<Event> {
        Vec::new()
    }

    /// Returns a version number for this Analyzer. This should only ever
    /// increase in value, and do so whenever substantial changes are made to
    /// the Analyzer's heuristic.
    fn get_version(&self) -> u32;
}

/// Specific information on a given analyzer
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct AnalyzerMetadata {
    /// The analyzer name
    pub name: String,
    /// A description of what the analyzer does
    pub description: String,
    /// The deployed version of the analyzer code
    pub version: u32,
}

/// The metadata for an analyzed report
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(default)]
#[derive(Default)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct ReportMetadata {
    /// A vector array of which analyzers were in use for the analysis
    pub analyzers: Vec<AnalyzerMetadata>,
    /// The runtime metadata for rayhunter during the recording and analysis
    pub rayhunter: RuntimeMetadata,
    /// The version of the reporting format used
    // anytime the format of the report changes, bump this by 1
    //
    // the default is 0. we consider our legacy (unversioned) heuristics to be v0 -- this'll let us
    // clearly differentiate some known false-positive-results from the pre-versioned era from v1
    // heuristics
    pub report_version: u32,
    pub coverage: Vec<super::coverage::AnalyzerCoverage>,
}

impl ReportMetadata {
    /// Normalize the report metadata to the current version
    pub fn normalize(&mut self) {
        self.report_version = REPORT_VERSION;
    }
}

/// Normalizer for analysis report lines that maintains state internally.
/// The first line is expected to be ReportMetadata, and subsequent lines
/// are expected to be AnalysisRow entries.
pub struct AnalysisLineNormalizer {
    is_first: bool,
}

impl Default for AnalysisLineNormalizer {
    fn default() -> Self {
        Self::new()
    }
}

impl AnalysisLineNormalizer {
    pub fn new() -> Self {
        Self { is_first: true }
    }

    /// Normalize a single line from an analysis report.
    /// Returns the normalized JSON string with a newline appended.
    pub fn normalize_line(&mut self, line: String) -> String {
        if self.is_first {
            self.is_first = false;
            // the first line is the report metadata. we overwrite the report version there to
            // latest, because the output of the remaining lines will follow latest versions
            if let Ok(mut metadata) = serde_json::from_str::<ReportMetadata>(&line) {
                metadata.normalize();
                serde_json::to_string(&metadata).unwrap_or(line) + "\n"
            } else {
                line + "\n"
            }
        } else {
            // Remaining lines are AnalysisRow, roundtrip them through serde to normalize them.
            if let Ok(row) = serde_json::from_str::<AnalysisRow>(&line) {
                serde_json::to_string(&row).unwrap_or(line) + "\n"
            } else {
                line + "\n"
            }
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AdditionalEvent {
    pub analyzer_index: usize,
    pub event: Event,
}

#[derive(Serialize, Debug, Default)]
pub struct AnalysisRow {
    pub packet_timestamp: Option<DateTime<FixedOffset>>,
    pub skipped_message_reason: Option<String>,
    pub events: Vec<Option<Event>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub additional_events: Vec<AdditionalEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incident: Option<super::incidents::IncidentObservation>,
}

impl AnalysisRow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.skipped_message_reason.is_none()
            && self.events.iter().all(Option::is_none)
            && self.additional_events.is_empty()
    }

    pub fn contains_warnings(&self) -> bool {
        self.get_max_event_type() != EventType::Informational
    }

    pub fn get_max_event_type(&self) -> EventType {
        if let Some(incident) = &self.incident {
            return incident.alert_severity;
        }
        self.events
            .iter()
            .flatten()
            .chain(self.additional_events.iter().map(|extra| &extra.event))
            .map(|event| event.event_type)
            .max()
            .unwrap_or(EventType::Informational)
    }
}

impl<'de> Deserialize<'de> for AnalysisRow {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        #[derive(Deserialize)]
        struct V1AnalysisEntry {
            timestamp: DateTime<FixedOffset>,
            events: Vec<Option<Event>>,
        }

        #[derive(Deserialize)]
        struct V1Format {
            timestamp: DateTime<FixedOffset>,
            skipped_message_reasons: Vec<String>,
            analysis: Vec<V1AnalysisEntry>,
        }

        #[derive(Deserialize)]
        struct V2Format {
            packet_timestamp: Option<DateTime<FixedOffset>>,
            skipped_message_reason: Option<String>,
            events: Vec<Option<Event>>,
            #[serde(default)]
            additional_events: Vec<AdditionalEvent>,
            #[serde(default)]
            incident: Option<super::incidents::IncidentObservation>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RowFormat {
            V1(V1Format),
            V2(V2Format),
        }

        match RowFormat::deserialize(deserializer)? {
            RowFormat::V1(v1) => {
                // For v1 format, we can only deserialize the first non-skipped analysis entry
                // The caller needs to handle multiple rows differently for v1
                if let Some(first_analysis) = v1.analysis.first() {
                    Ok(AnalysisRow {
                        packet_timestamp: Some(first_analysis.timestamp),
                        skipped_message_reason: None,
                        events: first_analysis.events.clone(),
                        additional_events: vec![],
                        incident: None,
                    })
                } else if let Some(first_reason) = v1.skipped_message_reasons.first() {
                    Ok(AnalysisRow {
                        packet_timestamp: Some(v1.timestamp),
                        skipped_message_reason: Some(first_reason.clone()),
                        events: Vec::new(),
                        additional_events: vec![],
                        incident: None,
                    })
                } else {
                    Err(D::Error::custom(
                        "V1 format has no analysis entries or skipped reasons",
                    ))
                }
            }
            RowFormat::V2(v2) => Ok(AnalysisRow {
                packet_timestamp: v2.packet_timestamp,
                skipped_message_reason: v2.skipped_message_reason,
                events: v2.events,
                additional_events: v2.additional_events,
                incident: v2.incident,
            }),
        }
    }
}

pub struct Harness {
    analyzers: Vec<Box<dyn Analyzer + Send>>,
    packet_num: usize,
    last_timestamp: Option<DateTime<FixedOffset>>,
    incident_tracker: super::incidents::IncidentTracker,
    lpp_enabled: bool,
    lpp_tracking: bool,
    coverage: Vec<super::coverage::AnalyzerCoverage>,
}

/// Independent families, rather than overlapping detector names. Unknown or
/// location/SMS-only features never contribute to an FBS score.
fn evidence_family(name: &str) -> Option<usize> {
    match name {
        "Permanent identity disclosure"
        | "Identity (IMSI or IMEI) requested in suspicious manner"
        | "IMSI paging"
        | "Identity-exposure ratio" => Some(0),
        "NAS Reject with identity-forcing cause" | "Authentication failure or reject" => Some(1),
        "Null Cipher"
        | "NAS Null Cipher Requested"
        | "Null integrity (EIA0) requested"
        | "RRC null integrity (EIA0)" => Some(2),
        "Connection Release/Redirected Carrier 2G Downgrade"
        | "LTE SIB 6/7 Downgrade"
        | "Inter-RAT downgrade command / sunset-RAT advertisement" => Some(3),
        "Cell identity consistency" => Some(4),
        _ => None,
    }
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

impl Harness {
    pub fn new() -> Self {
        Self {
            analyzers: Vec::new(),
            packet_num: 0,
            last_timestamp: None,
            incident_tracker: super::incidents::IncidentTracker::default(),
            lpp_enabled: false,
            lpp_tracking: false,
            coverage: Vec::new(),
        }
    }

    pub fn new_with_config(
        analyzer_config: &AnalyzerConfig,
        device_metadata: &DeviceMetadata,
    ) -> Self {
        let mut harness = Harness::new();
        harness.lpp_enabled =
            analyzer_config.lpp_location_request || analyzer_config.lpp_location_tracking;
        harness.lpp_tracking = analyzer_config.lpp_location_tracking;
        harness.coverage = super::coverage::analyzer_coverage(analyzer_config, false, false);

        if analyzer_config.imsi_requested {
            harness.add_analyzer(Box::new(ImsiRequestedAnalyzer::new(
                device_metadata.home_plmn.clone(),
            )));
        }
        if analyzer_config.connection_redirect_2g_downgrade {
            harness.add_analyzer(Box::new(ConnectionRedirect2GDowngradeAnalyzer {}));
        }
        if analyzer_config.lte_sib6_and_7_downgrade {
            harness.add_analyzer(Box::new(LteSib6And7DowngradeAnalyzer::new()));
        }
        if analyzer_config.null_cipher {
            harness.add_analyzer(Box::new(NullCipherAnalyzer {}));
        }

        if analyzer_config.nas_null_cipher {
            harness.add_analyzer(Box::new(NasNullCipherAnalyzer {}))
        }

        if analyzer_config.incomplete_sib {
            harness.add_analyzer(Box::new(IncompleteSibAnalyzer {}))
        }

        if analyzer_config.test_analyzer {
            harness.add_analyzer(Box::new(TestAnalyzer {}))
        }

        if analyzer_config.no_nas_messages {
            harness.add_analyzer(Box::new(NoNasMessagesAnalyzer::new()))
        }

        if analyzer_config.nas_reject_identity {
            harness.add_analyzer(Box::new(NasRejectAnalyzer::with_cause_severity(
                &analyzer_config.nas_reject_cause_severity,
            )))
        }

        if analyzer_config.auth_failure {
            harness.add_analyzer(Box::new(AuthFailureAnalyzer::default()))
        }

        if analyzer_config.null_integrity {
            harness.add_analyzer(Box::new(NullIntegrityAnalyzer))
        }

        if analyzer_config.identity_disclosure {
            harness.add_analyzer(Box::new(IdentityDisclosureAnalyzer::default()))
        }

        if analyzer_config.rat_downgrade {
            harness.add_analyzer(Box::new(RatDowngradeAnalyzer))
        }

        if analyzer_config.abnormal_paging_rate {
            harness.add_analyzer(Box::new(super::paging_rate::PagingRateAnalyzer::default()));
        }
        if analyzer_config.imsi_paging {
            harness.add_analyzer(Box::new(ImsiPagingAnalyzer))
        }

        if analyzer_config.rrc_null_integrity {
            harness.add_analyzer(Box::new(RrcNullIntegrityAnalyzer))
        }

        if analyzer_config.pre_security_ue_info {
            harness.add_analyzer(Box::new(PreSecurityUeInfoAnalyzer::default()))
        }
        if analyzer_config.propagation_fingerprint {
            harness.add_analyzer(Box::new(PropagationFingerprintAnalyzer::default()))
        }
        if analyzer_config.identity_exposure_ratio {
            harness.add_analyzer(Box::new(IdentityExposureRatioAnalyzer::default()))
        }
        if analyzer_config.rach_timing_advance {
            harness.add_analyzer(Box::new(RachTimingAdvanceAnalyzer::default()))
        }
        if analyzer_config.catcher_score {
            harness.add_analyzer(Box::new(CatcherScoreAnalyzer::default()))
        }
        if analyzer_config.cell_consistency {
            harness.add_analyzer(Box::new(CellConsistencyAnalyzer::default()))
        }

        if analyzer_config.lpp_location_request {
            harness.add_analyzer(Box::new(LppLocationRequestAnalyzer::new()))
        }
        if analyzer_config.lpp_location_tracking {
            harness.add_analyzer(Box::new(LppLocationTrackingAnalyzer::new()))
        }
        if analyzer_config.rrlp_location_request {
            harness.add_analyzer(Box::new(RrlpLocationAnalyzer {}))
        }
        if analyzer_config.silent_sms {
            harness.add_analyzer(Box::new(SilentSmsAnalyzer::default()))
        }
        if analyzer_config.diagnostic_analyzer {
            harness.add_analyzer(Box::new(DiagnosticAnalyzer {}));
        }

        harness
    }

    pub fn set_capture_coverage(
        &mut self,
        config: &AnalyzerConfig,
        signalling_only: bool,
        pcap_only: bool,
    ) {
        self.coverage = super::coverage::analyzer_coverage(config, signalling_only, pcap_only);
    }
    pub fn add_analyzer(&mut self, analyzer: Box<dyn Analyzer + Send>) {
        self.analyzers.push(analyzer);
    }

    pub fn analyze_pcap_packet(&mut self, packet: EnhancedPacketBlock) -> AnalysisRow {
        self.packet_num += 1;

        let epoch = DateTime::parse_from_rfc3339("1980-01-06T00:00:00-00:00").unwrap();
        let packet_timestamp = epoch + packet.timestamp;
        let mut row = AnalysisRow {
            packet_timestamp: Some(packet_timestamp),
            skipped_message_reason: None,
            events: Vec::new(),
            additional_events: vec![],
            incident: None,
        };
        let gsmtap_offset = 20 + 8;
        let Some(gsmtap_data) = packet.data.get(gsmtap_offset..) else {
            self.incident_tracker.clear();
            for analyzer in &mut self.analyzers {
                analyzer.reset_context();
            }
            row.skipped_message_reason = Some("Truncated packet header".into());
            self.dispatch(&mut row, HeuristicInput::SkippedPacket, packet_timestamp);
            return row;
        };
        if gsmtap_data.len() < 16 || gsmtap_data[0] != 2 || gsmtap_data[1] != 4 {
            self.incident_tracker.clear();
            for analyzer in &mut self.analyzers {
                analyzer.reset_context();
            }
            row.skipped_message_reason = Some("Unsupported or truncated GSMTAP header".into());
            self.dispatch(&mut row, HeuristicInput::SkippedPacket, packet_timestamp);
            return row;
        }
        // the type and subtype are at byte offsets 3 and 13, respectively
        let mut gsmtap_header = match GsmtapType::new(gsmtap_data[2], gsmtap_data[12]) {
            Ok(gsmtap_type) => GsmtapHeader::new(gsmtap_type),
            Err(err) => {
                self.incident_tracker.clear();
                for analyzer in &mut self.analyzers {
                    analyzer.reset_context();
                }
                row.skipped_message_reason = Some(format!("failed to read GsmtapHeader: {err:?}"));
                self.dispatch(&mut row, HeuristicInput::SkippedPacket, packet_timestamp);
                self.assert_events_match_analyzers(&row.events);
                return row;
            }
        };
        gsmtap_header.uplink = gsmtap_data[4] & 0x40 != 0;
        let packet_offset = gsmtap_offset + 16;
        let packet_data = &packet.data[packet_offset..];
        let gsmtap_message = GsmtapMessage {
            header: gsmtap_header,
            payload: packet_data.to_vec(),
        };
        let element = match InformationElement::try_from(&gsmtap_message) {
            Ok(element) => element,
            // T-OR-124: LTE MAC frames (e.g. RACH) are carried into GSMTAP/pcap
            // for visibility but are not RRC/NAS information elements -- they are
            // intentionally not analyzed, not a parser coverage gap. Drop them
            // like any non-analyzer message (report_skipped_packet) WITHOUT a
            // skip reason, so they do not inflate the unsupported-skip metric. A
            // future LTE-MAC analyzer (T-OR-117) could consume them.
            Err(InformationElementError::UnsupportedGsmtapType(
                GsmtapType::LteMac
                | GsmtapType::LteMacFramed
                | GsmtapType::LteNas(crate::gsmtap::LteNasSubtype::Secure),
            )) => {
                self.dispatch(&mut row, HeuristicInput::SkippedPacket, packet_timestamp);
                self.assert_events_match_analyzers(&row.events);
                return row;
            }
            Err(err) => {
                if !matches!(err, InformationElementError::UnsupportedGsmtapType(_)) {
                    self.incident_tracker.clear();
                    for analyzer in &mut self.analyzers {
                        analyzer.reset_context();
                    }
                }
                let msg = format!(
                    "in packet {}, failed to convert gsmtap message to IE: {err:?}",
                    self.packet_num
                );
                debug!("{msg}");
                row.skipped_message_reason = Some(msg);
                self.dispatch(&mut row, HeuristicInput::SkippedPacket, packet_timestamp);
                self.assert_events_match_analyzers(&row.events);
                return row;
            }
        };
        self.dispatch(
            &mut row,
            HeuristicInput::InformationElement(&element),
            packet_timestamp,
        );
        self.correlate(&mut row, Some(&element), packet_timestamp);
        self.assert_events_match_analyzers(&row.events);
        row
    }

    pub fn analyze_qmdl_message(
        &mut self,
        maybe_qmdl_message: Result<Message, DiagParsingError>,
    ) -> AnalysisRow {
        let mut row = AnalysisRow::new();
        self.packet_num += 1;

        let qmdl_message = match maybe_qmdl_message {
            Ok(msg) => msg,
            Err(err) => {
                self.incident_tracker.clear();
                for analyzer in &mut self.analyzers {
                    analyzer.reset_context();
                }
                row.skipped_message_reason = Some(format!("{err:?}"));
                return row;
            }
        };
        if let Message::Log {
            body: crate::diag::diaglog::LogBody::LteRrcOtaMessage { packet, .. },
            ..
        } = &qmdl_message
        {
            let context = RadioContext {
                earfcn: packet.get_earfcn(),
                pci: packet.get_physical_cell_id(),
                sfn: packet.get_sfn(),
                subframe: packet.get_subfn(),
            };
            for analyzer in &mut self.analyzers {
                analyzer.observe_radio_context(context);
            }
        }
        let packet_timestamp = if let Message::Log { timestamp, .. } = &qmdl_message {
            Some(timestamp.to_datetime())
        } else {
            None
        };
        row.packet_timestamp = packet_timestamp;

        // Physical-layer ML1 measurement logs are not GSMTAP-convertible, so they
        // would otherwise be reported as skipped. Surface them to analyzers via
        // report_measurement before the GSMTAP path consumes the message. An
        // analyzer that does not override report_measurement advances its clock
        // through the default (which delegates to report_skipped_packet).
        if let (Message::Log { body, .. }, Some(timestamp)) = (&qmdl_message, packet_timestamp)
            && let Some(measurement) = Ml1Measurement::from_log_body(body)
        {
            self.dispatch(
                &mut row,
                HeuristicInput::Measurement(&measurement),
                timestamp,
            );
            self.correlate(&mut row, None, timestamp);
            self.assert_events_match_analyzers(&row.events);
            return row;
        }

        let (timestamp, gsmtap_msg) = match gsmtap_parser::parse(qmdl_message) {
            Ok(Some((timestamp, msg))) => (timestamp.to_datetime(), msg),
            Ok(None) => {
                if let Some(timestamp) = packet_timestamp {
                    self.dispatch(&mut row, HeuristicInput::SkippedPacket, timestamp);
                    self.assert_events_match_analyzers(&row.events);
                }
                return row;
            }
            Err(err) => {
                self.incident_tracker.clear();
                for analyzer in &mut self.analyzers {
                    analyzer.reset_context();
                }
                row.skipped_message_reason = Some(format!("{err:?}"));
                if let Some(timestamp) = packet_timestamp {
                    self.dispatch(&mut row, HeuristicInput::SkippedPacket, timestamp);
                    self.assert_events_match_analyzers(&row.events);
                }
                return row;
            }
        };

        let element = match InformationElement::try_from(&gsmtap_msg) {
            Ok(element) => element,
            // T-OR-124: see the pcap path above -- intentionally-unanalyzed LTE
            // MAC frames are dropped without a skip reason, so they stop counting
            // as unsupported skips in `rayhunter-check`.
            Err(InformationElementError::UnsupportedGsmtapType(
                GsmtapType::LteMac
                | GsmtapType::LteMacFramed
                | GsmtapType::LteNas(crate::gsmtap::LteNasSubtype::Secure),
            )) => {
                self.dispatch(&mut row, HeuristicInput::SkippedPacket, timestamp);
                self.assert_events_match_analyzers(&row.events);
                return row;
            }
            Err(err) => {
                self.incident_tracker.clear();
                for analyzer in &mut self.analyzers {
                    analyzer.reset_context();
                }
                row.skipped_message_reason = Some(format!("{err:?}"));
                self.dispatch(&mut row, HeuristicInput::SkippedPacket, timestamp);
                self.assert_events_match_analyzers(&row.events);
                return row;
            }
        };

        self.dispatch(
            &mut row,
            HeuristicInput::InformationElement(&element),
            timestamp,
        );
        self.correlate(&mut row, Some(&element), timestamp);
        self.assert_events_match_analyzers(&row.events);
        row
    }

    pub fn analyze_qmdl_messages(&mut self, container: MessagesContainer) -> Vec<AnalysisRow> {
        container
            .messages()
            .drain(..)
            .map(|maybe_message| self.analyze_qmdl_message(maybe_message))
            .collect()
    }

    fn correlate(
        &mut self,
        row: &mut AnalysisRow,
        ie: Option<&InformationElement>,
        timestamp: DateTime<FixedOffset>,
    ) {
        if !row.events.iter().any(Option::is_some) {
            return;
        }
        let severity = row.get_max_event_type();
        row.incident = Some(
            if self.lpp_enabled
                && let Some(input) = ie.and_then(super::lpp::location_input)
            {
                // Use the actual classified observation, not the donor's per-analyzer
                // dedup severity. Preserve every original analyzer event in row.events.
                let severity = severity.max(input.kind.severity(self.lpp_tracking));
                self.incident_tracker
                    .observe(input, self.packet_num, timestamp, severity)
            } else {
                super::incidents::IncidentObservation::packet(self.packet_num, severity)
            },
        );
    }

    fn dispatch(
        &mut self,
        row: &mut AnalysisRow,
        input: HeuristicInput,
        timestamp: DateTime<FixedOffset>,
    ) {
        self.last_timestamp = Some(timestamp);
        let suffix = self.packet_suffix();
        for (index, analyzer) in self.analyzers.iter_mut().enumerate() {
            let events = analyzer.analyze_events(&input, self.packet_num, timestamp);
            Self::slot_events(row, index, events, &suffix);
        }
        if self.analyzers.iter().any(|a| a.observes_events()) {
            let mut families = std::collections::BTreeMap::<usize, EventType>::new();
            for (index, event) in row
                .events
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.as_ref().map(|e| (i, e)))
                .chain(
                    row.additional_events
                        .iter()
                        .map(|e| (e.analyzer_index, &e.event)),
                )
            {
                if let Some(family) = evidence_family(&self.analyzers[index].get_name()) {
                    families
                        .entry(family)
                        .and_modify(|old| *old = (*old).max(event.event_type))
                        .or_insert(event.event_type);
                }
            }
            let observed: Vec<_> = families.into_iter().collect();
            for (index, analyzer) in self
                .analyzers
                .iter_mut()
                .enumerate()
                .filter(|(_, a)| a.observes_events())
            {
                let events = analyzer.observe_events(&observed, timestamp);
                if !events.is_empty() {
                    // Observer event occupies its own dedicated slot; observers do not contribute to the score.
                    let mut tmp = AnalysisRow::default();
                    Self::slot_events(&mut tmp, index, events, &suffix);
                    row.events[index] = tmp.events.pop().flatten();
                    row.additional_events.extend(tmp.additional_events);
                }
            }
        }
    }

    fn slot_events(row: &mut AnalysisRow, index: usize, mut events: Vec<Event>, suffix: &str) {
        for e in &mut events {
            e.message.push_str(suffix);
        }
        let primary = events
            .iter()
            .enumerate()
            .max_by_key(|(_, e)| e.event_type)
            .map(|(i, _)| i);
        row.events.push(primary.map(|i| events.remove(i)));
        row.additional_events
            .extend(events.into_iter().map(|event| AdditionalEvent {
                analyzer_index: index,
                event,
            }));
    }

    pub fn finish(&mut self) -> AnalysisRow {
        let mut row = AnalysisRow {
            packet_timestamp: self.last_timestamp,
            ..Default::default()
        };
        for (index, analyzer) in self.analyzers.iter_mut().enumerate() {
            Self::slot_events(&mut row, index, analyzer.finish(), " (end of recording)");
        }
        if let Some(ts) = row.packet_timestamp {
            self.packet_num += 1;
            self.correlate(&mut row, None, ts);
        }
        row
    }

    fn packet_suffix(&self) -> String {
        format!(" (packet {})", self.packet_num)
    }

    fn assert_events_match_analyzers(&self, events: &[Option<Event>]) {
        assert_eq!(events.len(), self.analyzers.len());
    }
    pub fn get_metadata(&self) -> ReportMetadata {
        let mut analyzers = Vec::new();
        for analyzer in &self.analyzers {
            analyzers.push(AnalyzerMetadata {
                name: analyzer.get_name().to_string(),
                description: analyzer.get_description().to_string(),
                version: analyzer.get_version(),
            });
        }

        let rayhunter = RuntimeMetadata::new();

        ReportMetadata {
            analyzers,
            rayhunter,
            report_version: REPORT_VERSION,
            coverage: self.coverage.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn additional_events_round_trip_and_find_max() {
        let mut row = AnalysisRow::default();
        Harness::slot_events(
            &mut row,
            0,
            vec![
                Event {
                    event_type: EventType::Low,
                    message: "one".into(),
                },
                Event {
                    event_type: EventType::High,
                    message: "two".into(),
                },
                Event {
                    event_type: EventType::Medium,
                    message: "three".into(),
                },
            ],
            "",
        );
        assert_eq!(row.events[0].as_ref().unwrap().event_type, EventType::High);
        assert_eq!(row.additional_events.len(), 2);
        assert!(row.additional_events.iter().all(|e| e.analyzer_index == 0));
        let round_trip: AnalysisRow =
            serde_json::from_str(&serde_json::to_string(&row).unwrap()).unwrap();
        assert_eq!(round_trip.additional_events.len(), 2);
        assert_eq!(round_trip.get_max_event_type(), EventType::High);
        assert_eq!(
            evidence_family("Permanent identity disclosure"),
            evidence_family("Identity (IMSI or IMEI) requested in suspicious manner")
        );
        assert!(evidence_family("Unrelated alert").is_none());
    }

    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn analyzer_config_missing_keys_default_off() {
        // An existing config that predates a newer analyzer key must still
        // deserialize (via #[serde(default)]), with the new analyzer OFF -- so an
        // in-place config upgrade never silently enables an uncalibrated detector.
        let config: AnalyzerConfig = serde_json::from_value(json!({})).unwrap();
        assert!(!config.nas_reject_identity);
        assert!(!config.auth_failure);
        assert!(!config.null_integrity);
        assert!(!config.identity_disclosure);
        assert!(!config.rat_downgrade);
        assert!(!config.imsi_paging);
        assert!(!config.rrc_null_integrity);
        assert!(!config.cell_consistency);
        // A config that sets an existing key keeps the rest at their defaults.
        let config: AnalyzerConfig =
            serde_json::from_value(json!({ "imsi_requested": true })).unwrap();
        assert!(config.imsi_requested);
        assert!(!config.nas_reject_identity);
        assert!(!config.auth_failure);
        assert!(!config.null_integrity);
        assert!(!config.identity_disclosure);
        assert!(!config.rat_downgrade);
        assert!(!config.imsi_paging);
        assert!(!config.rrc_null_integrity);
        assert!(!config.cell_consistency);
    }

    #[test]
    fn new_with_config_wires_nas_reject_only_when_enabled() {
        let metadata = DeviceMetadata::default();
        let names = |config: &AnalyzerConfig| {
            Harness::new_with_config(config, &metadata)
                .get_metadata()
                .analyzers
                .iter()
                .any(|a| a.name.contains("NAS Reject"))
        };
        assert!(names(&AnalyzerConfig {
            nas_reject_identity: true,
            ..Default::default()
        }));
        assert!(!names(&AnalyzerConfig {
            nas_reject_identity: false,
            ..Default::default()
        }));
    }

    #[test]
    fn new_with_config_wires_auth_failure_only_when_enabled() {
        let metadata = DeviceMetadata::default();
        let expected = AuthFailureAnalyzer::default().get_name().into_owned();
        let has = |config: &AnalyzerConfig| {
            Harness::new_with_config(config, &metadata)
                .get_metadata()
                .analyzers
                .iter()
                .any(|a| a.name == expected)
        };
        assert!(has(&AnalyzerConfig {
            auth_failure: true,
            ..Default::default()
        }));
        assert!(!has(&AnalyzerConfig {
            auth_failure: false,
            ..Default::default()
        }));
    }

    #[test]
    fn new_with_config_wires_null_integrity_only_when_enabled() {
        let metadata = DeviceMetadata::default();
        let expected = NullIntegrityAnalyzer.get_name().into_owned();
        let has = |config: &AnalyzerConfig| {
            Harness::new_with_config(config, &metadata)
                .get_metadata()
                .analyzers
                .iter()
                .any(|a| a.name == expected)
        };
        assert!(has(&AnalyzerConfig {
            null_integrity: true,
            ..Default::default()
        }));
        assert!(!has(&AnalyzerConfig {
            null_integrity: false,
            ..Default::default()
        }));
    }

    #[test]
    fn new_with_config_wires_identity_disclosure_only_when_enabled() {
        let metadata = DeviceMetadata::default();
        let expected = IdentityDisclosureAnalyzer::default()
            .get_name()
            .into_owned();
        let has = |config: &AnalyzerConfig| {
            Harness::new_with_config(config, &metadata)
                .get_metadata()
                .analyzers
                .iter()
                .any(|a| a.name == expected)
        };
        assert!(has(&AnalyzerConfig {
            identity_disclosure: true,
            ..Default::default()
        }));
        assert!(!has(&AnalyzerConfig {
            identity_disclosure: false,
            ..Default::default()
        }));
    }

    #[test]
    fn new_with_config_wires_rat_downgrade_only_when_enabled() {
        let metadata = DeviceMetadata::default();
        let expected = RatDowngradeAnalyzer.get_name().into_owned();
        let has = |config: &AnalyzerConfig| {
            Harness::new_with_config(config, &metadata)
                .get_metadata()
                .analyzers
                .iter()
                .any(|a| a.name == expected)
        };
        assert!(has(&AnalyzerConfig {
            rat_downgrade: true,
            ..Default::default()
        }));
        assert!(!has(&AnalyzerConfig {
            rat_downgrade: false,
            ..Default::default()
        }));
    }

    #[test]
    fn new_with_config_wires_imsi_paging_only_when_enabled() {
        let metadata = DeviceMetadata::default();
        let expected = ImsiPagingAnalyzer.get_name().into_owned();
        let has = |config: &AnalyzerConfig| {
            Harness::new_with_config(config, &metadata)
                .get_metadata()
                .analyzers
                .iter()
                .any(|a| a.name == expected)
        };
        assert!(has(&AnalyzerConfig {
            imsi_paging: true,
            ..Default::default()
        }));
        assert!(!has(&AnalyzerConfig {
            imsi_paging: false,
            ..Default::default()
        }));
    }

    #[test]
    fn new_with_config_wires_rrc_null_integrity_only_when_enabled() {
        let metadata = DeviceMetadata::default();
        let expected = RrcNullIntegrityAnalyzer.get_name().into_owned();
        let has = |config: &AnalyzerConfig| {
            Harness::new_with_config(config, &metadata)
                .get_metadata()
                .analyzers
                .iter()
                .any(|a| a.name == expected)
        };
        assert!(has(&AnalyzerConfig {
            rrc_null_integrity: true,
            ..Default::default()
        }));
        assert!(!has(&AnalyzerConfig {
            rrc_null_integrity: false,
            ..Default::default()
        }));
    }

    #[test]
    fn new_with_config_wires_cell_consistency_only_when_enabled() {
        let metadata = DeviceMetadata::default();
        let expected = CellConsistencyAnalyzer::default().get_name().into_owned();
        let has = |config: &AnalyzerConfig| {
            Harness::new_with_config(config, &metadata)
                .get_metadata()
                .analyzers
                .iter()
                .any(|a| a.name == expected)
        };
        assert!(has(&AnalyzerConfig {
            cell_consistency: true,
            ..Default::default()
        }));
        assert!(!has(&AnalyzerConfig {
            cell_consistency: false,
            ..Default::default()
        }));
    }

    #[test]
    fn test_analysis_row_deserialize_old_format() {
        let row: AnalysisRow = serde_json::from_value(json!({
            "packet_timestamp": "2023-01-01T00:00:00+00:00",
            "skipped_message_reason": null,
            "events": [
                {
                    "event_type": { "type": "QualitativeWarning", "severity": "High" },
                    "message": "Test warning"
                },
                {
                    "event_type": { "type": "Informational" },
                    "message": "Test info"
                },
                null
            ]
        }))
        .unwrap();

        assert_eq!(row.events[0].as_ref().unwrap().event_type, EventType::High);
        assert_eq!(
            row.events[1].as_ref().unwrap().event_type,
            EventType::Informational
        );
        assert!(row.events[2].is_none());
    }

    #[test]
    fn test_analysis_row_deserialize_new_format() {
        let row: AnalysisRow = serde_json::from_value(json!({
            "packet_timestamp": "2023-01-01T00:00:00+00:00",
            "skipped_message_reason": null,
            "events": [
                { "event_type": "High", "message": "Test warning" },
                { "event_type": "Informational", "message": "Test info" },
                null
            ]
        }))
        .unwrap();

        assert_eq!(row.events[0].as_ref().unwrap().event_type, EventType::High);
        assert_eq!(
            row.events[1].as_ref().unwrap().event_type,
            EventType::Informational
        );
        assert!(row.events[2].is_none());
    }

    use crate::analysis::no_nas_messages::NoNasMessagesAnalyzer;
    use crate::diag::diaglog::{LogBody, Nas4GMessageDirection, Timestamp};

    fn log_message(ts: u64, body: LogBody) -> Message {
        Message::Log {
            pending_msgs: 0,
            outer_length: 0,
            inner_length: 0,
            log_type: 0,
            timestamp: Timestamp { ts },
            body,
        }
    }

    #[test]
    fn protected_nas_log_is_not_replayed_as_plain_and_matches_both_orders() {
        use crate::diag::diaglog::{LogBody, Nas4GMessageDirection};
        let config = AnalyzerConfig {
            nas_reject_identity: true,
            diagnostic_analyzer: false,
            ..Default::default()
        };
        let mut h = Harness::new_with_config(&config, &DeviceMetadata::default());
        let wire = |second, bytes: Vec<u8>| {
            log_message(
                second,
                LogBody::Nas4GMessage {
                    log_type: 0xb0ea,
                    direction: Nas4GMessageDirection::Downlink,
                    ext_header_version: 1,
                    rrc_rel: 15,
                    rrc_version_minor: 0,
                    rrc_version_major: 0,
                    msg: bytes,
                },
            )
        };
        let raw = vec![0x17, 0, 0, 0, 0, 1, 7, 68, 9];
        let row = h.analyze_qmdl_message(Ok(wire(0, raw.clone())));
        assert_eq!(row.get_max_event_type(), EventType::Informational);
        let r = replay_nas(&mut h, true, vec![7, 68, 9], 0);
        assert!(
            r.events
                .iter()
                .flatten()
                .any(|e| e.message.contains("integrity-only"))
        );
        let mut h = Harness::new_with_config(&config, &DeviceMetadata::default());
        let r = replay_nas(&mut h, true, vec![7, 68, 9], 0);
        assert_eq!(r.get_max_event_type(), EventType::Medium);
        let r = h.analyze_qmdl_message(Ok(wire(0, raw)));
        assert!(
            r.events
                .iter()
                .flatten()
                .any(|e| e.message.contains("security evidence"))
        );
        assert_eq!(r.get_max_event_type(), EventType::Informational);
        let r = h.analyze_qmdl_message(Ok(wire(0, vec![0x27, 0, 0, 0, 0, 1, 7, 68, 9])));
        assert!(!r.contains_warnings());
    }
    fn replay_nas(h: &mut Harness, downlink: bool, bytes: Vec<u8>, second: u64) -> AnalysisRow {
        h.analyze_qmdl_message(Ok(log_message(
            (second * 800) << 16,
            LogBody::Nas4GMessage {
                log_type: if downlink { 0xb0ec } else { 0xb0ed },
                direction: if downlink {
                    Nas4GMessageDirection::Downlink
                } else {
                    Nas4GMessageDirection::Uplink
                },
                ext_header_version: 0,
                rrc_rel: 0,
                rrc_version_minor: 0,
                rrc_version_major: 0,
                msg: bytes,
            },
        )))
    }
    fn replay_lpp(h: &mut Harness, downlink: bool, hex: &str, second: u64) -> AnalysisRow {
        let lpp = super::super::test_util::hex(hex);
        let mut msg = vec![
            0x07,
            if downlink { 0x68 } else { 0x69 },
            1,
            0,
            lpp.len() as u8,
        ];
        msg.extend_from_slice(&lpp);
        replay_nas(h, downlink, msg, second)
    }

    #[test]
    fn unified_lpp_replay_groups_both_analyzers_and_preserves_decline_and_reuse() {
        use super::super::lpp::LocationKind;
        let config = AnalyzerConfig {
            lpp_location_request: true,
            lpp_location_tracking: true,
            ..Default::default()
        };
        let mut h = Harness::new_with_config(&config, &DeviceMetadata::default());
        let first = replay_lpp(&mut h, true, "900a20400000", 1);
        assert_eq!(
            first
                .events
                .iter()
                .flatten()
                .filter(|e| e.message.contains("requested this device's location"))
                .count(),
            2
        );
        let a = first.incident.unwrap();
        assert_eq!(a.alert_severity, EventType::Low);
        let periodic = replay_lpp(&mut h, true, "900a20408018", 2)
            .incident
            .unwrap();
        assert_eq!(periodic.incident_id, a.incident_id);
        assert_eq!(periodic.alert_severity, EventType::Medium);
        let repeat = replay_lpp(&mut h, true, "900a20408018", 3)
            .incident
            .unwrap();
        assert_eq!(repeat.alert_severity, EventType::Informational);
        let empty = replay_lpp(&mut h, false, "900b2800", 4);
        assert!(!empty.is_empty(), "informational response must persist");
        let response = empty.incident.unwrap();
        assert_eq!(response.incident_id, a.incident_id);
        let e = response.positioning.unwrap();
        assert_eq!(e.kind, LocationKind::ResponseUnverified);
        assert_eq!(e.response_messages_observed, 1);
        assert_eq!(e.successful_reports, None);
        let new = replay_lpp(&mut h, true, "900a20400000", 5)
            .incident
            .unwrap();
        assert_ne!(new.incident_id, a.incident_id);
        let declined = replay_lpp(&mut h, false, "900b284040", 6).incident.unwrap();
        assert_eq!(new.incident_id, declined.incident_id);
        assert_eq!(declined.positioning.unwrap().declines_observed, 1);
    }

    #[test]
    fn replay_donor_lpp_capability_and_malformed_remain_informational() {
        let config = AnalyzerConfig {
            lpp_location_request: true,
            lpp_location_tracking: true,
            ..Default::default()
        };
        let mut h = Harness::new_with_config(&config, &DeviceMetadata::default());
        for hex in ["90000000", "900a1000", "ff"] {
            let row = replay_lpp(&mut h, true, hex, 1);
            assert_eq!(row.get_max_event_type(), EventType::Informational);
            assert!(!row.is_empty());
        }
    }

    #[test]
    fn production_harness_replays_rrlp_and_orbic_nas_reject() {
        let config = AnalyzerConfig {
            rrlp_location_request: true,
            nas_reject_identity: true,
            ..Default::default()
        };
        let mut h = Harness::new_with_config(&config, &DeviceMetadata::default());
        for (hex, expected) in [
            ("063800046000bc68", EventType::Low),
            ("0638000106", EventType::Informational),
            ("063801020011", EventType::Informational),
        ] {
            let msg = super::super::test_util::hex(hex);
            let row = h.analyze_qmdl_message(Ok(log_message(
                0,
                LogBody::GsmRrSignallingMessage {
                    channel_type: crate::log_codes::SDCCH as u8,
                    message_type: 0x38,
                    length: msg.len() as u8,
                    msg,
                },
            )));
            assert_eq!(row.get_max_event_type(), expected);
        }
        assert_eq!(
            replay_nas(&mut h, true, vec![0x07, 0x44, 0x09], 1).get_max_event_type(),
            EventType::Medium
        );
        assert_eq!(
            replay_nas(&mut h, true, vec![0x07, 0x44, 0x0b], 2).get_max_event_type(),
            EventType::Informational
        );
    }

    // T-OR-124: a complete LTE MAC RACH attempt becomes a GsmtapType::LteMacFramed
    // message, which is intentionally not an RRC/NAS information element. It must
    // be dropped WITHOUT a skip reason (so it stops counting as an unsupported
    // skip in rayhunter-check), not recorded as a skipped-with-reason packet.
    #[test]
    fn lte_mac_framed_is_not_a_counted_skip() {
        use crate::diag::diaglog::mac;
        use crate::test_util::unhexlify;
        use deku::prelude::*;
        // Same SCAT fixture the gsmtap::mac tests use for a complete RACH attempt
        // (packet[0]); it yields a LteMacFramed GSMTAP message.
        let (_sz, mut reader) = unhexlify(
            "0101a06906022400010001071BFF98FF000001231A0400181C010007000600465C80BD0648000000",
        );
        let packet = mac::Packet::from_reader_with_ctx(&mut reader, ()).unwrap();
        let mut harness = Harness::new();
        let row = harness
            .analyze_qmdl_message(Ok(log_message(0, LogBody::LteMacRachResponse { packet })));
        assert!(
            row.skipped_message_reason.is_none(),
            "LteMacFramed must not be a counted (reasoned) skip: {:?}",
            row.skipped_message_reason
        );
    }

    // The upper 48 bits of a Timestamp tick every 1.25ms (see
    // Timestamp::to_datetime), so N * 800 ticks == N seconds.
    const FIVE_MINUTES_TS: u64 = 240_000 << 16;
    // Just under 5 minutes: close enough to the boundary that the final,
    // sub-threshold hop won't be treated as a forward-jump discontinuity.
    const ALMOST_FIVE_MINUTES_TS: u64 = 239_200 << 16;

    #[test]
    fn test_parsed_message_updates_timestamp_without_changing_event_count() {
        let mut harness = Harness::new();
        harness.add_analyzer(Box::new(NoNasMessagesAnalyzer::new()));

        let row =
            harness.analyze_qmdl_message(Ok(log_message(0, LogBody::IpTraffic { msg: vec![] })));
        assert!(row.events.iter().all(|event| event.is_none()));

        let row = harness.analyze_qmdl_message(Ok(log_message(
            ALMOST_FIVE_MINUTES_TS,
            LogBody::IpTraffic { msg: vec![] },
        )));
        assert!(row.events.iter().all(|event| event.is_none()));

        let nas = log_message(
            FIVE_MINUTES_TS,
            LogBody::Nas4GMessage {
                log_type: 0xb0ec,
                direction: Nas4GMessageDirection::Downlink,
                ext_header_version: 0,
                rrc_rel: 0,
                rrc_version_minor: 0,
                rrc_version_major: 0,
                msg: vec![0x07, 0x55, 0x01],
            },
        );
        let row = harness.analyze_qmdl_message(Ok(nas));
        assert_eq!(row.events.len(), 1);
        assert!(row.events.iter().all(|event| event.is_none()));
    }

    #[test]
    fn test_skipped_packet_timestamp_event_includes_packet_suffix() {
        let mut harness = Harness::new();
        harness.add_analyzer(Box::new(NoNasMessagesAnalyzer::new()));

        let row =
            harness.analyze_qmdl_message(Ok(log_message(0, LogBody::IpTraffic { msg: vec![] })));
        assert!(row.events.iter().all(|event| event.is_none()));

        let row = harness.analyze_qmdl_message(Ok(log_message(
            ALMOST_FIVE_MINUTES_TS,
            LogBody::IpTraffic { msg: vec![] },
        )));
        assert!(row.events.iter().all(|event| event.is_none()));

        let row = harness.analyze_qmdl_message(Ok(log_message(
            FIVE_MINUTES_TS,
            LogBody::IpTraffic { msg: vec![] },
        )));
        let event = row.events[0].as_ref().expect("expected a warning event");
        assert!(event.message.ends_with(" (packet 3)"));
    }

    // A test analyzer that echoes an ML1 measurement back as an event, so a test
    // can observe that report_measurement was dispatched with the decoded cell.
    struct MeasurementEcho;
    impl Analyzer for MeasurementEcho {
        fn get_name(&self) -> Cow<'_, str> {
            Cow::from("measurement echo")
        }
        fn get_description(&self) -> Cow<'_, str> {
            Cow::from("test analyzer that echoes ML1 measurements")
        }
        fn get_version(&self) -> u32 {
            0
        }
        fn analyze_information_element(
            &mut self,
            _ie: &InformationElement,
            _packet_num: usize,
            _timestamp: DateTime<FixedOffset>,
        ) -> Option<Event> {
            None
        }
        fn report_measurement(
            &mut self,
            measurement: &Ml1Measurement,
            _packet_num: usize,
            _timestamp: DateTime<FixedOffset>,
        ) -> Option<Event> {
            let message = match measurement {
                Ml1Measurement::ServingCell(c) => format!("serving pci {}", c.pci),
                Ml1Measurement::NeighborCells(n) => format!("{} neighbors", n.cells.len()),
                Ml1Measurement::RachAttempt(_) => "RACH attempt".into(),
            };
            Some(Event {
                event_type: EventType::Informational,
                message,
            })
        }
    }

    use crate::analysis::test_util::{ML1_NEIGHBOR_V4, ML1_SERVING_V4, ml1_log_body};

    fn ml1_serving_body() -> LogBody {
        ml1_log_body(0xb17f, ML1_SERVING_V4)
    }

    fn ml1_neighbor_body() -> LogBody {
        ml1_log_body(0xb180, ML1_NEIGHBOR_V4)
    }

    #[test]
    fn ml1_measurement_log_reaches_report_measurement() {
        let mut harness = Harness::new();
        harness.add_analyzer(Box::new(MeasurementEcho));

        // An ML1 serving-cell log is dispatched to report_measurement with the
        // decoded PCI, not reported as a skipped/unparsed packet.
        let row = harness.analyze_qmdl_message(Ok(log_message(0, ml1_serving_body())));
        let event = row.events[0]
            .as_ref()
            .expect("expected a measurement event");
        assert!(
            event.message.contains("serving pci 214"),
            "{}",
            event.message
        );

        // A non-ML1 log must NOT reach report_measurement.
        let row =
            harness.analyze_qmdl_message(Ok(log_message(0, LogBody::IpTraffic { msg: vec![] })));
        assert!(row.events.iter().all(|event| event.is_none()));
    }

    #[test]
    fn ml1_measurement_logs_still_advance_time_based_analyzers() {
        // Before measurements were plumbed, an ML1 log reached time-based
        // analyzers via report_skipped_packet. The measurement dispatch must not
        // regress that: feeding only ML1 logs across the 5-minute threshold must
        // still make NoNasMessagesAnalyzer fire (its clock was ticked).
        let mut harness = Harness::new();
        harness.add_analyzer(Box::new(NoNasMessagesAnalyzer::new()));

        assert!(
            harness
                .analyze_qmdl_message(Ok(log_message(0, ml1_serving_body())))
                .events
                .iter()
                .all(|e| e.is_none())
        );
        assert!(
            harness
                .analyze_qmdl_message(Ok(log_message(ALMOST_FIVE_MINUTES_TS, ml1_serving_body())))
                .events
                .iter()
                .all(|e| e.is_none())
        );
        let row =
            harness.analyze_qmdl_message(Ok(log_message(FIVE_MINUTES_TS, ml1_serving_body())));
        assert!(
            row.events[0].is_some(),
            "NoNasMessagesAnalyzer should warn after 5 min of ML1-only packets"
        );
    }

    #[test]
    fn ml1_neighbor_log_reaches_report_measurement() {
        let mut harness = Harness::new();
        harness.add_analyzer(Box::new(MeasurementEcho));
        let row = harness.analyze_qmdl_message(Ok(log_message(0, ml1_neighbor_body())));
        let event = row.events[0]
            .as_ref()
            .expect("expected a measurement event");
        assert!(event.message.contains("1 neighbors"), "{}", event.message);
    }

    // An analyzer that OVERRIDES report_measurement handles the ML1 packet once;
    // the default report_skipped_packet delegation does not also fire for it.
    struct CountingMeasurement {
        measurements: Arc<AtomicUsize>,
        skips: Arc<AtomicUsize>,
    }
    impl Analyzer for CountingMeasurement {
        fn get_name(&self) -> Cow<'_, str> {
            Cow::from("counting measurement")
        }
        fn get_description(&self) -> Cow<'_, str> {
            Cow::from("test analyzer")
        }
        fn get_version(&self) -> u32 {
            0
        }
        fn analyze_information_element(
            &mut self,
            _ie: &InformationElement,
            _packet_num: usize,
            _timestamp: DateTime<FixedOffset>,
        ) -> Option<Event> {
            None
        }
        fn report_skipped_packet(&mut self, _timestamp: DateTime<FixedOffset>) -> Option<Event> {
            self.skips.fetch_add(1, Ordering::Relaxed);
            None
        }
        fn report_measurement(
            &mut self,
            _measurement: &Ml1Measurement,
            _packet_num: usize,
            _timestamp: DateTime<FixedOffset>,
        ) -> Option<Event> {
            self.measurements.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    #[test]
    fn overriding_report_measurement_handles_ml1_packet_once() {
        let measurements = Arc::new(AtomicUsize::new(0));
        let skips = Arc::new(AtomicUsize::new(0));
        let mut harness = Harness::new();
        harness.add_analyzer(Box::new(CountingMeasurement {
            measurements: measurements.clone(),
            skips: skips.clone(),
        }));
        harness.analyze_qmdl_message(Ok(log_message(0, ml1_serving_body())));
        assert_eq!(
            measurements.load(Ordering::Relaxed),
            1,
            "measurement delivered once"
        );
        assert_eq!(
            skips.load(Ordering::Relaxed),
            0,
            "overrider is not also told the packet was skipped"
        );
    }
}
