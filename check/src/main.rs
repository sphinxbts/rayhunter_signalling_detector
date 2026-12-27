use chrono::{DateTime, FixedOffset};
use clap::Parser;
use log::{debug, error, info, warn};
use pcap_file_tokio::pcapng::{Block, PcapNgReader};
use rayhunter::{
    DeviceMetadata,
    analysis::analyzer::{AnalysisRow, AnalyzerConfig, Event, EventType, Harness},
    gsmtap::parser as gsmtap_parser,
    pcap::GsmtapPcapWriter,
    qmdl::QmdlMessageReader,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
};
use tokio::fs::File;
use walkdir::WalkDir;

use crate::json::IncrementalJsonWriter;

mod json;
mod null_paging_fixture;

#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
    #[arg(short = 'p', long, help = "A file or directory of packet captures")]
    path: PathBuf,

    #[arg(long, conflicts_with_all = ["pcapify", "show_skipped", "config"], help = "Replay a synthetic normalized null-paging JSON fixture; NOT QMDL/PCAP or a device-verified report")]
    null_paging_fixture: bool,

    #[arg(short = 'P', long, help = "Convert qmdl files to pcap after analysis")]
    pcapify: bool,

    #[arg(long, help = "Show why some packets were skipped during analysis")]
    show_skipped: bool,

    #[arg(short = 'j', long, help = "Output report to a JSON file")]
    json: Option<PathBuf>,

    #[arg(
        long,
        help = "Path to a rayhunter config file whose [analyzers] table selects which \
                analyzers run (default: the built-in defaults). Use this to re-analyze \
                captures with detectors that are off by default."
    )]
    config: Option<PathBuf>,

    #[arg(short, long, help = "Only print warnings/errors to stdout")]
    quiet: bool,

    #[arg(short, long, help = "Show debug messages")]
    debug: bool,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct EventWithTimestamp {
    timestamp: DateTime<FixedOffset>,
    /// Name of the analyzer that produced this event, so a consumer can
    /// attribute a firing without matching on the message text.
    analyzer: String,
    event: Event,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    incident: Option<rayhunter::analysis::incidents::IncidentObservation>,
}

/// Analyzers whose firing means the network obtained or targeted a UE's
/// PERMANENT identity (IMSI/IMEI), the exposure T-OR-060 summarises per
/// recording. Matched by analyzer name (`Analyzer::get_name`).
const IDENTITY_EXPOSURE_ANALYZERS: &[&str] = &[
    "Identity (IMSI or IMEI) requested in suspicious manner",
    "Permanent identity disclosure",
    "IMSI paging",
];

#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
struct Report {
    skipped_reasons: HashMap<String, u32>,
    events: Vec<EventWithTimestamp>,
    total_messages: u32,
    warnings: u32,
    #[serde(default)]
    logical_warning_incidents: u32,
    #[serde(default)]
    coverage: Vec<rayhunter::analysis::coverage::AnalyzerCoverage>,
    #[serde(skip)]
    seen_warning_incidents: std::collections::HashSet<usize>,
    skipped: u32,
    /// Per-recording count of permanent-identity-exposure events, keyed by
    /// analyzer name (T-OR-060). `seed_identity_exposure` inserts a `0` entry for
    /// every exposure analyzer ENABLED in the run, so a clean monitored recording
    /// has explicit `0`s and the map is empty only when NO exposure analyzer was
    /// active -- do not read `is_empty()` as "no exposure". The count sums
    /// analyzer events and is NOT deduplicated per identity exchange (a suspicious
    /// Identity Request + Response increments both the IMSI-requested and
    /// identity-disclosure analyzers).
    #[serde(default)]
    identity_exposure: BTreeMap<String, u32>,
    file_path: String,
}

impl Report {
    fn new(file_path: &str) -> Self {
        Report {
            file_path: file_path.to_string(),
            ..Default::default()
        }
    }

    /// Seed a `0` identity-exposure entry for each identity-exposure analyzer
    /// that is actually ENABLED in this run, so an enabled-but-clean recording
    /// (explicit `0`) is distinguishable from one where the exposure analyzers
    /// were never active (the key absent).
    fn seed_identity_exposure(&mut self, analyzer_names: &[String]) {
        for name in analyzer_names {
            if IDENTITY_EXPOSURE_ANALYZERS.contains(&name.as_str()) {
                self.identity_exposure.entry(name.clone()).or_insert(0);
            }
        }
    }

    fn process_row(&mut self, row: AnalysisRow, analyzer_names: &[String]) {
        self.total_messages += 1;
        if let Some(incident) = &row.incident
            && incident.severity > EventType::Informational
            && self.seen_warning_incidents.insert(incident.incident_id)
        {
            self.logical_warning_incidents += 1;
        }
        if let Some(reason) = row.skipped_message_reason {
            *self.skipped_reasons.entry(reason).or_insert(0) += 1;
            self.skipped += 1;
        }
        for (i, event) in row
            .events
            .into_iter()
            .enumerate()
            .filter_map(|(i, e)| e.map(|event| (i, event)))
            .chain(
                row.additional_events
                    .into_iter()
                    .map(|e| (e.analyzer_index, e.event)),
            )
        {
            let Some(timestamp) = row.packet_timestamp else {
                continue;
            };
            // row.events is indexed by analyzer, so index i names the source.
            let analyzer = analyzer_names
                .get(i)
                .cloned()
                .unwrap_or_else(|| format!("analyzer_{i}"));
            match event.event_type {
                EventType::Informational => {
                    info!("{}: INFO - {} {}", self.file_path, timestamp, event.message,);
                }
                EventType::Low | EventType::Medium | EventType::High => {
                    warn!(
                        "{}: WARNING (Severity: {:?}) - {} {}",
                        self.file_path, event.event_type, timestamp, event.message,
                    );
                    self.warnings += 1;
                }
            }
            if IDENTITY_EXPOSURE_ANALYZERS.contains(&analyzer.as_str()) {
                *self.identity_exposure.entry(analyzer.clone()).or_insert(0) += 1;
            }
            self.events.push(EventWithTimestamp {
                timestamp,
                analyzer,
                event,
                incident: row.incident.clone(),
            });
        }
    }

    fn print_summary(&self, show_skipped: bool) {
        if show_skipped && self.skipped > 0 {
            info!("{}: messages skipped:", self.file_path);
            for (reason, count) in self.skipped_reasons.iter() {
                info!("    - {count}: \"{reason}\"");
            }
        }
        info!(
            "{}: {} messages analyzed, {} warnings, {} messages skipped",
            self.file_path, self.total_messages, self.warnings, self.skipped
        );
        if !self.identity_exposure.is_empty() {
            let total: u32 = self.identity_exposure.values().sum();
            let breakdown = self
                .identity_exposure
                .iter()
                .map(|(name, count)| format!("{name}: {count}"))
                .collect::<Vec<_>>()
                .join(", ");
            // The map holds a key for every ENABLED exposure analyzer (seeded to
            // 0), so a total of 0 means "monitored, none seen" rather than
            // "not monitored".
            info!(
                "{}: permanent-identity exposure: {total} event(s) from {} active identity analyzer(s) ({breakdown})",
                self.file_path,
                self.identity_exposure.len()
            );
        }
    }
}

/// Load the analyzer selection from a rayhunter config file's `[analyzers]`
/// table, or the built-in defaults when no `--config` is given. Without this,
/// the tool always runs `AnalyzerConfig::default()` and silently skips every
/// analyzer that is off by default, so offline re-analysis cannot exercise them
/// (T-OR-113). Unknown keys in the file are ignored, so a full device
/// `config.toml` works as-is.
fn load_analyzer_config(path: Option<&std::path::Path>) -> Result<AnalyzerConfig, String> {
    let Some(path) = path else {
        return Ok(AnalyzerConfig::default());
    };
    // No #[serde(default)] on `analyzers`: a --config that lacks an [analyzers]
    // table must fail closed, not silently fall back to the defaults (the very
    // default-only behavior this flag exists to avoid). Individual analyzer keys
    // still default via AnalyzerConfig's own #[serde(default)]. Unknown top-level
    // keys are ignored, so a full device config.toml works as --config.
    #[derive(Deserialize)]
    struct ConfigFile {
        analyzers: AnalyzerConfig,
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read --config {}: {e}", path.display()))?;
    let parsed: ConfigFile = toml::from_str(&text).map_err(|e| {
        format!(
            "cannot parse --config {} (it must contain an [analyzers] table): {e}",
            path.display()
        )
    })?;
    Ok(parsed.analyzers)
}

/// The ordered analyzer names for a harness. `AnalysisRow::events` is indexed by
/// analyzer position, so `Report::process_row` uses this to label each event.
fn analyzer_names(harness: &Harness) -> Vec<String> {
    harness
        .get_metadata()
        .analyzers
        .iter()
        .map(|a| a.name.clone())
        .collect()
}

async fn analyze_pcap(
    pcap_path: &str,
    show_skipped: bool,
    config: &AnalyzerConfig,
    json_writer: Option<&mut IncrementalJsonWriter<File>>,
) {
    let mut harness = Harness::new_with_config(config, &DeviceMetadata::default());
    harness.set_capture_coverage(config, false, true);
    let analyzer_names = analyzer_names(&harness);
    let pcap_file = &mut File::open(&pcap_path).await.expect("failed to open file");
    let mut pcap_reader = PcapNgReader::new(pcap_file)
        .await
        .expect("failed to read PCAP file");
    let mut report = Report::new(pcap_path);
    report.coverage = harness.get_metadata().coverage;
    report.seed_identity_exposure(&analyzer_names);
    while let Some(Ok(block)) = pcap_reader.next_block().await {
        let row = match block {
            Block::EnhancedPacket(packet) => harness.analyze_pcap_packet(packet),
            other => {
                debug!("{pcap_path}: skipping pcap packet {other:?}");
                continue;
            }
        };
        report.process_row(row, &analyzer_names);
    }
    let end = harness.finish();
    if !end.is_empty() {
        report.process_row(end, &analyzer_names);
    }
    report.print_summary(show_skipped);
    if let Some(writer) = json_writer {
        writer
            .write_report(&report)
            .await
            .expect("failed to write report to JSON");
    }
}

async fn analyze_qmdl(
    qmdl_path: &str,
    show_skipped: bool,
    config: &AnalyzerConfig,
    json_writer: Option<&mut IncrementalJsonWriter<File>>,
) {
    let mut harness = Harness::new_with_config(config, &DeviceMetadata::default());
    let analyzer_names = analyzer_names(&harness);
    let qmdl_file = &mut File::open(&qmdl_path).await.expect("failed to open file");
    let mut qmdl_reader = QmdlMessageReader::new(qmdl_file)
        .await
        .expect("failed to open QmdlReader");
    let mut report = Report::new(qmdl_path);
    report.coverage = harness.get_metadata().coverage;
    report.seed_identity_exposure(&analyzer_names);
    while let Some(maybe_message) = qmdl_reader
        .get_next_message()
        .await
        .expect("failed to get message")
    {
        report.process_row(harness.analyze_qmdl_message(maybe_message), &analyzer_names);
    }
    let end = harness.finish();
    if !end.is_empty() {
        report.process_row(end, &analyzer_names);
    }
    report.print_summary(show_skipped);
    if let Some(writer) = json_writer {
        writer
            .write_report(&report)
            .await
            .expect("failed to write report to JSON");
    }
}

async fn pcapify(qmdl_path: &PathBuf) {
    let qmdl_file = &mut File::open(&qmdl_path)
        .await
        .expect("failed to open qmdl file");
    let mut qmdl_reader = QmdlMessageReader::new(qmdl_file)
        .await
        .expect("failed to open QmdlReader");
    let mut pcap_path = qmdl_path.clone();
    pcap_path.set_extension("pcapng");
    let pcap_file = &mut File::create(&pcap_path)
        .await
        .expect("failed to open pcap file");
    let mut pcap_writer = GsmtapPcapWriter::new(pcap_file).await.unwrap();
    pcap_writer.write_iface_header().await.unwrap();
    while let Some(maybe_message) = qmdl_reader
        .get_next_message()
        .await
        .expect("failed to get message")
    {
        if let Ok(msg) = maybe_message
            && let Ok(Some((timestamp, parsed))) = gsmtap_parser::parse(msg)
        {
            pcap_writer
                .write_gsmtap_message(parsed, timestamp, None)
                .await
                .expect("failed to write");
        }
    }
    info!("wrote pcap to {:?}", pcap_path);
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    if args.null_paging_fixture {
        if let Err(e) = null_paging_fixture::run(&args.path, args.json.as_deref()) {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return;
    }
    let level = if args.debug {
        log::LevelFilter::Debug
    } else if args.quiet {
        log::LevelFilter::Warn
    } else {
        log::LevelFilter::Info
    };
    rayhunter::init_logging(level);

    let analyzer_config = match load_analyzer_config(args.config.as_deref()) {
        Ok(config) => config,
        Err(e) => {
            error!("{e}");
            std::process::exit(2);
        }
    };
    let harness = Harness::new_with_config(&analyzer_config, &DeviceMetadata::default());
    let metadata = harness.get_metadata();
    info!("Analyzers:");
    for analyzer in &metadata.analyzers {
        info!(
            "    - {} (v{}): {}",
            analyzer.name, analyzer.version, analyzer.description
        );
    }

    let mut json_writer = None;
    if let Some(json_path) = &args.json {
        let json_file = File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(json_path)
            .await
            .expect("failed to create JSON output file");
        let check_path_str = args.path.to_string_lossy();
        json_writer = Some(
            IncrementalJsonWriter::new(json_file, &check_path_str, &metadata)
                .await
                .expect("failed to create JSON writer"),
        );
    }

    for maybe_entry in WalkDir::new(&args.path) {
        let Ok(entry) = maybe_entry else {
            error!("failed to open dir entry {maybe_entry:?}");
            continue;
        };
        let name = entry.file_name();
        let name_str = name.to_str().unwrap();
        let path = entry.path();
        let path_str = path.to_str().unwrap();
        if name_str.ends_with(".qmdl") || name_str.ends_with(".qmdl.gz") {
            info!("**** Beginning analysis of {name_str}");
            analyze_qmdl(
                path_str,
                args.show_skipped,
                &analyzer_config,
                json_writer.as_mut(),
            )
            .await;
            if args.pcapify {
                pcapify(&path.to_path_buf()).await;
            }
        } else if name_str.ends_with(".pcap") || name_str.ends_with(".pcapng") {
            // TODO: if we've already analyzed a QMDL, skip its corresponding pcap
            info!("**** Beginning analysis of {name_str}");
            analyze_pcap(
                path_str,
                args.show_skipped,
                &analyzer_config,
                json_writer.as_mut(),
            )
            .await;
        }
    }

    if let Some(writer) = json_writer {
        // if we have a json_writer, we also have args.json
        info!("Writing report to {:?}", args.json.unwrap());
        writer
            .finish()
            .await
            .expect("failed to finish writing to JSON file");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::DateTime;

    #[test]
    fn process_row_records_skip_reason_and_event() {
        let mut report = Report::new("test");
        report.process_row(
            AnalysisRow {
                packet_timestamp: Some(
                    DateTime::parse_from_rfc3339("2025-01-01T00:00:00+00:00").unwrap(),
                ),
                skipped_message_reason: Some("parse error".to_string()),
                additional_events: vec![],
                incident: None,
                events: vec![Some(Event {
                    event_type: EventType::Low,
                    message: "warning".to_string(),
                })],
            },
            &["TestAnalyzer".to_string()],
        );

        assert_eq!(report.skipped, 1);
        assert_eq!(report.skipped_reasons["parse error"], 1);
        assert_eq!(report.warnings, 1);
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].analyzer, "TestAnalyzer");
        // A non-identity analyzer does not count toward identity exposure.
        assert!(report.identity_exposure.is_empty());
    }

    fn id_row(ts: &str, msg: &str) -> AnalysisRow {
        AnalysisRow {
            packet_timestamp: Some(DateTime::parse_from_rfc3339(ts).unwrap()),
            skipped_message_reason: None,
            incident: None,
            additional_events: vec![],
            events: vec![Some(Event {
                event_type: EventType::Medium,
                message: msg.to_string(),
            })],
        }
    }

    #[test]
    fn identity_exposure_tally_counts_only_identity_analyzers() {
        let mut report = Report::new("test");
        // Two identity-exposure analyzers fire; a non-identity one does not count.
        report.process_row(
            id_row("2025-01-01T00:00:00+00:00", "imsi"),
            &["Permanent identity disclosure".to_string()],
        );
        report.process_row(
            id_row("2025-01-01T00:00:01+00:00", "imsi again"),
            &["Permanent identity disclosure".to_string()],
        );
        report.process_row(
            id_row("2025-01-01T00:00:02+00:00", "paged"),
            &["IMSI paging".to_string()],
        );
        report.process_row(
            id_row("2025-01-01T00:00:03+00:00", "downgrade"),
            &["Inter-RAT downgrade".to_string()],
        );

        assert_eq!(report.identity_exposure["Permanent identity disclosure"], 2);
        assert_eq!(report.identity_exposure["IMSI paging"], 1);
        assert_eq!(report.identity_exposure.len(), 2);
        assert!(!report.identity_exposure.contains_key("Inter-RAT downgrade"));
    }

    #[test]
    fn identity_exposure_names_match_real_analyzer_names() {
        // Guard against a typo or an upstream rename silently zeroing the tally:
        // every name in IDENTITY_EXPOSURE_ANALYZERS must be a real analyzer name
        // in a harness with those analyzers enabled. (AnalyzerConfig, Harness and
        // DeviceMetadata come from `use super::*`.)
        let config = AnalyzerConfig {
            imsi_requested: true,
            identity_disclosure: true,
            imsi_paging: true,
            ..Default::default()
        };
        let harness = Harness::new_with_config(&config, &DeviceMetadata::default());
        let names = analyzer_names(&harness);
        for expected in IDENTITY_EXPOSURE_ANALYZERS {
            assert!(
                names.iter().any(|n| n == expected),
                "IDENTITY_EXPOSURE_ANALYZERS entry {expected:?} does not match any analyzer name; \
                 an analyzer was renamed",
            );
        }
    }

    #[test]
    fn identity_exposure_seeds_zero_for_enabled_analyzers() {
        // An enabled-but-clean recording keeps explicit 0 entries (distinct from
        // an unmonitored recording, where the keys are absent).
        let mut report = Report::new("test");
        report.seed_identity_exposure(&[
            "IMSI paging".to_string(),
            "Inter-RAT downgrade".to_string(),
        ]);
        assert_eq!(report.identity_exposure.get("IMSI paging"), Some(&0));
        assert!(!report.identity_exposure.contains_key("Inter-RAT downgrade"));
    }

    #[test]
    fn identity_exposure_counts_informational_events_too() {
        // The tally counts any event from an exposure analyzer, regardless of
        // severity (these analyzers emit warning-level events, but the count is
        // not gated on severity, unlike `warnings`).
        let mut report = Report::new("test");
        let mut row = id_row("2025-01-01T00:00:00+00:00", "info exposure");
        row.events[0].as_mut().unwrap().event_type = EventType::Informational;
        report.process_row(row, &["IMSI paging".to_string()]);
        assert_eq!(report.identity_exposure["IMSI paging"], 1);
        assert_eq!(report.warnings, 0, "Informational is not a warning");
    }
}
