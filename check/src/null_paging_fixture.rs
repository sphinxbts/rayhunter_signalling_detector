//! Explicitly separate synthetic replay from QMDL/PCAP analysis. No adapter
//! currently converts live modem packets to these normalized assertions.
use std::{fs::File, io::Read, path::Path};

use rayhunter::analysis::null_paging::{Finding, LIVE_AVAILABLE, Record, SessionTracker};
use serde::{Deserialize, Serialize};

const MAX_FIXTURE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema_version: u32,
    evidence_level: EvidenceLevel,
    observations: Vec<Record>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum EvidenceLevel {
    Synthetic,
}

#[derive(Debug, Serialize)]
struct Report {
    schema_version: u32,
    evidence_level: EvidenceLevel,
    live_available: bool,
    observations: usize,
    events: Vec<Finding>,
}

fn analyze_fixture(data: &[u8]) -> Result<Report, String> {
    let fixture: Fixture = serde_json::from_slice(data)
        .map_err(|e| format!("invalid synthetic null-paging fixture: {e}"))?;
    if fixture.schema_version != 1 {
        return Err("unsupported null-paging fixture schema version".into());
    }
    let mut tracker = SessionTracker::default();
    let observations = fixture.observations.len();
    let events = fixture
        .observations
        .into_iter()
        .filter_map(|observation| tracker.observe(observation))
        .collect();
    Ok(Report {
        schema_version: 1,
        evidence_level: fixture.evidence_level,
        live_available: LIVE_AVAILABLE,
        observations,
        events,
    })
}

pub fn run(path: &Path, output: Option<&Path>) -> Result<(), String> {
    let file = File::open(path).map_err(|e| format!("cannot open fixture: {e}"))?;
    let mut data = Vec::new();
    file.take(MAX_FIXTURE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("cannot read fixture: {e}"))?;
    if data.len() as u64 > MAX_FIXTURE_BYTES {
        return Err("null-paging fixture exceeds 4 MiB".into());
    }
    // Parse the entire document before emitting anything. A truncated or
    // malformed fixture must never produce a partial synthetic report.
    let report = analyze_fixture(&data)?;
    let mut json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    json.push('\n');
    if let Some(output) = output {
        // Avoid accidentally replacing the source fixture (or any other file).
        use std::io::Write;
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .open(output)
            .map_err(|e| format!("cannot create new fixture report: {e}"))?;
        file.write_all(json.as_bytes())
            .map_err(|e| format!("cannot write report: {e}"))?;
    } else {
        print!("{json}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rayhunter::analysis::null_paging::EVENT_ID;

    const EXAMPLE: &str = include_str!("../fixtures/null-paging-synthetic.json");

    #[test]
    fn synthetic_fixture_replays_one_low_confidence_event() {
        let report = analyze_fixture(EXAMPLE.as_bytes()).unwrap();
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].event_id, EVENT_ID);
        assert!(!report.live_available);
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["evidence_level"], "synthetic");
        assert_eq!(json["events"][0]["severity"], "Low");
        assert_eq!(json["events"][0]["session_id"], 1);
    }

    #[test]
    fn malformed_truncated_or_unlabeled_input_is_rejected() {
        assert!(analyze_fixture(&EXAMPLE.as_bytes()[..EXAMPLE.len() / 2]).is_err());
        assert!(
            analyze_fixture(EXAMPLE.replace("synthetic", "device_verified").as_bytes()).is_err()
        );
        assert!(
            analyze_fixture(
                EXAMPLE
                    .replace("\"schema_version\": 1", "\"schema_version\": 2")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(analyze_fixture(EXAMPLE.replace("\"call\": true,", "").as_bytes()).is_err());
    }
}
