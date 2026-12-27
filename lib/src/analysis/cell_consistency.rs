//! Flags an E-UTRAN cell that advertises the same cell identity (ECGI) with two
//! different tracking area codes within one recording.
//!
//! A real eNB cell has one fixed (ECGI, TAC): the ECGI identifies the cell and
//! the TAC the tracking area it belongs to. A false base station that clones a
//! legitimate cell's ECGI, or rotates the TAC to evade correlation, advertises
//! the same ECGI under two TACs in one recording. This corroborates the NAS/RRC
//! detectors on the same cell rather than standing alone, so it is Low and off
//! by default pending T-OR-061 calibration.
//!
//! The cell key is the full ECGI -- primary PLMN (MCC+MNC) plus the 28-bit
//! `cellIdentity` -- because `cellIdentity` is only unique within a PLMN, so two
//! PLMNs (roaming, border areas) can legitimately share one `cellIdentity`.
//! A SIB1 whose primary PLMN is missing its mandatory MCC (TS 36.331 6.2.2) is
//! skipped rather than tracked under a partial key.
//!
//! State is per recording: for each ECGI, the first TAC seen or a "reported"
//! marker (so each mismatch fires once, not on every repeated SIB1), in one
//! bounded map so a long recording or a SIB1 flood of untrusted broadcast
//! identities cannot exhaust memory on the device.
//!
//! Limitations (tracked under T-OR-118):
//! - Correlating the ECGI with the serving PCI (an ML1 measurement) is deferred:
//!   a serving measurement cannot be reliably attributed to a cell across
//!   idle-mode reselection without the per-SIB1 PCI or calibrated hysteresis.
//! - Only the FIRST PLMN of a RAN-shared (MOCN) `plmn-IdentityList` is keyed, so
//!   a clone that reorders the list would not match the original ECGI.
//! - Past `MAX_TRACKED_CELLS` distinct cells the analyzer stops tracking NEW
//!   cells for the rest of the recording (already-tracked cells still fire), so
//!   a pre-flood of bogus SIB1s can blind it. A one-shot Informational event
//!   marks when the cap is hit so the blind spot is visible; bounded eviction is
//!   future work.
//!
//! **New serving cell after the initial search (v1, T-OR-132).** A SIB1 is
//! decoded for the cell the modem camps on (and, during cell search, the
//! candidates it reads). A cold boot reads many: 9 cells over 6 tracking areas
//! on 4 bands within about 2 minutes on this unit (2026-12-10 captures), so
//! everything in the first `STARTUP_GRACE` after the recording's first SIB1 is
//! the initial search and is only learned. After that, a cell (ECGI) not seen
//! before in the recording is reported once, as Informational: a false base
//! station needs the UE to camp on a new cell, but a moving UE, a coverage
//! change or a reselection between co-sited carriers also produces one, so it
//! is a timeline marker for corroboration, never a warning. Even this
//! stationary unit produced 11 across its 52-recording corpus (about two weeks;
//! reselections and re-scans after a coverage loss, some within seconds of each
//! other), though none in a 72 h run on one cell. At most `MAX_NEW_CELL_REPORTS`
//! are reported per recording, then one note that further ones are not.
//! Keying on the ECGI (not the PCI) matters: this unit's serving PCI is reused
//! on a second carrier. A timestamp earlier than the first SIB1 (the device
//! clock stepped back) restarts the grace window.
//!
//! **SIB2 changed without a new value tag (v2, T-OR-134).** A cell may change
//! its system information only together with `systemInfoValueTag` in SIB1
//! (TS 36.331 5.2.1.3): that tag is how a UE knows to re-read it. After the
//! initial search, the SIB2 the modem decodes right after a cell's SIB1 is
//! fingerprinted per (ECGI, value tag); a different SIB2 under the same tag is a
//! specification violation a real eNB does not commit, and that a clone or a
//! parameter-spoofing transmitter can. It is Low and fires once per cell. A new
//! value tag starts a new fingerprint. SIB2s before the first SIB1, or during
//! the initial search (when SIB1 and SIB2 may come from different cells), are
//! not judged.
//!
//! Privacy: compares the ECGI, TAC and SIB2 content but never puts any of them
//! in an event; it reports only that a mismatch or a new cell occurred.

use std::borrow::Cow;
use std::collections::HashMap;

use chrono::{DateTime, FixedOffset};
use telcom_parser::lte_rrc::{
    BCCH_DL_SCH_MessageType, BCCH_DL_SCH_MessageType_c1, MCC_MNC_Digit, PLMN_Identity,
    SystemInformation_r8_IEsSib_TypeAndInfo_Entry, SystemInformationBlockType2,
    SystemInformationCriticalExtensions,
};

use super::analyzer::{Analyzer, Event, EventType};
use super::information_element::{InformationElement, LteInformationElement};

/// Cap on distinct ECGIs tracked in one recording. Keys come from untrusted OTA
/// SIB1 broadcasts (2^28 cell identities per PLMN), so the map stops tracking
/// new cells past this to bound memory on the MDM9207.
const MAX_TRACKED_CELLS: usize = 4096;
const STARTUP_GRACE_SECONDS: i64 = 300;
const MAX_NEW_CELL_REPORTS: u32 = 32;
const SIB2_PAIRING_MILLIS: i64 = 2000;
const SIB2_BASELINE_SECONDS: i64 = 3 * 3600;
struct Sib2State {
    tag: u8,
    fingerprint: Option<(u64, DateTime<FixedOffset>)>,
    reported: bool,
}

/// A cell's global identity, as a small `Copy` key (no per-SIB1 heap churn).
/// MCC is 3 digits; MNC is 2 or 3, so `mnc_len` keeps `01` distinct from `001`.
/// Never logged.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Ecgi {
    mcc: [u8; 3],
    mnc: [u8; 3],
    mnc_len: u8,
    eci: u32,
}

impl Ecgi {
    /// Build an ECGI from a SIB1 primary PLMN and 28-bit cell identity, or `None`
    /// if the PLMN is malformed (MCC absent/not 3 digits, MNC not 2-3 digits).
    fn new(plmn: &PLMN_Identity, eci: u32) -> Option<Self> {
        let mcc_digits = plmn.mcc.as_ref()?;
        if mcc_digits.0.len() != 3 {
            return None;
        }
        let mut mcc = [0u8; 3];
        for (slot, MCC_MNC_Digit(n)) in mcc.iter_mut().zip(&mcc_digits.0) {
            *slot = *n;
        }
        let mnc_len = plmn.mnc.0.len();
        if mnc_len != 2 && mnc_len != 3 {
            return None;
        }
        let mut mnc = [0u8; 3];
        for (slot, MCC_MNC_Digit(n)) in mnc.iter_mut().zip(&plmn.mnc.0) {
            *slot = *n;
        }
        Some(Ecgi {
            mcc,
            mnc,
            mnc_len: mnc_len as u8,
            eci,
        })
    }
}

/// A fingerprint of a SIB2's content: a hash of its UPER re-encoding, so equal
/// SIB2s always match. Not its `Debug` text: `bitvec` prints a heap address
/// there, so two identical broadcasts could differ and fire a false alert
/// (T-OR-224). `None` when the SIB2 does not re-encode; the check is then
/// skipped. The hash is only compared within one run, never stored or reported.
fn fingerprint(sib2: &SystemInformationBlockType2) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let bytes = match telcom_parser::encode(sib2) {
        Ok(bytes) => bytes,
        Err(err) => {
            // Logged without the cell or the bytes: the check is skipped, visibly.
            log::debug!(
                "cell_consistency: a SIB2 did not re-encode, so its check is skipped: {err}"
            );
            return None;
        }
    };
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    Some(hasher.finish())
}

/// Per-cell state: the first TAC seen, or already reported inconsistent.
enum CellState {
    Seen(u16),
    Reported,
}

#[derive(Default)]
pub struct CellConsistencyAnalyzer {
    cells: HashMap<Ecgi, CellState>,
    /// Set once the cap is hit, so the saturation diagnostic fires only once.
    saturated_reported: bool,
    /// Timestamp of the first SIB1 in the recording (start of the grace window).
    first_sib1: Option<DateTime<FixedOffset>>,
    /// New-cell reports made so far (bounded by `MAX_NEW_CELL_REPORTS`).
    new_cell_reports: u32,
    /// The cell whose SIB1 was decoded last and when, until a SIB2 is paired
    /// with it (each SIB1 pairs with at most one SIB2).
    last_sib1: Option<(Ecgi, DateTime<FixedOffset>)>,
    /// SIB2 fingerprints per cell (same cap as `cells`).
    sib2: HashMap<Ecgi, Sib2State>,
}

impl CellConsistencyAnalyzer {
    fn event() -> Event {
        Event {
            event_type: EventType::Low,
            message: "A cell announced the same identity (ECGI) with two different tracking area \
                      codes within one recording. A real cell has one fixed tracking area; a \
                      mismatch can be identity cloning or tracking-area rotation by a false base \
                      station"
                .to_string(),
        }
    }

    fn new_cell_event() -> Event {
        Event {
            event_type: EventType::Informational,
            message: format!(
                "A cell not seen earlier in this recording became the camped cell more than \
                 {} minutes after the initial cell search. Expected when the unit moves; on a \
                 stationary unit it can mark a new transmitter",
                STARTUP_GRACE_SECONDS / 60
            ),
        }
    }

    fn new_cell_cap_event() -> Event {
        Event {
            event_type: EventType::Informational,
            message: format!(
                "{MAX_NEW_CELL_REPORTS} new cells reported in this recording; further new cells \
                 are not reported"
            ),
        }
    }

    /// Whether `timestamp` is past the initial-search grace window, without
    /// starting it: before the first SIB1 (or after the clock stepped back
    /// past it) the search has not ended.
    fn grace_over(&self, timestamp: DateTime<FixedOffset>) -> bool {
        matches!(self.first_sib1, Some(first) if timestamp >= first
            && (timestamp - first).num_seconds() >= STARTUP_GRACE_SECONDS)
    }

    /// Whether `timestamp` is past the initial-search grace window, starting the
    /// window at the first SIB1 (and restarting it if the clock steps back).
    /// Only a SIB1 calls this; a SIB2 reads the window with `grace_over`.
    fn past_grace(&mut self, timestamp: DateTime<FixedOffset>) -> bool {
        match self.first_sib1 {
            Some(first) if timestamp >= first => {
                (timestamp - first).num_seconds() >= STARTUP_GRACE_SECONDS
            }
            _ => {
                self.first_sib1 = Some(timestamp);
                false
            }
        }
    }

    /// The report for a newly learned cell after the grace window, if any is due.
    fn report_new_cell(&mut self) -> Option<Event> {
        self.new_cell_reports = self.new_cell_reports.saturating_add(1);
        match self.new_cell_reports {
            n if n <= MAX_NEW_CELL_REPORTS => Some(Self::new_cell_event()),
            n if n == MAX_NEW_CELL_REPORTS + 1 => Some(Self::new_cell_cap_event()),
            _ => None,
        }
    }

    fn sib2_event() -> Event {
        Event {
            event_type: EventType::Low,
            message: "A cell changed its SIB2 radio parameters without changing its SIB1 \
                      systemInfoValueTag. A real cell bumps the tag whenever its system \
                      information changes; an unannounced change can be a cloned or spoofing \
                      transmitter"
                .to_string(),
        }
    }

    /// Track the value tag announced in a cell's SIB1.
    fn note_value_tag(&mut self, ecgi: Ecgi, tag: u8, timestamp: DateTime<FixedOffset>) {
        self.last_sib1 = Some((ecgi, timestamp));
        if let Some(state) = self.sib2.get_mut(&ecgi) {
            if state.tag != tag {
                // A new system-information version: a fresh fingerprint.
                state.tag = tag;
                state.fingerprint = None;
            }
        } else if self.sib2.len() < MAX_TRACKED_CELLS {
            self.sib2.insert(
                ecgi,
                Sib2State {
                    tag,
                    fingerprint: None,
                    reported: false,
                },
            );
        }
    }

    /// Compare a SIB2 with the fingerprint for the cell whose SIB1 came just
    /// before it, under that SIB1's value tag. Nothing is learned or judged
    /// during the initial search, for a SIB2 with no recent SIB1, or for a
    /// second SIB2 after the same SIB1 (it may be another cell's).
    fn check_sib2(&mut self, fingerprint: u64, timestamp: DateTime<FixedOffset>) -> Option<Event> {
        let (ecgi, sib1_time) = self.last_sib1.take()?;
        if !self.grace_over(timestamp) {
            return None;
        }
        let gap = timestamp
            .signed_duration_since(sib1_time)
            .num_milliseconds();
        if !(0..=SIB2_PAIRING_MILLIS).contains(&gap) {
            return None;
        }
        let state = self.sib2.get_mut(&ecgi)?;
        match state.fingerprint {
            Some((seen, learned))
                if timestamp >= learned
                    && (timestamp - learned).num_seconds() < SIB2_BASELINE_SECONDS =>
            {
                if seen != fingerprint && !state.reported {
                    state.reported = true;
                    Some(Self::sib2_event())
                } else {
                    None
                }
            }
            // No baseline yet, or an expired one (or the clock stepped back):
            // learn this one.
            _ => {
                state.fingerprint = Some((fingerprint, timestamp));
                None
            }
        }
    }

    fn saturation_event() -> Event {
        Event {
            event_type: EventType::Informational,
            message: format!(
                "Cell-identity tracking saturated at {MAX_TRACKED_CELLS} cells in this recording; \
                 new cells are no longer checked for consistency (a long recording or a SIB1 \
                 identity flood)"
            ),
        }
    }
}

impl Analyzer for CellConsistencyAnalyzer {
    fn get_name(&self) -> Cow<'_, str> {
        Cow::from("Cell identity consistency")
    }

    fn get_description(&self) -> Cow<'_, str> {
        Cow::from(
            "Flags an E-UTRAN cell that advertises the same identity (ECGI = PLMN + cellIdentity, \
             from SIB1) with two different tracking area codes within one recording -- possible \
             identity cloning or tracking-area rotation by a false base station. Corroborative and \
             Low; fires once per cell. Also records, as Informational, each cell first camped on \
             more than 5 minutes after the recording's initial cell search (expected when moving; \
             a timeline marker on a stationary unit). Also flags, as Low and once per cell, a \
             cell whose SIB2 radio parameters change while its SIB1 systemInfoValueTag does not \
             (a real cell bumps the tag on every change). Off by default pending calibration. \
             Compares identifiers but never reports their values.",
        )
    }

    fn get_version(&self) -> u32 {
        // v1 (T-OR-132): startup grace window and new-cell-after-search records.
        // v2 (T-OR-134): SIB2 changed without a new systemInfoValueTag.
        2
    }

    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        _packet_num: usize,
        timestamp: DateTime<FixedOffset>,
    ) -> Option<Event> {
        let InformationElement::LTE(lte) = ie else {
            return None;
        };
        let LteInformationElement::BcchDlSch(sch) = lte.as_ref() else {
            return None;
        };
        let sib1 = match &sch.message {
            BCCH_DL_SCH_MessageType::C1(
                BCCH_DL_SCH_MessageType_c1::SystemInformationBlockType1(sib1),
            ) => sib1,
            BCCH_DL_SCH_MessageType::C1(BCCH_DL_SCH_MessageType_c1::SystemInformation(si)) => {
                let SystemInformationCriticalExtensions::SystemInformation_r8(r8) =
                    &si.critical_extensions
                else {
                    return None;
                };
                let sib2 = r8
                    .sib_type_and_info
                    .0
                    .iter()
                    .find_map(|entry| match entry {
                        SystemInformation_r8_IEsSib_TypeAndInfo_Entry::Sib2(sib2) => Some(sib2),
                        _ => None,
                    })?;
                return match fingerprint(sib2) {
                    Some(fp) => self.check_sib2(fp, timestamp),
                    None => {
                        self.last_sib1 = None;
                        None
                    }
                };
            }
            _ => return None,
        };
        self.last_sib1 = None;
        let cari = &sib1.cell_access_related_info;
        if cari.cell_identity.0.len() != 28 || cari.tracking_area_code.0.len() != 16 {
            return None;
        }
        // Fold the big-endian bit strings into integers (ECI 28 bits, TAC 16).
        let eci = cari
            .cell_identity
            .0
            .iter()
            .fold(0u32, |acc, b| (acc << 1) | (*b as u32));
        let tac = cari
            .tracking_area_code
            .0
            .iter()
            .fold(0u16, |acc, b| (acc << 1) | u16::from(*b));
        let ecgi = Ecgi::new(&cari.plmn_identity_list.0.first()?.plmn_identity, eci)?;
        let past_grace = self.past_grace(timestamp);
        self.note_value_tag(ecgi, sib1.system_info_value_tag.0, timestamp);

        match self.cells.get(&ecgi) {
            Some(CellState::Reported) => None,
            Some(CellState::Seen(seen)) if *seen != tac => {
                self.cells.insert(ecgi, CellState::Reported);
                Some(Self::event())
            }
            Some(CellState::Seen(_)) => None,
            None => {
                // Bound memory: stop tracking NEW cells past the cap (already
                // tracked cells still fire). Emit a one-shot diagnostic the first
                // time the cap blocks a new cell, so the blind spot is visible.
                if self.cells.len() < MAX_TRACKED_CELLS {
                    self.cells.insert(ecgi, CellState::Seen(tac));
                    if past_grace {
                        self.report_new_cell()
                    } else {
                        None
                    }
                } else if !self.saturated_reported {
                    self.saturated_reported = true;
                    Some(Self::saturation_event())
                } else {
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::{
        REAL_SYSTEM_INFORMATION, bcch_dl_sch, hex, packet_time, packet_time_ms,
    };

    // SIB1 PDUs encoded with the reference Python pycrate (TS 36.331) and decoded
    // through telcom_parser. cellIdentity A=0x0ABCDEF, B=0x1234567; TAC 1 / 2;
    // A_PLMN2 reuses cellIdentity A under PLMN 002/01.
    const A_PLMN1_TAC1: &str = "4040040300010ABCDEF8000080108280";
    const A_PLMN1_TAC2: &str = "4040040300020ABCDEF8000080108280";
    const B_PLMN1_TAC1: &str = "40400403000112345678000080108280";
    const B_PLMN1_TAC2: &str = "40400403000212345678000080108280";
    const A_PLMN2_TAC2: &str = "4040080300020ABCDEF8000080108280";

    fn sib1(v: &str) -> InformationElement {
        bcch_dl_sch(&hex(v))
    }

    fn run(a: &mut CellConsistencyAnalyzer, v: &str, p: usize) -> Option<Event> {
        a.analyze_information_element(&sib1(v), p, packet_time(p as i64))
    }

    #[test]
    fn same_ecgi_two_tacs_fires_once() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        let ev = run(&mut a, A_PLMN1_TAC2, 1).expect("mismatch fires");
        assert_eq!(ev.event_type, EventType::Low);
        assert!(ev.message.contains("tracking area"));
        // Does not leak identifiers.
        assert!(!ev.message.contains("0001") && !ev.message.contains("0002"));
        // Fires once: a repeated mismatched SIB1 is quiet.
        assert!(run(&mut a, A_PLMN1_TAC2, 2).is_none());
        assert!(run(&mut a, A_PLMN1_TAC1, 3).is_none());
    }

    #[test]
    fn same_ecgi_same_tac_is_quiet() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        assert!(run(&mut a, A_PLMN1_TAC1, 1).is_none());
    }

    #[test]
    fn different_cell_identities_even_with_different_tacs_are_quiet() {
        // Cell B on TAC2 after cell A on TAC1: a different cell identity, so no
        // inconsistency. (A PLMN-only key would wrongly fire here.)
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        assert!(run(&mut a, B_PLMN1_TAC2, 1).is_none());
    }

    #[test]
    fn same_cell_identity_different_plmn_is_quiet() {
        // Same 28-bit cellIdentity under two PLMNs with different TACs is legal
        // (cellIdentity is only unique within a PLMN) and must not fire.
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        assert!(run(&mut a, A_PLMN2_TAC2, 1).is_none());
    }

    #[test]
    fn a_non_sib1_element_is_ignored() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(
            a.analyze_information_element(&InformationElement::GSM, 0, packet_time(0))
                .is_none()
        );
    }

    fn synthetic_ecgi(eci: u32) -> Ecgi {
        Ecgi {
            mcc: [9, 9, 9],
            mnc: [9, 9, 0],
            mnc_len: 2,
            eci,
        }
    }

    #[test]
    fn the_cap_bounds_new_cells_but_tracked_cells_still_fire() {
        // Fill the map to exactly MAX_TRACKED_CELLS - 1 synthetic cells, plus
        // cell A, so len == MAX_TRACKED_CELLS (encoding that many real SIB1 PDUs
        // is impractical; the test module can reach the private map directly).
        let mut a = CellConsistencyAnalyzer::default();
        run(&mut a, A_PLMN1_TAC1, 0); // cell A: Seen(TAC1)
        for eci in 0..(MAX_TRACKED_CELLS as u32 - 1) {
            a.cells.insert(synthetic_ecgi(eci), CellState::Seen(1));
        }
        assert_eq!(a.cells.len(), MAX_TRACKED_CELLS, "exactly at the cap");

        // A brand-new cell at the cap is NOT tracked, and the one-shot
        // saturation diagnostic fires (Informational).
        let before = a.cells.len();
        let ev = run(&mut a, B_PLMN1_TAC1, 1).expect("saturation diagnostic");
        assert_eq!(ev.event_type, EventType::Informational);
        assert_eq!(
            a.cells.len(),
            before,
            "new cell past the cap is not tracked"
        );
        // The diagnostic fires only once.
        assert!(run(&mut a, B_PLMN1_TAC2, 2).is_none());
        // Cell A, tracked before the cap, still fires on a different TAC.
        assert!(run(&mut a, A_PLMN1_TAC2, 3).is_some());
    }

    #[test]
    fn two_cells_fire_independently() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        assert!(run(&mut a, B_PLMN1_TAC1, 1).is_none());
        // A's own TAC change fires; B is unaffected and still fires on its own.
        assert!(run(&mut a, A_PLMN1_TAC2, 2).is_some());
        assert!(run(&mut a, B_PLMN1_TAC2, 3).is_some());
    }

    #[test]
    fn same_cell_identity_two_vs_three_digit_mnc_is_quiet() {
        // PLMN 001/01 then 001/010 (same cellIdentity, different MNC length) are
        // distinct ECGIs: 01 != 010, so no inconsistency even on different TACs.
        const A_PLMN_3DIGIT_MNC_TAC2: &str = "40400602100020ABCDEF80000801082800";
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        assert!(run(&mut a, A_PLMN_3DIGIT_MNC_TAC2, 1).is_none());
    }

    fn plmn(mcc: Option<&[u8]>, mnc: &[u8]) -> PLMN_Identity {
        use telcom_parser::lte_rrc::{MCC, MNC};
        PLMN_Identity {
            mcc: mcc.map(|d| MCC(d.iter().map(|n| MCC_MNC_Digit(*n)).collect())),
            mnc: MNC(mnc.iter().map(|n| MCC_MNC_Digit(*n)).collect()),
        }
    }

    #[test]
    fn ecgi_new_rejects_malformed_plmn() {
        // Missing MCC (mandatory in the primary PLMN), wrong MCC length, and a
        // bad MNC length all yield None rather than a partial key.
        assert!(Ecgi::new(&plmn(None, &[0, 1]), 1).is_none());
        assert!(Ecgi::new(&plmn(Some(&[0, 0]), &[0, 1]), 1).is_none());
        assert!(Ecgi::new(&plmn(Some(&[0, 0, 1]), &[0]), 1).is_none());
        assert!(Ecgi::new(&plmn(Some(&[0, 0, 1]), &[0, 1, 2, 3]), 1).is_none());
    }

    #[test]
    fn ecgi_new_distinguishes_two_and_three_digit_mnc() {
        let two = Ecgi::new(&plmn(Some(&[0, 0, 1]), &[0, 1]), 1).unwrap();
        let three = Ecgi::new(&plmn(Some(&[0, 0, 1]), &[0, 1, 0]), 1).unwrap();
        assert_ne!(two, three, "01 and 010 must be different ECGIs");
    }

    // --- v1 (T-OR-132): grace window and new cells after the initial search ---

    #[test]
    fn new_cells_during_the_initial_search_are_learned_quietly() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        // 299 s after the first SIB1: still the initial search.
        assert!(run(&mut a, B_PLMN1_TAC1, 299).is_none());
    }

    #[test]
    fn a_new_cell_after_the_grace_window_is_recorded_once() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        let ev = run(&mut a, B_PLMN1_TAC1, 300).expect("new cell after the search");
        assert_eq!(ev.event_type, EventType::Informational);
        assert!(ev.message.contains("not seen earlier"));
        for leaked in ["0001", "1234567", "19088743", "001"] {
            assert!(!ev.message.contains(leaked), "{leaked} in {}", ev.message);
        }
        // The same cell again, and the first cell returning, are quiet.
        assert!(run(&mut a, B_PLMN1_TAC1, 400).is_none());
        assert!(run(&mut a, A_PLMN1_TAC1, 500).is_none());
    }

    #[test]
    fn a_tac_mismatch_after_the_grace_window_still_warns_low() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 0).is_none());
        let ev = run(&mut a, A_PLMN1_TAC2, 1000).expect("mismatch fires");
        assert_eq!(ev.event_type, EventType::Low);
    }

    #[test]
    fn a_clock_step_back_restarts_the_grace_window() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(run(&mut a, A_PLMN1_TAC1, 1000).is_none());
        // Earlier than the first SIB1: the window restarts there, so a new cell
        // 100 s later is still inside it.
        assert!(run(&mut a, B_PLMN1_TAC2, 10).is_none());
        assert_eq!(a.first_sib1, Some(packet_time(10)));
    }

    #[test]
    fn new_cell_reports_are_capped_with_one_note() {
        let mut a = CellConsistencyAnalyzer::default();
        for _ in 0..MAX_NEW_CELL_REPORTS {
            let ev = a.report_new_cell().expect("within the cap");
            assert!(ev.message.contains("not seen earlier"));
        }
        let note = a.report_new_cell().expect("one cap note");
        assert!(note.message.contains("further new cells are not reported"));
        assert!(a.report_new_cell().is_none());
    }

    // --- T-OR-224: the SIB2 fingerprint is content-only ---

    use telcom_parser::lte_rrc::{
        AC_BarringConfig, AC_BarringConfigAc_BarringFactor, AC_BarringConfigAc_BarringForSpecialAC,
        AC_BarringConfigAc_BarringTime, BCCH_DL_SCH_Message,
        SystemInformationBlockType2Ac_BarringInfo,
        SystemInformationBlockType2Ac_BarringInfoAc_BarringForEmergency,
    };

    fn sib2_of(ie: &InformationElement) -> &SystemInformationBlockType2 {
        let InformationElement::LTE(lte) = ie else {
            panic!("LTE")
        };
        let LteInformationElement::BcchDlSch(sch) = lte.as_ref() else {
            panic!("BCCH-DL-SCH")
        };
        let BCCH_DL_SCH_MessageType::C1(BCCH_DL_SCH_MessageType_c1::SystemInformation(si)) =
            &sch.message
        else {
            panic!("SystemInformation")
        };
        let SystemInformationCriticalExtensions::SystemInformation_r8(r8) = &si.critical_extensions
        else {
            panic!("r8")
        };
        r8.sib_type_and_info
            .0
            .iter()
            .find_map(|entry| match entry {
                SystemInformation_r8_IEsSib_TypeAndInfo_Entry::Sib2(sib2) => Some(sib2),
                _ => None,
            })
            .expect("the message carries SIB2")
    }

    /// The real SystemInformation vector with access-class barring for mobile-
    /// originated data added to its SIB2, UPER-encoded. That adds a BIT STRING
    /// (`ac-BarringForSpecialAC`), the type whose `Debug` text includes a heap
    /// address; the trip's SIB2s carried one. Synthetic, and identifier-free like
    /// the vector it extends (which has no bit string of its own).
    fn si_with_a_bit_string() -> Vec<u8> {
        let mut msg: BCCH_DL_SCH_Message =
            telcom_parser::decode(&hex(REAL_SYSTEM_INFORMATION)).expect("decodes");
        let BCCH_DL_SCH_MessageType::C1(BCCH_DL_SCH_MessageType_c1::SystemInformation(si)) =
            &mut msg.message
        else {
            panic!("SystemInformation")
        };
        let SystemInformationCriticalExtensions::SystemInformation_r8(r8) =
            &mut si.critical_extensions
        else {
            panic!("r8")
        };
        let sib2 = r8
            .sib_type_and_info
            .0
            .iter_mut()
            .find_map(|entry| match entry {
                SystemInformation_r8_IEsSib_TypeAndInfo_Entry::Sib2(sib2) => Some(sib2),
                _ => None,
            })
            .expect("the vector carries SIB2");
        let mut special = AC_BarringConfigAc_BarringForSpecialAC(Default::default());
        special.0.resize(5, false);
        sib2.ac_barring_info = Some(SystemInformationBlockType2Ac_BarringInfo {
            ac_barring_for_emergency:
                SystemInformationBlockType2Ac_BarringInfoAc_BarringForEmergency(false),
            ac_barring_for_mo_signalling: None,
            ac_barring_for_mo_data: Some(AC_BarringConfig {
                ac_barring_factor: AC_BarringConfigAc_BarringFactor(0),
                ac_barring_time: AC_BarringConfigAc_BarringTime(0),
                ac_barring_for_special_ac: special,
            }),
        });
        telcom_parser::encode(&msg).expect("encodes")
    }

    #[test]
    fn identical_sib2s_fingerprint_equally_whatever_their_addresses() {
        // Both decodes stay alive, so their bit strings sit at different heap
        // addresses. The old fingerprint hashed the Debug text, which includes
        // those addresses, and so differed here: the trip's false alert.
        let bytes = si_with_a_bit_string();
        let (a, b) = (bcch_dl_sch(&bytes), bcch_dl_sch(&bytes));
        let (sa, sb) = (sib2_of(&a), sib2_of(&b));
        assert_ne!(
            format!("{sa:?}"),
            format!("{sb:?}"),
            "the Debug text carries an address, so this test exercises the bug"
        );
        assert!(fingerprint(sa).is_some(), "the SIB2 re-encodes");
        assert_eq!(fingerprint(sa), fingerprint(sb));
    }

    #[test]
    fn a_sib2_re_encodes_to_the_same_bytes_and_a_change_shows() {
        let si = bcch_dl_sch(&si_with_a_bit_string());
        let bytes = telcom_parser::encode(sib2_of(&si)).expect("encodes");
        let mut copy: SystemInformationBlockType2 =
            telcom_parser::decode(&bytes).expect("its own encoding decodes");
        assert_eq!(telcom_parser::encode(&copy).expect("encodes"), bytes);
        assert_eq!(fingerprint(&copy), fingerprint(sib2_of(&si)));
        copy.time_alignment_timer_common.0 = (copy.time_alignment_timer_common.0 + 1) % 8;
        assert_ne!(fingerprint(&copy), fingerprint(sib2_of(&si)));
        // A single bit inside the 5-bit BIT STRING changes it too.
        let mut bit: SystemInformationBlockType2 = telcom_parser::decode(&bytes).expect("decodes");
        let special = &mut bit
            .ac_barring_info
            .as_mut()
            .expect("barring")
            .ac_barring_for_mo_data
            .as_mut()
            .expect("mo data")
            .ac_barring_for_special_ac
            .0;
        let flipped = !special[2];
        special.set(2, flipped);
        assert_ne!(fingerprint(&bit), fingerprint(sib2_of(&si)));
    }

    #[test]
    fn a_sib2_that_does_not_re_encode_is_skipped_and_uses_up_the_pairing() {
        // A 6-bit ac-BarringForSpecialAC breaks the type's fixed 5-bit size, so
        // the SIB2 cannot be re-encoded: no fingerprint, no event, and the SIB1
        // pairing is used up as for a judged SIB2.
        let mut ie = bcch_dl_sch(&si_with_a_bit_string());
        {
            let InformationElement::LTE(lte) = &mut ie else {
                panic!("LTE")
            };
            let LteInformationElement::BcchDlSch(sch) = lte.as_mut() else {
                panic!("BCCH-DL-SCH")
            };
            let BCCH_DL_SCH_MessageType::C1(BCCH_DL_SCH_MessageType_c1::SystemInformation(si)) =
                &mut sch.message
            else {
                panic!("SystemInformation")
            };
            let SystemInformationCriticalExtensions::SystemInformation_r8(r8) =
                &mut si.critical_extensions
            else {
                panic!("r8")
            };
            for entry in r8.sib_type_and_info.0.iter_mut() {
                if let SystemInformation_r8_IEsSib_TypeAndInfo_Entry::Sib2(sib2) = entry {
                    let barring = sib2.ac_barring_info.as_mut().expect("barring");
                    let data = barring.ac_barring_for_mo_data.as_mut().expect("mo data");
                    data.ac_barring_for_special_ac.0.resize(6, false);
                }
            }
        }
        assert!(
            fingerprint(sib2_of(&ie)).is_none(),
            "a 6-bit special-AC field must not encode"
        );
        let mut a = after_search();
        a.note_value_tag(synthetic_ecgi(7), 3, packet_time(T));
        assert!(
            a.analyze_information_element(&ie, 0, packet_time_ms(T * 1000 + 100))
                .is_none()
        );
        assert!(a.last_sib1.is_none(), "the pairing is used up");
    }

    #[test]
    fn repeated_identical_broadcasts_never_fire_the_sib2_check() {
        // End to end: one cell sends the same SIB1 and SIB2 five times, past the
        // initial search, with every decoded message kept alive.
        let bytes = si_with_a_bit_string();
        let mut a = after_search();
        let mut kept = Vec::new();
        for i in 0..5 {
            let t = (T + i) * 1000;
            let sib1 = bcch_dl_sch(&hex(A_PLMN1_TAC1));
            // The first SIB1 may be reported as a new cell; that is not this check.
            let _ = a.analyze_information_element(&sib1, 0, packet_time_ms(t));
            let si = bcch_dl_sch(&bytes);
            assert!(
                a.analyze_information_element(&si, 0, packet_time_ms(t + 100))
                    .is_none(),
                "broadcast {i} fired the SIB2 check"
            );
            kept.push((sib1, si));
        }
    }

    // --- v2 (T-OR-134): SIB2 changed without a new value tag ---

    /// An analyzer past the initial search: its first SIB1 was at t=0.
    fn after_search() -> CellConsistencyAnalyzer {
        CellConsistencyAnalyzer {
            first_sib1: Some(packet_time(0)),
            ..Default::default()
        }
    }

    /// One SIB1 from `cell` at `t` seconds, then its SIB2 100 ms later.
    fn pair(
        a: &mut CellConsistencyAnalyzer,
        cell: Ecgi,
        tag: u8,
        t: i64,
        fp: u64,
    ) -> Option<Event> {
        a.note_value_tag(cell, tag, packet_time(t));
        a.check_sib2(fp, packet_time_ms(t * 1000 + 100))
    }

    const T: i64 = STARTUP_GRACE_SECONDS + 10;

    #[test]
    fn a_sib2_change_under_the_same_value_tag_warns_once_after_the_search() {
        let mut a = after_search();
        let cell = synthetic_ecgi(7);
        assert!(
            pair(&mut a, cell, 3, T, 0xAAAA).is_none(),
            "first SIB2 is learned"
        );
        assert!(
            pair(&mut a, cell, 3, T + 1, 0xAAAA).is_none(),
            "same SIB2 again"
        );
        let ev = pair(&mut a, cell, 3, T + 2, 0xBBBB).expect("changed SIB2, same tag");
        assert_eq!(ev.event_type, EventType::Low);
        assert!(ev.message.contains("systemInfoValueTag"));
        assert!(
            pair(&mut a, cell, 3, T + 3, 0xCCCC).is_none(),
            "fires once per cell"
        );
    }

    #[test]
    fn a_new_value_tag_starts_a_new_fingerprint() {
        let mut a = after_search();
        let cell = synthetic_ecgi(7);
        assert!(pair(&mut a, cell, 3, T, 0xAAAA).is_none());
        assert!(
            pair(&mut a, cell, 4, T + 1, 0xBBBB).is_none(),
            "announced change"
        );
        assert!(pair(&mut a, cell, 4, T + 2, 0xBBBB).is_none());
    }

    #[test]
    fn nothing_is_learned_during_the_search_so_a_startup_mix_up_cannot_warn_later() {
        let mut a = after_search();
        let cell = synthetic_ecgi(7);
        // Inside the window: two different SIB2s (one may be another cell's).
        assert!(pair(&mut a, cell, 3, 10, 0xAAAA).is_none());
        assert!(pair(&mut a, cell, 3, 20, 0xBBBB).is_none());
        // After it, the first SIB2 is the baseline: no warning.
        assert!(pair(&mut a, cell, 3, T, 0xBBBB).is_none());
        assert!(pair(&mut a, cell, 3, T + 1, 0xBBBB).is_none());
    }

    #[test]
    fn a_sib2_never_starts_the_grace_window() {
        let mut a = CellConsistencyAnalyzer::default();
        assert!(
            a.check_sib2(0xAAAA, packet_time(0)).is_none(),
            "no SIB1 yet"
        );
        assert_eq!(a.first_sib1, None);
        assert!(!a.grace_over(packet_time(1000)));
    }

    #[test]
    fn a_sib2_pairs_only_with_a_recent_sib1_and_only_once() {
        let mut a = after_search();
        let (c1, c2) = (synthetic_ecgi(1), synthetic_ecgi(2));
        assert!(pair(&mut a, c1, 0, T, 0xAAAA).is_none());
        assert!(pair(&mut a, c2, 0, T + 1, 0xBBBB).is_none());
        // A second SIB2 after c2's SIB1 (it could be c1's) is not judged.
        assert!(
            a.check_sib2(0xAAAA, packet_time_ms((T + 1) * 1000 + 300))
                .is_none()
        );
        // A SIB2 long after its SIB1 is not judged either.
        a.note_value_tag(c2, 0, packet_time(T + 10));
        assert!(a.check_sib2(0xAAAA, packet_time(T + 20)).is_none());
        // c2's own content is unchanged.
        assert!(pair(&mut a, c2, 0, T + 30, 0xBBBB).is_none());
    }

    #[test]
    fn an_expired_baseline_is_relearned_not_compared() {
        let mut a = after_search();
        let cell = synthetic_ecgi(7);
        assert!(pair(&mut a, cell, 3, T, 0xAAAA).is_none());
        let later = T + SIB2_BASELINE_SECONDS + 1;
        assert!(pair(&mut a, cell, 3, later, 0xBBBB).is_none(), "relearned");
        let ev = pair(&mut a, cell, 3, later + 1, 0xCCCC);
        assert!(ev.is_some(), "the new baseline is compared");
    }
}
