//! Physical-layer (ML1) measurement input for analyzers.
//!
//! RRC and NAS reach an analyzer as an [`InformationElement`]; physical-layer
//! serving/neighbor cell measurements (PCI, EARFCN, RSRP) do not -- they are
//! Qualcomm DIAG ML1 logs that the GSMTAP path does not model. This type is the
//! analyzer-facing view of those measurements, decoupled from the on-wire deku
//! structs, delivered through [`Analyzer::report_measurement`].
//!
//! It carries only cell-identity and signal-strength fields, never a subscriber
//! identity, so it does not widen the identity surface analyzers already see.
//!
//! Scope: `0xb17f`/`0xb180` are RRC_IDLE serving/neighbor cell-reselection logs
//! and typically stop while the UE is RRC_CONNECTED (active data, handovers).
//! So this input covers idle-mode cell identity; connected-mode serving PCI
//! would come from other DIAG logs (e.g. `0xb192`/`0xb193`/`0xb197`), a future
//! add tracked under T-OR-117.
//!
//! The measurement types are `#[non_exhaustive]`: ML1 carries more than is
//! modelled here (RACH timing advance from other logs), so new
//! variants and fields are expected and must not break a downstream `match`.
//!
//! [`InformationElement`]: super::information_element::InformationElement
//! [`Analyzer::report_measurement`]: super::analyzer::Analyzer::report_measurement

use crate::diag::diaglog::LogBody;
use crate::diag::diaglog::mac::SubpacketBody;

/// RSRP reporting range, dBm (3GPP TS 36.133 9.1.4: -156 to -31 with the
/// extended range). A decoded value outside it is not a real measurement.
pub fn rsrp_in_range(dbm: f32) -> bool {
    (-156.0..=-31.0).contains(&dbm)
}

/// RSRQ reporting range, dB (TS 36.133 9.1.7, extended: -34 to +2.5).
pub fn rsrq_in_range(db: f32) -> bool {
    (-34.0..=2.5).contains(&db)
}

/// Carrier RSSI range treated as physical, dBm: the decoder's floor (-110) up
/// to -10 (a receiver input above that would be saturating, not measuring).
pub fn rssi_in_range(dbm: f32) -> bool {
    (-110.0..=-10.0).contains(&dbm)
}

/// The serving cell seen in an ML1 serving-cell measurement: its physical cell
/// id, carrier, measured reference-signal received power (dBm) and, from a
/// decoded log, reference-signal received quality (dB) and carrier RSSI (dBm).
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct Ml1ServingCell {
    pub pci: u16,
    pub earfcn: u32,
    pub rsrp_dbm: f32,
    pub rsrq_db: Option<f32>,
    pub rssi_dbm: Option<f32>,
}

/// One neighbor cell on the carrier of an ML1 neighbor measurement: its physical
/// cell id, measured RSRP (dBm) and, from a decoded log, RSRQ (dB) and RSSI
/// (dBm). The carrier EARFCN is on the parent [`Ml1Measurement::NeighborCells`].
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct Ml1NeighborCell {
    pub pci: u16,
    pub rsrp_dbm: f32,
    pub rsrq_db: Option<f32>,
    pub rssi_dbm: Option<f32>,
}

impl Ml1ServingCell {
    /// Construct a serving-cell measurement. A constructor is provided because
    /// the struct is `#[non_exhaustive]`, so callers in other crates (e.g. tests
    /// of a custom [`Analyzer`]) cannot use a struct literal.
    ///
    /// [`Analyzer`]: super::analyzer::Analyzer
    pub fn new(pci: u16, earfcn: u32, rsrp_dbm: f32) -> Self {
        Self {
            pci,
            earfcn,
            rsrp_dbm,
            rsrq_db: None,
            rssi_dbm: None,
        }
    }

    /// The same measurement with RSRQ (dB) and RSSI (dBm) attached.
    pub fn with_quality(mut self, rsrq_db: f32, rssi_dbm: f32) -> Self {
        self.rsrq_db = Some(rsrq_db);
        self.rssi_dbm = Some(rssi_dbm);
        self
    }
}

impl Ml1NeighborCell {
    /// Construct a neighbor-cell measurement (see [`Ml1ServingCell::new`] for why
    /// a constructor is provided).
    pub fn new(pci: u16, rsrp_dbm: f32) -> Self {
        Self {
            pci,
            rsrp_dbm,
            rsrq_db: None,
            rssi_dbm: None,
        }
    }

    /// The same measurement with RSRQ (dB) and RSSI (dBm) attached.
    pub fn with_quality(mut self, rsrq_db: f32, rssi_dbm: f32) -> Self {
        self.rsrq_db = Some(rsrq_db);
        self.rssi_dbm = Some(rssi_dbm);
        self
    }
}

/// Neighbor-cell measurements on one carrier (DIAG log `0xb180`). `earfcn` is
/// kept on the report so it survives an empty `cells` list.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Ml1NeighborCells {
    pub earfcn: u32,
    pub cells: Vec<Ml1NeighborCell>,
}

impl Ml1NeighborCells {
    /// Construct a neighbor-cells report (see [`Ml1ServingCell::new`] for why a
    /// constructor is provided).
    pub fn new(earfcn: u32, cells: Vec<Ml1NeighborCell>) -> Self {
        Self { earfcn, cells }
    }
}

/// The largest timing advance a random access response can carry: an 11-bit
/// value, 0..=1282 in units of 16 Ts (about 78 m of one-way distance each),
/// TS 36.213 4.2.3. Anything larger (the modem logs 65535 when no response was
/// decoded) is not a distance.
pub const MAX_RAR_TIMING_ADVANCE: u16 = 1282;

/// Metres of one-way distance per timing-advance step (16 Ts at c / 2).
pub const METRES_PER_TA_STEP: f32 = 78.12;

/// A random-access attempt from the LTE MAC RACH attempt log (`0xb062`, T-OR-135).
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct RachAttempt {
    /// Whether the random access succeeded (result code 0).
    pub success: bool,
    /// The timing advance from the random access response (Msg2), when one
    /// was decoded and in range.
    pub timing_advance: Option<u16>,
}

impl RachAttempt {
    pub fn new(success: bool, timing_advance: Option<u16>) -> Self {
        Self {
            success,
            timing_advance: timing_advance.filter(|ta| *ta <= MAX_RAR_TIMING_ADVANCE),
        }
    }
}

/// A decoded ML1 measurement report, or (T-OR-135) a MAC random-access attempt,
/// which carries the cell's timing advance.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Ml1Measurement {
    /// Serving-cell measurement and evaluation (DIAG log `0xb17f`).
    ServingCell(Ml1ServingCell),
    /// Neighbor-cell measurements on one carrier (DIAG log `0xb180`).
    NeighborCells(Ml1NeighborCells),
    /// A random-access attempt (DIAG log `0xb062`).
    RachAttempt(RachAttempt),
}

impl Ml1Measurement {
    /// Build an [`Ml1Measurement`] from a decoded DIAG [`LogBody`], or `None`
    /// when the log is not an ML1 serving/neighbor measurement.
    pub fn from_log_body(body: &LogBody) -> Option<Self> {
        match body {
            LogBody::LteMl1ServingCellMeasurementAndEvaluation { data } => {
                Some(Ml1Measurement::ServingCell(Ml1ServingCell {
                    pci: data.get_pci(),
                    earfcn: data.get_earfcn(),
                    rsrp_dbm: data.get_meas_rsrp(),
                    rsrq_db: Some(data.get_meas_rsrq()),
                    rssi_dbm: Some(data.get_meas_rssi()),
                }))
            }
            LogBody::LteMl1NeighborCellsMeasurements { data } => {
                let cells = data
                    .cells
                    .iter()
                    .map(|c| Ml1NeighborCell {
                        pci: c.pci,
                        rsrp_dbm: c.get_meas_rsrp(),
                        rsrq_db: Some(c.get_meas_rsrq()),
                        rssi_dbm: Some(c.get_meas_rssi()),
                    })
                    .collect();
                Some(Ml1Measurement::NeighborCells(Ml1NeighborCells {
                    earfcn: data.get_earfcn(),
                    cells,
                }))
            }
            LogBody::LteMacRachResponse { packet } => {
                // One attempt per log; take the first RACH attempt subpacket.
                packet.subpackets.iter().find_map(|sp| match &sp.body {
                    SubpacketBody::RachAttempt(attempt) => {
                        Some(Ml1Measurement::RachAttempt(RachAttempt::new(
                            attempt.header.rach_result() == 0,
                            attempt.get_msg2().map(|m| m.ta),
                        )))
                    }
                    _ => None,
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::{ML1_NEIGHBOR_V4, ML1_SERVING_V4, ml1_log_body};

    #[test]
    fn serving_cell_surfaces_pci_earfcn_rsrp() {
        let m =
            Ml1Measurement::from_log_body(&ml1_log_body(0xb17f, ML1_SERVING_V4)).expect("serving");
        assert_eq!(
            m,
            Ml1Measurement::ServingCell(Ml1ServingCell {
                pci: 214,
                earfcn: 6300,
                rsrp_dbm: -101.25,
                rsrq_db: Some(-14.0625),
                rssi_dbm: Some(-66.625),
            })
        );
    }

    #[test]
    fn neighbor_cells_surface_carrier_and_each_cell() {
        let m = Ml1Measurement::from_log_body(&ml1_log_body(0xb180, ML1_NEIGHBOR_V4))
            .expect("neighbor");
        assert_eq!(
            m,
            Ml1Measurement::NeighborCells(Ml1NeighborCells {
                earfcn: 6300,
                cells: vec![Ml1NeighborCell {
                    pci: 131,
                    rsrp_dbm: -102.125,
                    rsrq_db: Some(-17.3125),
                    rssi_dbm: Some(-75.75),
                }],
            })
        );
    }

    // The non-ML1 (`_ => None`) path is exercised at the harness level by the
    // measurement dispatch test in analyzer.rs, which feeds non-ML1 messages
    // through analyze_qmdl_message.

    #[test]
    fn a_rach_attempt_log_becomes_a_rach_measurement() {
        use crate::diag::diaglog::mac;
        use crate::test_util::unhexlify;
        use deku::prelude::*;
        // SCAT's public RACH fixture (a complete attempt with Msg1/2/3).
        let (_sz, mut reader) = unhexlify(
            "0101a06906022400010001071BFF98FF000001231A0400181C010007000600465C80BD0648000000",
        );
        let packet = mac::Packet::from_reader_with_ctx(&mut reader, ()).unwrap();
        let m = Ml1Measurement::from_log_body(&LogBody::LteMacRachResponse { packet })
            .expect("a RACH measurement");
        let Ml1Measurement::RachAttempt(r) = m else {
            panic!("expected a RACH attempt, got {m:?}");
        };
        assert!(r.success);
        assert!(
            r.timing_advance
                .is_some_and(|ta| ta <= MAX_RAR_TIMING_ADVANCE)
        );
    }

    #[test]
    fn an_out_of_range_timing_advance_is_not_a_distance() {
        // The modem logs 65535 when no random access response was decoded.
        assert_eq!(RachAttempt::new(false, Some(65535)).timing_advance, None);
        assert_eq!(RachAttempt::new(true, Some(1283)).timing_advance, None);
        assert_eq!(
            RachAttempt::new(true, Some(1282)).timing_advance,
            Some(1282)
        );
        assert_eq!(RachAttempt::new(true, Some(0)).timing_advance, Some(0));
    }
}
