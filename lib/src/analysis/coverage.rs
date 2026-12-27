//! Static capture requirements, not proof that a particular modem delivered
//! the requested records. An enabled setting is never device verification.
use super::analyzer::AnalyzerConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct AnalyzerCoverage {
    pub key: String,
    pub enabled: bool,
    pub coverage: String,
    pub requirement: String,
}

pub fn analyzer_coverage(
    config: &AnalyzerConfig,
    signalling_only: bool,
    pcap_only: bool,
) -> Vec<AnalyzerCoverage> {
    let mut result = Vec::new();
    let mut add = |key: &str, enabled: bool, coverage: &str, requirement: &str| {
        result.push(AnalyzerCoverage {
            key: key.into(),
            enabled,
            coverage: coverage.into(),
            requirement: requirement.into(),
        });
    };
    macro_rules! lte {
        ($key:ident, $req:literal) => {
            add(stringify!($key), config.$key, "unverified", $req);
        };
    }
    lte!(diagnostic_analyzer, "Diagnostic information elements");
    lte!(connection_redirect_2g_downgrade, "LTE RRC release");
    lte!(lte_sib6_and_7_downgrade, "LTE system information");
    lte!(null_cipher, "LTE RRC security mode");
    lte!(nas_null_cipher, "LTE NAS security mode");
    lte!(incomplete_sib, "LTE system information");
    lte!(test_analyzer, "Test-only heuristic; not detection evidence");
    lte!(
        imsi_requested,
        "LTE NAS identity requests and LTE RRC context"
    );
    lte!(no_nas_messages, "LTE NAS and observation interval");
    lte!(
        nas_reject_identity,
        "LTE NAS reject; OTA protection copies requested only by Measurements or Forensic; encrypted/missing copy remains unknown"
    );
    lte!(auth_failure, "LTE NAS authentication failure");
    lte!(null_integrity, "LTE NAS security mode");
    lte!(identity_disclosure, "LTE NAS identity response");
    lte!(rat_downgrade, "LTE RRC");
    lte!(imsi_paging, "LTE RRC PCCH");
    add(
        "abnormal_paging_rate",
        config.abnormal_paging_rate,
        if pcap_only {
            "unavailable"
        } else {
            "unverified"
        },
        "DIAG RRC PCCH with full PCI/EARFCN; six complete same-cell observation windows; no own-subscriber attribution",
    );
    lte!(rrc_null_integrity, "LTE RRC security mode");
    lte!(
        pre_security_ue_info,
        "LTE RRC setup and security mode command; requires complete connection context"
    );
    lte!(
        identity_exposure_ratio,
        "LTE RRC connection boundaries and NAS identity-exposing messages; active SIM calibration pending"
    );
    add(
        "propagation_fingerprint",
        config.propagation_fingerprint,
        if signalling_only || pcap_only {
            "unavailable"
        } else {
            "unverified"
        },
        "ML1 serving PCI/EARFCN/RSRP; requires full, measurements or forensic profile and observed modem measurement delivery",
    );
    add(
        "rach_timing_advance",
        config.rach_timing_advance,
        if signalling_only || pcap_only {
            "unavailable"
        } else {
            "unverified"
        },
        "ML1 serving signal and MAC 0xb062 random-access response; device coverage unverified",
    );
    lte!(
        catcher_score,
        "Combined independent FBS evidence families; experimental and not calibrated"
    );
    add(
        "cell_consistency",
        config.cell_consistency,
        if signalling_only || pcap_only {
            "partial"
        } else {
            "unverified"
        },
        if signalling_only {
            "Signalling profile excludes ML1 measurements; ML1 evidence unavailable; existing SIB-only consistency check can still run"
        } else if pcap_only {
            "GSMTAP PCAP lacks DIAG ML1 measurements; ML1 evidence unavailable; existing SIB-only consistency check can still run"
        } else {
            "LTE SIB and DIAG ML1; TP-Link ML1 delivery unverified"
        },
    );
    lte!(
        lpp_location_request,
        "LTE generic NAS transport, LPP container"
    );
    lte!(
        lpp_location_tracking,
        "LTE generic NAS transport, LPP container"
    );
    add(
        "rrlp_location_request",
        config.rrlp_location_request,
        "unavailable_until_gsm_observed",
        "2G GSM dedicated-channel RRLP; other modes unavailable, TP-Link delivery/direction unverified",
    );
    lte!(
        silent_sms,
        "LTE downlink plain NAS SMS; legacy and IMS unavailable"
    );
    add(
        "null_paging",
        false,
        "unavailable",
        "No validated CS session-attribution and abort adapter; synthetic only",
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_and_pcap_warn_without_claiming_verified_coverage() {
        let config = AnalyzerConfig::default();
        for (signalling, pcap) in [(true, false), (false, true)] {
            let rows = analyzer_coverage(&config, signalling, pcap);
            assert_eq!(rows.len(), 28);
            assert_eq!(
                rows.iter()
                    .find(|r| r.key == "cell_consistency")
                    .unwrap()
                    .coverage,
                "partial"
            );
            assert_eq!(
                rows.iter()
                    .find(|r| r.key == "null_paging")
                    .unwrap()
                    .coverage,
                "unavailable"
            );
            assert!(!rows.iter().any(|r| r.coverage == "verified"));
        }
    }
}
