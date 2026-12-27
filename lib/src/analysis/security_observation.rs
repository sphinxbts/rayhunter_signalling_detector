//! Passive LTE security negotiation observations for the live cell panel.
//! Algorithm selection, even with a subsequent response, is not verification
//! of the active security context or of encrypted user-plane traffic.
use pycrate_rs::nas::NASMessage;
use pycrate_rs::nas::emm::EMMMessage;
use pycrate_rs::nas::generated::emm::emm_security_mode_command::{
    NASSecAlgoCiphAlgo, NASSecAlgoIntegAlgo,
};

use super::information_element::{InformationElement, LteInformationElement};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NasSecurityEvent {
    Requested {
        ciphering: Option<u8>,
        integrity: Option<u8>,
    },
    Complete,
    Reject,
    Invalidate,
}

/// Call only for plain EMM diagnostic logs, with the actual log direction.
pub fn nas_security_event(ie: &InformationElement, uplink: bool) -> Option<NasSecurityEvent> {
    let InformationElement::LTE(lte) = ie else {
        return None;
    };
    let LteInformationElement::NAS(NASMessage::EMMMessage(emm)) = lte.as_ref() else {
        return None;
    };
    use NASSecAlgoCiphAlgo as C;
    use NASSecAlgoIntegAlgo as I;
    match (emm, uplink) {
        (EMMMessage::EMMSecurityModeCommand(cmd), false) => {
            let algorithms = &cmd.nas_sec_algo.inner;
            let ciphering = match &algorithms.ciph_algo {
                C::EPSEncryptionAlgorithmEEA0Null => Some(0),
                C::EPSEncryptionAlgorithm128EEA1SNOW => Some(1),
                C::EPSEncryptionAlgorithm128EEA2AES => Some(2),
                C::EPSEncryptionAlgorithm128EEA3ZUC => Some(3),
                C::EPSEncryptionAlgorithmEEA4 => Some(4),
                C::EPSEncryptionAlgorithmEEA5 => Some(5),
                C::EPSEncryptionAlgorithmEEA6 => Some(6),
                C::EPSEncryptionAlgorithmEEA7 => Some(7),
                C::Other => None,
            };
            let integrity = match &algorithms.integ_algo {
                I::EPSIntegrityAlgorithmEIA0Null => Some(0),
                I::EPSIntegrityAlgorithm128EIA1SNOW => Some(1),
                I::EPSIntegrityAlgorithm128EIA2AES => Some(2),
                I::EPSIntegrityAlgorithm128EIA3ZUC => Some(3),
                I::EPSIntegrityAlgorithmEIA4 => Some(4),
                I::EPSIntegrityAlgorithmEIA5 => Some(5),
                I::EPSIntegrityAlgorithmEIA6 => Some(6),
                I::EPSIntegrityAlgorithmEIA7 => Some(7),
                I::Other => None,
            };
            Some(NasSecurityEvent::Requested {
                ciphering,
                integrity,
            })
        }
        (EMMMessage::EMMSecurityModeComplete(_), true) => Some(NasSecurityEvent::Complete),
        (EMMMessage::EMMSecurityModeReject(_), true) => Some(NasSecurityEvent::Reject),
        (EMMMessage::EMMAttachRequest(_) | EMMMessage::EMMDetachRequestMO(_), true)
        | (
            EMMMessage::EMMAttachReject(_)
            | EMMMessage::EMMDetachRequestMT(_)
            | EMMMessage::EMMAuthenticationRequest(_)
            | EMMMessage::EMMAuthenticationReject(_),
            false,
        ) => Some(NasSecurityEvent::Invalidate),
        (EMMMessage::EMMAuthenticationFailure(_), true) => Some(NasSecurityEvent::Invalidate),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_util::emm_message;

    #[test]
    fn nas_command_preserves_algorithms_and_direction() {
        for (octet, ciphering, integrity) in
            [(0x20, 2, 0), (0x03, 0, 3), (0x11, 1, 1), (0x47, 4, 7)]
        {
            let ie = emm_message(93, &[octet, 0x00, 0x02, 0xf0, 0x70, 0xc1]);
            assert_eq!(
                nas_security_event(&ie, false),
                Some(NasSecurityEvent::Requested {
                    ciphering: Some(ciphering),
                    integrity: Some(integrity),
                })
            );
            assert_eq!(nas_security_event(&ie, true), None);
        }
    }

    #[test]
    fn nas_security_responses_require_uplink() {
        let complete = emm_message(94, &[]);
        let reject = emm_message(95, &[0x18]);
        assert_eq!(
            nas_security_event(&complete, true),
            Some(NasSecurityEvent::Complete)
        );
        assert_eq!(
            nas_security_event(&reject, true),
            Some(NasSecurityEvent::Reject)
        );
        assert_eq!(nas_security_event(&complete, false), None);
        assert_eq!(nas_security_event(&reject, false), None);
    }
}
