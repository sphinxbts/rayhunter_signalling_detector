use asn1_codecs::{PerCodecData, PerCodecError, uper::UperCodec};
use thiserror::Error;
#[allow(warnings, unused, unreachable_patterns, non_camel_case_types)]
pub mod lte_rrc;

#[derive(Error, Debug)]
pub enum ParsingError {
    #[error("Failed to decode UPER data: {0}")]
    UperDecodeError(PerCodecError),
    #[error("Failed to encode UPER data: {0}")]
    UperEncodeError(PerCodecError),
}

pub fn decode<T>(data: &[u8]) -> Result<T, ParsingError>
where
    T: UperCodec<Output = T>,
{
    let mut asn_data = PerCodecData::from_slice_uper(data);
    T::uper_decode(&mut asn_data).map_err(ParsingError::UperDecodeError)
}

/// UPER-encodes `value`: the inverse of [`decode`]. The bytes depend only on the
/// value, so they can stand for it (unlike its `Debug` text, where `bitvec`
/// prints a heap address).
pub fn encode<T: UperCodec>(value: &T) -> Result<Vec<u8>, ParsingError> {
    let mut asn_data = PerCodecData::new_uper();
    value
        .uper_encode(&mut asn_data)
        .map_err(ParsingError::UperEncodeError)?;
    Ok(asn_data.into_bytes())
}
