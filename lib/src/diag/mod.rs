//! Diag protocol serialization/deserialization

use crc::{Algorithm, Crc};
use deku::prelude::*;

use crate::hdlc::{self, hdlc_decapsulate};
use log::warn;
use thiserror::Error;

pub mod diaglog;

use diaglog::{LogBody, Timestamp};

pub const MESSAGE_TERMINATOR: u8 = 0x7e;
pub const MESSAGE_ESCAPE_CHAR: u8 = 0x7d;

pub const ESCAPED_MESSAGE_TERMINATOR: u8 = 0x5e;
pub const ESCAPED_MESSAGE_ESCAPE_CHAR: u8 = 0x5d;

#[derive(Debug, Clone, DekuWrite)]
pub struct RequestContainer {
    pub data_type: DataType,
    #[deku(skip)]
    pub use_mdm: bool,
    #[deku(skip, cond = "!*use_mdm")]
    pub mdm_field: i32,
    pub hdlc_encapsulated_request: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, DekuWrite)]
#[deku(id_type = "u32")]
pub enum Request {
    #[deku(id = "115")]
    LogConfig(LogConfigRequest),
}

#[derive(Debug, Clone, PartialEq, DekuWrite)]
#[deku(id_type = "u32", endian = "little")]
pub enum LogConfigRequest {
    #[deku(id = "1")]
    RetrieveIdRanges,

    #[deku(id = "3")]
    SetMask {
        log_type: u32,
        log_mask_bitsize: u32,
        log_mask: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(id_type = "u32", endian = "little")]
pub enum DataType {
    #[deku(id = "32")]
    UserSpace,
    #[deku(id_pat = "_")]
    Other(u32),
}

#[derive(Debug, Clone, PartialEq, Error)]
pub enum DiagParsingError {
    #[error("Failed to parse Message: {0}, data: {1:?}")]
    MessageParsingError(deku::DekuError, Vec<u8>),
    #[error("HDLC decapsulation of message failed: {0}, data: {1:?}")]
    HdlcDecapsulationError(hdlc::HdlcError, Vec<u8>),
}

// this is sorta based on the params qcsuper uses, plus what seems to be used in
// https://github.com/fgsect/scat/blob/f1538b397721df3ab8ba12acd26716abcf21f78b/util.py#L47
pub const CRC_CCITT_ALG: Algorithm<u16> = Algorithm {
    poly: 0x1021,
    init: 0xffff,
    refin: true,
    refout: true,
    width: 16,
    xorout: 0xffff,
    check: 0x2189,
    residue: 0x0000,
};

pub const CRC_CCITT: Crc<u16> = Crc::<u16>::new(&CRC_CCITT_ALG);
/// The largest DIAG container read in one go: the device read buffer
/// (`diag_device`). Container counts and lengths are device-supplied `u32`s,
/// and deku reserves a `Vec` of the declared count before reading; bounding
/// them by what a container can actually hold turns a garbled header into a
/// parse error instead of a multi-GiB reservation ("capacity overflow" panic
/// on 32-bit).
pub const MAX_CONTAINER_BYTES: u32 = 10 * 1024 * 1024;

/// The most entries one container may declare. deku reserves the entry `Vec`
/// (`size_of::<HdlcEncapsulatedMessage>()` per entry: 16 bytes on the 32-bit
/// device, 32 on a 64-bit host) before reading any entry, so the count is
/// bounded by element size, keeping that reservation within
/// `MAX_CONTAINER_BYTES` on every platform. The same limit everywhere, so a
/// container parses or fails alike on the device and on a host.
pub const MAX_CONTAINER_MESSAGES: u32 = MAX_CONTAINER_BYTES / 32;
const _: () = assert!(std::mem::size_of::<HdlcEncapsulatedMessage>() <= 32);

/// Bytes left in the input under `reader`. Called only between whole-byte
/// fields, so no bits are pending in the reader; the position is restored.
fn remaining_bytes<R: deku::no_std_io::Read + deku::no_std_io::Seek>(
    reader: &mut Reader<R>,
) -> Result<u64, DekuError> {
    use deku::no_std_io::SeekFrom;
    let inner = reader.as_mut();
    let io = |e: deku::no_std_io::Error| DekuError::Io(e.kind());
    let pos = inner.stream_position().map_err(io)?;
    let end = inner.seek(SeekFrom::End(0)).map_err(io)?;
    inner.seek(SeekFrom::Start(pos)).map_err(io)?;
    Ok(end.saturating_sub(pos))
}

/// Read `count` container entries, after checking the input can hold them
/// (each takes at least its 4-byte length), so the reservation deku makes for
/// them is bounded by the bytes actually received, not by the header alone.
fn read_messages<R: deku::no_std_io::Read + deku::no_std_io::Seek>(
    reader: &mut Reader<R>,
    count: u32,
) -> Result<Vec<HdlcEncapsulatedMessage>, DekuError> {
    if u64::from(count) * 4 > remaining_bytes(reader)? {
        return Err(DekuError::Assertion(
            "container declares more entries than its bytes can hold".into(),
        ));
    }
    Vec::from_reader_with_ctx(reader, deku::ctx::Limit::new_count(count as usize))
}

/// Read one entry's `len` bytes, after checking that many bytes remain, so a
/// garbled length cannot reserve more than was received.
fn read_entry<R: deku::no_std_io::Read + deku::no_std_io::Seek>(
    reader: &mut Reader<R>,
    len: u32,
) -> Result<Vec<u8>, DekuError> {
    if u64::from(len) > remaining_bytes(reader)? {
        return Err(DekuError::Assertion(
            "container entry is longer than the bytes left".into(),
        ));
    }
    Vec::from_reader_with_ctx(reader, deku::ctx::Limit::new_count(len as usize))
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
pub struct MessagesContainer {
    pub data_type: DataType,
    #[deku(assert = "*num_messages <= MAX_CONTAINER_MESSAGES")]
    pub num_messages: u32,
    #[deku(reader = "read_messages(deku::reader, *num_messages)")]
    pub messages: Vec<HdlcEncapsulatedMessage>,
}

impl MessagesContainer {
    pub fn messages(&self) -> Vec<Result<Message, DiagParsingError>> {
        let mut result = Vec::new();
        for msg in &self.messages {
            for sub_msg in msg.data.split_inclusive(|&b| b == MESSAGE_TERMINATOR) {
                result.push(Message::from_hdlc(sub_msg));
            }
        }
        result
    }
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
pub struct HdlcEncapsulatedMessage {
    #[deku(assert = "*len <= MAX_CONTAINER_BYTES")]
    pub len: u32,
    #[deku(reader = "read_entry(deku::reader, *len)")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(id_type = "u8")]
pub enum Message {
    #[deku(id = "16")]
    Log {
        pending_msgs: u8,
        outer_length: u16,
        inner_length: u16,
        log_type: u16,
        timestamp: Timestamp,
        // pass the log type and log length (inner_length - (sizeof(log_type) + sizeof(timestamp)))
        #[deku(ctx = "*log_type, inner_length.saturating_sub(12)")]
        body: LogBody,
    },

    // kinda unpleasant deku hackery here. deku expects an enum's variant to be
    // right before its data, but in this case, a status value comes between the
    // variants and the data. so we need to use deku's context (ctx) feature to
    // pass those opcodes down to their respective parsers.
    #[deku(id_pat = "_")]
    Response {
        opcode1: u8, // the "id" (from deku's POV) gets parsed into this field
        opcode2: u8,
        opcode3: u8,
        opcode4: u8,
        subopcode: u32,
        status: u32,
        #[deku(ctx = "u32::from_le_bytes([*opcode1, *opcode2, *opcode3, *opcode4]), *subopcode")]
        payload: ResponsePayload,
    },
}

impl Message {
    pub fn from_hdlc(data: &[u8]) -> Result<Message, DiagParsingError> {
        match hdlc_decapsulate(data, &CRC_CCITT) {
            Ok(data) => match Message::from_bytes((&data, 0)) {
                Ok(((leftover_bytes, _), res)) => {
                    if !leftover_bytes.is_empty() {
                        warn!(
                            "warning: {} leftover bytes when parsing Message",
                            leftover_bytes.len()
                        );
                    }
                    Ok(res)
                }
                Err(e) => Err(DiagParsingError::MessageParsingError(e, data)),
            },
            Err(err) => Err(DiagParsingError::HdlcDecapsulationError(err, data.to_vec())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(ctx = "opcode: u32, subopcode: u32", id = "opcode")]
pub enum ResponsePayload {
    #[deku(id = "115")]
    LogConfig(#[deku(ctx = "subopcode")] LogConfigResponse),
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(ctx = "subopcode: u32", id = "subopcode")]
pub enum LogConfigResponse {
    #[deku(id = "1")]
    RetrieveIdRanges { log_mask_sizes: [u32; 16] },

    #[deku(id = "3")]
    SetMask,
}

pub fn build_log_mask_request(
    log_type: u32,
    log_mask_bitsize: u32,
    accepted_log_codes: &[u32],
) -> Request {
    let mut current_byte: u8 = 0;
    let mut num_bits_written: u8 = 0;
    let mut log_mask: Vec<u8> = vec![];
    for i in 0..log_mask_bitsize {
        let log_code: u32 = (log_type << 12) | i;
        if accepted_log_codes.contains(&log_code) {
            current_byte |= 1 << num_bits_written;
        }
        num_bits_written += 1;

        if num_bits_written == 8 || i == log_mask_bitsize - 1 {
            log_mask.push(current_byte);
            current_byte = 0;
            num_bits_written = 0;
        }
    }

    Request::LogConfig(LogConfigRequest::SetMask {
        log_type,
        log_mask_bitsize,
        log_mask,
    })
}

#[cfg(test)]
mod count_bound_tests {
    use super::*;

    fn le(v: u32) -> [u8; 4] {
        v.to_le_bytes()
    }

    /// DataType::UserSpace (32), `count` entries, then `rest`.
    fn container(count: u32, rest: &[u8]) -> Vec<u8> {
        let mut b = le(32).to_vec();
        b.extend(le(count));
        b.extend(rest);
        b
    }

    fn assertion(b: &[u8]) {
        let err = MessagesContainer::from_bytes((b, 0)).unwrap_err();
        assert!(matches!(err, DekuError::Assertion(_)), "{err:?}");
    }

    #[test]
    fn a_container_count_beyond_the_buffer_is_an_assertion_error() {
        assertion(&container(u32::MAX, &[]));
    }

    #[test]
    fn the_container_count_cap_is_exact() {
        // MAX + 1 is rejected by the cap even with the bytes for every entry.
        let n = MAX_CONTAINER_MESSAGES;
        assert_eq!(n, 327_680, "10 MiB / 32-byte entries");
        assertion(&container(n + 1, &vec![0; (n as usize + 1) * 4]));
        // MAX zero-length entries parse.
        let (_, c) = MessagesContainer::from_bytes((&container(n, &vec![0; n as usize * 4]), 0))
            .expect("MAX entries parse");
        assert_eq!(c.messages.len(), n as usize);
    }

    #[test]
    fn a_container_count_must_fit_the_bytes_received() {
        // Three zero-length entries need 12 bytes: 11 is rejected before any
        // reservation, 12 parses.
        assertion(&container(3, &[0; 11]));
        let (_, c) = MessagesContainer::from_bytes((&container(3, &[0; 12]), 0)).expect("parses");
        assert_eq!(c.messages.len(), 3);
    }

    #[test]
    fn a_twelve_byte_header_cannot_reserve_megabytes() {
        // The old cap (MAX_CONTAINER_BYTES / 4 entries) and a 10 MiB first
        // entry: ~50 MiB reserved on the device from 12 bytes. Now rejected.
        assertion(&container(
            MAX_CONTAINER_BYTES / 4,
            &le(MAX_CONTAINER_BYTES),
        ));
        assertion(&container(1, &le(MAX_CONTAINER_BYTES)));
    }

    #[test]
    fn an_entry_length_beyond_the_buffer_is_an_assertion_error() {
        assertion(&container(1, &le(u32::MAX)));
    }

    #[test]
    fn the_entry_length_cap_is_exact() {
        let max = MAX_CONTAINER_BYTES as usize;
        let mut rest = le(MAX_CONTAINER_BYTES + 1).to_vec();
        rest.resize(4 + max + 1, 0xab);
        assertion(&container(1, &rest));
        let mut rest = le(MAX_CONTAINER_BYTES).to_vec();
        rest.resize(4 + max, 0xab);
        let (_, c) = MessagesContainer::from_bytes((&container(1, &rest), 0)).expect("MAX parses");
        assert_eq!(c.messages[0].data.len(), max);
    }

    #[test]
    fn an_entry_length_must_fit_the_bytes_left() {
        let mut rest = le(3).to_vec();
        rest.extend([1, 2]);
        assertion(&container(1, &rest));
        rest.push(3);
        let (_, c) = MessagesContainer::from_bytes((&container(1, &rest), 0)).expect("parses");
        assert_eq!(c.messages[0].data, vec![1, 2, 3]);
    }

    #[test]
    fn a_container_within_the_bounds_still_parses() {
        let mut b = le(32).to_vec();
        b.extend(le(1));
        b.extend(le(3));
        b.extend([1, 2, 3]);
        let (_, c) = MessagesContainer::from_bytes((&b, 0)).expect("parses");
        assert_eq!(c.messages[0].data, vec![1, 2, 3]);
    }

    #[test]
    fn a_umts_nas_length_beyond_its_log_body_is_an_assertion_error() {
        // A 7-byte body: is_uplink (1) + length (4) leave 2 bytes of message.
        let nas = |length: u32, msg: &[u8]| {
            let mut b = vec![1u8];
            b.extend(le(length));
            b.extend(msg);
            let mut cur = std::io::Cursor::new(b);
            let mut r = Reader::new(&mut cur);
            LogBody::from_reader_with_ctx(&mut r, (0x713a, 7))
        };
        for length in [u32::MAX, 3] {
            // 3 = the body + 1, even with the bytes present.
            let err = nas(length, &[0xaa, 0xbb, 0xcc]).unwrap_err();
            assert!(matches!(err, DekuError::Assertion(_)), "{length}: {err:?}");
        }
        // Exactly the body's room parses.
        let ok = nas(2, &[0xaa, 0xbb]).expect("parses");
        assert!(matches!(ok, LogBody::UmtsNasOtaMessage { .. }));
    }
}
