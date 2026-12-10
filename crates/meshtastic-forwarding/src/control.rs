//! Minimal bounded decoder for the pinned Meshtastic Data/Routing protobufs.
//! Input must already have been decoded by the host's channel/crypto service.

pub const ROUTING_APP: u32 = 5;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    InvalidVarint,
    InvalidField,
    InvalidWireType,
    TooLong,
    BufferTooSmall,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Data<'a> {
    pub port: u32,
    pub payload: &'a [u8],
    pub request_id: u32,
    pub reply_id: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Routing {
    None,
    RouteRequest,
    RouteReply,
    Error(u32),
}
fn varint(bytes: &[u8], pos: &mut usize) -> Result<u64, Error> {
    let mut value = 0u64;
    for i in 0..10 {
        let b = *bytes.get(*pos).ok_or(Error::Truncated)?;
        *pos = pos.checked_add(1).ok_or(Error::TooLong)?;
        if i == 9 && b > 1 {
            return Err(Error::InvalidVarint);
        }
        value |= u64::from(b & 0x7f) << (i * 7);
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::InvalidVarint)
}
fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], Error> {
    let end = pos.checked_add(len).ok_or(Error::TooLong)?;
    let value = bytes.get(*pos..end).ok_or(Error::Truncated)?;
    *pos = end;
    Ok(value)
}
fn uint32(value: u64) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::InvalidVarint)
}
fn key(bytes: &[u8], pos: &mut usize) -> Result<(u32, u8), Error> {
    let tag = varint(bytes, pos)?;
    let field = uint32(tag >> 3)?;
    if field == 0 || field > 0x1fff_ffff {
        return Err(Error::InvalidField);
    }
    Ok((field, (tag & 7) as u8))
}
fn skip(bytes: &[u8], pos: &mut usize, wire: u8) -> Result<(), Error> {
    match wire {
        0 => {
            varint(bytes, pos)?;
        }
        1 => {
            take(bytes, pos, 8)?;
        }
        2 => {
            let len = usize::try_from(varint(bytes, pos)?).map_err(|_| Error::TooLong)?;
            take(bytes, pos, len)?;
        }
        5 => {
            take(bytes, pos, 4)?;
        }
        _ => return Err(Error::InvalidWireType),
    }
    Ok(())
}
fn fixed32(bytes: &[u8], pos: &mut usize) -> Result<u32, Error> {
    let b = take(bytes, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
pub fn decode_data(bytes: &[u8]) -> Result<Data<'_>, Error> {
    if bytes.len() > crate::MAX_FRAME_LEN {
        return Err(Error::TooLong);
    }
    let mut out = Data {
        port: 0,
        payload: &[],
        request_id: 0,
        reply_id: 0,
    };
    let mut pos = 0;
    while pos < bytes.len() {
        let (field, wire) = key(bytes, &mut pos)?;
        match (field, wire) {
            (1, 0) => out.port = uint32(varint(bytes, &mut pos)?)?,
            (2, 2) => {
                let len = usize::try_from(varint(bytes, &mut pos)?).map_err(|_| Error::TooLong)?;
                out.payload = take(bytes, &mut pos, len)?;
            }
            (6, 5) => out.request_id = fixed32(bytes, &mut pos)?,
            (7, 5) => out.reply_id = fixed32(bytes, &mut pos)?,
            (1 | 2 | 6 | 7, _) => return Err(Error::InvalidWireType),
            (_, wire) => skip(bytes, &mut pos, wire)?,
        }
    }
    Ok(out)
}
pub fn decode_routing(bytes: &[u8]) -> Result<Routing, Error> {
    if bytes.len() > crate::MAX_FRAME_LEN {
        return Err(Error::TooLong);
    }
    let mut out = Routing::None;
    let mut pos = 0;
    while pos < bytes.len() {
        let (field, wire) = key(bytes, &mut pos)?;
        match (field, wire) {
            (1, 2) | (2, 2) => {
                let len = usize::try_from(varint(bytes, &mut pos)?).map_err(|_| Error::TooLong)?;
                take(bytes, &mut pos, len)?;
                out = if field == 1 {
                    Routing::RouteRequest
                } else {
                    Routing::RouteReply
                };
            }
            (3, 0) => out = Routing::Error(uint32(varint(bytes, &mut pos)?)?),
            (1..=3, _) => return Err(Error::InvalidWireType),
            (_, wire) => skip(bytes, &mut pos, wire)?,
        }
    }
    Ok(out)
}
/// Encode a decoded Data envelope carrying a Routing error/ACK and request ID.
/// The host still needs to encrypt it and construct the radio header.
pub fn encode_ack(request_id: u32, error: u32, output: &mut [u8]) -> Result<usize, Error> {
    let mut value = error;
    let mut encoded = [0u8; 5];
    let mut n = 0;
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        encoded[n] = byte | if value != 0 { 0x80 } else { 0 };
        n += 1;
        if value == 0 {
            break;
        }
    }
    let len = 2 + 2 + 1 + n + 5;
    if output.len() < len {
        return Err(Error::BufferTooSmall);
    }
    output[0] = 8;
    output[1] = ROUTING_APP as u8;
    output[2] = 18;
    output[3] = (1 + n) as u8;
    output[4] = 24;
    output[5..5 + n].copy_from_slice(&encoded[..n]);
    let offset = 5 + n;
    output[offset] = 53;
    output[offset + 1..offset + 5].copy_from_slice(&request_id.to_le_bytes());
    Ok(len)
}
