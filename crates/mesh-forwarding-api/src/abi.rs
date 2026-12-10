//! Versioned input envelope. This module does not define a Rust or C ABI.
use crate::{Context, Event, Ingress};

pub const MAGIC: u32 = 0x3157_464d;
pub const VERSION: u32 = 1;
pub const HEADER_BYTES: usize = 48;
pub const MAX_PACKET_BYTES: usize = 237;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    BadMagic,
    UnsupportedVersion,
    UnknownEvent,
    UnknownIngress,
    NonzeroReserved,
    InvalidPayload,
    BufferTooSmall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Invocation<'a> {
    pub context: Context,
    pub event: Event<'a>,
}

fn word(bytes: &[u8], index: usize) -> Result<u32, Error> {
    let offset = index.checked_mul(4).ok_or(Error::Truncated)?;
    let end = offset.checked_add(4).ok_or(Error::Truncated)?;
    let data = bytes.get(offset..end).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
}

impl<'a> Invocation<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_BYTES {
            return Err(Error::Truncated);
        }
        if word(bytes, 0)? != MAGIC {
            return Err(Error::BadMagic);
        }
        if word(bytes, 1)? != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let event = word(bytes, 2)?;
        let ingress = match word(bytes, 3)? {
            1 => Ingress::Radio,
            2 => Ingress::Mqtt,
            3 => Ingress::Local,
            _ => return Err(Error::UnknownIngress),
        };
        let now_ms = u64::from(word(bytes, 4)?) | (u64::from(word(bytes, 5)?) << 32);
        let random = word(bytes, 6)?;
        let offset = word(bytes, 7)?;
        let len = word(bytes, 8)?;
        if word(bytes, 9)? != 0 || word(bytes, 10)? != 0 || word(bytes, 11)? != 0 {
            return Err(Error::NonzeroReserved);
        }
        let event = match event {
            1 | 2 => {
                if offset != HEADER_BYTES as u32 || len > MAX_PACKET_BYTES as u32 {
                    return Err(Error::InvalidPayload);
                }
                let end = HEADER_BYTES
                    .checked_add(len as usize)
                    .ok_or(Error::InvalidPayload)?;
                if end != bytes.len() {
                    return Err(Error::InvalidPayload);
                }
                let payload = bytes.get(HEADER_BYTES..end).ok_or(Error::InvalidPayload)?;
                if event == 1 {
                    Event::Receive(payload)
                } else {
                    Event::Submit(payload)
                }
            }
            3 | 4 => {
                if offset != 0 || len != 0 || bytes.len() != HEADER_BYTES {
                    return Err(Error::InvalidPayload);
                }
                if event == 3 {
                    Event::Poll
                } else {
                    Event::Reset
                }
            }
            _ => return Err(Error::UnknownEvent),
        };
        Ok(Self {
            context: Context {
                now_ms,
                random,
                ingress,
            },
            event,
        })
    }

    /// Encode atomically: validation precedes any writes to the output buffer.
    pub fn encode(&self, output: &mut [u8]) -> Result<u32, Error> {
        let (event, payload) = match self.event {
            Event::Receive(bytes) => (1, Some(bytes)),
            Event::Submit(bytes) => (2, Some(bytes)),
            Event::Poll => (3, None),
            Event::Reset => (4, None),
        };
        let payload_len = payload.map_or(0, <[u8]>::len);
        if payload_len > MAX_PACKET_BYTES {
            return Err(Error::InvalidPayload);
        }
        let total = HEADER_BYTES
            .checked_add(payload_len)
            .ok_or(Error::InvalidPayload)?;
        if output.len() < total {
            return Err(Error::BufferTooSmall);
        }
        let ingress = match self.context.ingress {
            Ingress::Radio => 1,
            Ingress::Mqtt => 2,
            Ingress::Local => 3,
        };
        let values = [
            MAGIC,
            VERSION,
            event,
            ingress,
            self.context.now_ms as u32,
            (self.context.now_ms >> 32) as u32,
            self.context.random,
            if payload.is_some() {
                HEADER_BYTES as u32
            } else {
                0
            },
            payload_len as u32,
            0,
            0,
            0,
        ];
        for (chunk, value) in output[..HEADER_BYTES]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(values)
        {
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        if let Some(bytes) = payload {
            output[HEADER_BYTES..total].copy_from_slice(bytes);
        }
        Ok(total as u32)
    }
}
