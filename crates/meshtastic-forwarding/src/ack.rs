//! Host-mediated construction of a Meshtastic routing ACK radio frame.
use crate::{control, Header, BROADCAST, HEADER_LEN, MAX_FRAME_LEN};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AckRequest {
    destination: u32,
    request_id: u32,
    channel_hash: u8,
    hop_limit: u8,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    InvalidNode,
    InvalidPacketId,
    InvalidChannel,
    InvalidHop,
}
impl AckRequest {
    pub fn new(
        destination: u32,
        request_id: u32,
        channel_hash: u32,
        hop_limit: u32,
    ) -> Result<Self, RequestError> {
        if destination == 0 || destination == BROADCAST {
            return Err(RequestError::InvalidNode);
        }
        if request_id == 0 {
            return Err(RequestError::InvalidPacketId);
        }
        let channel_hash = u8::try_from(channel_hash).map_err(|_| RequestError::InvalidChannel)?;
        if hop_limit > 7 {
            return Err(RequestError::InvalidHop);
        }
        Ok(Self {
            destination,
            request_id,
            channel_hash,
            hop_limit: hop_limit as u8,
        })
    }
}

/// The host must resolve the channel hash to the intended channel and key.
/// This trait does not imply encryption authenticates the sender.
pub trait ChannelSealer {
    type Error;
    fn seal(
        &mut self,
        sender: u32,
        packet_id: u32,
        channel_hash: u8,
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<u32, Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildError<E> {
    InvalidNode,
    InvalidPacketId,
    BufferTooSmall,
    InvalidSealedLength,
    Encode(control::Error),
    Seal(E),
}

/// Construct a complete frame in caller-owned scratch. No RF output occurs.
pub fn build_frame<S: ChannelSealer>(
    sealer: &mut S,
    sender: u32,
    packet_id: u32,
    request: AckRequest,
    output: &mut [u8],
) -> Result<u32, BuildError<S::Error>> {
    if sender == 0 || sender == BROADCAST {
        return Err(BuildError::InvalidNode);
    }
    if packet_id == 0 {
        return Err(BuildError::InvalidPacketId);
    }
    if output.len() < HEADER_LEN {
        return Err(BuildError::BufferTooSmall);
    }
    let mut plaintext = [0u8; 32];
    let len =
        control::encode_ack(request.request_id, 0, &mut plaintext).map_err(BuildError::Encode)?;
    let max = output.len().min(MAX_FRAME_LEN);
    let sealed_len = sealer
        .seal(
            sender,
            packet_id,
            request.channel_hash,
            &plaintext[..len],
            &mut output[HEADER_LEN..max],
        )
        .map_err(BuildError::Seal)? as usize;
    if sealed_len == 0 || sealed_len > max - HEADER_LEN {
        return Err(BuildError::InvalidSealedLength);
    }
    let header = Header {
        destination: request.destination,
        origin: sender,
        id: packet_id,
        flags: request.hop_limit | (request.hop_limit << 5),
        channel: request.channel_hash,
        next_hop: 0,
        relay: sender as u8,
    };
    header
        .encode(&mut output[..HEADER_LEN])
        .map_err(|_| BuildError::BufferTooSmall)?;
    Ok((HEADER_LEN + sealed_len) as u32)
}
