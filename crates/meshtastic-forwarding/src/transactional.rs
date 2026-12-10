//! Host-stored forwarding transition, specification 18 dual-execution profile.
//! Experimental: reliable routing and upstream role behavior are not complete.
use crate::{Config, Context, Error, Header, Ingress, PacketKey, Role, BROADCAST, MAX_FRAME_LEN};
use mesh_forwarding_api::{
    host::{
        HostTransaction, ReadResult, StagedEffect, StateKey, StepError, TransactionalForwarding,
    },
    Event,
};

const CLOCK: u32 = 1;
const HISTORY: u32 = 2;
const QUEUE: u32 = 3;
const RETRY: u32 = 4;
const ROUTE: u32 = 5;
const FAVORITE: u32 = 6;
const TIMER: u32 = 1;
const MAX_SLOTS: u32 = 64;
const HISTORY_LEN: usize = 25;
const QUEUE_HEADER: usize = 12;
const QUEUE_LEN: usize = QUEUE_HEADER + MAX_FRAME_LEN;
const RETRY_HEADER: usize = 20;
const RETRY_LEN: usize = RETRY_HEADER + MAX_FRAME_LEN;
pub const NOTIFY_MAX_RETRANSMIT: u32 = 1;
pub const NOTIFY_ROUTE_TABLE_FULL: u32 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    Frame(Error),
    Control(crate::control::Error),
    InvalidCapacity,
    CorruptState,
    InvalidPort,
    TimeRegressed,
    Full,
    Duplicate,
}
impl From<Error> for ProtocolError {
    fn from(e: Error) -> Self {
        Self::Frame(e)
    }
}
type ResultOf<T, H> = Result<T, StepError<ProtocolError, H>>;
type RetryRecord = (u64, u32, bool, usize, Header);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckPolicy {
    Allow,
    SuppressForModuleReply,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FavoriteKind {
    Router,
    Other,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AirtimeObservation {
    Receive { airtime_ms: u32 },
    Transmit { airtime_ms: u32, packet: PacketKey },
}
fn key(table: u32, index: u32) -> StateKey {
    StateKey { table, index }
}
fn read<T: HostTransaction>(
    host: &mut T,
    key: StateKey,
    buf: &mut [u8],
) -> ResultOf<Option<usize>, T::Error> {
    match host.read(key, buf).map_err(StepError::Host)? {
        ReadResult::Missing => Ok(None),
        ReadResult::Value { len } if (len as usize) <= buf.len() => Ok(Some(len as usize)),
        _ => Err(StepError::Protocol(ProtocolError::CorruptState)),
    }
}
fn u32le(bytes: &[u8], offset: usize) -> Option<u32> {
    let a = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([a[0], a[1], a[2], a[3]]))
}
fn u64le(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(
        u64::from(u32le(bytes, offset)?) | (u64::from(u32le(bytes, offset.checked_add(4)?)?) << 32),
    )
}
#[derive(Clone, Copy)]
struct History {
    key: PacketKey,
    until: u64,
    hops: u8,
    next_hop: u8,
    our_tx_hops: u8,
    relayers: [u8; 6],
}
impl History {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != HISTORY_LEN {
            return None;
        }
        Some(Self {
            key: PacketKey {
                origin: u32le(bytes, 0)?,
                id: u32le(bytes, 4)?,
            },
            until: u64le(bytes, 8)?,
            hops: *bytes.get(16)?,
            next_hop: *bytes.get(17)?,
            our_tx_hops: *bytes.get(18)?,
            relayers: [
                bytes[19], bytes[20], bytes[21], bytes[22], bytes[23], bytes[24],
            ],
        })
    }
    fn encode(self) -> [u8; HISTORY_LEN] {
        let mut b = [0; HISTORY_LEN];
        b[0..4].copy_from_slice(&self.key.origin.to_le_bytes());
        b[4..8].copy_from_slice(&self.key.id.to_le_bytes());
        b[8..16].copy_from_slice(&self.until.to_le_bytes());
        b[16] = self.hops;
        b[17] = self.next_hop;
        b[18] = self.our_tx_hops;
        b[19..25].copy_from_slice(&self.relayers);
        b
    }
    fn has_relayer(&self, relay: u8) -> bool {
        relay != 0 && self.relayers.contains(&relay)
    }
    fn add_relayer(&mut self, relay: u8) {
        if relay != 0 && !self.has_relayer(relay) {
            self.relayers.rotate_right(1);
            self.relayers[0] = relay;
        }
    }
    fn remove_relayer(&mut self, relay: u8) {
        for item in &mut self.relayers {
            if *item == relay {
                *item = 0;
            }
        }
    }
}

/// Immutable settings; persistent state resides exclusively in host tables.
pub struct TransactionalRouter {
    config: Config,
    history_slots: u32,
    queue_slots: u32,
    retry_slots: u32,
    retry_ms: u32,
    retransmissions: u32,
    route_slots: u32,
    response_hops: u8,
    favorite_slots: u32,
}
impl TransactionalRouter {
    pub fn observe_airtime<T: HostTransaction>(
        &self,
        ctx: &Context,
        observation: AirtimeObservation,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        self.advance_clock(ctx, host)?;
        let mut buf = [0; RETRY_LEN];
        for i in 0..self.retry_slots {
            if let Some((due, _, true, len, header)) = self.read_retry(host, i, &mut buf)? {
                let amount = match observation {
                    AirtimeObservation::Receive { airtime_ms } => airtime_ms,
                    AirtimeObservation::Transmit { packet, .. } if packet == header.key() => {
                        continue
                    }
                    AirtimeObservation::Transmit { airtime_ms, .. } => airtime_ms,
                };
                buf[..8].copy_from_slice(&due.saturating_add(u64::from(amount)).to_le_bytes());
                host.write(key(RETRY, i), &buf[..len])
                    .map_err(StepError::Host)?;
            }
        }
        self.schedule(host)
    }
    /// Decode routing metadata and process a receive in one host transaction.
    /// The caller must supply plaintext produced by its channel decoder.
    pub fn receive_decoded<T: HostTransaction>(
        &self,
        ctx: &Context,
        frame: &[u8],
        decoded: &[u8],
        ack_policy: AckPolicy,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        self.receive_decoded_inner(ctx, frame, decoded, ack_policy, None, host)
    }
    pub fn receive_decoded_radio<T: HostTransaction>(
        &self,
        ctx: &Context,
        frame: &[u8],
        decoded: &[u8],
        ack_policy: AckPolicy,
        relay_delay_ms: u32,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        if ctx.ingress != Ingress::Radio {
            return Err(StepError::Protocol(ProtocolError::Frame(
                Error::InvalidSource,
            )));
        }
        self.receive_decoded_inner(ctx, frame, decoded, ack_policy, Some(relay_delay_ms), host)
    }
    fn receive_decoded_inner<T: HostTransaction>(
        &self,
        ctx: &Context,
        frame: &[u8],
        decoded: &[u8],
        ack_policy: AckPolicy,
        relay_delay_ms: Option<u32>,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        let header = Header::decode(frame).map_err(|e| StepError::Protocol(e.into()))?;
        let data = crate::control::decode_data(decoded)
            .map_err(|e| StepError::Protocol(ProtocolError::Control(e)))?;
        if data.port == 0 {
            return Err(StepError::Protocol(ProtocolError::InvalidPort));
        }
        if data.port == crate::control::ROUTING_APP {
            crate::control::decode_routing(data.payload)
                .map_err(|e| StepError::Protocol(ProtocolError::Control(e)))?;
        }
        self.process(ctx, Event::Receive(frame), relay_delay_ms, host)?;
        if data.request_id != 0 {
            self.learn_reply_route(ctx, header, data.request_id, host)?;
            self.observe_routing_reply(ctx, header, data.request_id, host)?;
        }
        if ack_policy == AckPolicy::Allow
            && header.destination == self.config.node
            && header.origin != self.config.node
        {
            let response = data.request_id != 0 || data.reply_id != 0;
            let directed = header.next_hop != 0 && header.next_hop == self.config.node as u8;
            let hop_limit = if header.wants_ack() && !response {
                let used = header.hop_start().checked_sub(header.hop_limit());
                Some(match used {
                    Some(used) if used > self.response_hops => used,
                    Some(_) if header.hop_start() == 0 => 0,
                    Some(used) if used.saturating_add(2) < self.response_hops => used + 2,
                    _ => self.response_hops,
                })
            } else if (header.wants_ack()
                && response
                && (header.hop_start() == header.hop_limit() || directed))
                || (!header.wants_ack() && directed && header.hop_limit() > 0)
            {
                Some(0)
            } else {
                None
            };
            if let Some(hop_limit) = hop_limit {
                host.stage(StagedEffect::AckNeeded {
                    destination: header.origin,
                    request_id: header.id,
                    channel: u32::from(header.channel),
                    hop_limit: u32::from(hop_limit),
                })
                .map_err(StepError::Host)?;
            }
        }
        Ok(())
    }
    /// `decoded_data` must come from the host's selected channel decoder.
    /// The routing header and channel are still unauthenticated wire metadata.
    pub fn observe_decoded_response<T: HostTransaction>(
        &self,
        ctx: &Context,
        radio_frame: &[u8],
        decoded_data: &[u8],
        host: &mut T,
    ) -> ResultOf<bool, T::Error> {
        let header = Header::decode(radio_frame).map_err(|e| StepError::Protocol(e.into()))?;
        let data = crate::control::decode_data(decoded_data)
            .map_err(|e| StepError::Protocol(ProtocolError::Control(e)))?;
        if data.port == 0 {
            return Err(StepError::Protocol(ProtocolError::InvalidPort));
        }
        if data.port == crate::control::ROUTING_APP {
            crate::control::decode_routing(data.payload)
                .map_err(|e| StepError::Protocol(ProtocolError::Control(e)))?;
        }
        self.advance_clock(ctx, host)?;
        self.learn_reply_route(ctx, header, data.request_id, host)?;
        self.observe_routing_reply(ctx, header, data.request_id, host)
    }
    fn observe_routing_reply<T: HostTransaction>(
        &self,
        ctx: &Context,
        header: Header,
        request_id: u32,
        host: &mut T,
    ) -> ResultOf<bool, T::Error> {
        if header.destination == self.config.node {
            return self.observe_response(
                ctx,
                header.origin,
                header.destination,
                header.channel,
                request_id,
                host,
            );
        }
        if header.destination == BROADCAST || request_id == 0 {
            return Ok(false);
        }
        let packet = PacketKey {
            origin: header.destination,
            id: request_id,
        };
        let Some(index) = self.find_retry(host, packet)? else {
            return Ok(false);
        };
        let mut buf = [0; RETRY_LEN];
        if self
            .read_retry(host, index, &mut buf)?
            .is_some_and(|(_, _, armed, _, h)| armed && h.channel == header.channel)
        {
            host.delete(key(RETRY, index)).map_err(StepError::Host)?;
            self.schedule(host)?;
            return Ok(true);
        }
        Ok(false)
    }
    pub fn new(
        config: Config,
        history_slots: u32,
        queue_slots: u32,
    ) -> Result<Self, ProtocolError> {
        if history_slots > MAX_SLOTS || queue_slots > MAX_SLOTS {
            return Err(ProtocolError::InvalidCapacity);
        }
        Ok(Self {
            config,
            history_slots,
            queue_slots,
            retry_slots: 0,
            retry_ms: 0,
            retransmissions: 0,
            route_slots: 0,
            response_hops: 3,
            favorite_slots: 0,
        })
    }
    pub fn with_favorites(mut self, slots: u32) -> Result<Self, ProtocolError> {
        if slots > MAX_SLOTS {
            return Err(ProtocolError::InvalidCapacity);
        }
        self.favorite_slots = slots;
        Ok(self)
    }
    pub fn set_favorite<T: HostTransaction>(
        &self,
        host: &mut T,
        node: u32,
        kind: FavoriteKind,
    ) -> ResultOf<(), T::Error> {
        let mut buf = [0; 8];
        let mut free = None;
        for i in 0..self.favorite_slots {
            match read(host, key(FAVORITE, i), &mut buf)? {
                None => {
                    free.get_or_insert(i);
                }
                Some(8) if u32le(&buf, 0) == Some(node) => {
                    free = Some(i);
                    break;
                }
                Some(8) => (),
                _ => return Err(StepError::Protocol(ProtocolError::CorruptState)),
            }
        }
        let i = free.ok_or(StepError::Protocol(ProtocolError::Full))?;
        buf[..4].copy_from_slice(&node.to_le_bytes());
        buf[4..].copy_from_slice(
            &(match kind {
                FavoriteKind::Router => 1u32,
                FavoriteKind::Other => 2u32,
            })
            .to_le_bytes(),
        );
        host.write(key(FAVORITE, i), &buf).map_err(StepError::Host)
    }
    fn favorite<T: HostTransaction>(
        &self,
        host: &mut T,
        node: Option<u32>,
        router_byte: Option<u8>,
    ) -> ResultOf<bool, T::Error> {
        let mut buf = [0; 8];
        for i in 0..self.favorite_slots {
            if let Some(n) = read(host, key(FAVORITE, i), &mut buf)? {
                if n != 8 {
                    return Err(StepError::Protocol(ProtocolError::CorruptState));
                }
                let number =
                    u32le(&buf, 0).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
                let kind =
                    u32le(&buf, 4).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
                if kind != 1 && kind != 2 {
                    return Err(StepError::Protocol(ProtocolError::CorruptState));
                }
                if node == Some(number) || (router_byte == Some(number as u8) && kind == 1) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    fn may_cancel<T: HostTransaction>(
        &self,
        host: &mut T,
        header: Header,
    ) -> ResultOf<bool, T::Error> {
        match self.config.role {
            Role::Router | Role::RouterLate => Ok(false),
            Role::ClientBase => Ok(!self.favorite(host, Some(header.origin), None)?
                && !self.favorite(host, Some(header.destination), None)?),
            Role::Client | Role::Mute => Ok(true),
        }
    }
    fn forward_header<T: HostTransaction>(
        &self,
        host: &mut T,
        now: u64,
        mut h: Header,
    ) -> ResultOf<Header, T::Error> {
        let is_router = matches!(
            self.config.role,
            Role::Router | Role::RouterLate | Role::ClientBase
        );
        let preserve = is_router
            && h.hop_start() != h.hop_limit()
            && self.favorite(host, None, Some(h.relay))?;
        if !preserve {
            let hops = h
                .hop_limit()
                .checked_sub(1)
                .ok_or(StepError::Protocol(ProtocolError::Frame(Error::InvalidHop)))?;
            h.set_hop_limit(hops)
                .map_err(|e| StepError::Protocol(e.into()))?;
        }
        h.next_hop = if h.next_hop == 0 {
            0
        } else {
            self.route(host, now, h.destination, h.relay)?.unwrap_or(0)
        };
        h.relay = self.config.node as u8;
        Ok(h)
    }
    pub fn with_response_hops(mut self, hops: u8) -> Result<Self, ProtocolError> {
        if hops > 7 {
            return Err(ProtocolError::Frame(Error::InvalidHop));
        }
        self.response_hops = hops;
        Ok(self)
    }
    fn learn_reply_route<T: HostTransaction>(
        &self,
        ctx: &Context,
        reply: Header,
        request_id: u32,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        if self.route_slots == 0
            || self.config.history_ms == 0
            || request_id == 0
            || reply.origin == 0
            || reply.origin == BROADCAST
            || reply.relay == 0
        {
            return Ok(());
        }
        let origin = PacketKey {
            origin: reply.destination,
            id: request_id,
        };
        for i in 0..self.history_slots {
            let Some(history) = self.read_history(host, i)? else {
                continue;
            };
            if history.key != origin || history.until <= ctx.now_ms {
                continue;
            }
            let own = self.config.node as u8;
            let we_relayed = history.has_relayer(own);
            let reply_relayed = history.has_relayer(reply.relay);
            let sole = we_relayed && history.relayers.iter().filter(|&&v| v != 0).count() == 1;
            if we_relayed && (reply_relayed || (reply.hop_start() == reply.hop_limit() && sole)) {
                match self.set_route(
                    host,
                    ctx.now_ms,
                    reply.origin,
                    reply.relay,
                    self.config.history_ms,
                ) {
                    Ok(()) => (),
                    Err(StepError::Protocol(ProtocolError::Full)) => host
                        .stage(StagedEffect::Notify {
                            code: NOTIFY_ROUTE_TABLE_FULL,
                            reference: reply.origin,
                        })
                        .map_err(StepError::Host)?,
                    Err(error) => return Err(error),
                }
            }
            break;
        }
        Ok(())
    }
    pub fn with_routes(mut self, slots: u32) -> Result<Self, ProtocolError> {
        if slots > MAX_SLOTS {
            return Err(ProtocolError::InvalidCapacity);
        }
        self.route_slots = slots;
        Ok(self)
    }
    fn route<T: HostTransaction>(
        &self,
        host: &mut T,
        now: u64,
        destination: u32,
        previous: u8,
    ) -> ResultOf<Option<u8>, T::Error> {
        let mut buf = [0; 16];
        for i in 0..self.route_slots {
            if let Some(n) = read(host, key(ROUTE, i), &mut buf)? {
                if n != 16 {
                    return Err(StepError::Protocol(ProtocolError::CorruptState));
                }
                let dest =
                    u32le(&buf, 0).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
                let via = u32le(&buf, 4).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
                let expiry =
                    u64le(&buf, 8).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
                if via == 0 || via > 255 {
                    return Err(StepError::Protocol(ProtocolError::CorruptState));
                }
                if dest == destination && expiry > now && via != u32::from(previous) {
                    return Ok(Some(via as u8));
                }
            }
        }
        Ok(None)
    }
    /// Install a next-hop hint supplied by the host's routing policy.
    pub fn set_route<T: HostTransaction>(
        &self,
        host: &mut T,
        now: u64,
        destination: u32,
        via: u8,
        ttl_ms: u32,
    ) -> ResultOf<(), T::Error> {
        if destination == BROADCAST || via == 0 || ttl_ms == 0 {
            return Err(StepError::Protocol(ProtocolError::Frame(
                Error::InvalidRoute,
            )));
        }
        let mut buf = [0; 16];
        let mut free = None;
        for i in 0..self.route_slots {
            match read(host, key(ROUTE, i), &mut buf)? {
                None => {
                    free.get_or_insert(i);
                }
                Some(16) => {
                    let dest =
                        u32le(&buf, 0).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
                    let expiry =
                        u64le(&buf, 8).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
                    if dest == destination {
                        free = Some(i);
                        break;
                    }
                    if expiry <= now {
                        free.get_or_insert(i);
                    }
                }
                _ => return Err(StepError::Protocol(ProtocolError::CorruptState)),
            }
        }
        let i = free.ok_or(StepError::Protocol(ProtocolError::Full))?;
        buf[..4].copy_from_slice(&destination.to_le_bytes());
        buf[4..8].copy_from_slice(&u32::from(via).to_le_bytes());
        buf[8..16].copy_from_slice(&now.saturating_add(u64::from(ttl_ms)).to_le_bytes());
        host.write(key(ROUTE, i), &buf).map_err(StepError::Host)
    }
    fn clear_route<T: HostTransaction>(
        &self,
        host: &mut T,
        destination: u32,
    ) -> ResultOf<(), T::Error> {
        let mut buf = [0; 16];
        for i in 0..self.route_slots {
            match read(host, key(ROUTE, i), &mut buf)? {
                None => (),
                Some(16) if u32le(&buf, 0) == Some(destination) => {
                    host.delete(key(ROUTE, i)).map_err(StepError::Host)?
                }
                Some(16) => (),
                _ => return Err(StepError::Protocol(ProtocolError::CorruptState)),
            }
        }
        Ok(())
    }
    pub fn with_reliability(
        mut self,
        slots: u32,
        retry_ms: u32,
        retransmissions: u32,
    ) -> Result<Self, ProtocolError> {
        if slots > MAX_SLOTS || (slots > 0 && retry_ms == 0) {
            return Err(ProtocolError::InvalidCapacity);
        }
        self.retry_slots = slots;
        self.retry_ms = retry_ms;
        self.retransmissions = retransmissions;
        Ok(self)
    }
    // Retry record: deadline u64, remaining u32, armed u32, frame length u32, frame.
    fn read_retry<T: HostTransaction>(
        &self,
        host: &mut T,
        index: u32,
        buf: &mut [u8; RETRY_LEN],
    ) -> ResultOf<Option<RetryRecord>, T::Error> {
        let Some(n) = read(host, key(RETRY, index), buf)? else {
            return Ok(None);
        };
        let due = u64le(&buf[..n], 0).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
        let remaining =
            u32le(&buf[..n], 8).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
        let armed = match u32le(&buf[..n], 12) {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(StepError::Protocol(ProtocolError::CorruptState)),
        };
        let len =
            u32le(&buf[..n], 16).ok_or(StepError::Protocol(ProtocolError::CorruptState))? as usize;
        if len > MAX_FRAME_LEN || RETRY_HEADER.checked_add(len) != Some(n) {
            return Err(StepError::Protocol(ProtocolError::CorruptState));
        }
        let header = Header::decode(&buf[RETRY_HEADER..n])
            .map_err(|_| StepError::Protocol(ProtocolError::CorruptState))?;
        Ok(Some((due, remaining, armed, n, header)))
    }
    fn find_retry<T: HostTransaction>(
        &self,
        host: &mut T,
        packet: PacketKey,
    ) -> ResultOf<Option<u32>, T::Error> {
        let mut buf = [0; RETRY_LEN];
        for i in 0..self.retry_slots {
            if self
                .read_retry(host, i, &mut buf)?
                .is_some_and(|(_, _, _, _, h)| h.key() == packet)
            {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
    fn reserve_retry<T: HostTransaction>(
        &self,
        host: &mut T,
        frame: &[u8],
        header: Header,
    ) -> ResultOf<(), T::Error> {
        let mut buf = [0; RETRY_LEN];
        for i in 0..self.retry_slots {
            if self.read_retry(host, i, &mut buf)?.is_none() {
                let end = RETRY_HEADER + frame.len();
                buf = [0; RETRY_LEN];
                buf[8..12].copy_from_slice(&self.retransmissions.to_le_bytes());
                buf[16..20].copy_from_slice(&(frame.len() as u32).to_le_bytes());
                buf[RETRY_HEADER..end].copy_from_slice(frame);
                header
                    .encode(&mut buf[RETRY_HEADER..end])
                    .map_err(|e| StepError::Protocol(e.into()))?;
                return host
                    .write(key(RETRY, i), &buf[..end])
                    .map_err(StepError::Host);
            }
        }
        Err(StepError::Protocol(ProtocolError::Full))
    }
    /// Caller supplies response metadata only after decoding the packet for the selected channel.
    pub fn observe_response<T: HostTransaction>(
        &self,
        ctx: &Context,
        source: u32,
        destination: u32,
        channel: u8,
        request_id: u32,
        host: &mut T,
    ) -> ResultOf<bool, T::Error> {
        if destination != self.config.node || request_id == 0 {
            return Ok(false);
        }
        self.advance_clock(ctx, host)?;
        let mut buf = [0; RETRY_LEN];
        for i in 0..self.retry_slots {
            if let Some((_, _, true, _, h)) = self.read_retry(host, i, &mut buf)? {
                if h.origin == destination
                    && h.id == request_id
                    && h.destination == source
                    && h.channel == channel
                {
                    host.delete(key(RETRY, i)).map_err(StepError::Host)?;
                    self.schedule(host)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    fn read_history<T: HostTransaction>(
        &self,
        host: &mut T,
        index: u32,
    ) -> ResultOf<Option<History>, T::Error> {
        let mut buf = [0; HISTORY_LEN];
        match read(host, key(HISTORY, index), &mut buf)? {
            None => Ok(None),
            Some(len) => History::decode(&buf[..len])
                .map(Some)
                .ok_or(StepError::Protocol(ProtocolError::CorruptState)),
        }
    }
    fn advance_clock<T: HostTransaction>(
        &self,
        ctx: &Context,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        let mut clock = [0; 8];
        if let Some(len) = read(host, key(CLOCK, 0), &mut clock)? {
            if len != 8 {
                return Err(StepError::Protocol(ProtocolError::CorruptState));
            }
            if u64::from_le_bytes(clock) > ctx.now_ms {
                return Err(StepError::Protocol(ProtocolError::TimeRegressed));
            }
        }
        host.write(key(CLOCK, 0), &ctx.now_ms.to_le_bytes())
            .map_err(StepError::Host)
    }
    fn read_queue<T: HostTransaction>(
        &self,
        host: &mut T,
        index: u32,
        buf: &mut [u8; QUEUE_LEN],
    ) -> ResultOf<Option<(u64, usize, Header)>, T::Error> {
        let Some(n) = read(host, key(QUEUE, index), buf)? else {
            return Ok(None);
        };
        let due = u64le(&buf[..n], 0).ok_or(StepError::Protocol(ProtocolError::CorruptState))?;
        let len =
            u32le(&buf[..n], 8).ok_or(StepError::Protocol(ProtocolError::CorruptState))? as usize;
        if len > MAX_FRAME_LEN || QUEUE_HEADER.checked_add(len) != Some(n) {
            return Err(StepError::Protocol(ProtocolError::CorruptState));
        }
        let h = Header::decode(&buf[QUEUE_HEADER..n])
            .map_err(|_| StepError::Protocol(ProtocolError::CorruptState))?;
        Ok(Some((due, n, h)))
    }
    fn find_pending<T: HostTransaction>(
        &self,
        host: &mut T,
        packet: PacketKey,
    ) -> ResultOf<Option<u32>, T::Error> {
        let mut buf = [0; QUEUE_LEN];
        for i in 0..self.queue_slots {
            if self
                .read_queue(host, i, &mut buf)?
                .is_some_and(|(_, _, h)| h.key() == packet)
            {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
    fn schedule<T: HostTransaction>(&self, host: &mut T) -> ResultOf<(), T::Error> {
        let mut buf = [0; QUEUE_LEN];
        let mut next: Option<u64> = None;
        for i in 0..self.queue_slots {
            if let Some((due, _, _)) = self.read_queue(host, i, &mut buf)? {
                next = Some(next.map_or(due, |v| v.min(due)));
            }
        }
        let mut retry = [0; RETRY_LEN];
        for i in 0..self.retry_slots {
            if let Some((due, _, true, _, _)) = self.read_retry(host, i, &mut retry)? {
                next = Some(next.map_or(due, |v| v.min(due)));
            }
        }
        host.stage(match next {
            Some(at_ms) => StagedEffect::SetTimer {
                token: TIMER,
                at_ms,
            },
            None => StagedEffect::CancelTimer { token: TIMER },
        })
        .map_err(StepError::Host)
    }
    fn queue<T: HostTransaction>(
        &self,
        host: &mut T,
        slot: u32,
        due: u64,
        frame: &[u8],
        mut header: Header,
    ) -> ResultOf<(), T::Error> {
        let mut buf = [0; QUEUE_LEN];
        let end = QUEUE_HEADER + frame.len();
        if end > buf.len() {
            return Err(StepError::Protocol(ProtocolError::Frame(Error::TooLong)));
        }
        buf[..8].copy_from_slice(&due.to_le_bytes());
        buf[8..12].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        buf[QUEUE_HEADER..end].copy_from_slice(frame);
        let needs_retry = (header.origin == self.config.node && header.wants_ack())
            || (header.destination != BROADCAST
                && header.next_hop != 0
                && (header.hop_limit() > 0 || header.wants_ack()));
        if needs_retry && self.find_retry(host, header.key())?.is_none() {
            self.reserve_retry(host, frame, header)?;
        }
        if header.destination == BROADCAST {
            header.flags &= !8;
        }
        header
            .encode(&mut buf[QUEUE_HEADER..end])
            .map_err(|e| StepError::Protocol(e.into()))?;
        host.write(key(QUEUE, slot), &buf[..end])
            .map_err(StepError::Host)
    }
    fn free_queue<T: HostTransaction>(&self, host: &mut T) -> ResultOf<u32, T::Error> {
        let mut buf = [0; QUEUE_LEN];
        for i in 0..self.queue_slots {
            if self.read_queue(host, i, &mut buf)?.is_none() {
                return Ok(i);
            }
        }
        Err(StepError::Protocol(ProtocolError::Full))
    }
    fn packet<T: HostTransaction>(
        &self,
        ctx: &Context,
        frame: &[u8],
        submit: bool,
        relay_delay: Option<u32>,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        let mut h = Header::decode(frame).map_err(|e| StepError::Protocol(e.into()))?;
        if submit && h.origin != self.config.node {
            return Err(StepError::Protocol(ProtocolError::Frame(
                Error::InvalidSource,
            )));
        }
        if h.id == 0 {
            if submit {
                return Err(StepError::Protocol(ProtocolError::Frame(
                    Error::InvalidPacketId,
                )));
            }
            if h.origin == BROADCAST {
                return Err(StepError::Protocol(ProtocolError::Frame(
                    Error::InvalidSource,
                )));
            }
            if h.destination == self.config.node || h.destination == BROADCAST {
                host.stage(StagedEffect::Deliver { bytes: frame })
                    .map_err(StepError::Host)?;
            }
            return Ok(());
        }
        if !submit && h.origin == BROADCAST {
            return Err(StepError::Protocol(ProtocolError::Frame(
                Error::InvalidSource,
            )));
        }
        if submit && h.destination == self.config.node {
            return host
                .stage(StagedEffect::Deliver { bytes: frame })
                .map_err(StepError::Host);
        }
        if submit {
            h.flags = (h.flags & 0x1f) | (h.hop_limit() << 5);
        }
        let packet = h.key();
        let mut implicit_ack = false;
        if !submit
            && ctx.ingress == Ingress::Radio
            && (h.origin == self.config.node || h.destination != BROADCAST)
        {
            if let Some(i) = self.find_retry(host, packet)? {
                let mut retry = [0; RETRY_LEN];
                if self
                    .read_retry(host, i, &mut retry)?
                    .is_some_and(|(_, _, armed, _, _)| armed)
                {
                    host.delete(key(RETRY, i)).map_err(StepError::Host)?;
                    implicit_ack = true;
                }
            }
        }
        let mut free = None;
        for i in 0..self.history_slots {
            if let Some(mut old) = self.read_history(host, i)? {
                let pending = self.find_pending(host, old.key)?;
                if old.until <= ctx.now_ms
                    && pending.is_none()
                    && !(implicit_ack && old.key == packet)
                    && self.find_retry(host, old.key)?.is_none()
                {
                    free.get_or_insert(i);
                    continue;
                }
                if old.key == packet {
                    if submit {
                        return Err(StepError::Protocol(ProtocolError::Duplicate));
                    }
                    let own = self.config.node as u8;
                    let fallback = old.next_hop != 0
                        && old.next_hop != own
                        && h.next_hop == 0
                        && old.has_relayer(h.relay)
                        && !old.has_relayer(own)
                        && !old.has_relayer(old.next_hop);
                    let highest_hops = old.hops;
                    if h.relay == own {
                        old.add_relayer(own);
                        old.our_tx_hops = h.hop_limit();
                    } else if old.has_relayer(own)
                        && (h.hop_limit() == old.our_tx_hops
                            || old.our_tx_hops.checked_sub(1) == Some(h.hop_limit()))
                    {
                        old.add_relayer(h.relay);
                    }
                    old.hops = old.hops.max(h.hop_limit());
                    old.until = ctx.now_ms.saturating_add(u64::from(self.config.history_ms));
                    if let Some(q) = pending {
                        if h.origin != self.config.node
                            && h.destination != self.config.node
                            && h.hop_limit() > highest_hops
                            && h.hop_limit() > 0
                            && (h.next_hop == 0 || h.next_hop == self.config.node as u8)
                        {
                            let received_hops = h.hop_limit();
                            h = self.forward_header(host, ctx.now_ms, h)?;
                            old.add_relayer(own);
                            old.our_tx_hops = h.hop_limit();
                            let mut b = [0; QUEUE_LEN];
                            let due = self
                                .read_queue(host, q, &mut b)?
                                .ok_or(StepError::Protocol(ProtocolError::CorruptState))?
                                .0;
                            self.queue(host, q, due, frame, h)?;
                            old.hops = received_hops;
                        } else if ctx.ingress == Ingress::Radio
                            && h.origin != self.config.node
                            && self.may_cancel(host, h)?
                            && old.next_hop != self.config.node as u8
                            && h.hop_start() != h.hop_limit()
                        {
                            host.delete(key(QUEUE, q)).map_err(StepError::Host)?;
                            old.remove_relayer(own);
                        }
                    } else if h.origin != self.config.node
                        && h.destination != self.config.node
                        && h.id != 0
                        && ((h.hop_start() > 0 && h.hop_start() == h.hop_limit()) || fallback)
                        && h.hop_limit() > 0
                        && self.config.role != Role::Mute
                        && (h.next_hop == 0 || h.next_hop == self.config.node as u8)
                    {
                        let q = self.free_queue(host)?;
                        h = self.forward_header(host, ctx.now_ms, h)?;
                        old.add_relayer(own);
                        old.our_tx_hops = h.hop_limit();
                        let jitter = relay_delay.unwrap_or_else(|| {
                            if self.config.relay_jitter_ms == u32::MAX {
                                ctx.random
                            } else {
                                ctx.random % (self.config.relay_jitter_ms + 1)
                            }
                        });
                        self.queue(
                            host,
                            q,
                            ctx.now_ms.saturating_add(u64::from(jitter)),
                            frame,
                            h,
                        )?;
                    }
                    host.write(key(HISTORY, i), &old.encode())
                        .map_err(StepError::Host)?;
                    return Ok(());
                }
            } else {
                free.get_or_insert(i);
            }
        }
        let history = free.ok_or(StepError::Protocol(ProtocolError::Full))?;
        let relay = !submit
            && h.origin != self.config.node
            && h.destination != self.config.node
            && h.id != 0
            && h.hop_limit() > 0
            && self.config.role != Role::Mute
            && (h.next_hop == 0 || h.next_hop == self.config.node as u8);
        let q = if submit || relay {
            Some(self.free_queue(host)?)
        } else {
            None
        };
        if h.destination == self.config.node || h.destination == BROADCAST {
            host.stage(StagedEffect::Deliver { bytes: frame })
                .map_err(StepError::Host)?;
        }
        let mut new_history = History {
            key: packet,
            until: ctx.now_ms.saturating_add(u64::from(self.config.history_ms)),
            hops: h.hop_limit(),
            next_hop: h.next_hop,
            our_tx_hops: 0,
            relayers: [0; 6],
        };
        if let Some(q) = q {
            if relay {
                h = self.forward_header(host, ctx.now_ms, h)?;
            } else if submit && self.route_slots > 0 && h.destination != BROADCAST {
                h.next_hop = self
                    .route(host, ctx.now_ms, h.destination, self.config.node as u8)?
                    .unwrap_or(0);
            }
            h.relay = self.config.node as u8;
            new_history.add_relayer(h.relay);
            new_history.our_tx_hops = h.hop_limit();
            let jitter = if submit {
                relay_delay.unwrap_or(0)
            } else {
                relay_delay.unwrap_or_else(|| {
                    if self.config.relay_jitter_ms == u32::MAX {
                        ctx.random
                    } else {
                        ctx.random % (self.config.relay_jitter_ms + 1)
                    }
                })
            };
            self.queue(
                host,
                q,
                ctx.now_ms.saturating_add(u64::from(jitter)),
                frame,
                h,
            )?;
        }
        host.write(key(HISTORY, history), &new_history.encode())
            .map_err(StepError::Host)?;
        Ok(())
    }
}
impl TransactionalForwarding for TransactionalRouter {
    type Error = ProtocolError;
    fn step<T: HostTransaction>(
        &self,
        ctx: &Context,
        event: Event<'_>,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        self.process(ctx, event, None, host)
    }
}
impl TransactionalRouter {
    /// Queues a local frame with the host's transmit contention delay.
    pub fn submit_with_delay<T: HostTransaction>(
        &self,
        ctx: &Context,
        frame: &[u8],
        delay_ms: u32,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        self.process(ctx, Event::Submit(frame), Some(delay_ms), host)
    }

    /// Receives opaque RF bytes using a host-computed, bounded relay delay.
    pub fn receive_radio<T: HostTransaction>(
        &self,
        ctx: &Context,
        frame: &[u8],
        relay_delay_ms: u32,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        if ctx.ingress != Ingress::Radio {
            return Err(StepError::Protocol(ProtocolError::Frame(
                Error::InvalidSource,
            )));
        }
        self.process(ctx, Event::Receive(frame), Some(relay_delay_ms), host)
    }
    fn process<T: HostTransaction>(
        &self,
        ctx: &Context,
        event: Event<'_>,
        relay_delay: Option<u32>,
        host: &mut T,
    ) -> ResultOf<(), T::Error> {
        if let Event::Reset = event {
            for i in 0..self.history_slots {
                host.delete(key(HISTORY, i)).map_err(StepError::Host)?;
            }
            for i in 0..self.queue_slots {
                host.delete(key(QUEUE, i)).map_err(StepError::Host)?;
            }
            for i in 0..self.retry_slots {
                host.delete(key(RETRY, i)).map_err(StepError::Host)?;
            }
            for i in 0..self.route_slots {
                host.delete(key(ROUTE, i)).map_err(StepError::Host)?;
            }
            for i in 0..self.favorite_slots {
                host.delete(key(FAVORITE, i)).map_err(StepError::Host)?;
            }
            host.delete(key(CLOCK, 0)).map_err(StepError::Host)?;
            return host
                .stage(StagedEffect::CancelTimer { token: TIMER })
                .map_err(StepError::Host);
        }
        self.advance_clock(ctx, host)?;
        match event {
            Event::Receive(frame) => self.packet(ctx, frame, false, relay_delay, host)?,
            Event::Submit(frame) => self.packet(ctx, frame, true, relay_delay, host)?,
            Event::Poll => {
                let mut buf = [0; QUEUE_LEN];
                let mut emitted = false;
                for i in 0..self.queue_slots {
                    if let Some((due, end, header)) = self.read_queue(host, i, &mut buf)? {
                        if due <= ctx.now_ms {
                            host.stage(StagedEffect::Transmit {
                                bytes: &buf[QUEUE_HEADER..end],
                                token: i,
                            })
                            .map_err(StepError::Host)?;
                            host.delete(key(QUEUE, i)).map_err(StepError::Host)?;
                            if let Some(index) = self.find_retry(host, header.key())? {
                                let mut retry = [0; RETRY_LEN];
                                if let Some((_, _, false, n, _)) =
                                    self.read_retry(host, index, &mut retry)?
                                {
                                    retry[..8].copy_from_slice(
                                        &ctx.now_ms
                                            .saturating_add(u64::from(self.retry_ms))
                                            .to_le_bytes(),
                                    );
                                    retry[12..16].copy_from_slice(&1u32.to_le_bytes());
                                    host.write(key(RETRY, index), &retry[..n])
                                        .map_err(StepError::Host)?;
                                }
                            }
                            emitted = true;
                            break;
                        }
                    }
                }
                if !emitted {
                    let mut retry = [0; RETRY_LEN];
                    for i in 0..self.retry_slots {
                        if let Some((due, remaining, true, n, mut header)) =
                            self.read_retry(host, i, &mut retry)?
                        {
                            if due > ctx.now_ms {
                                continue;
                            }
                            if remaining == 0 {
                                if header.origin == self.config.node {
                                    host.stage(StagedEffect::Notify {
                                        code: NOTIFY_MAX_RETRANSMIT,
                                        reference: header.id,
                                    })
                                    .map_err(StepError::Host)?;
                                }
                                host.delete(key(RETRY, i)).map_err(StepError::Host)?;
                            } else {
                                if header.destination == BROADCAST {
                                    header.flags &= !8;
                                    header
                                        .encode(&mut retry[RETRY_HEADER..n])
                                        .map_err(|e| StepError::Protocol(e.into()))?;
                                }
                                if remaining == 1 && header.destination != BROADCAST {
                                    header.next_hop = 0;
                                    self.clear_route(host, header.destination)?;
                                    header
                                        .encode(&mut retry[RETRY_HEADER..n])
                                        .map_err(|e| StepError::Protocol(e.into()))?;
                                }
                                host.stage(StagedEffect::Transmit {
                                    bytes: &retry[RETRY_HEADER..n],
                                    token: i,
                                })
                                .map_err(StepError::Host)?;
                                retry[..8].copy_from_slice(
                                    &ctx.now_ms
                                        .saturating_add(u64::from(self.retry_ms))
                                        .to_le_bytes(),
                                );
                                retry[8..12].copy_from_slice(&(remaining - 1).to_le_bytes());
                                host.write(key(RETRY, i), &retry[..n])
                                    .map_err(StepError::Host)?;
                            }
                            break;
                        }
                    }
                }
            }
            Event::Reset => return Err(StepError::Protocol(ProtocolError::CorruptState)),
        }
        self.schedule(host)
    }
}
