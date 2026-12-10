#![no_std]
#![forbid(unsafe_code)]
//! Bounded Meshtastic wire and forwarding primitives. See docs/18.
//!
//! This is an experimental subset, not yet an upstream-compatible router:
//! routing control, full reliable routing, role-specific timing and simulator
//! integration remain unimplemented. The host enforces RF legality.

pub mod ack;
pub mod control;
pub mod reliable;
pub mod route;
pub mod shim;
pub mod timing;
pub mod transactional;
pub use mesh_forwarding_api::{Context, Ingress};
#[cfg(kani)]
mod proofs;

pub const HEADER_LEN: usize = 16;
pub const MAX_FRAME_LEN: usize = 237;
pub const BROADCAST: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    TooLong,
    InvalidHop,
    Full,
    InvalidHandle,
    GenerationExhausted,
    TimeRegressed,
    Rejected,
    InvalidSource,
    InvalidPacketId,
    Duplicate,
    InvalidRoute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketKey {
    pub origin: u32,
    pub id: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub destination: u32,
    pub origin: u32,
    pub id: u32,
    pub flags: u8,
    pub channel: u8,
    pub next_hop: u8,
    pub relay: u8,
}

impl Header {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        if bytes.len() > MAX_FRAME_LEN {
            return Err(Error::TooLong);
        }
        let word = |offset: usize| -> Result<u32, Error> {
            let b = bytes.get(offset..offset + 4).ok_or(Error::Truncated)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        Ok(Self {
            destination: word(0)?,
            origin: word(4)?,
            id: word(8)?,
            flags: bytes[12],
            channel: bytes[13],
            next_hop: bytes[14],
            relay: bytes[15],
        })
    }
    pub fn encode(self, bytes: &mut [u8]) -> Result<(), Error> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        if bytes.len() > MAX_FRAME_LEN {
            return Err(Error::TooLong);
        }
        bytes[0..4].copy_from_slice(&self.destination.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.origin.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.id.to_le_bytes());
        bytes[12] = self.flags;
        bytes[13] = self.channel;
        bytes[14] = self.next_hop;
        bytes[15] = self.relay;
        Ok(())
    }
    pub const fn key(self) -> PacketKey {
        PacketKey {
            origin: self.origin,
            id: self.id,
        }
    }
    pub const fn hop_limit(self) -> u8 {
        self.flags & 7
    }
    pub const fn hop_start(self) -> u8 {
        self.flags >> 5
    }
    pub const fn wants_ack(self) -> bool {
        self.flags & 8 != 0
    }
    pub fn set_hop_limit(&mut self, hop: u8) -> Result<(), Error> {
        if hop > 7 {
            return Err(Error::InvalidHop);
        }
        self.flags = (self.flags & !7) | hop;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Frame {
    bytes: [u8; MAX_FRAME_LEN],
    len: u32,
}
impl Frame {
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        Header::decode(bytes)?;
        let mut frame = Self {
            bytes: [0; MAX_FRAME_LEN],
            len: bytes.len() as u32,
        };
        frame.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(frame)
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
    pub fn header(&self) -> Result<Header, Error> {
        Header::decode(self.bytes())
    }
    fn set_header(&mut self, header: Header) -> Result<(), Error> {
        header.encode(&mut self.bytes[..self.len as usize])
    }
}

/// A handle cannot be forged through safe public APIs. Stale handles do not revive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Handle {
    slot: u32,
    generation: u32,
}
#[derive(Clone, Copy)]
struct Slot {
    generation: u32,
    frame: Option<Frame>,
    retired: bool,
}
impl Slot {
    const EMPTY: Self = Self {
        generation: 0,
        frame: None,
        retired: false,
    };
}

/// Fixed-size packet storage; no heap allocation or externally visible pointers.
pub struct PacketPool<const N: usize> {
    slots: [Slot; N],
}
impl<const N: usize> Default for PacketPool<N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize> PacketPool<N> {
    pub const fn new() -> Self {
        Self {
            slots: [Slot::EMPTY; N],
        }
    }
    pub fn insert(&mut self, frame: Frame) -> Result<Handle, Error> {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if slot.frame.is_none() && !slot.retired {
                let Ok(index) = u32::try_from(index) else {
                    return Err(Error::Full);
                };
                slot.frame = Some(frame);
                return Ok(Handle {
                    slot: index,
                    generation: slot.generation,
                });
            }
        }
        Err(Error::Full)
    }
    pub fn get(&self, handle: Handle) -> Result<&Frame, Error> {
        let slot = self
            .slots
            .get(handle.slot as usize)
            .ok_or(Error::InvalidHandle)?;
        if slot.generation != handle.generation || slot.retired {
            return Err(Error::InvalidHandle);
        }
        slot.frame.as_ref().ok_or(Error::InvalidHandle)
    }
    pub fn remove(&mut self, handle: Handle) -> Result<Frame, Error> {
        let slot = self
            .slots
            .get_mut(handle.slot as usize)
            .ok_or(Error::InvalidHandle)?;
        if slot.generation != handle.generation || slot.retired {
            return Err(Error::InvalidHandle);
        }
        let frame = slot.frame.take().ok_or(Error::InvalidHandle)?;
        match slot.generation.checked_add(1) {
            Some(generation) => slot.generation = generation,
            None => slot.retired = true,
        }
        Ok(frame)
    }
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            if slot.frame.take().is_some() {
                match slot.generation.checked_add(1) {
                    Some(generation) => slot.generation = generation,
                    None => slot.retired = true,
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Client,
    ClientBase,
    Router,
    RouterLate,
    Mute,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    pub node: u32,
    pub role: Role,
    pub history_ms: u32,
    /// Inclusive jitter interval in milliseconds; host configures the profile.
    pub relay_jitter_ms: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect<'a> {
    Deliver { key: PacketKey, frame: &'a [u8] },
    Transmit { key: PacketKey, frame: &'a [u8] },
}
/// Acceptance means the host has copied the effect and accepted responsibility for it.
pub trait Sink {
    fn try_emit(&mut self, effect: Effect<'_>) -> Result<(), Rejected>;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rejected;
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Diagnostics {
    pub rejected: u32,
    pub duplicates: u32,
    pub capacity: u32,
}
#[derive(Clone, Copy)]
struct Seen {
    key: PacketKey,
    expires: u64,
    hops: u8,
}
#[derive(Clone, Copy)]
struct Pending {
    frame: Frame,
    due: u64,
}

/// Bounded experimental managed-flooding core. Drive `poll` after each event and
/// whenever `next_deadline` expires. A rejected effect remains pending.
pub struct FloodingRouter<const H: usize, const Q: usize> {
    config: Config,
    history: [Option<Seen>; H],
    pending: [Option<Pending>; Q],
    last_now: u64,
    diagnostics: Diagnostics,
}
impl<const H: usize, const Q: usize> FloodingRouter<H, Q> {
    pub const fn new(config: Config) -> Self {
        Self {
            config,
            history: [None; H],
            pending: [None; Q],
            last_now: 0,
            diagnostics: Diagnostics {
                rejected: 0,
                duplicates: 0,
                capacity: 0,
            },
        }
    }
    pub const fn diagnostics(&self) -> Diagnostics {
        self.diagnostics
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::TimeRegressed);
        }
        self.last_now = now;
        Ok(())
    }
    pub fn reset(&mut self, ctx: &Context) {
        self.history = [None; H];
        self.pending = [None; Q];
        self.last_now = ctx.now_ms;
    }
    pub fn next_deadline(&self) -> Option<u64> {
        self.pending.iter().flatten().map(|p| p.due).min()
    }
    fn expire(&mut self, now: u64) {
        for slot in &mut self.history {
            if slot.is_some_and(|s| {
                s.expires <= now
                    && !self
                        .pending
                        .iter()
                        .flatten()
                        .any(|p| p.frame.header().is_ok_and(|h| h.key() == s.key))
            }) {
                *slot = None;
            }
        }
    }
    fn full(&mut self) -> Error {
        self.diagnostics.capacity = self.diagnostics.capacity.saturating_add(1);
        Error::Full
    }
    /// Locally submitted frame must already have the intended encrypted payload.
    pub fn submit(&mut self, ctx: &Context, bytes: &[u8]) -> Result<(), Error> {
        self.time(ctx.now_ms)?;
        let mut frame = Frame::new(bytes)?;
        let mut header = frame.header()?;
        if header.origin != self.config.node {
            return Err(Error::InvalidSource);
        }
        self.expire(ctx.now_ms);
        if self.history.iter().flatten().any(|s| s.key == header.key()) {
            return Err(Error::InvalidSource);
        }
        let Some(h) = self.history.iter().position(Option::is_none) else {
            return Err(self.full());
        };
        let Some(q) = self.pending.iter().position(Option::is_none) else {
            return Err(self.full());
        };
        header.relay = self.config.node as u8;
        frame.set_header(header)?;
        self.pending[q] = Some(Pending {
            frame,
            due: ctx.now_ms,
        });
        self.history[h] = Some(Seen {
            key: header.key(),
            expires: ctx.now_ms.saturating_add(u64::from(self.config.history_ms)),
            hops: header.hop_limit(),
        });
        Ok(())
    }
    /// Receive a radio frame. Delivery and relay reservation are transactional.
    pub fn receive(
        &mut self,
        ctx: &Context,
        bytes: &[u8],
        sink: &mut impl Sink,
    ) -> Result<(), Error> {
        self.time(ctx.now_ms)?;
        let mut frame = Frame::new(bytes)?;
        let mut header = frame.header()?;
        self.expire(ctx.now_ms);
        let key = header.key();
        if let Some(index) = self
            .history
            .iter()
            .position(|s| s.is_some_and(|s| s.key == key))
        {
            self.diagnostics.duplicates = self.diagnostics.duplicates.saturating_add(1);
            let previous = self.history[index].map(|s| s.hops).unwrap_or(0);
            let pending = self
                .pending
                .iter()
                .position(|p| p.is_some_and(|p| p.frame.header().is_ok_and(|h| h.key() == key)));
            if header.origin != self.config.node
                && header.destination != self.config.node
                && header.hop_limit() > previous
                && header.hop_limit() > 0
                && (header.next_hop == 0 || header.next_hop == self.config.node as u8)
            {
                if let Some(q) = pending {
                    header.set_hop_limit(header.hop_limit() - 1)?;
                    header.relay = self.config.node as u8;
                    frame.set_header(header)?;
                    if let Some(p) = &mut self.pending[q] {
                        p.frame = frame;
                    }
                    if let Some(s) = &mut self.history[index] {
                        s.hops = header.hop_limit() + 1;
                    }
                }
            } else if ctx.ingress == Ingress::Radio
                && header.origin != self.config.node
                && !matches!(self.config.role, Role::Router | Role::RouterLate)
                && header.hop_start() != header.hop_limit()
            {
                if let Some(q) = pending {
                    self.pending[q] = None;
                }
            }
            return Ok(());
        }
        let Some(h) = self.history.iter().position(Option::is_none) else {
            return Err(self.full());
        };
        let deliver = header.destination == self.config.node || header.destination == BROADCAST;
        let relay = header.origin != self.config.node
            && header.destination != self.config.node
            && header.id != 0
            && header.hop_limit() > 0
            && self.config.role != Role::Mute
            && (header.next_hop == 0 || header.next_hop == self.config.node as u8);
        let queue = if relay {
            match self.pending.iter().position(Option::is_none) {
                Some(q) => Some(q),
                None => return Err(self.full()),
            }
        } else {
            None
        };
        if deliver
            && sink
                .try_emit(Effect::Deliver {
                    key,
                    frame: frame.bytes(),
                })
                .is_err()
        {
            self.diagnostics.rejected = self.diagnostics.rejected.saturating_add(1);
            return Err(Error::Rejected);
        }
        self.history[h] = Some(Seen {
            key,
            expires: ctx.now_ms.saturating_add(u64::from(self.config.history_ms)),
            hops: header.hop_limit(),
        });
        if let Some(q) = queue {
            header.set_hop_limit(header.hop_limit() - 1)?;
            header.relay = self.config.node as u8;
            header.next_hop = 0;
            frame.set_header(header)?;
            let jitter = if self.config.relay_jitter_ms == u32::MAX {
                ctx.random
            } else {
                ctx.random % (self.config.relay_jitter_ms + 1)
            };
            self.pending[q] = Some(Pending {
                frame,
                due: ctx.now_ms.saturating_add(u64::from(jitter)),
            });
        }
        Ok(())
    }
    pub fn poll(&mut self, ctx: &Context, sink: &mut impl Sink) -> Result<bool, Error> {
        self.time(ctx.now_ms)?;
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.is_some_and(|p| p.due <= ctx.now_ms))
        else {
            return Ok(false);
        };
        let Some(pending) = self.pending[index] else {
            return Ok(false);
        };
        let key = pending.frame.header()?.key();
        if sink
            .try_emit(Effect::Transmit {
                key,
                frame: pending.frame.bytes(),
            })
            .is_err()
        {
            self.diagnostics.rejected = self.diagnostics.rejected.saturating_add(1);
            return Err(Error::Rejected);
        }
        self.pending[index] = None;
        Ok(true)
    }
}

struct CommonSink<'a, S>(&'a mut S);
impl<S: mesh_forwarding_api::Sink> Sink for CommonSink<'_, S> {
    fn try_emit(&mut self, effect: Effect<'_>) -> Result<(), Rejected> {
        let effect = match effect {
            Effect::Deliver { frame, .. } => mesh_forwarding_api::Effect::Deliver(frame),
            Effect::Transmit { frame, .. } => mesh_forwarding_api::Effect::Transmit(frame),
        };
        self.0.try_emit(effect).map_err(|_| Rejected)
    }
}
impl<const H: usize, const Q: usize> mesh_forwarding_api::Forwarding for FloodingRouter<H, Q> {
    type Error = Error;
    fn step(
        &mut self,
        context: &Context,
        event: mesh_forwarding_api::Event<'_>,
        sink: &mut impl mesh_forwarding_api::Sink,
    ) -> Result<bool, Self::Error> {
        let mut sink = CommonSink(sink);
        match event {
            mesh_forwarding_api::Event::Receive(bytes) => {
                self.receive(context, bytes, &mut sink)?;
                Ok(true)
            }
            mesh_forwarding_api::Event::Submit(bytes) => {
                self.submit(context, bytes)?;
                Ok(true)
            }
            mesh_forwarding_api::Event::Poll => self.poll(context, &mut sink),
            mesh_forwarding_api::Event::Reset => {
                self.reset(context);
                Ok(true)
            }
        }
    }
    fn next_deadline(&self) -> Option<u64> {
        FloodingRouter::next_deadline(self)
    }
}
