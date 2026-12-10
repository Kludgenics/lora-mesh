//! Host-driven, bounded retransmission state. See specification 18.
use crate::{Context, Error, Frame, Header, Ingress, PacketKey, Rejected, BROADCAST};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryProfile {
    pub retry_ms: u32,
    pub retransmissions: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReliableEffect<'a> {
    Transmit { key: PacketKey, frame: &'a [u8] },
    Failed { key: PacketKey },
}
pub trait ReliableSink {
    fn try_emit(&mut self, effect: ReliableEffect<'_>) -> Result<(), Rejected>;
}

#[derive(Clone, Copy)]
enum State {
    Ready { remaining: u32, fallback: bool },
    Waiting { remaining: u32, deadline: u64 },
    Failed,
}
#[derive(Clone, Copy)]
struct Entry {
    frame: Frame,
    key: PacketKey,
    state: State,
}

/// Each entry owns one frame; the caller chooses its capacity and storage location.
pub struct ReliableQueue<const N: usize> {
    entries: [Option<Entry>; N],
    profile: RetryProfile,
    last_now: u64,
    rejected: u32,
}
impl<const N: usize> ReliableQueue<N> {
    pub const fn new(profile: RetryProfile) -> Self {
        Self {
            entries: [None; N],
            profile,
            last_now: 0,
            rejected: 0,
        }
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::TimeRegressed);
        }
        self.last_now = now;
        Ok(())
    }
    pub const fn rejected(&self) -> u32 {
        self.rejected
    }
    pub fn reset(&mut self, ctx: &Context) {
        self.entries = [None; N];
        self.last_now = ctx.now_ms;
    }
    pub fn contains(&self, key: PacketKey) -> bool {
        self.entries.iter().flatten().any(|e| e.key == key)
    }
    /// Queue an initial attempt and reserve all retry state before emitting anything.
    pub fn start(&mut self, ctx: &Context, frame: Frame) -> Result<(), Error> {
        self.time(ctx.now_ms)?;
        let key = frame.header()?.key();
        if self.contains(key) {
            return Err(Error::Duplicate);
        }
        let Some(slot) = self.entries.iter_mut().find(|e| e.is_none()) else {
            return Err(Error::Full);
        };
        *slot = Some(Entry {
            frame,
            key,
            state: State::Ready {
                remaining: self.profile.retransmissions,
                fallback: false,
            },
        });
        Ok(())
    }
    pub fn next_deadline(&self) -> Option<u64> {
        self.entries
            .iter()
            .flatten()
            .map(|e| match e.state {
                State::Ready { .. } | State::Failed => self.last_now,
                State::Waiting { deadline, .. } => deadline,
            })
            .min()
    }
    /// Extension for periods during which the radio cannot receive an ACK.
    pub fn delay_for_airtime(&mut self, ctx: &Context, airtime_ms: u32) -> Result<(), Error> {
        self.time(ctx.now_ms)?;
        for entry in self.entries.iter_mut().flatten() {
            if let State::Waiting {
                remaining,
                deadline,
            } = entry.state
            {
                entry.state = State::Waiting {
                    remaining,
                    deadline: deadline.saturating_add(u64::from(airtime_ms)),
                };
            }
        }
        Ok(())
    }
    /// Stop a local-origin retry when its RF rebroadcast is actually overheard.
    pub fn observe_rebroadcast(
        &mut self,
        ctx: &Context,
        local_node: u32,
        header: Header,
    ) -> Result<bool, Error> {
        self.time(ctx.now_ms)?;
        if ctx.ingress != Ingress::Radio || header.origin != local_node {
            return Ok(false);
        }
        let key = header.key();
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|e| e.is_some_and(|e| e.key == key && matches!(e.state, State::Waiting { .. })))
        {
            *slot = None;
            return Ok(true);
        }
        Ok(false)
    }
    /// Called only after the host decoded and accepted routing/reply metadata.
    pub fn observe_response(
        &mut self,
        ctx: &Context,
        local_node: u32,
        source: u32,
        destination: u32,
        channel: u8,
        request_id: u32,
    ) -> Result<bool, Error> {
        self.time(ctx.now_ms)?;
        if destination != local_node || request_id == 0 {
            return Ok(false);
        }
        for slot in &mut self.entries {
            if let Some(entry) = slot {
                let header = entry.frame.header()?;
                if matches!(entry.state, State::Waiting { .. })
                    && entry.key.origin == local_node
                    && entry.key.id == request_id
                    && header.destination == source
                    && header.channel == channel
                {
                    *slot = None;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    pub fn cancel(&mut self, key: PacketKey) -> bool {
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|e| e.is_some_and(|e| e.key == key))
        {
            *slot = None;
            true
        } else {
            false
        }
    }
    /// Emit at most one effect; failures and rejected effects remain available for retry.
    pub fn poll(&mut self, ctx: &Context, sink: &mut impl ReliableSink) -> Result<bool, Error> {
        self.time(ctx.now_ms)?;
        for slot in &mut self.entries {
            let Some(mut entry) = *slot else {
                continue;
            };
            if let State::Waiting {
                remaining,
                deadline,
            } = entry.state
            {
                if ctx.now_ms < deadline {
                    continue;
                }
                entry.state = if remaining == 0 {
                    State::Failed
                } else {
                    State::Ready {
                        remaining: remaining - 1,
                        fallback: remaining == 1,
                    }
                };
            }
            match entry.state {
                State::Ready {
                    remaining,
                    fallback,
                } => {
                    if fallback {
                        let mut header = entry.frame.header()?;
                        if header.destination != BROADCAST {
                            header.next_hop = 0;
                            entry.frame.set_header(header)?;
                        }
                    }
                    if sink
                        .try_emit(ReliableEffect::Transmit {
                            key: entry.key,
                            frame: entry.frame.bytes(),
                        })
                        .is_err()
                    {
                        self.rejected = self.rejected.saturating_add(1);
                        return Err(Error::Rejected);
                    }
                    entry.state = State::Waiting {
                        remaining,
                        deadline: ctx.now_ms.saturating_add(u64::from(self.profile.retry_ms)),
                    };
                    *slot = Some(entry);
                    return Ok(true);
                }
                State::Failed => {
                    if sink
                        .try_emit(ReliableEffect::Failed { key: entry.key })
                        .is_err()
                    {
                        self.rejected = self.rejected.saturating_add(1);
                        return Err(Error::Rejected);
                    }
                    *slot = None;
                    return Ok(true);
                }
                State::Waiting { .. } => continue,
            }
        }
        Ok(false)
    }
}
