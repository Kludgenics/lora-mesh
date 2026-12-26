#![no_std]
#![forbid(unsafe_code)]
//! Host-driven, byte-oriented forwarding boundary. Protocols retain their own
//! wire formats, state, authentication, timers and error types.

pub mod abi;
pub mod host;
pub mod native;
#[cfg(kani)]
mod proofs;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ingress {
    Radio,
    Mqtt,
    Local,
}

/// Host-owned invocation context. `now_ms` must be monotonic between resets;
/// `random` is a host-provided sample, not cryptographic entropy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    pub now_ms: u64,
    pub random: u32,
    pub ingress: Ingress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    Receive(&'a [u8]),
    Submit(&'a [u8]),
    Poll,
    Reset,
}

/// The bytes are valid only for the duration of `try_emit`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect<'a> {
    Deliver(&'a [u8]),
    Transmit(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rejected;

/// Acceptance transfers responsibility to the host, which must copy bytes.
/// Transmit proposals must still pass the host's regulatory admission gate.
pub trait Sink {
    fn try_emit(&mut self, effect: Effect<'_>) -> Result<(), Rejected>;
}

pub trait Forwarding {
    type Error;

    /// Returns true when the event produces work. Protocol-specific semantics,
    /// such as delivery confirmation, remain the protocol's responsibility.
    fn step(
        &mut self,
        context: &Context,
        event: Event<'_>,
        sink: &mut impl Sink,
    ) -> Result<bool, Self::Error>;

    /// An advisory absolute monotonic wake time, not a radio authorization.
    fn next_deadline(&self) -> Option<u64>;
}
