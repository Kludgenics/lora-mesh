//! Contract for bounded, host-managed transactional state and effects.
//!
//! Implementations must enforce node/protocol namespace isolation and the
//! atomicity and limits described in docs/18. No implementation is provided yet.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateKey {
    pub table: u32,
    pub index: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadResult {
    Missing,
    Value { len: u32 },
    BufferTooSmall { required: u32 },
}

/// `Transmit` is a proposal; the host must perform its regulatory gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StagedEffect<'a> {
    Transmit {
        bytes: &'a [u8],
        token: u32,
    },
    Deliver {
        bytes: &'a [u8],
    },
    SetTimer {
        token: u32,
        at_ms: u64,
    },
    CancelTimer {
        token: u32,
    },
    /// Protocol-defined status, correlated with a protocol-defined identifier.
    Notify {
        code: u32,
        reference: u32,
    },
    AckNeeded {
        destination: u32,
        request_id: u32,
        channel: u32,
        hop_limit: u32,
    },
}

/// State and effects are copied into bounded staging and published atomically
/// on successful commit. `commit` failure must publish nothing. Reads observe
/// staged writes and deletes. The host supplies retry/deduplication semantics.
pub trait HostTransaction: Sized {
    type Error;
    fn read(&mut self, key: StateKey, output: &mut [u8]) -> Result<ReadResult, Self::Error>;
    fn write(&mut self, key: StateKey, value: &[u8]) -> Result<(), Self::Error>;
    fn delete(&mut self, key: StateKey) -> Result<(), Self::Error>;
    fn stage(&mut self, effect: StagedEffect<'_>) -> Result<(), Self::Error>;
    fn commit(self) -> Result<(), Self::Error>;
    fn abort(self);
}

/// All mutable protocol state must belong to the transaction; implementers
/// must not hide it behind interior mutability in `self`. The adapter begins
/// and commits or aborts the transaction. This is a source interface, not a
/// stable VM or C ABI.
pub trait TransactionalForwarding {
    type Error;

    fn step<T: HostTransaction>(
        &self,
        context: &crate::Context,
        event: crate::Event<'_>,
        host: &mut T,
    ) -> Result<(), StepError<Self::Error, T::Error>>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepError<ProtocolError, HostError> {
    Protocol(ProtocolError),
    Host(HostError),
}
