//! Fixed-capacity compiled-in host. State and transaction workspace are owned
//! by the caller and can be placed outside a protocol invocation's stack.
use crate::abi::MAX_PACKET_BYTES;
use crate::host::{HostTransaction, ReadResult, StagedEffect, StateKey};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    StateFull,
    EffectFull,
    ValueTooLarge,
    PacketTooLarge,
}
#[derive(Clone, Copy)]
struct Slot<const V: usize> {
    key: Option<StateKey>,
    len: u32,
    value: [u8; V],
}
impl<const V: usize> Slot<V> {
    const EMPTY: Self = Self {
        key: None,
        len: 0,
        value: [0; V],
    };
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectKind {
    Transmit {
        token: u32,
    },
    Deliver,
    SetTimer {
        token: u32,
        at_ms: u64,
    },
    CancelTimer {
        token: u32,
    },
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
#[derive(Clone, Copy)]
pub struct OwnedEffect {
    kind: EffectKind,
    len: u32,
    bytes: [u8; MAX_PACKET_BYTES],
}
impl OwnedEffect {
    pub const fn kind(&self) -> EffectKind {
        self.kind
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
    fn copy(effect: StagedEffect<'_>) -> Result<Self, Error> {
        let (kind, bytes) = match effect {
            StagedEffect::Transmit { bytes, token } => (EffectKind::Transmit { token }, bytes),
            StagedEffect::Deliver { bytes } => (EffectKind::Deliver, bytes),
            StagedEffect::SetTimer { token, at_ms } => {
                (EffectKind::SetTimer { token, at_ms }, &[][..])
            }
            StagedEffect::CancelTimer { token } => (EffectKind::CancelTimer { token }, &[][..]),
            StagedEffect::Notify { code, reference } => {
                (EffectKind::Notify { code, reference }, &[][..])
            }
            StagedEffect::AckNeeded {
                destination,
                request_id,
                channel,
                hop_limit,
            } => (
                EffectKind::AckNeeded {
                    destination,
                    request_id,
                    channel,
                    hop_limit,
                },
                &[][..],
            ),
        };
        if bytes.len() > MAX_PACKET_BYTES {
            return Err(Error::PacketTooLarge);
        }
        let mut result = Self {
            kind,
            len: bytes.len() as u32,
            bytes: [0; MAX_PACKET_BYTES],
        };
        result.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(result)
    }
}
/// One host per isolated protocol/node namespace. `N`, `V`, and `E` bound
/// state slots, bytes per value, and accepted effects respectively.
#[derive(Clone)]
pub struct NativeHost<const N: usize, const V: usize, const E: usize> {
    slots: [Slot<V>; N],
    effects: [Option<OwnedEffect>; E],
    effect_count: usize,
}
impl<const N: usize, const V: usize, const E: usize> Default for NativeHost<N, V, E> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize, const V: usize, const E: usize> NativeHost<N, V, E> {
    pub const fn new() -> Self {
        Self {
            slots: [Slot::EMPTY; N],
            effects: [None; E],
            effect_count: 0,
        }
    }
    pub fn begin<'a>(
        &'a mut self,
        workspace: &'a mut NativeWorkspace<N, V, E>,
    ) -> NativeTransaction<'a, N, V, E> {
        workspace.slots.copy_from_slice(&self.slots);
        workspace.effects = [None; E];
        workspace.effect_count = 0;
        NativeTransaction {
            host: self,
            workspace,
        }
    }
    pub fn peek_effect(&self) -> Option<&OwnedEffect> {
        self.effects.first().and_then(Option::as_ref)
    }
    pub fn pop_effect(&mut self) -> Option<OwnedEffect> {
        if self.effect_count == 0 {
            return None;
        }
        let effect = self.effects.first_mut()?.take();
        self.effects.rotate_left(1);
        self.effect_count -= 1;
        effect
    }
    pub const fn effect_count(&self) -> usize {
        self.effect_count
    }
    /// Reset the namespace and replace all unconsumed effects with one barrier
    /// effect. A zero-capacity outbox rejects without changing the host.
    pub fn reset_with_effect(&mut self, effect: StagedEffect<'_>) -> Result<(), Error> {
        if E == 0 {
            return Err(Error::EffectFull);
        }
        let effect = OwnedEffect::copy(effect)?;
        self.slots = [Slot::EMPTY; N];
        self.effects = [None; E];
        self.effects[0] = Some(effect);
        self.effect_count = 1;
        Ok(())
    }
}
/// Reusable host-owned scratch. It is not a protocol stack local.
pub struct NativeWorkspace<const N: usize, const V: usize, const E: usize> {
    slots: [Slot<V>; N],
    effects: [Option<OwnedEffect>; E],
    effect_count: usize,
}
impl<const N: usize, const V: usize, const E: usize> Default for NativeWorkspace<N, V, E> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize, const V: usize, const E: usize> NativeWorkspace<N, V, E> {
    pub const fn new() -> Self {
        Self {
            slots: [Slot::EMPTY; N],
            effects: [None; E],
            effect_count: 0,
        }
    }
}
pub struct NativeTransaction<'a, const N: usize, const V: usize, const E: usize> {
    host: &'a mut NativeHost<N, V, E>,
    workspace: &'a mut NativeWorkspace<N, V, E>,
}
impl<const N: usize, const V: usize, const E: usize> HostTransaction
    for NativeTransaction<'_, N, V, E>
{
    type Error = Error;
    fn read(&mut self, key: StateKey, output: &mut [u8]) -> Result<ReadResult, Error> {
        let Some(slot) = self.workspace.slots.iter().find(|s| s.key == Some(key)) else {
            return Ok(ReadResult::Missing);
        };
        let len = slot.len as usize;
        if len > output.len() {
            return Ok(ReadResult::BufferTooSmall { required: slot.len });
        }
        output[..len].copy_from_slice(&slot.value[..len]);
        Ok(ReadResult::Value { len: slot.len })
    }
    fn write(&mut self, key: StateKey, value: &[u8]) -> Result<(), Error> {
        if value.len() > V || value.len() > u32::MAX as usize {
            return Err(Error::ValueTooLarge);
        }
        let i = self
            .workspace
            .slots
            .iter()
            .position(|s| s.key == Some(key))
            .or_else(|| self.workspace.slots.iter().position(|s| s.key.is_none()))
            .ok_or(Error::StateFull)?;
        let slot = &mut self.workspace.slots[i];
        slot.value[..value.len()].copy_from_slice(value);
        slot.len = value.len() as u32;
        slot.key = Some(key);
        Ok(())
    }
    fn delete(&mut self, key: StateKey) -> Result<(), Error> {
        if let Some(slot) = self.workspace.slots.iter_mut().find(|s| s.key == Some(key)) {
            *slot = Slot::EMPTY;
        }
        Ok(())
    }
    fn stage(&mut self, effect: StagedEffect<'_>) -> Result<(), Error> {
        if self.workspace.effect_count >= E {
            return Err(Error::EffectFull);
        }
        let effect = OwnedEffect::copy(effect)?;
        self.workspace.effects[self.workspace.effect_count] = Some(effect);
        self.workspace.effect_count += 1;
        Ok(())
    }
    fn commit(self) -> Result<(), Error> {
        if self.workspace.effect_count > E.saturating_sub(self.host.effect_count) {
            return Err(Error::EffectFull);
        }
        self.host.slots.copy_from_slice(&self.workspace.slots);
        for i in 0..self.workspace.effect_count {
            self.host.effects[self.host.effect_count + i] = self.workspace.effects[i];
        }
        self.host.effect_count += self.workspace.effect_count;
        Ok(())
    }
    fn abort(self) {}
}
