//! Commit-after-acceptance bridge between `meshanthrope-core::agent::OutputSink` and MCU drivers.
//!
//! [`RadioBridge`] is the sole `OutputSink` implementation in `meshanthrope-device`:
//! - Stores at most one 237-byte [`TxFrame`] in `staged_tx` instead of replicating payloads
//!   across every queue slot.
//! - Enqueues compact [`DriverCommand`] tokens (`StartStagedTx`, `SetMode`, `ArmTimer`).
//! - Commits `in_flight_tx` and `tx_load_seq` strictly after queue acceptance, rejects
//!   concurrent TX while `in_flight_tx` or `pending_retry` is active, still admits control
//!   commands while a TX is in flight, and fences late/out-of-order `TxDone` completions.

use meshanthrope_core::agent::{NodeOutput, OutputSink, RadioMode, TimerId, TxId};
use meshanthrope_core::codec::MAX_INNER_MTU;
use meshanthrope_core::toa::PhyModulation;

/// Private-field bounded byte buffer preventing out-of-bounds `len` or dirty tails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundedFrame<const MAX: usize> {
    bytes: [u8; MAX],
    len: usize,
}

impl<const MAX: usize> BoundedFrame<MAX> {
    /// Construct from a backing array and validated length (`len <= MAX`),
    /// scrubbing any trailing bytes in `bytes[len..MAX]` so equality is canonical.
    pub fn try_new(mut bytes: [u8; MAX], len: usize) -> Option<Self> {
        if len > MAX {
            return None;
        }
        bytes[len..].fill(0);
        Some(Self { bytes, len })
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Single staged radio transmit frame owned by [`RadioBridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxFrame {
    pub tx_id: TxId,
    pub freq_hz: u32,
    pub phy: PhyModulation,
    /// Regulatory-admitted TX power in centibels (`0.01 dBm`, e.g. `2_000` = `+20.00 dBm`).
    pub tx_power_cb: i16,
    pub payload: BoundedFrame<MAX_INNER_MTU>,
}

/// Compact radio/timer command handed to an MCU driver task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverCommand {
    StartStagedTx { tx_id: TxId },
    SetMode(RadioMode),
    ArmTimer { at_ms: u64, timer_id: TimerId },
}

/// Bounded ring buffer storing compact [`DriverCommand`] entries.
///
/// Intentionally does **not** implement [`OutputSink`] so callers cannot bypass [`RadioBridge`].
pub struct DriverCommandBuf<const CAP: usize> {
    items: [Option<DriverCommand>; CAP],
    head: usize,
    len: usize,
    rejected: u32,
}

impl<const CAP: usize> Default for DriverCommandBuf<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> DriverCommandBuf<CAP> {
    pub const fn new() -> Self {
        Self {
            items: [None; CAP],
            head: 0,
            len: 0,
            rejected: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn rejected(&self) -> u32 {
        self.rejected
    }

    pub fn push_command(&mut self, cmd: DriverCommand) -> bool {
        if self.len >= CAP || CAP == 0 {
            self.rejected = self.rejected.saturating_add(1);
            return false;
        }
        let idx = (self.head + self.len) % CAP;
        self.items[idx] = Some(cmd);
        self.len += 1;
        true
    }

    pub fn pop_command(&mut self) -> Option<DriverCommand> {
        if self.len == 0 || CAP == 0 {
            return None;
        }
        let out = self.items[self.head].take();
        self.head = (self.head + 1) % CAP;
        self.len -= 1;
        out
    }

    pub fn clear(&mut self) {
        let mut i = 0usize;
        while i < CAP {
            self.items[i] = None;
            i += 1;
        }
        self.head = 0;
        self.len = 0;
    }
}

/// Authoritative `OutputSink` owner correlating active radio transmissions with `TxDone`.
pub struct RadioBridge<const CAP: usize> {
    queue: DriverCommandBuf<CAP>,
    staged_tx: Option<TxFrame>,
    in_flight_tx: Option<TxId>,
    tx_load_seq: u16,
    pending_retry: bool,
}

impl<const CAP: usize> Default for RadioBridge<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> RadioBridge<CAP> {
    pub const fn new() -> Self {
        Self {
            queue: DriverCommandBuf::new(),
            staged_tx: None,
            in_flight_tx: None,
            tx_load_seq: 0,
            pending_retry: false,
        }
    }

    pub const fn tx_active(&self) -> bool {
        self.in_flight_tx.is_some()
    }

    pub const fn in_flight_tx(&self) -> Option<TxId> {
        self.in_flight_tx
    }

    pub const fn tx_load_seq(&self) -> u16 {
        self.tx_load_seq
    }

    pub const fn has_pending_retry(&self) -> bool {
        self.pending_retry
    }

    pub const fn queue_len(&self) -> usize {
        self.queue.len()
    }

    pub const fn rejected(&self) -> u32 {
        self.queue.rejected()
    }

    pub const fn staged_tx(&self) -> Option<&TxFrame> {
        self.staged_tx.as_ref()
    }

    pub fn pop_command(&mut self) -> Option<DriverCommand> {
        self.queue.pop_command()
    }

    /// Submits a transmit frame, committing `in_flight_tx` only after queue acceptance.
    ///
    /// Rejects without mutating existing state when a TX is already in flight or a retry is
    /// already staged.
    pub fn submit_tx(&mut self, frame: TxFrame) -> bool {
        if self.in_flight_tx.is_some() || self.pending_retry {
            return false;
        }
        let tx_id = frame.tx_id;
        if !self
            .queue
            .push_command(DriverCommand::StartStagedTx { tx_id })
        {
            self.staged_tx = Some(frame);
            self.pending_retry = true;
            return false;
        }
        self.staged_tx = Some(frame);
        self.in_flight_tx = Some(tx_id);
        self.tx_load_seq = self.tx_load_seq.wrapping_add(1);
        self.pending_retry = false;
        true
    }

    /// Submits a non-TX control command (`SetMode` or `ArmTimer`), even while TX is in flight.
    pub fn submit_control(&mut self, cmd: DriverCommand) -> bool {
        if matches!(cmd, DriverCommand::StartStagedTx { .. }) {
            return false;
        }
        self.queue.push_command(cmd)
    }

    /// Retries the staged pending TX command once queue capacity frees up.
    pub fn retry_pending(&mut self) -> bool {
        if !self.pending_retry || self.in_flight_tx.is_some() {
            return false;
        }
        let Some(ref frame) = self.staged_tx else {
            self.pending_retry = false;
            return false;
        };
        let tx_id = frame.tx_id;
        if !self
            .queue
            .push_command(DriverCommand::StartStagedTx { tx_id })
        {
            return false;
        }
        self.in_flight_tx = Some(tx_id);
        self.tx_load_seq = self.tx_load_seq.wrapping_add(1);
        self.pending_retry = false;
        true
    }

    /// Completes `in_flight_tx` and releases `staged_tx` only if `tx_id` matches.
    pub fn complete_tx(&mut self, tx_id: TxId) -> bool {
        if self.in_flight_tx == Some(tx_id) {
            self.in_flight_tx = None;
            self.staged_tx = None;
            true
        } else {
            false
        }
    }

    /// Clears all volatile bridge and queue state atomically on `cold_boot()` / `reset()`.
    pub fn reset(&mut self) {
        self.queue.clear();
        self.staged_tx = None;
        self.in_flight_tx = None;
        self.tx_load_seq = 0;
        self.pending_retry = false;
    }
}

impl<const CAP: usize> OutputSink for RadioBridge<CAP> {
    fn push(&mut self, output: NodeOutput) -> bool {
        match output {
            NodeOutput::RadioTx {
                tx_id,
                freq_hz,
                phy,
                tx_power_cb,
                bytes,
                len,
            } => match BoundedFrame::try_new(bytes, len) {
                Some(payload) => self.submit_tx(TxFrame {
                    tx_id,
                    freq_hz,
                    phy,
                    tx_power_cb,
                    payload,
                }),
                None => false,
            },
            NodeOutput::SetRadioMode(mode) => self.submit_control(DriverCommand::SetMode(mode)),
            NodeOutput::SetTimer { at_ms, timer_id } => {
                self.submit_control(DriverCommand::ArmTimer { at_ms, timer_id })
            }
            NodeOutput::RecordDeliver { .. }
            | NodeOutput::HistoryGap { .. }
            | NodeOutput::RecordBodyMissing { .. }
            | NodeOutput::UplinkStatus { .. } => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radio_bridge_output_sink_commit_after_accept_retry_control_and_reset() {
        let mut bridge = RadioBridge::<2>::new();
        let tx1 = NodeOutput::RadioTx {
            tx_id: TxId::from_sequence(1),
            freq_hz: 906_875_000,
            phy: PhyModulation::EU_DEF_FAST,
            tx_power_cb: 1_400,
            bytes: [0xABu8; MAX_INNER_MTU],
            len: 10,
        };
        let tx2 = NodeOutput::RadioTx {
            tx_id: TxId::from_sequence(2),
            freq_hz: 906_875_000,
            phy: PhyModulation::EU_DEF_FAST,
            tx_power_cb: 2_000,
            bytes: [0xCDu8; MAX_INNER_MTU],
            len: 10,
        };

        // Fill queue with 2 control commands so tx1 is rejected and staged for retry.
        assert!(bridge.push(NodeOutput::SetRadioMode(RadioMode::Sleep)));
        assert!(bridge.push(NodeOutput::SetTimer {
            at_ms: 500,
            timer_id: TimerId::BeaconTick,
        }));
        assert!(!bridge.push(tx1));
        assert!(!bridge.tx_active());
        assert_eq!(bridge.tx_load_seq(), 0);
        assert!(bridge.has_pending_retry());
        assert_eq!(bridge.rejected(), 1);
        assert_eq!(bridge.staged_tx().unwrap().tx_id, TxId::from_sequence(1));
        assert_eq!(bridge.staged_tx().unwrap().tx_power_cb, 1_400);

        // Second TX while pending_retry is set must be rejected without clobbering tx1.
        assert!(!bridge.push(tx2));
        assert_eq!(bridge.staged_tx().unwrap().tx_id, TxId::from_sequence(1));
        assert_eq!(bridge.staged_tx().unwrap().tx_power_cb, 1_400);

        // Drain 1 slot and retry tx1 successfully.
        assert_eq!(
            bridge.pop_command(),
            Some(DriverCommand::SetMode(RadioMode::Sleep))
        );
        assert!(bridge.retry_pending());
        assert!(bridge.tx_active());
        assert_eq!(bridge.tx_load_seq(), 1);
        assert!(!bridge.has_pending_retry());

        // Control commands are still admitted while TX is in flight (once queue has space).
        assert_eq!(
            bridge.pop_command(),
            Some(DriverCommand::ArmTimer {
                at_ms: 500,
                timer_id: TimerId::BeaconTick,
            })
        );
        assert!(bridge.push(NodeOutput::SetRadioMode(RadioMode::Cad)));
        assert!(!bridge.submit_control(DriverCommand::StartStagedTx {
            tx_id: TxId::from_sequence(9),
        }));

        // Driver pops StartStagedTx(1) and SetMode(Cad), then completes tx1.
        assert_eq!(
            bridge.pop_command(),
            Some(DriverCommand::StartStagedTx {
                tx_id: TxId::from_sequence(1),
            })
        );
        assert_eq!(
            bridge.pop_command(),
            Some(DriverCommand::SetMode(RadioMode::Cad))
        );

        // Stale TxId rejected; matching TxId clears in_flight_tx and staged_tx.
        assert!(!bridge.complete_tx(TxId::from_sequence(99)));
        assert!(bridge.tx_active());
        assert!(bridge.complete_tx(TxId::from_sequence(1)));
        assert!(!bridge.tx_active());
        assert!(bridge.staged_tx().is_none());

        // reset() clears queue, staged frame, in_flight_tx, seq, and retry flag atomically.
        assert!(bridge.push(tx2));
        bridge.reset();
        assert_eq!(bridge.queue_len(), 0);
        assert!(!bridge.tx_active());
        assert_eq!(bridge.tx_load_seq(), 0);
        assert!(!bridge.has_pending_retry());
        assert!(bridge.staged_tx().is_none());
    }

    #[test]
    fn bounded_frame_try_new_scrubs_dirty_tail_bytes() {
        let mut a = [0xAAu8; 8];
        a[0] = 1;
        a[1] = 2;
        let mut b = [0x55u8; 8];
        b[0] = 1;
        b[1] = 2;
        let fa = BoundedFrame::try_new(a, 2).expect("valid len");
        let fb = BoundedFrame::try_new(b, 2).expect("valid len");
        assert_eq!(fa, fb);
        assert_eq!(fa.as_slice(), &[1, 2]);
        assert!(BoundedFrame::try_new(a, 9).is_none());
    }
}
