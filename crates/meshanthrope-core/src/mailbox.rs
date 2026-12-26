//! Repeater RAM ring buffer (`P0_PER_PUBKEY_QUOTA` + `RepTier` eviction) and
//! `recipient_hint` Bloom-filter mobile mailbox (`64-bit` inline / `640-bit` `MAILBOX_INDEX`).
//!
//! Spec: `docs/02-p2p-atak-and-ferry.md` §1.4, `docs/05-joining-warm-cold-persistence-and-ttls.md` §1.1
//! Formal: `kani_proofs.rs` (`proof_mailbox_per_pubkey_quota_anti_dos`,
//!                           `proof_recipient_bloom64_zero_false_negatives`)

pub const MAX_MAILBOXES: usize = 16;
pub const PER_PUBKEY_QUOTA: usize = 4;
pub const P0_PER_PUBKEY_QUOTA: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum RepTier {
    Unverified = 0,
    PowBacked = 1,
    Allowlisted = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxSlot {
    pub occupied: bool,
    pub sender_hash: u32,
    pub recipient_tag: u64,
    pub is_p0: bool,
    pub tier: RepTier,
    pub age: u16,
}

impl MailboxSlot {
    pub const EMPTY: Self = Self {
        occupied: false,
        sender_hash: 0,
        recipient_tag: 0,
        is_p0: false,
        tier: RepTier::Unverified,
        age: 0,
    };
}

/// Insert an entry into a fixed-size repeater mailbox buffer with anti-DoS per-pubkey quotas
/// (`PER_PUBKEY_QUOTA`, `P0_PER_PUBKEY_QUOTA`) and reputation-tier eviction ordering.
pub fn insert_mailbox_generic<const N: usize>(
    slots: &mut [MailboxSlot; N],
    sender_hash: u32,
    recipient_tag: u64,
    is_p0: bool,
    tier: RepTier,
) -> bool {
    let mut std_count = 0usize;
    let mut p0_count = 0usize;
    let mut i = 0;
    while i < N {
        let s = &slots[i];
        if s.occupied && s.sender_hash == sender_hash {
            if s.is_p0 {
                p0_count += 1;
            } else {
                std_count += 1;
            }
        }
        i += 1;
    }

    if is_p0 {
        if p0_count >= P0_PER_PUBKEY_QUOTA {
            return false;
        }
    } else if std_count >= PER_PUBKEY_QUOTA {
        return false;
    }

    let mut j = 0;
    while j < N {
        if !slots[j].occupied {
            slots[j] = MailboxSlot {
                occupied: true,
                sender_hash,
                recipient_tag,
                is_p0,
                tier,
                age: 0,
            };
            return true;
        }
        j += 1;
    }

    // Evict lowest-RepTier non-P0 entry first (Unverified < PowBacked < Allowlisted),
    // breaking ties by oldest age; never evict P0 or displace a strictly higher tier with non-P0.
    let mut victim: Option<usize> = None;
    let mut k = 0;
    while k < N {
        let s = &slots[k];
        if !s.is_p0 && (is_p0 || s.tier <= tier) {
            let better = match victim {
                None => true,
                Some(v) => {
                    (s.tier, core::cmp::Reverse(s.age))
                        < (slots[v].tier, core::cmp::Reverse(slots[v].age))
                }
            };
            if better {
                victim = Some(k);
            }
        }
        k += 1;
    }

    if let Some(idx) = victim {
        slots[idx] = MailboxSlot {
            occupied: true,
            sender_hash,
            recipient_tag,
            is_p0,
            tier,
            age: 0,
        };
        true
    } else {
        false
    }
}

/// Bounded-size entry point matching Note 07 Kani harness (`MAX_MAILBOXES = 16`).
pub fn insert_mailbox(
    slots: &mut [MailboxSlot; MAX_MAILBOXES],
    sender_hash: u32,
    is_p0: bool,
    tier: RepTier,
) -> bool {
    insert_mailbox_generic(slots, sender_hash, 0, is_p0, tier)
}

#[inline]
const fn arx_mix64(x: u64) -> u64 {
    let mut a = (x as u32).wrapping_add(0x9E37_79B9);
    let mut b = ((x >> 32) as u32).wrapping_add(0x7F4A_7C15);
    let mut r = 0u32;
    while r < 6 {
        a = a.rotate_right(8).wrapping_add(b) ^ 0x9E37_79B9u32.wrapping_mul(r + 1);
        b = b.rotate_left(3) ^ a;
        r += 1;
    }
    (a as u64) | ((b as u64) << 32)
}

/// 64-bit (`8 B`) inline `recipient_hint` Bloom filter (`k = 5` probes) for `32 B` Extended Beacons.
/// False-positive rate `~2.17%` at `n = 8` recipients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RecipientBloom64(pub u64);

impl RecipientBloom64 {
    pub const K_PROBES: u32 = 5;

    pub const fn new() -> Self {
        Self(0)
    }

    #[inline]
    const fn hash_pair(tag: u64) -> (u32, u32) {
        let z = arx_mix64(tag);
        ((z & 0xFFFF_FFFF) as u32, ((z >> 32) as u32) | 1)
    }

    pub fn insert(&mut self, recipient_tag: u64) {
        let (h1, h2) = Self::hash_pair(recipient_tag);
        let mut i = 0;
        while i < Self::K_PROBES {
            let pos = h1.wrapping_add(i.wrapping_mul(h2)) & 63;
            self.0 |= 1u64 << pos;
            i += 1;
        }
    }

    pub const fn may_contain(&self, recipient_tag: u64) -> bool {
        let (h1, h2) = Self::hash_pair(recipient_tag);
        let mut i = 0;
        while i < Self::K_PROBES {
            let pos = h1.wrapping_add(i.wrapping_mul(h2)) & 63;
            if (self.0 & (1u64 << pos)) == 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }
}

/// Drain the hilltop anchor's per-beacon-epoch anti-DoS mailbox slots after `PostBeaconBroadcast`
/// has aired the queued events to the cell.
///
/// Preserves the strict `PER_PUBKEY_QUOTA` (`4`) and `P0_PER_PUBKEY_QUOTA` (`2`) burst caps
/// *within* each beacon epoch while preventing legitimate users from being permanently banned
/// after their 4th lifetime message. Leaves `RecipientBloom64` intact so sleeping addressed
/// recipients still wake on the next beacon.
pub fn drain_mailbox_epoch<const N: usize>(slots: &mut [MailboxSlot; N]) {
    let mut i = 0;
    while i < N {
        slots[i] = MailboxSlot::EMPTY;
        i += 1;
    }
}

/// 640-bit (`80 B`) `MAILBOX_INDEX` Bloom filter (`k = 7` probes, `n <= 64`, FPR `~0.819%`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecipientBloom640 {
    pub bits: [u8; 80],
}

impl RecipientBloom640 {
    pub const M_BITS: u32 = 640;
    pub const K_PROBES: u32 = 7;

    pub const fn new() -> Self {
        Self { bits: [0u8; 80] }
    }

    #[inline]
    const fn hash_pair(tag: u64) -> (u32, u32) {
        let z = arx_mix64(tag);
        let h1 = (z & 0xFFFF_FFFF) as u32;
        let mut h2 = ((z >> 32) as u32) | 1;
        if h2.is_multiple_of(5) {
            h2 = h2.wrapping_add(2);
        }
        (h1, h2)
    }

    pub fn insert(&mut self, recipient_tag: u64) {
        let (h1, h2) = Self::hash_pair(recipient_tag);
        let mut i = 0;
        while i < Self::K_PROBES {
            let pos = (h1.wrapping_add(i.wrapping_mul(h2)) % Self::M_BITS) as usize;
            self.bits[pos / 8] |= 1u8 << (pos % 8);
            i += 1;
        }
    }

    pub const fn may_contain(&self, recipient_tag: u64) -> bool {
        let (h1, h2) = Self::hash_pair(recipient_tag);
        let mut i = 0;
        while i < Self::K_PROBES {
            let pos = (h1.wrapping_add(i.wrapping_mul(h2)) % Self::M_BITS) as usize;
            if (self.bits[pos / 8] & (1u8 << (pos % 8))) == 0 {
                return false;
            }
            i += 1;
        }
        true
    }
}

impl Default for RecipientBloom640 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloom_filters_zero_false_negatives() {
        let mut b64 = RecipientBloom64::new();
        let mut b640 = RecipientBloom640::new();
        for tag in [0x1111_2222_3333_4444u64, 0xDEAD_BEEF_CAFE_BABEu64, 42] {
            b64.insert(tag);
            b640.insert(tag);
        }
        for tag in [0x1111_2222_3333_4444u64, 0xDEAD_BEEF_CAFE_BABEu64, 42] {
            assert!(b64.may_contain(tag));
            assert!(b640.may_contain(tag));
        }
    }
}
