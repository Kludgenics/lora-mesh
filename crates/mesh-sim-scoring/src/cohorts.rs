//! Pure authoritative cohort population allocation, CLI generator flag validation,
//! and cross-adapter single-frame wire-fit preflight for `mesh-sim` (`MA-42`).
//!
//! Kept dependency-minimal and `#![forbid(unsafe_code)]` inside `mesh-sim-scoring` so
//! bounded `< 30 s` (`~1 s`) Kani CBMC proofs verify the exact production rules directly.

use meshanthrope_core::codec::MAX_LORA_PAYLOAD_BYTES;
use meshanthrope_core::records::{
    INLINE_BODY_MAX_LEN, MAX_RECORD_BODY_BYTES, RECORD_INDEX_MAX_LEN, RECORD_INDEX_MIN_LEN,
};

/// Default 200-node experimental cohort preset (`Plan §2`).
pub const COHORT_PRESET_TOTAL: u16 = 200;
pub const COHORT_PRESET_ANCHORS: u16 = 8;
pub const COHORT_PRESET_CIVIC_TOTAL: u16 = 104;
pub const COHORT_PRESET_TACTICAL_TOTAL: u16 = 56;
pub const COHORT_PRESET_QUIET_SENSORS: u16 = 32;
pub const COHORT_TACTICAL_SQUADS: usize = 4;

/// Reduced exact ratios of the 192-leaf preset (`104:56:32` divided by `GCD = 8`).
const RATIO_CIVIC: u32 = 13;
const RATIO_TACTICAL: u32 = 7;
const RATIO_QUIET: u32 = 4;
const RATIO_DEN: u32 = RATIO_CIVIC + RATIO_TACTICAL + RATIO_QUIET; // 24

/// Single-frame payload budgets enforced by the three simulator protocol adapters:
/// - `ManagedFloodingAgent`: `216 - FLOOD_BODY_HDR_LEN (6) = 210 B`
/// - `MeshCoreAgent`: `216 - MC_DATA_HDR_LEN (7) = 209 B`
/// - `AnchorBeaconedAgent` (`AppUplink`): `216 - APP_UPLINK_HDR_LEN (8) = 208 B`
///   (and `1 B` `SUBTYPE_RECORD_INLINE` overhead when `is_record == true` -> `207 B`).
pub const ADAPTER_FLOODING_MAX_PAYLOAD: u16 = 210;
pub const ADAPTER_MESHCORE_MAX_PAYLOAD: u16 = 209;
pub const ADAPTER_ANCHOR_UPLINK_MAX_PAYLOAD: u16 = 208;
pub const ADAPTER_ANCHOR_UPLINK_INLINE_OVERHEAD: u16 = 1;

/// Inputs to [`allocate_cohort_counts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CohortAllocationInput {
    pub total_nodes: u16,
    pub requested_anchors: u16,
    pub inject_new_client: bool,
    pub inject_spammer: bool,
}

/// Conservation-exact population allocation across anchors, civic leaves, tactical squads,
/// quiet sensors, and optional new-client / spammer roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CohortCounts {
    pub anchors: u16,
    pub civic_ordinary: u16,
    pub civic_new_client: u16,
    pub spammer: u16,
    pub tactical_squads: [u16; COHORT_TACTICAL_SQUADS],
    pub quiet_sensors: u16,
}

impl CohortCounts {
    #[inline]
    pub const fn tactical_total(self) -> u32 {
        (self.tactical_squads[0] as u32)
            + (self.tactical_squads[1] as u32)
            + (self.tactical_squads[2] as u32)
            + (self.tactical_squads[3] as u32)
    }

    #[inline]
    pub const fn civic_pool_total(self) -> u32 {
        (self.civic_ordinary as u32) + (self.civic_new_client as u32) + (self.spammer as u32)
    }

    #[inline]
    pub const fn total(self) -> u32 {
        (self.anchors as u32)
            + self.civic_pool_total()
            + self.tactical_total()
            + (self.quiet_sensors as u32)
    }
}

/// Rejection reasons returned by [`allocate_cohort_counts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CohortAllocationError {
    EmptyPopulation,
    NoLeavesAvailable,
}

const fn largest_remainder_24(r: usize) -> (u8, u8, u8) {
    let den = RATIO_DEN as usize;
    let civic_r = r * (RATIO_CIVIC as usize);
    let tactical_r = r * (RATIO_TACTICAL as usize);
    let quiet_r = r * (RATIO_QUIET as usize);

    let mut c = civic_r / den;
    let mut t = tactical_r / den;
    let mut q = quiet_r / den;
    let mut rem_nodes = r - (c + t + q);
    let mut rc = civic_r - c * den;
    let mut rt = tactical_r - t * den;
    let mut rq = quiet_r - q * den;

    // Largest-remainder rounding with deterministic tie order: civic -> tactical -> quiet.
    while rem_nodes > 0 {
        if rc >= rt && rc >= rq {
            c += 1;
            rc = 0;
        } else if rt >= rq {
            t += 1;
            rt = 0;
        } else {
            q += 1;
            rq = 0;
        }
        rem_nodes -= 1;
    }
    (c as u8, t as u8, q as u8)
}

const REMAINDER_SPLIT_24: [(u8, u8, u8); RATIO_DEN as usize] = {
    let mut table = [(0u8, 0u8, 0u8); RATIO_DEN as usize];
    let mut r = 0usize;
    while r < RATIO_DEN as usize {
        table[r] = largest_remainder_24(r);
        r += 1;
    }
    table
};

/// Deterministically allocate `total_nodes` into the preset cohort proportions (`8` anchors,
/// `104` civic incl. `1` mid-run joiner, `56` tactical in 4 squads of 14, `32` quiet sensors at
/// `200` nodes), scaling proportionally by exact largest-remainder rounding for smaller/larger
/// populations.
///
/// Optional `inject_new_client` and `inject_spammer` roles each replace one ordinary civic leaf
/// only when at least one ordinary civic leaf remains, conserving `total_nodes` strictly.
pub fn allocate_cohort_counts(
    inp: CohortAllocationInput,
) -> Result<CohortCounts, CohortAllocationError> {
    if inp.total_nodes == 0 {
        return Err(CohortAllocationError::EmptyPopulation);
    }
    if inp.requested_anchors >= inp.total_nodes {
        return Err(CohortAllocationError::NoLeavesAvailable);
    }

    let leaves = inp.total_nodes - inp.requested_anchors;
    let q = u32::from(leaves / (RATIO_DEN as u16));
    let r = (leaves % (RATIO_DEN as u16)) as usize;
    let (rc, rt, rq) = REMAINDER_SPLIT_24[r];

    let civic_pool = q * RATIO_CIVIC + u32::from(rc);
    let tactical_total = q * RATIO_TACTICAL + u32::from(rt);
    let quiet_sensors = q * RATIO_QUIET + u32::from(rq);

    let mut civic_ordinary = civic_pool;
    let mut civic_new_client = 0u32;
    let mut spammer = 0u32;
    if inp.inject_new_client && civic_ordinary >= 2 {
        civic_ordinary -= 1;
        civic_new_client = 1;
    }
    if inp.inject_spammer && civic_ordinary >= 2 {
        civic_ordinary -= 1;
        spammer = 1;
    }

    let sq_base = (tactical_total / (COHORT_TACTICAL_SQUADS as u32)) as u16;
    let sq_rem = (tactical_total % (COHORT_TACTICAL_SQUADS as u32)) as usize;
    let mut tactical_squads = [sq_base; COHORT_TACTICAL_SQUADS];
    let mut i = 0usize;
    while i < COHORT_TACTICAL_SQUADS {
        if i < sq_rem {
            tactical_squads[i] += 1;
        }
        i += 1;
    }

    Ok(CohortCounts {
        anchors: inp.requested_anchors,
        civic_ordinary: civic_ordinary as u16,
        civic_new_client: civic_new_client as u16,
        spammer: spammer as u16,
        tactical_squads,
        quiet_sensors: quiet_sensors as u16,
    })
}

/// CLI generator flags passed to `mesh-sim benchmark`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BenchmarkGeneratorFlags {
    pub cohorts: bool,
    pub cohorts_uniform: bool,
    pub realistic: bool,
    pub has_trace: bool,
}

/// Mutually exclusive benchmark workload generator mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeneratorMode {
    Legacy,
    Realistic,
    TraceReplay,
    Cohorts,
    CohortsUniform,
}

/// Rejection reasons for conflicting `mesh-sim benchmark` generator flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeneratorFlagError {
    CohortsWithUniform,
    CohortsWithRealistic,
    CohortsWithTrace,
    RealisticWithTrace,
}

impl GeneratorFlagError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::CohortsWithUniform => {
                "--cohorts and --cohorts-uniform are mutually exclusive generator modes"
            }
            Self::CohortsWithRealistic => {
                "--cohorts/--cohorts-uniform cannot be combined with --realistic"
            }
            Self::CohortsWithTrace => {
                "--cohorts/--cohorts-uniform/--cohorts-burst cannot be combined with --trace/--trace-replay"
            }
            Self::RealisticWithTrace => {
                "--realistic cannot be combined with --trace/--trace-replay"
            }
        }
    }
}

/// Validate `mesh-sim benchmark` workload generator flags, failing closed on any conflict.
pub const fn validate_benchmark_generator_flags(
    flags: BenchmarkGeneratorFlags,
) -> Result<GeneratorMode, GeneratorFlagError> {
    if flags.cohorts && flags.cohorts_uniform {
        return Err(GeneratorFlagError::CohortsWithUniform);
    }
    if (flags.cohorts || flags.cohorts_uniform) && flags.realistic {
        return Err(GeneratorFlagError::CohortsWithRealistic);
    }
    if (flags.cohorts || flags.cohorts_uniform) && flags.has_trace {
        return Err(GeneratorFlagError::CohortsWithTrace);
    }
    if flags.realistic && flags.has_trace {
        return Err(GeneratorFlagError::RealisticWithTrace);
    }
    if flags.cohorts {
        Ok(GeneratorMode::Cohorts)
    } else if flags.cohorts_uniform {
        Ok(GeneratorMode::CohortsUniform)
    } else if flags.realistic {
        Ok(GeneratorMode::Realistic)
    } else if flags.has_trace {
        Ok(GeneratorMode::TraceReplay)
    } else {
        Ok(GeneratorMode::Legacy)
    }
}

/// Inputs to [`validate_encoded_record_fit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordWireFitInput {
    pub outer_header_len: u16,
    pub index_wire_len: u16,
    pub body_len: u16,
    pub is_record: bool,
    pub require_inline_single_frame: bool,
}

/// Rejection reasons returned by [`validate_encoded_record_fit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireFitError {
    EmptyBody,
    InvalidIndexWireLen,
    BodyExceedsRecordLimit,
    BodyExceedsInlineLimit,
    FrameExceedsLoraMtu,
    ExceedsFloodingAdapter,
    ExceedsMeshCoreAdapter,
    ExceedsAnchorUplinkAdapter,
}

/// Preflight check ensuring an encoded application payload (and optional `RecordIndex`)
/// is non-empty, respects protocol record/inline bounds, fits within `MAX_LORA_PAYLOAD_BYTES`
/// (`237 B`) including `outer_header_len`, and fits losslessly without silent truncation
/// across all three simulator protocol adapters (`ManagedFlooding`, `MeshCore`, `AnchorBeaconed`).
///
/// Returns the total encoded wire frame byte length on success.
pub const fn validate_encoded_record_fit(inp: RecordWireFitInput) -> Result<u16, WireFitError> {
    if inp.body_len == 0 {
        return Err(WireFitError::EmptyBody);
    }
    if inp.is_record {
        if (inp.index_wire_len as usize) < RECORD_INDEX_MIN_LEN
            || (inp.index_wire_len as usize) > RECORD_INDEX_MAX_LEN
        {
            return Err(WireFitError::InvalidIndexWireLen);
        }
        if (inp.body_len as usize) > MAX_RECORD_BODY_BYTES {
            return Err(WireFitError::BodyExceedsRecordLimit);
        }
        if inp.require_inline_single_frame && (inp.body_len as usize) > INLINE_BODY_MAX_LEN {
            return Err(WireFitError::BodyExceedsInlineLimit);
        }
    }

    let encoded_bytes = if inp.is_record {
        (inp.index_wire_len as u32) + (inp.body_len as u32)
    } else {
        inp.body_len as u32
    };
    let total_frame = (inp.outer_header_len as u32) + encoded_bytes;
    if total_frame > (MAX_LORA_PAYLOAD_BYTES as u32) {
        return Err(WireFitError::FrameExceedsLoraMtu);
    }
    if encoded_bytes > (ADAPTER_FLOODING_MAX_PAYLOAD as u32) {
        return Err(WireFitError::ExceedsFloodingAdapter);
    }
    if encoded_bytes > (ADAPTER_MESHCORE_MAX_PAYLOAD as u32) {
        return Err(WireFitError::ExceedsMeshCoreAdapter);
    }
    let anchor_inline_overhead = if inp.is_record {
        ADAPTER_ANCHOR_UPLINK_INLINE_OVERHEAD as u32
    } else {
        0
    };
    if encoded_bytes + anchor_inline_overhead > (ADAPTER_ANCHOR_UPLINK_MAX_PAYLOAD as u32) {
        return Err(WireFitError::ExceedsAnchorUplinkAdapter);
    }

    Ok(total_frame as u16)
}
