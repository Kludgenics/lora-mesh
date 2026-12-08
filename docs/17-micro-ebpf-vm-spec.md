# 17 — `#![no_std]` Micro-eBPF VM & Meshanthrope Host ABI Specification

> **Status:** Design & Handoff Specification (v2 extension — ready for independent implementation).  
> **Architecture:** Strictly split into two `#![no_std]` / `#![forbid(unsafe_code)]` crates — a **generic RFC 9669 `-mcpu=v4` VM** (`crates/meshanthrope-ebpf`) and a **Meshanthrope-specific Host ABI & Capability Layer** (`crates/meshanthrope-ebpf-abi`) — plus an optional `std` host ELF-to-package CLI (`crates/meshanthrope-ebpf-pack`).

---

## 1. Crate Architecture Split

| Crate | `#![no_std]` / `forbid(unsafe_code)` | Dependencies | Responsibility |
|---|---|---|---|
| **`crates/meshanthrope-ebpf`** | Yes / Yes (zero `alloc`, zero floats) | **None** (empty `[dependencies]`) | Generic RFC 9669 `-mcpu=v4` static verifier, resumable `VmState` + synchronous `exec()`, 12-byte `MB` package parser, `VmMemory`, and generic `HostHelpers` trait. Completely mesh-agnostic. |
| **`crates/meshanthrope-ebpf-abi`** | Yes / Yes (zero `alloc`, zero floats) | `meshanthrope-ebpf`, `meshanthrope-core` | Meshanthrope helper IDs (`1..=10`), `CapabilityProfile` allowlists, `SyncStoreView` trait, bounded `SyncInterestQueue`, and `MeshHostHelpers` implementing `HostHelpers`. |
| **`crates/meshanthrope-ebpf-pack`** *(host CLI)* | `std` tool (never linked on MCU) | Minimal ELF reader (e.g. `object` / `goblin`) | Extracts `.text` + `.rodata` from `clang -O2 -target bpf -mcpu=v4` / `rustc --target bpfel-unknown-none` `.o`, patches `.rodata` `LDDW` relocations to `RODATA_BASE + offset`, rejects unsupported relocations, and emits the `MB` binary package. |

> [!IMPORTANT]
> **Explicit Non-Goal / iOS App Store Guardrail:**  
> Neither `meshanthrope-ebpf` nor `meshanthrope-ebpf-abi` may be compiled into or invoked for downloaded bytecode inside the native iOS App Store Flutter binary (`MAP_JIT` is blocked and executing downloaded bytecode violates Apple App Store Guideline 2.5.2). On iOS, native UI stays pure Declarative SDUI, offloading eBPF execution to the companion MCU / Border Gateway over BLE or delegating to the Flutter Web / Safari PWA fallback (see [16-ui-displays-and-pluggable-codec-vm.md](./16-ui-displays-and-pluggable-codec-vm.md)).

---

## 2. Part I — Generic VM Crate (`crates/meshanthrope-ebpf`)

### 2.1 Hard Guardrails (`AGENTS.md`)
- `#![no_std]` and `#![forbid(unsafe_code)]` at crate root; empty `[dependencies]`.
- Zero `alloc`, zero `f32`/`f64`, zero panics on any untrusted input (`Result<_, VmError>` everywhere).
- Bounded SRAM: `STACK_SIZE` (`512 B`) + register file (`88 B`) + call frames + locals MUST fit under `2 KB` on the call stack for `nRF52840`.

### 2.2 Constants, 4 Disjoint Virtual Memory Windows, & Calling Convention
| Constant | Value | Notes |
|---|---|---|
| `INSN_SIZE` | `8` bytes | `(op: u8, dst_src: u8, off: i16, imm: i32)` little-endian |
| `MAX_PROGRAM_INSNS` | `256` | `2,048 B` maximum `.text` payload |
| `MAX_RODATA_BYTES` | `1024` | `1,024 B` maximum `.rodata` payload |
| `STACK_SIZE` | `512` bytes | Fixed `[u8; STACK_SIZE]` (`128 B` sub-frame stride per local call) |
| `MAX_CALL_DEPTH` | `4` | Max nested BPF-to-BPF local calls |
| `DEFAULT_FUEL` | `1024` | Default per-invocation instruction budget |
| `MAX_FUEL` | `4096` | Hard upper cap on `VmConfig::max_fuel` |
| `NUM_REGS` | `11` | `r0..=r10` (`[u64; 11]`) |

Disjoint 64-bit virtual memory windows checked against Rust slices with zero `unsafe`:
- `INPUT_BASE: u64 = 0x0000_0000` — Read-only `&[u8]` (`ReadOnlyWrite` on write).
- `OUTPUT_BASE: u64 = 0x1000_0000` — Read-write `&mut [u8]`.
- `STACK_BASE: u64 = 0x2000_0000` — Read-write `[u8; STACK_SIZE]`.
- `RODATA_BASE: u64 = 0x3000_0000` — Read-only `&[u8]` (`ReadOnlyWrite` on write).

Initial registers: `r0 = 0`, `r1 = INPUT_BASE`, `r2 = input.len() as u64`, `r3 = OUTPUT_BASE`, `r4 = output.len() as u64`, `r5..=r9 = 0`, `r10 = STACK_BASE + STACK_SIZE as u64`.

### 2.3 Public Rust API
```rust
#![no_std]
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmConfig {
    pub max_fuel: u32,            // clamped/checked against MAX_FUEL
    pub allow_backward_jumps: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Program<'a> {
    code: &'a [u8],   // private; constructible only via verify_raw / from_package
    rodata: &'a [u8],
    req_perms: u32,   // opaque 32-bit manifest bits (0 for verify_raw)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmError {
    InvalidPackageHeader,
    MisalignedProgram,
    ProgramTooLarge,
    EmptyProgram,
    InvalidOpcode,
    InvalidRegister,
    WriteToFramePointer,
    InvalidJumpTarget,
    BackwardJumpForbidden,
    TruncatedLddw,
    UnknownHelper,
    CallDepthExceeded,
    MemoryOutOfBounds,
    ReadOnlyWrite,
    FuelExhausted,
    DivisionByZero,
    HelperError(u32),
}

/// Non-blocking yield result for Embassy / async hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmYield {
    Done(u64),
    HelperCall {
        helper_id: u32,
        args: [u64; 5], // r1..=r5
    },
}

/// Resumable VM state (`<= 2 KB` total SRAM: `[u64; 11]`, `pc`, `fuel`,
/// `[CallFrame; MAX_CALL_DEPTH]`, `[u8; STACK_SIZE]`).
pub struct VmState { /* private fields */ }

impl VmState {
    pub fn new(input_len: usize, output_len: usize, cfg: &VmConfig) -> Self;
    pub fn step_until_helper(
        &mut self,
        program: &Program<'_>,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<VmYield, VmError>;
    pub fn resume_helper(&mut self, result: Result<u64, u32>) -> Result<(), VmError>;
    pub fn memory<'a>(
        &'a mut self,
        program: &Program<'a>,
        input: &'a [u8],
        output: &'a mut [u8],
    ) -> VmMemory<'a>;
}

pub struct VmMemory<'a> {
    // borrows input, output, stack, rodata
    // exposes read_bytes(addr, len) -> Result<&[u8], VmError>
    // and write_bytes(addr, src) -> Result<(), VmError>
}

pub trait HostHelpers {
    fn is_allowed(&self, helper_id: u32) -> bool;
    fn call(
        &mut self,
        helper_id: u32,
        r1: u64, r2: u64, r3: u64, r4: u64, r5: u64,
        mem: &mut VmMemory<'_>,
    ) -> Result<u64, u32>;
}

pub struct NoopHelpers;

impl<'a> Program<'a> {
    /// Parses the 12-byte header:
    /// magic[2] = b"MB", version: u8 = 1, flags: u8 = 0,
    /// code_len: u16 LE, rodata_len: u16 LE, req_perms: u32 LE,
    /// followed by code then rodata.
    pub fn from_package(
        blob: &'a [u8],
        cfg: &VmConfig,
        allowed_helpers: &[u32],
    ) -> Result<Self, VmError>;

    pub fn req_perms(&self) -> u32;
}

pub fn verify_raw<'a>(
    code: &'a [u8],
    rodata: &'a [u8],
    cfg: &VmConfig,
    allowed_helpers: &[u32],
) -> Result<Program<'a>, VmError>;

pub fn exec(
    program: &Program<'_>,
    input: &[u8],
    output: &mut [u8],
    cfg: &VmConfig,
    helpers: &mut impl HostHelpers,
) -> Result<u64, VmError>;
```

### 2.4 Full RFC 9669 `-mcpu=v4` ISA Subset
1. **`ALU64` (`0x07`) & `ALU32` (`0x04`):**
   - `ADD, SUB, MUL, DIV, MOD, OR, AND, LSH, RSH, NEG, XOR, MOV, ARSH` (`K` and `X`), wrapping math, shift counts masked (`& 63` / `& 31`), `ALU32` zero-extends to `u64`.
   - **`SDIV`/`SMOD`** (`DIV`/`MOD` with `off == 1`): traps `DivisionByZero` on `0`; `i64::MIN / -1` wraps to `i64::MIN` (`0` for `SMOD`), and `i32::MIN / -1` wraps to `i32::MIN` (`0` for `SMOD`) without panic.
   - **`MOVSX`** (`MOV` with `off` in `{8, 16, 32}`): sign-extends `i8`/`i16`/`i32` (`ALU64` to 64-bit, `ALU32` to 32-bit zero-extended to 64-bit). Reject any other non-zero `off` on `ALU*`.
   - **`END` (required):** `0xd4` (`TO_LE`) and `0xdc` (`TO_BE`) with `imm` in `{16, 32, 64}` using `swap_bytes()` + width mask.
2. **`JMP` (`0x05`) & `JMP32` (`0x06`):**
   - `JA` (`0x05` `off`), **`JMP32 JA`** (`0x06`, 32-bit `imm` PC-relative offset), `JEQ, JGT, JGE, JSET, JNE, JSGT, JSGE, JLT, JLE, JSLT, JSLE` (`K` and `X`).
   - **`CALL` external helper (`0x85`, `src == 0`):** invokes `helpers.call(imm as u32, r1..r5, &mut mem)` (enforcing `helpers.is_allowed`); `r0` receives return value, `r6..=r10` preserved.
   - **`CALL` BPF-to-BPF local function (`0x85`, `src == 1`):** pushes `(ret_pc, r6..=r9, prev_r10)` onto fixed `[CallFrame; MAX_CALL_DEPTH]` (`CallDepthExceeded` if full), decrements `r10` by `STACK_SIZE / MAX_CALL_DEPTH` (`128 B`), jumps to `pc + 1 + imm`.
   - **`EXIT` (`0x95`):** if `call_depth > 0`, restores `(ret_pc, r6..=r9, prev_r10)` and resumes at `ret_pc`; else returns `Ok(regs[0])`.
3. **Memory `LDX` (`0x01`), `ST` (`0x02`), `STX` (`0x03`), `LDXSX` (`MEMSX` `0x80`), `LDDW` (`0x18`):**
   - `MEM` (`0x60`) for `B`/`H`/`W`/`DW` (unaligned-safe LE load/store; `LDX` zero-extends).
   - **`LDXSX`** (`LDX | MEMSX 0x80` for `B`/`H`/`W`): sign-extends to 64-bit.
   - **`LDDW` (`0x18`):** 16-byte 2-slot 64-bit immediate load (`imm_lo | (imm_hi << 32)`).
4. **Explicitly Rejected:** `ATOMIC` (`0xc3`/`0xdb`), `CALLX`, `LD_ABS`/`LD_IND`, on-device ELF parsing.

### 2.5 Static Verifier Rules
`verify_raw()` checks in $O(N)$ (`<= 256` insns) with zero heap allocation:
- `code` non-empty, `code.len() % 8 == 0`, `num_insns <= MAX_PROGRAM_INSNS`, `rodata.len() <= MAX_RODATA_BYTES`.
- Supported opcodes & valid `off` values (`0`, or `1` for `SDIV`/`SMOD`, or `{8,16,32}` for `MOVSX`); `dst < 11`, `src < 11`, `dst != 10` on any write.
- Valid `LDDW` second zeroed slot; no jump or local `CALL` may target the second slot of an `LDDW`.
- All `JA`, `JMP32 JA`, conditional jumps, and `CALL src == 1` targets MUST lie in `0..num_insns` (and `off >= 0` / `imm >= 0` when `!cfg.allow_backward_jumps`).
- Every `CALL src == 0` helper ID MUST be in `allowed_helpers`.
- Last instruction slot (not counting an `LDDW` second slot) MUST be `EXIT` (`0x95`) or unconditional `JA`; interpreter also bounds-checks `pc < num_insns` and decrements `fuel` every step (`FuelExhausted` at `0`).

### 2.6 Reduced `ulp` Build Profile (`feature = "ulp"`)
For ultra-constrained coprocessors such as **ESP32-S3 ULP-RISC-V** (`8 KB` total RTC slow RAM shared across ULP code, stack, and retained state), `crates/meshanthrope-ebpf` exposes an optional reduced Cargo profile (`--no-default-features --features ulp`, targeting **~1.6–2.2 KB** total footprint):
- **Compile-Time Reduced Caps:** `MAX_PROGRAM_INSNS = 32` (`256 B`), `STACK_SIZE = 64 B`, `MAX_RODATA_BYTES = 0`, `MAX_CALL_DEPTH = 0`, and `allow_backward_jumps = false` (strictly forward-only DAG → guaranteed `<= 32` steps).
- **Main-Core Pre-Verification:** The main `ESP32-S3` core runs `verify_ulp()` (or `verify_raw()` with `UlpProfile`) *before* copying raw bytecode into RTC RAM, allowing the ULP binary to omit the verifier (`feature = "ulp-exec-only"`).
- **Minimal RV32IMC-Friendly ISA:** Keeps `ALU32`/`ALU64` (`ADD, SUB, OR, AND, LSH, RSH, ARSH, XOR, MOV, NEG`), `JMP`/`JMP32` + `EXIT`, and `LDX`/`ST`/`STX` (`B/H/W/DW`). Strips `DIV`/`MOD`/`MUL` (avoids pulling in bulky RV32 software 64-bit div/mul intrinsics), `END`, `LDDW`, and `CALL`.
- **Pure Wake Predicate:** Reads sensor/beacon bytes from `INPUT` (`RO`) and returns `r0 = 0` (stay asleep) or `r0 != 0` (wake main core).

---

## 3. Part II — Meshanthrope Host ABI Crate (`crates/meshanthrope-ebpf-abi`)

`crates/meshanthrope-ebpf-abi` bridges `meshanthrope-ebpf` to `meshanthrope-core` without polluting the generic VM.

### 3.1 Standardized Permission Manifest (`PermFlags`) & Trust Tiers
Every `MB` package carries a `req_perms: u32` bitmask covered by its outer cryptographic signature. Before execution, `meshanthrope-ebpf-abi` computes `effective_perms` via **fail-closed intersection** (`trust_cap & hook_cap & board_cap`): if `(program.req_perms() & !effective_perms) != 0`, loading is rejected with `AbiError::PermissionDenied`.

- **Permission Bits (`PermFlags`):**
  - `PERM_SYNC_READ` (`1 << 0`) — `ring_head_seq`, `ring_read_record`, `kv_read_latest`
  - `PERM_SYNC_HINT` (`1 << 1`) — advisory `request_sync_page`
  - `PERM_UI_EMIT` (`1 << 2`) — `emit_field`
  - `PERM_GW_INGRESS` (`1 << 3`) — `emit_tx_record` (Border Gateway only)
  - `PERM_HW_GPIO_READ` (`1 << 4`) — `gpio_read`
  - `PERM_HW_GPIO_WRITE` (`1 << 5`) — `gpio_write`
  - `PERM_HW_ADC` (`1 << 6`) — `adc_read_mv`
  - `PERM_HW_I2C` (`1 << 7`) — `i2c_write_read`
  - `PERM_HW_SPI` (`1 << 8`) — `user_spi_transfer`
  - `PERM_RTC_SCRATCH` (`1 << 9`) — `rtc_scratch_rw`
  - `PERM_ULP_WAKE` (`1 << 10`) — ULP wake-predicate execution
  - `PERM_HW_UART` (`1 << 11`) — `uart_tx_rx`
  - `PERM_HW_PWM` (`1 << 12`) — `pwm_set`
  - `PERM_HW_PULSE` (`1 << 13`) — `pulse_tx` (DMA hardware pulse train; zero bit-banging)
  - `PERM_HW_PCNT` (`1 << 14`) — `pulse_count_read` (hardware edge counter)
  - `PERM_BLE_ADV` (`1 << 15`) — `ble_adv_emit`
  - `PERM_DISPLAY_BLIT` (`1 << 16`) — `display_blit_1bit`
  - `PERM_SCHED_WAKE` (`1 << 17`) — `schedule_next_wake_ms`
- **3-Tier Trust Model:**
  - `TrustTier::Untrusted` → `0` (never runs).
  - `TrustTier::MeshCommunity` (valid group/channel signature) → max `PERM_SYNC_READ | PERM_SYNC_HINT | PERM_UI_EMIT`.
  - `TrustTier::OwnerSigned` (device's own `OwnerId` Ed25519 key) → full requested bits, still intersected with `BoardHalPolicy` and hook context.

### 3.2 Host Helper ID Table (`1..=26`)
| ID | Name | Signature (via `r1..r5` + `VmMemory`) | Required `PermFlag` & Safety Contract |
|---|---|---|---|
| `1` | `ring_head_seq` | `(ring_id) -> u64` | `PERM_SYNC_READ`: read-only current monotonic `head_seq` for `ring_id`. |
| `2` | `ring_read_record` | `(ring_id, seq, dst_ptr, max_len) -> i64` | `PERM_SYNC_READ`: copies canonical record at `seq` into `OUTPUT`/`STACK` (`-1` if evicted/missing). |
| `3` | `kv_read_latest` | `(ring_id, key_ptr, key_len, dst_ptr, max_len) -> i64` | `PERM_SYNC_READ`: read-only lookup from latest-wins keyed ring into `OUTPUT`/`STACK`. |
| `4` | `request_sync_page` | `(ring_id, from_seq, max_items, lod_tier) -> i64` | `PERM_SYNC_HINT`: **advisory hint only** into bounded `SyncInterestQueue` (`MAX_SYNC_HINTS = 4` per run); deduplicated/rate-limited by `meshanthrope-core`. Never transmits RF or overrides `SleepLockTable`. |
| `5` | `emit_field` | `(field_type, field_id, val_ptr, val_len) -> i64` | `PERM_UI_EMIT`: emits a typed UI / OpenDisplay / sensor output field. |
| `6` | `emit_tx_record` | `(ring_id, priority, scope_tag, payload_ptr, len) -> i64` | `PERM_GW_INGRESS` (**Border Gateway only**): proposes a compacted ingress record (`<= 237 B`); host enforces `ScopeTag`, `OwnerId` ACL, and `check_tx_legal`. |
| `7` | `geohash_in_bbox` | `(lat_e7, lon_e7, bbox_ptr) -> u64` | Pure: integer `1`/`0` bounding-box test (`i32` `1e-7` deg). |
| `8` | `q15_bspline_eval` | `(ctrl_ptr, num_ctrl, t_q15) -> i64` | Pure: Q15 fixed-point B-spline evaluation. |
| `9` | `crc16_ccitt` | `(ptr, len) -> u64` | Pure: CRC-16/CCITT checksum over readable memory. |
| `10` | `now_ms` | `() -> u64` | Pure: read-only monotonic host timestamp (ms). |
| `11` | `gpio_read` | `(pin_id) -> i64` | `PERM_HW_GPIO_READ`: reads logical user-expansion pin (`BoardHalPolicy` allowlisted). |
| `12` | `gpio_write` | `(pin_id, level) -> i64` | `PERM_HW_GPIO_WRITE`: writes logical user-expansion pin (radio/PMIC/flash pins denied). |
| `13` | `adc_read_mv` | `(ch_id) -> i64` | `PERM_HW_ADC`: calibrated millivolt reading on allowlisted user ADC channel. |
| `14` | `i2c_write_read` | `(addr, tx_ptr, tx_len, rx_ptr, rx_len) -> i64` | `PERM_HW_I2C`: `<= 32 B` per transfer, `10 ms` timeout; blocks reserved PMIC/RTC/fuel-gauge addresses. |
| `15` | `user_spi_transfer` | `(cs_id, tx_ptr, rx_ptr, len) -> i64` | `PERM_HW_SPI`: `<= 64 B` on secondary user expansion SPI bus/CS **only** (never `SX1262`/`LR1121` radio SPI). |
| `16` | `rtc_scratch_rw` | `(slot, is_write, ptr, len) -> i64` | `PERM_RTC_SCRATCH`: `<= 32 B` retained across deep sleep for delta-wake / debounce. |
| `17` | `async_delay_ms` | `(ms) -> i64` | `PERM_HW_*`: sensor conversion wait capped at `<= 50 ms` via Embassy `Timer::after().await` yield (never busy-wait). |
| `18` | `uart_tx_rx` | `(bus_id, tx_ptr, tx_len, rx_ptr, rx_len) -> i64` | `PERM_HW_UART`: user expansion UART/RS-485/Modbus/VE.Direct/NMEA (`<= 128 B`, `10 ms` timeout, never debug/console UART). |
| `19` | `pwm_set` | `(ch_id, freq_hz, duty_q15) -> i64` | `PERM_HW_PWM`: hardware PWM output for piezo tones/Morse, servos/valves, or LED dimmers/strobes. |
| `20` | `pulse_tx` | `(pin_id, pulse_ptr, count) -> i64` | `PERM_HW_PULSE`: **hardware-offloaded DMA pulse train** (`ESP32-S3 RMT` / `nRF52840 PWM+PPI`, `<= 64` `(high_us, low_us)` pairs) for NeoPixels, IR triggers, 1-Wire slots, or ultrasonic pings — **zero CPU bit-banging**. |
| `21` | `pulse_count_read` | `(cnt_id, reset_flag) -> i64` | `PERM_HW_PCNT`: reads hardware edge counter (`PCNT` / `GPIOTE+PPI`) for anemometers, rain gauges, Geiger counters, or flow meters accumulated while CPU sleeps. |
| `22` | `ble_adv_emit` | `(adv_type, payload_ptr, len) -> i64` | `PERM_BLE_ADV`: queues a rate-limited `<= 20 B` BLE service / **BTHome v2** / SAR beacon advertisement. |
| `23` | `display_blit_1bit` | `(x, y, w, h, buf_ptr) -> i64` | `PERM_DISPLAY_BLIT`: clipped 1-bit/2-bit framebuffer blit for QR codes, compasses, sparklines, and custom icons on OpenDisplay/OLED. |
| `24` | `schedule_next_wake_ms` | `(delay_ms) -> i64` | `PERM_SCHED_WAKE`: host-clamped adaptive poll cadence (e.g. `30 min` calm → `30 s` rapid-rise), clamped to `[min_poll_ms, max_poll_ms]`. |
| `25` | `fp32_op` | `(op_id, a_bits, b_bits) -> u64` | Pure (`u32` IEEE-754 bit patterns, canonical NaN/`0` on invalid): `0=add, 1=sub, 2=mul, 3=div, 4=sqrt, 5=log2, 6=exp2, 7=i32_to_f32, 8=f32_to_i32, 9=f32_to_q16, 10=q16_to_f32`. Uses MCU hardware FPU without bloating bytecode with soft-float; `meshanthrope-ebpf` VM remains 100% zero-float. |
| `26` | `q16_math` | `(op_id, a_q16, b_q16) -> i64` | Pure **100% integer** Q16.16 fixed-point math (`0=mul, 1=div, 2=sqrt, 3=log2, 4=exp2, 5=sin, 6=cos, 7=atan2`) for barometric altitude, dew point, compass heading, and battery SoC curves with zero floats anywhere. |

### 3.3 Capability Profiles (`CapabilityProfile`)
Every invocation picks a strict `allowed_helpers` slice intersected with `PermFlags`:
- **`UiMapper`:** `&[1, 2, 3, 4, 5, 7, 8, 9, 10, 23, 25, 26]` — read-only sync + advisory page hints + pure math + UI emit (plus optional `display_blit_1bit` when `PERM_DISPLAY_BLIT` granted); **NO** bus/pin I/O or `emit_tx_record`.
- **`SensorDecoder`:** `&[5, 8, 9, 25, 26]` — pure payload decode + math only; **NO** sync store or hardware access.
- **`SensorDriver` (`OwnerSigned` only):** `&[5, 8, 9, 10, 11..=26]` — user expansion I2C/GPIO/ADC/user-SPI/UART/PWM/RMT/PCNT/BLE-adv/display-blit/adaptive-wake + RTC scratch + pure math + `emit_field`.
- **`BorderGatewayIngress` (`OwnerSigned`):** `&[1, 2, 3, 6, 7, 8, 9, 10, 25, 26]` — gated ingress emission + pure math; **NO** UI emit or MCU pin access.

### 3.4 Host Toolchain & Packaging (`meshanthrope-ebpf-pack`)
```bash
clang -O2 -target bpf -mcpu=v4 -c prog.c -o prog.o
# or: cargo build --release --target bpfel-unknown-none
meshanthrope-ebpf-pack prog.o --perms 0x... -o prog.mb
```
`meshanthrope-ebpf-pack` extracts `.text` and `.rodata`, patches `.rodata` `LDDW` relocations to `RODATA_BASE + offset`, rejects unsupported relocations, and emits the 12-byte `MB` package (including `req_perms: u32 LE`) for `OwnerId`/group-signed transport inside `DataBundle` / `SyncableRecord`.

### 3.5 Embassy Async Executor & `BoardHalPolicy` Integration
To keep LoRa `SX1262`/`LR1121` DIO1 interrupts and TDMA slot timers deterministic:
1. **Non-Blocking Trap-and-Resume (`VmState` + `VmYield::HelperCall`):**
   - Runs on a **low-priority Embassy task** (never the high-priority radio `InterruptExecutor`).
   - Synchronous pure helpers (`1..=10`, `16`) execute inline; async hardware helpers (`11..=15`, `17`) yield via `VmYield::HelperCall`, `.await` `embassy_time::with_timeout(Duration::from_millis(10), hal_op)` over `embedded-hal-async` (`Twim`, `Spim`, `Saadc`, `ExtiInput`), and resume with `vm.resume_helper(res)`. Zero `block_on()`, zero executor stalls.
2. **`BoardHalPolicy` & Per-Run I/O Budgets:**
   - Each board (`nRF52840`, `ESP32-S3`) supplies a compile-time `BoardHalPolicy` defining `reserved_i2c_addrs` (PMIC `AXP2101`, `BQ25896`, RTC, etc.), `user_gpio_pins` (RO/RW), `user_adc_channels`, and `user_spi_cs` (radio/flash CS excluded).
   - Hard per-invocation caps: `MAX_IO_OPS = 8`, `MAX_IO_TIMEOUT_MS = 10`, `MAX_TOTAL_DELAY_MS = 50` (exceeding returns `IoBudgetExceeded`).
3. **Trigger Channel & `SleepLockTable` Watchdog:**
   - Woken via `embassy_sync::channel::Channel` from periodic `Ticker`, `ExtiInput` GPIO edge interrupts, `ring_head_changed`, or `DataBundleRx`.
   - Acquires a bounded `SleepLock` (max `100 ms` watchdog) and releases immediately on `Done` or error so leaf power stays within `0.22–0.30 mAh/day`.

### 3.6 Hook Attachment & Invocation Points
- **`BorderGatewayIngress`:** Attached per external topic/source on Raspberry Pi / Linux / `ESP32-S3` Border Gateways at the **TAK Server / MQTT → LoRa** ingress boundary; invoked once per incoming event before entering a local `geohash-5` ring or LoRa TX queue.
- **`UiMapper`:** Attached to a signed UI Descriptor (`state_id`) on Android / Desktop / Web clients and the main MCU driving OpenDisplay e-ink; invoked lazily on `ring_head_seq` advance, user scroll/pan (optionally emitting advisory `request_sync_page` hints), or the e-ink refresh timer.
- **`SensorDecoder`:** Attached per custom `payload_type_id` / `PortNum` on the main MCU or Android/Desktop/Web client; invoked on `DataBundle` RX decode or local sensor TX pack.
- **`SensorDriver` (`OwnerSigned`):** Attached to user expansion I2C/ADC/GPIO/user-SPI slots via Embassy trigger channel; polls/calibrates sensors asynchronously and emits canonical telemetry records.
- **`UlpWakeFilter` (`feature = "ulp"`):** Attached in ESP32-S3 RTC slow RAM for multi-sensor / beacon wake predicates; wakes the main core only when `r0 != 0`.
- **Hot-Path Exclusion:** Never attached on the hilltop anchor's hot LoRa TX/RX path so `PostBeaconBroadcast` multicast stays fast and deterministic.

### 3.7 Example High-Leverage Pattern: ESPHome / Home Assistant Bridge
With zero bit-banging and zero firmware reflashes, the ABI enables three clean ESPHome / Home Assistant integration paths:
1. **Zero-Wire BLE BTHome v2 → ESPHome Bluetooth Proxy (`ble_adv_emit` `22`):** A Meshanthrope gateway or local node replays remote LoRa sensor readings as standard `<= 20 B` **BTHome v2** BLE advertisements — any stock ESPHome Bluetooth Proxy + Home Assistant auto-discovers remote off-grid sensors with zero custom HA code.
2. **Serial UART ESPHome Co-Processor (`uart_tx_rx` `18`):** Plug any off-the-shelf ESPHome board into the user expansion UART so a tiny `SensorDriver` eBPF script bridges ESPHome's entire sensor ecosystem into `<= 237 B` LoRa telemetry/alerts.
3. **Border Gateway MQTT Auto-Discovery (`BorderGatewayIngress`):** Maps synced `RingLog` telemetry directly onto Home Assistant / ESPHome MQTT Discovery topics and maps HA button/switch actions back into `OwnerId`-signed `OwnerControlCmd` frames.

### 3.8 Rust-to-eBPF (`ebpf-hal`) Driver Gotchas & MCU Latency
- **`ebpf-hal` Shim (~80 LOC):** Implements `embedded_hal::{i2c::I2c, spi::SpiDevice, digital::{InputPin, OutputPin}, delay::DelayNs}` over helpers `11..=17`, allowing `#![no_std]` Rust drivers compiled with `--target bpfel-unknown-none` to run inside the sandbox.
- **3 Authoring Gotchas for `crates.io` Drivers:**
  1. **No eBPF FPU Registers:** Drivers using `f32`/`f64` math either fail to compile or pull in bulky soft-float routines that blow past `2 KB`. Use integer/fixed-point drivers or call `fp32_op` (`25`) / `q16_math` (`26`) instead of inline floating-point.
  2. **Panic / `core::fmt` Bloat:** Compile with `panic_immediate_abort` + `-C opt-level=z` + LTO and avoid `unwrap()` / `core::fmt` formatting strings.
  3. **`256`-Insn (`2 KB`) Cap:** Lean integer drivers compile to ~60–200 instructions and drop right in; heavy multi-register calibration drivers should offload math to `fp32_op`/`q16_math` or use thin custom wrappers.
- **Real MCU Interpreter Latency (~20–40 native cycles/insn):**
  - `ESP32-S3` (240 MHz): ~0.12 µs/insn → **~35–50 µs** for a typical 300-fuel run (`~0.15 ms` max `1024` fuel).
  - `nRF52840` (64 MHz): ~0.5 µs/insn → **~150–200 µs** for a typical 300-fuel run (`~0.5 ms` max `1024` fuel).
  - `ESP32-S3` ULP (17.5 MHz): ~2 µs/insn → **~60 µs** for a `<= 32`-insn `ulp` DAG wake filter.
  - Because I2C reads take `1–10 ms`, `SF7` LoRa frames take `30–100 ms`, and e-ink refreshes take `300+ ms`, interpreter overhead is `< 1%` noise. *(Heavy DSP such as Codec2/Opus, AVIF decode, and Ed25519/AEAD crypto stay strictly in native Rust.)*

---

## 4. Part III — Required Tests, Kani Harnesses, & Acceptance Commands

### Unit & Integration Tests
- **`meshanthrope-ebpf`:** All `ALU64`/`ALU32` ops (`SDIV`/`SMOD` including `MIN / -1`, `MOVSX` `8/16/32`, `END` `16/32/64`), `JMP`/`JMP32` (including `JMP32 JA`), `LDX`/`ST`/`STX`/`LDXSX` across `INPUT`, `OUTPUT`, `STACK`, and `RODATA_BASE`, `ReadOnlyWrite` on `INPUT` and `RODATA`, local `CALL src==1` depths `1..=4` + `CallDepthExceeded`, `LDDW` truncation/jump-into-slot rejection, `FuelExhausted`, `DivisionByZero`, `VmState` yield/resume parity with synchronous `exec()`, and an end-to-end `-mcpu=v4` program fixture.
- **`meshanthrope-ebpf-abi`:** `PermFlags` fail-closed intersection across `Untrusted`/`MeshCommunity`/`OwnerSigned`, `CapabilityProfile` enforcement (e.g. `UiMapper` calling `emit_tx_record` fails with `UnknownHelper`), `BoardHalPolicy` reserved I2C address / forbidden pin denial, `MAX_SYNC_HINTS = 4` & `MAX_IO_OPS = 8` budget caps, and end-to-end `SyncStoreView` + async `SensorDriver` mock tests.

### Kani Bounded Proof Harnesses (`crates/meshanthrope-ebpf`, `#[cfg(kani)]`)
1. `verify_never_panics_on_arbitrary_bytes` — arbitrary `<= 64 B` code + `<= 32 B` rodata + arbitrary `VmConfig`.
2. `exec_verified_never_panics_and_terminates` — arbitrary verified `<= 64 B` bytecode, `<= 32 B` rodata, arbitrary `input`/`output` (`<= 16 B`), `max_fuel <= 16`, `NoopHelpers`.
3. `memory_access_strictly_in_bounds` — arbitrary address, `i16` offset, width `{1, 2, 4, 8}`, and read/write flag never panics or writes outside `output`/`stack`.

### Acceptance Commands
```bash
cargo test -p meshanthrope-ebpf -p meshanthrope-ebpf-abi
cargo test -p meshanthrope-ebpf --no-default-features --features ulp
cargo clippy -p meshanthrope-ebpf -p meshanthrope-ebpf-abi --all-targets -- -D warnings
cargo check -p meshanthrope-ebpf -p meshanthrope-ebpf-abi --no-default-features
cargo check -p meshanthrope-ebpf --no-default-features --features ulp
cargo kani -p meshanthrope-ebpf
```
