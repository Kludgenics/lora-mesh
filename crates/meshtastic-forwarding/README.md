# Meshtastic forwarding (experimental)

`meshtastic-forwarding` is a safe, allocation-free Rust forwarding core. Its compiled-in entry point is `shim::NativeShim`, backed by the protocol-neutral `mesh-forwarding-api` host transaction interface. The full design, firmware revision, supported behavior, and outstanding compatibility gates are in [specification 18](../../docs/18-meshtastic-forwarding-crate.md).

```rust,no_run
use mesh_forwarding_api::{Context, Event, Ingress, native::{NativeHost, NativeWorkspace}};
use meshtastic_forwarding::{Config, Role, shim::NativeShim, transactional::TransactionalRouter};

let config = Config { node: 42, role: Role::Client, history_ms: 120_000, relay_jitter_ms: 400 };
let router = TransactionalRouter::new(config, 8, 4)
    .unwrap().with_reliability(2, 2_000, 2).unwrap().with_routes(4).unwrap();
// Keep these caller-owned, per-node buffers in host memory, not a VM stack.
let mut host = NativeHost::<32, 257, 8>::new();
let mut workspace = NativeWorkspace::<32, 257, 8>::new();
let context = Context { now_ms: 1_000, random: 17, ingress: Ingress::Radio };
let frame: &[u8] = /* complete 16-byte header and opaque payload */ &[];
let result = NativeShim::new(&router, &mut host, &mut workspace)
    .step(&context, Event::Receive(frame));
// On success, inspect and forward host.peek_effect(), popping only after the
// next sink accepts it. On host backpressure, retain the input and retry.
# let _ = result;
```

The native outbox is volatile. `Transmit` is a proposal: the host selects the radio configuration, applies the shared `check_tx_legal` gate, handles driver rejection, and reports actual airtime. For a decoded inbound payload use `receive_decoded_radio`; for an `AckNeeded` effect, use `ack::build_frame` with a channel sealer, then submit that result through the same shim and RF gate. Channel hashes and relay bytes are hints, not authenticated identities.

The current implementation is **not yet certified interoperable with stock firmware**. The opt-in simulator adapter provides a host-side legacy AES-CTR PSK service and routing ACKs; PKI and authenticated channels are not implemented. Role-specific edge cases, an upstream-firmware differential harness, and broader formal and simulator conformance remain open. The eBPF wrapper and native/VM replay are a separate milestone.
