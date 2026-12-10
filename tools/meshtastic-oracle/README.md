# Offline Meshtastic oracle replay

Build the Rust agent probe and compare its decoded transmit effects against recorded upstream observations:

```sh
cargo build --locked -p mesh-sim --example meshtastic_stdio
python3 tools/meshtastic-oracle/replay.py tools/meshtastic-oracle/fixtures/broadcast_relay_v1.json
python3 tools/meshtastic-oracle/replay.py tools/meshtastic-oracle/fixtures/zero_hop_v1.json
```

The fixtures contain decoded simulator observations, not encrypted RF frames. The probe uses immediate simulated TX admission and completion. It does not replace SimEther's RF model or regulatory gate.

The [private oracle companion](https://github.com/Kludgenics/meshtastic-sim-oracle) contains the live TCP and stepped shared-memory drivers. It also consumes the reception and boundary fixtures in this directory, which are inputs for the live comparison rather than golden outputs for offline replay. The [firmware snapshot](https://github.com/Kludgenics/meshtastic-firmware-sil) contains the native firmware hooks. Neither repository is needed to build or test the simulator offline.
