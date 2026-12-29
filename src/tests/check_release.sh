#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
root="$(pwd -P)"
export PDVRDT_CPP_BIN="${PDVRDT_CPP_BIN:-$root/../src/pdvrdt}"
export PDVRDT_CPP_TESTS="${PDVRDT_CPP_TESTS:-$root/../src/tests}"
[[ -x "$PDVRDT_CPP_BIN" && -f "$PDVRDT_CPP_BIN" ]] || {
    echo "Set PDVRDT_CPP_BIN to a built Linux CLI" >&2
    exit 1
}
sha256sum Cargo.lock
cargo tree --locked --prefix none --format '{p}' | sort -u
# Use Cargo's actual output paths, including custom targets and caches.
binary="$(cargo build --release --locked --bin pdvrdt-rs --message-format=json-render-diagnostics |
    python3 -c '
import json
from pathlib import Path
import sys

binary = None
sodium = None
for msg in map(json.loads, sys.stdin):
    if msg.get("executable") and msg["target"]["name"] == "pdvrdt-rs":
        binary = msg["executable"]
    if msg["reason"] == "build-script-executed" and "libsodium-sys-stable" in msg["package_id"]:
        pc = Path(msg["out_dir"]) / "installed/lib/pkgconfig/libsodium.pc"
        if pc.is_file():
            sodium = next((line.split(":", 1)[1].strip() for line in pc.read_text().splitlines()
                           if line.startswith("Version:")), None)
if not binary:
    sys.exit("Cargo did not report the pdvrdt-rs executable")
print("Bundled libsodium", sodium or "version unavailable, check native library configuration", file=sys.stderr)
print(binary)
')"
export PDVRDT_RS_BIN="$binary"
bash src/tests/verify_release.sh "$PDVRDT_RS_BIN"
cargo test --release --locked
bash src/tests/run_smoke.sh
bash src/tests/run_shared_regressions.sh
bash src/scripts/interop_matrix.sh
bash src/scripts/parity_smoke.sh
