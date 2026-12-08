#!/usr/bin/env bash
set -euo pipefail

# Some minimal runner images lack xz; tar only needs decompression for the Zig archive.
if ! command -v xz >/dev/null; then
  python3 -c 'import lzma'
  mkdir -p "$RUNNER_TEMP/xz-bin"
  cat > "$RUNNER_TEMP/xz-bin/xz" <<'WRAPPER'
#!/usr/bin/env python3
import lzma
import shutil
import sys

if any(arg not in ("-d", "-c", "-dc", "-cd", "--decompress", "--stdout") for arg in sys.argv[1:]):
    raise SystemExit("xz wrapper supports only stream decompression")
with lzma.open(sys.stdin.buffer, "rb") as source:
    shutil.copyfileobj(source, sys.stdout.buffer)
WRAPPER
  chmod +x "$RUNNER_TEMP/xz-bin/xz"
  echo "$RUNNER_TEMP/xz-bin" >> "$GITHUB_PATH"
fi
