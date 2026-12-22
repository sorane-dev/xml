#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Checks release binaries and directories for leaked build-machine paths
# (e.g., $HOME, $USERPROFILE, /Users/<name>/, C:\Users\<name>\, or
# .cargo/registry/src) that rustc --remap-path-prefix cannot rewrite.
#
# Usage:
#   scripts/check-binary-paths.sh <file-or-dir>...
#   scripts/check-binary-paths.sh --self-test
set -euo pipefail

if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then
  PYTHON=python3
elif command -v python >/dev/null 2>&1 && python --version >/dev/null 2>&1; then
  PYTHON=python
else
  echo "check-binary-paths: python3/python not found" >&2
  exit 2
fi

if [[ "${1:-}" == "--self-test" ]]; then
  dir=$(mktemp -d "${TMPDIR:-/tmp}/check-binary-paths.XXXXXX")
  trap 'rm -rf "$dir"' EXIT
  printf 'x\0/Users/alice/.cargo/registry/src/foo\0y' > "$dir/leaked.bin"
  if "$0" "$dir" >/dev/null 2>&1; then
    echo "check-binary-paths: self-test failed (expected leaked path to be detected)" >&2
    exit 1
  fi
  rm -f "$dir/leaked.bin"
  printf 'x\0crates.io/serde-1.0/src/lib.rs\0y' > "$dir/clean.bin"
  if ! "$0" "$dir" >/dev/null 2>&1; then
    echo "check-binary-paths: self-test failed (clean file was reported)" >&2
    exit 1
  fi
  echo "check-binary-paths: self-test ok"
  exit 0
fi

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <file-or-dir>... | --self-test" >&2
  exit 2
fi

cargo_home_win=""
if [[ -n "${CARGO_HOME:-}" ]] && command -v cygpath >/dev/null 2>&1; then
  cargo_home_win="$(cygpath -w "$CARGO_HOME")"
fi

CHECK_HOME="${HOME:-}" \
CHECK_USERPROFILE="${USERPROFILE:-}" \
CHECK_CARGO_HOME="${CARGO_HOME:-}" \
CHECK_CARGO_HOME_WIN="$cargo_home_win" \
exec "$PYTHON" -I - "$@" <<'PY'
import os, re, sys

home = os.environ.get("CHECK_HOME", "")
userprofile = os.environ.get("CHECK_USERPROFILE", "")
cargo_home = os.environ.get("CHECK_CARGO_HOME", "")
cargo_home_win = os.environ.get("CHECK_CARGO_HOME_WIN", "")

patterns = [
    (rb"/Users/[A-Za-z0-9._ -]+/", "/Users/<name>/"),
    (rb"C:\\Users\\[A-Za-z0-9._ -]+\\", r"C:\Users\<name>\ "),
    (rb"C:/Users/[A-Za-z0-9._ -]+/", "C:/Users/<name>/"),
    (rb"\.cargo[/\\]registry[/\\]src", ".cargo/registry/src"),
]
if len(home) > 1 and home != "/":
    patterns.append((re.escape(home.encode()), "$HOME"))
if len(userprofile) > 1:
    patterns.append((re.escape(userprofile.encode()), "$USERPROFILE"))
    userprofile_fwd = userprofile.replace("\\", "/")
    if userprofile_fwd != userprofile:
        patterns.append((re.escape(userprofile_fwd.encode()), "$USERPROFILE (/)"))
if len(cargo_home) > 1 and cargo_home != "/":
    cargo_reg = cargo_home.rstrip("/\\") + "/registry/src"
    patterns.append((re.escape(cargo_reg.encode()), "$CARGO_HOME/registry/src"))
if len(cargo_home_win) > 1:
    cargo_reg_win = cargo_home_win.rstrip("/\\") + "\\registry\\src"
    patterns.append((re.escape(cargo_reg_win.encode()), r"$CARGO_HOME\registry\src"))

compiled = [(re.compile(p), label) for p, label in patterns]
CHUNK, KEEP = 64 << 20, 256
found = 0


def scan_file(path):
    global found
    with open(path, "rb") as fh:
        tail, base = b"", 0
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            data = tail + block
            data_base = base - len(tail)
            for rx, label in compiled:
                for m in rx.finditer(data):
                    if m.end() > len(tail) or not tail:
                        found += 1
                        a = max(0, m.start() - 30)
                        b = min(len(data), m.end() + 30)
                        ctx = data[a:b].decode("latin-1").replace("\0", "\\0")
                        print(
                            f"{path}: offset {data_base + m.start()} ({label}): ...{ctx}...",
                            file=sys.stderr,
                        )
            tail, base = data[-KEEP:], base + len(block)


for target in sys.argv[1:]:
    if os.path.isdir(target):
        for root, _, files in os.walk(target):
            for name in sorted(files):
                path = os.path.join(root, name)
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                scan_file(path)
    elif os.path.isfile(target):
        scan_file(target)
    else:
        print(f"check-binary-paths: {target}: not found", file=sys.stderr)
        sys.exit(2)

if found:
    print(f"check-binary-paths: found {found} leaked path(s)", file=sys.stderr)
    sys.exit(1)
print("check-binary-paths: none found")
PY
