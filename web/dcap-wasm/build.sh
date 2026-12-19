#!/bin/sh
# Build dcap-qvl 0.5.3 for wasm32: write ../dcap/dcap.wasm and its sha256 to ../src/dcap/pin.ts,
# which the loader checks (see ../README.md).
#
# Reproducible: the toolchain is rust-toolchain.toml's, the dependencies Cargo.lock's (--locked),
# the C parts of ring are compiled by clang 18, and every build path is mapped to a fixed prefix,
# so the same inputs give the same bytes on any host. `build.sh --check` builds and compares with
# the committed module and pin instead of replacing them.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
cargo_home=${CARGO_HOME:-$HOME/.cargo}
target=${CARGO_TARGET_DIR:-$here/target}
export CARGO_TARGET_DIR="$target"
export RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$here=/src --remap-path-prefix=$target=/target -C debuginfo=0"
export CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang-18}"
# ring's C parts are compiled by this clang; another release may compile them to other bytes, so
# --check refuses to compare with any other (a build only warns).
expected_clang="Ubuntu clang version 18.1.3 (1ubuntu1)"
found_clang=$("$CC_wasm32_unknown_unknown" --version 2>/dev/null | head -n 1 || true)
if [ "$found_clang" != "$expected_clang" ]; then
  message="dcap.wasm is built with $CC_wasm32_unknown_unknown: expected \"$expected_clang\", found \"${found_clang:-none}\""
  if [ "${1:-}" = "--check" ]; then
    echo "error: $message; the committed module's bytes cannot be compared under another compiler" >&2
    exit 1
  fi
  echo "warning: $message" >&2
fi
export CFLAGS_wasm32_unknown_unknown="-ffile-prefix-map=$cargo_home=/cargo -ffile-prefix-map=$target=/target"
export SOURCE_DATE_EPOCH=0
cargo build --locked --release --target wasm32-unknown-unknown
built="$target/wasm32-unknown-unknown/release/chutes_attest_dcap_wasm.wasm"
got=$(sha256sum "$built" | cut -d' ' -f1)
pin="$here/../src/dcap/pin.ts"
if [ "${1:-}" = "--check" ]; then
  want=$(sha256sum "$here/../dcap/dcap.wasm" | cut -d' ' -f1)
  echo "committed $want"
  echo "built     $got"
  [ "$want" = "$got" ]
  grep -q "\"$got\"" "$pin"
else
  mkdir -p "$here/../dcap"
  cp "$built" "$here/../dcap/dcap.wasm"
  printf '%s\n' \
    '// Written by dcap-wasm/build.sh: the sha256 of dcap/dcap.wasm, which loadDcap requires.' \
    "export const DCAP_WASM_SHA256 = \"$got\";" > "$pin"
  echo "$got  dcap/dcap.wasm"
fi
