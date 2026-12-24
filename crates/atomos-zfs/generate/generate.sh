#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Generates src/raw/ffi.rs from bindings.list and bindings.h, as its header
# says, in decision 0261's form: bindgen 0.73.2 (`bindgen` on the PATH)
# over the headers of the pinned OpenZFS in the project's sysroot
# ($ATOMOS_SYSROOT, which `cargo xtask setup` lays: usr/include/libzfs and
# usr/include/libspl), with clang 19's libclang, then the fixed changes
# below and rustfmt. The same inputs give the same file byte for byte; at
# the end every item of bindings.list is held to be declared in the file,
# and a missing one fails the run. Every function the file declares is one
# of the list's as well, as bindgen's allowlist makes it -- which the
# crate's test `the_binding_declares_the_list_and_nothing_else` holds in
# every gate, where no bindgen runs.
#
# `generate.sh --check` writes the file to a scratch path and compares it
# with src/raw/ffi.rs byte for byte: a difference -- a hand's edit, or
# headers that are not the pinned release's -- fails it.
set -eu
crate="$(cd "$(dirname "$0")/.." && pwd)"
cd "$crate"
sysroot="${ATOMOS_SYSROOT:-$crate/../../target/sysroot}"
case "$(bindgen --version)" in
"bindgen 0.73.2") ;;
*) echo "generate.sh: bindgen 0.73.2 is needed, found: $(bindgen --version)" >&2; exit 1 ;;
esac
work="$(mktemp -d)"
trap 'rm -r "$work"' EXIT
items="$(grep -v '^#' bindings.list | paste -sd'|')"
LIBCLANG_PATH=/usr/lib/llvm-19/lib bindgen bindings.h \
  --rust-edition 2024 --rust-target 1.85 \
  --allowlist-item "^($items)\$" \
  --merge-extern-blocks --sort-semantically --disable-header-comment \
  --default-enum-style consts --no-prepend-enum-name \
  -o "$work/body.rs" -- \
  -I"$sysroot/usr/include/libzfs" -I"$sysroot/usr/include/libspl" -D_GNU_SOURCE
awk -f generate/ffi.awk "$work/body.rs" > "$work/changed.rs"
cat generate/header.txt "$work/changed.rs" > "$work/ffi.rs"
rustfmt --edition 2024 "$work/ffi.rs"
for item in $(grep -v '^#' bindings.list); do
  grep -Eq "(fn|type|struct|union|const|static|static mut) $item\b|as $item;" "$work/ffi.rs" ||
    { echo "generate.sh: $item of bindings.list is not declared" >&2; exit 1; }
done
case "${1:-}" in
--check)
  cmp -s "$work/ffi.rs" src/raw/ffi.rs ||
    { echo "generate.sh: src/raw/ffi.rs is not what the pinned headers generate" >&2; exit 1; } ;;
"") cp "$work/ffi.rs" src/raw/ffi.rs ;;
*) echo "generate.sh: the one argument is --check" >&2; exit 2 ;;
esac
