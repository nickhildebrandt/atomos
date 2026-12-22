#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Generates src/raw/ffi.rs from bindings.list and bindings.h, as its header
# says: bindgen 0.73.2 (`bindgen` on the PATH, ci/tools.tsv's row, which
# `cargo install --locked bindgen-cli --version 0.73.2` installs) over
# Debian 13's libssl-dev, whose version the header names, with clang 19's
# libclang, c-index-test and clang, then ffi.py beside this script, the
# repository's ordering of derives and rustfmt. The same inputs give the
# same file byte for byte; at the end the symbols the file declares are
# held to bindings.list, and a difference fails the run.
#
# With one argument, the file is written there instead: the deps stage
# writes it to a scratch path and compares it with src/raw/ffi.rs byte for
# byte (the job deps/binding, atomos-ci's binding), so that a file edited by
# hand, or one older than the inputs or the OpenSSL installed, fails it.
set -eu
crate="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-$crate/src/raw/ffi.rs}"
case "$out" in
/*) ;;
*) out="$PWD/$out" ;;
esac
cd "$crate"
LLVM=/usr/lib/llvm-19
case "$(bindgen --version)" in
"bindgen 0.73.2") ;;
*) echo "generate.sh: bindgen 0.73.2 is needed, found: $(bindgen --version)" >&2; exit 1 ;;
esac
openssl="$(dpkg-query -W -f '${Version}' libssl-dev)"
work="$(mktemp -d)"
trap 'rm -r "$work"' EXIT
LIBCLANG_PATH="$LLVM/lib" bindgen bindings.h \
  --rust-edition 2024 --rust-target 1.85 \
  --allowlist-item "^($(grep -v '^#' bindings.list | paste -sd'|'))\$" \
  --opaque-type conf_method_st --opaque-type v3_ext_ctx \
  --merge-extern-blocks --no-doc-comments --sort-semantically \
  --default-macro-constant-type signed --disable-header-comment \
  -o "$work/body.rs"
"$LLVM/bin/c-index-test" -index-file bindings.h > "$work/index.txt" 2>/dev/null
"$LLVM/bin/clang" -E -dD bindings.h > "$work/defines.txt"
sed "s|@LIBSSL_DEV@|$openssl|" generate/header.txt > "$work/header.txt"
python3 -I generate/ffi.py "$work/body.rs" "$work/index.txt" "$work/defines.txt" \
  "$work/header.txt" generate/safety.txt "$out"
rustfmt --edition 2024 "$out"
grep -oE 'pub (type|struct|union|const|fn|static|enum) (mut )?[A-Za-z_][A-Za-z0-9_]*' "$out" \
  | awk '{print $NF}' | LC_ALL=C sort -u > "$work/declared.txt"
grep -v '^#' bindings.list | diff - "$work/declared.txt"
