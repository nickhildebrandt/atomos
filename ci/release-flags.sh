# SPDX-License-Identifier: Apache-2.0
#
# How the programs a release ships are built: the effect stage builds them so
# (ci/run-all.sh), and the release step asks cargo for them again the same
# way, which must find nothing to build -- so both take the flags from here.
#
#   . ci/release-flags.sh; release_build_config <checkout>
#
# prints one cargo argument a line. What it adds to .cargo/config.toml's
# flags (cargo joins the two lists): the paths of the machine that built them
# written as neutral ones, so that no program carries the checkout's place,
# cargo's or rustup's home, or the name of the account in them -- what
# rustc would otherwise write into every panic's location and debug path.
# Stable cargo has no trim-paths yet; this is what it would do.
#
# The standard library's own sources are written as the Rust project's
# build names them, /rustc/<the compiler's commit>: where the toolchain's
# rust-src component is installed (rust-toolchain.toml installs it), rustc
# names the copy in it instead for the code of the library a program
# inlines, and the programs were other bytes with the component than
# without it (found by ci/package-check.sh's second compile, 2026-12-13).
# rustc takes the last prefix that matches, so this one comes after the
# toolchain's home, which holds it.
release_build_config() {
    local checkout="$1"
    local cargo_home="${CARGO_HOME:-$HOME/.cargo}" rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
    local sysroot commit
    sysroot="$(cd "$checkout" && rustc --print sysroot)"
    commit="$(cd "$checkout" && rustc -vV | sed -n 's/^commit-hash: //p')"
    printf -- '--config\n'
    printf 'target.x86_64-unknown-linux-gnu.rustflags=["--remap-path-prefix=%s=/atomos", "--remap-path-prefix=%s=/cargo", "--remap-path-prefix=%s=/rustup", "--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s"]\n' \
        "$checkout" "$cargo_home" "$rustup_home" "$sysroot" "$commit"
}
