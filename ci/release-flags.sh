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
release_build_config() {
    local checkout="$1"
    local cargo_home="${CARGO_HOME:-$HOME/.cargo}" rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
    printf -- '--config\n'
    printf 'target.x86_64-unknown-linux-gnu.rustflags=["--remap-path-prefix=%s=/atomos", "--remap-path-prefix=%s=/cargo", "--remap-path-prefix=%s=/rustup"]\n' \
        "$checkout" "$cargo_home" "$rustup_home"
}
