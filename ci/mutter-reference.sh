#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The compositor's shadow references taken from GNOME's compositor: the
# scene of atomos-compositor's test
# `a_window_s_and_a_popover_s_shadows_are_drawn_as_mutter_draws_them` -- a
# window GTK decorates, with its shadow, and a popover open below it, over
# a dark and a light backdrop -- drawn by Mutter, and written as the
# references the test holds this compositor's pictures to, under
# crates/atomos-compositor/tests/golden/shadows/.
#
#   ci/mutter-reference.sh
#
# Mutter runs nested, as a Wayland compositor in an X window on Xvfb, which
# keeps its screen in a file (-fbdir) the test reads back: no screenshot
# program, no shell and no session bus. The screen is the scene's, 640x480.
#
# Development tooling, run by hand, never by a gate: the references are
# committed, and the gates compare against them on machines that have no
# Mutter. It needs Debian's xvfb and mutter packages, which host setup does
# not install -- a GNOME compositor has no place on a machine that runs the
# gates -- so it runs on a machine of one's own that has them. The
# references are Mutter 48.7's, Debian 13's: another Mutter is refused, so
# that a rerun never re-blesses them with another compositor's pixels. Look
# at every picture it writes.
#
# Exit 0: written; 2: a program missing, or another Mutter; otherwise what
# failed is said above.
set -euo pipefail

# The Mutter the references are of (held to the test's own by its test).
readonly MUTTER_VERSION=48.7

cd "$(dirname "$0")/.."
for program in Xvfb mutter cargo; do
    command -v "$program" >/dev/null || {
        echo "mutter-reference: $program is not installed" >&2
        exit 2
    }
done
installed="$(mutter --version | head -n 1)"
[ "$installed" = "mutter $MUTTER_VERSION" ] || {
    echo "mutter-reference: the references are Mutter $MUTTER_VERSION's, and this machine's says \"$installed\"" >&2
    exit 2
}

scratch="$(mktemp -d)"
xvfb=""
mutter=""
finish() {
    [ -n "$mutter" ] && kill "$mutter" 2>/dev/null && wait "$mutter" 2>/dev/null
    [ -n "$xvfb" ] && kill "$xvfb" 2>/dev/null && wait "$xvfb" 2>/dev/null
    rm -rf -- "$scratch"
}
trap finish EXIT

mkdir -m 0700 "$scratch/run" "$scratch/fb"
# A display number of this process's own, away from the usual ones.
display=":$((100 + $$ % 800))"
Xvfb "$display" -screen 0 640x480x24 -fbdir "$scratch/fb" -nolisten tcp \
    >"$scratch/xvfb.log" 2>&1 &
xvfb=$!
for _ in $(seq 50); do
    [ -f "$scratch/fb/Xvfb_screen0" ] && break
    sleep 0.1
done

XDG_RUNTIME_DIR="$scratch/run" DISPLAY="$display" \
    MUTTER_DEBUG_DUMMY_MODE_SPECS=640x480 \
    mutter --wayland --nested --no-x11 --wayland-display=atomos-reference \
    >"$scratch/mutter.log" 2>&1 &
mutter=$!
for _ in $(seq 100); do
    [ -S "$scratch/run/atomos-reference" ] && break
    sleep 0.1
done
[ -S "$scratch/run/atomos-reference" ] || {
    echo "mutter-reference: Mutter did not start:" >&2
    cat "$scratch/mutter.log" >&2
    exit 1
}

ATOMOS_BLESS=1 \
    ATOMOS_SHADOW_REFERENCE="$scratch/fb/Xvfb_screen0" \
    WAYLAND_DISPLAY="$scratch/run/atomos-reference" \
    cargo test -p atomos-compositor --all-features --test gtk -- --exact \
    a_window_s_and_a_popover_s_shadows_are_drawn_as_mutter_draws_them --nocapture
