#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -uo pipefail
cd /srv/work/hunt-dev/h || exit 2
python3 - <<'PY'
p="crates/atomos-text-editor/tests/window.rs"
s=open(p).read()
old="""    if drawn.is_err() { for w in windows().list() {"""
assert old in s
s=s.replace(old,"""    if drawn.is_err() {
        let view = page(&window).view();
        eprintln!("HUNT empty: margin {} visible {:?} needs layout {}", view.bottom_margin(), view.visible_rect(), window.should_layout());
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        eprintln!("HUNT after a frame: drawn {} margin {}", picture::rendered(&window).is_ok(), view.bottom_margin());
    }
    if drawn.is_err() { for w in windows().list() {""")
open(p,"w").write(s)
PY
. "$HOME/.cargo/env" && CARGO_BUILD_JOBS=24 nice -n 19 timeout 500 cargo test -p atomos-text-editor --test window --no-run 2>&1 | grep -E "^error|Executable" -A7 | head -20
