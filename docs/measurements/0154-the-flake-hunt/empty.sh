#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# empty.sh: in tree h, the German test says the window's state before it is drawn; loops.
set -uo pipefail
cd /srv/work/hunt-dev/h || exit 2
python3 - <<'PY'
p="crates/atomos-text-editor/tests/window.rs"
s=open(p).read()
old="""    application::translate_from(compiled.path());
    let window = window();
    let drawn = picture::rendered(&window);"""
assert old in s
s=s.replace(old,"""    application::translate_from(compiled.path());
    let window = window();
    eprintln!("HUNT german: mapped {} visible {} size {}x{} default {:?} windows {} same {} content {:?}", window.is_mapped(), window.is_visible(), window.width(), window.height(), window.default_size(), windows().list().len(), windows().list().last() == Some(&window), window.content().map(|c| (c.type_().name().to_string(), c.width(), c.height(), c.is_mapped())));
    let drawn = picture::rendered(&window);
    if drawn.is_err() { for w in windows().list() { eprintln!("HUNT list: {:?} mapped {} {}x{}", w, w.is_mapped(), w.width(), w.height()); } }""")
open(p,"w").write(s)
PY
. "$HOME/.cargo/env" && CARGO_BUILD_JOBS=24 nice -n 19 timeout 500 cargo test -p atomos-text-editor --test window --no-run 2>&1 | grep -E "^error|Executable" -A5 | head
