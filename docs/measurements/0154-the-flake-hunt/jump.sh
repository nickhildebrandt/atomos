#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# jump.sh: on the VM, in /srv/work/hunt-dev/g: instrument the root jump and the narrowest picture,
# build the Text Editor's window test, run it 6 at once on 4 processors N times.
set -uo pipefail
cd /srv/work/hunt-dev/g || exit 2
python3 - <<'PY'
import re
p='crates/atomos-text-editor/src/source_view/imp.rs'
s=open(p).read()
s=s.replace("""                    view.imp().root_source.replace(None);
                    view.jump_to_insert();""","""                    view.imp().root_source.replace(None);
                    let before = view.vadjustment().map(|a| a.value());
                    view.jump_to_insert();
                    eprintln!("HUNT root jump: visible {:?} value {:?} -> {:?}", view.visible_rect(), before, view.vadjustment().map(|a| a.value()));""")
open(p,'w').write(s)
p='crates/atomos-text-editor/tests/window/interaction.rs'
s=open(p).read()
s=s.replace("""    settled();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))""","""    settled();
    if std::env::var_os("HUNT_LATE").is_some() { page(window).view().jump_to_insert(); settled(); }
    eprintln!("HUNT narrowest: value {:?}", page(window).view().vadjustment().map(|a| a.value()));
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let _ = drawn.save_to_png(format!("/srv/work/hunt-dev/jump/drawn-{}.png", std::process::id()));
    picture::compare(&drawn, &golden(topic, "narrowest.png"))""")
open(p,'w').write(s)
PY
grep -c HUNT crates/atomos-text-editor/src/source_view/imp.rs crates/atomos-text-editor/tests/window/interaction.rs
. "$HOME/.cargo/env"
CARGO_BUILD_JOBS=32 nice -n 19 timeout 1500 cargo test -p atomos-text-editor --test window --no-run 2>&1 | tail -2
