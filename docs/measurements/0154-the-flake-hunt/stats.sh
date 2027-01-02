#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# stats.sh: in tree h, the standalone test prints the bus's statistics of the child as it polls.
set -uo pipefail
cd /srv/work/hunt-dev/h || exit 2
python3 - <<'PY'
p="crates/atomos-text-editor/tests/window/shell.rs"
s=open(p).read()
old="""        if name.borrow().is_none() {
            name.replace(name_of(child.id()));
        }
        name.borrow().as_deref().is_some_and(shows_a_window)"""
assert old in s
s=s.replace(old,"""        if name.borrow().is_none() {
            name.replace(name_of(child.id()));
        }
        if let Some(n) = name.borrow().as_deref() {
            let stats = bus().call_sync(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", "org.freedesktop.DBus.Debug.Stats", "GetConnectionStats", Some(&(n,).to_variant()), None, gio::DBusCallFlags::NONE, 5000, gio::Cancellable::NONE);
            eprintln!("HUNT stats {:?}", stats.map(|v| v.print(false).to_string()));
        }
        name.borrow().as_deref().is_some_and(shows_a_window)""")
open(p,"w").write(s)
PY
. "$HOME/.cargo/env" && CARGO_BUILD_JOBS=24 nice -n 19 timeout 500 cargo test -p atomos-text-editor --test window --no-run 2>&1 | grep -E "^error|warning: unused|Executable" | head
b=$(ls -t target/debug/build/atomos-text-editor/*/out/window-* | grep -v '\.d$' | head -1)
cd crates/atomos-text-editor
CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-text-editor timeout 300 ../../$b --exact a_standalone_process_keeps_no_session 2>&1 | grep -a "HUNT stats\|result" | cut -c1-600 | head -8
