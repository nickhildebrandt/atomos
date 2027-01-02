#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Strand A's temporary diagnosis of the GTK menu test's drag (never staged):
# argument 1 the worktree, argument 2 "on" or "off".
import sys
root, mode = sys.argv[1], sys.argv[2]
p = root + '/crates/atomos-compositor/src/desktop/pointer.rs'
s = open(p).read()
mark = '        eprintln!("DIAG start_move granted={} held={}", self.grants(toplevel, serial), !self.pointer.buttons.is_empty());\n'
anchor = '    pub(super) fn start_move(&mut self, toplevel: &WlSurface, serial: Serial) {\n'
if mode == 'on':
    assert anchor in s and mark not in s
    s = s.replace(anchor, anchor + mark, 1)
else:
    s = s.replace(mark, '', 1)
open(p, 'w').write(s)
p = root + '/crates/atomos-compositor/tests/gtk.rs'
s = open(p).read()
mark2 = '        eprintln!("DIAG drag released");\n'
anchor2 = '''        self.button(false);
        self.corner().0 - before.0'''
mark3 = '            eprintln!("DIAG step {step} corner {:?}", self.corner());\n'
anchor3 = '        for step in 1..=10_u8 {\n'
if mode == 'on':
    assert anchor2 in s and mark2 not in s and anchor3 in s
    s = s.replace(anchor2, anchor2.replace('        self.button(false);\n', '        self.button(false);\n' + mark2), 1)
    s = s.replace(anchor3, anchor3 + mark3, 1)
else:
    s = s.replace(mark2, '', 1)
    s = s.replace(mark3, '', 1)
open(p, 'w').write(s)
