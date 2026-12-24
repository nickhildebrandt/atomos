// SPDX-License-Identifier: Apache-2.0

//! The arrangement of layer surfaces on an output (§7: every parser
//! boundary; decision 0112): each surface's layer, anchors, size, margins,
//! exclusive zone and exclusive edge are what its client committed, any
//! `u32` and `i32` the protocol carries. Whatever they are,
//! `atomos_wayland::layer_shell::arrange` places each surface or gives it no
//! place -- never a panic or an overflow --, every place has no negative
//! size, the work area left for windows lies inside the output, and one
//! surface more never leaves it wider or taller.
//!
//! The input's layout and the oracle are `atomos_wayland::harness::
//! arrangements`'s, where the crashes found replay as unit tests.

use atomos_wayland::harness::arrangements::{check, read};

/// One run.
fn exercise(data: &[u8]) {
    let (output, surfaces) = read(data);
    check(output, &surfaces);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
