// SPDX-License-Identifier: Apache-2.0

//! The actions a field's client offers the compositor (decision 0222 as
//! amended), checked before they are taken: `zwp_text_input_v3`'s
//! `set_available_actions` at version 2. Whatever the array, the check ends
//! in a list taken or refused -- never in a panic -- and a list taken holds
//! to the protocol: the whole array, each action one version 2 names, none
//! `none`, none twice. What an input method sent the compositor, and the
//! surrounding text only an input method read, left with it on 2026-12-28
//! (D-20261227-2016).
//!
//! The input is read whole as the actions' array.
//!
//! Checksums: none.

use atomos_wayland::text_input::available_actions;
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::Action;

/// One run: the check, and what it took held to the protocol.
fn exercise(data: &[u8]) {
    // Submit is the one action version 2 offers: a list taken is none, or
    // it alone, and the whole array.
    if let Ok(actions) = available_actions(data) {
        assert!(
            (actions.is_empty() && data.is_empty())
                || (actions == [Action::Submit] && data == 1_u32.to_ne_bytes())
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
