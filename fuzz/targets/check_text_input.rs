// SPDX-License-Identifier: Apache-2.0

//! The text and the arrays a field's client and an input method send the
//! compositor (decision 0222), checked before they are kept or passed on: a
//! client's surrounding text with its cursor and anchor
//! (`zwp_text_input_v3.set_surrounding_text`), the actions its field offers
//! (`zwp_text_input_v3.set_available_actions`, version 2), and an input
//! method's preedit with its cursor
//! (`zwp_input_method_v2.set_preedit_string`). Whatever they are, the
//! checks end in what is kept or refused -- never in a panic -- and what is
//! kept holds to the protocol: surrounding text within its 4000 bytes with
//! both offsets at characters' boundaries inside it, a preedit within its
//! bound with a cursor at boundaries inside it or not shown, and actions
//! that are the whole array, each one version 2 names, none `none`, none
//! twice.
//!
//! The input is read whole as the actions' array; then as two
//! little-endian `i32`s, the offsets, then the text, its invalid UTF-8
//! replaced as the wire's string would have been refused; an input that is
//! shorter reads zeros for the offsets. A text holding a NUL is none the
//! wire delivers, and is not checked.
//!
//! Checksums: none.

use atomos_wayland::quota::{INPUT_METHOD_TEXT_BYTES, SURROUNDING_TEXT_BYTES};
use atomos_wayland::text_input::{Preedit, Surrounding, available_actions};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::Action;

/// The bytes the offsets are read from.
const OFFSETS: usize = 8;

/// One run: the three checks, and what each kept held to the protocol.
fn exercise(data: &[u8]) {
    // Submit is the one action version 2 offers: a list taken is none, or
    // it alone, and the whole array.
    if let Ok(actions) = available_actions(data) {
        assert!(
            (actions.is_empty() && data.is_empty())
                || (actions == [Action::Submit] && data == 1_u32.to_ne_bytes())
        );
    }
    let mut offsets = [0; OFFSETS];
    let taken = data.len().min(OFFSETS);
    offsets[..taken].copy_from_slice(&data[..taken]);
    let first = i32::from_le_bytes([offsets[0], offsets[1], offsets[2], offsets[3]]);
    let second = i32::from_le_bytes([offsets[4], offsets[5], offsets[6], offsets[7]]);
    let text = String::from_utf8_lossy(&data[taken..]).into_owned();
    let Ok(told) = WireString::new(&text) else {
        return;
    };
    let inside = |at: i32| usize::try_from(at).is_ok_and(|at| text.is_char_boundary(at));
    match Surrounding::checked(told.clone(), first, second) {
        Some(kept) => {
            assert_eq!(kept.text(), text);
            assert!(kept.text().len() <= SURROUNDING_TEXT_BYTES);
            assert!(inside(first) && inside(second));
            assert_eq!(
                (i64::from(kept.cursor()), i64::from(kept.anchor())),
                (i64::from(first), i64::from(second))
            );
        }
        None => assert!(text.len() > SURROUNDING_TEXT_BYTES || !(inside(first) && inside(second))),
    }
    let preedit = Preedit::checked(told, first, second);
    assert!(preedit.text().len() <= INPUT_METHOD_TEXT_BYTES);
    assert!(text.starts_with(preedit.text()));
    let shown = |at: i32| usize::try_from(at).is_ok_and(|at| preedit.text().is_char_boundary(at));
    if (preedit.cursor_begin(), preedit.cursor_end()) == (-1, -1) {
        assert!(!(shown(first) && shown(second)));
    } else {
        assert_eq!(
            (preedit.cursor_begin(), preedit.cursor_end()),
            (first, second)
        );
        assert!(shown(first) && shown(second));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
