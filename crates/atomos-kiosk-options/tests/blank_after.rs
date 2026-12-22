// SPDX-License-Identifier: Apache-2.0

//! The longest a kiosk's screen stays lit: the one bound the configuration's
//! `blank_after` and the compositor's `--blank-after` are held to.

use atomos_kiosk_options::LONGEST_BLANK_AFTER_S;

#[test]
fn the_longest_a_screen_stays_lit_before_it_blanks_is_a_day() {
    assert_eq!(LONGEST_BLANK_AFTER_S, 24 * 60 * 60);
}
