// SPDX-License-Identifier: GPL-3.0-or-later

//! A line for the journal, as every atomos program inside an image says one
//! (§5d rule 27): through atomos-journal's journal of the process, which
//! speaks journald's native protocol where the compositor's standard error
//! is journald's (decision 0256). The compositor's one place that writes
//! them.
//!
//! A key the compositor reads is never a field of an entry (decision 0352):
//! xkbcommon's `Keysym` implements no field trait, so the lines that would
//! say one do not compile --
//!
//! ```compile_fail
//! use atomos_journal::entry::FieldName;
//! use atomos_journal::field::Field;
//! let key = xkbcommon::xkb::Keysym::from(xkbcommon::xkb::keysyms::KEY_a);
//! let _ = Field::new(FieldName::new("ATOMOS_KEY"), &key);
//! ```
//!
//! -- where the same lines with a technical text in its place compile (the
//! test `a_key_is_no_field_and_its_twin_of_technical_text_is`). A key's
//! number as the kernel counts it is a `u32`, which is a field: the
//! residual risk, held by review.

use atomos_journal::Priority;

/// Says `text` to the journal at `priority`, through the process's journal
/// (decision 0256), from the line that calls it: each of its lines a line
/// of the journal's where it is written as text.
#[track_caller]
pub fn say(priority: Priority, text: &str) {
    atomos_journal::say(priority, text);
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::say;

    #[test]
    fn a_line_is_said_through_the_process_s_journal() {
        // What the journal makes of it is atomos-journal's to prove; here,
        // it is said on the test's standard error, which the runner keeps,
        // and nothing fails.
        say(Priority::Info, "the compositor serves");
    }

    #[test]
    fn a_key_is_no_field_and_its_twin_of_technical_text_is() {
        // The compiling twin of the module's `compile_fail` example: the
        // key made, and a text stated technical in its place, so that the
        // example is refused for the key's type alone (stable rustdoc checks
        // no error's code).
        use atomos_journal::entry::FieldName;
        use atomos_journal::field::{Class, Field, Technical};
        let key = xkbcommon::xkb::Keysym::from(xkbcommon::xkb::keysyms::KEY_a);
        let field = Field::new(FieldName::new("ATOMOS_KEY"), &Technical("a"));
        assert_eq!(field.class(), Class::Technical);
        assert_eq!(key.raw(), xkbcommon::xkb::keysyms::KEY_a);
    }
}
