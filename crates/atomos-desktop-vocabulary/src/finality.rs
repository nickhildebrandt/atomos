// SPDX-License-Identifier: Apache-2.0

//! The one sentence a confirmation of a final act says (R23.6, R23.8): an
//! act that cannot be undone asks first, and its question says so in these
//! words, after its own sentence of what goes ("“notes.txt” will be deleted
//! permanently."), in every app alike -- never "can not be restored",
//! "will be permanently lost" or "This action cannot be undone" without its
//! full stop, the three ways the desktop said it before.

use atomos_gettext::Message;

/// The sentence of a final act's question.
pub const CANNOT_BE_UNDONE: Message = Message::new("This cannot be undone.");

#[cfg(test)]
mod tests {
    use super::CANNOT_BE_UNDONE;

    #[test]
    fn the_sentence_is_one_sentence() {
        assert_eq!(CANNOT_BE_UNDONE.identifier, "This cannot be undone.");
        assert_eq!(CANNOT_BE_UNDONE.context, None);
    }
}
