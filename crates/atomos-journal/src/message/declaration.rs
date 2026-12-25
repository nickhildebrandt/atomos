// SPDX-License-Identifier: Apache-2.0

//! `messages!`: a program's messages of the catalogue, each declared once.

/// Declares a program's messages, each once: its `static`, and its place in
/// the program's [`MESSAGES`](super::journal::MESSAGES), which the catalogue and
/// the page are written from -- so that no message is said that the
/// catalogue does not explain.
macro_rules! messages {
    ($($(#[$documentation:meta])* $name:ident = $message:expr;)*) => {
        $($(#[$documentation])* pub static $name: $crate::message::Message = $message;)*

        /// Every message of the program, in the order they are declared.
        pub static MESSAGES: &[&$crate::message::Message] = &[$(&$name),*];
    };
}

pub(crate) use messages;
