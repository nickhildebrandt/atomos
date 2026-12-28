// SPDX-License-Identifier: Apache-2.0

//! `messages!`: a program's messages, each declared once as an entry of the
//! one catalogue.

/// Declares a program's messages, each once: its `static`, an
/// [`atomos_catalogue::Entry`] a running program logs -- its identifier, its
/// `MESSAGE_ID`, its [`Kind`](atomos_catalogue::Kind) (information for a
/// message that is no finding, operational for what the machine met), its
/// [`Category`](atomos_catalogue::Category) (what it is about: the machine's
/// security, its reliability, its hardware's fitness, a test of it, or the
/// program's own run), its title, what it means and what to do -- and its
/// place in the program's [`MESSAGES`](super::journal::MESSAGES), which the
/// catalogue and the page are written from, so that no message is said that
/// the catalogue does not explain. What every message shares it is given
/// here: it is known only by the run that says it, raised once for each time
/// it is said and never acknowledged or weighed. A check of a running
/// machine the program says (`atomos_catalogue::runtime`) is listed after
/// them, `=> checks: [..];` -- led by `=>`, which no message begins with --,
/// declared where it is and said with its check's text.
macro_rules! messages {
    ($($(#[$documentation:meta])* $name:ident = {
        id: $id:literal,
        message_id: $message_id:literal,
        kind: $kind:ident,
        category: $category:ident,
        title: $title:expr,
        explanation: $explanation:expr,
        remedy: $remedy:expr,
        finding: $finding:expr $(,)?
    };)* $(=> checks: [$($check:path),* $(,)?];)?) => {
        $($(#[$documentation])* pub static $name: atomos_catalogue::Entry = atomos_catalogue::Entry {
            id: $id,
            category: atomos_catalogue::Category::$category,
            kind: atomos_catalogue::Kind::$kind,
            known: atomos_catalogue::Known::Operation,
            subject: None,
            title: $title,
            impact: None,
            explanation: atomos_catalogue::Explanation::Logged(&atomos_catalogue::journal::Logged {
                explanation: $explanation,
                remedy: $remedy,
                finding: $finding,
            }),
            message_id: Some(atomos_catalogue::journal::MessageId::new($message_id)),
        };)*

        /// Every message of the program, in the order they are declared.
        pub static MESSAGES: &[&atomos_catalogue::Entry] = &[$(&$name,)* $($(&$check,)*)?];
    };
}

pub(crate) use messages;
