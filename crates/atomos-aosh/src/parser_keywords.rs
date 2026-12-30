// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parser_keywords.rs`; its table written by
//! functions in place of macros, and its tests added.
//!
//! The language's reserved words, and which of them take a command as their arguments. A module
//! of its own because the tokenizer, the parser and the builtins all ask it.

use crate::prelude::*;

struct ReservedWord {
    text: &'static wstr,
    is_reserved: bool,
    is_super_command: bool,
}

/// A reserved word that takes no command as its arguments.
const fn reserved(text: &'static wstr) -> ReservedWord {
    ReservedWord {
        text,
        is_reserved: true,
        is_super_command: false,
    }
}

/// A reserved word whose arguments are another command.
const fn subcommand(text: &'static wstr) -> ReservedWord {
    ReservedWord {
        text,
        is_reserved: true,
        is_super_command: true,
    }
}

/// A word, not reserved, whose arguments are another command.
const fn subcommand_not_reserved(text: &'static wstr) -> ReservedWord {
    ReservedWord {
        text,
        is_reserved: false,
        is_super_command: true,
    }
}

// Don't forget to add any new reserved keywords to the documentation
const RESERVED_WORDS: &[ReservedWord] = &[
    subcommand_not_reserved(L!("!")),
    reserved(L!("[")),
    reserved(L!("_")),
    subcommand(L!("and")),
    reserved(L!("argparse")),
    subcommand(L!("begin")),
    reserved(L!("break")),
    subcommand(L!("builtin")),
    reserved(L!("case")),
    subcommand(L!("command")),
    reserved(L!("continue")),
    subcommand(L!("else")),
    reserved(L!("end")),
    reserved(L!("eval")),
    subcommand(L!("exec")),
    reserved(L!("for")),
    reserved(L!("function")),
    subcommand(L!("if")),
    subcommand(L!("not")),
    subcommand(L!("or")),
    reserved(L!("read")),
    reserved(L!("return")),
    reserved(L!("set")),
    reserved(L!("status")),
    reserved(L!("string")),
    reserved(L!("switch")),
    reserved(L!("test")),
    subcommand(L!("time")),
    subcommand(L!("while")),
];

fn reserved_word(cmd: &wstr) -> Option<&'static ReservedWord> {
    RESERVED_WORDS
        .iter()
        .find(|reserved_word| reserved_word.text == cmd)
}

/// Tests if the specified command's parameters should be interpreted as another command.
pub fn parser_keywords_is_subcommand(cmd: &impl AsRef<wstr>) -> bool {
    reserved_word(cmd.as_ref()).is_some_and(|reserved_word| reserved_word.is_super_command)
}

/// Tests if the specified command is a reserved word, i.e. if it is the name of one of the builtin
/// functions that change the block or command scope, like 'for', 'end' or 'command' or 'exec'.
/// These functions may not be overloaded, so their names are reserved.
#[must_use]
pub fn parser_keywords_is_reserved(word: &wstr) -> bool {
    reserved_word(word).is_some_and(|reserved_word| reserved_word.is_reserved)
}

#[cfg(test)]
mod tests {
    mod words {
        use crate::parser_keywords::{
            RESERVED_WORDS, ReservedWord, parser_keywords_is_reserved,
            parser_keywords_is_subcommand, reserved, subcommand, subcommand_not_reserved,
        };
        use crate::prelude::*;

        /// The reserved words of `doc_src/cmds/function.rst` ("Current reserved words are
        /// ..."), in its order.
        const DOCUMENTED_RESERVED: [&wstr; 28] = [
            L!("["),
            L!("_"),
            L!("and"),
            L!("argparse"),
            L!("begin"),
            L!("break"),
            L!("builtin"),
            L!("case"),
            L!("command"),
            L!("continue"),
            L!("else"),
            L!("end"),
            L!("eval"),
            L!("exec"),
            L!("for"),
            L!("function"),
            L!("if"),
            L!("not"),
            L!("or"),
            L!("read"),
            L!("return"),
            L!("set"),
            L!("status"),
            L!("string"),
            L!("switch"),
            L!("test"),
            L!("time"),
            L!("while"),
        ];

        /// The words whose arguments are another command, as each one's page in
        /// `doc_src/cmds/` writes its synopsis with a command after it (`!` is `not`'s other
        /// spelling, `doc_src/cmds/not.rst`).
        const DOCUMENTED_SUBCOMMANDS: [&wstr; 12] = [
            L!("!"),
            L!("and"),
            L!("begin"),
            L!("builtin"),
            L!("command"),
            L!("else"),
            L!("exec"),
            L!("if"),
            L!("not"),
            L!("or"),
            L!("time"),
            L!("while"),
        ];

        /// A row's text and its two properties, to compare rows by.
        fn row(word: &ReservedWord) -> (String, bool, bool) {
            (
                word.text.to_string(),
                word.is_reserved,
                word.is_super_command,
            )
        }

        /// Verifies: REQ-SHELL-6. Technique: exhaustive. Oracle: specification.
        ///
        /// The table, rebuilt from the documentation's two lists with the constructor of each
        /// word's kind, holds the same rows as the table the keywords are looked up in.
        #[test]
        fn the_keyword_table_is_the_documented_one() {
            let mut documented: Vec<ReservedWord> = DOCUMENTED_RESERVED
                .iter()
                .map(|&text| {
                    if DOCUMENTED_SUBCOMMANDS.contains(&text) {
                        subcommand(text)
                    } else {
                        reserved(text)
                    }
                })
                .collect();
            documented.extend(
                DOCUMENTED_SUBCOMMANDS
                    .iter()
                    .filter(|text| !DOCUMENTED_RESERVED.contains(text))
                    .map(|&text| subcommand_not_reserved(text)),
            );
            let mut expected: Vec<_> = documented.iter().map(row).collect();
            let mut table: Vec<_> = RESERVED_WORDS.iter().map(row).collect();
            expected.sort();
            table.sort();
            assert_eq!(table, expected);
        }

        /// Verifies: REQ-SHELL-6. Technique: exhaustive. Oracle: specification.
        ///
        /// Each documented reserved word is reserved and `!`, which is no reserved word, is
        /// not; each documented word that takes a command is a subcommand and every other
        /// reserved word is not.
        #[test]
        fn each_documented_word_is_looked_up_as_its_kind() {
            for word in DOCUMENTED_RESERVED {
                assert!(parser_keywords_is_reserved(word), "{word}");
                let takes_command = DOCUMENTED_SUBCOMMANDS.contains(&word);
                assert_eq!(
                    parser_keywords_is_subcommand(&word),
                    takes_command,
                    "{word}"
                );
            }
            assert!(!parser_keywords_is_reserved(L!("!")));
            assert!(parser_keywords_is_subcommand(&L!("!")));
        }

        /// Verifies: REQ-SHELL-6. Technique: partition. Oracle: specification.
        ///
        /// A word that is no keyword -- an ordinary command, a keyword in other case or
        /// quoted, and the empty word -- is neither reserved nor a subcommand, since keywords
        /// are matched exactly (`doc_src/cmds/function.rst`).
        #[test]
        fn a_word_that_is_no_keyword_is_neither_kind() {
            for word in [
                L!("echo"),
                L!("End"),
                L!("IF"),
                L!("'if'"),
                L!(""),
                L!("functions"),
                L!("begin2"),
            ] {
                assert!(!parser_keywords_is_reserved(word), "{word}");
                assert!(!parser_keywords_is_subcommand(&word), "{word}");
            }
        }
    }
}
