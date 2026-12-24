// SPDX-License-Identifier: GPL-3.0-or-later

//! What may be handed to Giac (decision 0204, GI-2, GI-5 and GI-6): any text
//! is an input of exactly its bytes or refused with where and why, and no
//! text that names one of `caseval`'s own commands, a word beyond the list,
//! leaves a bracket unmatched or holds an `=` outside the arguments of
//! solve and series is ever an input.

use atomos_giac::{DEEPEST_INPUT, EQUATION_WORDS, Input, LONGEST_INPUT, Refusal, WORDS};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_text_is_an_input_of_its_bytes_or_refused_with_why(text in any::<String>()) {
        match Input::new(&text) {
            Ok(input) => prop_assert_eq!(input.text(), text.as_str()),
            Err(Refusal::ZeroByte { position }) => {
                prop_assert_eq!(text.find('\0'), Some(position));
            }
            Err(Refusal::Character { position, character }) => {
                prop_assert!(text[position..].starts_with(character), "{text:?}");
            }
            Err(Refusal::Name { name }) => {
                prop_assert!(text.contains(&name) && !WORDS.contains(&name.as_str()));
            }
            Err(Refusal::Assignment { position }) => {
                prop_assert_eq!(text.as_bytes().get(position), Some(&b'='));
            }
            Err(Refusal::Bracket { position }) => {
                prop_assert!(matches!(text.as_bytes().get(position), Some(b'(' | b')')));
            }
            Err(Refusal::Nesting { position }) => {
                prop_assert_eq!(text.as_bytes().get(position), Some(&b'('));
                prop_assert!(position >= DEEPEST_INPUT);
            }
            Err(Refusal::TooLong { length }) => prop_assert!(length > LONGEST_INPUT),
        }
    }

    #[test]
    fn a_zero_byte_anywhere_is_refused_where_it_stands(
        before in "[^\\x00]{0,32}",
        after in any::<String>(),
    ) {
        let text = format!("{before}\0{after}");
        prop_assert_eq!(Input::new(&text), Err(Refusal::ZeroByte { position: before.len() }));
    }

    #[test]
    fn the_watchdog_and_caseval_s_commands_are_never_an_input(
        rest in "[ -~]{0,16}",
        word in "caseval|shell|warn|init|close|timeout|ckevery|read|write|rm|system|insmod|purge",
    ) {
        let text = format!("{word}{rest}");
        prop_assert!(Input::new(&text).is_err(), "{text}");
    }

    #[test]
    fn an_equation_outside_the_arguments_of_solve_and_series_is_never_an_input(
        before in "[v0-9+*()]{0,8}",
        word in "[a-z]{0,8}",
        after in "[v0-9+*()]{0,8}",
    ) {
        // However it is bracketed, an `=` is an input only where the
        // bracket it stands in opened the arguments of solve or series.
        let text = format!("{before}{word}(v0=1{after})");
        if let Ok(input) = Input::new(&text) {
            prop_assert!(EQUATION_WORDS.contains(&word.as_str()), "{}", input.text());
        }
    }
}
