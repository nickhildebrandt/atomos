// SPDX-License-Identifier: Apache-2.0

//! The module blocklist as the kernel reads it from its command line:
//! every name the list refuses by name, each once, spelt as the kernel
//! compares it, and nothing else.
//!
//! Oracle: the kernel's own comparison, `blacklisted()` in
//! `kernel/module/main.c` (Linux 6.12), modelled in [`kernel_refuses`]; and
//! [`blocklist::BLOCKED`], the one source.

use atomos_config::expectations::{PtraceScope, blocklist, kernel_command_line};
use atomos_kernel_modules::Name;
use proptest::prelude::*;

/// Whether the kernel refuses a module named `name` -- as Kbuild names
/// it, with `_` -- given `listed` as `module_blacklist=`: `blacklisted()`
/// takes the value apart at each comma (`strcspn(p, ",")`) and compares
/// each piece with the name, its length and then its bytes.
fn kernel_refuses(listed: &str, name: &str) -> bool {
    listed.split(',').any(|piece| piece == name)
}

#[test]
fn every_refused_name_of_the_list_is_on_the_command_line_once_as_the_kernel_spells_it() {
    // Exhaustive over the list (technique: the whole of a finite domain).
    let pieces: Vec<&str> = blocklist::LISTED.split(',').collect();
    for name in blocklist::refused() {
        let spelt = Name::new(name).to_string();
        assert_eq!(
            pieces.iter().filter(|piece| **piece == spelt).count(),
            1,
            "{name} is not on the line once as {spelt}: {pieces:?}"
        );
        assert!(kernel_refuses(blocklist::LISTED, &spelt), "{name}");
    }
    assert_eq!(pieces.len(), blocklist::refused().count());
    // Kbuild's names: lower-case letters, digits and `_`, which is all the
    // kernel ever compares with.
    assert!(
        pieces.iter().all(|piece| !piece.is_empty()
            && piece
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')),
        "{pieces:?}"
    );
    // One word of the line every image boots with, under the parameter's
    // own name, the only word of that name.
    for scope in [PtraceScope::Descendants, PtraceScope::Administrators] {
        let words: Vec<&str> = kernel_command_line(scope)
            .into_iter()
            .filter(|word| word.starts_with("module_blacklist="))
            .collect();
        assert_eq!(words, [blocklist::WORD]);
    }
    assert_eq!(
        blocklist::WORD,
        format!("{}={}", blocklist::PARAMETER, blocklist::LISTED)
    );
}

/// A module's name as Kbuild spells it, from a source that names it
/// either way: a name of the list with any of its `-` or `_` swapped, or
/// any name at all of the alphabet a module's name is made of.
fn a_module_s_name() -> impl Strategy<Value = String> {
    let listed: Vec<&'static str> = blocklist::names().collect();
    prop_oneof![
        (proptest::sample::select(listed), any::<u64>()).prop_map(|(name, swaps)| {
            name.chars()
                .enumerate()
                .map(|(at, character)| match character {
                    '-' | '_' if swaps >> (at % 64) & 1 == 1 => {
                        if character == '-' {
                            '_'
                        } else {
                            '-'
                        }
                    }
                    other => other,
                })
                .collect()
        }),
        "[a-z0-9_-]{1,24}",
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_kernel_refuses_a_module_exactly_when_the_list_names_it(name in a_module_s_name()) {
        // Whatever the spelling a file or a person uses, the kernel compares
        // Kbuild's, and refuses it by name exactly when the list refuses
        // the name.
        let name = Name::new(&name);
        prop_assert_eq!(
            kernel_refuses(blocklist::LISTED, name.as_str()),
            blocklist::refused().any(|refused| Name::new(refused) == name)
        );
    }
}
