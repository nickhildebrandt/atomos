// SPDX-License-Identifier: GPL-3.0-or-later

//! A dropped file is its path quoted for the shell.

use atomos_console_model::quoting::{dropped, quoted};
use proptest::prelude::*;

#[test]
fn a_path_is_quoted_as_g_shell_quote_quotes_it() {
    assert_eq!(quoted("/home/anna/Bericht.pdf"), "'/home/anna/Bericht.pdf'");
    assert_eq!(quoted("Anna's Datei"), "'Anna'\\''s Datei'");
    assert_eq!(quoted(""), "''");
}

#[test]
fn every_item_is_quoted_an_address_too() {
    // Upstream gave an address as it came (F4).
    assert_eq!(dropped(["sftp://host/a;b$(c)"]), "'sftp://host/a;b$(c)' ");
    assert_eq!(dropped(["/a b", "/c"]), "'/a b' '/c' ");
    assert_eq!(dropped(std::iter::empty()), "");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// What is quoted holds no single quote outside a quoted run, so that
    /// a shell reads it as one word: between the outer quotes, every quote
    /// is the four characters that end, escape and begin again.
    #[test]
    fn a_quoted_text_is_one_word(text in any::<String>()) {
        let quoted = quoted(&text);
        prop_assert!(quoted.starts_with('\'') && quoted.ends_with('\''));
        let inner = &quoted[1..quoted.len() - 1];
        prop_assert_eq!(inner.replace("'\\''", ""), text.replace('\'', ""));
    }
}
