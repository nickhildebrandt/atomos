// SPDX-License-Identifier: Apache-2.0

//! The ruleset of `atomos-netlink`'s `data/nft-netlink/constructs.nft` --
//! a rule of every construct the firewall module writes -- as the tests
//! of the compile and of the load read it (§5d rule 30).

use atomos_error::said;
use atomos_ruleset::rules;

/// Texts of the fixture the reader takes otherwise, each with the text
/// read in its place, which nft compiles alike: an account by its name,
/// as the reader reads one, for its number.
pub(crate) const READ_AS: &[(&str, &str)] = &[("meta skuid 0 ", "meta skuid root ")];

/// The file `name` of `atomos-netlink`'s `data/nft-netlink`.
pub(crate) fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../atomos-netlink/data/nft-netlink/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("the fixture")
}

/// The value of the fixture's table, read as [`READ_AS`] says.
pub(crate) fn value() -> rules::Table {
    let mut text = fixture("constructs.nft");
    for (written, read) in READ_AS {
        assert!(text.contains(written), "{written:?} in the fixture");
        text = text.replace(written, read);
    }
    let ruleset = rules::read(&text).unwrap_or_else(|error| panic!("{}", unread(&text, &error)));
    ruleset.tables.into_iter().next().expect("its table")
}

/// Why the reader refused `text`: `error`, and each rule of it the reader
/// refuses read alone in a chain of its own after the table's
/// declarations, with why.
fn unread(text: &str, error: &rules::Error) -> String {
    let declarations = text.split("\tchain ").next().unwrap_or_default();
    let mut reasons = vec![format!("the fixture: {}", said(error))];
    let mut chain = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("chain ") {
            chain = true;
            continue;
        }
        if line == "\t}" {
            chain = false;
        }
        if !chain || trimmed.is_empty() || trimmed.starts_with("type ") || trimmed == "}" {
            continue;
        }
        let alone = format!(
            "{declarations}\tchain alone {{\n\t\ttype filter hook input priority 0; policy \
             accept;\n\t\t{trimmed}\n\t}}\n}}\n"
        );
        if let Err(error) = rules::read(&alone) {
            reasons.push(format!("{trimmed}: {}", said(&error)));
        }
    }
    reasons.join("\n")
}
