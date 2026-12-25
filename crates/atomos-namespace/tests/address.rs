// SPDX-License-Identifier: Apache-2.0

//! The project's one contact address where it is written as text that no
//! compiler builds from [`atomos_namespace::ADDRESS`]: the repository's
//! security policy, `SECURITY.md`, which a reporter reads on the forge
//! (Q-611), and which names the one address reports go to (Q-420).

use std::collections::BTreeSet;

use atomos_namespace::ADDRESS;

/// The repository's security policy.
const POLICY: &str = include_str!("../../../SECURITY.md");

/// Every address `text` names: each word that holds an `@`, apart from
/// Markdown's emphasis and link marks, a `mailto:` link's scheme and the
/// punctuation of the sentence after it left off.
fn addresses(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| c.is_whitespace() || "()[]*<>".contains(c))
        .filter(|word| word.contains('@'))
        .map(|word| {
            word.strip_prefix("mailto:")
                .unwrap_or(word)
                .trim_end_matches(['.', ',', ';', ':'])
        })
        .collect()
}

/// Verifies: REQ-NAMESPACE-14. Technique: partition. Oracle: specification.
///
/// The security policy at the repository's root (Q-611) sends its reports
/// to the reporting address the owner chose, Q-420's one contact address
/// of the project: the set of the addresses it names is that one, and it
/// links it as a mail program opens it (RFC 6068's `mailto:`).
#[test]
fn the_security_policy_sends_every_report_to_the_project_s_one_address() {
    assert_eq!(addresses(POLICY), BTreeSet::from([ADDRESS]));
    assert!(
        POLICY.contains(&format!("[{ADDRESS}](mailto:{ADDRESS})")),
        "{POLICY}"
    );
}

/// Verifies: REQ-NAMESPACE-14. Technique: partition. Oracle: specification.
///
/// The reading the test above stands on: an address bare at a sentence's
/// comma and full stop, in a link, in emphasis and in angle brackets, and a
/// text with none, each read as the address written.
#[test]
fn every_way_markdown_writes_an_address_is_read_as_the_address() {
    assert_eq!(
        addresses("a@b.example, **[c@d.example](mailto:c@d.example)** <e@f.example>. g@h.example."),
        BTreeSet::from(["a@b.example", "c@d.example", "e@f.example", "g@h.example"])
    );
    assert_eq!(addresses("no address here"), BTreeSet::new());
}
