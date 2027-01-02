// SPDX-License-Identifier: Apache-2.0

//! What atomos sends as a rule's expressions, held to what nft itself
//! compiles for the same rule: the oracle is the real program's output,
//! kept (CONTRIBUTING §11, a test's oracle is the real program).
//!
//! `data/nft-netlink/constructs.nft` holds a rule of every construct the
//! firewall module's rulesets write (the goldens of `atomos-modules`,
//! `tests/golden/firewall`); `data/nft-netlink/constructs.netlink` is what nft
//! 1.1.3 (Debian's, on a build VM, kernel 6.12) printed of each rule as it
//! loaded the file in a network namespace of its own, the lines
//! `nft --debug=netlink` writes for the rules and nothing else:
//!
//! ```text
//! unshare -rn /usr/sbin/nft --debug=netlink -f constructs.nft
//! ```
//!
//! Each rule is written here as the expressions atomos's owner would send
//! for it, in order, and said as nft says them; the two are equal rule by
//! rule. A set of the rule's own is named as nft names it in its batch.

mod common;

use std::fs;

fn fixture(name: &str) -> String {
    fs::read_to_string(format!(
        "{}/data/nft-netlink/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("the fixture")
}

/// Verifies: REQ-NETLINK-47. Technique: differential. Oracle: the real
/// program, nft 1.1.3's `--debug=netlink` of the same rules, kept.
/// Every rule atomos would send is, expression by expression, what nft
/// compiles for the rule the firewall module writes.
#[test]
fn every_construct_is_sent_as_nft_compiles_it() {
    let printed = fixture("constructs.netlink");
    let kept: Vec<String> = printed
        .split("inet atomos ")
        .filter(|rule| !rule.is_empty())
        .map(|rule| format!("inet atomos {}", rule.trim_end()))
        .collect();
    let ours: Vec<String> = common::rules()
        .iter()
        .map(|rule| format!("inet atomos {rule}"))
        .collect();
    assert_eq!(kept.len(), 57, "the fixture's rules");
    for (index, (ours, kept)) in ours.iter().zip(&kept).enumerate() {
        assert_eq!(ours, kept, "rule {} of the fixture", index + 1);
    }
    assert_eq!(ours.len(), kept.len());
    // The fixture's text holds as many rules: a line each within its
    // chains, the chains' own declarations apart.
    let written = fixture("constructs.nft");
    let mut chain = false;
    let mut rules_written = 0;
    for line in written.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("chain ") {
            chain = true;
        } else if line == "\t}" {
            chain = false;
        } else if chain && !trimmed.is_empty() && !trimmed.starts_with("type ") {
            rules_written += 1;
        }
    }
    assert_eq!(rules_written, 57, "one rule a line of the fixture's chains");
}
