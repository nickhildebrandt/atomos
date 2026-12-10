// SPDX-License-Identifier: Apache-2.0

// Which modules a module's source reaches: pure text, so that the build
// script that works out every module's epoch (build.rs) and this crate's
// tests read the same functions. Included in both with `include!`, the tests'
// copy inside the crate's one test module, which is why this file has no
// inner doc comment and names its types in full.

/// The modules a source file names **in its code**.
///
/// Comments are cut off first, and that is not a nicety: a doc comment in
/// `apt.rs` that links to `crate::firewall` would otherwise be an edge from
/// apt to the firewall, and with the firewall's real edge back to apt the two
/// would be one cycle — which collapsed six modules onto one number the first
/// time this ran. Cross-references between documents are not calls.
fn reached_in(text: &str) -> std::collections::BTreeSet<String> {
    let code: String = text
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let mut named = named_in(&code);
    named.retain(|name| !only_by_its_identifier(&code, name));
    named
}

/// Whether a module names another only by the identifier it answers to --
/// `apt::ID`, in its `after` list. That orders it after the other; it runs
/// none of the other's code, and counting it as reached made every module
/// ordered after the package module one that installs packages. Any other
/// path through the name -- a function, a type, a group -- still counts, which
/// keeps the working-out on the side of counting too much (Q-082).
fn only_by_its_identifier(code: &str, name: &str) -> bool {
    let path = format!("{name}::");
    let mut found = false;
    for (at, _) in code.match_indices(&path) {
        let longer = code[..at]
            .chars()
            .next_back()
            .is_some_and(|before| before.is_ascii_alphanumeric() || before == '_');
        if longer {
            continue;
        }
        if leading_name(&code[at + path.len()..]) != "ID" {
            return false;
        }
        found = true;
    }
    found
}

/// The modules a source names through `crate::`.
fn named_in(code: &str) -> std::collections::BTreeSet<String> {
    let mut found = std::collections::BTreeSet::new();
    let mut rest = code;
    while let Some(at) = rest.find("crate::") {
        rest = &rest[at + "crate::".len()..];
        // `crate::{a, b::{self, C}}` names `a` and `b`: one name for each
        // item of the group, at its own level.
        let items = match rest.strip_prefix('{') {
            Some(group) => top_level(group),
            None => vec![rest],
        };
        found.extend(
            items
                .into_iter()
                .map(leading_name)
                .filter(|name| !name.is_empty()),
        );
    }
    found
}

/// The items of a `{…}` group, up to the brace that closes it: split at the
/// commas that are not inside a nested group.
fn top_level(group: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let (mut depth, mut start) = (0usize, 0);
    for (at, character) in group.char_indices() {
        match character {
            '{' => depth += 1,
            '}' if depth == 0 => {
                items.push(&group[start..at]);
                return items;
            }
            '}' => depth -= 1,
            ',' if depth == 0 => {
                items.push(&group[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    items.push(&group[start..]);
    items
}

/// The name a path starts with.
fn leading_name(path: &str) -> String {
    path.trim_start()
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::reached_in;

    #[test]
    fn a_module_named_only_by_its_identifier_is_not_reached() {
        // An `after` list orders a module after another and runs none of its
        // code; counting it as reached made every module ordered after the
        // package module one that installs packages (Q-082).
        let reached = reached_in(
            "fn after() -> &[&str] { &[crate::apt::ID] }
",
        );
        assert!(reached.is_empty(), "{reached:?}");
        let reached = reached_in(
            "use crate::apt;
fn a() { apt::install(); }
const B: &str = apt::ID;
",
        );
        assert!(reached.contains("apt"), "a call is a call: {reached:?}");
    }

    #[test]
    fn a_group_names_each_module_in_it_and_a_comment_names_none() {
        let reached = reached_in(
            "// crate::firewall in a comment
use crate::{apt, networkmanager::{self, X}};
fn f() { apt::go(); networkmanager::own(); }
",
        );
        assert_eq!(
            reached.into_iter().collect::<Vec<_>>(),
            ["apt", "networkmanager"]
        );
    }

    #[test]
    fn a_longer_name_ending_in_the_module_s_is_not_the_module() {
        // `myapt::install` is no path through `apt`: only `apt::ID` names it,
        // so it is ordered after and not reached.
        let reached = reached_in(
            "use crate::apt;
fn a() { myapt::install(); }
const B: &str = apt::ID;
",
        );
        assert!(reached.is_empty(), "{reached:?}");
    }

    #[test]
    fn a_group_the_source_ends_inside_names_what_it_has() {
        let reached = reached_in("use crate::{apt, networkmanager");
        assert_eq!(
            reached.into_iter().collect::<Vec<_>>(),
            ["apt", "networkmanager"]
        );
    }
}
