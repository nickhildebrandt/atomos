// SPDX-License-Identifier: Apache-2.0

//! §3, nothing makeshift is landed: the closed list of what an image still
//! ships against the owner's hard rule only shrinks (2026-12-23).
//!
//! The list is the enum `Makeshift` of `atomos_config::makeshift`, each
//! member with its places and its kinds in the match of its `record`; and
//! beside it the unit builder's `Outside`, the one way a `+` is still
//! written, whose cases only go. Against the base the change starts from,
//! a member, a place or a kind the base does not have is a finding, and
//! so is a case of `Outside` the base does not have: a makeshift is never
//! landed, and whoever sees no proper way asks the owner before anything
//! is built. A base without the list is the list's own introduction, and
//! a tree without `Outside` is the case its carrier lands.
//!
//! A rule over a change ([`RULE`]): the driver reads the base's tree and
//! the change's and hands them in ([`grown`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::{Change, ChangeRule, Class, Finding, Pair, Tree};

/// The paragraph.
pub const PARAGRAPH: &str = "\u{a7}3 makeshifts";

/// The list, as the repository holds it.
pub const LIST: &str = "crates/atomos-config/src/makeshift.rs";

/// The unit builder's commands, whose `Outside` is the `+`.
pub const OUTSIDE: &str = "crates/atomos-modules/src/systemd/commands.rs";

/// The places the rule reads, in the base and in the change.
pub const PLACES: &[&str] = &[LIST, OUTSIDE];

/// A member of the list, as its source says it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Member {
    /// Its line in the file, from one.
    pub line: usize,
    /// Its places.
    pub places: BTreeSet<String>,
    /// Its kinds, by their names.
    pub kinds: BTreeSet<String>,
}

/// The members of the list `text` holds, by their names: the variants of
/// `enum Makeshift`, each with what its arm of `record` says.
///
/// # Errors
///
/// The finding, at the list, where the text is no Rust, holds no `enum
/// Makeshift`, or a member's places or kinds are not read from its arm.
pub fn members(text: &str) -> Result<BTreeMap<String, Member>, Finding> {
    let unread = |message: String| Finding {
        path: LIST.to_owned(),
        line: 0,
        column: 0,
        rule: PARAGRAPH,
        message,
    };
    let file = crate::syntax::read(LIST, text.as_bytes(), PARAGRAPH)?;
    let mut members: BTreeMap<String, Member> = variants(&file, "Makeshift")
        .ok_or_else(|| unread("it holds no `enum Makeshift`".to_owned()))?
        .into_iter()
        .map(|(name, line)| {
            (
                name,
                Member {
                    line,
                    ..Member::default()
                },
            )
        })
        .collect();
    let records: BTreeMap<String, &syn::Expr> = file
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Const(record) => Some((record.ident.to_string(), &*record.expr)),
            _ => None,
        })
        .collect();
    for item in &file.items {
        let syn::Item::Impl(implementation) = item else {
            continue;
        };
        for item in &implementation.items {
            let syn::ImplItem::Fn(function) = item else {
                continue;
            };
            if function.sig.ident != "record" {
                continue;
            }
            let mut arms = Arms {
                members: &mut members,
                records: &records,
            };
            syn::visit::Visit::visit_block(&mut arms, &function.block);
        }
    }
    // A record this reading does not reach would read as one narrowed to
    // nothing, and any place it gained would pass unseen.
    if let Some((name, _)) = members
        .iter()
        .find(|(_, member)| member.places.is_empty() || member.kinds.is_empty())
    {
        return Err(unread(format!(
            "the record of Makeshift::{name} is not read: its arm of `record` names a \
             `Record` written there or a constant of the file holding one"
        )));
    }
    Ok(members)
}

/// The variants of `enum name` in `file`, each with its line; none where
/// the file has no such enum.
fn variants(file: &syn::File, name: &str) -> Option<Vec<(String, usize)>> {
    file.items.iter().find_map(|item| match item {
        syn::Item::Enum(declared) if declared.ident == name => Some(
            declared
                .variants
                .iter()
                .map(|variant| {
                    (
                        variant.ident.to_string(),
                        crate::syntax::place(variant.ident.span()).0,
                    )
                })
                .collect(),
        ),
        _ => None,
    })
}

/// The arms of `record`'s match, read into the members they name: each
/// arm's record written in it, or the constant of the file it names.
struct Arms<'a, 'b> {
    members: &'a mut BTreeMap<String, Member>,
    records: &'a BTreeMap<String, &'b syn::Expr>,
}

impl<'ast> syn::visit::Visit<'ast> for Arms<'_, '_> {
    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        let syn::Pat::Path(pattern) = &arm.pat else {
            return;
        };
        let Some(name) = pattern.path.segments.last() else {
            return;
        };
        let Some(member) = self.members.get_mut(&name.ident.to_string()) else {
            return;
        };
        let named = match &*arm.body {
            syn::Expr::Path(named) => named
                .path
                .get_ident()
                .and_then(|named| self.records.get(&named.to_string()).copied()),
            _ => None,
        };
        let syn::Expr::Struct(record) = named.unwrap_or(&*arm.body) else {
            return;
        };
        for field in &record.fields {
            let syn::Member::Named(named) = &field.member else {
                continue;
            };
            if named == "places" {
                member.places.extend(strings(&field.expr));
            } else if named == "kinds" {
                member.kinds.extend(paths(&field.expr));
            }
        }
    }
}

/// The string literals of an expression, in any depth.
fn strings(expression: &syn::Expr) -> Vec<String> {
    struct Strings(Vec<String>);
    impl<'ast> syn::visit::Visit<'ast> for Strings {
        fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
            self.0.push(literal.value());
        }
    }
    let mut found = Strings(Vec::new());
    syn::visit::Visit::visit_expr(&mut found, expression);
    found.0
}

/// The last segments of the paths of an expression, in any depth.
fn paths(expression: &syn::Expr) -> Vec<String> {
    struct Paths(Vec<String>);
    impl<'ast> syn::visit::Visit<'ast> for Paths {
        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            if let Some(last) = path.path.segments.last() {
                self.0.push(last.ident.to_string());
            }
        }
    }
    let mut found = Paths(Vec::new());
    syn::visit::Visit::visit_expr(&mut found, expression);
    found.0
}

/// The text of `path` in `tree`, where it holds it.
fn read(tree: &Tree, path: &str) -> Option<String> {
    tree.file(path)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
}

/// What the change `tree` adds to the list and to `Outside` against its
/// `base`: every member, place, kind and case the base does not have.
#[must_use]
pub fn grown(base: &Tree, tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: PARAGRAPH,
        message,
    };
    if let Some(now) = read(tree, LIST) {
        match members(&now) {
            Err(unread) => findings.push(unread),
            Ok(now) => {
                let before = read(base, LIST).map(|text| members(&text));
                if let Some(Ok(before)) = before {
                    findings.extend(widened(&before, &now).into_iter().map(|(line, what)| {
                        finding(
                            LIST,
                            line,
                            format!(
                                "{what}, which the base's list does not have: the list only \
                                 shrinks, and a makeshift is never landed -- start the program \
                                 itself, from a typed command of a unit of its own, or stop \
                                 and ask the owner before anything is built"
                            ),
                        )
                    }));
                }
            }
        }
    }
    let cases = |tree: &Tree| {
        let text = read(tree, OUTSIDE)?;
        let file = syn::parse_file(&text).ok()?;
        variants(&file, "Outside")
    };
    if let (Some(before), Some(now)) = (cases(base), cases(tree)) {
        for (name, line) in now {
            if !before.iter().any(|(was, _)| *was == name) {
                findings.push(finding(
                    OUTSIDE,
                    line,
                    format!(
                        "Outside::{name}, a case of the `+` the base does not have: the `+` is \
                         only ever taken out (its carrier, 03-clockjudge, deletes the type)"
                    ),
                ));
            }
        }
    }
    findings
}

/// What `now` has beyond `before`: each member, place and kind, with the
/// member's line.
fn widened(
    before: &BTreeMap<String, Member>,
    now: &BTreeMap<String, Member>,
) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (name, member) in now {
        let Some(was) = before.get(name) else {
            found.push((member.line, format!("Makeshift::{name}, a member")));
            continue;
        };
        for place in member.places.difference(&was.places) {
            found.push((
                member.line,
                format!("Makeshift::{name} covers the place {place}"),
            ));
        }
        for kind in member.kinds.difference(&was.kinds) {
            found.push((
                member.line,
                format!("Makeshift::{name} covers the kind {kind}"),
            ));
        }
    }
    found
}

/// The rule over a change that holds the list and `Outside` to the base.
pub(crate) const RULE: ChangeRule = ChangeRule {
    paragraph: PARAGRAPH,
    holds: "the makeshifts' list and the unit builder's `+` only shrink against the base",
    class: Class::Security,
    places: PLACES,
    check: grown_in,
    breakers: BREAKERS,
    passers: PASSERS,
};

/// [`grown`] over `change`.
fn grown_in(change: &Change) -> Vec<Finding> {
    grown(&change.base, &change.tree)
}

/// A list of one member, `A`.
const ONE: (&str, &str) = (
    LIST,
    "pub enum Makeshift {\n    /// A.\n    A,\n}\nimpl Makeshift {\n    pub const fn record(self) \
     -> Record {\n        match self {\n            Self::A => Record { places: &[\"etc/a\"], \
     kinds: &[Kind::Script] },\n        }\n    }\n}\n",
);

/// [`ONE`] with a second member, `B`.
const TWO: (&str, &str) = (
    LIST,
    "pub enum Makeshift {\n    /// A.\n    A,\n    /// B.\n    B,\n}\nimpl Makeshift {\n    pub \
     const fn record(self) -> Record {\n        match self {\n            Self::A => Record { \
     places: &[\"etc/a\"], kinds: &[Kind::Script] },\n            Self::B => Record { places: \
     &[\"etc/b\"], kinds: &[Kind::Script] },\n        }\n    }\n}\n",
);

/// What the rule must find.
const BREAKERS: &[Pair] = &[Pair {
    name: "a member the base's list lacks",
    says: "Makeshift::B, a member",
    base: &[ONE],
    tree: &[TWO],
    today: "2026-12-23",
}];

/// What the rule must pass.
const PASSERS: &[Pair] = &[
    Pair {
        name: "the list as the base has it",
        says: "",
        base: &[ONE],
        tree: &[ONE],
        today: "2026-12-23",
    },
    Pair {
        name: "a list narrowed",
        says: "",
        base: &[TWO],
        tree: &[ONE],
        today: "2026-12-23",
    },
    Pair {
        name: "a base without the list, which the change introduces",
        says: "",
        base: &[],
        tree: &[TWO],
        today: "2026-12-23",
    },
];

#[cfg(test)]
mod tests {
    //! The list held against its base (technique: equivalence partitioning
    //! over what a change does to a member -- adds, widens, narrows,
    //! removes -- and to `Outside`; oracle: the rule's statement, that the
    //! list and the `+` only shrink).

    use super::{LIST, OUTSIDE, grown, members};
    use crate::{Finding, Tree};

    const BASE: &str = r#"
pub enum Makeshift {
    /// One.
    Reboot,
    /// Two.
    Pools,
}
impl Makeshift {
    pub const fn record(self) -> Record {
        match self {
            Self::Reboot => Record {
                places: &["etc/systemd/system/a.service"],
                kinds: &[Kind::Interpreted, Kind::Privileged],
                what: "a",
                carriers: &["03-clockjudge"],
            },
            Self::Pools => POOLS,
        }
    }
}
const POOLS: Record = Record {
    places: &["etc/systemd/system/atomos-pool-*.service"],
    kinds: &[Kind::Interpreted],
    what: "b",
    carriers: &[],
};
"#;

    const OUTSIDE_BASE: &str = "pub enum Outside { AsksTheManager, AsksTheClock }\n";

    fn trees(list: &str, outside: &str) -> (Tree, Tree) {
        let mut base = Tree::new();
        base.insert(LIST, BASE);
        base.insert(OUTSIDE, OUTSIDE_BASE);
        let mut tree = Tree::new();
        tree.insert(LIST, list);
        tree.insert(OUTSIDE, outside);
        (base, tree)
    }

    fn messages(list: &str, outside: &str) -> Vec<String> {
        let (base, tree) = trees(list, outside);
        grown(&base, &tree)
            .into_iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    #[test]
    fn a_member_s_places_and_kinds_are_read_from_its_arm_or_the_constant_it_names() {
        let read = members(BASE).expect("the list reads");
        let names: Vec<&String> = read.keys().collect();
        assert_eq!(names, ["Pools", "Reboot"]);
        let reboot = &read["Reboot"];
        assert_eq!(reboot.line, 4);
        assert_eq!(
            reboot.places.iter().collect::<Vec<_>>(),
            ["etc/systemd/system/a.service"]
        );
        assert_eq!(
            reboot.kinds.iter().collect::<Vec<_>>(),
            ["Interpreted", "Privileged"]
        );
        let pools = &read["Pools"];
        assert_eq!(
            pools.places.iter().collect::<Vec<_>>(),
            ["etc/systemd/system/atomos-pool-*.service"]
        );
        assert_eq!(pools.kinds.iter().collect::<Vec<_>>(), ["Interpreted"]);
    }

    #[test]
    fn the_list_as_it_was_and_the_list_narrowed_pass() {
        assert_eq!(messages(BASE, OUTSIDE_BASE), Vec::<String>::new());
        let narrowed = BASE
            .replace("    /// Two.\n    Pools,\n", "")
            .replace(", Kind::Privileged", "");
        assert_eq!(messages(&narrowed, OUTSIDE_BASE), Vec::<String>::new());
        // Outside deleted by its carrier: nothing to compare.
        assert_eq!(messages(BASE, "pub enum Other {}\n"), Vec::<String>::new());
        assert_eq!(
            messages(BASE, "pub enum Outside { AsksTheClock }\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_member_a_place_a_kind_or_a_case_the_base_lacks_is_found() {
        let added = BASE
            .replace("    Pools,\n}", "    Pools,\n    /// New.\n    Fresh,\n}")
            .replace(
                "Self::Pools => POOLS,",
                "Self::Pools => POOLS,\n            Self::Fresh => POOLS,",
            );
        let said = messages(&added, OUTSIDE_BASE);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("Makeshift::Fresh, a member"), "{said:?}");

        let placed = BASE.replace(
            "\"etc/systemd/system/a.service\"",
            "\"etc/systemd/system/a.service\", \"etc/b\"",
        );
        let said = messages(&placed, OUTSIDE_BASE);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!(
                "{LIST}:4 Makeshift::Reboot covers the place etc/b"
            )),
            "{said:?}"
        );

        let kinded = BASE.replace(
            "kinds: &[Kind::Interpreted],",
            "kinds: &[Kind::Interpreted, Kind::Script],",
        );
        let said = messages(&kinded, OUTSIDE_BASE);
        assert!(
            said[0].contains("Makeshift::Pools covers the kind Script"),
            "{said:?}"
        );

        let said = messages(
            BASE,
            "pub enum Outside {\n    AsksTheManager,\n    AsksTheClock,\n    ReadsMore,\n}\n",
        );
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!("{OUTSIDE}:4 Outside::ReadsMore")),
            "{said:?}"
        );
    }

    #[test]
    fn a_list_that_cannot_be_read_is_found_and_a_base_without_one_introduces_it() {
        let said = messages("pub enum Other {}", OUTSIDE_BASE);
        assert_eq!(said.len(), 1);
        assert!(said[0].contains("holds no `enum Makeshift`"), "{said:?}");
        let said = messages("fn (", OUTSIDE_BASE);
        assert!(said[0].contains("is no Rust the rule can read"), "{said:?}");
        let hidden = BASE.replace("Self::Pools => POOLS,", "Self::Pools => { POOLS }");
        let said = messages(&hidden, OUTSIDE_BASE);
        assert!(
            said[0].contains("the record of Makeshift::Pools is not read"),
            "{said:?}"
        );

        let mut tree = Tree::new();
        tree.insert(LIST, BASE);
        assert_eq!(grown(&Tree::new(), &tree), Vec::<Finding>::new());
    }
}
