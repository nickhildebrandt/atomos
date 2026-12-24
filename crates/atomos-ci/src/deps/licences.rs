// SPDX-License-Identifier: Apache-2.0

//! The licence boundary of the atomos Desktop (CONTRIBUTING §11, decision
//! 0103), held on what Cargo resolved for both workspaces with every
//! feature on.
//!
//! atomos is Apache-2.0. The atomos Desktop ports GNOME, whose code,
//! interface definitions, assets and translations are GPL; a crate that
//! ports or derives from them is licensed GPL-3.0-or-later from its first
//! commit, and so is everything linked with it:
//!
//! 1. **A member's own licence** is one of three: `Apache-2.0`, atomos's;
//!    `GPL-3.0-or-later`, a desktop crate's; or `Apache-2.0 AND
//!    GPL-3.0-or-later`, a package that holds files under each -- the fuzz
//!    targets, of which one feeds a desktop crate's reader.
//! 2. **A copyleft package** is one whose licence §11's list cannot satisfy
//!    and the desktop's grant can. Every such package is an exception of
//!    `deny.toml`'s that names it, granting its licences and no more, and
//!    an exception of the grant that names no copyleft package of either
//!    lock is refused, so that the list only shrinks. An exception the grant
//!    does not cover -- the manual's toolchain -- is the licence fence's
//!    (decision 0070), not this.
//! 3. **Nothing Apache-only links copyleft**: a member licensed `Apache-2.0`
//!    alone reaches no copyleft package through any edge, directly or
//!    through any crate between.
//! 4. **A GPL member says where it comes from**: an `ATTRIBUTION.md` beside
//!    its manifest; and the licence's text is in `LICENSES/`.

use std::collections::{BTreeMap, BTreeSet};

use atomos_conformance::licences::DESKTOP_GRANT;

use super::metadata::Metadata;

/// atomos's licence.
pub const ATOMOS: &str = "Apache-2.0";

/// A desktop crate's licence.
pub const DESKTOP: &str = "GPL-3.0-or-later";

/// The fuzz targets', which hold files under each.
pub const BOTH: &str = "Apache-2.0 AND GPL-3.0-or-later";

/// The licences a member may be under.
const OWN: [&str; 3] = [ATOMOS, DESKTOP, BOTH];

/// The deepest an expression's parentheses may nest: the reader's one
/// depth bound (CONTRIBUTING.md §7, C-DEPTH-1), each parenthesis a step
/// of its recursion. No licence of either lock nests deeper than two; the
/// bound leaves room, and holds the reader on the fuzz workspace's fixed
/// stack (measurement 0249).
pub const DEEPEST: usize = 32;

/// An SPDX expression's tokens: parentheses, and each run of the
/// characters an identifier or an operator is written in; cargo's old `/`
/// is `OR`.
fn tokens(expression: &str) -> Vec<String> {
    let spelled = expression.replace('/', " OR ");
    let mut tokens = Vec::new();
    let mut word = String::new();
    for character in spelled.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '+' | '-') {
            word.push(character);
            continue;
        }
        if !word.is_empty() {
            tokens.push(std::mem::take(&mut word));
        }
        if matches!(character, '(' | ')') {
            tokens.push(character.to_string());
        }
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    tokens
}

/// An identifier as the SPDX list now writes it: cargo's old `+` after one
/// is `-or-later`.
fn spelled(token: &str) -> String {
    token
        .strip_suffix('+')
        .map_or_else(|| token.to_owned(), |name| format!("{name}-or-later"))
}

/// An expression that is no SPDX expression.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// It ends where a licence or a parenthesis is still to come.
    #[error("{0:?} ends before its end")]
    Ended(String),
    /// A parenthesis is never closed.
    #[error("an unclosed parenthesis in {0:?}")]
    Unclosed(String),
    /// Tokens are left after a whole expression.
    #[error("{0:?} is no SPDX expression")]
    Left(String),
    /// Its parentheses nest deeper than [`DEEPEST`].
    #[error("{0:?} nests its parentheses deeper than {deepest}", deepest = DEEPEST)]
    Deep(String),
}

/// A reader of an expression's tokens.
struct Reader<'a> {
    /// The expression, as written.
    expression: &'a str,
    /// Its tokens.
    tokens: Vec<String>,
    /// Where the reader is.
    position: usize,
    /// How many parentheses are open where it is.
    depth: usize,
    /// The licences that may be chosen.
    allowed: &'a BTreeSet<String>,
}

impl Reader<'_> {
    /// The next token, unread.
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.position).map(String::as_str)
    }

    /// The next token, read.
    fn take(&mut self) -> Result<String, Unread> {
        let token = self
            .tokens
            .get(self.position)
            .cloned()
            .ok_or_else(|| Unread::Ended(self.expression.to_owned()))?;
        self.position += 1;
        Ok(token)
    }

    /// A licence, `WITH` its exception, or an expression in parentheses.
    fn primary(&mut self) -> Result<bool, Unread> {
        let token = self.take()?;
        if token == "(" {
            if self.depth == DEEPEST {
                return Err(Unread::Deep(self.expression.to_owned()));
            }
            self.depth += 1;
            let value = self.alternatives()?;
            if self.take()? != ")" {
                return Err(Unread::Unclosed(self.expression.to_owned()));
            }
            self.depth -= 1;
            return Ok(value);
        }
        let value = self.allowed.contains(&spelled(&token));
        if self.peek() == Some("WITH") {
            self.take()?;
            self.take()?;
        }
        Ok(value)
    }

    /// Licences joined by `AND`: met by all.
    fn conjunction(&mut self) -> Result<bool, Unread> {
        let mut value = self.primary()?;
        while self.peek() == Some("AND") {
            self.take()?;
            value = self.primary()? && value;
        }
        Ok(value)
    }

    /// Licences joined by `OR`: met by one.
    fn alternatives(&mut self) -> Result<bool, Unread> {
        let mut value = self.conjunction()?;
        while self.peek() == Some("OR") {
            self.take()?;
            value = self.conjunction()? || value;
        }
        Ok(value)
    }
}

/// Whether the SPDX `expression` can be met with the licences `allowed`:
/// an `OR` by one of its sides, an `AND` by both, `WITH` an exception by
/// its licence.
///
/// # Errors
///
/// The expression is no SPDX expression.
pub fn satisfiable(expression: &str, allowed: &BTreeSet<String>) -> Result<bool, Unread> {
    let mut reader = Reader {
        expression,
        tokens: tokens(expression),
        position: 0,
        depth: 0,
        allowed,
    };
    let value = reader.alternatives()?;
    if reader.position == reader.tokens.len() {
        Ok(value)
    } else {
        Err(Unread::Left(expression.to_owned()))
    }
}

/// The licences an SPDX expression names, its operators, parentheses and
/// exceptions left out.
#[must_use]
pub fn identifiers(expression: &str) -> BTreeSet<String> {
    let mut named = BTreeSet::new();
    let mut exception = false;
    for token in tokens(expression) {
        if exception {
            exception = false;
        } else if token == "WITH" {
            exception = true;
        } else if !matches!(token.as_str(), "AND" | "OR" | "(" | ")") {
            named.insert(spelled(&token));
        }
    }
    named
}

/// What `deny.toml` says of licences: §11's list, and each exception's
/// crate with the licences it grants.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    /// §11's list.
    pub allowed: BTreeSet<String>,
    /// Each excepted crate, and what it is granted.
    pub exceptions: BTreeMap<String, BTreeSet<String>>,
}

impl Policy {
    /// The policy `deny.toml`'s `[licenses]` says.
    #[must_use]
    pub fn of(config: &toml::Table) -> Self {
        let licences = config.get("licenses");
        let strings = |value: Option<&toml::Value>| -> BTreeSet<String> {
            value
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        };
        Self {
            allowed: strings(licences.and_then(|licences| licences.get("allow"))),
            exceptions: licences
                .and_then(|licences| licences.get("exceptions"))
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|entry| {
                    let name = entry.get("crate")?.as_str()?;
                    Some((name.to_owned(), strings(entry.get("allow"))))
                })
                .collect(),
        }
    }
}

/// Every finding of the boundary over `workspaces` -- each a name and its
/// graph, the workspace's and the fuzz targets' -- against `policy`, the
/// members' manifests with an `ATTRIBUTION.md` beside them in
/// `attributed`. A desktop grant naming no copyleft package is judged only
/// where both graphs were said.
#[must_use]
pub fn held(
    workspaces: &[(&str, &Metadata)],
    policy: &Policy,
    attributed: &BTreeSet<String>,
) -> Vec<String> {
    let grant: BTreeSet<String> = DESKTOP_GRANT
        .iter()
        .map(|licence| (*licence).to_owned())
        .collect();
    let granted: BTreeSet<String> = policy.allowed.union(&grant).cloned().collect();
    let mut found = Vec::new();
    let mut named = BTreeSet::new();
    for (workspace, metadata) in workspaces {
        let mut copyleft = BTreeSet::new();
        for package in &metadata.packages {
            let licence = package.license.as_deref().unwrap_or_default();
            let member = metadata.is_member(&package.id);
            if member && !OWN.contains(&licence) {
                found.push(format!(
                    "{workspace}: {} is licensed {licence:?}, none of {} (CONTRIBUTING section 11)",
                    package.name,
                    OWN.join(", ")
                ));
                continue;
            }
            if licence.is_empty() {
                continue;
            }
            let read = satisfiable(licence, &policy.allowed)
                .and_then(|policed| Ok((policed, satisfiable(licence, &granted)?)));
            let (policed, within_grant) = match read {
                Ok(read) => read,
                Err(unread) => {
                    found.push(format!(
                        "{workspace}: the licence of {} could not be read: {}",
                        package.name,
                        atomos_error::said(&unread)
                    ));
                    continue;
                }
            };
            if policed || !within_grant {
                // Outside both: the manual's toolchain, held by the licence
                // fence (decision 0070), or a licence nothing grants, which
                // cargo-deny refuses.
                continue;
            }
            copyleft.insert(package.id.as_str());
            named.insert(package.name.as_str());
            if member && !attributed.contains(&package.manifest_path) && licence != BOTH {
                found.push(format!(
                    "{workspace}: {} is licensed {licence} and has no ATTRIBUTION.md beside its manifest naming what it ports",
                    package.name
                ));
            }
            match policy.exceptions.get(&package.name) {
                None => found.push(format!(
                    "{workspace}: {} is licensed {licence:?}, which deny.toml grants it nowhere (decision 0103)",
                    package.name
                )),
                Some(excepted) => {
                    let allowed: BTreeSet<String> = policy.allowed.union(excepted).cloned().collect();
                    let named_by_licence = identifiers(licence);
                    let beyond: Vec<&String> = excepted.difference(&named_by_licence).collect();
                    if !satisfiable(licence, &allowed).unwrap_or(false) {
                        found.push(format!(
                            "{workspace}: deny.toml's exception for {} does not cover its licence {licence:?}",
                            package.name
                        ));
                    } else if !beyond.is_empty() {
                        found.push(format!(
                            "{workspace}: deny.toml's exception for {} grants {}, which its licence {licence:?} does not name",
                            package.name,
                            beyond.iter().map(|licence| licence.as_str()).collect::<Vec<_>>().join(", ")
                        ));
                    }
                }
            }
        }
        found.extend(linking(workspace, metadata, &copyleft));
    }
    // A grant is judged against both graphs: with one of them not said, a
    // grant the other names nothing for may name a package of the one.
    let both = workspaces.len() == 2;
    for (name, excepted) in &policy.exceptions {
        if both
            && !named.contains(name.as_str())
            && excepted.iter().all(|licence| grant.contains(licence))
        {
            found.push(format!(
                "deny.toml grants {name} the desktop's licences, and it names no copyleft package of either lock"
            ));
        }
    }
    found
}

/// Every member of `metadata`, the graph of `workspace`, licensed
/// Apache-2.0 alone that reaches a package of `copyleft` through any edge,
/// directly or through any crate between: each said.
fn linking<'a>(
    workspace: &str,
    metadata: &'a Metadata,
    copyleft: &BTreeSet<&'a str>,
) -> Vec<String> {
    let mut found = Vec::new();
    // Every package that reaches a copyleft one, through any edge.
    let edges: Vec<(&str, &str)> = metadata
        .resolve
        .nodes
        .iter()
        .flat_map(|node| {
            node.deps
                .iter()
                .map(move |edge| (node.id.as_str(), edge.pkg.as_str()))
        })
        .collect();
    let mut reaching = copyleft.clone();
    let mut grown = true;
    while grown {
        grown = false;
        for (dependent, dependency) in &edges {
            if reaching.contains(dependency) && reaching.insert(dependent) {
                grown = true;
            }
        }
    }
    let apache_members = metadata.packages.iter().filter(|package| {
        metadata.is_member(&package.id) && package.license.as_deref() == Some(ATOMOS)
    });
    for package in apache_members.filter(|package| reaching.contains(package.id.as_str())) {
        let through: BTreeSet<&str> = edges
            .iter()
            .filter(|(dependent, dependency)| {
                *dependent == package.id && reaching.contains(dependency)
            })
            .filter_map(|(_, dependency)| {
                metadata
                    .package(dependency)
                    .map(|package| package.name.as_str())
            })
            .collect();
        found.push(format!(
            "{workspace}: {} is licensed Apache-2.0 and links copyleft code through {} (decision 0103)",
            package.name,
            through.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    found
}

/// The members of `workspaces` licensed GPL-3.0-or-later, by name, in
/// order.
#[must_use]
pub fn desktop_members(workspaces: &[(&str, &Metadata)]) -> Vec<String> {
    let mut found: Vec<String> = workspaces
        .iter()
        .flat_map(|(_, metadata)| {
            metadata
                .packages
                .iter()
                .filter(|package| {
                    metadata.is_member(&package.id) && package.license.as_deref() == Some(DESKTOP)
                })
                .map(|package| package.name.clone())
        })
        .collect();
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{ATOMOS, BOTH, DEEPEST, DESKTOP, Policy, Unread, held, identifiers, satisfiable};
    use crate::deps::metadata::{Edge, Metadata, Node, Package, Resolve};

    /// A graph of `packages` (name and licence), `edges` (pairs of names)
    /// and `members` (names): each package's ID its name.
    fn graph(packages: &[(&str, &str)], edges: &[(&str, &str)], members: &[&str]) -> Metadata {
        Metadata {
            packages: packages
                .iter()
                .map(|(name, licence)| Package {
                    id: (*name).to_owned(),
                    name: (*name).to_owned(),
                    version: "1.0.0".to_owned(),
                    source: None,
                    manifest_path: format!("/{name}/Cargo.toml"),
                    license: Some((*licence).to_owned()),
                    categories: Vec::new(),
                    links: None,
                    dependencies: Vec::new(),
                    targets: Vec::new(),
                    features: BTreeMap::new(),
                })
                .collect(),
            workspace_members: members.iter().map(|name| (*name).to_owned()).collect(),
            resolve: Resolve {
                nodes: packages
                    .iter()
                    .map(|(name, _)| Node {
                        id: (*name).to_owned(),
                        deps: edges
                            .iter()
                            .filter(|(parent, _)| parent == name)
                            .map(|(_, child)| Edge {
                                pkg: (*child).to_owned(),
                                name: (*child).to_owned(),
                                dep_kinds: Vec::new(),
                            })
                            .collect(),
                        features: Vec::new(),
                    })
                    .collect(),
            },
        }
    }

    /// §11's list, as the cases take it.
    fn policy(exceptions: &[(&str, &[&str])]) -> Policy {
        Policy {
            allowed: ["Apache-2.0", "MIT"]
                .iter()
                .map(|licence| (*licence).to_owned())
                .collect(),
            exceptions: exceptions
                .iter()
                .map(|(name, allow)| {
                    (
                        (*name).to_owned(),
                        allow.iter().map(|licence| (*licence).to_owned()).collect(),
                    )
                })
                .collect(),
        }
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A case: what it is, the packages with their licences, the edges,
    /// the members, the exceptions, the members attributed, the findings.
    type Case<'a> = (
        &'a str,
        &'a [(&'a str, &'a str)],
        &'a [(&'a str, &'a str)],
        &'a [&'a str],
        &'a [(&'a str, &'a [&'a str])],
        &'a [&'a str],
        &'a [&'a str],
    );
    /// The cases.
    const CASES: &[Case<'static>] = &[
        (
            "a desktop crate on an Apache crate and an LGPL library",
            &[
                ("app", DESKTOP),
                ("kit", ATOMOS),
                ("rug", "LGPL-3.0+"),
                ("gtk", "MIT"),
            ],
            &[("app", "kit"), ("app", "rug"), ("kit", "gtk")],
            &["app", "kit"],
            &[("app", &[DESKTOP]), ("rug", &["LGPL-3.0-or-later"])],
            &["app"],
            &[],
        ),
        (
            "an Apache crate on a GPL crate",
            &[("app", DESKTOP), ("tool", ATOMOS)],
            &[("tool", "app")],
            &["app", "tool"],
            &[("app", &[DESKTOP])],
            &["app"],
            &[
                "case: tool is licensed Apache-2.0 and links copyleft code through app (decision 0103)",
            ],
        ),
        (
            "an Apache crate on a permissive crate that links LGPL",
            &[
                ("tool", ATOMOS),
                ("wrapper", "MIT"),
                ("rug", "LGPL-3.0-or-later"),
            ],
            &[("tool", "wrapper"), ("wrapper", "rug")],
            &["tool"],
            &[("rug", &["LGPL-3.0-or-later"])],
            &[],
            &[
                "case: tool is licensed Apache-2.0 and links copyleft code through wrapper (decision 0103)",
            ],
        ),
        (
            "an LGPL library no exception grants",
            &[("app", DESKTOP), ("rug", "LGPL-3.0-or-later")],
            &[("app", "rug")],
            &["app"],
            &[("app", &[DESKTOP])],
            &["app"],
            &[
                "case: rug is licensed \"LGPL-3.0-or-later\", which deny.toml grants it nowhere (decision 0103)",
            ],
        ),
        (
            "an exception that names nothing",
            &[("tool", ATOMOS)],
            &[],
            &["tool"],
            &[("gone", &[DESKTOP])],
            &[],
            &[
                "deny.toml grants gone the desktop's licences, and it names no copyleft package of either lock",
            ],
        ),
        (
            "a GPL member without its attribution",
            &[("app", DESKTOP)],
            &[],
            &["app"],
            &[("app", &[DESKTOP])],
            &[],
            &[
                "case: app is licensed GPL-3.0-or-later and has no ATTRIBUTION.md beside its manifest naming what it ports",
            ],
        ),
        (
            "a member under a licence of its own choosing",
            &[("tool", "MIT")],
            &[],
            &["tool"],
            &[],
            &[],
            &[
                "case: tool is licensed \"MIT\", none of Apache-2.0, GPL-3.0-or-later, Apache-2.0 AND GPL-3.0-or-later (CONTRIBUTING section 11)",
            ],
        ),
        (
            "a dual licence section 11 satisfies",
            &[("tool", ATOMOS), ("either", "MIT OR GPL-2.0-or-later")],
            &[("tool", "either")],
            &["tool"],
            &[],
            &[],
            &[],
        ),
        (
            "the fuzz targets, under both, on a desktop reader",
            &[("fuzz", BOTH), ("model", DESKTOP)],
            &[("fuzz", "model")],
            &["fuzz", "model"],
            &[("model", &[DESKTOP]), ("fuzz", &[DESKTOP])],
            &["model"],
            &[],
        ),
        (
            "an exception that grants more than the licence names",
            &[("app", DESKTOP), ("rug", "LGPL-3.0+")],
            &[("app", "rug")],
            &["app"],
            &[
                ("app", &[DESKTOP]),
                ("rug", &["LGPL-3.0-or-later", "CC-BY-SA-3.0"]),
            ],
            &["app"],
            &[
                "case: deny.toml's exception for rug grants CC-BY-SA-3.0, which its licence \"LGPL-3.0+\" does not name",
            ],
        ),
        (
            "a grant to a member that is not copyleft",
            &[("fuzz", ATOMOS)],
            &[],
            &["fuzz"],
            &[("fuzz", &[DESKTOP])],
            &[],
            &[
                "deny.toml grants fuzz the desktop's licences, and it names no copyleft package of either lock",
            ],
        ),
        (
            "an exception that does not cover the licence",
            &[("app", DESKTOP), ("rug", "LGPL-3.0-only")],
            &[("app", "rug")],
            &["app"],
            &[("app", &[DESKTOP]), ("rug", &["CC-BY-SA-3.0"])],
            &["app"],
            &["case: deny.toml's exception for rug does not cover its licence \"LGPL-3.0-only\""],
        ),
        (
            "a dependency that names no licence, which cargo-deny refuses",
            &[("tool", ATOMOS), ("bare", "")],
            &[("tool", "bare")],
            &["tool"],
            &[],
            &[],
            &[],
        ),
        (
            "a licence that is no expression",
            &[("tool", ATOMOS), ("odd", "MIT AND (")],
            &[("tool", "odd")],
            &["tool"],
            &[],
            &[],
            &["case: the licence of odd could not be read: \"MIT AND (\" ends before its end"],
        ),
    ];

    /// The fixed cases of `ci/licence-boundary.py`, each with the number of
    /// findings the script answered: the port's differential, as a
    /// combinatorial table of member licences, copyleft edges, grants and
    /// attributions.
    #[test]
    fn the_script_s_cases_are_answered_as_it_answered_them() {
        // The second graph empty: the script read both locks as one.
        let empty = graph(&[], &[], &[]);
        for (what, packages, edges, members, exceptions, attributed, expected) in CASES {
            let metadata = graph(packages, edges, members);
            let attributed: BTreeSet<String> = attributed
                .iter()
                .map(|name| format!("/{name}/Cargo.toml"))
                .collect();
            let found = held(
                &[("case", &metadata), ("empty", &empty)],
                &policy(exceptions),
                &attributed,
            );
            assert_eq!(found, *expected, "{what}");
        }
    }

    #[test]
    fn a_grant_is_not_judged_against_one_graph_alone() {
        // Oracle: the fuzz targets' graph not said, a grant the workspace's
        // names nothing for is no finding -- the unsaid graph is the one --
        // while a member's licence is judged all the same.
        let metadata = graph(&[("tool", "MIT")], &[], &["tool"]);
        let found = held(
            &[("case", &metadata)],
            &policy(&[("gone", &[DESKTOP])]),
            &BTreeSet::new(),
        );
        assert_eq!(
            found,
            [
                "case: tool is licensed \"MIT\", none of Apache-2.0, GPL-3.0-or-later, Apache-2.0 AND GPL-3.0-or-later (CONTRIBUTING section 11)"
            ]
        );
    }

    #[test]
    fn expressions_are_read_as_spdx_writes_them() {
        // Partition: OR met by one side, AND by both, WITH by its licence,
        // cargo's old slash, parentheses; malformed: unclosed, trailing.
        let allowed = set(&["MIT", "Apache-2.0"]);
        assert_eq!(satisfiable("MIT OR Apache-2.0", &set(&["MIT"])), Ok(true));
        assert_eq!(satisfiable("MIT AND LGPL-3.0+", &set(&["MIT"])), Ok(false));
        assert_eq!(
            satisfiable(
                "(MIT OR GPL-3.0-only) AND Apache-2.0 WITH LLVM-exception",
                &allowed
            ),
            Ok(true)
        );
        assert_eq!(
            satisfiable("MIT/Apache-2.0", &set(&["Apache-2.0"])),
            Ok(true)
        );
        assert_eq!(
            satisfiable("LGPL-3.0+", &set(&["LGPL-3.0-or-later"])),
            Ok(true)
        );
        assert_eq!(
            satisfiable("(MIT", &allowed),
            Err(Unread::Ended("(MIT".to_owned()))
        );
        assert_eq!(
            satisfiable("(MIT MIT", &allowed),
            Err(Unread::Unclosed("(MIT MIT".to_owned()))
        );
        assert_eq!(
            satisfiable("MIT MIT", &allowed),
            Err(Unread::Left("MIT MIT".to_owned()))
        );
        assert_eq!(satisfiable("", &allowed), Err(Unread::Ended(String::new())));
        assert_eq!(
            identifiers("(MIT OR LGPL-3.0+) AND Apache-2.0 WITH LLVM-exception"),
            set(&["MIT", "LGPL-3.0-or-later", "Apache-2.0"])
        );
    }

    /// Verifies: C-DEPTH-1. Technique: boundary value analysis of the
    /// nesting. Oracle: the rule -- parentheses as deep as the bound are
    /// read, one more is refused with the reader's own error, before the
    /// recursion goes deeper.
    #[test]
    fn parentheses_nest_as_deep_as_the_bound_and_no_deeper() {
        let allowed = set(&["MIT"]);
        let nested = |depth: usize| format!("{}MIT{}", "(".repeat(depth), ")".repeat(depth));
        assert_eq!(satisfiable(&nested(DEEPEST), &allowed), Ok(true));
        let deeper = nested(DEEPEST + 1);
        assert_eq!(
            satisfiable(&deeper, &allowed),
            Err(Unread::Deep(deeper.clone()))
        );
        assert_eq!(
            Unread::Deep("((MIT))".to_owned()).to_string(),
            "\"((MIT))\" nests its parentheses deeper than 32"
        );
    }

    #[test]
    fn deny_toml_s_policy_is_read() {
        let config: toml::Table = "[licenses]\nallow = [\"MIT\"]\nexceptions = [{ crate = \"a\", allow = [\"MPL-2.0\"] }, { allow = [] }]\n"
            .parse()
            .expect("TOML");
        let policy = Policy::of(&config);
        assert_eq!(policy.allowed, set(&["MIT"]));
        assert_eq!(policy.exceptions.get("a"), Some(&set(&["MPL-2.0"])));
        assert_eq!(policy.exceptions.len(), 1);
        assert_eq!(Policy::of(&toml::Table::new()), Policy::default());
    }

    /// Licence identifiers for the properties.
    const NAMES: [&str; 4] = ["MIT", "Apache-2.0", "GPL-3.0-only", "ISC"];

    /// An expression over [`NAMES`], and the truth it has where the first
    /// two are allowed.
    fn expression() -> impl Strategy<Value = (String, bool)> {
        let leaf = (0..NAMES.len()).prop_map(|index| (NAMES[index].to_owned(), index < 2));
        leaf.prop_recursive(4, 16, 2, |inner| {
            prop_oneof![
                (inner.clone(), inner.clone())
                    .prop_map(|((a, x), (b, y))| (format!("({a} AND {b})"), x && y)),
                (inner.clone(), inner)
                    .prop_map(|((a, x), (b, y))| (format!("({a} OR {b})"), x || y)),
            ]
        })
    }

    proptest! {
        #[test]
        fn an_expression_is_met_as_its_boolean_reading(case in expression()) {
            // Oracle: the expression's Boolean value over the licences
            // allowed, computed as it was built.
            let (text, truth) = case;
            prop_assert_eq!(satisfiable(&text, &set(&NAMES[..2])), Ok(truth));
        }

        #[test]
        fn any_text_is_read_without_a_panic(text in ".{0,60}") {
            let _ = satisfiable(&text, &set(&NAMES));
            let _ = identifiers(&text);
        }
    }
}
