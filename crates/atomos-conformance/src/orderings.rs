// SPDX-License-Identifier: Apache-2.0

//! §7a rule 13, the concurrency row: every atomic ordering weaker than
//! `SeqCst` says why, where it is written.
//!
//! Class P (positive, decision 0279): the rule states what each such site
//! has -- its reason -- and a site without one is a finding. A site is a
//! path `Ordering::Relaxed`, `Ordering::Acquire`, `Ordering::Release` or
//! `Ordering::AcqRel`, or one of the four words alone in a file that brings
//! it in from `Ordering` by a `use`, anywhere in a Rust file of the crates
//! or the fuzz targets -- in a macro's tokens too -- but the `use` itself.
//! Its reason is a line comment in its one form -- `// Ordering: `, the
//! orderings it explains (one or more of the four, parted by `, `), ` -- `
//! and why -- in the block of line comments directly above the site's own
//! line, or above the
//! innermost statement, match arm, or constant or static item that holds
//! it -- a reason above a statement reaches no statement within it; and a
//! statement that holds a site shares the reason of the statement before
//! it in its block, where that one holds a site and has its reason --
//! consecutive statements that use atomics the same way say why once. A
//! `use` that renames the atomics' `Ordering` or a weaker ordering hides
//! its sites, and is a finding of its own. A constant or static of an
//! ordering says why where it is defined; its uses are no sites.
//! `SeqCst` needs no reason: it is the ordering that holds whatever the
//! threads do.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: whether the reason is true; review holds that, as rule 16's
//! checklist asks.

use std::collections::BTreeSet;

use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::flat::{Stream, Token};
use crate::syntax::{self, is_punct, is_rust, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-ORDERING-1";

/// The crates and the fuzz targets: every Rust file a site may be in.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// The places within a crate that hold data, not code it compiles (§5d
/// rule 32).
const DATA: &[&str] = &["tests/fixtures/", "tests/golden/"];

/// The orderings weaker than `SeqCst`.
const WEAKER: [&str; 4] = ["AcqRel", "Acquire", "Relaxed", "Release"];

/// What begins a reason.
const REASON: &str = "// Ordering: ";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every atomic ordering weaker than SeqCst has its reason, a comment `// Ordering: \
            <ordering> -- <why>` directly above its line or the innermost statement, arm or item \
            that holds it",
    verifies: &[],
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a relaxed load without a reason",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(a: &AtomicBool) -> bool {\n    a.load(Ordering::Relaxed)\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "the ordering Relaxed, weaker than SeqCst, without its reason",
            }]),
        },
        Breaker {
            name: "a reason parted from its statement by a blank line",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(a: &AtomicU64) {\n    // Ordering: Release -- a count read once the threads \
                 are \
                 joined.\n\n    a.fetch_add(1, Ordering::Release);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 4,
                says: "the ordering Release, weaker than SeqCst, without its reason",
            }]),
        },
        Breaker {
            name: "an ordering brought in bare by a use, without a reason",
            files: &[(
                "crates/atomos-a/tests/count.rs",
                "use std::sync::atomic::Ordering::{AcqRel, SeqCst};\nfn f(a: &AtomicU64) {\n    \
                 a.fetch_add(1, AcqRel);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/count.rs",
                line: 3,
                says: "the ordering AcqRel, weaker than SeqCst, without its reason",
            }]),
        },
        Breaker {
            name: "an ordering in a macro's tokens without a reason",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(a: &AtomicBool) {\n    assert!(a.load(Ordering::Acquire));\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "the ordering Acquire, weaker than SeqCst, without its reason",
            }]),
        },
        Breaker {
            name: "a statement after one that names no ordering, which shares no reason",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(a: &AtomicBool) {\n    // Ordering: Relaxed -- a flag that publishes \
                 nothing.\n    \
                 a.store(true, Ordering::Relaxed);\n    let b = 1;\n    \
                 a.store(b == 1, Ordering::Relaxed);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 5,
                says: "the ordering Relaxed, weaker than SeqCst, without its reason",
            }]),
        },
        Breaker {
            name: "a reason above a function rather than its statement",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "// Ordering: Relaxed -- a flag that publishes nothing.\nfn f(a: &AtomicBool) \
                 {\n    \
                 a.store(true, Ordering::Relaxed);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "the ordering Relaxed, weaker than SeqCst, without its reason",
            }]),
        },
        Breaker {
            name: "a reason above a statement that encloses the one naming the ordering",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(stop: &AtomicBool) {\n    // Ordering: Relaxed -- a stop flag only \
                 polled.\n    \
                 std::thread::scope(|scope| {\n        scope.spawn(|| {\n            while \
                 !stop.load(Ordering::Relaxed) {}\n        });\n    });\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 5,
                says: "the ordering Relaxed, weaker than SeqCst, without its reason",
            }]),
        },
        Breaker {
            name: "the atomics' Ordering brought in under another name",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "use std::sync::atomic::Ordering as Order;\nfn f(a: &AtomicBool) -> bool {\n    \
                 a.load(Order::SeqCst)\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "Ordering brought in under another name, which hides its orderings from this rule",
            }]),
        },
        Breaker {
            name: "a reason out of its form, naming no ordering before why",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(a: &AtomicBool) {\n    // Ordering: a flag that publishes nothing.\n    \
                 a.store(true, Ordering::Relaxed);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "the ordering Relaxed, weaker than SeqCst, without its reason",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-a/src/lib.rs", "fn f( { Ordering::Relaxed\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a reason directly above its statement, the second sharing it",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(a: &AtomicU64, b: &AtomicU64) {\n    // Ordering: Relaxed -- counts read \
                 once the \
                 threads\n    // are joined, which orders them.\n    #[expect(unused, reason = \
                 \"a test\")]\n    a.fetch_add(1, Ordering::Relaxed);\n    \
                 b.fetch_add(1, Ordering::Relaxed);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a reason above the innermost statement that names the ordering, in a closure",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(stop: &AtomicBool) {\n    std::thread::scope(|scope| {\n        \
                 scope.spawn(|| {\n            // Ordering: Relaxed -- a stop flag only \
                 polled.\n            \
                 while !stop.load(Ordering::Relaxed) {}\n        });\n    });\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a static's initialiser, a macro's tokens and a bare use, each with its reason",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "use std::sync::atomic::Ordering::Release;\n// Ordering: Acquire -- the order a \
                 test \
                 reads.\nconst ORDER: Ordering = Ordering::Acquire;\nfn f(a: &AtomicBool) {\n    \
                 // Ordering: Release -- paired with ORDER's load.\n    assert!(a.swap(true, \
                 Release));\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a reason above a match arm, and above an ordering's own line in a macro's item",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(a: &AtomicBool, key: &str) -> Option<bool> {\n    match key {\n        // \
                 Ordering: Relaxed -- a flag that publishes nothing.\n        \"used\" => \
                 Some(\n            \
                 a.load(Ordering::Relaxed),\n        ),\n        _ => None,\n    }\n}\n\
                 std::thread_local! {\n    // Ordering: Relaxed -- a sequence that only makes \
                 numbers \
                 unique.\n    static THREAD: u64 = NEXT.fetch_add(1, Ordering::Relaxed);\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a static, an associated constant and a glob's bare ordering, each reasoned",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "use std::sync::atomic::Ordering::*;\n// Ordering: Acquire -- the order a test \
                 reads.\n\
                 static ORDER: Ordering = Acquire;\nstruct S;\nimpl S {\n    // Ordering: Release \
                 -- paired \
                 with ORDER.\n    const WRITE: Ordering = Release;\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "SeqCst and the comparison's orderings need no reason",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn f(a: &AtomicBool, x: u8) -> bool {\n    a.store(true, Ordering::SeqCst);\n    \
                 x.cmp(&1) == std::cmp::Ordering::Less\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate's data, which is no code",
            files: &[(
                "crates/atomos-a/tests/fixtures/f.rs",
                "fn f() { a.load(Ordering::Relaxed) }\n",
            )],
            links: &[],
        },
    ]),
};

/// Every ordering weaker than `SeqCst` without its reason in the crates and
/// the fuzz targets.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let within = within_crate(path);
        if !is_rust(path) || DATA.iter().any(|data| within.starts_with(data)) {
            continue;
        }
        // A site names one of the four, a rename `Ordering` or one of them:
        // a file with none of the five words has neither.
        let named = |word: &str| {
            bytes
                .windows(word.len())
                .any(|window| window == word.as_bytes())
        };
        if !WEAKER.iter().chain(&["Ordering"]).any(|word| named(word)) {
            continue;
        }
        // Its syntax tree and its tokens: a file that parses lexes.
        let read = syntax::read(path, bytes, ID).and_then(|file| {
            syntax::lexed(path, bytes, ID).map(|(text, tokens)| (file, text, tokens))
        });
        let (file, text, tokens) = match read {
            Ok(read) => read,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let lines: Vec<&str> = text.lines().collect();
        let mut uses = Uses::default();
        uses.visit_file(&file);
        findings.extend(uses.renamed.iter().map(|(line, column, word)| Finding {
            path: path.to_owned(),
            line: *line,
            column: *column,
            rule: ID,
            message: format!(
                "{word} brought in under another name, which hides its orderings from this \
                 rule: bring it in by its own name"
            ),
        }));
        let mut sites = Vec::new();
        found(tokens.stream(), uses.bare, &mut sites);
        sites.retain(|(line, _, _)| !uses.lines.contains(line));
        if sites.is_empty() {
            continue;
        }
        let mut reasons = Reasons {
            lines: &lines,
            sites: sites.iter().map(|(line, _, _)| *line).collect(),
            holders: Vec::new(),
            depth: 0,
        };
        reasons.visit_file(&file);
        findings.extend(
            sites
                .into_iter()
                .filter(|(line, _, _)| !reasons.reasoned(*line) && !reasons.held(*line))
                .map(|(line, column, word)| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message: format!(
                        "the ordering {word}, weaker than SeqCst, without its reason: a line \
                         comment `{REASON}<ordering> -- <why>` directly above its line or the \
                         innermost statement that holds it, or SeqCst"
                    ),
                }),
        );
    }
    findings
}

/// Whether `comment`, a line comment, is a reason in its one form:
/// `// Ordering: `, the orderings it explains -- one or more of the four,
/// parted by `, ` -- then ` -- ` and why.
fn in_form(comment: &str) -> bool {
    comment
        .strip_prefix(REASON)
        .and_then(|reason| reason.split_once(" -- "))
        .is_some_and(|(orderings, why)| {
            !why.trim().is_empty()
                && orderings
                    .split(", ")
                    .all(|ordering| WEAKER.contains(&ordering))
        })
}

/// Each site in `tokens` -- its line, its column and its word -- into
/// `sites`: a weaker ordering after `Ordering ::`, or alone where `bare`.
fn found(tokens: Stream<'_>, bare: bool, sites: &mut Vec<(usize, usize, String)>) {
    let tokens: Vec<Token<'_>> = tokens.into_iter().collect();
    for (at, token) in tokens.iter().enumerate() {
        match token {
            Token::Group(group) => found(group.stream(), bare, sites),
            Token::Ident(word) if WEAKER.iter().any(|weaker| word == weaker) => {
                let pathed = at >= 3
                    && is_punct(tokens.get(at - 1), ':')
                    && is_punct(tokens.get(at - 2), ':')
                    && matches!(&tokens[at - 3], Token::Ident(before) if before == "Ordering");
                let alone = !is_punct(at.checked_sub(1).and_then(|before| tokens.get(before)), ':');
                if pathed || (bare && alone) {
                    let (line, column) = syntax::place(word.span());
                    sites.push((line, column, word.to_string()));
                }
            }
            _ => {}
        }
    }
}

/// What a file's `use` items say of the orderings: whether one brings a
/// weaker ordering in bare, the renames that would hide one, and the lines
/// every `use` is on, whose words are no sites.
#[derive(Default)]
struct Uses {
    /// Whether an ordering weaker than `SeqCst` is named bare.
    bare: bool,
    /// Each rename of the atomics' `Ordering` or of a weaker ordering: its
    /// line, its column and what it renames.
    renamed: Vec<(usize, usize, String)>,
    /// The lines of the file's `use` items.
    lines: BTreeSet<usize>,
}

impl Visit<'_> for Uses {
    fn visit_item_use(&mut self, item: &syn::ItemUse) {
        let span = item.span();
        self.lines.extend(span.start().line..=span.end().line);
        self.read(&item.tree, false, false);
    }
}

impl Uses {
    /// What `tree`, a `use`'s, brings in, `atomic` where its path went
    /// through a module `atomic` and `below` where it stands beneath
    /// `Ordering`: a name of the four or a glob brings a weaker ordering in
    /// bare; a rename of `Ordering` beneath `atomic`, or of one of the four,
    /// is noted.
    fn read(&mut self, tree: &syn::UseTree, atomic: bool, below: bool) {
        let weaker = |name: &syn::Ident| WEAKER.iter().any(|weaker| name == weaker);
        match tree {
            syn::UseTree::Path(path) => self.read(
                &path.tree,
                atomic || path.ident == "atomic",
                path.ident == "Ordering",
            ),
            syn::UseTree::Name(name) => self.bare |= below && weaker(&name.ident),
            syn::UseTree::Rename(rename) => {
                let hidden =
                    (atomic && rename.ident == "Ordering") || (below && weaker(&rename.ident));
                if hidden {
                    let (line, column) = syntax::place(rename.ident.span());
                    self.renamed.push((line, column, rename.ident.to_string()));
                }
            }
            syn::UseTree::Glob(_) => self.bare |= below,
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.read(item, atomic, below);
                }
            }
        }
    }
}

/// Where each site's reason may stand: every statement, match arm, and
/// constant or static item, by its lines, whether a reason stands above it
/// or it shares the reason of the statement before it, and how deep it
/// lies -- a site's reason is its innermost holder's.
struct Reasons<'a> {
    /// The file's lines.
    lines: &'a [&'a str],
    /// The lines of the file's sites.
    sites: BTreeSet<usize>,
    /// Every holder: its first and last line, whether it has its reason,
    /// and its depth among the holders that enclose it.
    holders: Vec<(usize, usize, bool, usize)>,
    /// The depth of the holder being read.
    depth: usize,
}

impl Reasons<'_> {
    /// Whether the block of line comments directly above `line` holds a
    /// reason.
    fn reasoned(&self, line: usize) -> bool {
        self.lines
            .get(..line.saturating_sub(1))
            .unwrap_or_default()
            .iter()
            .rev()
            .map(|above| above.trim_start())
            .take_while(|above| above.starts_with("//") && !above.starts_with("///"))
            .any(in_form)
    }

    /// Whether a site is on the lines from `first` to `last`.
    fn holds(&self, first: usize, last: usize) -> bool {
        self.sites.range(first..=last).next().is_some()
    }

    /// Whether the innermost holders of `line` -- those deepest among the
    /// ones whose lines hold it -- have a reason, one of them at least.
    fn held(&self, line: usize) -> bool {
        let holding = || {
            self.holders
                .iter()
                .filter(move |(first, last, _, _)| (*first..=*last).contains(&line))
        };
        holding()
            .map(|(_, _, _, depth)| *depth)
            .max()
            .is_some_and(|deepest| {
                holding().any(|(_, _, reasoned, depth)| *depth == deepest && *reasoned)
            })
    }

    /// `spanned`, a holder, noted with whether `shared` or a reason above it
    /// gives it its reason; and what it holds read one deeper. Gives
    /// whether it holds a site and has its reason.
    fn hold(
        &mut self,
        spanned: &impl syn::spanned::Spanned,
        shared: bool,
        within: impl FnOnce(&mut Self),
    ) -> bool {
        let span = spanned.span();
        let (first, last) = (span.start().line, span.end().line);
        let holds = self.holds(first, last);
        let reasoned = self.reasoned(first) || (holds && shared);
        self.holders.push((first, last, reasoned, self.depth));
        self.depth += 1;
        within(self);
        self.depth -= 1;
        holds && reasoned
    }
}

impl<'ast> Visit<'ast> for Reasons<'_> {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        // Whether the statement before holds a site and has its reason.
        let mut shared = false;
        for statement in &block.stmts {
            shared = self.hold(statement, shared, |reasons| reasons.visit_stmt(statement));
        }
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.hold(arm, false, |reasons| visit::visit_arm(reasons, arm));
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.hold(item, false, |reasons| {
            visit::visit_item_const(reasons, item);
        });
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.hold(item, false, |reasons| {
            visit::visit_item_static(reasons, item);
        });
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        self.hold(item, false, |reasons| {
            visit::visit_impl_item_const(reasons, item);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::RULE;

    /// Verifies: REQ-CI-772. Technique: partition. Oracle: specification (the
    /// finding's place and its word).
    #[test]
    fn a_site_without_its_reason_is_found_at_its_place_by_its_word() {
        let found = (RULE.check)(&RULE.breakers.all()[2].tree());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].path.as_str(), found[0].line, found[0].column),
            ("crates/atomos-a/tests/count.rs", 3, 20)
        );
        assert!(
            found[0]
                .message
                .starts_with("the ordering AcqRel, weaker than SeqCst,"),
            "{}",
            found[0].message
        );
    }
}
