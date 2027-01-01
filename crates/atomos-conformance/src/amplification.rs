// SPDX-License-Identifier: Apache-2.0

//! §12, an answer to a datagram is bounded by a stated factor of it
//! (C-AMPLIFICATION-1): every program of atomos's that answers, or passes
//! on, a datagram anyone on a network may send it -- no peer known before
//! it reads -- sends for it at most a stated number of times its bytes, so
//! that no stranger can make it multiply what they send toward another
//! (archreview-r123 F2-2: the mDNS reflector sent up to 7.29 times the
//! bytes it heard, its names written whole).
//!
//! The bounds are the rows of `ci/datagram-answers.tsv`, a list of data:
//! the bound as a Rust path, `<crate>::...::<item>`, of the constant or
//! function the program's code bounds its answers by; the factor, a whole
//! number; and why that factor. The list declares those three columns in
//! that order (`bound factor why`), which the rule reads each row by. The
//! rule holds each row to the tree:
//!
//! - the bound is a path of two names or more whose first begins
//!   `atomos_`, as a crate of atomos's does, named once in the list;
//! - the factor is a whole number of one or more;
//! - the crate's file of the path's module -- `src/<module>.rs` or
//!   `src/<module>/mod.rs`, `src/lib.rs` or `src/main.rs` for none -- holds
//!   a constant or a function of the bound's name at its top;
//! - a constant's value, where it is a whole number written out, is the
//!   factor, so that the list says what the code does.
//!
//! That the list names every such program -- a server that answers
//! strangers, a reflector that passes on what they say -- and that its
//! code sends no more than the bound says are the review's and the
//! program's own tests': no reading of a crate tells which of its sockets
//! a stranger reaches, nor what an answer comes to (decision 0279's class
//! P: a table matched to the tree).

use std::collections::BTreeSet;

use crate::lists::{columns_declared, listed};
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-AMPLIFICATION-1";

/// The list of the bounds.
const LIST: &str = "ci/datagram-answers.tsv";

/// The beginning of the name of a crate of atomos's, as Rust writes it.
const OURS: &str = "atomos_";

/// The columns the list declares, in the order the rule reads them.
const COLUMNS: [&str; 3] = ["bound", "factor", "why"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every bound of ci/datagram-answers.tsv is a constant or a function its crate \
            defines, a constant of the factor the row says",
    verifies: &[],
    // A table matched to the tree (decision 0279's class P): what the list
    // says each program answers within, held to the code that bounds it.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[LIST, "crates/"],
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a bound no file of its crate defines",
            files: &[
                REFLECTOR,
                (
                    LIST,
                    "# kind: data\n# columns:\tbound\tfactor\twhy\n\
                     atomos_wire::mdns::MULTIPLIED\t2\ta reflector\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 3,
                says: "names MULTIPLIED, which crates/atomos-wire/src/mdns/mod.rs defines at its top as neither a constant nor a function",
            }]),
        },
        Breaker {
            name: "a constant of another factor than its row's",
            files: &[
                REFLECTOR,
                (
                    LIST,
                    "# kind: data\n# columns:\tbound\tfactor\twhy\n\
                     atomos_wire::mdns::AMPLIFICATION\t1\ta reflector\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 3,
                says: "says 1 the factor of AMPLIFICATION, whose value in crates/atomos-wire/src/mdns/mod.rs is 2",
            }]),
        },
        Breaker {
            name: "a factor that is no whole number of one or more, and a bound of no crate of \
                   atomos's",
            files: &[
                REFLECTOR,
                (
                    LIST,
                    "# kind: data\n# columns:\tbound\tfactor\twhy\n\
                     atomos_wire::mdns::AMPLIFICATION\t0\ta reflector\n\
                     tokio::MULTIPLIED\t2\tanother's\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 3,
                    says: "says 0 the factor of atomos_wire::mdns::AMPLIFICATION, which is no whole number of one or more",
                },
                Expected {
                    path: LIST,
                    line: 4,
                    says: "names tokio::MULTIPLIED, which is no path of an item of a crate of atomos's",
                },
            ]),
        },
        Breaker {
            name: "a bound named twice",
            files: &[
                REFLECTOR,
                (
                    LIST,
                    "# kind: data\n# columns:\tbound\tfactor\twhy\n\
                     atomos_wire::mdns::AMPLIFICATION\t2\ta reflector\n\
                     atomos_wire::mdns::AMPLIFICATION\t2\tagain\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 4,
                says: "names atomos_wire::mdns::AMPLIFICATION again: one row a bound",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[REFLECTOR],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "is not there: it lists the bound of every answer atomos sends to a datagram",
            }]),
        },
        Breaker {
            name: "a list of other columns",
            files: &[REFLECTOR, (LIST, "# kind: data\n# columns:\tbound\twhy\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "not `bound factor why`: the rule reads each row's columns by their order",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a reflector's constant and a server's function, each in its module",
            files: &[
                REFLECTOR,
                (
                    "crates/atomos-clock/src/server/request.rs",
                    "/// No answer longer than its request.\n\
                     fn unamplified(reply: usize, request: usize) -> bool { reply <= request }\n",
                ),
                (
                    LIST,
                    "# kind: data\n# columns:\tbound\tfactor\twhy\n\
                     atomos_wire::mdns::AMPLIFICATION\t2\ta reflector\n\
                     atomos_clock::server::request::unamplified\t1\tno answer longer\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a list of no row",
            files: &[(LIST, "# kind: data\n# columns:\tbound\tfactor\twhy\n")],
            links: &[],
        },
    ]),
};

/// A reflector's module, its factor a constant of two.
const REFLECTOR: (&str, &str) = (
    "crates/atomos-wire/src/mdns/mod.rs",
    "/// What a datagram is multiplied by at most.\npub const AMPLIFICATION: usize = 2;\n",
);

/// Every place in `tree` where the list of the bounds says other than the
/// code, or is no list the rule reads.
fn check(tree: &Tree) -> Vec<Finding> {
    let Some(text) = tree.file(LIST) else {
        return vec![finding(
            LIST,
            0,
            "is not there: it lists the bound of every answer atomos sends to a datagram \
             anyone may send it, a header alone where none is"
                .to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(text);
    match columns_declared(&text) {
        Some(declared) if declared == COLUMNS => {}
        declared => {
            return vec![finding(
                LIST,
                0,
                format!(
                    "declares the columns {}, not `{}`: the rule reads each row's columns by \
                     their order",
                    declared.map_or_else(|| "none that read".to_owned(), |said| said.join(" ")),
                    COLUMNS.join(" ")
                ),
            )];
        }
    }
    let mut findings = Vec::new();
    let mut bounds: BTreeSet<String> = BTreeSet::new();
    for row in listed(&text) {
        let [bound, factor] = [0, 1].map(|index| row.named.get(index).cloned().unwrap_or_default());
        let at = |message: String| finding(LIST, row.line, message);
        if !bounds.insert(bound.clone()) {
            findings.push(at(format!("names {bound} again: one row a bound")));
        }
        let Some(factor) = factor.parse::<u64>().ok().filter(|factor| *factor >= 1) else {
            findings.push(at(format!(
                "says {factor} the factor of {bound}, which is no whole number of one or more: \
                 an answer is at most that many times the datagram it answers"
            )));
            continue;
        };
        let Some((file, item)) = place(&bound) else {
            findings.push(at(format!(
                "names {bound}, which is no path of an item of a crate of atomos's, \
                 `atomos_<crate>::...::<item>`"
            )));
            continue;
        };
        findings.extend(undefined(tree, &file, item, factor).map(at));
    }
    findings
}

/// The files of `bound`'s module in its crate, as the tree may hold them,
/// and the item's name; none where it is no path of a crate of atomos's.
fn place(bound: &str) -> Option<(Vec<String>, &str)> {
    let names: Vec<&str> = bound.split("::").collect();
    let (item, modules) = names.split_last()?;
    let (krate, modules) = modules.split_first()?;
    if !krate.starts_with(OURS) || names.iter().any(|name| name.is_empty()) {
        return None;
    }
    let root = format!("crates/{}/src", krate.replace('_', "-"));
    let files = if modules.is_empty() {
        vec![format!("{root}/lib.rs"), format!("{root}/main.rs")]
    } else {
        let module = modules.join("/");
        vec![
            format!("{root}/{module}.rs"),
            format!("{root}/{module}/mod.rs"),
        ]
    };
    Some((files, item))
}

/// Why the first of `files` the tree holds does not define `item` at its
/// top, or not as a constant of `factor` where its value is written out;
/// none where it does.
fn undefined(tree: &Tree, files: &[String], item: &str, factor: u64) -> Option<String> {
    let Some((path, bytes)) = files
        .iter()
        .find_map(|path| tree.file(path).map(|bytes| (path, bytes)))
    else {
        return Some(format!(
            "names {item} in {}, a file the tree does not hold",
            files.join(" or ")
        ));
    };
    let parsed = match syntax::read(path, bytes, ID) {
        Ok(parsed) => parsed,
        Err(unread) => return Some(unread.message),
    };
    for top in &parsed.items {
        match top {
            syn::Item::Fn(function) if function.sig.ident == item => return None,
            syn::Item::Const(constant) if constant.ident == item => {
                return written(&constant.expr)
                    .filter(|value| *value != factor)
                    .map(|value| {
                        format!(
                            "says {factor} the factor of {item}, whose value in {path} is \
                             {value}: the list says what the code bounds its answers by"
                        )
                    });
            }
            _ => {}
        }
    }
    Some(format!(
        "names {item}, which {path} defines at its top as neither a constant nor a function"
    ))
}

/// The whole number `expression` writes out, where it is one.
fn written(expression: &syn::Expr) -> Option<u64> {
    let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Int(literal),
        ..
    }) = expression
    else {
        return None;
    };
    literal.base10_parse().ok()
}

/// A finding of the rule at `line` of `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::{LIST, REFLECTOR, RULE};

    /// The findings of `files`: each path, line and the message's words up
    /// to the first colon.
    fn found(files: &[(&str, &str)]) -> Vec<(String, usize, String)> {
        let mut tree = crate::Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        let mut found: Vec<(String, usize, String)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| {
                let head = finding.message.split(':').next().unwrap_or_default();
                (finding.path, finding.line, head.to_owned())
            })
            .collect();
        found.sort();
        found
    }

    /// Verifies: REQ-CI-6221. Technique: partition of a row -- a constant
    /// of its factor, one of a value not written out, a function, an item
    /// the module lacks, a module the crate lacks, a constant of another
    /// factor at a crate's root, a path of no crate of atomos's. Oracle:
    /// specification. Each finding at its row's line.
    #[test]
    fn each_row_is_held_to_the_item_it_names_and_the_factor_it_says() {
        let rows = "# kind: data\n# columns:\tbound\tfactor\twhy\n\
                    atomos_wire::mdns::AMPLIFICATION\t2\tits factor\n\
                    atomos_wire::mdns::AMPLIFICATION_TOO\t3\ta constant of no value read\n\
                    atomos_wire::mdns::unamplified\t1\ta function\n\
                    atomos_wire::mdns::MISSING\t1\tnot there\n\
                    atomos_wire::gone::ITEM\t1\tno such module\n\
                    atomos_wire::ROOTED\t4\tat the crate's root\n\
                    std::LIMIT\t1\tanother's\n";
        let module = "pub const AMPLIFICATION: usize = 2;\n\
                      pub const AMPLIFICATION_TOO: usize = 1 + 2;\n\
                      fn unamplified() {}\n";
        let found = found(&[
            ("crates/atomos-wire/src/mdns.rs", module),
            (
                "crates/atomos-wire/src/lib.rs",
                "pub const ROOTED: u8 = 5;\n",
            ),
            (LIST, rows),
        ]);
        let lines: Vec<usize> = found.iter().map(|(_, line, _)| *line).collect();
        assert_eq!(lines, [6, 7, 8, 9], "{found:?}");
        assert!(found[0].2.starts_with("names MISSING"), "{found:?}");
        assert!(found[1].2.starts_with("names ITEM in"), "{found:?}");
        assert!(
            found[2].2.starts_with("says 4 the factor of ROOTED"),
            "{found:?}"
        );
        assert!(found[3].2.starts_with("names std"), "{found:?}");
    }

    /// Verifies: REQ-CI-6221. Technique: error guessing -- a row naming a
    /// module that is no Rust. Oracle: the rule's reading of the tree --
    /// what the syntax reader refuses is a finding at the row, never a
    /// pass.
    #[test]
    fn a_row_whose_module_is_no_rust_is_a_finding() {
        let list = "# kind: data\n# columns:\tbound\tfactor\twhy\n\
                    atomos_wire::mdns::AMPLIFICATION\t2\ta reflector\n";
        let found = found(&[
            (
                "crates/atomos-wire/src/mdns.rs",
                "pub const AMPLIFICATION: usize = 2\n",
            ),
            (LIST, list),
        ]);
        let lines: Vec<usize> = found.iter().map(|(_, line, _)| *line).collect();
        assert_eq!(lines, [3], "{found:?}");
    }

    /// Verifies: REQ-CI-6221. Technique: partition of a module's two
    /// files. Oracle: Rust's module layout, `src/<module>/mod.rs` beside
    /// `src/<module>.rs`.
    #[test]
    fn the_reflector_s_module_is_read_beneath_its_directory() {
        let list = "# kind: data\n# columns:\tbound\tfactor\twhy\n\
                    atomos_wire::mdns::AMPLIFICATION\t2\ta reflector\n";
        assert_eq!(found(&[REFLECTOR, (LIST, list)]), Vec::new());
    }
}
