// SPDX-License-Identifier: Apache-2.0

//! §7, a reader behind an outer layer is fuzzed past it: every fuzz
//! target says, in its `//!`, whether the product checks a layer before
//! the reader it fuzzes reads -- a checksum, an error-correcting code, a
//! MAC or an AEAD's tag, a signature -- and how a mutated input passes it
//! (learned from structure-aware fuzzing as Google's fuzzing guide teaches
//! it, whose PNG mutator writes each chunk's CRC anew, and from ntpd-rs and
//! rqrr; archreview-r28 R28-8: a partition table's entry whose end
//! overflowed stood behind two CRC32s no fuzzed input passed).
//!
//! The record is one paragraph of the target's `//!`, beside what it says
//! it reads, opened by `Checksums:` -- the rule's first words, kept for
//! every layer -- in one of four forms:
//!
//! - `Checksums: none.` -- no such layer: the format as read carries none
//!   the reader checks -- or `Checksums: none: <why>.` where a reader of
//!   such a format checks none on purpose, or a dependency none in a
//!   fuzzing build;
//! - ``Checksums: <which>, recomputed by `<function>`.``, or ``applied by
//!   `<function>` `` where the layer is a key's -- the target applies the
//!   layer itself, computing the code or under a key of its own; it
//!   defines the function and calls it, and the rule reads both;
//! - ``Checksums: <which>; the reader behind it called directly,
//!   `<function>`.`` -- the product's reader behind the layer is a
//!   function of its own, which the target calls with the fuzzer's bytes:
//!   the rule reads the call, by the function's last name;
//! - `Checksums: <which>.` -- not yet past it, a debt that stands in
//!   `ci/fuzz-checksums.tsv` with its last day and the roadmap row whose
//!   work ends it (C-LISTS-1 holds both).
//!
//! The record is held total: every target `fuzz/Cargo.toml` builds says
//! it, once, and a row of the list names a target that does not recompute
//! what it says it carries. That the target keeps one path that hands the
//! input on unchanged, so that the checks themselves stay fuzzed, and that
//! `none` is true of the format, are the review's: no reading of a target
//! can tell what its bytes mean (decision 0279's class T: a property of the
//! inventory of the tests).

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::Visit;

use crate::lists::listed;
use crate::manifests::toml_of;
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The fuzz targets' manifest, whose `[[bin]]` tables are the targets.
const MANIFEST: &str = "fuzz/Cargo.toml";

/// The targets of checksummed formats that do not recompute them yet.
const DEBTS: &str = "ci/fuzz-checksums.tsv";

/// The word the record's paragraph opens with.
const OPENING: &str = "Checksums:";

/// The record of a format without checksums, before its full stop or the
/// colon of its why.
const NONE: &str = "none";

/// The words that name the function that applies the layer, before it in
/// backticks: one that computes the code, or one that applies a key's
/// layer under the target's own key.
const APPLIED: [&str; 2] = ["recomputed by `", "applied by `"];

/// The words that name the reader behind the layer the target calls
/// directly, before it in backticks.
const DIRECTLY: &str = "the reader behind it called directly, `";

/// What a target without its record is told.
const UNSAID: &str = "says in no paragraph of its //! whether the format it reads carries \
                      checksums: write `Checksums: none.`, or `Checksums: <which>, recomputed \
                      by `<function>`.` naming the function that takes them anew over the input \
                      before it is read, or `applied by `<function>`` for a key's layer, or \
                      `Checksums: <which>; the reader behind it called directly, `<function>`.` \
                      (\u{a7}7)";

/// The rule's id (decision 0279).
const ID: &str = "C-CHECKSUMS-1";

/// §7, a format that carries checksums is fuzzed past them.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every fuzz target says whether the product checks an outer layer -- a checksum, a \
            code, a tag, a signature -- before its reader, and one that does applies the layer \
            by a function it calls, calls the reader behind it directly, or stands as a debt",
    verifies: &[],
    // A property of the inventory of the tests (decision 0279's class T,
    // CONTRIBUTING §7): each target's record, and the debts' list, held to
    // the targets the manifest builds.
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[MANIFEST, "fuzz/targets/", DEBTS],
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a target that says nothing of its format's checksums",
            files: &[
                MANIFEST_A,
                ("fuzz/targets/read_a.rs", "//! A reader.\nfn main() {}\n"),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_a.rs",
                line: 0,
                says: "says in no paragraph of its //! whether the format it reads carries checksums",
            }]),
        },
        Breaker {
            name: "a target that says it twice",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: none.\n//!\n//! Checksums: none.\nfn main() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_a.rs",
                line: 0,
                says: "says 2 times whether its format carries checksums",
            }]),
        },
        Breaker {
            name: "a recomputation the target does not define",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: a CRC32, recomputed by `sealed`.\nfn main() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_a.rs",
                line: 3,
                says: "says its checksums are recomputed by `sealed`, which it defines not",
            }]),
        },
        Breaker {
            name: "a recomputation the target defines and never calls",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: a CRC32, recomputed by `sealed`.\n\
                     fn sealed(data: &[u8]) -> Vec<u8> { data.to_vec() }\nfn main() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_a.rs",
                line: 3,
                says: "says its checksums are recomputed by `sealed`, which it never calls",
            }]),
        },
        Breaker {
            name: "a checksummed format neither recomputed nor a debt",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: a CRC32 of each record.\nfn main() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/fuzz-checksums.tsv",
                line: 0,
                says: "lists not read_a, whose //! names checksums it does not recompute",
            }]),
        },
        Breaker {
            name: "a reader behind its layer named and never called",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: a signature; the reader behind it called \
                     directly, `read`.\nfn main() {}\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_a.rs",
                line: 3,
                says: "says the reader behind its layer, `read`, is called directly, and calls it not: hand it the fuzzer's bytes, or name the function it calls",
            }]),
        },
        Breaker {
            name: "a debt for a target that recomputes",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: a CRC32, recomputed by `sealed`.\n\
                     fn sealed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                     fn main() { let _ = sealed(&[]); }\n",
                ),
                (
                    DEBTS,
                    "# kind: exceptions\n# columns:\ttarget\twhy\n\
                     read_a\tuntil: 2027-01-31\trow: M0.8\tnot yet\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/fuzz-checksums.tsv",
                line: 3,
                says: "names read_a, whose //! says its layer is passed -- applied, or its reader called directly -- or that it carries none: take the row off",
            }]),
        },
        Breaker {
            name: "a debt for a target the manifest does not build",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: none.\nfn main() {}\n",
                ),
                (
                    DEBTS,
                    "# kind: exceptions\n# columns:\ttarget\twhy\n\
                     read_gone\tuntil: 2027-01-31\trow: M0.8\tnot yet\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/fuzz-checksums.tsv",
                line: 3,
                says: "names read_gone, which fuzz/Cargo.toml builds not",
            }]),
        },
        Breaker {
            name: "a target the manifest builds from no file",
            files: &[MANIFEST_A, EMPTY],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 0,
                says: "builds read_a from fuzz/targets/read_a.rs, which the tree does not hold",
            }]),
        },
        Breaker {
            name: "a target the manifest names without its path",
            files: &[
                (
                    MANIFEST,
                    "[package]\nname = \"f\"\n\n[[bin]]\nname = \"read_a\"\n",
                ),
                EMPTY,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 0,
                says: "has a [[bin]] without its name or its path",
            }]),
        },
        Breaker {
            name: "no list of the debts",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: none.\nfn main() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/fuzz-checksums.tsv",
                line: 0,
                says: "is not there",
            }]),
        },
        Breaker {
            name: "no manifest of the fuzz targets",
            files: &[EMPTY],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 0,
                says: "fuzz/Cargo.toml is not there",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a format without checksums, one recomputed, and a debt",
            files: &[
                (
                    MANIFEST,
                    "[package]\nname = \"f\"\n\n[[bin]]\nname = \"read_a\"\npath = \"targets/read_a.rs\"\n\n\
                     [[bin]]\nname = \"read_b\"\npath = \"targets/read_b.rs\"\n\n\
                     [[bin]]\nname = \"read_c\"\npath = \"targets/read_c.rs\"\n",
                ),
                (
                    "fuzz/targets/read_a.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A reader of lines.\n//!\n\
                     //! Checksums: none.\nfn main() {}\n",
                ),
                (
                    "fuzz/targets/read_b.rs",
                    "//! A reader of a table.\n//!\n//! Checksums: the CRC32 of its header,\n\
                     //! recomputed by `sealed` over the input, which is read as it is too.\n\
                     fn sealed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                     fn exercise(data: &[u8]) { let _ = data; let _ = sealed(data); }\n\
                     fn main() { exercise(&[]); }\n",
                ),
                (
                    "fuzz/targets/read_c.rs",
                    "//! A reader of an archive.\n//!\n//! Checksums: the CRC32 of each member.\n\
                     fn main() {}\n",
                ),
                (
                    DEBTS,
                    "# kind: exceptions\n# columns:\ttarget\twhy\n\
                     read_c\tuntil: 2027-01-31\trow: M0.8\tthe members' CRC32s, not yet\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a recomputation called in the fuzzing harness's macro",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: a CRC32, recomputed by `sealed`.\n\
                     fn sealed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                     fn main() { afl::fuzz!(|data: &[u8]| { let _ = read(&sealed(data)); }); }\n",
                ),
                EMPTY,
            ],
            links: &[],
        },
        Case {
            name: "a sealed store's reader called directly, and a tag applied under a key",
            files: &[
                (
                    MANIFEST,
                    "[package]\nname = \"f\"\n\n[[bin]]\nname = \"read_a\"\npath = \"targets/read_a.rs\"\n\n\
                     [[bin]]\nname = \"read_b\"\npath = \"targets/read_b.rs\"\n",
                ),
                (
                    "fuzz/targets/read_a.rs",
                    "//! A store.\n//!\n//! Checksums: its seal, an AEAD's tag; the reader behind \
                     it called directly, `read`.\n\
                     fn main() { let _ = store::Store::read(&[]); }\n",
                ),
                (
                    "fuzz/targets/read_b.rs",
                    "//! A packet.\n//!\n//! Checksums: its MAC, applied by `signed` under the \
                     target's own key.\nfn signed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                     fn main() { let _ = signed(&[]); }\n",
                ),
                EMPTY,
            ],
            links: &[],
        },
        Case {
            name: "a recomputation called as a method's argument, in a closure",
            files: &[
                MANIFEST_A,
                (
                    "fuzz/targets/read_a.rs",
                    "//! A reader.\n//!\n//! Checksums: a CRC32, recomputed by `sealed`.\n\
                     #![forbid(unsafe_code)]\n\
                     fn sealed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                     fn main() { (|| ())(); [1u8].iter().for_each(|_| drop(sealed(&[]))); }\n",
                ),
                EMPTY,
            ],
            links: &[],
        },
    ]),
};

/// A manifest of one target, `read_a`.
const MANIFEST_A: (&str, &str) = (
    MANIFEST,
    "[package]\nname = \"f\"\n\n[[bin]]\nname = \"read_a\"\npath = \"targets/read_a.rs\"\n",
);

/// The list of debts, without a row.
const EMPTY: (&str, &str) = (DEBTS, "# kind: exceptions\n# columns:\ttarget\twhy\n");

/// What a target says of its format's checksums.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Said {
    /// None the reader checks.
    None,
    /// Some, taken anew by the function it names, or applied by it under
    /// the target's own key.
    Recomputed,
    /// Some, before a reader the target calls directly.
    Direct,
    /// Some, not yet taken anew: a debt.
    Owed,
}

/// The record of the target at `path`, holding `bytes`: what it says, or
/// why it says it not.
fn said(path: &str, bytes: &[u8]) -> Result<Said, Finding> {
    let file = syntax::read(path, bytes, ID)?;
    let unsaid = |message: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    let paragraphs = paragraphs(&file);
    let records: Vec<&(String, usize)> = paragraphs
        .iter()
        .filter(|(text, _)| text.starts_with(OPENING))
        .collect();
    let [(record, line)] = records.as_slice() else {
        return Err(if records.is_empty() {
            unsaid(UNSAID.to_owned())
        } else {
            unsaid(format!(
                "says {} times whether its format carries checksums: keep one paragraph `{OPENING}`",
                records.len()
            ))
        });
    };
    let record = record.strip_prefix(OPENING).unwrap_or(record).trim();
    if record
        .strip_prefix(NONE)
        .is_some_and(|rest| rest == "." || rest.starts_with(": "))
    {
        return Ok(Said::None);
    }
    let named = |after: &str| -> String { after.chars().take_while(|each| *each != '`').collect() };
    let mut found = Functions::default();
    found.visit_file(&file);
    if let Some((_, after)) = record.split_once(DIRECTLY) {
        let name = named(after);
        if !found.called.contains(&name) {
            return Err(Finding {
                line: *line,
                ..unsaid(format!(
                    "says the reader behind its layer, `{name}`, is called directly, and calls it \
                     not: hand it the fuzzer's bytes, or name the function it calls"
                ))
            });
        }
        return Ok(Said::Direct);
    }
    let Some(after) = APPLIED
        .iter()
        .find_map(|words| record.split_once(words).map(|(_, after)| after))
    else {
        return Ok(Said::Owed);
    };
    let name = named(after);
    if !found.defined.contains(&name) {
        return Err(Finding {
            line: *line,
            ..unsaid(format!(
                "says its checksums are recomputed by `{name}`, which it defines not: define the \
                 function that takes them anew over the input, or name the one that does"
            ))
        });
    }
    if !found.called.contains(&name) {
        return Err(Finding {
            line: *line,
            ..unsaid(format!(
                "says its checksums are recomputed by `{name}`, which it never calls: hand the \
                 reader the input as `{name}` returns it, and keep one path that hands it on \
                 unchanged"
            ))
        });
    }
    Ok(Said::Recomputed)
}

/// The paragraphs of `file`'s `//!`, each its words joined by spaces and
/// the line it begins on.
fn paragraphs(file: &syn::File) -> Vec<(String, usize)> {
    let mut lines: Vec<(String, usize)> = Vec::new();
    // A file's attributes are its inner ones, `//!` among them.
    for attribute in &file.attrs {
        if let syn::Meta::NameValue(pair) = &attribute.meta
            && pair.path.is_ident("doc")
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) = &pair.value
        {
            // Split, not `lines()`: an empty `//!` is a line of its own,
            // the blank one that ends a paragraph.
            let line = syntax::place(text.span()).0;
            lines.extend(
                text.value()
                    .split('\n')
                    .map(|each| (each.trim().to_owned(), line)),
            );
        }
    }
    // The paragraphs, each its words and the line it begins on.
    let mut paragraphs: Vec<(String, usize)> = Vec::new();
    let mut open = false;
    for (text, line) in lines {
        if text.is_empty() {
            open = false;
        } else if let (true, Some(last)) = (open, paragraphs.last_mut()) {
            last.0.push(' ');
            last.0.push_str(&text);
        } else {
            paragraphs.push((text, line));
            open = true;
        }
    }
    paragraphs
}

/// The functions a file defines and those it calls, by their last name:
/// what this rule reads of a target, and what the rule over the outermost
/// readers ([`crate::outermost`]) reads of a raw target's calls.
#[derive(Debug, Default)]
pub(crate) struct Functions {
    /// Every function defined, at any depth.
    defined: BTreeSet<String>,
    /// Every function called, by a path or as a method.
    pub(crate) called: BTreeSet<String>,
}

impl<'a> Visit<'a> for Functions {
    fn visit_item_fn(&mut self, item: &'a syn::ItemFn) {
        self.defined.insert(item.sig.ident.to_string());
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && let Some(last) = path.path.segments.last()
        {
            self.called.insert(last.ident.to_string());
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'a syn::ExprMethodCall) {
        self.called.insert(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'a syn::Macro) {
        self.read_tokens(mac.tokens.clone());
    }
}

impl Functions {
    /// The functions a macro's body defines and calls, read from its tokens
    /// as no syntax tree holds them -- the fuzzing harness's `fuzz!`, whose
    /// closure is the target's body: a name before parentheses is a call,
    /// or a definition after `fn`.
    fn read_tokens(&mut self, tokens: TokenStream) {
        let mut after_fn = false;
        let mut name: Option<String> = None;
        for token in tokens {
            match token {
                TokenTree::Ident(ident) => {
                    let text = ident.to_string();
                    if after_fn {
                        self.defined.insert(text);
                        after_fn = false;
                        name = None;
                    } else {
                        after_fn = text == "fn";
                        name = Some(text);
                    }
                }
                TokenTree::Group(group) => {
                    if group.delimiter() == Delimiter::Parenthesis
                        && let Some(called) = name.take()
                    {
                        self.called.insert(called);
                    }
                    self.read_tokens(group.stream());
                    after_fn = false;
                    name = None;
                }
                TokenTree::Punct(_) | TokenTree::Literal(_) => {
                    after_fn = false;
                    name = None;
                }
            }
        }
    }
}

/// Every target of `tree`'s fuzz manifest whose record is wrong, or that a
/// debt names wrongly.
fn check(tree: &Tree) -> Vec<Finding> {
    let manifest = match toml_of(tree, MANIFEST, ID) {
        Ok(manifest) => manifest,
        Err(finding) => return vec![finding],
    };
    let mut findings = Vec::new();
    let mut owed: BTreeSet<String> = BTreeSet::new();
    let mut targets: BTreeSet<String> = BTreeSet::new();
    let bins = manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .map_or_default(Vec::as_slice);
    for bin in bins {
        let name = bin.get("name").and_then(toml::Value::as_str);
        let file = bin.get("path").and_then(toml::Value::as_str);
        let (Some(name), Some(file)) = (name, file) else {
            findings.push(finding(
                MANIFEST,
                0,
                "has a [[bin]] without its name or its path: name both, as every target does"
                    .to_owned(),
            ));
            continue;
        };
        let path = format!("fuzz/{file}");
        targets.insert(name.to_owned());
        let Some(bytes) = tree.file(&path) else {
            findings.push(finding(
                MANIFEST,
                0,
                format!("builds {name} from {path}, which the tree does not hold"),
            ));
            continue;
        };
        match said(&path, bytes) {
            Ok(Said::Owed) => {
                owed.insert(name.to_owned());
            }
            Ok(Said::None | Said::Recomputed | Said::Direct) => {}
            Err(wrong) => findings.push(wrong),
        }
    }
    let Some(debts) = tree.file(DEBTS) else {
        findings.push(finding(
            DEBTS,
            0,
            "is not there: it lists the fuzz targets of checksummed formats that do not \
             recompute them yet, a header alone where none is"
                .to_owned(),
        ));
        return findings;
    };
    let rows = listed(&String::from_utf8_lossy(debts));
    let listed_targets: BTreeSet<&str> = rows
        .iter()
        .filter_map(|row| row.named.first().map(String::as_str))
        .collect();
    for (row, target) in rows
        .iter()
        .filter_map(|row| row.named.first().map(|target| (row, target)))
    {
        if !targets.contains(target) {
            findings.push(finding(
                DEBTS,
                row.line,
                format!("names {target}, which fuzz/Cargo.toml builds not: take the row off"),
            ));
        } else if !owed.contains(target) {
            findings.push(finding(
                DEBTS,
                row.line,
                format!(
                    "names {target}, whose //! says its layer is passed -- applied, or its \
                     reader called directly -- or that it carries none: take the row off"
                ),
            ));
        }
    }
    for target in owed
        .iter()
        .filter(|target| !listed_targets.contains(target.as_str()))
    {
        findings.push(finding(
            DEBTS,
            0,
            format!(
                "lists not {target}, whose //! names checksums it does not recompute: recompute \
                 them in the target, `recomputed by `<function>``, or list it with its last day \
                 and the row whose work ends it"
            ),
        ));
    }
    findings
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
    use super::{Said, said};

    /// Verifies: REQ-CI-669. Technique: partition over the record's four
    /// forms and its wrong ones -- none, recomputed or applied by a function
    /// defined and called, the reader behind the layer called directly,
    /// owed, absent, twice, a function undefined, uncalled, a reader
    /// named and not called.
    /// Oracle: specification (CONTRIBUTING §7's grammar of the record).
    #[test]
    fn a_target_s_record_is_read_in_its_four_forms() {
        let read = |text: &str| said("fuzz/targets/read_a.rs", text.as_bytes());
        assert_eq!(
            read("//! A reader.\n//!\n//! Checksums: none.\nfn main() {}\n"),
            Ok(Said::None)
        );
        assert_eq!(
            read("//! Checksums: none: its CRC is not read, as PDF readers do.\nfn main() {}\n"),
            Ok(Said::None)
        );
        assert_eq!(
            read(
                "//! A reader.\n//!\n//! Checksums: a CRC32 over\n//! its header, recomputed by \
                 `sealed`.\nfn sealed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                 fn main() { let _ = sealed(&[]); }\n"
            ),
            Ok(Said::Recomputed)
        );
        // Defined and called in the harness's macro, whose body is tokens.
        assert_eq!(
            read(
                "//! Checksums: a CRC32, recomputed by `sealed`.\n\
                 fn main() { afl::fuzz!(|data: &[u8]| {\n\
                 fn sealed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                 let _ = read(&sealed(data)); }); }\n"
            ),
            Ok(Said::Recomputed)
        );
        // Called only in the harness's macro, whose body is tokens.
        assert_eq!(
            read(
                "//! Checksums: a CRC32, recomputed by `sealed`.\n\
                 fn sealed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                 fn main() { afl::fuzz!(|data: &[u8]| { let _ = read(&sealed(data)); }); }\n"
            ),
            Ok(Said::Recomputed)
        );
        assert_eq!(
            read(
                "//! Checksums: a MAC, applied by `signed` under the target's own key.\n\
                 fn signed(data: &[u8]) -> Vec<u8> { data.to_vec() }\n\
                 fn main() { let _ = signed(&[]); }\n"
            ),
            Ok(Said::Recomputed)
        );
        // The reader behind the layer, called by its path's last name.
        assert_eq!(
            read(
                "//! Checksums: a signature; the reader behind it called directly,\n//! `read`.\n\
                 fn main() { let _ = release::read(\"\"); }\n"
            ),
            Ok(Said::Direct)
        );
        assert_eq!(
            read("//! A reader.\n//!\n//! Checksums: a CRC32 of each record.\nfn main() {}\n"),
            Ok(Said::Owed)
        );
        // A record that begins as `none` and says more is no `none`.
        assert_eq!(
            read("//! Checksums: nonesuch CRC.\nfn main() {}\n"),
            Ok(Said::Owed)
        );
        for (text, says) in [
            ("//! A reader.\nfn main() {}\n", "says in no paragraph"),
            (
                "//! Checksums: none.\n//!\n//! Checksums: none.\nfn main() {}\n",
                "says 2 times",
            ),
            (
                "//! Checksums: a CRC32, recomputed by `sealed`.\nfn main() {}\n",
                "which it defines not",
            ),
            (
                "//! Checksums: a tag; the reader behind it called directly, `read`.\n\
                 fn read() {}\nfn main() {}\n",
                "and calls it not",
            ),
            (
                "//! Checksums: a CRC32, recomputed by `sealed`.\nfn sealed() {}\nfn main() {}\n",
                "which it never calls",
            ),
            // Named in the macro, never called there.
            (
                "//! Checksums: a CRC32, recomputed by `sealed`.\nfn sealed() {}\n\
                 fn main() { afl::fuzz!(|data: &[u8]| { let _ = (sealed, data); }); }\n",
                "which it never calls",
            ),
        ] {
            let wrong = read(text).expect_err(text);
            assert!(wrong.message.contains(says), "{text}: {}", wrong.message);
        }
    }
}
