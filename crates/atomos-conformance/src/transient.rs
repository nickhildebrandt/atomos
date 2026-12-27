// SPDX-License-Identifier: Apache-2.0

//! §3's clause on the Console's host-spawn service: one file has the
//! service manager start a transient unit -- a program the image did not
//! install as a unit.
//!
//! The service manager's `StartTransientUnit` is a typed function of the
//! one client of systemd's manager, `atomos_systemd_client::manager::
//! start_transient_unit`, and the method's name is that client's alone.
//! The clause grants the call to the Console's host service, whose shell
//! it starts outside the Console's confinement, in one file: its
//! `shell.rs`.
//!
//! [`RULE`], a positive set over the crates' code outside their tests: the
//! files that name `start_transient_unit` -- a call, a path to it, an
//! import under any name, in a macro's tokens too -- are exactly
//! [`THE_SHELL`]; and the files that write the method's name,
//! `StartTransientUnit`, in a string are exactly [`THE_CLIENT`], so that no
//! code asks the manager for one by a message of its own making. The
//! Shell's file that names no call to it is a finding as well: the set is
//! the one file, not a set it may leave.
//!
//! It reads every Rust file of a crate's code -- its `src/` and its build
//! script -- and every fuzz target, as the compiler reads it: a name as a
//! word or a raw word (`r#start_transient_unit`), the method in a string, a
//! byte string or a C string, as the bus is asked by, or as a word, as a
//! proxy's method would be called. A file the rule cannot read is a finding
//! (fail closed). Documentation comments are comments: they may name the
//! method, and a test may, which asks a fake manager.

use syn::ext::IdentExt as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_production, is_rust, is_test};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The id of the rule (decision 0279), of §3.
const ID: &str = "C-PROCESS-3";

/// The crates the rule reads, every one, and the fuzz targets.
const PLACES: &[&str] = &["crates/", "fuzz/"];

/// The one file that starts a transient unit: the Console's host service's
/// start of the person's shell.
const THE_SHELL: &str = "crates/atomos-console-host/src/shell.rs";

/// The one file that names the manager's method: the client's own.
const THE_CLIENT: &str = "crates/atomos-systemd-client/src/manager.rs";

/// The rule's own source, whose cases write what it finds.
const ITSELF: &str = "crates/atomos-conformance/src/transient.rs";

/// The client's function.
const FUNCTION: &str = "start_transient_unit";

/// The manager's method.
const METHOD: &str = "StartTransientUnit";

/// A place in a file: its line and column.
type Place = (usize, usize);

/// The reader of a Rust file: where its code outside the tests names the
/// function, and where it writes the method's name.
#[derive(Default)]
struct Reader {
    /// Where it names the function.
    calls: Vec<Place>,
    /// Where it writes the method's name.
    names: Vec<Place>,
}

impl Reader {
    /// `word`, read as the compiler reads it, noted where it is the
    /// function or the method.
    fn word(&mut self, word: &proc_macro2::Ident) {
        let read = word.unraw();
        if read == FUNCTION {
            self.calls.push(syntax::place(word.span()));
        } else if read == METHOD {
            self.names.push(syntax::place(word.span()));
        }
    }

    /// `bytes`, a literal's value at `span`, noted where it holds the
    /// method's name.
    fn literal(&mut self, bytes: &[u8], span: proc_macro2::Span) {
        if bytes
            .windows(METHOD.len())
            .any(|window| window == METHOD.as_bytes())
        {
            self.names.push(syntax::place(span));
        }
    }

    /// Every name and string in a macro's tokens.
    fn tokens(&mut self, stream: proc_macro2::TokenStream) {
        for token in stream {
            match token {
                proc_macro2::TokenTree::Ident(ident) => self.word(&ident),
                proc_macro2::TokenTree::Literal(literal)
                    if literal.to_string().contains(METHOD) =>
                {
                    self.names.push(syntax::place(literal.span()));
                }
                proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_ident(&mut self, ident: &'ast proc_macro2::Ident) {
        self.word(ident);
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        self.literal(literal.value().as_bytes(), literal.span());
    }

    fn visit_lit_byte_str(&mut self, literal: &'ast syn::LitByteStr) {
        self.literal(&literal.value(), literal.span());
    }

    fn visit_lit_cstr(&mut self, literal: &'ast syn::LitCStr) {
        self.literal(literal.value().to_bytes(), literal.span());
    }

    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        if !attribute.path().is_ident("doc") {
            visit::visit_attribute(self, attribute);
        }
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        self.tokens(invoked.tokens.clone());
        visit::visit_macro(self, invoked);
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attributes: &[syn::Attribute] = match item {
            syn::Item::Fn(function) => &function.attrs,
            syn::Item::Impl(block) => &block.attrs,
            syn::Item::Mod(module) => &module.attrs,
            _ => &[],
        };
        if !is_test(attributes) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }
}

/// The finding at `place` in `path`, saying `message`.
fn finding(path: &str, (line, column): Place, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// Every file of the crates' code but the Shell's that names the client's
/// function, every one but the client's that writes the method's name, and
/// the Shell's where it names no call.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut shell_calls = false;
    for (path, bytes) in tree.under(PLACES) {
        let code = is_production(path) || (path.starts_with("fuzz/") && is_rust(path));
        if path == ITSELF || !code {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Err(unread) => {
                findings.push(unread);
                continue;
            }
            Ok(file) => file,
        };
        let mut reader = Reader::default();
        reader.visit_file(&file);
        if path == THE_SHELL {
            shell_calls = !reader.calls.is_empty();
        } else if path != THE_CLIENT {
            findings.extend(reader.calls.into_iter().map(|place| {
                finding(
                    path,
                    place,
                    format!(
                        "starts a transient unit, a program the image did not install as a \
                         unit; {THE_SHELL} alone may, for the person's shell"
                    ),
                )
            }));
        }
        if path != THE_CLIENT {
            findings.extend(reader.names.into_iter().map(|place| {
                finding(
                    path,
                    place,
                    format!(
                        "names the service manager's {METHOD}, which {THE_CLIENT} alone \
                         names; the Shell's start is the client's {FUNCTION}"
                    ),
                )
            }));
        }
    }
    if tree.file(THE_SHELL).is_some() && !shell_calls {
        findings.push(finding(
            THE_SHELL,
            (0, 0),
            format!("starts the person's shell otherwise than by the client's {FUNCTION}"),
        ));
    }
    findings
}

/// The Shell's start, as its file makes it.
const SHELL: (&str, &str) = (
    THE_SHELL,
    "use atomos_systemd_client::manager;\n\
     pub fn start_unit(unit: &str) { manager::start_transient_unit(unit, Mode::Fail, vec![]); }",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "one file starts a transient unit, the Console's host service's shell.rs, by \
                the client's start_transient_unit, and the client alone names the method",
    verifies: &["REQ-CI-61"],
    // A positive set (decision 0279): the files that start a transient
    // unit are the one file §3 names, and the client the one that names
    // the method.
    class: Class::Positive,
    set: Set::Lint,
    // What a file is found for is the file alone, but for the Shell's that
    // names no call: the Shell's file is what every file is judged by.
    reach: Reach::File {
        kinds: &["rs"],
        context: &[THE_SHELL],
    },
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a second caller of the client's function",
            files: &[
                SHELL,
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "fn f() { atomos_systemd_client::manager::start_transient_unit(\"a\", M, v); }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "starts a transient unit, a program the image did not install",
            }]),
        },
        Breaker {
            name: "the function imported under another name",
            files: &[
                SHELL,
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "use atomos_systemd_client::manager::start_transient_unit as go;\nfn f() { go(); }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "starts a transient unit, a program the image did not install",
            }]),
        },
        Breaker {
            name: "the function named in a macro's tokens",
            files: &[
                SHELL,
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "fn f() { glib::clone!(move || manager::start_transient_unit(a, b, c)); }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "starts a transient unit, a program the image did not install",
            }]),
        },
        Breaker {
            name: "the method named by a constant of Files' launcher",
            files: &[
                SHELL,
                (
                    "crates/atomos-files/src/launcher.rs",
                    "/// The manager starts it.\npub const START: &str = \"StartTransientUnit\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-files/src/launcher.rs",
                line: 2,
                says: "names the service manager's StartTransientUnit, which",
            }]),
        },
        Breaker {
            name: "the method named in a macro's string, in the shell's launch",
            files: &[
                SHELL,
                (
                    "crates/atomos-shell/src/launch.rs",
                    "fn f() -> String { format!(\"{}\", \"StartTransientUnit\") }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-shell/src/launch.rs",
                line: 1,
                says: "names the service manager's StartTransientUnit, which",
            }]),
        },
        Breaker {
            name: "the Shell's file starting its shell by another way",
            files: &[(
                THE_SHELL,
                "pub fn start_unit(unit: &str) { manager::start_unit(unit, Mode::Fail); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: THE_SHELL,
                line: 0,
                says: "starts the person's shell otherwise than by the client's",
            }]),
        },
        Breaker {
            name: "a proxy's method called, in a byte string, a macro's tokens, a build script and \
                   a fuzz target's C string",
            files: &[
                SHELL,
                (
                    "crates/atomos-alpha/src/manager.rs",
                    "fn f(m: &Manager) {\n    m.r#start_transient_unit(\"x\");\n    let _ = b\"StartTransientUnit\";\n    call!(\"org.freedesktop.systemd1\", StartTransientUnit);\n}\n",
                ),
                (
                    "crates/atomos-alpha/build.rs",
                    "fn main() { let _ = \"StartTransientUnit\"; }\n",
                ),
                (
                    "fuzz/targets/read_unit.rs",
                    "const M: &std::ffi::CStr = c\"StartTransientUnit\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/build.rs",
                    line: 1,
                    says: "names the service manager's StartTransientUnit, which",
                },
                Expected {
                    path: "crates/atomos-alpha/src/manager.rs",
                    line: 2,
                    says: "starts a transient unit, a program the image did not install",
                },
                Expected {
                    path: "crates/atomos-alpha/src/manager.rs",
                    line: 3,
                    says: "names the service manager's StartTransientUnit, which",
                },
                Expected {
                    path: "crates/atomos-alpha/src/manager.rs",
                    line: 4,
                    says: "names the service manager's StartTransientUnit, which",
                },
                Expected {
                    path: "fuzz/targets/read_unit.rs",
                    line: 1,
                    says: "names the service manager's StartTransientUnit, which",
                },
            ]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[SHELL, ("crates/atomos-alpha/src/lib.rs", "fn f( {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the Shell's call, the client's method, and the name in comments and tests",
        files: &[
            SHELL,
            (
                THE_CLIENT,
                "pub fn start_transient_unit() { call(\"StartTransientUnit\"); }",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "//! Started by `StartTransientUnit`, `start_transient_unit`.\n\
                 /// Not `start_transient_unit`.\n\
                 pub fn f() {}\n\
                 #[cfg(test)]\nmod tests { fn g() { let _ = \"StartTransientUnit\"; } }\n\
                 #[test]\nfn h() { manager::start_transient_unit(a, b, c); }\n\
                 struct A;\n\
                 #[cfg(test)]\nimpl A { fn i() { start_transient_unit(); } }\n\
                 impl A { #[cfg(test)] fn j() { start_transient_unit(); } fn k() {} }\n\
                 fn l() { glib::clone!(move || vec![\"a\", \"b\"]); }\n",
            ),
            (
                "crates/atomos-alpha/tests/fake.rs",
                "fn f() { let _ = (\"StartTransientUnit\", start_transient_unit); }",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// The places the rule finds in `files`, each `path:line:column`.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = crate::Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (RULE.check)(&tree)
            .into_iter()
            .map(|finding| format!("{}:{}:{}", finding.path, finding.line, finding.column))
            .collect()
    }

    /// Verifies: REQ-CI-61. Technique: partition. Oracle: specification.
    /// Each spelling of the function or the method outside the files the
    /// set names is found at its own place -- a raw word, a byte string, a
    /// C string, a word in a macro's tokens, a build script, a fuzz target
    /// -- and a macro's literal and word alike.
    #[test]
    fn each_spelling_outside_the_set_is_found_at_its_place() {
        assert_eq!(
            found(RULE.breakers.all()[6].files),
            [
                "crates/atomos-alpha/build.rs:1:21",
                "crates/atomos-alpha/src/manager.rs:2:7",
                "crates/atomos-alpha/src/manager.rs:3:13",
                "crates/atomos-alpha/src/manager.rs:4:39",
                "fuzz/targets/read_unit.rs:1:28",
            ]
        );
        assert_eq!(
            found(&[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { m!(start_transient_unit, { \"a StartTransientUnit b\" }); }\n"
            )]),
            [
                "crates/atomos-alpha/src/lib.rs:1:13",
                "crates/atomos-alpha/src/lib.rs:1:37",
            ]
        );
    }

    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/src/lib.rs:1:42: starts a transient unit, a program the image \
                 did not install as a unit; crates/atomos-console-host/src/shell.rs alone may, \
                 for the person's shell (C-PROCESS-3)"
            ]
        );
        let found = (RULE.check)(&RULE.breakers.all()[3].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-files/src/launcher.rs:2:25: names the service manager's \
                 StartTransientUnit, which crates/atomos-systemd-client/src/manager.rs alone \
                 names; the Shell's start is the client's start_transient_unit \
                 (C-PROCESS-3)"
            ]
        );
        let found = (RULE.check)(&RULE.breakers.all()[5].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-console-host/src/shell.rs:0:0: starts the person's shell \
                 otherwise than by the client's start_transient_unit (C-PROCESS-3)"
            ]
        );
    }
}
