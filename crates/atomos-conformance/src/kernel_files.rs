// SPDX-License-Identifier: Apache-2.0

//! §4's one owner of a format, for the kernel's accounts of memory and of
//! the processors that admitting machines and builds reads: each file
//! named only by the files that own a reading of it today.
//!
//! A format of atomos's own code names no library, and C-TECHNOLOGIES-1
//! cannot refuse a second reader written by hand (decision 0279 §2); block
//! admissionowners found five such readers of these files that earlier
//! reviews had passed. A reader needs the file's name to open it, so the
//! name is what this rule holds (the coordinator's ruling of 2026-12-30
//! 17:40): [`RULE`], a positive set over the crates' code outside their
//! tests and the fuzz targets -- the files that write the name of a
//! control group's `memory.current`, `memory.stat`, `memory.peak` or
//! `memory.events`, or of `/proc/stat` or `/proc/meminfo`, in a string are
//! exactly those [`OWNERS`] lists for it. The list is the inventory of the
//! owners as the rule was laid, not a list of exceptions: a file that
//! needs one of the files reads it through its reader, and a new reading
//! that cannot is an owner a change adds here, which review sees. A file
//! listed that names it no more is a finding too, so that the list never
//! holds more than the files that name it.
//!
//! It reads every Rust file of a crate's code -- its `src/` and its build
//! script -- and every fuzz target, as the compiler reads it: a string, a
//! byte string or a C string, raw or not, and a literal in a macro's
//! tokens. A file's own name of a test module, `tests.rs` or one beneath a
//! `tests/` directory of its `src/`, is a test's. A name is written where it
//! stands whole: `memory.stat` neither in `memory.stats` nor in a longer
//! word, `proc/stat` at the start of the string or after a `/`, so that
//! `/proc/self/stat` and `/proc/<pid>/stat` are none. A file the rule
//! cannot read is a finding (fail closed). Documentation comments are
//! comments.

use syn::visit::{self, Visit};

use crate::syntax::{self, is_production, is_rust, is_test};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279), of §4.
const ID: &str = "C-FORMATS-4";

/// The crates the rule reads, every one, and the fuzz targets.
const PLACES: &[&str] = &["crates/", "fuzz/"];

/// The rule's own source, whose cases write what it finds.
const ITSELF: &str = "crates/atomos-conformance/src/kernel_files.rs";

/// Each file of the kernel's the rule holds, with the reader a file that
/// needs it reads it through, and the files that name it: the inventory of
/// its owners as the rule was laid (2026-12-30).
pub(crate) const OWNERS: &[(&str, &str, &[&str])] = &[
    (
        "memory.current",
        "atomos_syscall_process::control_group",
        &[
            "crates/atomos-config/src/expectations/exhaustion.rs",
            "crates/atomos-config/src/expectations/layers.rs",
            "crates/atomos-syscall-process/src/control_group/mod.rs",
        ],
    ),
    (
        "memory.stat",
        "atomos_syscall_process::control_group",
        &[
            "crates/atomos-config/src/expectations/exhaustion.rs",
            "crates/atomos-config/src/expectations/layers.rs",
            "crates/atomos-syscall-process/src/control_group/mod.rs",
        ],
    ),
    (
        "memory.peak",
        "atomos_syscall_process::control_group",
        &[
            "crates/atomos-config/src/expectations/exhaustion.rs",
            "crates/atomos-journal/src/message/update.rs",
            "crates/atomos-modules/src/updates/units/mod.rs",
            "crates/atomos-syscall-process/src/control_group/mod.rs",
        ],
    ),
    (
        "memory.events",
        "atomos_syscall_process::control_group",
        &[
            "crates/atomos-ci/src/admission/mod.rs",
            "crates/atomos-config/src/expectations/exhaustion.rs",
            "crates/atomos-config/src/expectations/layers.rs",
            "crates/atomos-syscall-process/src/control_group/mod.rs",
        ],
    ),
    (
        "proc/stat",
        "atomos_syscall_process::processor_ticks",
        &[
            "crates/atomos-ci/src/bench/host.rs",
            "crates/atomos-ci/src/programs/schedule.rs",
            "crates/atomos-ci/src/times.rs",
            "crates/atomos-cli/src/testing/admission.rs",
            "crates/atomos-engine/src/sandbox/hermetic.rs",
            "crates/atomos-hardware/src/free.rs",
            "crates/atomos-system-monitor-model/src/proc/cpu.rs",
            "crates/atomos-testkit/src/budget/held.rs",
            "crates/atomos-wayland/src/clients/machine/mod.rs",
            "crates/atomos-wayland/src/clients/machine/processors.rs",
        ],
    ),
    (
        "proc/meminfo",
        "atomos_syscall_process::meminfo",
        &[
            "crates/atomos-ci/src/machine.rs",
            "crates/atomos-ci/src/tools/mod.rs",
            "crates/atomos-config/src/expectations/exhaustion.rs",
            "crates/atomos-config/src/expectations/firewall.rs",
            "crates/atomos-config/src/expectations/kiosk.rs",
            "crates/atomos-config/src/expectations/layers.rs",
            "crates/atomos-config/src/expectations/memory.rs",
            "crates/atomos-config/src/expectations/storage/mod.rs",
            "crates/atomos-engine/src/sandbox/hermetic.rs",
            "crates/atomos-engine/src/sandbox/room.rs",
            "crates/atomos-hardware-harness/src/claims/memory.rs",
            "crates/atomos-hardware-harness/src/closing.rs",
            "crates/atomos-hardware-harness/src/starts.rs",
            "crates/atomos-hardware/src/free.rs",
            "crates/atomos-init/src/main.rs",
            "crates/atomos-system-monitor-model/src/proc/meminfo.rs",
            "crates/atomos-testd/src/answer/mod.rs",
            "crates/atomos-testd/src/arc.rs",
            "crates/atomos-testd/src/memory.rs",
        ],
    ),
];

/// Whether `text` writes the file `name` where it stands whole: not
/// within a longer word or name, and a file of `/proc` at the start or
/// after a `/`.
fn names(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        let stands_before = match before {
            None => true,
            Some(before) if name.starts_with("proc/") => before == '/',
            Some(before) => !(before.is_alphanumeric() || "_.-".contains(before)),
        };
        stands_before && !after.is_some_and(|after| after.is_alphanumeric() || "_.".contains(after))
    })
}

/// A place in a file: its line and column.
type Place = (usize, usize);

/// The reader of a Rust file: where its code outside the tests writes each
/// of the kernel's files, by its index in [`OWNERS`].
#[derive(Default)]
struct Reader {
    /// Each file's index and where it is written.
    written: Vec<(usize, Place)>,
}

impl Reader {
    /// `text`, a literal at `span`, noted for every file it writes.
    fn literal(&mut self, text: &str, span: proc_macro2::Span) {
        for (index, (name, _, _)) in OWNERS.iter().enumerate() {
            if names(text, name) {
                self.written.push((index, syntax::place(span)));
            }
        }
    }

    /// Every literal in a macro's tokens.
    fn tokens(&mut self, stream: proc_macro2::TokenStream) {
        for token in stream {
            match token {
                proc_macro2::TokenTree::Literal(literal) => {
                    self.literal(&literal.to_string(), literal.span());
                }
                proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        self.literal(&literal.value(), literal.span());
    }

    fn visit_lit_byte_str(&mut self, literal: &'ast syn::LitByteStr) {
        self.literal(&String::from_utf8_lossy(&literal.value()), literal.span());
    }

    fn visit_lit_cstr(&mut self, literal: &'ast syn::LitCStr) {
        self.literal(&literal.value().to_string_lossy(), literal.span());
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

/// Whether `path` is a test module's own file beneath a crate's `src/`:
/// `tests.rs`, or a file beneath a `tests/` directory there.
fn is_test_module_file(path: &str) -> bool {
    path.ends_with("/tests.rs")
        || path
            .split("/src/")
            .nth(1)
            .is_some_and(|within| within.contains("tests/"))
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

/// Every file of the crates' code that writes one of the kernel's files
/// [`OWNERS`] does not list it for, and every file listed that writes it
/// no more.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let code = (is_production(path) && !is_test_module_file(path))
            || (path.starts_with("fuzz/") && is_rust(path));
        if path == ITSELF || !code {
            continue;
        }
        let mut reader = Reader::default();
        if OWNERS
            .iter()
            .any(|(name, _, _)| syntax::holds(bytes, name.as_bytes()))
        {
            match syntax::read(path, bytes, ID) {
                Err(unread) => {
                    findings.push(unread);
                    continue;
                }
                Ok(file) => reader.visit_file(&file),
            }
        }
        for (index, (name, owner, owners)) in OWNERS.iter().enumerate() {
            let listed = owners.contains(&path);
            let places = reader
                .written
                .iter()
                .filter(|(written, _)| *written == index)
                .map(|(_, place)| *place);
            if listed {
                if !reader.written.iter().any(|(written, _)| *written == index) {
                    findings.push(finding(
                        path,
                        (0, 0),
                        format!(
                            "is listed as an owner of the kernel's {name} and names it no more: \
                             take it off {ITSELF}'s list"
                        ),
                    ));
                }
            } else {
                findings.extend(places.map(|place| {
                    finding(
                        path,
                        place,
                        format!(
                            "names the kernel's {name}, which only its owners name: read it \
                             through {owner}, or list this file in {ITSELF} as an owner, which \
                             review sees"
                        ),
                    )
                }));
            }
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the kernel's accounts of memory and of the processors -- a control group's \
            memory.current, memory.stat, memory.peak and memory.events, /proc/stat and \
            /proc/meminfo -- are named only by their owners",
    verifies: &["REQ-CI-6216"],
    // A positive set (decision 0279): the files that name each are the
    // owners the list holds, no more and no fewer.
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
            name: "a second reader of a group's memory.current",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(g: &Path) -> String { read(g.join(\"memory.current\")) }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "names the kernel's memory.current, which only its owners name: read it through atomos_syscall_process::control_group, or list this file in",
            }]),
        },
        Breaker {
            name: "/proc/stat in a raw string, /proc/meminfo in a byte string, memory.events in \
                   a macro's tokens, memory.peak in a fuzz target's C string",
            files: &[
                (
                    "crates/atomos-alpha/src/ticks.rs",
                    "const S: &str = r\"/proc/stat\";\nconst M: &[u8] = b\"/proc/meminfo\";\n\
                     fn f() { m!(\"x/memory.events\"); }\n",
                ),
                (
                    "fuzz/targets/read_peak.rs",
                    "const P: &std::ffi::CStr = c\"g/memory.peak\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/ticks.rs",
                    line: 3,
                    says: "names the kernel's memory.events, which only its owners name: read it through atomos_syscall_process::control_group, or list this file in",
                },
                Expected {
                    path: "crates/atomos-alpha/src/ticks.rs",
                    line: 1,
                    says: "names the kernel's proc/stat, which only its owners name: read it through atomos_syscall_process::processor_ticks, or list this file in",
                },
                Expected {
                    path: "crates/atomos-alpha/src/ticks.rs",
                    line: 2,
                    says: "names the kernel's proc/meminfo, which only its owners name: read it through atomos_syscall_process::meminfo, or list this file in",
                },
                Expected {
                    path: "fuzz/targets/read_peak.rs",
                    line: 1,
                    says: "names the kernel's memory.peak, which only its owners name: read it through atomos_syscall_process::control_group, or list this file in",
                },
            ]),
        },
        Breaker {
            name: "an owner that names its file no more",
            files: &[("crates/atomos-ci/src/admission/mod.rs", "fn f() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/src/admission/mod.rs",
                line: 0,
                says: "is listed as an owner of the kernel's memory.events and names it no more: take it off crates/atomos-conformance/src/kernel_files.rs's list",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f( { \"memory.stat\"")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the owner's read, comments, tests, a test module's file, and names that are \
               other files",
        files: &[
            (
                "crates/atomos-ci/src/admission/mod.rs",
                "fn f(g: &Path) { read(g.join(\"memory.events\")); }\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "//! Reads `memory.current` and /proc/stat.\n\
                 /// Not \"/proc/meminfo\".\n\
                 pub fn f() { let _ = (\"memory.stats\", \"/proc/self/stat\", \"/proc/1/stat\", \
                 \"memory.peak_x\", \"amemory.stat\", \"/proc/statistics\"); }\n\
                 #[cfg(test)]\nmod tests { fn g() { let _ = \"memory.stat\"; } }\n\
                 #[test]\nfn h() { let _ = \"/proc/stat\"; }\n",
            ),
            (
                "crates/atomos-alpha/src/tests.rs",
                "fn f() { let _ = \"memory.current\"; }\n",
            ),
            (
                "crates/atomos-alpha/tests/stand_in.rs",
                "fn f() { let _ = \"/proc/meminfo\"; }\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{OWNERS, RULE, names};

    /// The places the rule finds in `files`, each `path:line:column`.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = crate::Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        let mut found: Vec<String> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| format!("{}:{}:{}", finding.path, finding.line, finding.column))
            .collect();
        found.sort();
        found
    }

    /// Verifies: REQ-CI-6216. Technique: partition (the name whole, at the
    /// start, after a `/`, within a longer name, a process's own file).
    /// Oracle: specification -- a name is written where it stands whole.
    #[test]
    fn a_name_is_written_where_it_stands_whole() {
        for (text, name, written) in [
            ("memory.current", "memory.current", true),
            ("/sys/fs/cgroup/a/memory.stat", "memory.stat", true),
            ("$(cat $work/memory.current)", "memory.current", true),
            ("memory.stats", "memory.stat", false),
            ("amemory.stat", "memory.stat", false),
            ("memory.peak.x", "memory.peak", false),
            ("/proc/stat", "proc/stat", true),
            ("proc/stat", "proc/stat", true),
            ("/proc/self/stat", "proc/stat", false),
            ("/proc/statistics", "proc/stat", false),
            ("xproc/stat", "proc/stat", false),
            ("/proc/meminfo: no MemTotal", "proc/meminfo", true),
        ] {
            assert_eq!(names(text, name), written, "{text:?} {name:?}");
        }
    }

    /// Verifies: REQ-CI-6216. Technique: partition. Oracle: specification.
    /// Each spelling outside its owners is found at its own place -- a raw
    /// string, a byte string, a macro's literal, a fuzz target's C string
    /// -- and an owner that names it no more at its file.
    #[test]
    fn each_spelling_outside_its_owners_is_found_at_its_place() {
        assert_eq!(
            found(RULE.breakers.all()[1].files),
            [
                "crates/atomos-alpha/src/ticks.rs:1:17",
                "crates/atomos-alpha/src/ticks.rs:2:18",
                "crates/atomos-alpha/src/ticks.rs:3:13",
                "fuzz/targets/read_peak.rs:1:28",
            ]
        );
        assert_eq!(
            found(RULE.breakers.all()[2].files),
            ["crates/atomos-ci/src/admission/mod.rs:0:0"]
        );
    }

    /// Verifies: REQ-CI-6216. Technique: example. Oracle: specification --
    /// a finding says the file, the reader to read it through and the list.
    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/src/lib.rs:1:40: names the kernel's memory.current, which \
                 only its owners name: read it through atomos_syscall_process::control_group, \
                 or list this file in crates/atomos-conformance/src/kernel_files.rs as an \
                 owner, which review sees (C-FORMATS-4)"
            ]
        );
    }

    /// Verifies: REQ-CI-6216. Technique: exhaustive. Oracle: specification
    /// -- every file listed once for a name, the list in its order.
    #[test]
    fn each_owner_is_listed_once_in_order() {
        for (name, _, owners) in OWNERS {
            let mut sorted = owners.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(&sorted, owners, "{name}");
        }
    }
}
