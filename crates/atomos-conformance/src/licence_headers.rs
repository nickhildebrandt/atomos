// SPDX-License-Identifier: Apache-2.0

//! §11: every source file carries the licence notice of the crate it is
//! part of -- the Rust, the shell's scripts and the Git hooks, each in its
//! comment syntax, within its first five lines.
//!
//! The licence is the one the crate's manifest publishes it under: its own
//! `license` where it ports GNOME (GPL-3.0-or-later, decision 0103), adopts
//! code whose licence is copyleft of the file (MPL-2.0, decision 0415:
//! `atomos-clubcard`) or is a shared part offered under MIT beside the
//! workspace's licence (`MIT OR Apache-2.0`, D-20261230-0011-4), the
//! workspace's (Apache-2.0) otherwise, as the index holds the manifests
//! ([`crate::workspace`]) -- one statement of a crate's licence rather than
//! a list beside the manifests. A fuzz target takes the licence of a
//! crate of another licence it names by its path, as it feeds that crate --
//! but of one that offers the workspace's licence among its alternatives,
//! which asks nothing of what feeds it; every other file the workspace's. A
//! file of a crate whose manifest cannot be read is not judged: its licence
//! is not known, and the `deps` stage says the manifest.

use crate::manifests::ROOT;
use crate::workspace::{self, Workspace};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-LICENCE-2";

/// The notice, after its comment's opening and a space.
const NOTICE: &str = "SPDX-License-Identifier:";

/// How many lines the notice is looked for in.
const OPENING: usize = 5;

/// Whether `path` is a source the rule reads: Rust, a shell script, a Git
/// hook.
fn is_source(path: &str) -> bool {
    crate::syntax::is_rust(path)
        || crate::syntax::has_extension(path, "sh")
        || path
            .strip_prefix(".githooks/")
            .is_some_and(|rest| !rest.is_empty())
}

/// Whether `text` names the crate `name` by a path from it, `name::`, the
/// name a word of its own: at a line's start or after a character that is
/// neither a lower-case letter nor `_`.
fn names(text: &str, name: &str) -> bool {
    text.match_indices(&format!("{name}::")).any(|(at, _)| {
        text[..at]
            .chars()
            .next_back()
            .is_none_or(|before| before == '\n' || !(before.is_ascii_lowercase() || before == '_'))
    })
}

/// Whether `licence` offers `general` as one of its alternatives, alone,
/// read by the one reader of an SPDX expression ([`crate::spdx`]), whose
/// identifiers match whatever their case. An expression that does not
/// read offers nothing.
fn offers(licence: &str, general: &str) -> bool {
    crate::spdx::alternatives(licence).is_ok_and(|alternatives| {
        alternatives.iter().any(|alternative| {
            alternative.len() == 1
                && alternative
                    .iter()
                    .all(|id| id.eq_ignore_ascii_case(general))
        })
    })
}

/// The licence the file at `path`, holding `text`, carries, by its crate,
/// or what a fuzz target feeds.
fn licence_of<'a>(workspace: &'a Workspace, path: &str, text: &str) -> Option<&'a str> {
    let general = workspace.general_licence();
    if let Some(member) = workspace.holding(path) {
        return workspace.licence(member);
    }
    if path.starts_with("fuzz/targets/") {
        for member in &workspace.members {
            let licence = workspace.licence(member);
            if licence == general
                || licence
                    .zip(general)
                    .is_some_and(|(own, general)| offers(own, general))
            {
                continue;
            }
            if names(text, &member.name.replace('-', "_")) {
                return licence;
            }
        }
    }
    general
}

/// Every source whose opening does not carry its crate's notice.
fn check(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    let mut findings = Vec::new();
    if !workspace.has_root() {
        return findings;
    }
    let Some(general) = workspace.general_licence() else {
        findings.push(Finding {
            path: ROOT.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: "gives no licence in [workspace.package], which every crate of the \
                      workspace's licence takes"
                .to_owned(),
        });
        return findings;
    };
    for (path, bytes) in tree
        .under(PLACES)
        .filter(|(path, _)| is_source(path) && !workspace.is_unread(path))
    {
        let text = String::from_utf8_lossy(bytes);
        let licence = licence_of(&workspace, path, &text).unwrap_or(general);
        let opening: Vec<&str> = text.lines().take(OPENING).collect();
        let carried = opening.iter().any(|line| {
            [
                format!("// {NOTICE} {licence}"),
                format!("# {NOTICE} {licence}"),
            ]
            .iter()
            .any(|notice| line == notice)
        });
        if carried {
            continue;
        }
        let comment = if crate::syntax::is_rust(path) {
            "// "
        } else {
            "# "
        };
        let message = if opening.iter().any(|line| line.contains(NOTICE)) {
            format!(
                "carries another licence than its crate's, {licence}, as its manifest \
                 publishes it: write {comment}{NOTICE} {licence}"
            )
        } else if comment == "// " {
            format!("is missing the SPDX licence header: add {comment}{NOTICE} {licence}")
        } else {
            format!(
                "is missing the SPDX licence header: add, below the #! line, \
                 {comment}{NOTICE} {licence}"
            )
        };
        findings.push(Finding {
            path: path.to_owned(),
            line: 1,
            column: 0,
            rule: ID,
            message,
        });
    }
    findings
}

/// Every file: the sources wherever they are, and the manifests.
const PLACES: &[&str] = &[""];

/// A workspace of an Apache-2.0 crate and a GPL one.
const WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/atomos-clocks\"]\n\n\
     [workspace.package]\nlicense = \"Apache-2.0\"\n",
);

/// The Apache-2.0 crate's manifest.
const APACHE: (&str, &str) = (
    "crates/atomos-a/Cargo.toml",
    "[package]\nname = \"atomos-a\"\nlicense.workspace = true\n",
);

/// The GPL crate's manifest.
const GPL: (&str, &str) = (
    "crates/atomos-clocks/Cargo.toml",
    "[package]\nname = \"atomos-clocks\"\nlicense = \"GPL-3.0-or-later\"\n",
);

/// A shared part's manifest: offered under MIT beside the workspace's
/// licence.
const SHARED: (&str, &str) = (
    "crates/atomos-shared/Cargo.toml",
    "[package]\nname = \"atomos-shared\"\nlicense = \"MIT OR Apache-2.0\"\n",
);

/// A workspace of an Apache-2.0 crate and a shared part.
const WORKSPACE_SHARED: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/atomos-shared\"]\n\n\
     [workspace.package]\nlicense = \"Apache-2.0\"\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every source carries the licence notice of its crate, as its manifest publishes it",
    verifies: &["REQ-CI-41"],
    // Positive (decision 0279): each source's notice matched to its
    // crate's licence.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a Rust file without its notice",
            files: &[
                WORKSPACE,
                APACHE,
                GPL,
                ("crates/atomos-a/src/lib.rs", "//! A crate.\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "is missing the SPDX licence header: add // ",
            }]),
        },
        Breaker {
            name: "a crate that ports GNOME carrying the workspace's licence",
            files: &[
                WORKSPACE,
                APACHE,
                GPL,
                (
                    "crates/atomos-clocks/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-clocks/src/lib.rs",
                line: 1,
                says: "carries another licence than its crate's, GPL-3.0-or-later",
            }]),
        },
        Breaker {
            name: "a fuzz target that feeds a GPL crate carrying the workspace's licence",
            files: &[
                WORKSPACE,
                APACHE,
                GPL,
                (
                    "fuzz/targets/read_alarm.rs",
                    "// SPDX-License-Identifier: Apache-2.0\nuse atomos_clocks::alarm;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_alarm.rs",
                line: 1,
                says: "carries another licence than its crate's, GPL-3.0-or-later",
            }]),
        },
        Breaker {
            name: "a script and a hook without their notice",
            files: &[
                WORKSPACE,
                APACHE,
                GPL,
                ("ci/run.sh", "#!/bin/bash\nset -e\n"),
                (".githooks/commit-msg", "#!/bin/bash\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: ".githooks/commit-msg",
                    line: 1,
                    says: "is missing the SPDX licence header: add, below the #! line",
                },
                Expected {
                    path: "ci/run.sh",
                    line: 1,
                    says: "is missing the SPDX licence header: add, below the #! line",
                },
            ]),
        },
        Breaker {
            name: "a notice below the opening's five lines",
            files: &[
                WORKSPACE,
                APACHE,
                GPL,
                (
                    "crates/atomos-a/src/lib.rs",
                    "\n\n\n\n\n// SPDX-License-Identifier: Apache-2.0\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "is missing the SPDX licence header",
            }]),
        },
        Breaker {
            name: "a workspace that gives no licence",
            files: &[
                (ROOT, "[workspace]\nmembers = []\n"),
                (
                    "crates/atomos-a/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "Cargo.toml",
                line: 0,
                says: "gives no licence in [workspace.package], which every crate of the workspace's licence takes",
            }]),
        },
        Breaker {
            name: "a shared part carrying the workspace's licence alone",
            files: &[
                WORKSPACE_SHARED,
                APACHE,
                SHARED,
                (
                    "crates/atomos-shared/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-shared/src/lib.rs",
                line: 1,
                says: "carries another licence than its crate's, MIT OR Apache-2.0, as its manifest publishes it: write // SPDX-License-Identifier: MIT OR Apache-2.0",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "each source with its crate's notice, a fuzz target of each licence, a script and \
               a hook",
            files: &[
                WORKSPACE,
                APACHE,
                GPL,
                (
                    "crates/atomos-a/src/lib.rs",
                    "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n",
                ),
                (
                    "crates/atomos-clocks/src/main.rs",
                    "// SPDX-License-Identifier: GPL-3.0-or-later\n",
                ),
                (
                    "fuzz/targets/read_alarm.rs",
                    "// SPDX-License-Identifier: GPL-3.0-or-later\nuse atomos_clocks::alarm;\n",
                ),
                (
                    "fuzz/targets/read_a.rs",
                    "// SPDX-License-Identifier: Apache-2.0\nuse atomos_a::b;\nuse other_atomos_clocks::c;\n",
                ),
                (
                    "ci/run.sh",
                    "#!/bin/bash\n# SPDX-License-Identifier: Apache-2.0\n",
                ),
                (
                    ".githooks/commit-msg",
                    "#!/bin/bash\n# SPDX-License-Identifier: Apache-2.0\n",
                ),
                ("docs/a.md", "No notice: no source.\n"),
            ],
            links: &[],
        },
        Case {
            name: "a shared part's source with its two licences, and a fuzz target that feeds it with \
               the workspace's",
            files: &[
                WORKSPACE_SHARED,
                APACHE,
                SHARED,
                (
                    "crates/atomos-shared/src/lib.rs",
                    "// SPDX-License-Identifier: MIT OR Apache-2.0\n",
                ),
                (
                    "fuzz/targets/read_shared.rs",
                    "// SPDX-License-Identifier: Apache-2.0\nuse atomos_shared::read;\n",
                ),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, names, offers};

    /// Verifies: REQ-CI-41. Technique: boundary. Oracle: specification (a
    /// Rust path from a crate's root: the name a word of its own).
    #[test]
    fn a_crate_is_named_by_a_path_from_it_its_name_a_word_of_its_own() {
        assert!(names("atomos_clocks::a", "atomos_clocks"));
        assert!(names("x\natomos_clocks::a", "atomos_clocks"));
        assert!(names("use {atomos_clocks::a}", "atomos_clocks"));
        assert!(names("A1atomos_clocks::a", "atomos_clocks"));
        assert!(!names("other_atomos_clocks::a", "atomos_clocks"));
        assert!(!names("xatomos_clocks::a", "atomos_clocks"));
        assert!(!names("atomos_clocks", "atomos_clocks"));
    }

    /// Verifies: REQ-CI-41. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §11 and decision 0103).
    /// Each way a notice is wrong is said with the notice to write, in the
    /// comment syntax of the file.
    #[test]
    fn each_missing_or_wrong_notice_is_said_with_the_one_to_write() {
        let said = |case: usize| -> Vec<String> {
            let mut said: Vec<String> = (RULE.check)(&RULE.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect();
            said.sort();
            said
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-a/src/lib.rs:1:0: is missing the SPDX licence header: add // \
              SPDX-License-Identifier: Apache-2.0 (C-LICENCE-2)"
            ]
        );
        assert_eq!(
            said(1),
            [
                "crates/atomos-clocks/src/lib.rs:1:0: carries another licence than its crate's, \
              GPL-3.0-or-later, as its manifest publishes it: write // SPDX-License-Identifier: \
              GPL-3.0-or-later (C-LICENCE-2)"
            ]
        );
        assert!(said(2)[0].starts_with("fuzz/targets/read_alarm.rs:1:0: carries another licence"));
        assert_eq!(
            said(3),
            [
                ".githooks/commit-msg:1:0: is missing the SPDX licence header: add, below the #! \
                 line, # SPDX-License-Identifier: Apache-2.0 (C-LICENCE-2)",
                "ci/run.sh:1:0: is missing the SPDX licence header: add, below the #! line, # \
                 SPDX-License-Identifier: Apache-2.0 (C-LICENCE-2)",
            ]
        );
        assert_eq!(said(4).len(), 1);
        assert_eq!(
            said(5),
            [
                "Cargo.toml:0:0: gives no licence in [workspace.package], which every crate of the \
              workspace's licence takes (C-LICENCE-2)"
            ]
        );
        assert_eq!(
            said(6),
            [
                "crates/atomos-shared/src/lib.rs:1:0: carries another licence than its crate's, MIT \
                 OR Apache-2.0, as its manifest publishes it: write // SPDX-License-Identifier: MIT \
                 OR Apache-2.0 (C-LICENCE-2)"
            ]
        );
    }

    /// Verifies: REQ-CI-41. Technique: partition (the workspace's licence
    /// alone among alternatives, in parentheses, in another case, beside a
    /// licence that applies with it, alone, and a text that is no
    /// expression). Oracle: specification (SPDX's annex D, read by the one
    /// reader) -- a fuzz target feeding a crate keeps the workspace's
    /// licence exactly where that crate offers it alone.
    #[test]
    fn a_licence_offers_the_workspace_s_where_one_alternative_is_it_alone() {
        for (licence, offered) in [
            ("MIT OR Apache-2.0", true),
            ("(Apache-2.0 OR MIT)", true),
            ("mit OR apache-2.0", true),
            ("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", true),
            ("(Apache-2.0 OR MIT) AND Unicode-3.0", false),
            ("Apache-2.0 AND MIT", false),
            ("Apache-2.0 WITH LLVM-exception", false),
            ("MIT", false),
            ("MIT OR", false),
        ] {
            assert_eq!(offers(licence, "Apache-2.0"), offered, "{licence}");
        }
    }

    /// Verifies: REQ-CI-41. Technique: fault-injection. Oracle: specification
    /// (one cause, one finding: the `deps` stage's §5 says a manifest it
    /// cannot read).
    /// A crate whose manifest cannot be read has no licence known, so its
    /// files are not judged against one guessed; with no root manifest, no
    /// file is.
    #[test]
    fn a_file_whose_licence_is_not_known_is_not_judged_by_a_guess() {
        let mut tree = RULE.breakers.all()[1].tree();
        tree.insert("crates/atomos-clocks/Cargo.toml", "[package\n");
        assert_eq!((RULE.check)(&tree), []);
        let mut tree = RULE.breakers.all()[0].tree();
        tree.insert("Cargo.toml", "[workspace\n");
        assert_eq!((RULE.check)(&tree), []);
    }
}
