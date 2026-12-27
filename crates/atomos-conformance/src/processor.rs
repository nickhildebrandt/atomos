// SPDX-License-Identifier: Apache-2.0

//! §5, the processor: `.cargo/config.toml` has everything the workspace
//! compiles, Rust and C alike, assume atomos's baseline, x86-64-v3 --
//! `target-cpu=x86-64-v3` in the target's `rustflags` and
//! `-march=x86-64-v3` in the C flags the `cc` crate reads -- and says
//! nothing else, read by the workspace's one reader of the file,
//! `atomos-cargo`'s `configuration`, held to the baseline as the build of the
//! image programs holds it (decision 0301). The `deps` stage reads every
//! configuration of Cargo's to the keys and their forms alone; this rule
//! holds the repository's to the processor it names before a build would
//! refuse it.

use atomos_cargo::configuration::{Processor, read};

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// Cargo's configuration.
const CONFIGURATION: &str = ".cargo/config.toml";

/// The processor level everything compiled assumes: atomos's baseline,
/// by the word both compilers name it with (decision 0301).
const LEVEL: &str = "x86-64-v3";

/// The rule's id (decision 0279).
const ID: &str = "C-PROCESSOR-1";

/// The processor level said for Rust and for C, and nothing beside it.
fn processor(tree: &Tree) -> Vec<Finding> {
    let finding = |message: String| Finding {
        path: CONFIGURATION.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    let Some(bytes) = tree.file(CONFIGURATION) else {
        return vec![finding(format!(
            "{CONFIGURATION} is not there, so nothing says which processor the code assumes"
        ))];
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return vec![finding(format!(
            "{CONFIGURATION} is no UTF-8, so nothing says which processor the code assumes"
        ))];
    };
    match read(text, Processor::Baseline(LEVEL)) {
        Ok(_) => Vec::new(),
        Err(malformed) => vec![finding(malformed.to_string())],
    }
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "everything compiled, Rust and C, assumes x86-64-v3, and Cargo's configuration says \
            nothing else",
    verifies: &["REQ-CI-44"],
    // Positive (decision 0279): the one file that says the level says it,
    // read by its one reader.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[CONFIGURATION],
    check: processor,
    breakers: Cases::of(&[
        Breaker {
            name: "the level given to Rust alone",
            files: &[(
                CONFIGURATION,
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CONFIGURATION,
                line: 0,
                says: "the file names no processor for C",
            }]),
        },
        Breaker {
            name: "the level given to C alone, and Rust's in another table",
            files: &[(
                CONFIGURATION,
                "[build]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CONFIGURATION,
                line: 0,
                says: "is no setting of Cargo's configuration the repository uses",
            }]),
        },
        Breaker {
            name: "a newer level than the baseline",
            files: &[(
                CONFIGURATION,
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v4\"]\n\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v4\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CONFIGURATION,
                line: 0,
                says: "builds for another processor than atomos's baseline",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the level for Rust and for C, and the workspace's tasks",
        files: &[(
            CONFIGURATION,
            "# The processor.\n[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
             \"target-cpu=x86-64-v3\"]\n\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n\n\
             [alias]\nxtask = \"run --quiet --profile tooling --package atomos-xtask --\"\n",
        )],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::Tree;

    /// What the rule says of its breaker `case`, a line each.
    fn said(case: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers.all()[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-44. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §5: x86-64-v3 for Rust and C; decision 0301).
    /// The level missing for C, a table the reader refuses, a newer level,
    /// a file that is no UTF-8 and one not there, each said by the one
    /// reader's words.
    #[test]
    fn each_configuration_off_the_baseline_is_said() {
        assert_eq!(
            said(0),
            [
                ".cargo/config.toml:0:0: the file names no processor for C, in [env] \
                 CFLAGS_x86_64_unknown_linux_gnu, so its programs would be built for the oldest x86-64, which is not what they are tested on -- \
                 name -march=x86-64-v3 (decision 0301) (C-PROCESSOR-1)"
            ]
        );
        assert!(
            said(1)[0].starts_with(
                ".cargo/config.toml:0:0: line 1, \"[build]\", is no setting of Cargo's \
                 configuration the repository uses"
            ),
            "{:?}",
            said(1)
        );
        assert!(
            said(2)[0].contains("builds for another processor than atomos's baseline, x86-64-v3"),
            "{:?}",
            said(2)
        );
        let found = |tree: &Tree| -> Vec<String> {
            (RULE.check)(tree).iter().map(ToString::to_string).collect()
        };
        let mut unreadable = Tree::new();
        unreadable.insert(".cargo/config.toml", b"[env]\n\xff".to_vec());
        assert_eq!(
            found(&unreadable),
            [
                ".cargo/config.toml:0:0: .cargo/config.toml is no UTF-8, so nothing says which \
                 processor the code assumes (C-PROCESSOR-1)"
            ]
        );
        assert_eq!(
            found(&Tree::new()),
            [
                ".cargo/config.toml:0:0: .cargo/config.toml is not there, so nothing says which \
                 processor the code assumes (C-PROCESSOR-1)"
            ]
        );
    }
}
