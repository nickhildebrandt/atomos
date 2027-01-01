// SPDX-License-Identifier: Apache-2.0

//! The rules each job of the driver holds beside its findings', each with
//! its class (decision 0279, section 1): what the registry reads as a job's,
//! in its own definition ([`holds_of`]).

use atomos_conformance::{Class, Held};

use crate::model::Stage;
use crate::plan::DOC_TESTS_RULE;

/// The rules the commit messages' job holds.
const MESSAGES_RULES: &[Held] = &[
    Held {
        id: "C-COMMIT-2",
        class: Class::Positive,
    },
    Held {
        id: "C-COMMIT-5",
        class: Class::Positive,
    },
    Held {
        id: "C-COMMIT-9",
        class: Class::Positive,
    },
    Held {
        id: "C-TOOLCHAIN-4",
        class: Class::Positive,
    },
];

/// The rule the secrets' scan holds.
const SECRETS_RULES: &[Held] = &[Held {
    id: "C-SECRET-5",
    class: Class::Security,
}];

/// The rules the resolved graph's job holds: the toolchain, the linking,
/// the replacements, the adopted code and the licences, each read over
/// what Cargo resolved.
const GRAPH_RULES: &[Held] = &[
    Held {
        id: "C-TOOLCHAIN-3",
        class: Class::Positive,
    },
    Held {
        id: "C-LINKING-2",
        class: Class::Positive,
    },
    Held {
        id: "C-REPLACEMENT-3",
        class: Class::Positive,
    },
    Held {
        id: "C-ADOPTED-1",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-3",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-5",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-6",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-7",
        class: Class::Positive,
    },
    Held {
        id: "C-LICENCE-8",
        class: Class::Positive,
    },
];

/// The rule the shipped programs' job holds.
const SHIPPED_RULES: &[Held] = &[Held {
    id: "C-OUTPUT-7",
    class: Class::Construction,
}];

/// The rule cargo-deny holds by `deny.toml`'s one list of licences, which
/// takes no reason to name it in.
const DENY_RULES: &[Held] = &[Held {
    id: "C-LICENCE-4",
    class: Class::Positive,
}];

/// The rule the advisories' audit holds.
const AUDIT_RULES: &[Held] = &[Held {
    id: "C-DEPS-6",
    class: Class::Security,
}];

/// The rules cargo-machete holds.
const MACHETE_RULES: &[Held] = &[
    Held {
        id: "C-DEPS-4",
        class: Class::Positive,
    },
    Held {
        id: "C-HYGIENE-1",
        class: Class::Positive,
    },
];

/// The rule the derived files' job holds: the resolved features, a file
/// derived where a tree is put together, held to their derivation.
const DERIVED_RULES: &[Held] = &[Held {
    id: "C-CACHE-2",
    class: Class::Positive,
}];

/// The rule the generated binding's job holds.
const BINDING_RULES: &[Held] = &[Held {
    id: "C-GENERATED-4",
    class: Class::Positive,
}];

/// The rule Vale's job holds over the manual.
const STYLE_RULES: &[Held] = &[Held {
    id: "C-MANUAL-5",
    class: Class::Positive,
}];

/// The rules the audit of cryptography holds.
const CRYPTOGRAPHY_RULES: &[Held] = &[
    Held {
        id: "C-CRYPTO-3",
        class: Class::Positive,
    },
    Held {
        id: "C-CRYPTO-9",
        class: Class::Positive,
    },
];

/// The rules the toolchain's job holds.
const TOOLCHAIN_RULES: &[Held] = &[
    Held {
        id: "C-TOOLCHAIN-1",
        class: Class::Positive,
    },
    Held {
        id: "C-PIPELINE-6",
        class: Class::Positive,
    },
];

/// The rules the job of what is on its way out holds: each row of
/// `ci/obsolete.tsv` a fact on paper, within its days, and of no class the
/// list refuses.
const OBSOLETE_RULES: &[Held] = &[
    Held {
        id: "C-OBSOLETE-2",
        class: Class::Positive,
    },
    Held {
        id: "C-OBSOLETE-4",
        class: Class::Positive,
    },
    Held {
        id: "C-OBSOLETE-5",
        class: Class::Positive,
    },
];

/// The rules the suites' job holds.
const SUITES_RULES: &[Held] = &[
    Held {
        id: "C-TEST-69",
        class: Class::TestRegistry,
    },
    Held {
        id: "C-TEST-71",
        class: Class::TestRegistry,
    },
];

/// The rule the docbuild stage's job of the documented examples holds:
/// each example of the documentation read by the atomos just built.
const EXAMPLES_RULES: &[Held] = &[Held {
    id: "C-DOCS-9",
    class: Class::Positive,
}];

/// The rule the docbuild stage's job of the transcripts holds: each
/// transcript of the documentation run again.
const TRANSCRIPTS_RULES: &[Held] = &[Held {
    id: "C-DOCS-10",
    class: Class::Positive,
}];

/// The rule the docbuild stage's jobs of the revision and of the programs'
/// identity hold: every program names the revision Git holds.
const REVISION_RULES: &[Held] = &[Held {
    id: "C-CRATES-5",
    class: Class::Positive,
}];

/// The rules the docbuild stage's job of the manual holds: the manual
/// built twice to the same bytes, checked, and seen in a browser.
const MANUAL_RULES: &[Held] = &[
    Held {
        id: "C-MANUAL-1",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-2",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-3",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-4",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-6",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-7",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-8",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-9",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-10",
        class: Class::Positive,
    },
    Held {
        id: "C-MANUAL-11",
        class: Class::Positive,
    },
    Held {
        id: "C-SITE-2",
        class: Class::Positive,
    },
    Held {
        id: "C-SITE-8",
        class: Class::Positive,
    },
    Held {
        id: "C-SITE-9",
        class: Class::Positive,
    },
];

/// The rules the clippy stage's job of the refusals holds: what a module
/// resolves, its reads of the operator's file and its takes of the record
/// refused in the product of the engine, the module kit and the modules by
/// the owner table's rows of that product, so that the breach cannot be
/// built (roadmap M0.263, M0.266).
const REFUSALS_RULES: &[Held] = &[
    Held {
        id: "C-RESOLUTION-1",
        class: Class::Construction,
    },
    Held {
        id: "C-MODULES-5",
        class: Class::Construction,
    },
    Held {
        id: "C-ORDER-4",
        class: Class::Construction,
    },
];

/// The rules the job `name` of `stage` holds beside its findings', each
/// with its class (decision 0279, section 1): what the registry reads as
/// the job's, in its own definition. A job of the script holds the rules of
/// its stage's checks, which `ci/rules/legacy-checks.tsv` names, a rules
/// job the rules it runs; they name none here.
pub(crate) fn holds_of(stage: Stage, name: &str) -> &'static [Held] {
    match (stage, name) {
        (Stage::Commit, "messages") => MESSAGES_RULES,
        (Stage::Secrets, "scan") => SECRETS_RULES,
        (Stage::Deps, "graph") => GRAPH_RULES,
        (Stage::Deps, "shipped") => SHIPPED_RULES,
        (Stage::Deps, "deny") => DENY_RULES,
        (Stage::Deps, "audit") => AUDIT_RULES,
        (Stage::Deps, "machete") => MACHETE_RULES,
        (Stage::Deps, "derived") => DERIVED_RULES,
        (Stage::Deps, "binding") => BINDING_RULES,
        (Stage::Docs, "style") => STYLE_RULES,
        (Stage::Clippy, "refusals") => REFUSALS_RULES,
        (Stage::Docbuild, "examples") => EXAMPLES_RULES,
        (Stage::Docbuild, "transcripts") => TRANSCRIPTS_RULES,
        (Stage::Docbuild, "revision" | "identity") => REVISION_RULES,
        (Stage::Docbuild, "manual") => MANUAL_RULES,
        (Stage::Docbuild, "doctests") => &[DOC_TESTS_RULE],
        (Stage::Replay, "corpus") => &crate::replay::RULES,
        (Stage::Contract, "cryptography") => CRYPTOGRAPHY_RULES,
        (Stage::Contract, "toolchain") => TOOLCHAIN_RULES,
        (Stage::Contract, "suites") => SUITES_RULES,
        (Stage::Contract, "obsolete") => OBSOLETE_RULES,
        _ => &[],
    }
}
