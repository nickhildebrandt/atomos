// SPDX-License-Identifier: Apache-2.0

//! CycloneDX's words of an analysis (`vulnerabilities[].analysis`), its own
//! vocabulary of a statement: six states, nine justifications and five
//! responses, as the specification enumerates them since 1.4. A word
//! outside them refuses the document: they are closed enumerations, and a
//! statement read from a word atomos does not know would be guessed.

use serde::Deserialize;

/// The state of an analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The component is not affected.
    NotAffected,
    /// The finding was never true.
    FalsePositive,
    /// It is exploitable.
    Exploitable,
    /// It was fixed.
    Resolved,
    /// It was fixed, and the pedigree shows how.
    ResolvedWithPedigree,
    /// It is being analysed.
    InTriage,
}

impl State {
    /// Every state.
    pub const ALL: [Self; 6] = [
        Self::NotAffected,
        Self::FalsePositive,
        Self::Exploitable,
        Self::Resolved,
        Self::ResolvedWithPedigree,
        Self::InTriage,
    ];

    /// The word CycloneDX writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::NotAffected => "not_affected",
            Self::FalsePositive => "false_positive",
            Self::Exploitable => "exploitable",
            Self::Resolved => "resolved",
            Self::ResolvedWithPedigree => "resolved_with_pedigree",
            Self::InTriage => "in_triage",
        }
    }
}

/// Why a component is not affected, in CycloneDX's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Justification {
    /// The vulnerable code is not present.
    CodeNotPresent,
    /// The vulnerable code is not reachable.
    CodeNotReachable,
    /// Exploiting it needs a configuration absent here.
    RequiresConfiguration,
    /// Exploiting it needs a dependency absent here.
    RequiresDependency,
    /// Exploiting it needs an environment absent here.
    RequiresEnvironment,
    /// The compiler's protections stop it.
    ProtectedByCompiler,
    /// Protections at run time stop it.
    ProtectedAtRuntime,
    /// The perimeter stops it.
    ProtectedAtPerimeter,
    /// A mitigating control stops it.
    ProtectedByMitigatingControl,
}

impl Justification {
    /// Every justification.
    pub const ALL: [Self; 9] = [
        Self::CodeNotPresent,
        Self::CodeNotReachable,
        Self::RequiresConfiguration,
        Self::RequiresDependency,
        Self::RequiresEnvironment,
        Self::ProtectedByCompiler,
        Self::ProtectedAtRuntime,
        Self::ProtectedAtPerimeter,
        Self::ProtectedByMitigatingControl,
    ];

    /// The word CycloneDX writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::CodeNotPresent => "code_not_present",
            Self::CodeNotReachable => "code_not_reachable",
            Self::RequiresConfiguration => "requires_configuration",
            Self::RequiresDependency => "requires_dependency",
            Self::RequiresEnvironment => "requires_environment",
            Self::ProtectedByCompiler => "protected_by_compiler",
            Self::ProtectedAtRuntime => "protected_at_runtime",
            Self::ProtectedAtPerimeter => "protected_at_perimeter",
            Self::ProtectedByMitigatingControl => "protected_by_mitigating_control",
        }
    }
}

/// What was or will be done about a vulnerability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    /// It cannot be fixed.
    CanNotFix,
    /// It will not be.
    WillNotFix,
    /// Updating fixes it.
    Update,
    /// Going back to an earlier version fixes it.
    Rollback,
    /// A workaround is available.
    WorkaroundAvailable,
}

impl Response {
    /// The word CycloneDX writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::CanNotFix => "can_not_fix",
            Self::WillNotFix => "will_not_fix",
            Self::Update => "update",
            Self::Rollback => "rollback",
            Self::WorkaroundAvailable => "workaround_available",
        }
    }
}

/// An analysis as a document wrote it, every word kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    /// Its state, where it names one: CycloneDX allows an analysis of a
    /// response or a detail alone.
    pub state: Option<State>,
    /// Its justification, where it gives one.
    pub justification: Option<Justification>,
    /// What was or will be done.
    pub response: Vec<Response>,
    /// What it says in words, where it says anything.
    pub detail: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{Justification, Response, State};

    /// The word `word`, read as JSON reads it.
    fn read<T: serde::de::DeserializeOwned>(word: &str) -> Option<T> {
        atomos_json::from_str(&format!("\"{word}\"")).ok()
    }

    #[test]
    fn every_word_reads_back_as_the_variant_it_names() {
        // Requirement: CycloneDX's words are read as the specification
        // enumerates them (decision 0281, R2). Technique: every value of
        // each enumeration. Oracle: CycloneDX 1.7's schema,
        // `impactAnalysisState`, `impactAnalysisJustification` and
        // `analysis.response`.
        for state in State::ALL {
            assert_eq!(read(state.word()), Some(state));
        }
        for justification in Justification::ALL {
            assert_eq!(read(justification.word()), Some(justification));
        }
        for response in [
            Response::CanNotFix,
            Response::WillNotFix,
            Response::Update,
            Response::Rollback,
            Response::WorkaroundAvailable,
        ] {
            assert_eq!(read(response.word()), Some(response));
        }
        assert_eq!(read::<State>("affected"), None, "a word of OpenVEX's");
    }
}
