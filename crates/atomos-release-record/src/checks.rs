// SPDX-License-Identifier: Apache-2.0

//! What a signature attests, written for its reader: `CHECKS.txt`
//! (decision 0115, §4; the coordinator's ruling of 2026-12-22, which
//! follows the owner's decision of 2026-12-18 that the key signs
//! `SHA256SUMS` and `CHECKS.txt`).
//!
//! It is written from the two statements the signer checked and the list
//! both builders wrote, and from nothing else: the same inputs give the
//! same bytes. So the signer writes it, the lane that asks the signer
//! writes it again and holds the answer to it, and the person who checks a
//! published release writes it again from the statements and the list
//! published beside it -- three readers of one writer, never a parser of
//! its text. It names the commit and the version, both builders -- the
//! release VM, which packaged the programs a stage-3 run tested, and that
//! run; the rebuild -- each builder's statement by its file's name and
//! SHA-256, and every artefact both made, with its sum. The statements are
//! published beside it, unsigned, as `provenance.<host>.json`: the
//! signature covers them through the sums `CHECKS.txt` names. Nothing of
//! when or how long anything ran is in it.

use crate::statement::Statement;
use crate::sums::Sums;

/// The list of sums a builder leaves, and the one signed.
pub const SUMS: &str = "SHA256SUMS";

/// What the signature attests, signed with the list of sums.
pub const CHECKS: &str = "CHECKS.txt";

/// The file a release publishes `statement` as: `provenance.<host>.json`.
#[must_use]
pub fn statement_name(statement: &Statement) -> String {
    format!("provenance.{}.json", statement.host())
}

/// `CHECKS.txt` of the list `sums`, the release VM's statement `tested`
/// and the rebuild's `rebuilt`, each with the SHA-256 of its file in
/// lower-case hexadecimal. Which
/// statement is which is the signer's to have checked (`atomos-ci`'s
/// `release::provenance::roles`): written here as it is given.
#[must_use]
pub fn written(
    sums: &Sums,
    (tested, tested_sum): (&Statement, &str),
    (rebuilt, rebuilt_sum): (&Statement, &str),
) -> String {
    let version = &tested
        .predicate
        .build_definition
        .external_parameters
        .version;
    let mut text = format!(
        "atomos {version}, commit {commit}\n\
         \n\
         The release key signs this file and {SUMS} only where two\n\
         independent builders made the same bytes of every artefact\n\
         (decision 0115).\n\
         \n\
         Built and tested: {tested_builder}, which packaged the programs\n\
         stage-3 run {run} tested.\n\
         \x20 Its statement: {tested_name}, SHA-256 {tested_sum}\n\
         Rebuilt anew: {rebuilt_builder}, from the commit alone, in\n\
         surroundings changed on purpose.\n\
         \x20 Its statement: {rebuilt_name}, SHA-256 {rebuilt_sum}\n\
         \n\
         The artefacts both made, as {SUMS} lists them:\n",
        commit = tested.commit(),
        tested_builder = tested.builder(),
        run = tested.tested_by().unwrap_or_default(),
        tested_name = statement_name(tested),
        rebuilt_builder = rebuilt.builder(),
        rebuilt_name = statement_name(rebuilt),
    );
    text.push_str(&String::from_utf8_lossy(&sums.bytes()));
    text
}

#[cfg(test)]
mod tests {
    use super::{statement_name, written};
    use crate::statement::Statement;
    use crate::statement::tests::{A, COMMIT, entries, made};
    use crate::sums::Sums;

    /// Requirement: `CHECKS.txt` names the commit, both builders, the
    /// stage-3 run, each statement by its file's name and sum, and the
    /// list, in ASCII (the coordinator's ruling (c) of 2026-12-22).
    /// Technique: one release VM's statement and one rebuild's. Oracle:
    /// the text, written by hand.
    #[test]
    fn checks_names_the_commit_both_builders_the_run_the_statements_and_every_artefact() {
        let tested = Statement::of(&made("atomos-build4"), &entries());
        let rebuilt = Statement::of(&made("router"), &entries());
        let sums =
            Sums::read(format!("{A}  atomos_0.1.0~nightly.20261222-1_amd64.deb\n").as_bytes())
                .expect("a list");
        let (one, two) = ("1".repeat(64), "2".repeat(64));
        let text = written(&sums, (&tested, &one), (&rebuilt, &two));
        assert_eq!(
            text,
            format!(
                "atomos 0.1.0-nightly.20261222, commit {COMMIT}\n\
                 \n\
                 The release key signs this file and SHA256SUMS only where two\n\
                 independent builders made the same bytes of every artefact\n\
                 (decision 0115).\n\
                 \n\
                 Built and tested: urn:atomos:builder:atomos-build4, which packaged the programs\n\
                 stage-3 run stage3-run-1 tested.\n\
                 \x20 Its statement: provenance.atomos-build4.json, SHA-256 {one}\n\
                 Rebuilt anew: urn:atomos:builder:router, from the commit alone, in\n\
                 surroundings changed on purpose.\n\
                 \x20 Its statement: provenance.router.json, SHA-256 {two}\n\
                 \n\
                 The artefacts both made, as SHA256SUMS lists them:\n\
                 {A}  atomos_0.1.0~nightly.20261222-1_amd64.deb\n"
            )
        );
        assert!(text.is_ascii());
        assert_eq!(statement_name(&rebuilt), "provenance.router.json");
    }
}
