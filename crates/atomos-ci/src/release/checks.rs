// SPDX-License-Identifier: Apache-2.0

//! What a signature attests, written for its reader: `CHECKS.txt`
//! (decision 0115, §4; the coordinator's ruling of 2026-12-22, which
//! follows the owner's decision of 2026-12-18 that the key signs
//! `SHA256SUMS` and `CHECKS.txt`).
//!
//! The signer writes it itself, from the two statements it checked and the
//! list both builders wrote, and from nothing else: the same inputs give
//! the same bytes, so the lane, which holds the same inputs, writes it
//! again and holds the signer's answer to it. It names the commit and the
//! version, both builders -- the release VM, which packaged the programs a
//! stage-3 run tested, and that run; the rebuild -- each builder's
//! statement by its file's name and SHA-256, and every artefact both made,
//! with its sum. The statements are published beside it, unsigned, as
//! `provenance.<host>.json`: the signature covers them through the sums
//! `CHECKS.txt` names. Nothing of when or how long anything ran is in it.
//!
//! Every word it takes from a statement was checked before
//! ([`crate::release::provenance::attested`]): the commit is one as Git
//! names one, the version and the stage-3 run are as files are named, and
//! each builder's host is a host's name. Where the statements are not one
//! package of tested programs and one rebuild, nothing is written.

use crate::release::compare::Agreed;
use crate::release::provenance::{self, Statement, Unattested};
use crate::release::sign::SUMS;
use crate::release::sums::Digest;

/// What the signature attests, signed with the list of sums.
pub const CHECKS: &str = "CHECKS.txt";

/// The file a release publishes `statement` as: `provenance.<host>.json`.
#[must_use]
pub fn statement_name(statement: &Statement) -> String {
    format!("provenance.{}.json", statement.host())
}

/// The files of a release beside its signatures, each its name and its
/// bytes, in this order: the agreed list, `CHECKS.txt`, and the release
/// VM's statement and the rebuild's, each as [`Statement::written`] writes
/// it. `sum` gives a file's SHA-256.
///
/// # Errors
///
/// Where the statements are not one package of tested programs and one
/// rebuild, or a sum could not be had.
pub fn published<E: From<Unattested>>(
    agreed: &Agreed,
    first: &Statement,
    second: &Statement,
    sum: impl Fn(&[u8]) -> Result<Digest, E>,
) -> Result<Vec<(String, Vec<u8>)>, E> {
    let (tested, rebuilt) = provenance::roles(first, second)?;
    let (tested_bytes, rebuilt_bytes) = (tested.written(), rebuilt.written());
    let checks = text(
        agreed,
        (tested, &sum(tested_bytes.as_bytes())?),
        (rebuilt, &sum(rebuilt_bytes.as_bytes())?),
    );
    Ok(vec![
        (SUMS.to_owned(), agreed.bytes()),
        (CHECKS.to_owned(), checks.into_bytes()),
        (statement_name(tested), tested_bytes.into_bytes()),
        (statement_name(rebuilt), rebuilt_bytes.into_bytes()),
    ])
}

/// `CHECKS.txt` of `agreed`, the release VM's statement `tested` and the
/// rebuild's `rebuilt`, each with its SHA-256.
fn text(
    agreed: &Agreed,
    (tested, tested_sum): (&Statement, &Digest),
    (rebuilt, rebuilt_sum): (&Statement, &Digest),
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
    text.push_str(&String::from_utf8_lossy(&agreed.bytes()));
    text
}

#[cfg(test)]
mod tests {
    use super::{CHECKS, published, statement_name};
    use crate::release::compare::compare;
    use crate::release::provenance::{Made, Statement, Unattested};
    use crate::release::sign::SUMS;
    use crate::release::sums::{Digest, Entry};

    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const L: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const PACKAGE: &str = "atomos_0.1.0~nightly.20261222-1_amd64.deb";

    fn statement(host: &str, environment: &str, run: Option<&str>, times: (u64, u64)) -> Statement {
        Statement::of(
            &Made {
                commit: COMMIT.to_owned(),
                version: "0.1.0-nightly.20261222".to_owned(),
                epoch: 1_766_400_000,
                lock: Digest::of_text(L).expect("a digest"),
                toolchain: vec!["rustc 1.99.0".to_owned()],
                environment: environment.to_owned(),
                surroundings: Vec::new(),
                tested_by: run.map(str::to_owned),
                host: host.to_owned(),
                invocation: "build".to_owned(),
                times,
            },
            &[Entry {
                name: PACKAGE.to_owned(),
                digest: Digest::of_text(A).expect("a digest"),
            }],
        )
    }

    /// A sum that is a fixed function of the bytes: their length, in the
    /// digits of a SHA-256.
    fn length(bytes: &[u8]) -> Digest {
        Digest::of_text(&format!("{:064x}", bytes.len())).expect("a digest")
    }

    fn agreed() -> crate::release::compare::Agreed {
        let bytes = format!("{A}  {PACKAGE}\n").into_bytes();
        compare(&bytes, &bytes).expect("agreed")
    }

    /// Verifies: REQ-SIGN-130. Technique: partition. Oracle: specification (the text written out).
    #[test]
    fn checks_names_the_commit_both_builders_the_run_the_statements_and_every_artefact() {
        // Specification (the coordinator's ruling (c)): the commit, both
        // builders, the stage-3 run, each statement by name and sum, and
        // the agreed list; the statements published as they are written.
        let sum = |bytes: &[u8]| Ok::<_, Unattested>(length(bytes));
        let tested = statement(
            "atomos-build4",
            "reference",
            Some("stage3-20261222T1800Z"),
            (1, 2),
        );
        let rebuilt = statement("router", "changed", None, (3, 4));
        let files = published(&agreed(), &tested, &rebuilt, sum).expect("published");
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                SUMS,
                CHECKS,
                "provenance.atomos-build4.json",
                "provenance.router.json"
            ]
        );
        let checks = String::from_utf8(files[1].1.clone()).expect("text");
        let tested_sum = format!("{:064x}", tested.written().len());
        let rebuilt_sum = format!("{:064x}", rebuilt.written().len());
        assert_eq!(
            checks,
            format!(
                "atomos 0.1.0-nightly.20261222, commit {COMMIT}\n\
                 \n\
                 The release key signs this file and SHA256SUMS only where two\n\
                 independent builders made the same bytes of every artefact\n\
                 (decision 0115).\n\
                 \n\
                 Built and tested: urn:atomos:builder:atomos-build4, which packaged the programs\n\
                 stage-3 run stage3-20261222T1800Z tested.\n\
                 \x20 Its statement: provenance.atomos-build4.json, SHA-256 {tested_sum}\n\
                 Rebuilt anew: urn:atomos:builder:router, from the commit alone, in\n\
                 surroundings changed on purpose.\n\
                 \x20 Its statement: provenance.router.json, SHA-256 {rebuilt_sum}\n\
                 \n\
                 The artefacts both made, as SHA256SUMS lists them:\n\
                 {A}  {PACKAGE}\n"
            )
        );
        assert!(checks.is_ascii());
        assert_eq!(files[0].1, agreed().bytes());
        assert_eq!(files[2].1, tested.written().into_bytes());
        assert_eq!(statement_name(&rebuilt), "provenance.router.json");
    }

    #[test]
    fn the_same_statements_in_either_order_give_the_same_bytes() {
        // Invariant (determinism): the same inputs, whichever side each
        // came from, give the same files.
        let sum = |bytes: &[u8]| Ok::<_, Unattested>(length(bytes));
        let tested = statement("atomos-build4", "reference", Some("run-1"), (1, 2));
        let rebuilt = statement("router", "changed", None, (3, 4));
        let once = published(&agreed(), &tested, &rebuilt, sum).expect("published");
        let again = published(&agreed(), &rebuilt, &tested, sum).expect("published");
        assert_eq!(once, again);
    }

    #[test]
    fn statements_that_are_not_one_tested_package_and_one_rebuild_publish_nothing() {
        // Partition of the roles: two packages, two rebuilds, a package that
        // names no run, a rebuild that names one.
        let sum = |bytes: &[u8]| Ok::<_, Unattested>(length(bytes));
        let tested = statement("atomos-build4", "reference", Some("run-1"), (1, 2));
        let rebuilt = statement("router", "changed", None, (3, 4));
        let untested = statement("atomos-build4", "reference", None, (1, 2));
        let claimed = statement("router", "changed", Some("run-1"), (3, 4));
        for (first, second) in [
            (&tested, &tested),
            (&rebuilt, &rebuilt),
            (&untested, &rebuilt),
            (&tested, &claimed),
        ] {
            assert!(published(&agreed(), first, second, sum).is_err());
        }
        let failing =
            |_: &[u8]| -> Result<Digest, Unattested> { Err(Unattested::Inputs { what: "a sum" }) };
        assert_eq!(
            published(&agreed(), &tested, &rebuilt, failing),
            Err(Unattested::Inputs { what: "a sum" })
        );
    }
}
