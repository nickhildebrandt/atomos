// SPDX-License-Identifier: Apache-2.0

//! What a signature attests, written for its reader: `CHECKS.txt`
//! (decision 0115, §4, as amended on 2026-12-24; the coordinator's ruling
//! of 2026-12-22, which follows the owner's decision of 2026-12-18 that the
//! key signs `SHA256SUMS` and `CHECKS.txt`).
//!
//! A release is built once (D-20261224-0010). The signer writes
//! `CHECKS.txt` itself, from the one build's statement and list it checked
//! ([`Release`]), and from nothing else: the same inputs give the same
//! bytes, so the lane, which holds the same inputs, writes it again and
//! holds the signer's answer to it. It names the commit and the version,
//! the build -- the release VM, which packaged the programs a stage-3 run
//! tested -- and that run, the build's statement by its file's name and
//! SHA-256, and every artefact, with its sum. The statement is published
//! beside it, unsigned, as `provenance.<host>.json`: the signature covers
//! it through the sum `CHECKS.txt` names. Nothing of when or how long
//! anything ran is in it.
//!
//! Every word it takes from the statement was checked before
//! ([`crate::release::provenance::released`]): the commit is one as Git
//! names one, the version and the stage-3 run are as files are named, and
//! the builder's host is a host's name.

use crate::release::provenance::{Release, Statement};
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
/// bytes, in this order: the build's list, `CHECKS.txt`, and the build's
/// statement as [`Statement::written`] writes it. `sum` gives a file's
/// SHA-256.
///
/// # Errors
///
/// Where the statement's sum could not be had.
pub fn published<E>(
    release: &Release,
    sum: impl Fn(&[u8]) -> Result<Digest, E>,
) -> Result<Vec<(String, Vec<u8>)>, E> {
    let statement = release.statement();
    let written = statement.written();
    let checks = text(release, &sum(written.as_bytes())?);
    Ok(vec![
        (SUMS.to_owned(), release.bytes()),
        (CHECKS.to_owned(), checks.into_bytes()),
        (statement_name(statement), written.into_bytes()),
    ])
}

/// `CHECKS.txt` of `release`, its statement's SHA-256 `statement_sum`.
fn text(release: &Release, statement_sum: &Digest) -> String {
    let statement = release.statement();
    let version = &statement
        .predicate
        .build_definition
        .external_parameters
        .version;
    let mut text = format!(
        "atomos {version}, commit {commit}\n\
         \n\
         The release key signs this file and {SUMS}: the artefacts of\n\
         the one build of this commit, which packaged the programs a\n\
         stage-3 run tested (decision 0115).\n\
         \n\
         Built and tested: {builder}, which packaged the programs\n\
         stage-3 run {run} tested.\n\
         \x20 Its statement: {name}, SHA-256 {statement_sum}\n\
         \n\
         The artefacts, as {SUMS} lists them:\n",
        commit = statement.commit(),
        builder = statement.builder(),
        run = statement.tested_by().unwrap_or_default(),
        name = statement_name(statement),
    );
    text.push_str(&String::from_utf8_lossy(&release.bytes()));
    text
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::{CHECKS, published, statement_name};
    use crate::continuous::tables::Second;
    use crate::release::provenance::{Made, Release, Statement, released};
    use crate::release::sign::SUMS;
    use crate::release::sums::{Digest, Entry, Sums};

    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const L: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const PACKAGE: &str = "atomos_0.1.0~nightly.20261222-1_amd64.deb";

    fn statement(host: &str, run: &str, times: (i64, i64)) -> Statement {
        let second =
            |seconds| Second::containing(Timestamp::from_second(seconds).expect("a second"));
        Statement::of(
            &Made {
                commit: COMMIT.to_owned(),
                version: "0.1.0-nightly.20261222".to_owned(),
                epoch: 1_766_400_000,
                lock: Digest::of_text(L).expect("a digest"),
                toolchain: vec!["rustc 1.99.0".to_owned()],
                environment: "reference".to_owned(),
                surroundings: Vec::new(),
                tested_by: Some(run.to_owned()),
                host: host.to_owned(),
                invocation: "build".to_owned(),
                times: (second(times.0), second(times.1)),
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

    fn release(statement: Statement) -> Release {
        let sums = Sums::read(format!("{A}  {PACKAGE}\n").as_bytes()).expect("a list");
        released(sums, statement, COMMIT).expect("released")
    }

    #[test]
    fn checks_names_the_commit_the_build_the_run_its_statement_and_every_artefact() {
        // Specification (the coordinator's ruling (c), decision 0115 as
        // amended 2026-12-24): the commit, the one build, the stage-3 run,
        // its statement by name and sum, and the list; the statement
        // published as it is written.
        let sum = |bytes: &[u8]| Ok::<_, ()>(length(bytes));
        let tested = statement("atomos-build4", "stage3-20261222T1800Z", (1, 2));
        let files = published(&release(tested.clone()), sum).expect("published");
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, [SUMS, CHECKS, "provenance.atomos-build4.json"]);
        let checks = String::from_utf8(files[1].1.clone()).expect("text");
        let tested_sum = format!("{:064x}", tested.written().len());
        assert_eq!(
            checks,
            format!(
                "atomos 0.1.0-nightly.20261222, commit {COMMIT}\n\
                 \n\
                 The release key signs this file and SHA256SUMS: the artefacts of\n\
                 the one build of this commit, which packaged the programs a\n\
                 stage-3 run tested (decision 0115).\n\
                 \n\
                 Built and tested: urn:atomos:builder:atomos-build4, which packaged the programs\n\
                 stage-3 run stage3-20261222T1800Z tested.\n\
                 \x20 Its statement: provenance.atomos-build4.json, SHA-256 {tested_sum}\n\
                 \n\
                 The artefacts, as SHA256SUMS lists them:\n\
                 {A}  {PACKAGE}\n"
            )
        );
        assert!(checks.is_ascii());
        assert_eq!(files[0].1, format!("{A}  {PACKAGE}\n").into_bytes());
        assert_eq!(files[2].1, tested.written().into_bytes());
        assert_eq!(statement_name(&tested), "provenance.atomos-build4.json");
    }

    #[test]
    fn the_same_release_gives_the_same_bytes_and_another_run_other_bytes() {
        // Invariant (determinism): the same inputs give the same files;
        // metamorphic: another run named is said in CHECKS.txt, and the
        // list stays the same bytes.
        let sum = |bytes: &[u8]| Ok::<_, ()>(length(bytes));
        let once = published(&release(statement("atomos-build4", "run-1", (1, 2))), sum);
        let again = published(&release(statement("atomos-build4", "run-1", (1, 2))), sum);
        assert_eq!(once, again);
        let other = published(&release(statement("atomos-build4", "run-2", (1, 2))), sum);
        let (once, other) = (once.expect("published"), other.expect("published"));
        assert_eq!(once[0], other[0]);
        assert!(
            String::from_utf8_lossy(&other[1].1).contains("\nstage-3 run run-2 tested.\n"),
            "{other:?}"
        );
    }

    #[test]
    fn a_sum_that_cannot_be_had_publishes_nothing() {
        // Fault injection: the statement's sum fails, and the failure is
        // the answer, no file written (oracle: the error passed through).
        let failing = |_: &[u8]| -> Result<Digest, &'static str> { Err("no sum") };
        assert_eq!(
            published(
                &release(statement("atomos-build4", "run-1", (1, 2))),
                failing
            ),
            Err("no sum")
        );
    }
}
