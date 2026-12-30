// SPDX-License-Identifier: Apache-2.0

//! `atomos-release-signer`, its one command line:
//!
//! - `sign <request> <key-file>` -- the request in the directory
//!   `<request>` checked, and only then the release key in `<key-file>`,
//!   the owner's own file ([`atomos_release_signer::key`]), opened to sign
//!   it, its answer written beside the request as `answer/`; or refused,
//!   saying why, nothing written. Run by the owner, as his own account, on
//!   his own computer;
//! - `public <key-file>` -- the key's public half, a PEM block, on standard
//!   output, for the repository's `docs/release-key.pem`;
//! - `verify <answer> <build> <commit> <public-key>` -- an answer checked
//!   against the build asked about and the key's public half, as the lane
//!   checks it before it lays the release out.
//!
//! It shows what it does as every command of atomos does, through
//! atomos-output (CONTRIBUTING §6b): its steps and their outcomes on
//! standard error, a refusal as its last line, and what it answers -- the
//! public half -- on standard output.
//!
//! Exit: 0 signed, said or verified; 1 refused or rejected; 2 failed: the
//! key did not sign or the answer could not be written, and nothing is
//! handed over; 3 a usage error; 4 `verify`'s public half not read, so
//! nothing checked -- no verdict on the answer, which the lane keeps.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use atomos_cryptography::signature::PublicKey;
use atomos_output::Output;
use atomos_release_signer::{key, seam, verify};

/// What it ends with where the key did not sign or the answer could not be
/// written.
const UNANSWERED: u8 = 2;

/// What it ends with where its words are not one of its commands.
const USAGE: u8 = 3;

/// What `verify` ends with where the public half could not be read: no
/// verdict on the answer, which a rejection (1) would be.
const UNCHECKED: u8 = 4;

/// How it is used.
const USED: &str = "usage: atomos-release-signer sign <request> <key-file> | public <key-file> | verify <answer> <build> <commit> <public-key>";

/// Its usage, answered on its standard error to whoever started it with
/// other words, as the other programs of atomos answer theirs.
#[expect(
    clippy::print_stderr,
    reason = "a program answers whoever started it on its standard streams -- its version, its usage -- never a line of the journal (CONTRIBUTING.md §6b)"
)]
fn usage() -> ExitCode {
    eprintln!("{USED}");
    ExitCode::from(USAGE)
}

/// `error` said whole, every cause under it (§5d rule 39).
fn said_of(error: impl std::error::Error) -> String {
    atomos_error::said(&error)
}

/// The account that runs the command, which owns the key's file: the
/// effective user, the one the kernel checks access for.
fn account() -> u32 {
    atomos_syscall::process::geteuid().as_raw()
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    // Which atomos made it, its one argument `--version` (decision 0068).
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let output = Output::new(false);
    match words
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["sign", request, source] => signed(&output, Path::new(request), Path::new(source)),
        ["public", source] => public(&output, Path::new(source)),
        ["verify", answer, build, commit, public_key] => verified(
            &output,
            Path::new(answer),
            Path::new(build),
            commit,
            Path::new(public_key),
        ),
        _ => usage(),
    }
}

/// `sign`: the request checked, then the key opened, then the release
/// signed and its answer handed over -- each a step of its route.
fn signed(output: &Output, request: &Path, source: &Path) -> ExitCode {
    let route = output.route(format!("Sign the release asked in {}", request.display()));
    let checking = route.add(
        "Check the request: your own, its build against its commit, its run's claims as its statement records them",
    );
    let opening = route.add("Open the release key");
    let drafting = route.add("Sign the list and CHECKS.txt, and write the answer whole");
    let handing = route.add("Move the answer into place beside the request");
    route.plan();
    let checked = match route.run(checking, || seam::checked(request, account())) {
        Ok(checked) => checked,
        Err(refused) => {
            output.error(&format!("refused, nothing signed: {}", said_of(refused)));
            return ExitCode::FAILURE;
        }
    };
    // What he signs, shown before the key is opened: the commit, the run
    // that tested it and every artefact by its SHA-256.
    for line in checked.shown() {
        output.note(&format!("signs: {line}"));
    }
    let key = match route.run(opening, || key::opened(source, account())) {
        Ok(key) => key,
        Err(unopened) => {
            output.error(&format!("nothing signed: {}", said_of(unopened)));
            return ExitCode::FAILURE;
        }
    };
    let signed = route
        .run(drafting, || checked.drafted(&key))
        .and_then(|drafted| {
            route
                .run(handing, || drafted.handed())
                .map_err(seam::Unanswered::from)
        });
    match signed {
        Ok(signed) => {
            output.note(&format!(
                "signed the release of {}: its answer is {}",
                signed.commit,
                signed.answer.display()
            ));
            ExitCode::SUCCESS
        }
        Err(unanswered) => {
            output.error(&format!("no answer handed over: {}", said_of(unanswered)));
            ExitCode::from(UNANSWERED)
        }
    }
}

/// `public`.
fn public(output: &Output, source: &Path) -> ExitCode {
    let pem = key::opened(source, account())
        .map_err(said_of)
        .and_then(|key| key.public().to_pem().map_err(said_of));
    match pem {
        Ok(pem) => {
            output.answer(&pem);
            ExitCode::SUCCESS
        }
        Err(why) => {
            output.error(&format!("the public half is not said: {why}"));
            ExitCode::FAILURE
        }
    }
}

/// `verify`.
fn verified(
    output: &Output,
    answer: &Path,
    build: &Path,
    commit: &str,
    public_key: &Path,
) -> ExitCode {
    let key = match std::fs::read(public_key) {
        Ok(text) => match PublicKey::read_pem(&text) {
            Ok(key) => key,
            Err(unreadable) => {
                output.error(&format!(
                    "{} is no public half of a composite key: {}",
                    public_key.display(),
                    said_of(unreadable)
                ));
                return ExitCode::from(UNCHECKED);
            }
        },
        Err(error) => {
            output.error(&format!(
                "{} could not be read: {}",
                public_key.display(),
                said_of(error)
            ));
            return ExitCode::from(UNCHECKED);
        }
    };
    match verify::checked(answer, build, commit, &key) {
        Ok(()) => {
            output.note(&format!(
                "the answer signs the release of {commit} with the release key {}",
                key.fingerprint()
            ));
            ExitCode::SUCCESS
        }
        Err(rejected) => {
            output.error(&said_of(rejected));
            ExitCode::FAILURE
        }
    }
}
