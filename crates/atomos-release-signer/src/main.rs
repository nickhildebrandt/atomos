// SPDX-License-Identifier: Apache-2.0

//! `atomos-release-signer`, its one command line:
//!
//! - `sign <exchange> <key-file>` -- the request in the exchange directory
//!   signed or refused, the key the unit's credential loaded from
//!   `<key-file>`, the file the owner keeps, which is held to the key's rule
//!   as well ([`atomos_release_signer::key`]); nothing done, not even the
//!   key opened, where no tier verdict's key is configured beside it
//!   ([`atomos_release_signer::verdict`]); run by
//!   `atomos-release-sign.service`;
//! - `public <key-file>` -- the key's public half, a PEM block, on standard
//!   output, for the repository's `docs/release-key.pem`; run with the key's
//!   credential as the signer's unit has it;
//! - `verify <answer> <build> <commit> <public-key>` -- an answer checked
//!   against the build asked about and the key's public half, as the lane
//!   checks it before anything is published.
//!
//! Exit: 0 signed, said or verified; 1 refused, rejected or failed (said on
//! standard error, a line the journal reads); 2 no request to sign; 3 a
//! usage error.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::signature::PublicKey;
use atomos_release_signer::seam::{self, Answer};
use atomos_release_signer::{key, verdict, verify};

/// What it ends with where no request was there.
const NOTHING: u8 = 2;

/// What it ends with where its words are not one of its commands.
const USAGE: u8 = 3;

/// How it is used.
const USED: &str = "usage: atomos-release-signer sign <exchange> <key-file> | public <key-file> | verify <answer> <build> <commit> <public-key>";

/// A line to the journal, as systemd reads standard error.
#[expect(
    clippy::print_stderr,
    reason = "a line for the journal, which systemd reads from the program's standard error (CONTRIBUTING.md §6b)"
)]
fn say(text: impl std::fmt::Display) {
    eprintln!("atomos-release-signer: {text}");
}

/// `error` said whole, every cause under it (§5d rule 39).
fn said_of(error: impl std::error::Error) -> String {
    atomos_error::said(&error)
}

/// The unit's credentials directory, as systemd names it.
fn credentials() -> Option<PathBuf> {
    std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from)
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    // Which atomos made it, its one argument `--version` (decision 0068).
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    match words
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["sign", exchange, source] => signed(Path::new(exchange), Path::new(source)),
        ["public", source] => public(Path::new(source)),
        ["verify", answer, build, commit, public_key] => verified(
            Path::new(answer),
            Path::new(build),
            commit,
            Path::new(public_key),
        ),
        _ => {
            say(USED);
            ExitCode::from(USAGE)
        }
    }
}

/// `sign`.
fn signed(exchange: &Path, source: &Path) -> ExitCode {
    let Some(directory) = credentials() else {
        say(
            "no CREDENTIALS_DIRECTORY: the signer runs as its unit, which loads the release key for it alone",
        );
        return ExitCode::FAILURE;
    };
    if let Err(unconfigured) = verdict::configured(&directory) {
        say(atomos_error::said(&unconfigured));
        return ExitCode::FAILURE;
    }
    let key = match key::opened(source, key::OWNER, &directory) {
        Ok(key) => key,
        Err(unopened) => {
            say(atomos_error::said(&unopened));
            return ExitCode::FAILURE;
        }
    };
    match seam::sign(exchange, &key) {
        Ok(Answer::Nothing) => {
            say("no request to sign");
            ExitCode::from(NOTHING)
        }
        Ok(Answer::Signed(commit)) => {
            say(format!("signed the release of {commit}"));
            ExitCode::SUCCESS
        }
        Ok(Answer::Refused(refused)) => {
            say(format!("refused: {}", atomos_error::said(&refused)));
            ExitCode::FAILURE
        }
        Err(unwritten) => {
            say(atomos_error::said(&unwritten));
            ExitCode::FAILURE
        }
    }
}

/// `public`.
fn public(source: &Path) -> ExitCode {
    let Some(directory) = credentials() else {
        say(
            "no CREDENTIALS_DIRECTORY: the public half is said from the key as the signer's unit loads it",
        );
        return ExitCode::FAILURE;
    };
    let pem = key::opened(source, key::OWNER, &directory)
        .map_err(said_of)
        .and_then(|key| key.public().to_pem().map_err(said_of));
    match pem {
        Ok(pem) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "`public` hands the key's public half as data on its standard output, the PEM file a person keeps as docs/release-key.pem, never a report of what it does"
            )]
            let written = std::io::stdout().lock().write_all(pem.as_bytes());
            handed(written)
        }
        Err(why) => {
            say(why);
            ExitCode::FAILURE
        }
    }
}

/// What `public` ends with once its public half was `written` to standard
/// output, or was not.
fn handed(written: Result<(), std::io::Error>) -> ExitCode {
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(format!(
                "the public half could not be written: {}",
                said_of(error)
            ));
            ExitCode::FAILURE
        }
    }
}

/// `verify`.
fn verified(answer: &Path, build: &Path, commit: &str, public_key: &Path) -> ExitCode {
    let key = match std::fs::read(public_key) {
        Ok(text) => match PublicKey::read_pem(&text) {
            Ok(key) => key,
            Err(unreadable) => {
                say(format!(
                    "{} is no public half of a composite key: {}",
                    public_key.display(),
                    atomos_error::said(&unreadable)
                ));
                return ExitCode::FAILURE;
            }
        },
        Err(error) => {
            say(format!(
                "{} could not be read: {}",
                public_key.display(),
                atomos_error::said(&error)
            ));
            return ExitCode::FAILURE;
        }
    };
    match verify::checked(answer, build, commit, &key) {
        Ok(()) => {
            say(format!(
                "the answer signs the release of {commit} with the release key {}",
                key.fingerprint()
            ));
            ExitCode::SUCCESS
        }
        Err(rejected) => {
            say(atomos_error::said(&rejected));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use super::handed;

    /// Verifies: REQ-SIGN-203. Technique: fault injection. Oracle: the
    /// program's documented exit statuses.
    #[test]
    fn a_public_half_standard_output_did_not_take_ends_in_failure() {
        // Fault injection: standard output refusing the write, as a full
        // file system does -> 1; taking it -> 0.
        let status = |code: ExitCode| format!("{code:?}");
        assert_eq!(
            status(handed(Err(std::io::Error::other("no space left")))),
            status(ExitCode::FAILURE)
        );
        assert_eq!(status(handed(Ok(()))), status(ExitCode::SUCCESS));
    }
}
