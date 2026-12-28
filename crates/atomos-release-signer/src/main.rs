// SPDX-License-Identifier: Apache-2.0

//! `atomos-release-signer`, its one command line:
//!
//! - `sign <exchange> <key-file>` -- the request in the exchange directory
//!   signed or refused, the key the unit's credential loaded from
//!   `<key-file>`, the file the owner keeps, which is held to the key's rule
//!   as well ([`atomos_release_signer::key`]); run by
//!   `atomos-release-sign.service`;
//! - `public <key-file>` -- the key's public half, a PEM block, on standard
//!   output, for the repository's `docs/release-key.pem`; run with the key's
//!   credential as the signer's unit has it;
//! - `verify <answer> <build> <commit> <public-key>` -- an answer checked
//!   against the build asked about and the key's public half, as the lane
//!   checks it before it lays the release out.
//!
//! Exit: 0 signed, said or verified; 1 refused, rejected or failed (said
//! through the journal, an error; a signing a notice); 2 no request to sign; 3 a
//! usage error; 4 `verify`'s public half not read, so nothing checked --
//! no verdict on the answer, which the lane keeps.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::signature::PublicKey;
use atomos_journal::Priority;
use atomos_journal::message::Message;
use atomos_journal::message::release_signer::{
    RELEASE_SIGNER_ANSWER_REJECTED, RELEASE_SIGNER_ANSWER_VERIFIED, RELEASE_SIGNER_KEY_UNOPENED,
    RELEASE_SIGNER_NOTHING_ASKED, RELEASE_SIGNER_PUBLIC_HALF_UNREAD,
    RELEASE_SIGNER_PUBLIC_HALF_UNSAID, RELEASE_SIGNER_REQUEST_REFUSED, RELEASE_SIGNER_SIGNED,
    RELEASE_SIGNER_UNANSWERED,
};
use atomos_release_signer::seam::{self, Answer};
use atomos_release_signer::{key, verify};

/// What it ends with where no request was there.
const NOTHING: u8 = 2;

/// What it ends with where its words are not one of its commands.
const USAGE: u8 = 3;

/// What `verify` ends with where the public half could not be read: no
/// verdict on the answer, which a rejection (1) would be.
const UNCHECKED: u8 = 4;

/// How it is used.
const USED: &str = "usage: atomos-release-signer sign <exchange> <key-file> | public <key-file> | verify <answer> <build> <commit> <public-key>";

/// Says `text`, an instance of the catalogue's `message`, to the journal at
/// `priority`, through the process's journal (decision 0256), from the line
/// that calls it: the one place the program writes a line (§5d rule 27,
/// §12d). A refusal or a failure is an error, a signing a notice, a
/// verified answer an information.
#[track_caller]
fn say(priority: Priority, message: &'static Message, text: impl std::fmt::Display) {
    atomos_journal::say(priority, message, format!("atomos-release-signer: {text}"));
}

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
        _ => usage(),
    }
}

/// `sign`.
fn signed(exchange: &Path, source: &Path) -> ExitCode {
    let Some(directory) = credentials() else {
        say(
            Priority::Error,
            &RELEASE_SIGNER_KEY_UNOPENED,
            "no CREDENTIALS_DIRECTORY: the signer runs as its unit, which loads the release key for it alone",
        );
        return ExitCode::FAILURE;
    };
    let key = match key::opened(source, key::OWNER, &directory) {
        Ok(key) => key,
        Err(unopened) => {
            say(
                Priority::Error,
                &RELEASE_SIGNER_KEY_UNOPENED,
                atomos_error::said(&unopened),
            );
            return ExitCode::FAILURE;
        }
    };
    match seam::sign(exchange, &key) {
        Ok(Answer::Nothing) => {
            say(
                Priority::Error,
                &RELEASE_SIGNER_NOTHING_ASKED,
                "no request to sign",
            );
            ExitCode::from(NOTHING)
        }
        Ok(Answer::Signed(commit)) => {
            say(
                Priority::Notice,
                &RELEASE_SIGNER_SIGNED,
                format!("signed the release of {commit}"),
            );
            ExitCode::SUCCESS
        }
        Ok(Answer::Refused(refused)) => {
            say(
                Priority::Error,
                &RELEASE_SIGNER_REQUEST_REFUSED,
                format!("refused: {}", atomos_error::said(&refused)),
            );
            ExitCode::FAILURE
        }
        Err(unwritten) => {
            say(
                Priority::Error,
                &RELEASE_SIGNER_UNANSWERED,
                atomos_error::said(&unwritten),
            );
            ExitCode::FAILURE
        }
    }
}

/// `public`.
fn public(source: &Path) -> ExitCode {
    let Some(directory) = credentials() else {
        say(
            Priority::Error,
            &RELEASE_SIGNER_PUBLIC_HALF_UNSAID,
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
                reason = "`public` hands the public half alone, as data on its standard output: the PEM file a person keeps as docs/release-key.pem, never a report of what it does"
            )]
            let written = std::io::stdout().lock().write_all(pem.as_bytes());
            handed(written)
        }
        Err(why) => {
            say(Priority::Error, &RELEASE_SIGNER_PUBLIC_HALF_UNSAID, why);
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
            say(
                Priority::Error,
                &RELEASE_SIGNER_PUBLIC_HALF_UNSAID,
                format!("the public half could not be written: {}", said_of(error)),
            );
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
                say(
                    Priority::Error,
                    &RELEASE_SIGNER_PUBLIC_HALF_UNREAD,
                    format!(
                        "{} is no public half of a composite key: {}",
                        public_key.display(),
                        atomos_error::said(&unreadable)
                    ),
                );
                return ExitCode::from(UNCHECKED);
            }
        },
        Err(error) => {
            say(
                Priority::Error,
                &RELEASE_SIGNER_PUBLIC_HALF_UNREAD,
                format!(
                    "{} could not be read: {}",
                    public_key.display(),
                    atomos_error::said(&error)
                ),
            );
            return ExitCode::from(UNCHECKED);
        }
    };
    match verify::checked(answer, build, commit, &key) {
        Ok(()) => {
            say(
                Priority::Info,
                &RELEASE_SIGNER_ANSWER_VERIFIED,
                format!(
                    "the answer signs the release of {commit} with the release key {}",
                    key.fingerprint()
                ),
            );
            ExitCode::SUCCESS
        }
        Err(rejected) => {
            say(
                Priority::Error,
                &RELEASE_SIGNER_ANSWER_REJECTED,
                atomos_error::said(&rejected),
            );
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
