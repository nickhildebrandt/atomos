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

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::signature::PublicKey;
use atomos_journal::Priority;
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

/// A text of the signer's, as it says each to the journal through the
/// process's journal (decision 0256), at the line that says it (§5d rule
/// 27, §12d): its name, then the text. A refusal or a failure is an error,
/// a signing a notice, a verified answer an information.
fn line(text: impl std::fmt::Display) -> String {
    format!("atomos-release-signer: {text}")
}

/// Its usage, answered on its standard error to whoever started it with
/// other words, as every command of atomos says its refusal: through
/// atomos-output, never a line of the journal (CONTRIBUTING.md §6b).
fn usage() -> ExitCode {
    atomos_output::Output::new(false).error(USED);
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
    let opened = credentials()
        .ok_or_else(|| {
            "no CREDENTIALS_DIRECTORY: the signer runs as its unit, which loads the release key for it alone"
                .to_owned()
        })
        .and_then(|directory| key::opened(source, key::OWNER, &directory).map_err(said_of));
    let key = match opened {
        Ok(key) => key,
        Err(why) => {
            atomos_journal::say(Priority::Error, &RELEASE_SIGNER_KEY_UNOPENED, line(why));
            return ExitCode::FAILURE;
        }
    };
    match seam::sign(exchange, &key) {
        Ok(Answer::Nothing) => {
            atomos_journal::say(
                Priority::Error,
                &RELEASE_SIGNER_NOTHING_ASKED,
                line("no request to sign"),
            );
            ExitCode::from(NOTHING)
        }
        Ok(Answer::Signed(commit)) => {
            atomos_journal::say(
                Priority::Notice,
                &RELEASE_SIGNER_SIGNED,
                line(format_args!("signed the release of {commit}")),
            );
            ExitCode::SUCCESS
        }
        Ok(Answer::Refused(refused)) => {
            atomos_journal::say(
                Priority::Error,
                &RELEASE_SIGNER_REQUEST_REFUSED,
                line(format_args!("refused: {}", atomos_error::said(&refused))),
            );
            ExitCode::FAILURE
        }
        Err(unwritten) => {
            atomos_journal::say(
                Priority::Error,
                &RELEASE_SIGNER_UNANSWERED,
                line(atomos_error::said(&unwritten)),
            );
            ExitCode::FAILURE
        }
    }
}

/// `public`.
fn public(source: &Path) -> ExitCode {
    let pem = credentials()
        .ok_or_else(|| {
            "no CREDENTIALS_DIRECTORY: the public half is said from the key as the signer's unit loads it"
                .to_owned()
        })
        .and_then(|directory| key::opened(source, key::OWNER, &directory).map_err(said_of))
        .and_then(|key| key.public().to_pem().map_err(said_of));
    match pem {
        Ok(pem) => {
            // The key's public half as data on standard output, the PEM
            // file a person keeps as docs/release-key.pem: the command's
            // answer, never a report of what it does.
            atomos_output::answer(&pem);
            ExitCode::SUCCESS
        }
        Err(why) => {
            atomos_journal::say(
                Priority::Error,
                &RELEASE_SIGNER_PUBLIC_HALF_UNSAID,
                line(why),
            );
            ExitCode::FAILURE
        }
    }
}

/// `verify`.
fn verified(answer: &Path, build: &Path, commit: &str, public_key: &Path) -> ExitCode {
    let read = std::fs::read(public_key)
        .map_err(|error| {
            format!(
                "{} could not be read: {}",
                public_key.display(),
                atomos_error::said(&error)
            )
        })
        .and_then(|text| {
            PublicKey::read_pem(&text).map_err(|unreadable| {
                format!(
                    "{} is no public half of a composite key: {}",
                    public_key.display(),
                    atomos_error::said(&unreadable)
                )
            })
        });
    let key = match read {
        Ok(key) => key,
        Err(why) => {
            atomos_journal::say(
                Priority::Error,
                &RELEASE_SIGNER_PUBLIC_HALF_UNREAD,
                line(why),
            );
            return ExitCode::from(UNCHECKED);
        }
    };
    match verify::checked(answer, build, commit, &key) {
        Ok(()) => {
            atomos_journal::say(
                Priority::Info,
                &RELEASE_SIGNER_ANSWER_VERIFIED,
                line(format_args!(
                    "the answer signs the release of {commit} with the release key {}",
                    key.fingerprint()
                )),
            );
            ExitCode::SUCCESS
        }
        Err(rejected) => {
            atomos_journal::say(
                Priority::Error,
                &RELEASE_SIGNER_ANSWER_REJECTED,
                line(atomos_error::said(&rejected)),
            );
            ExitCode::FAILURE
        }
    }
}
