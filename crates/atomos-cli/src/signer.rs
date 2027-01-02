// SPDX-License-Identifier: Apache-2.0

//! The signer beside a build on an administrator's computer (roadmap
//! M15.155; decision 0056 as amended 2026-12-30, the coordinator's reading
//! D-20261230-0244): `atomos build`, with `--recipes-only` too, starts
//! this program again under [`atomos_engine::signing::SIGNER`], which opens the
//! keys where a build used to read them -- the project's Secure Boot db key
//! in its keys directory, the machine's two PCR policy keys where the build
//! keeps the machine's keys -- or makes a run's own, and answers that build
//! alone over the connection it was handed, ending when the build closes
//! it. It makes and keeps the machine's SSH key pairs there too, answering
//! their public halves. The build's process never opens a key's file, and
//! never holds a key.
//!
//! `atomos build --recipes-only` and `atomos test` sign with no project's
//! key: they start the signer with `--test-run` ([`beside_a_test_run`]),
//! which opens no key of the project and makes keys of the run's own in its
//! process, gone with it (decision 0062), which nothing but the run's
//! firmware and TPM trust. Only unit tests ask such keys of a signer on a
//! thread of their own ([`of_a_run`]), over the same protocol.
//!
//! What the signer cannot open it says as the refusal of what was asked:
//! the build asks for the db certificate and the policy keys' public halves
//! before it builds ([`holding_its_keys`]), where it read them itself
//! before, so that a key that is not there stops it there, saying the
//! command that makes it.

#![expect(
    clippy::disallowed_methods,
    reason = "the db key or the PCR policy keys opened by the signer beside the build, the key commands or a test of them, never by the build's own process (roadmap M15.155)"
)]

use std::ffi::{OsStr, OsString};
use std::path::Path;

use atomos_build_signer::secure_boot::DbKey;
use atomos_build_signer::ssh::Keeper;
use atomos_build_signer::{Held, Keys};
use atomos_engine::signing::Signing;
use atomos_error::{Context as _, Error};

use crate::command_line::arguments::SignerArguments;
use crate::reading::Place;

/// The signer beside a build of `place`, the machine's own keys kept in
/// `kept_in`, started: it opens the keys as it starts and says what it
/// cannot open when it is asked ([`holding_its_keys`]).
///
/// # Errors
///
/// A signer that could not be started.
pub(crate) fn beside_a_build(place: &Place, kept_in: &Path) -> Result<Signing, Error> {
    let project = place.shared_keys();
    let made_by = crate::key::secure_boot_db_made_by(place);
    let arguments: Vec<OsString> = vec![
        "--project-keys".into(),
        project.into_os_string(),
        "--machine-keys".into(),
        kept_in.as_os_str().to_owned(),
        // A sentence, and never an option's name: after the options.
        "--".into(),
        made_by.into(),
    ];
    started(&arguments)
}

/// Whether `signing` holds the db key and the two PCR policy keys, which
/// every build of a machine signs with (Q-405, decision 0065): the
/// certificate and the public halves asked, so that a key that is not
/// there stops the build before anything takes minutes, as `display`'s.
///
/// # Errors
///
/// What the signer refused, saying why: the key that is not there, and the
/// command that makes it; and a `ready` phase's key that is the first.
pub(crate) fn holding_its_keys(signing: &Signing, display: &str) -> Result<(), Error> {
    signing.db().with_context(|| display.to_owned())?;
    signing.policy().with_context(|| display.to_owned())?;
    signing.ready_policy().with_context(|| display.to_owned())?;
    Ok(())
}

/// The signer beside a build that signs with no project's keys: what
/// `atomos build --recipes-only` warms a cache with, and what `atomos test`
/// signs the images it makes with (`crate::testing::enrolling`) -- keys of
/// the run's own, made by the signer, which no machine trusts.
///
/// # Errors
///
/// A signer that could not be started.
pub(crate) fn beside_a_test_run() -> Result<Signing, Error> {
    started(&[OsString::from("--test-run")])
}

/// The signer of a unit test's run, on a thread of the test's own: keys of
/// the run's own, made in memory, which nothing but the run's firmware and
/// TPM trust (roadmap M0.47, decision 0062) -- asked as a build asks the
/// signer beside it. A unit test's program is no `atomos` to be started
/// again as the signer; every command starts one ([`beside_a_test_run`]).
///
/// # Errors
///
/// A key that could not be made, or a thread that could not be started.
#[cfg(test)]
pub(crate) fn of_a_run() -> Result<Signing, Error> {
    let keys = Keys::of_a_test_run().context("making the keys of the run's own")?;
    let session = keys
        .on_a_thread()
        .context("starting the signer of the run")?;
    Ok(Signing::new(session))
}

/// The program a build starts its signer from: the file this process was
/// started from (proc(5)), so that the signer is the same program as the
/// build.
const THIS_PROGRAM: &str = "/proc/self/exe";

/// This program started again as the signer beside the build, with
/// `arguments`.
fn started(arguments: &[OsString]) -> Result<Signing, Error> {
    let arguments: Vec<&OsStr> = arguments.iter().map(OsString::as_os_str).collect();
    Signing::beside(Path::new(THIS_PROGRAM), &arguments, &[])
        .context("starting the signer beside the build")
}

/// `atomos __sign`: be the signer beside a build -- take the connection
/// the build handed, open the keys `arguments` name, and answer every
/// request until the build closes it.
///
/// # Errors
///
/// No connection handed, or one that failed; for a test run, keys of its
/// own OpenSSL would not make.
pub(crate) fn serve(arguments: &SignerArguments) -> Result<(), Error> {
    let mut handed = atomos_syscall::io::take_counted(&[atomos_syscall::io::Kind::Socket])
        .context("taking the connection the build handed its signer")?;
    let connection = handed
        .pop()
        .context("the build handed its signer no connection")?;
    let keys = if arguments.test_run {
        Keys::of_a_test_run().context("making the keys of the run's own")?
    } else {
        opened(arguments)
    };
    keys.serve(connection).context("answering the build")
}

/// The keys `arguments` name, each opened -- or why it could not be, said
/// to whoever asks for what it makes.
fn opened(arguments: &SignerArguments) -> Keys {
    let db = arguments.project_keys.as_deref().map_or_else(
        || Err(no_keys("the project's Secure Boot db key")),
        |directory| db_key(directory, arguments.made_by.clone().unwrap_or_default()),
    );
    let policy = arguments.machine_keys.as_deref().map_or_else(
        || Err(no_keys("the machine's PCR policy keys")),
        |directory| {
            crate::material::pcr_policy_keys(directory)
                .map_err(|error| atomos_error::said(error.as_ref()))
        },
    );
    // The machine's SSH key pairs, made and read where the build keeps the
    // machine's keys: the build's process reads none of their private
    // halves.
    let pairs = arguments.machine_keys.as_deref().map_or_else(
        || Err(no_keys("the machine's key pairs")),
        |directory| -> Held<Box<dyn Keeper>> {
            Ok(Box::new(crate::material::KeptIn(directory.to_path_buf())))
        },
    );
    Keys::new(db, policy).keeping(pairs)
}

/// The project's db key in `directory`, as every build signs with it (Q-405):
/// where there is none, `made_by` says how one is made.
fn db_key(directory: &Path, made_by: String) -> Result<DbKey, String> {
    crate::material::secure_boot(directory, || made_by)
        .and_then(|(key, certificate)| {
            DbKey::new(key.expose_secret(), &certificate)
                .with_context(|| format!("the Secure Boot db key in {}", directory.display()))
        })
        .map_err(|error| atomos_error::said(error.as_ref()))
}

/// Why a signer started with no directory for `what` holds none of it.
fn no_keys(what: &str) -> String {
    format!("the signer beside this build was named no directory of {what}")
}
