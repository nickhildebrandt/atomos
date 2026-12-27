// SPDX-License-Identifier: Apache-2.0

//! An app opened as a launcher opens it, as its person (decision 0239): its
//! name asked `org.freedesktop.Application.Activate`, or `Open` with the
//! URIs it is to open, on the person's own session bus, which starts the
//! app's unit in her service manager for the call -- the one way the
//! harness opens an app (decision 0263).
//!
//! **Two sides.** The person's: `atomos-hardware-harness activate <id>` or
//! `open <id> <uri>...`, run as her, asks her session bus by
//! atomos-activation's half over atomos-dbus, which links no GLib
//! ([`asked`]); the bus judges a caller by its user, so the call is hers.
//! It ends with the answer's outcome: 0 where the app did what it was
//! asked, 1 where it, or the bus, refused -- the error said by its name --
//! or did not answer within [`ANSWER`]. Root's: `launch <id> [<uri>...]`
//! finds the person whose session the compositor draws and has the person's
//! side run as her ([`launched`]).

use std::io::Write;
use std::time::Duration;

use atomos_dbus::value::Value;

use crate::claims::resize::{self, Person};
use crate::machine::Machine;
use crate::session;

/// How long the app, started by the bus where it does not run, is given to
/// answer, the connection made and greeted within it too: the reply's
/// timeout every client of the bus takes where it names none, GDBus's that
/// a launcher asks with among them.
pub const ANSWER: Duration = atomos_dbus::connection::REPLY_TIMEOUT;

/// The variable that names the session bus's address.
pub const SESSION_BUS: &str = "DBUS_SESSION_BUS_ADDRESS";

/// The variable that names the person's runtime directory, in which her
/// session bus listens as `bus` where nothing names its address (the
/// convention sd-bus and GDBus follow).
pub const RUNTIME_DIRECTORY: &str = "XDG_RUNTIME_DIR";

/// Why an app was not opened.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Nothing names the person's session bus.
    #[error(
        "no session bus is named: neither {SESSION_BUS} nor an absolute {RUNTIME_DIRECTORY} is set"
    )]
    NoBus,
    /// The app was not asked, or did not do what it was asked.
    #[error(transparent)]
    Asked(#[from] atomos_activation::dbus::Error),
    /// No session runs: nobody to open the app as.
    #[error(
        "no process of a person's user runs {}: no session to open the app in",
        session::COMPOSITOR
    )]
    NoSession,
    /// The person's side could not be run as the person.
    #[error("the person's side was not run as {uid}: {why}")]
    NotRun {
        /// The person's user.
        uid: u32,
        /// Why not.
        why: String,
    },
}

/// The address of the session bus as `environment` names it: its
/// [`SESSION_BUS`], or the socket `bus` in its absolute
/// [`RUNTIME_DIRECTORY`].
///
/// # Errors
///
/// [`Error::NoBus`] where neither names it.
pub fn session_bus(environment: impl Fn(&str) -> Option<String>) -> Result<String, Error> {
    environment(SESSION_BUS)
        .filter(|address| !address.is_empty())
        .or_else(|| {
            environment(RUNTIME_DIRECTORY)
                .filter(|directory| directory.starts_with('/'))
                .map(|directory| format!("unix:path={directory}/bus"))
        })
        .ok_or(Error::NoBus)
}

/// The app `identifier` asked on the bus at `address`, as a launcher asks
/// it with no activation token: `Activate` where `uris` is empty, `Open`
/// of `uris` otherwise, its answer waited for within [`ANSWER`].
///
/// # Errors
///
/// [`Error::Asked`] where the request was refused before any bus, the bus
/// not reached, the call refused or not answered.
pub fn asked(address: &str, identifier: &str, uris: &[String]) -> Result<(), Error> {
    let request = if uris.is_empty() {
        atomos_activation::Request::<Value>::Activate
    } else {
        atomos_activation::Request::Open(uris)
    };
    atomos_activation::dbus::ask(address, identifier, request, None, ANSWER).map_err(Error::from)
}

/// The words the person's side is run with: `activate <id>`, or `open <id>
/// <uri>...`.
#[must_use]
pub fn words(identifier: &str, uris: &[String]) -> Vec<String> {
    let mut words = vec![
        if uris.is_empty() { "activate" } else { "open" }.to_owned(),
        identifier.to_owned(),
    ];
    words.extend(uris.iter().cloned());
    words
}

/// `launch`: the app `identifier` opened, with `uris` where there are any,
/// as the person whose session the compositor on `machine` draws -- the
/// person's side run as her ([`as_the_person`]). Its status.
///
/// # Errors
///
/// [`Error::NoSession`] where no session runs, and what the person's side
/// could not be run for.
pub fn launched(machine: &Machine, identifier: &str, uris: &[String]) -> Result<u8, Error> {
    let person = resize::person(machine).ok_or(Error::NoSession)?;
    as_the_person(&person, &words(identifier, uris))
}

/// The harness's own program run as `person` -- her user, her group and her
/// supplementary groups -- with `words`, the person's side, her runtime
/// directory named to it, and waited for: its status.
///
/// # Errors
///
/// [`Error::NotRun`] where it could not be run as her.
pub fn as_the_person(person: &Person, words: &[String]) -> Result<u8, Error> {
    // The way the harness, root, runs its own program as the person waits
    // on the owner's answer (CONTRIBUTING §3 and §15: no product code
    // starts a program but a granted exception's).
    Err(Error::NotRun {
        uid: person.uid,
        why: format!(
            "running {words:?} as the person waits on the owner's grant (CONTRIBUTING §3, §15)"
        ),
    })
}

/// The status a side ends with, `outcome` said to `errors` where it is no
/// success: 0 where the app did what it was asked, 1 where it did not.
pub fn answered(outcome: Result<(), Error>, errors: &mut impl Write) -> u8 {
    match outcome {
        Ok(()) => 0,
        Err(error) => {
            // Standard error is the last place left to say anything.
            let _ = writeln!(
                errors,
                "atomos-hardware-harness: the app was not opened: {}",
                atomos_error::said(&error)
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, answered, session_bus, words};

    /// Verifies: the person's side finds her session bus as GDBus and
    /// sd-bus find it. Technique: equivalence classes of the environment
    /// (an address named, an empty one, only a runtime directory, a
    /// relative one, neither). Oracle: the D-Bus Specification's
    /// `DBUS_SESSION_BUS_ADDRESS` and the convention of
    /// `$XDG_RUNTIME_DIR/bus`.
    #[test]
    fn the_session_bus_is_its_address_or_the_runtime_directory_s_socket() {
        /// What an environment holding `pairs` names.
        fn environment<'a>(
            pairs: &'a [(&'a str, &'a str)],
        ) -> impl Fn(&str) -> Option<String> + 'a {
            move |name| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        }
        const RUNTIME: (&str, &str) = ("XDG_RUNTIME_DIR", "/run/user/1000");
        assert_eq!(
            session_bus(environment(&[
                ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/bus"),
                RUNTIME
            ]))
            .ok()
            .as_deref(),
            Some("unix:path=/run/bus")
        );
        let runtime: [&[(&str, &str)]; 2] =
            [&[RUNTIME], &[("DBUS_SESSION_BUS_ADDRESS", ""), RUNTIME]];
        for named in runtime {
            assert_eq!(
                session_bus(environment(named)).ok().as_deref(),
                Some("unix:path=/run/user/1000/bus"),
                "{named:?}"
            );
        }
        let none: [&[(&str, &str)]; 2] = [&[], &[("XDG_RUNTIME_DIR", "run/user/1000")]];
        for named in none {
            assert!(
                matches!(session_bus(environment(named)), Err(Error::NoBus)),
                "{named:?}"
            );
        }
    }

    /// Verifies: the person's side is run with the words of its request,
    /// and ends with the outcome, a refusal said. Technique: equivalence
    /// classes (no URI, URIs; done, refused). Oracle: the command line's
    /// grammar (`crate::command`).
    #[test]
    fn the_person_s_side_is_run_by_its_words_and_ends_with_the_outcome() {
        assert_eq!(
            words("org.example.App", &[]),
            ["activate", "org.example.App"]
        );
        let uris = ["file:///home/ada/filesgrid".to_owned()];
        assert_eq!(
            words("org.example.App", &uris),
            ["open", "org.example.App", "file:///home/ada/filesgrid"]
        );
        let mut said = Vec::new();
        assert_eq!(answered(Ok(()), &mut said), 0);
        assert_eq!(String::from_utf8_lossy(&said), "");
        assert_eq!(answered(Err(Error::NoBus), &mut said), 1);
        assert_eq!(
            String::from_utf8_lossy(&said),
            "atomos-hardware-harness: the app was not opened: no session bus is named: neither \
             DBUS_SESSION_BUS_ADDRESS nor an absolute XDG_RUNTIME_DIR is set\n"
        );
    }
}
