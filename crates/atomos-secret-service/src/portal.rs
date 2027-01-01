// SPDX-License-Identifier: Apache-2.0

//! The Secret portal's back end (`org.freedesktop.impl.portal.Secret`):
//! how a confined app, which reaches neither the Secret Service on the bus
//! nor the provider's socket, gets a secret of its own -- one per app,
//! made at its first ask, 64 random bytes as gnome-keyring's and oo7's
//! back ends make it -- which libsecret inside the sandbox keeps the app's
//! own file of secrets under.
//!
//! The portal's front end (atomos's own, decision 0227) calls it with the
//! app's id, which it told by the app's unit, and a descriptor -- a pipe's
//! end the app holds the other of. The secret goes into the descriptor,
//! never into a message: no monitor of the bus sees it.
//!
//! **Only the front end may ask.** Whoever calls the back end names the
//! app, so a caller that could name any app would read every app's secret.
//! The program tells every caller by its process ([`crate::program`]): the
//! pidfd the bus hands over for it (`ProcessFD`), placed by
//! `atomos_peer::unit::placed` in a unit of the person's service manager
//! and still alive once read (decision 0216). Only a process in the unit
//! `session.slice/atomos-portal.service` is the front end; every other
//! caller is refused.
//!
//! **A hurdle, not yet a boundary, against the person's own processes.**
//! The person's service manager delegates its control groups to the
//! person: an unconfined process of the person's can write itself into the
//! front end's group, and a connection it opens then is told the front
//! end. What keeps a confined app out is its confinement, which cannot
//! write there; pinning the front end's executable as well is a row of
//! its own (decision 0242).
//!
//! **Kept before it is handed out.** A secret made for an app is on disk
//! before the app holds it: an app keeps its own secrets under it, and a
//! secret made again after a crash would open none of them.
//!
//! The app's secret is no item of the API: no client lists it, reads it or
//! deletes it, where gnome-keyring keeps it as an item of the login
//! collection that any client may read.

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_cryptography::random;
use atomos_dbus::message::Message;
use atomos_dbus::value::{Array, Value};
use atomos_journal::field::{Field, Personal};
use atomos_journal::message::secret_service::{
    APP, SECRET_SERVICE_PORTAL_REFUSED, SECRET_SERVICE_PORTAL_SECRET_HANDED,
    SECRET_SERVICE_PORTAL_SECRET_MADE, SECRET_SERVICE_PORTAL_SECRET_NOT_HANDED,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_secret::{Bytes, Key, SecretBox};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::OFlags;
use atomos_syscall::time::Timespec;

use crate::service::{Audit, Caller, Outcome, Refusal};
use crate::store::{APP_SECRET, MOST_APPS, Sealed, Store, app_id};

/// The interface.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.impl.portal.Secret");

/// The interface's version.
pub const VERSION: u32 = 1;

/// The one method of the back end: the app's secret, written into a
/// descriptor.
pub const RETRIEVE: &str = "RetrieveSecret";

/// The unit of the person's service manager the portal's front end runs
/// in: the one caller the back end answers (decision 0227 names it so for
/// the compositor's portals too).
pub const FRONT_END: atomos_peer::UserUnit<'static> = atomos_peer::UserUnit {
    slice: FRONT_END_SLICE,
    name: "atomos-portal.service",
};

/// The slice of the person's service manager [`FRONT_END`] runs in.
pub const FRONT_END_SLICE: &str = "session.slice";

/// How long the secret's write into the app's descriptor may take.
const PATIENCE: Duration = Duration::from_secs(1);

/// A response of the portal's: the request answered.
const ANSWERED: u32 = 0;

/// A response of the portal's: it ended another way.
const FAILED: u32 = 2;

/// What `RetrieveSecret` asked for, read: the app, its secret, and the
/// descriptor the secret goes into.
#[derive(Debug)]
pub struct Retrieved {
    app: String,
    secret: Bytes,
    descriptor: OwnedFd,
}

/// `RetrieveSecret(o handle, s app_id, h fd, a{sv} options)` read: the
/// app and the descriptor its secret goes into, the secret made where the
/// app has none yet. The call's signature is checked already. The secret
/// is handed out ([`hand_out`]) only once a secret made is kept
/// ([`crate::service`]).
///
/// # Errors
///
/// [`Refusal::AccessDenied`] for any caller but the front end,
/// [`Refusal::InvalidArgs`] for an app id that is none or a descriptor the
/// call does not carry, [`Refusal::LimitsExceeded`] where the store holds
/// the most apps it may.
pub fn retrieve(
    store: &mut Store,
    key: &Key,
    call: &mut Message,
    caller: &Caller,
    outcome: &mut Outcome,
) -> Result<Retrieved, Refusal> {
    if !caller.is_front_end() {
        outcome.said.push(Audit::new(
            &SECRET_SERVICE_PORTAL_REFUSED,
            format!("refused {caller} the Secret portal's back end: it is not its front end"),
            caller.fields(),
        ));
        return Err(Refusal::AccessDenied(format!(
            "{INTERFACE} answers the portal's front end alone, the process of {}/{}",
            FRONT_END_SLICE, FRONT_END.name
        )));
    }
    let (app, index) = {
        let body = call.body().map_err(Refusal::invalid)?;
        (
            body.get(1)
                .and_then(Value::string)
                .unwrap_or_default()
                .to_owned(),
            body.get(2).and_then(Value::unix_fd),
        )
    };
    if !app_id(&app) {
        return Err(Refusal::InvalidArgs(format!("{app:?} is no app's id")));
    }
    let descriptor = index
        .and_then(|index| usize::try_from(index).ok())
        .and_then(|index| call.take_fds().into_iter().nth(index))
        .ok_or(Refusal::InvalidArgs(
            "the call carries no descriptor".to_owned(),
        ))?;
    let secret = if let Some(secret) = store.apps.get(&app) {
        secret.opened(key).map_err(Refusal::failed)?
    } else {
        if store.apps.len() >= MOST_APPS {
            return Err(Refusal::LimitsExceeded(format!(
                "the portal keeps the secrets of {MOST_APPS} apps, the most it may"
            )));
        }
        let mut secret = SecretBox::new(Box::new([0_u8; APP_SECRET]));
        random::private(secret.expose_secret_mut()).map_err(Refusal::failed)?;
        let kept = Sealed::new(key, secret.expose_secret()).map_err(Refusal::failed)?;
        store.apps.insert(app.clone(), kept);
        outcome.changed = true;
        outcome.said.push(Audit::new(
            &SECRET_SERVICE_PORTAL_SECRET_MADE,
            format!("made the Secret portal's secret of {app}"),
            vec![Field::new(APP, &Personal(&app))],
        ));
        atomos_secret::bytes(secret.expose_secret())
    };
    Ok(Retrieved {
        app,
        secret,
        descriptor,
    })
}

/// The app's secret written into its descriptor: the response of
/// `RetrieveSecret`, `0` where it was written whole, `2` where not.
pub fn hand_out(retrieved: Retrieved, outcome: &mut Outcome) -> Vec<Value> {
    let Retrieved {
        app,
        secret,
        descriptor,
    } = retrieved;
    let response = match hand(descriptor, secret.expose_secret()) {
        Ok(()) => {
            outcome.said.push(Audit::new(
                &SECRET_SERVICE_PORTAL_SECRET_HANDED,
                format!("handed {app} its secret through the Secret portal"),
                vec![Field::new(APP, &Personal(&app))],
            ));
            ANSWERED
        }
        Err(error) => {
            outcome.said.push(Audit::new(
                &SECRET_SERVICE_PORTAL_SECRET_NOT_HANDED,
                format!(
                    "{app}'s secret could not be written into its descriptor: {}",
                    atomos_error::said(&error)
                ),
                vec![Field::new(APP, &Personal(&app))],
            ));
            FAILED
        }
    };
    let results = Array::variant_dictionary([]);
    vec![Value::from(response), Value::Array(results)]
}

/// `secret` written whole into `descriptor` within [`PATIENCE`], and the
/// descriptor closed: the app reads it from its end.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn hand(descriptor: OwnedFd, secret: &[u8]) -> Result<(), std::io::Error> {
    atomos_syscall::fs::fcntl_setfl(&descriptor, OFlags::NONBLOCK)?;
    let deadline = Instant::now() + PATIENCE;
    let mut file = std::fs::File::from(descriptor);
    let mut written = 0;
    // Waited on before each write: the write that follows a readiness
    // takes what room there is, the one writer of the descriptor's.
    while written < secret.len() {
        let timeout = Timespec::from(deadline.saturating_duration_since(Instant::now()));
        let ready =
            atomos_syscall::event::poll(&mut [PollFd::new(&file, PollFlags::OUT)], Some(&timeout))?;
        if ready == 0 {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        written += file.write(&secret[written..])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::fd::OwnedFd;

    use super::hand;

    #[test]
    fn the_secret_goes_whole_into_the_descriptor_or_says_why_not() {
        let (mut reader, writer) = std::io::pipe().expect("a pipe");
        hand(OwnedFd::from(writer), &[7; 64]).expect("handed");
        let mut read = Vec::new();
        reader.read_to_end(&mut read).expect("read");
        assert_eq!(read, [7; 64]);
        // An end nobody reads any more refuses it.
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        assert!(hand(OwnedFd::from(writer), &[7; 64]).is_err());
        // A pipe that is full and never read: not within the patience.
        let (_reader, writer) = std::io::pipe().expect("a pipe");
        let error = hand(OwnedFd::from(writer), &vec![7; 1 << 20]).expect_err("timed out");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }
}
