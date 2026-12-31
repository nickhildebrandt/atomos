// SPDX-License-Identifier: Apache-2.0

//! What the service's end-to-end tests share: a service with its keys in a
//! directory of the test's and its journal kept, a connection to it, and
//! the calls asked over it.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex};

use atomos_json::Value;
use atomos_scand::keys;
use atomos_scand::service::{Discovery, Service};
use atomos_scand::serving;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::{Answer, Client};
use atomos_varlink::message::Call;

/// A service, its keys in a directory of the test's, finding scanners by
/// its discovery, its journal kept; and the directory.
pub(crate) struct Served<D> {
    pub(crate) service: Arc<Service<D>>,
    pub(crate) journal: Arc<Kept>,
    pub(crate) directory: tempfile::TempDir,
}

/// What the service said, and the word that it said more; and the text
/// of the line a test holds back, and the word that the hold ended.
#[derive(Default)]
pub(crate) struct Kept {
    pub(crate) said: Mutex<Vec<u8>>,
    grew: Condvar,
    held: Mutex<Option<String>>,
    released: Condvar,
}

impl Kept {
    /// What was said so far.
    pub(crate) fn said(&self) -> String {
        String::from_utf8_lossy(&self.said.lock().expect("the journal")).into_owned()
    }

    /// The line the service says from now on that contains `text` held
    /// back, its writer waiting, until [`Kept::let_go`] -- or at most the
    /// test kit's [`Timeout::Answer`] -- so that a test meets that line
    /// written after all it asserts before letting go. Every other line is
    /// written as it is said; each comes in one write, as
    /// `atomos_journal`'s writer records an entry whole.
    pub(crate) fn hold(&self, text: &str) {
        *self.held.lock().expect("the gate") = Some(text.to_owned());
    }

    /// The line held back written.
    pub(crate) fn let_go(&self) {
        *self.held.lock().expect("the gate") = None;
        self.released.notify_all();
    }
}

/// What a test's journal is written to.
pub(crate) struct Journal(pub(crate) Arc<Kept>);

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let line = String::from_utf8_lossy(bytes);
        let held = self.0.held.lock().expect("the gate");
        drop(
            self.0
                .released
                .wait_timeout_while(held, Timeout::Answer.duration(), |held| {
                    held.as_deref().is_some_and(|text| line.contains(text))
                })
                .expect("the gate"),
        );
        self.0
            .said
            .lock()
            .expect("the journal")
            .extend_from_slice(bytes);
        self.0.grew.notify_all();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A service finding scanners by `discovery`, its keys at `keys` in a
/// directory of the test's, made so by `made`.
pub(crate) fn service_with<D: Discovery>(
    discovery: D,
    keys: &str,
    made: impl FnOnce(Service<D>) -> Service<D>,
) -> Served<D> {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let journal = Arc::new(Kept::default());
    let service = Arc::new(made(Service::new(
        discovery,
        keys::Store::at(&directory.path().join(keys)),
        Box::new(Journal(Arc::clone(&journal))),
    )));
    Served {
        service,
        journal,
        directory,
    }
}

impl<D: Discovery + 'static> Served<D> {
    /// A connection to the service, answered on a thread of its own.
    pub(crate) fn connect(&self) -> Client {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let service = Arc::clone(&self.service);
        let user = atomos_peer::User::of(&theirs).expect("named");
        std::thread::spawn(move || {
            let _ = serving::converse(&service, theirs, user);
        });
        Client::over(ours, 1024 * 1024)
    }

    /// What the service said.
    pub(crate) fn said(&self) -> String {
        self.journal.said()
    }

    /// How much the service said so far: a mark for [`Served::said_past`].
    pub(crate) fn said_so_far(&self) -> usize {
        self.journal.said.lock().expect("the journal").len()
    }

    /// Whether the service says more than the `mark` of
    /// [`Served::said_so_far`] within `within`: at once where it did, and
    /// otherwise as it says something.
    pub(crate) fn said_past(&self, mark: usize, within: std::time::Duration) -> bool {
        let said = self.journal.said.lock().expect("the journal");
        let (said, _) = self
            .journal
            .grew
            .wait_timeout_while(said, within, |said| said.len() <= mark)
            .expect("the journal");
        said.len() > mark
    }

    /// Whether the service says `text` within `within`: looked for each
    /// time it says something, never after a pause.
    pub(crate) fn says(&self, text: &str, within: Timeout) -> bool {
        let said = self.journal.said.lock().expect("the journal");
        let (said, _) = self
            .journal
            .grew
            .wait_timeout_while(said, within.duration(), |said| {
                !String::from_utf8_lossy(said).contains(text)
            })
            .expect("the journal");
        String::from_utf8_lossy(&said).contains(text)
    }
}

/// The reply to `method` with `parameters`, asking for more where `more`.
pub(crate) fn ask(client: &mut Client, method: &str, parameters: &Value, more: bool) -> Answer {
    let mut call = Call::new(
        &format!("de.ts13.atomos.Scanner.{method}"),
        parameters.as_object().expect("an object").clone(),
    );
    call.more = more;
    client
        .send(&call, Vec::new(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    next(client)
}

/// The next reply.
pub(crate) fn next(client: &mut Client) -> Answer {
    client
        .receive(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The error a reply names, and its parameters.
pub(crate) fn failed(answer: &Answer) -> (Option<&str>, Value) {
    (
        answer.reply.error.as_deref(),
        Value::Object(answer.reply.parameters.clone()),
    )
}
