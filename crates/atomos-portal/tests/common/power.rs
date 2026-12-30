// SPDX-License-Identifier: Apache-2.0

//! atomos's power service stood in for: a socket of the test's own that
//! answers `de.ts13.atomos.Power.Subscribe` as the service does -- its
//! state, and with `more` the state again at each change the test makes
//! -- so that the portal's Power Profile Monitor follows a profile the test
//! chooses, and nothing of the machine's is read.

use std::collections::VecDeque;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};

use atomos_power_interface::profile::Profile;
use atomos_power_interface::state::State;
use atomos_serving::accepting::{Accepted, Accepting, Polled};
use atomos_testkit::peers::readable;
use atomos_testkit::timeout::Timeout;

/// The stand-in's socket, and the profiles to say in force after the
/// first: each sent ends the subscription where it is `None`.
pub(crate) struct PowerService {
    /// The socket the portal connects to.
    pub(crate) socket: PathBuf,
    /// The profile in force next, said to the subscriber; `None` ends its
    /// connection, as the service's restart does.
    pub(crate) profiles: Sender<Option<&'static str>>,
}

/// The stand-in listening at `directory`'s `power.socket`, in force
/// `first`: one subscriber served at a time, each told `first` and then
/// each profile sent.
pub(crate) fn stood_in(directory: &Path, first: &'static str) -> PowerService {
    let socket = directory.join("power.socket");
    let listener = UnixListener::bind(&socket).expect("the power service's socket");
    let (profiles, said) = channel();
    std::thread::spawn(move || serve(listener, first, &said));
    PowerService { socket, profiles }
}

/// A power service at `directory`'s `power.socket` that takes each
/// subscription and ends it before its first answer, as a service that
/// refuses the portal does; `ended` is told each time.
pub(crate) fn ending(directory: &Path) -> (PathBuf, Receiver<()>) {
    let socket = directory.join("power.socket");
    let listener = UnixListener::bind(&socket).expect("the power service's socket");
    let (told, ended) = channel();
    std::thread::spawn(move || {
        for stream in connections(listener) {
            let mut call = Vec::new();
            BufReader::new(&stream)
                .read_until(0, &mut call)
                .expect("a call");
            drop(stream);
            if told.send(()).is_err() {
                return;
            }
        }
    });
    (socket, ended)
}

/// Each connection `listener` takes, accepted by atomos-serving's one
/// paused listener (decision 0381), as the power service accepts its
/// subscribers; none more once none came within an answer's bound.
fn connections(listener: UnixListener) -> impl Iterator<Item = UnixStream> {
    listener.set_nonblocking(true).expect("made not to wait");
    let mut polled =
        Polled::new(Accepting::new(listener, "power.socket")).expect("the socket watched");
    let mut taken = VecDeque::new();
    std::iter::from_fn(move || {
        loop {
            if let Some(stream) = taken.pop_front() {
                return Some(stream);
            }
            if !readable(&polled, Timeout::Answer) {
                return None;
            }
            for accepted in polled.taken().expect("the socket looked at") {
                if let Accepted::Connection(stream) = accepted {
                    stream.set_nonblocking(false).expect("made to wait");
                    taken.push_back(stream);
                }
            }
        }
    })
}

/// Serves each subscriber `listener` takes, until the test ends.
fn serve(listener: UnixListener, first: &'static str, said: &Receiver<Option<&'static str>>) {
    for stream in connections(listener) {
        let mut call = Vec::new();
        BufReader::new(&stream)
            .read_until(0, &mut call)
            .expect("a call");
        let call = String::from_utf8_lossy(&call);
        assert!(
            call.contains("\"de.ts13.atomos.Power.Subscribe\"") && call.contains("\"more\":true"),
            "a subscription, not {call}"
        );
        told(&stream, first);
        loop {
            match said.recv() {
                Ok(Some(profile)) => told(&stream, profile),
                // The subscription ended: the next subscriber is served.
                Ok(None) => break,
                // The test is done with the stand-in: the connection is
                // held, as the service holds it, until the process ends.
                Err(_) => loop {
                    std::thread::park();
                },
            }
        }
    }
}

/// The state with `profile` in force, written to `stream` as a reply
/// another follows.
fn told(mut stream: &UnixStream, profile: &str) {
    let mut reply = state(profile).reply();
    reply.continues = true;
    let mut bytes = reply.json();
    bytes.push(0);
    stream.write_all(&bytes).expect("written");
}

/// The state with `profile` in force -- chosen and in force --, the
/// interface crate's example otherwise, written by the interface's own
/// writer, which the power service writes by too.
fn state(profile: &str) -> State {
    let example: atomos_json::Value = atomos_json::from_slice(include_bytes!(
        "../../../atomos-power-interface/data/examples/state.json"
    ))
    .expect("the example reads");
    let atomos_json::Value::Object(fields) = example else {
        panic!("an object");
    };
    let profile: Profile = profile.parse().expect("a profile");
    State {
        profile,
        chosen: profile,
        ..State::of(&fields).expect("the example is a state")
    }
}
