// SPDX-License-Identifier: Apache-2.0

//! `atomos-login verify`: the program PAM runs for every service of the
//! machine's that asks a person's password itself -- the text console's
//! `login`, polkit's helper -- so that the daemon judges that password too
//! (decision 0270). `pam_exec` starts it as root, the password on its
//! standard input (`expose_authtok`), the account in `PAM_USER`; it asks
//! the daemon as [`crate::caller::Caller::Root`] -- `Begin`, then the
//! password for the one secret prompt -- and ends with 0 only where the
//! person is authenticated. So a guess at the console or in a polkit
//! dialog is normalised, looked up and counted exactly as one at the
//! greeter or the lock screen: the same code, the same account's line of
//! the same throttle.
//!
//! What the daemon says -- its notes, the wait -- is written to standard
//! output, which `pam_exec`'s `stdout` hands the asking program to show. A
//! second prompt, which one password cannot answer, ends it unanswered, as
//! does a daemon that does not answer within its time: it fails closed.

use std::path::Path;
use std::time::Duration;

use atomos_json::{Map, Value};
use atomos_secret::{Buffer, Bytes, SecretString};
use atomos_varlink::client::Client;
use atomos_varlink::message;

use crate::protocol::{self, Note, PromptStyle, Step};

/// How the daemon judged the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The person is authenticated.
    Authenticated,
    /// It was wrong, or the account may not log in now.
    Refused,
    /// The account's next attempt waits so many seconds.
    Waits(u64),
    /// The daemon could not be asked, or failed closed.
    Unavailable,
}

impl Verdict {
    /// The program's exit code (REQ-LOGIN-32), as the exit codes of the
    /// command-line standard (CLI-050) mean them: 0 for
    /// [`Verdict::Authenticated`] alone; 4 refused -- done, and the subject,
    /// the password, does not hold --; 1 waits -- the daemon could not do
    /// what was asked, judge the password, now --; 3 unavailable, no
    /// verdict; never 2, the status of a refused command line
    /// ([`crate::command_line::COMMAND_LINE`]).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Authenticated => 0,
            Self::Refused => 4,
            Self::Waits(_) => 1,
            Self::Unavailable => 3,
        }
    }
}

/// The most standard input is read for: PAM hands a module at most 512
/// bytes of an answer (`PAM_MAX_RESP_SIZE`), and `pam_exec` writes it and a
/// NUL; more is no password PAM gave.
pub const LONGEST_WRITTEN: usize = 1024;

/// The password `pam_exec` wrote: everything on standard input, the NUL
/// it ends with taken off, read in place and copied only into its own box.
/// `None` where it is no UTF-8 -- no password the policy lets be set, and
/// never one guess made equal to another by a replacement character -- or
/// longer than [`LONGEST_WRITTEN`].
#[must_use]
pub fn password(written: &Bytes) -> Option<SecretString> {
    let written = written.expose_secret();
    if written.len() > LONGEST_WRITTEN {
        return None;
    }
    let text = match written.split_last() {
        Some((0, before)) => before,
        _ => written,
    };
    std::str::from_utf8(text).ok().map(SecretString::from)
}

/// A conversation with the daemon: atomos-varlink's client, each send and
/// reply waited for `within` at most, a reply no longer than the daemon
/// reads a call ([`protocol::LONGEST`]).
struct Asking {
    /// The connection.
    client: Client,
    /// How long each send and each reply is waited for.
    within: Duration,
}

/// What a reply said: its parameters, or its error's name and parameters.
type Answered = Result<Map<String, Value>, (String, Map<String, Value>)>;

impl Asking {
    /// `frame` sent -- a call that carries no secret, or one that does, in
    /// the secret memory it was written into -- and the reply read: `None`
    /// where the connection failed or what came is no reply. The reply
    /// carries no secret -- the answer went out in the frame -- so it is
    /// read by the client's ordinary framer.
    fn call(&mut self, frame: Frame) -> Option<Answered> {
        let sent = match frame {
            Frame::Plain(call) => self.client.send(&call, Vec::new(), self.within),
            Frame::Secret(call) => self.client.send_secret(call, self.within),
        };
        sent.ok()?;
        let reply = self.client.receive(self.within).ok()?.reply;
        Some(match reply.error {
            None => Ok(reply.parameters),
            Some(error) => Err((error, reply.parameters)),
        })
    }
}

/// A call to send.
enum Frame {
    /// One that carries no secret.
    Plain(message::Call),
    /// `Answer`, with the password, in secret memory.
    Secret(Buffer),
}

/// The call of the interface's `method` with `parameters`.
fn frame(method: &str, parameters: Map<String, Value>) -> Frame {
    Frame::Plain(message::Call::new(
        &format!("{}.{method}", protocol::INTERFACE),
        parameters,
    ))
}

/// The frame of `Answer` with `answer`, written into memory that is wiped
/// when it goes (`atomos_varlink`'s one writer of a call with a secret).
fn answer_frame(answer: &str) -> Buffer {
    message::secret_call(&format!("{}.Answer", protocol::INTERFACE), "answer", answer)
}

/// Each note's text, a line of `said` each.
fn told(notes: &[Note], said: &mut dyn std::io::Write) {
    for note in notes {
        drop(writeln!(said, "{}", note.text));
    }
}

/// The step a reply's parameters carry.
fn step(parameters: &Map<String, Value>) -> Option<Step> {
    atomos_json::from_value(parameters.get("step")?.clone()).ok()
}

/// What an error the daemon answered with means for the password, said to
/// `said`.
fn refused(error: &str, parameters: &Map<String, Value>, said: &mut dyn std::io::Write) -> Verdict {
    let name = error
        .strip_prefix(protocol::INTERFACE)
        .and_then(|name| name.strip_prefix('.'))
        .unwrap_or_default();
    match name {
        "AuthenticationFailed" => {
            let notes: Vec<Note> = parameters
                .get("notes")
                .and_then(|notes| atomos_json::from_value(notes.clone()).ok())
                .unwrap_or_default();
            told(&notes, said);
            Verdict::Refused
        }
        "NoSuchPerson" => Verdict::Refused,
        "LockedOut" => {
            let seconds = parameters
                .get("seconds")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            drop(writeln!(
                said,
                "Too many failed attempts: the next is taken in {}.",
                protocol::wait(seconds)
            ));
            Verdict::Waits(seconds)
        }
        _ => Verdict::Unavailable,
    }
}

/// `password` for `account`, judged by the daemon on `socket`, each reply
/// waited for at most `within`; what the daemon says written to `said`.
#[must_use]
pub fn verify(
    socket: &Path,
    account: &str,
    password: &SecretString,
    within: Duration,
    said: &mut dyn std::io::Write,
) -> Verdict {
    let Ok(client) = Client::connect(socket, protocol::LONGEST - 1, within) else {
        return Verdict::Unavailable;
    };
    let mut asking = Asking { client, within };
    let mut parameters = Map::new();
    parameters.insert("account".to_owned(), Value::from(account));
    let mut reply = asking.call(frame("Begin", parameters));
    let mut answered = false;
    loop {
        let parameters = match reply {
            None => return Verdict::Unavailable,
            Some(Err((error, parameters))) => return refused(&error, &parameters, said),
            Some(Ok(parameters)) => parameters,
        };
        let Some(step) = step(&parameters) else {
            return Verdict::Unavailable;
        };
        told(&step.notes, said);
        match step.prompt {
            None => return Verdict::Authenticated,
            Some(prompt) if prompt.style == PromptStyle::Secret && !answered => {
                answered = true;
                reply = asking.call(Frame::Secret(answer_frame(password.expose_secret())));
            }
            // A second prompt, or a visible one: one password answers
            // neither, and the authentication is given up.
            Some(_) => {
                drop(asking.call(frame("Cancel", Map::new())));
                return Verdict::Refused;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value, json};
    use atomos_secret::SecretString;

    use super::{Verdict, answer_frame, password, refused, step, verify};

    #[test]
    fn the_password_is_what_pam_exec_wrote_without_its_nul() {
        let read = |bytes: &[u8]| {
            password(&atomos_secret::bytes(bytes)).map(|text| text.expose_secret().to_owned())
        };
        assert_eq!(read(b"right\0").as_deref(), Some("right"));
        assert_eq!(read(b"right").as_deref(), Some("right"));
        assert_eq!(read(b"").as_deref(), Some(""));
        // No UTF-8, never made into another guess by a replacement.
        assert_eq!(read(b"r\xffght\0"), None);
        // PAM hands no more than this; more is no password it gave.
        let longest = vec![b'a'; super::LONGEST_WRITTEN];
        assert_eq!(
            read(&longest).map(|text| text.len()),
            Some(super::LONGEST_WRITTEN)
        );
        assert_eq!(read(&[longest.as_slice(), b"a"].concat()), None);
    }

    /// Verifies: REQ-LOGIN-32. Technique: partition -- each verdict once.
    /// Oracle: specification (REQ-LOGIN-32's codes, the meanings of
    /// CLI-050's table).
    #[test]
    fn each_verdict_has_its_own_exit_code_and_only_success_is_zero() {
        let codes: Vec<u8> = [
            Verdict::Authenticated,
            Verdict::Refused,
            Verdict::Waits(30),
            Verdict::Unavailable,
        ]
        .into_iter()
        .map(Verdict::code)
        .collect();
        assert_eq!(codes, [0, 4, 1, 3]);
    }

    #[test]
    fn the_answer_is_one_varlink_call_with_the_password_escaped() {
        let frame = answer_frame("a \"quoted\" \u{E9} password");
        // Never moved: the capacity it was made with holds it.
        let control = answer_frame("\u{1}\u{1}\u{1}");
        assert!(
            control.len() <= control.capacity() && control.capacity() >= 6 * 3,
            "{} of {}",
            control.len(),
            control.capacity()
        );
        let read = atomos_varlink::message::read(frame.expose_secret()).expect("a message");
        let atomos_varlink::message::Message::Call(call) = read else {
            panic!("no call: {read:?}");
        };
        assert_eq!(call.method, "de.ts13.atomos.Login.Answer");
        assert_eq!(
            call.parameters.get("answer"),
            Some(&Value::from("a \"quoted\" \u{E9} password"))
        );
    }

    #[test]
    fn an_error_is_read_for_what_it_means_and_its_words_are_said() {
        let mut said = Vec::new();
        let notes = json!({"notes": [{"kind": "error", "text": "Wrong."}]});
        let notes = notes.as_object().expect("an object");
        assert_eq!(
            refused(
                "de.ts13.atomos.Login.AuthenticationFailed",
                notes,
                &mut said
            ),
            Verdict::Refused
        );
        let waits = json!({"seconds": 30});
        assert_eq!(
            refused(
                "de.ts13.atomos.Login.LockedOut",
                waits.as_object().expect("an object"),
                &mut said
            ),
            Verdict::Waits(30)
        );
        assert_eq!(
            refused("de.ts13.atomos.Login.NoSuchPerson", &Map::new(), &mut said),
            Verdict::Refused
        );
        for unavailable in [
            "de.ts13.atomos.Login.Unavailable",
            "org.varlink.service.MethodNotFound",
            "",
        ] {
            assert_eq!(
                refused(unavailable, &Map::new(), &mut said),
                Verdict::Unavailable
            );
        }
        // An error without its parameters is still read.
        assert_eq!(
            refused("de.ts13.atomos.Login.LockedOut", &Map::new(), &mut said),
            Verdict::Waits(0)
        );
        assert_eq!(
            refused(
                "de.ts13.atomos.Login.AuthenticationFailed",
                &Map::new(),
                &mut said
            ),
            Verdict::Refused
        );
        assert_eq!(
            String::from_utf8(said).expect("text"),
            "Wrong.\nToo many failed attempts: the next is taken in 30\u{a0}s.\n\
             Too many failed attempts: the next is taken in 0\u{a0}s.\n"
        );
    }

    /// A daemon of the test's on `socket`, answering each call it reads with
    /// the next of `replies`, and the calls it read.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn answering(
        socket: &std::path::Path,
        replies: Vec<&'static str>,
    ) -> std::thread::JoinHandle<Vec<String>> {
        use std::io::{BufRead as _, Write as _};
        let listener = std::os::unix::net::UnixListener::bind(socket).expect("bound");
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            let mut reader = std::io::BufReader::new(stream.try_clone().expect("a handle"));
            let mut writer = stream;
            let mut calls = Vec::new();
            for reply in replies {
                let mut call = Vec::new();
                if reader.read_until(0, &mut call).unwrap_or(0) == 0 {
                    break;
                }
                call.pop();
                calls.push(String::from_utf8_lossy(&call).into_owned());
                writer.write_all(reply.as_bytes()).expect("written");
                writer.write_all(&[0]).expect("written");
            }
            calls
        })
    }

    #[test]
    fn a_prompt_one_password_cannot_answer_is_given_up() {
        let directory = atomos_testkit::shallow::directory("login-verify").expect("a directory");
        let socket = directory.path().join("socket");
        // A visible prompt first; then a second secret one.
        for (replies, cancelled_after) in [
            (
                vec![
                    r#"{"parameters":{"step":{"notes":[],"prompt":{"style":"visible","text":"Name: "}}}}"#,
                    "{}",
                ],
                1,
            ),
            (
                vec![
                    r#"{"parameters":{"step":{"notes":[],"prompt":{"style":"secret","text":"Password: "}}}}"#,
                    r#"{"parameters":{"step":{"notes":[],"prompt":{"style":"secret","text":"Code: "}}}}"#,
                    "{}",
                ],
                2,
            ),
        ] {
            drop(std::fs::remove_file(&socket));
            let daemon = answering(&socket, replies);
            let mut said = Vec::new();
            let verdict = verify(
                &socket,
                "alice",
                &SecretString::from("right"),
                atomos_testkit::timeout::Timeout::Answer.duration(),
                &mut said,
            );
            assert_eq!(verdict, Verdict::Refused);
            let calls = daemon.join().expect("the daemon");
            assert!(
                calls[cancelled_after].contains("de.ts13.atomos.Login.Cancel"),
                "{calls:?}"
            );
        }
        // What is no reply, and no step: the daemon failed, closed.
        for replies in [
            vec![r#"{"method":"de.ts13.atomos.Login.Begin"}"#],
            vec!["{}"],
            vec!["not json"],
        ] {
            drop(std::fs::remove_file(&socket));
            let daemon = answering(&socket, replies);
            let verdict = verify(
                &socket,
                "alice",
                &SecretString::from("right"),
                atomos_testkit::timeout::Timeout::Answer.duration(),
                &mut Vec::new(),
            );
            assert_eq!(verdict, Verdict::Unavailable);
            drop(daemon.join());
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_reply_cut_off_before_its_nul_is_unavailable() {
        use std::io::{BufRead as _, Write as _};
        let directory = atomos_testkit::shallow::directory("login-verify").expect("a directory");
        let socket = directory.path().join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
        let daemon = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            let mut reader = std::io::BufReader::new(stream.try_clone().expect("a handle"));
            let mut call = Vec::new();
            reader.read_until(0, &mut call).expect("the call");
            let mut writer = stream;
            // A reply, and the connection closed before its NUL.
            writer.write_all(br#"{"parameters":{}}"#).expect("written");
        });
        let verdict = verify(
            &socket,
            "alice",
            &SecretString::from("right"),
            atomos_testkit::timeout::Timeout::Answer.duration(),
            &mut Vec::new(),
        );
        daemon.join().expect("the daemon");
        assert_eq!(verdict, Verdict::Unavailable);
    }

    #[test]
    fn a_reply_without_a_step_is_none() {
        assert_eq!(step(&Map::new()), None);
        let wrong = json!({"step": {"notes": 5}});
        assert_eq!(step(wrong.as_object().expect("an object")), None);
    }
}
