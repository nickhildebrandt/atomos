// SPDX-License-Identifier: Apache-2.0

//! `ask-scanner <socket> [--more] [--close-after <bytes>] <method>
//! [<parameters>]`: one call of `de.ts13.atomos.Scanner` made at the scan
//! service's socket, as an app of the person's makes it, and every reply
//! said as it comes, one JSON object a line, `at` the microseconds of the
//! machine's monotonic clock (as [`super`] says its lines) and `took` those
//! since the call was sent. `<parameters>` is the call's, a JSON object,
//! `{}` where it is left out; `--more` asks for every reply a scan streams.
//!
//! A reply that hands a page over names its descriptor's index
//! (`descriptor`): the page is read from that pipe to its end, and said by
//! the bytes read and their SHA-256 -- or, with `--close-after`, read to
//! that many bytes and the connection then closed, as an app ends a scan by
//! going (`closing`), the moment said before it closes. `systemd`'s
//! `varlinkctl` takes no descriptor a reply hands over, which is why the
//! daemon is this client. A reply that is an error is said as any other:
//! what the call came to is the test's to judge, and the program fails
//! only where the conversation could not be had -- no service, a reply
//! that never came within [`PATIENCE`], a page whose bytes stopped for as
//! long.

use std::io::{Read as _, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use atomos_cryptography::digest::Hashing;
use atomos_error::said;
use atomos_json::{Map, Value, json};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_varlink::client::{Answer, Client};
use atomos_varlink::message::Call;

use super::{monotonic, stamped};

/// The scan service's interface.
const INTERFACE: &str = atomos_namespace::reverse_domain!("Scanner");

/// How long a reply, or a page's next bytes, is waited for: longer than any
/// bound of the service's own -- a network lost is noticed within ten
/// seconds (SC-7), a reader that stalls ended after a minute -- so that
/// what ends a call is the service's word.
pub(crate) const PATIENCE: Duration = Duration::from_secs(120);

/// The longest reply taken.
const LIMIT: usize = 1024 * 1024;

/// What one `ask-scanner` asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The service's socket.
    pub(crate) socket: PathBuf,
    /// The method, by its own name: `ListScanners`.
    pub(crate) method: String,
    /// Its parameters.
    pub(crate) parameters: Map<String, Value>,
    /// Whether every reply is asked for.
    pub(crate) more: bool,
    /// After how many bytes of a page the connection is closed.
    pub(crate) close_after: Option<usize>,
}

impl Asked {
    /// What `arguments` ask.
    ///
    /// # Errors
    ///
    /// How the command is called, and why `arguments` are not that.
    pub(crate) fn read(arguments: &[String]) -> Result<Self, String> {
        let usage = |why: &str| {
            format!(
                "{why}: ask-scanner <socket> [--more] [--close-after <bytes>] <method> \
                 [<parameters>]"
            )
        };
        let (socket, mut rest) = arguments.split_first().ok_or_else(|| usage("no socket"))?;
        let (mut more, mut close_after) = (false, None);
        loop {
            match rest {
                [flag, after @ ..] if flag == "--more" => {
                    more = true;
                    rest = after;
                }
                [flag, bytes, after @ ..] if flag == "--close-after" => {
                    close_after = Some(bytes.parse().map_err(|_| usage("no count of bytes"))?);
                    rest = after;
                }
                _ => break,
            }
        }
        let (method, parameters) = match rest {
            [method] => (method, Map::new()),
            [method, parameters] => match atomos_json::from_str(parameters) {
                Ok(Value::Object(parameters)) => (method, parameters),
                _ => return Err(usage("the parameters are no JSON object")),
            },
            _ => return Err(usage("no method, or more than its parameters")),
        };
        if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(usage("no method's name"));
        }
        Ok(Self {
            socket: PathBuf::from(socket),
            method: method.clone(),
            parameters,
            more,
            close_after,
        })
    }
}

/// `ask-scanner`: the call `arguments` ask made, and every reply said on
/// `out`.
///
/// # Errors
///
/// Other arguments, no service at the socket, and what [`conversed`] fails
/// with.
pub(crate) fn ask(arguments: &[String], out: &mut impl Write) -> Result<(), String> {
    let asked = Asked::read(arguments)?;
    let client = Client::connect(&asked.socket, LIMIT, PATIENCE)
        .map_err(|error| format!("{}: {}", asked.socket.display(), said(&error)))?;
    conversed(client, &asked, PATIENCE, out)
}

/// The call `asked` names made over `client`, each reply waited for
/// `patience` at most and said on `out`, each page read from its
/// descriptor; until a reply says no more follow, or a page is cut short
/// as `asked` says and the connection closed.
///
/// # Errors
///
/// A call that could not be sent, a reply that did not come, a page that
/// stopped, a reply naming a descriptor that did not come with it, and a
/// line that could not be said.
pub(crate) fn conversed(
    mut client: Client,
    asked: &Asked,
    patience: Duration,
    out: &mut impl Write,
) -> Result<(), String> {
    let mut call = Call::new(
        &format!("{INTERFACE}.{}", asked.method),
        asked.parameters.clone(),
    );
    call.more = asked.more;
    let sent = monotonic();
    client
        .send(&call, Vec::new(), patience)
        .map_err(|error| format!("the call: {}", said(&error)))?;
    line(
        out,
        &json!({ "asked": call.method, "parameters": asked.parameters, "more": asked.more }),
        sent,
    )?;
    loop {
        let Answer { reply, descriptors } = client
            .receive(patience)
            .map_err(|error| format!("a reply: {}", said(&error)))?;
        let at = monotonic();
        line(
            out,
            &json!({
                "reply": {
                    "parameters": reply.parameters,
                    "error": reply.error,
                    "continues": reply.continues,
                },
                "descriptors": descriptors.len(),
                "took": at.zip(sent).map(|(at, sent)| at.saturating_sub(sent)),
            }),
            at,
        )?;
        if let Some(index) = reply.parameters.get("descriptor").and_then(Value::as_u64) {
            let pipe = usize::try_from(index)
                .ok()
                .and_then(|index| descriptors.into_iter().nth(index))
                .ok_or_else(|| format!("the reply names descriptor {index}, which did not come"))?;
            let read = read_page(pipe, asked.close_after, patience)?;
            line(
                out,
                &json!({
                    "page": reply.parameters.get("page"),
                    "read": read.bytes,
                    "sha256": read.digest,
                    "ended": if read.cut { "cut" } else { "end" },
                }),
                monotonic(),
            )?;
            if read.cut {
                line(out, &json!({ "closing": read.bytes }), monotonic())?;
                // The connection closed, as an app that goes closes it.
                drop(client);
                return Ok(());
            }
        }
        if !reply.continues {
            return Ok(());
        }
    }
}

/// `fields` said on `out`, `at` beside them.
fn line(out: &mut impl Write, fields: &Value, at: Option<u64>) -> Result<(), String> {
    writeln!(out, "{}", stamped(fields, at))
        .and_then(|()| out.flush())
        .map_err(|error| format!("a line: {}", said(&error)))
}

/// A page as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Page {
    /// How many bytes were read.
    bytes: usize,
    /// Their SHA-256, in hexadecimal.
    digest: String,
    /// Whether the reading was cut short at the count it was given, rather
    /// than ended by the pipe's end.
    cut: bool,
}

/// The page `pipe` carries, read to its end, or to `most` bytes where that
/// is given, each read waited for `patience` at most.
fn read_page(pipe: OwnedFd, most: Option<usize>, patience: Duration) -> Result<Page, String> {
    let mut file = std::fs::File::from(pipe);
    let mut digest = Hashing::content();
    let mut bytes = 0;
    let mut piece = vec![0; 64 * 1024];
    loop {
        let want = most.map_or(piece.len(), |most| (most - bytes).min(piece.len()));
        if want == 0 {
            return Ok(Page {
                bytes,
                digest: atomos_hexadecimal::encode(digest.finish()),
                cut: true,
            });
        }
        let timeout = Timespec::from(patience);
        // Nothing where no byte came within the patience; a failure of the
        // wait or of the read is the page's, said alike.
        let read =
            atomos_syscall::event::poll(&mut [PollFd::new(&file, PollFlags::IN)], Some(&timeout))
                .map_err(std::io::Error::from)
                .and_then(|ready| match ready {
                    0 => Ok(None),
                    _ => file.read(&mut piece[..want]).map(Some),
                })
                .map_err(|error| format!("the page: {}", said(&error)))?;
        let Some(read) = read else {
            return Err(format!(
                "the page: no byte came within {} s, after {bytes}",
                patience.as_secs()
            ));
        };
        if read == 0 {
            return Ok(Page {
                bytes,
                digest: atomos_hexadecimal::encode(digest.finish()),
                cut: false,
            });
        }
        digest.update(&piece[..read]);
        bytes += read;
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use atomos_json::{Value, json};
    use atomos_syscall::event::{PollFd, PollFlags};
    use atomos_syscall::time::Timespec;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::client::Client;
    use atomos_varlink::connection::{Connection, Descriptors, Filled};
    use atomos_varlink::message::{Message, Reply};

    use super::{Asked, conversed, read_page};

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// A pipe: its reading end, and its writing end.
    fn pipe() -> (OwnedFd, std::fs::File) {
        let (reading, writing) = std::io::pipe().expect("a pipe");
        (
            OwnedFd::from(reading),
            std::fs::File::from(OwnedFd::from(writing)),
        )
    }

    /// The lines a client said, read as JSON.
    fn said(out: &[u8]) -> Vec<Value> {
        String::from_utf8_lossy(out)
            .lines()
            .map(|line| atomos_json::from_str(line).expect("a JSON line"))
            .collect()
    }

    /// A service of the test's own at the other end of `theirs`, which
    /// reads one call, hands it to `check`, and sends `replies`, each with
    /// its descriptors, then waits for the client to go.
    fn service(
        theirs: UnixStream,
        check: impl FnOnce(&atomos_varlink::message::Call) + Send + 'static,
        replies: Vec<(Reply, Vec<OwnedFd>)>,
    ) -> std::thread::JoinHandle<bool> {
        std::thread::spawn(move || {
            let watched = theirs.try_clone().expect("a second descriptor");
            // The connection waited on until the client's next bytes or its
            // end come: the connection itself never waits.
            let waited = || {
                let within = Timespec {
                    tv_sec: i64::try_from(Timeout::Answer.duration().as_secs()).expect("seconds"),
                    tv_nsec: 0,
                };
                let ready = atomos_syscall::event::poll(
                    &mut [PollFd::new(&watched, PollFlags::IN)],
                    Some(&within),
                )
                .expect("waited");
                assert_eq!(ready, 1, "the client said nothing");
            };
            let mut connection = Connection::new(theirs, 1024 * 1024, Descriptors::Refused);
            let call = loop {
                if let Some(received) = connection.received().expect("a message") {
                    let Message::Call(call) = received.message else {
                        panic!("a reply came to the service");
                    };
                    break call;
                }
                if connection.fill().expect("read") == Filled::Waiting {
                    waited();
                }
            };
            check(&call);
            for (reply, descriptors) in replies {
                connection.send(&reply.json(), descriptors);
            }
            assert!(
                connection.flush().expect("sent"),
                "every reply sent at once"
            );
            // The client's going: its end of the connection.
            loop {
                match connection.fill() {
                    Ok(Filled::Ended) | Err(_) => return true,
                    Ok(Filled::Waiting) => waited(),
                    Ok(Filled::Read) => {}
                }
            }
        })
    }

    // Requirement: `ask-scanner` is told the socket, `--more` and
    // `--close-after <bytes>`, the method of `de.ts13.atomos.Scanner` and its
    // parameters, a JSON object, and says its usage with why otherwise
    // (its usage, roadmap M22.96). Technique: syntax -- every flag and
    // the parameters given and left out, and each mutated once: nothing,
    // no method, a word past the parameters, a count that is no number,
    // parameters that are no object or no JSON, a method named with its
    // interface, an empty one. Oracle: specification, the usage.
    #[test]
    fn a_call_is_told_by_its_socket_its_flags_its_method_and_its_parameters() {
        let asked = Asked::read(&words(&[
            "/run/atomos-scand/de.ts13.atomos.Scanner",
            "--more",
            "--close-after",
            "65536",
            "Scan",
            r#"{"scanner":"uuid:x","input":"platen"}"#,
        ]))
        .expect("told");
        assert_eq!(
            asked.socket.to_str(),
            Some("/run/atomos-scand/de.ts13.atomos.Scanner")
        );
        assert!(asked.more);
        assert_eq!(asked.close_after, Some(65_536));
        assert_eq!(asked.method, "Scan");
        assert_eq!(
            Value::Object(asked.parameters),
            json!({ "scanner": "uuid:x", "input": "platen" })
        );
        let plain = Asked::read(&words(&["/s", "ListScanners"])).expect("told");
        assert!(!plain.more);
        assert_eq!(plain.close_after, None);
        assert!(plain.parameters.is_empty());
        for (arguments, expected) in [
            (&[][..], "no socket"),
            (&["/s"], "no method, or more"),
            (&["/s", "A", "{}", "more"], "no method, or more"),
            (&["/s", "--close-after", "x", "Scan"], "no count of bytes"),
            (&["/s", "Scan", "[1]"], "no JSON object"),
            (&["/s", "Scan", "{"], "no JSON object"),
            (&["/s", "de.ts13.atomos.Scanner.Scan"], "no method's name"),
            (&["/s", ""], "no method's name"),
        ] {
            let why = Asked::read(&words(arguments)).expect_err("refused");
            assert!(why.contains(expected), "{arguments:?}: {why}");
            assert!(why.contains("ask-scanner <socket>"), "{why}");
        }
    }

    #[test]
    fn every_reply_is_said_and_each_page_read_whole_from_its_descriptor() {
        // Requirement: every reply of a call is said as it comes, and each
        // page a reply hands over read from its descriptor to its end and
        // said by its length and SHA-256, as an app reads a scan (decision
        // 0224). Technique: scenario -- a service of the test's own
        // speaking the interface's wire, as the scan service streams a
        // scan of one page. Oracle: the lines the client says, the page's
        // bytes and digest among them.
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let (reading, mut writing) = pipe();
        let page = vec![7_u8; 100_000];
        let mut first = Reply::new(
            json!({ "page": 0, "descriptor": 0 })
                .as_object()
                .expect("an object")
                .clone(),
        );
        first.continues = true;
        let mut second = Reply::new(
            json!({ "page": 0, "format": "image/jpeg", "bytes": 100_000 })
                .as_object()
                .expect("an object")
                .clone(),
        );
        second.continues = true;
        let last = Reply::new(
            json!({ "pages": 1, "lossy": true })
                .as_object()
                .expect("an object")
                .clone(),
        );
        let writer = std::thread::spawn(move || writing.write_all(&page));
        let served = service(
            theirs,
            |call| {
                assert_eq!(call.method, "de.ts13.atomos.Scanner.Scan");
                assert!(call.more);
            },
            vec![
                (first, vec![reading]),
                (second, Vec::new()),
                (last, Vec::new()),
            ],
        );
        let asked =
            Asked::read(&words(&["/s", "--more", "Scan", r#"{"input":"platen"}"#])).expect("told");
        let mut out = Vec::new();
        conversed(
            Client::over(ours, 1024 * 1024),
            &asked,
            Timeout::Answer.duration(),
            &mut out,
        )
        .expect("conversed");
        writer.join().expect("the writer").expect("written");
        assert!(served.join().expect("the service"));
        let lines = said(&out);
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(lines[0]["asked"], json!("de.ts13.atomos.Scanner.Scan"));
        assert_eq!(lines[1]["reply"]["parameters"]["descriptor"], json!(0));
        assert_eq!(lines[1]["descriptors"], json!(1));
        assert_eq!(lines[2]["read"], json!(100_000));
        assert_eq!(lines[2]["ended"], json!("end"));
        assert_eq!(
            lines[2]["sha256"],
            json!(atomos_hexadecimal::encode(
                atomos_cryptography::digest::content(&vec![7_u8; 100_000])
            ))
        );
        assert_eq!(lines[4]["reply"]["parameters"]["pages"], json!(1));
        assert_eq!(lines[4]["reply"]["continues"], json!(false));
        for line in &lines {
            assert!(line["at"].is_u64(), "{line}");
        }
        assert!(lines[1]["took"].is_u64());
    }

    // Requirement: with `--close-after`, a page is read to that many bytes
    // and the connection then closed, as an app ends a scan by going, the
    // moment said before; and an error reply is said as any other, the
    // conversation then over (SC-8). Technique: partition -- a page cut
    // short, and an error in place of a reply. Oracle: the lines the
    // client says, and the service's own end of the connection, which
    // sees the client go.
    #[test]
    fn a_page_cut_short_closes_the_connection_and_an_error_is_said_as_a_reply() {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let (reading, mut writing) = pipe();
        writing.write_all(&[1; 10_000]).expect("written");
        let mut first = Reply::new(
            json!({ "page": 0, "descriptor": 0 })
                .as_object()
                .expect("an object")
                .clone(),
        );
        first.continues = true;
        let served = service(theirs, |_| {}, vec![(first, vec![reading])]);
        let asked =
            Asked::read(&words(&["/s", "--more", "--close-after", "4096", "Scan"])).expect("told");
        let mut out = Vec::new();
        conversed(
            Client::over(ours, 1024 * 1024),
            &asked,
            Timeout::Answer.duration(),
            &mut out,
        )
        .expect("conversed");
        assert!(served.join().expect("the service"), "the client went");
        let lines = said(&out);
        assert_eq!(lines[2]["read"], json!(4096));
        assert_eq!(lines[2]["ended"], json!("cut"));
        assert_eq!(lines[3]["closing"], json!(4096));
        // An error: said, and the conversation over.
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let refused = Reply::failed(
            "de.ts13.atomos.Scanner.Unreachable",
            json!({ "scanner": "uuid:x" })
                .as_object()
                .expect("an object")
                .clone(),
        );
        let served = service(theirs, |_| {}, vec![(refused, Vec::new())]);
        let asked = Asked::read(&words(&[
            "/s",
            "GetCapabilities",
            r#"{"scanner":"uuid:x"}"#,
        ]))
        .expect("told");
        let mut out = Vec::new();
        conversed(
            Client::over(ours, 1024 * 1024),
            &asked,
            Timeout::Answer.duration(),
            &mut out,
        )
        .expect("conversed");
        assert!(served.join().expect("the service"));
        let lines = said(&out);
        assert_eq!(
            lines[1]["reply"]["error"],
            json!("de.ts13.atomos.Scanner.Unreachable")
        );
    }

    // Requirement: `ask-scanner` fails, saying why, only where the
    // conversation cannot be had: a descriptor named that did not come, a
    // service that ends the connection before it replies, no service at
    // the socket, no arguments. Technique: fault injection -- each of
    // those four. Oracle: the reason said, naming what failed.
    #[test]
    fn a_conversation_that_cannot_be_had_fails_and_says_why() {
        // A descriptor named that did not come.
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let mut first = Reply::new(
            json!({ "page": 0, "descriptor": 3 })
                .as_object()
                .expect("an object")
                .clone(),
        );
        first.continues = true;
        let served = service(theirs, |_| {}, vec![(first, Vec::new())]);
        let asked = Asked::read(&words(&["/s", "--more", "Scan"])).expect("told");
        let why = conversed(
            Client::over(ours, 1024 * 1024),
            &asked,
            Timeout::Answer.duration(),
            &mut Vec::new(),
        )
        .expect_err("no descriptor");
        assert!(why.contains("descriptor 3, which did not come"), "{why}");
        assert!(served.join().expect("the service"));
        // A service that ends the connection before it replies.
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        drop(theirs);
        let why = conversed(
            Client::over(ours, 1024 * 1024),
            &asked,
            Timeout::Answer.duration(),
            &mut Vec::new(),
        )
        .expect_err("no service");
        assert!(
            why.starts_with("the call: ") || why.starts_with("a reply: "),
            "{why}"
        );
        // No service at the socket at all.
        let nowhere = "/nonexistent/atomos-testd/de.ts13.atomos.Scanner";
        let why = super::ask(&words(&[nowhere, "ListScanners"]), &mut Vec::new())
            .expect_err("no service");
        assert!(why.starts_with(nowhere), "{why}");
        assert!(super::ask(&[], &mut Vec::new()).is_err());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_call_is_made_at_the_socket_it_names_and_its_reply_said() {
        // Requirement: the call is made at the socket the arguments name,
        // and its reply said. Technique: scenario -- a service of the
        // test's own listening at a path, as the scan service listens at
        // its socket. The program connects to the path it is told, so the
        // directory is a shallow one, with room for the socket's name
        // (CONTRIBUTING §5d rule 31). Oracle: the call the service read
        // and the lines the client says.
        let directory = atomos_testkit::shallow::directory("ask-scanner").expect("a directory");
        let socket = directory.path().join("de.ts13.atomos.Scanner");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("listening");
        let listed = Reply::new(
            json!({ "scanners": [] })
                .as_object()
                .expect("an object")
                .clone(),
        );
        let served = std::thread::spawn(move || {
            let (theirs, _) =
                std::os::unix::net::UnixListener::accept(&listener).expect("the client");
            service(
                theirs,
                |call| assert_eq!(call.method, "de.ts13.atomos.Scanner.ListScanners"),
                vec![(listed, Vec::new())],
            )
            .join()
            .expect("the service")
        });
        let mut out = Vec::new();
        super::ask(
            &words(&[&socket.to_string_lossy(), "ListScanners"]),
            &mut out,
        )
        .expect("asked");
        assert!(served.join().expect("the listener"), "the client went");
        let lines = said(&out);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(
            lines[0]["asked"],
            json!("de.ts13.atomos.Scanner.ListScanners")
        );
        assert_eq!(lines[1]["reply"]["parameters"]["scanners"], json!([]));
        assert_eq!(lines[1]["reply"]["continues"], json!(false));
    }

    // Requirement: a page whose bytes stop is waited for no longer than
    // the client's patience, and the failure says how much came; one that
    // cannot be read says why. Technique: boundary -- a patience of nought,
    // the bytes stopped after five; and fault injection -- a descriptor
    // that is no pipe but a directory, which poll(2) says is ready and
    // read(2) refuses. Oracle: specification, the reason said with the
    // patience and the count; the kernel's EISDIR.
    #[test]
    fn a_page_whose_bytes_stop_is_waited_for_no_longer_than_its_patience() {
        let (reading, mut writing) = pipe();
        writing.write_all(b"begun").expect("written");
        let stopped = read_page(reading, None, Duration::ZERO).expect_err("stopped");
        assert_eq!(stopped, "the page: no byte came within 0 s, after 5");
        let directory = std::fs::File::open("/").expect("the root directory");
        let unread = read_page(OwnedFd::from(directory), None, Timeout::Answer.duration())
            .expect_err("no page");
        assert_eq!(unread, "the page: Is a directory (os error 21)");
    }

    /// Where a client says its lines: taken until `left` lines are said,
    /// and refused from then on, as a standard output whose reader went.
    struct Refusing {
        left: usize,
    }

    impl std::io::Write for Refusing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.left = self.left.saturating_sub(1);
            Ok(())
        }
    }

    // Requirement: `ask-scanner` fails, saying why, where a reply does not
    // come -- the service gone after it read the call -- or a line cannot
    // be said: of a reply, or of a page read. Technique: fault injection --
    // a service that reads the call and closes its end; a standard output
    // refused at the reply's line, and at the page's. Oracle: the reason
    // said, naming what failed.
    #[test]
    fn a_reply_that_never_comes_or_a_line_that_cannot_be_said_fails_the_call() {
        use std::io::Read as _;
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let closing = std::thread::spawn(move || {
            // The call read to its end, a NUL, and the connection closed.
            let mut byte = [1];
            while byte[0] != 0 {
                theirs.read_exact(&mut byte).expect("the call");
            }
        });
        let asked = Asked::read(&words(&["/s", "ListScanners"])).expect("told");
        let why = conversed(
            Client::over(ours, 1024 * 1024),
            &asked,
            Timeout::Answer.duration(),
            &mut Vec::new(),
        )
        .expect_err("no reply");
        closing.join().expect("the service");
        assert!(why.starts_with("a reply: "), "{why}");
        // The reply's line, then the page's, refused.
        for (left, expected) in [(1, "the reply's"), (2, "the page's")] {
            let (ours, theirs) = UnixStream::pair().expect("a pair");
            let (reading, mut writing) = pipe();
            writing.write_all(b"page").expect("written");
            drop(writing);
            let mut first = Reply::new(
                json!({ "page": 1, "descriptor": 0 })
                    .as_object()
                    .expect("an object")
                    .clone(),
            );
            first.continues = true;
            let served = service(theirs, |_| {}, vec![(first, vec![reading])]);
            let asked = Asked::read(&words(&["/s", "--more", "Scan"])).expect("told");
            let why = conversed(
                Client::over(ours, 1024 * 1024),
                &asked,
                Timeout::Answer.duration(),
                &mut Refusing { left },
            )
            .expect_err(expected);
            assert!(why.starts_with("a line: "), "{expected}: {why}");
            assert!(served.join().expect("the service"), "the client went");
        }
    }
}
