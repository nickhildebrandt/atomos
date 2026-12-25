// SPDX-License-Identifier: Apache-2.0

//! The one HTTPS client as its callers hold it -- a [`Client`] asked with a
//! request and read through its response -- against a server of plain HTTP
//! of the test's own at the loopback, which answers each connection as the
//! test scripts it and hands back what it was sent: each method's line,
//! headers and body; a status taken for an error or as an answer; the
//! redirects followed, kept and refused; a body read to its most and no
//! further, whole, as text or as a stream, and one cut short; and each step
//! a request bounds, ended as that step. TLS, proxies and resolvers are the
//! library's own tests'.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_https::{Client, Configuration, Error, Step, Timeouts};
use atomos_testkit::timeout::Timeout;

/// How the test's server answers one connection.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// These bytes, after it read the request, and the connection closed.
    Whole(&'static [u8]),
    /// These bytes after it read the request, then nothing until the
    /// client goes.
    Then(&'static [u8]),
    /// Nothing, the request never read, until the test says it is done.
    Unread,
}

/// An answer of `ok`, its connection closed after it.
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// The test's server: its base address, a sender that lets an [`Answer::Unread`]
/// connection go, and its thread, which hands back what each connection was
/// sent -- the request's head, and its body where it said a length.
fn serving(answers: Vec<Answer>) -> (String, std::sync::mpsc::Sender<()>, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let (done, waited) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        answers
            .into_iter()
            .map(|answer| {
                let (stream, _) = listener.accept().expect("a connection");
                answered(stream, answer, &waited)
            })
            .collect()
    });
    (format!("http://127.0.0.1:{port}"), done, thread)
}

/// What `stream` was sent, answered as `answer` says.
fn answered(stream: TcpStream, answer: Answer, waited: &std::sync::mpsc::Receiver<()>) -> String {
    let (Answer::Whole(bytes) | Answer::Then(bytes)) = answer else {
        let _ = waited.recv_timeout(Timeout::Answer.duration());
        return String::new();
    };
    let within = Timeout::Answer.duration();
    let mut reader = BufReader::new(Uninterrupted::new(
        stream.try_clone().expect("a clone"),
        within,
    ));
    let mut heard = String::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        let ended = reader.read_line(&mut line).expect("a line") == 0 || line == "\r\n";
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().expect("a length");
        }
        heard.push_str(&line);
        if ended {
            break;
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("the body");
    heard.push_str(&String::from_utf8_lossy(&body));
    Uninterrupted::new(stream, within)
        .write_all(bytes)
        .expect("answered");
    if let Answer::Then(_) = answer {
        // Silent until the client gives up and hangs up.
        let _ = reader.read(&mut [0_u8]);
    }
    heard
}

/// A client given an answer's patience for the whole of each request.
fn client(configuration: Configuration) -> Client {
    Client::new(Configuration {
        timeouts: Timeouts {
            whole: Some(Timeout::Answer.duration()),
            ..configuration.timeouts
        },
        ..configuration
    })
}

#[test]
fn each_method_sends_its_line_its_headers_and_its_body() {
    let (base, _done, server) = serving(vec![Answer::Whole(OK); 6]);
    let asking = client(Configuration::default());
    let mut answer = asking
        .get(&format!("{base}/a?b=c"))
        .header("X-Asked", "yes")
        .call()
        .expect("answered");
    assert_eq!(
        (answer.status(), answer.text(2).expect("a body")),
        (200, "ok".to_owned())
    );
    for request in [
        asking.head(&format!("{base}/head")),
        asking.delete(&format!("{base}/job/1")),
        asking.post(&format!("{base}/empty")),
    ] {
        assert_eq!(request.call().expect("answered").status(), 200);
    }
    let posted = asking
        .post(&format!("{base}/jobs"))
        .header("Content-Type", "text/xml")
        .send(b"<job/>")
        .expect("answered");
    assert_eq!(posted.status(), 200);
    // A body sent with a method that has none, as it is asked.
    let forced = asking
        .get(&format!("{base}/forced"))
        .send(b"forced")
        .expect("answered");
    assert_eq!(forced.status(), 200);
    let heard = server.join().expect("the server");
    assert!(heard[0].starts_with("GET /a?b=c HTTP/1.1\r\n"), "{heard:?}");
    assert!(
        heard[0]
            .to_ascii_lowercase()
            .contains("\r\nx-asked: yes\r\n"),
        "{heard:?}"
    );
    assert!(heard[1].starts_with("HEAD /head HTTP/1.1\r\n"), "{heard:?}");
    assert!(
        heard[2].starts_with("DELETE /job/1 HTTP/1.1\r\n"),
        "{heard:?}"
    );
    assert!(
        heard[3].starts_with("POST /empty HTTP/1.1\r\n"),
        "{heard:?}"
    );
    assert!(heard[4].starts_with("POST /jobs HTTP/1.1\r\n"), "{heard:?}");
    assert!(heard[4].ends_with("\r\n\r\n<job/>"), "{heard:?}");
    assert!(
        heard[4]
            .to_ascii_lowercase()
            .contains("\r\ncontent-type: text/xml\r\n"),
        "{heard:?}"
    );
    assert!(
        heard[5].starts_with("GET /forced HTTP/1.1\r\n"),
        "{heard:?}"
    );
    assert!(heard[5].ends_with("\r\n\r\nforced"), "{heard:?}");
}

#[test]
fn a_header_that_is_none_fails_the_request_before_anything_is_sent() {
    let refused = client(Configuration::default())
        .get("http://127.0.0.1:9/")
        .header("no name", "x")
        .call()
        .expect_err("no header");
    assert!(matches!(refused, Error::Address), "{refused:?}");
    let refused = client(Configuration::default())
        .get("no address")
        .call()
        .expect_err("no address");
    assert_eq!(
        atomos_error::said(&refused),
        "the address is none a request is made to"
    );
}

#[test]
fn a_host_that_refuses_the_connection_is_said_as_the_system_says_it() {
    // A port held bound and never listened on.
    let (_held, at) = atomos_testkit::listening::refusing();
    let refused = client(Configuration::default())
        .get(&format!("http://{at}/"))
        .call()
        .expect_err("refused");
    assert!(
        matches!(&refused, Error::Io(error) if error.kind() == std::io::ErrorKind::ConnectionRefused),
        "{refused:?}"
    );
    assert!(
        atomos_error::said(&refused).starts_with("the connection failed: "),
        "{refused:?}"
    );
}

#[test]
fn a_status_of_400_or_more_is_an_error_unless_the_request_takes_its_answer_as_it_is() {
    const MISSING: &[u8] =
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const MOVED: &[u8] = b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\
                           Connection: close\r\n\r\n";
    let (base, _done, server) = serving(vec![
        Answer::Whole(MISSING),
        Answer::Whole(MISSING),
        Answer::Whole(MOVED),
        Answer::Whole(MISSING),
    ]);
    let asking = client(Configuration::default());
    let refused = asking.get(&format!("{base}/a")).call().expect_err("404");
    assert!(matches!(refused, Error::Status(404)), "{refused:?}");
    assert_eq!(refused.to_string(), "the server answered HTTP 404");
    let missing = asking
        .get(&format!("{base}/a"))
        .answered_as_it_is()
        .call()
        .expect("an answer");
    assert_eq!(missing.status(), 404);
    // A redirect's answer is the answer: not followed.
    let moved = asking
        .post(&format!("{base}/jobs"))
        .answered_as_it_is()
        .send(b"<job/>")
        .expect("an answer");
    assert_eq!(
        (moved.status(), moved.header("location")),
        (302, Some("/elsewhere"))
    );
    // Configured so, the client takes every status as an answer.
    let answering = client(Configuration {
        status_as_error: false,
        ..Configuration::default()
    });
    assert_eq!(
        answering
            .get(&format!("{base}/a"))
            .call()
            .expect("an answer")
            .status(),
        404
    );
    assert_eq!(server.join().expect("the server").len(), 4);
}

#[test]
fn a_redirect_is_followed_kept_where_the_client_keeps_them_and_one_too_many_refused() {
    const ONWARD: &[u8] =
        b"HTTP/1.1 301 Moved Permanently\r\nLocation: /b\r\nContent-Length: 0\r\n\
                            Connection: close\r\n\r\n";
    let (base, _done, server) = serving(vec![
        Answer::Whole(ONWARD),
        Answer::Whole(OK),
        Answer::Whole(ONWARD),
        Answer::Whole(OK),
        Answer::Whole(ONWARD),
        Answer::Whole(ONWARD),
        Answer::Whole(ONWARD),
    ]);
    let keeping = client(Configuration {
        redirect_history: true,
        ..Configuration::default()
    });
    let answer = keeping.get(&format!("{base}/a")).call().expect("answered");
    let history: Vec<String> = answer.history().iter().map(ToString::to_string).collect();
    assert_eq!(history, [format!("{base}/a"), format!("{base}/b")]);
    assert_eq!(answer.history()[1].scheme(), Some("http"));
    // Followed, and not kept.
    let answer = client(Configuration::default())
        .get(&format!("{base}/a"))
        .call()
        .expect("answered");
    assert_eq!((answer.status(), answer.history()), (200, Vec::new()));
    // None followed: the redirect's answer is the answer.
    let moved = client(Configuration {
        redirects: 0,
        ..Configuration::default()
    })
    .get(&format!("{base}/a"))
    .call()
    .expect("its answer");
    assert_eq!(
        (moved.status(), moved.header("location")),
        (301, Some("/b"))
    );
    // One followed, and a second redirect one too many.
    let refused = client(Configuration {
        redirects: 1,
        ..Configuration::default()
    })
    .get(&format!("{base}/a"))
    .call()
    .expect_err("not followed");
    assert!(matches!(refused, Error::TooManyRedirects), "{refused:?}");
    assert_eq!(server.join().expect("the server").len(), 7);
}

#[test]
fn a_body_is_read_to_its_most_and_no_further_whole_as_text_or_as_a_stream() {
    const TEN: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Type: text/plain\r\n\
                         X-Binary: \xff\r\nConnection: close\r\n\r\n0123456789";
    const UNREADABLE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n\xff\xfe";
    let (base, _done, server) = serving(vec![
        Answer::Whole(TEN),
        Answer::Whole(TEN),
        Answer::Whole(TEN),
        Answer::Whole(UNREADABLE),
        Answer::Whole(TEN),
        Answer::Whole(TEN),
    ]);
    let asking = client(Configuration::default());
    let asked = || asking.get(&format!("{base}/ten")).call().expect("answered");
    let mut answer = asked();
    assert_eq!(answer.header("content-type"), Some("text/plain"));
    assert_eq!(answer.header("Content-Type"), Some("text/plain"));
    assert_eq!(answer.header("x-binary"), None, "no text");
    assert_eq!(answer.header("etag"), None);
    // Exactly its most is read.
    assert_eq!(answer.body(10).expect("ten bytes"), b"0123456789");
    let refused = asked().body(9).expect_err("one byte too many");
    assert!(matches!(refused, Error::BodyTooLong(9)), "{refused:?}");
    assert_eq!(asked().text(10).expect("text"), "0123456789");
    let unreadable = asked().text(10).expect_err("no UTF-8");
    assert!(
        matches!(&unreadable, Error::Io(error) if error.kind() == std::io::ErrorKind::InvalidData),
        "{unreadable:?}"
    );
    let mut streamed = Vec::new();
    asked()
        .reader(10)
        .read_to_end(&mut streamed)
        .expect("ten bytes");
    assert_eq!(streamed, b"0123456789");
    let mut answer = asked();
    let mut reader = answer.reader(9);
    assert_eq!(format!("{reader:?}"), "Reader { .. }");
    let failed = reader
        .read_to_end(&mut Vec::new())
        .expect_err("one byte too many");
    assert!(matches!(Error::from(failed), Error::BodyTooLong(9)));
    assert_eq!(server.join().expect("the server").len(), 6);
}

#[test]
fn a_body_cut_short_is_said_as_cut_short_whole_or_as_a_stream() {
    const CUT: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n01234";
    let (base, _done, server) = serving(vec![Answer::Whole(CUT), Answer::Whole(CUT)]);
    let asking = client(Configuration::default());
    let cut = asking
        .get(&format!("{base}/cut"))
        .call()
        .expect("answered")
        .body(100)
        .expect_err("cut short");
    assert!(
        matches!(&cut, Error::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof),
        "{cut:?}"
    );
    let mut answer = asking.get(&format!("{base}/cut")).call().expect("answered");
    let failed = answer
        .reader(u64::MAX)
        .read_to_end(&mut Vec::new())
        .expect_err("cut short");
    assert_eq!(failed.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(matches!(Error::from(failed), Error::Io(_)));
    server.join().expect("the server");
}

/// The bound each step a test ends is given: far less than any answer's
/// patience.
const BOUND: Duration = Duration::from_millis(50);

#[test]
fn each_step_a_request_bounds_ends_it_as_that_step() {
    const HALF: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n01234";
    let (base, done, server) = serving(vec![
        Answer::Then(b""),
        Answer::Then(b""),
        Answer::Then(HALF),
        Answer::Unread,
        Answer::Whole(OK),
        Answer::Whole(OK),
        Answer::Whole(OK),
    ]);
    let asking = client(Configuration::default());
    let late = |request: atomos_https::Request| request.call().expect_err("out of time");
    let waited = late(
        asking
            .get(&format!("{base}/"))
            .timeout(Step::ReceiveResponse, BOUND),
    );
    assert!(
        matches!(waited, Error::Timeout(Step::ReceiveResponse)),
        "{waited:?}"
    );
    assert_eq!(
        waited.to_string(),
        "waiting for the answer took longer than it was given"
    );
    let whole = late(asking.get(&format!("{base}/")).timeout(Step::Whole, BOUND));
    assert!(matches!(whole, Error::Timeout(Step::Whole)), "{whole:?}");
    let received = asking
        .get(&format!("{base}/"))
        .timeout(Step::ReceiveBody, BOUND)
        .call()
        .expect("its head")
        .body(10)
        .expect_err("half its body");
    assert!(
        matches!(received, Error::Timeout(Step::ReceiveBody)),
        "{received:?}"
    );
    // A body larger than every buffer between the two, which the server
    // never reads.
    let sent = asking
        .post(&format!("{base}/"))
        .timeout(Step::SendBody, BOUND)
        .send(&vec![0; 64 << 20])
        .expect_err("never taken");
    let _ = done.send(());
    assert!(matches!(sent, Error::Timeout(Step::SendBody)), "{sent:?}");
    // A bound that is not reached ends nothing.
    for step in [Step::Resolve, Step::Connect, Step::SendRequest] {
        let answer = asking
            .get(&format!("{base}/"))
            .timeout(step, Timeout::Answer.duration())
            .call()
            .expect("answered");
        assert_eq!(answer.status(), 200, "{step:?}");
    }
    assert_eq!(server.join().expect("the server").len(), 7);
}

#[test]
fn a_client_a_request_and_an_answer_say_nothing_of_what_they_carry() {
    let (base, _done, server) = serving(vec![Answer::Whole(OK)]);
    let asking = client(Configuration::default());
    let request = asking
        .get(&format!("{base}/?key=secret"))
        .header("Authorization", "Bearer secret");
    assert_eq!(format!("{request:?}"), "Request { .. }");
    let answer = request.call().expect("answered");
    assert_eq!(format!("{answer:?}"), "Response { status: 200, .. }");
    server.join().expect("the server");
}
