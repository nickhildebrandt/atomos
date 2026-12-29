// SPDX-License-Identifier: Apache-2.0

//! The readers held to a public suite of HTTP/1.1 messages, each with the
//! reading its authors expect (§4: what atomos builds itself is tested
//! against a reference; decisions 0336 and 0395): the cases of llhttp, the
//! reader of Node.js, release v9.5.0, taken into `tests/fixtures/llhttp/`
//! by `make-fixtures.py` there, which names their origin and digests,
//! under the MIT licence beside them. Every case of llhttp's strict reader
//! -- the types `request` and `response`, without its pauses -- is read
//! here as upstream's harness reads it (`test/md-test.ts`: its input's
//! escapes and line ends), and the events it expects (its log) are read
//! into the messages llhttp takes: each head's start line and fields, its
//! content, where each ends, and where llhttp stops.
//!
//! Each message is read by atomos-http as one is read: a request by the
//! reader of heads, its framing by [`Request::framing`] -- as the server's
//! machine frames it -- and its content by a [`Decoder`]; a response by the
//! client's machine as the answer to a `GET`. Where llhttp takes a message
//! whole, atomos-http takes the same -- the same start line, fields,
//! content and end -- or refuses it, and every such refusal is one of the
//! readings decision 0336 and decision 0395 chose stricter than llhttp's,
//! named below case by case with its reason ([`STRICTER`]): a refusal that
//! comes or goes fails here, as does a message atomos-http takes that
//! llhttp refuses. llhttp's stops that end the stream for an HTTP/1.1
//! reader end the comparison too: a tunnel or another protocol after
//! `CONNECT` or `Upgrade`, HTTP/2's preface, and bytes after a message
//! that closes its connection.

mod common;

use atomos_http::client::{Downloaded, Heard, Sent};
use atomos_http::{
    Decoder, Delimitation, Framing, Head, Piece, Request, RequestLine, Response, Target,
};

use common::LIMITS;

/// The case files taken, each by its path under `tests/fixtures/llhttp/`.
const FILES: [(&str, &str); 16] = [
    (
        "request/connection.md",
        include_str!("fixtures/llhttp/request/connection.md"),
    ),
    (
        "request/content-length.md",
        include_str!("fixtures/llhttp/request/content-length.md"),
    ),
    (
        "request/invalid.md",
        include_str!("fixtures/llhttp/request/invalid.md"),
    ),
    (
        "request/lenient-header-value-relaxed.md",
        include_str!("fixtures/llhttp/request/lenient-header-value-relaxed.md"),
    ),
    (
        "request/lenient-headers.md",
        include_str!("fixtures/llhttp/request/lenient-headers.md"),
    ),
    (
        "request/method.md",
        include_str!("fixtures/llhttp/request/method.md"),
    ),
    (
        "request/pipelining.md",
        include_str!("fixtures/llhttp/request/pipelining.md"),
    ),
    (
        "request/sample.md",
        include_str!("fixtures/llhttp/request/sample.md"),
    ),
    (
        "request/transfer-encoding.md",
        include_str!("fixtures/llhttp/request/transfer-encoding.md"),
    ),
    (
        "request/uri.md",
        include_str!("fixtures/llhttp/request/uri.md"),
    ),
    (
        "response/connection.md",
        include_str!("fixtures/llhttp/response/connection.md"),
    ),
    (
        "response/content-length.md",
        include_str!("fixtures/llhttp/response/content-length.md"),
    ),
    (
        "response/invalid.md",
        include_str!("fixtures/llhttp/response/invalid.md"),
    ),
    (
        "response/pipelining.md",
        include_str!("fixtures/llhttp/response/pipelining.md"),
    ),
    (
        "response/sample.md",
        include_str!("fixtures/llhttp/response/sample.md"),
    ),
    (
        "response/transfer-encoding.md",
        include_str!("fixtures/llhttp/response/transfer-encoding.md"),
    ),
];

/// How many cases of the strict reader the files hold.
const CASES: usize = 196;

/// Every case where atomos-http refuses a message llhttp's strict reader
/// takes whole: the case (its file and its heading's line, as upstream's
/// harness names it), its heading, and which message atomos-http refuses
/// and why -- each one of the readings decisions 0336 and 0395 chose,
/// grouped by its reason.
const STRICTER: &[(&str, &str, &str)] = &[
    // A version other than HTTP/1.1: atomos neither reads nor writes
    // HTTP/1.0 or 0.9 (the owner, D-20261226-1648; decision 0395).
    (
        "request/connection.md:81",
        "No restart when keep-alive is off (1.0)",
        "message 1, head: Version",
    ),
    (
        "request/connection.md:351",
        "Not setting `keep-alive` on malformed whitespace-separated value",
        "message 1, head: Version",
    ),
    (
        "request/connection.md:379",
        "Not setting `close` on a token with a matching prefix",
        "message 1, head: Version",
    ),
    (
        "request/content-length.md:261",
        "Funky `Content-Length` with body",
        "message 1, head: Version",
    ),
    (
        "request/method.md:27",
        "CONNECT request",
        "message 1, head: Version",
    ),
    (
        "request/method.md:62",
        "CONNECT request with CAPS",
        "message 1, head: Version",
    ),
    (
        "request/method.md:96",
        "CONNECT with body",
        "message 1, head: Version",
    ),
    (
        "request/sample.md:247",
        "Apache bench GET",
        "message 1, head: Version",
    ),
    (
        "request/uri.md:188",
        "Underscore in hostname",
        "message 1, head: Version",
    ),
    (
        "response/connection.md:46",
        "HTTP/1.0 with keep-alive and EOF-terminated 200 status",
        "message 1, head: Version",
    ),
    (
        "response/connection.md:75",
        "HTTP/1.0 with keep-alive and 204 status",
        "message 1, head: Version",
    ),
    (
        "response/sample.md:425",
        "bonjourmadame.fr",
        "message 1, head: Version",
    ),
    (
        "response/sample.md:645",
        "HTTP version 0.9",
        "message 1, head: Version",
    ),
    // No start line of HTTP/1.1 at all: RTSP's, ICE's, and HTTP/0.9's
    // request of a method and a target alone (decision 0336).
    (
        "request/method.md:372",
        "SOURCE request with ICE",
        "message 1, head: RequestLine",
    ),
    (
        "request/method.md:400",
        "OPTIONS request with RTSP",
        "message 1, head: RequestLine",
    ),
    (
        "request/method.md:430",
        "ANNOUNCE request with RTSP",
        "message 1, head: RequestLine",
    ),
    (
        "request/sample.md:314",
        "No HTTP version",
        "message 1, head: RequestLine",
    ),
    (
        "response/sample.md:40",
        "RTSP response",
        "message 1, head: StatusLine",
    ),
    (
        "response/sample.md:60",
        "ICE response",
        "message 1, head: StatusLine",
    ),
    // A target of a character no URI holds, `"` and `|`, or with a
    // fragment, which no request carries (RFC 3986 section 2, RFC 9112
    // section 3.2; decision 0336 as amended 2026-12-26).
    (
        "request/transfer-encoding.md:835",
        "POST with `chunked` as last transfer-encoding",
        "message 1, head: Target",
    ),
    (
        "request/transfer-encoding.md:877",
        "POST with `chunked` as last transfer-encoding (multiple headers)",
        "message 1, head: Target",
    ),
    (
        "request/transfer-encoding.md:924",
        "POST with `chunkedchunked` as transfer-encoding",
        "message 1, head: Target",
    ),
    (
        "request/uri.md:4",
        "Quotes in URI",
        "message 1, head: Target",
    ),
    (
        "request/uri.md:98",
        "Query URL with vertical bar character",
        "message 1, head: Target",
    ),
    (
        "request/uri.md:165",
        "Fragment in URI",
        "message 1, head: Target",
    ),
    // A target of a form its method does not take: `*` is `OPTIONS`'s
    // alone (RFC 9112 section 3.2.4), and an authority names no user (RFC
    // 9110 section 4.2.4).
    (
        "request/method.md:135",
        "M-SEARCH request",
        "message 1, target: Form",
    ),
    (
        "request/uri.md:222",
        "`host:port` and basic auth",
        "message 1, target: Userinfo",
    ),
    // A `101` to a request that offered no switch (RFC 9110 section
    // 15.2.2: a server switches only to a protocol the request named).
    (
        "response/connection.md:320",
        "HTTP 101 response with Upgrade and Content-Length header",
        "message 1, client: Unoffered",
    ),
    (
        "response/connection.md:358",
        "HTTP 101 response with Upgrade and Transfer-Encoding header",
        "message 1, client: Unoffered",
    ),
    // An empty line before a status line: RFC 9112 section 2.2 asks a
    // server alone to pass over one, before a request line; a client
    // passes over none.
    (
        "response/connection.md:519",
        "HTTP 304 with Content-Length",
        "message 2, head: StatusLine",
    ),
    (
        "response/connection.md:613",
        "HTTP 100 first, then 400",
        "message 2, head: StatusLine",
    ),
    (
        "response/pipelining.md:4",
        "Should parse multiple events",
        "message 2, head: StatusLine",
    ),
    (
        "response/sample.md:695",
        "Response starting with CRLF",
        "message 1, head: StatusLine",
    ),
];

/// Every case where atomos-http takes a message whole that llhttp's strict
/// reader refuses, as [`STRICTER`] names them, and where llhttp stopped,
/// grouped by the reason atomos-http reads it.
const LAXER: &[(&str, &str, &str)] = &[
    // A method is any token (RFC 9110 section 9.1); llhttp knows a closed
    // list of methods, atomos-http none, and a server answers one it does
    // not implement 501.
    (
        "request/invalid.md:356",
        "Invalid method",
        "message 1, llhttp's error 6 reason=\"Expected space after method\"",
    ),
];

/// Every case where atomos-http's reader of heads takes a head llhttp's
/// strict reader refuses before the head's end, and atomos-http refuses
/// the message after the head, or waits for more of it: which message,
/// where atomos-http stopped, and where llhttp did, grouped by the reason.
/// Neither takes the message; the reader of heads alone is laxer, and each
/// such head is named here, so that no laxer head hides behind a later
/// refusal.
const LATER: &[(&str, &str, &str)] = &[
    // Content-Length and Transfer-Encoding both: atomos-http refuses the
    // message by its framing (RFC 9112 section 6.3, decision 0395), llhttp
    // in the head.
    (
        "request/content-length.md:129",
        "Error on simultaneous `Content-Length` and `Transfer-Encoding: identity`",
        "message 1, framing: Both; llhttp's error 15 reason=\"Transfer-Encoding can't be present with Content-Length\"",
    ),
    (
        "request/transfer-encoding.md:4",
        "Empty `Transfer-Encoding` with `Content-Length`",
        "message 1, framing: Both; llhttp's error 15 reason=\"Empty Transfer-Encoding\"",
    ),
    (
        "request/transfer-encoding.md:627",
        "POST with empty `Transfer-Encoding` and `Content-Length` (lenient)",
        "message 1, framing: Both; llhttp's error 15 reason=\"Transfer-Encoding can't be present with Content-Length\"",
    ),
    (
        "response/transfer-encoding.md:4",
        "Empty `Transfer-Encoding` with `Content-Length`",
        "message 1, client: Unframed(Both); llhttp's error 15 reason=\"Empty Transfer-Encoding\"",
    ),
    // A Content-Length that is no number: atomos-http refuses it by its
    // framing (RFC 9110 section 8.6), llhttp in the head.
    (
        "request/content-length.md:344",
        "Spaces in `Content-Length` #2",
        "message 1, framing: Length; llhttp's error 11 reason=\"Invalid character in Content-Length\"",
    ),
    (
        "request/content-length.md:370",
        "Spaces in `Content-Length` #3",
        "message 1, framing: Length; llhttp's error 11 reason=\"Invalid character in Content-Length\"",
    ),
    (
        "request/content-length.md:396",
        "Empty `Content-Length`",
        "message 1, framing: Length; llhttp's error 11 reason=\"Empty Content-Length\"",
    ),
    // HTTP/2's preface: `*` is the target of OPTIONS alone (RFC 9112
    // section 3.2.4), so atomos-http refuses its target's form; llhttp
    // stops before its content, which is no HTTP/1.1.
    (
        "request/method.md:458",
        "PRI request HTTP2",
        "message 1, target: Form; llhttp's error 23 reason=\"Pause on PRI/Upgrade\"",
    ),
];

/// Whether a case is a request's or a response's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Request,
    Response,
}

/// One case of the suite.
#[derive(Debug)]
struct Case {
    /// Its file and its heading's line.
    location: String,
    /// Its heading.
    heading: String,
    kind: Kind,
    /// The bytes llhttp is given.
    input: Vec<u8>,
    /// The events llhttp is expected to say, its log.
    log: String,
}

/// `text` with each `\u{HEX}` of the files taken read as its character:
/// what `make-fixtures.py` wrote for a character beyond ASCII.
fn case_unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("\\u{") {
        out.push_str(&rest[..at]);
        let after = &rest[at + 3..];
        let end = after
            .find('}')
            .unwrap_or_else(|| panic!("an escape \\u{{ without its end in {text:?}"));
        let character = u32::from_str_radix(&after[..end], 16)
            .ok()
            .and_then(char::from_u32)
            .unwrap_or_else(|| panic!("\\u{{{}}} is no character", &after[..end]));
        out.push(character);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The input of a case's `http` block as upstream's harness makes it
/// (`test/md-test.ts`, in its order): the block's last line end taken off,
/// a backslash before a line end joining the lines, every line end made
/// CRLF, then `\r`, `\n`, `\t`, `\f`, `\x` with its hexadecimal digits and
/// a backslash with up to three octal digits read as their characters,
/// and the whole given to llhttp as UTF-8, as Node.js gives a program its
/// arguments.
fn input(block: &str) -> Vec<u8> {
    let text = block.strip_suffix('\n').unwrap_or(block);
    let text = text
        .replace("\\\r\n", "")
        .replace("\\\r", "")
        .replace("\\\n", "");
    let text = text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n");
    let text = text
        .replace("\\r", "\r")
        .replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\f", "\u{c}");
    let text = coded(&text, "\\x", 16, usize::MAX);
    let text = coded(&text, "\\", 8, 3);
    assert!(
        !text.contains("${"),
        "a case's input runs JavaScript: {text:?}"
    );
    text.into_bytes()
}

/// `text` with each `introducer` and the digits of `radix` after it, up
/// to `most`, read as the character of that code -- of its low sixteen
/// bits, as JavaScript's `String.fromCharCode` reads it.
fn coded(text: &str, introducer: &str, radix: u32, most: usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(introducer) {
        out.push_str(&rest[..at]);
        let after = &rest[at + introducer.len()..];
        let digits = after
            .char_indices()
            .take_while(|(index, character)| *index < most && character.is_digit(radix))
            .count();
        if let Ok(code) = u32::from_str_radix(&after[..digits], radix) {
            out.push(char::from_u32(code & 0xffff).unwrap_or(char::REPLACEMENT_CHARACTER));
            rest = &after[digits..];
        } else {
            // No digit after it: the introducer is the text's own.
            out.push_str(introducer);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// The type a case's metadata names, where it is the strict reader's and
/// pauses nowhere.
fn strict(meta: &str) -> Option<Kind> {
    if meta.contains("\"pause\"") || meta.contains("\"skipBody\"") {
        return None;
    }
    let after = &meta[meta.find("\"type\"")? + 6..];
    let named = after.split('"').nth(1)?;
    match named {
        "request" => Some(Kind::Request),
        "response" => Some(Kind::Response),
        _ => None,
    }
}

/// Every case of the strict reader the files hold, read as upstream's
/// harness reads a file: a heading opens a case, the comment `meta=` before
/// a block gives it its type, and its `http` and `log` blocks its input and
/// its expected events.
fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (file, text) in FILES {
        let text = case_unescaped(text);
        let mut heading = (0, String::new());
        let mut meta = None;
        let mut fence: Option<(String, String)> = None;
        let mut http: Option<(Option<String>, String)> = None;
        let mut log = None;
        for (number, line) in text.lines().enumerate() {
            if let Some((info, content)) = &mut fence {
                if !line.starts_with("```") {
                    content.push_str(line);
                    content.push('\n');
                    continue;
                }
                match info.as_str() {
                    "http" => http = Some((meta.take(), std::mem::take(content))),
                    "log" => log = Some(std::mem::take(content)),
                    _ => {}
                }
                fence = None;
                if let (Some((Some(meta), block)), Some(expected)) = (&http, &log) {
                    if let Some(kind) = strict(meta) {
                        cases.push(Case {
                            location: format!("{file}:{}", heading.0),
                            heading: heading.1.clone(),
                            kind,
                            input: input(block),
                            log: expected.replace("\\t", "\t").replace("\\f", "\u{c}"),
                        });
                    }
                    (http, log) = (None, None);
                }
            } else if line.starts_with('#') {
                heading = (number + 1, line.trim_start_matches('#').trim().to_owned());
                (meta, http, log) = (None, None, None);
            } else if let Some(rest) = line.strip_prefix("<!-- meta=") {
                meta = Some(rest.trim_end_matches("-->").trim().to_owned());
            } else if let Some(info) = line.strip_prefix("```") {
                fence = Some((info.trim().to_owned(), String::new()));
            }
        }
    }
    cases
}

/// A message's head as a reader read it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parts {
    /// A request's method, or a response's status.
    first: Vec<u8>,
    /// A request's target, or a response's reason phrase.
    second: Vec<u8>,
    /// Its protocol and version.
    version: Vec<u8>,
    /// Its fields, each name and its value without the white space around
    /// it.
    fields: Vec<(Vec<u8>, Vec<u8>)>,
    /// Where it ends: the offset of the first byte after its empty line.
    end: usize,
}

/// How a reader came out on one message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct CaseReading {
    /// Its head, where it was read.
    head: Option<Parts>,
    /// Its content, as far as it was read.
    content: Vec<u8>,
    /// Where the message ended, where it was taken whole.
    end: Option<usize>,
    /// Why the reader stopped before its end, where it refused.
    stop: Option<String>,
}

/// What llhttp's log says it read: each message it began, and the error
/// it stopped at.
#[derive(Debug, Default)]
struct Log {
    messages: Vec<CaseReading>,
    /// The error's code and its reason.
    error: Option<(u32, String)>,
}

/// The codes of llhttp's stops that end the stream for an HTTP/1.1
/// reader: data after a message that closed its connection (5), a tunnel
/// or another protocol after `CONNECT` or `Upgrade` (22), HTTP/2's
/// preface (23).
const ENDS: [u32; 3] = [5, 22, 23];

/// The bytes of the spans named `wanted` since a message began, joined.
fn spanned(spans: &[(String, Vec<u8>)], wanted: &str) -> Vec<u8> {
    spans
        .iter()
        .filter(|(which, _)| which == wanted)
        .flat_map(|(_, bytes)| bytes.iter().copied())
        .collect()
}

/// `log`, read into the messages llhttp took and where it stopped.
fn logged(log: &str, kind: Kind) -> Log {
    let mut read = Log::default();
    // The spans of the start line and of the field being read.
    let mut spans: Vec<(String, Vec<u8>)> = Vec::new();
    let mut fields = Vec::new();
    let mut name = Vec::new();
    for line in log.lines() {
        let (offset, event) = line
            .strip_prefix("off=")
            .and_then(|rest| rest.split_once(' '))
            .unwrap_or_else(|| panic!("a line of a log without its offset: {line:?}"));
        let offset: usize = offset
            .parse()
            .unwrap_or_else(|_| panic!("no offset: {line:?}"));
        if event == "message begin" {
            read.messages.push(CaseReading::default());
            spans.clear();
            fields.clear();
            continue;
        }
        if let Some(error) = event.strip_prefix("error code=") {
            let (code, reason) = error.split_once(' ').unwrap_or((error, ""));
            let code = code.parse().unwrap_or_else(|_| panic!("no code: {line:?}"));
            read.error = Some((code, reason.to_owned()));
            continue;
        }
        let Some(message) = read.messages.last_mut() else {
            panic!("an event before any message began: {line:?}");
        };
        if let Some(span) = event.strip_prefix("len=") {
            let (which, said) = span
                .split_once(" span[")
                .and_then(|(_, span)| span.split_once("]="))
                .unwrap_or_else(|| panic!("no span: {line:?}"));
            let bytes = match said {
                "cr" => b"\r".to_vec(),
                "lf" => b"\n".to_vec(),
                quoted => quoted
                    .strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
                    .unwrap_or_else(|| panic!("no quoted span: {line:?}"))
                    .as_bytes()
                    .to_vec(),
            };
            if which == "body" {
                message.content.extend_from_slice(&bytes);
            } else {
                spans.push((which.to_owned(), bytes));
            }
        } else if event == "header_field complete" {
            name = spanned(&spans, "header_field");
            spans.retain(|(which, _)| which != "header_field");
        } else if event == "header_value complete" {
            let value = spanned(&spans, "header_value");
            fields.push((std::mem::take(&mut name), value.trim_ascii().to_vec()));
            spans.retain(|(which, _)| which != "header_value");
        } else if let Some(said) = event.strip_prefix("headers complete ") {
            let status = said
                .split(' ')
                .find_map(|part| part.strip_prefix("status="))
                .unwrap_or_default();
            let (first, second) = match kind {
                Kind::Request => (spanned(&spans, "method"), spanned(&spans, "url")),
                Kind::Response => (status.as_bytes().to_vec(), spanned(&spans, "status")),
            };
            message.head = Some(Parts {
                first,
                second,
                version: [
                    spanned(&spans, "protocol"),
                    b"/".to_vec(),
                    spanned(&spans, "version"),
                ]
                .concat(),
                fields: std::mem::take(&mut fields),
                end: offset,
            });
        } else if event == "message complete" {
            message.end = Some(offset);
        }
    }
    read
}

/// The fields of a head atomos-http read, as [`Parts`] holds them.
fn field_pairs(fields: &atomos_http::Fields) -> Vec<(Vec<u8>, Vec<u8>)> {
    fields
        .iter()
        .map(|field| (field.name().as_bytes().to_vec(), field.value().to_vec()))
        .collect()
}

/// The version atomos-http reads, the one it speaks.
const VERSION: &[u8] = b"HTTP/1.1";

/// The content `decoder` reads of `input` from `at` on, as far as it goes,
/// and where it ended, if it did; at the input's end, a content to the
/// close is ended by the close.
fn content(input: &[u8], at: usize, mut decoder: Decoder, reading: &mut CaseReading) {
    let mut at = at;
    loop {
        match decoder.read(&input[at..]) {
            Ok(Piece { taken, content }) => {
                reading.content.extend_from_slice(&input[at..][content]);
                at += taken;
                if decoder.ended() {
                    reading.end = Some(at);
                    return;
                }
                if taken == 0 {
                    break;
                }
            }
            Err(why) => {
                reading.stop = Some(format!("content: {why:?}"));
                return;
            }
        }
    }
    if at == input.len() && decoder.close().is_ok() {
        reading.end = Some(at);
    }
}

/// The request that begins at `at` in `input`, read by atomos-http: its
/// head by the reader of heads, its target's form and its framing as the
/// server's machine reads them, its content by a decoder. Whether it names
/// its host, which the server's machine asks of it besides (RFC 9112
/// section 3.2), is not judged here: few of llhttp's cases name one.
fn request_read(input: &[u8], at: usize) -> CaseReading {
    let mut reading = CaseReading::default();
    let whole = match Request::read(&input[at..], &LIMITS.head) {
        Ok(Some(whole)) => whole,
        Ok(None) => return reading,
        Err(error) => {
            reading.stop = Some(format!("head: {error:?}"));
            return reading;
        }
    };
    let end = at + whole.length;
    reading.head = Some(Parts {
        first: whole.head.method().as_bytes().to_vec(),
        second: whole.head.target().as_bytes().to_vec(),
        version: VERSION.to_vec(),
        fields: field_pairs(whole.head.fields()),
        end,
    });
    if let Err(why) = Target::read(whole.head.method(), whole.head.target()) {
        reading.stop = Some(format!("target: {why:?}"));
        return reading;
    }
    match whole.head.framing(LIMITS.length) {
        Ok(framing) => content(
            input,
            end,
            Decoder::new(Delimitation::Framed(framing), LIMITS),
            &mut reading,
        ),
        Err(why) => reading.stop = Some(format!("framing: {why:?}")),
    }
    reading
}

/// The response that begins at `at` in `input`, read by atomos-http's
/// client as the answer to a `GET`: its head by the reader of heads, its
/// framing and content by the client's machine.
fn response_read(input: &[u8], at: usize) -> CaseReading {
    let mut reading = CaseReading::default();
    let whole = match Response::read(&input[at..], &LIMITS.head) {
        Ok(Some(whole)) => whole,
        Ok(None) => return reading,
        Err(error) => {
            reading.stop = Some(format!("head: {error:?}"));
            return reading;
        }
    };
    reading.head = Some(Parts {
        first: whole.head.status().to_string().into_bytes(),
        second: whole.head.line().reason().to_vec(),
        version: VERSION.to_vec(),
        fields: field_pairs(whole.head.fields()),
        end: at + whole.length,
    });
    let line = RequestLine::new("GET", "/")
        .unwrap_or_else(|invalid| panic!("{}", atomos_error::said(&invalid)));
    let request = Request::new(line)
        .with("Host", "llhttp.test")
        .unwrap_or_else(|invalid| panic!("{}", atomos_error::said(&invalid)));
    let requesting = common::idle()
        .request(request, Framing::Empty)
        .unwrap_or_else(|invalid| panic!("{}", atomos_error::said(&invalid)));
    let Sent::Receiving(receiving) = requesting.send(&mut Vec::new()) else {
        panic!("a GET does not wait for its answer");
    };
    match receiving.read(&input[at..]) {
        Ok(Heard::Waiting { taken, .. } | Heard::Switched { taken, .. }) => {
            reading.end = Some(at + taken);
        }
        Ok(Heard::Final { taken, next, .. }) => match next {
            Downloaded::Done(_) => reading.end = Some(at + taken),
            Downloaded::Content(mut downloading) => {
                let mut from = at + taken;
                loop {
                    match downloading.read(&input[from..]) {
                        Ok(Piece { taken, content }) => {
                            reading.content.extend_from_slice(&input[from..][content]);
                            from += taken;
                            if downloading.ended() {
                                reading.end = Some(from);
                                break;
                            }
                            if taken == 0 {
                                if from == input.len() && downloading.close().is_ok() {
                                    reading.end = Some(from);
                                }
                                break;
                            }
                        }
                        Err(failed) => {
                            reading.stop = Some(format!("content: {failed:?}"));
                            break;
                        }
                    }
                }
            }
        },
        Err(failed) => reading.stop = Some(format!("client: {failed:?}")),
    }
    reading
}

/// How atomos-http came out on a case against llhttp.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Every message llhttp took, atomos-http took alike; where llhttp
    /// stopped, atomos-http took no message whole either.
    Alike,
    /// atomos-http refused a message llhttp took whole: which, and why.
    Stricter(String),
    /// atomos-http took a message whole that llhttp refused: which, and
    /// where llhttp stopped.
    Laxer(String),
    /// atomos-http's reader of heads took a head llhttp refused, and
    /// atomos-http refused the message later or waits: which, where each
    /// stopped.
    Later(String),
    /// What differs, said.
    Fault(String),
}

/// How atomos-http reads `case` against how llhttp is expected to.
fn case_judged(case: &Case) -> Verdict {
    let log = logged(&case.log, case.kind);
    let read = |at| match case.kind {
        Kind::Request => request_read(&case.input, at),
        Kind::Response => response_read(&case.input, at),
    };
    let stopped = log.error.as_ref().map_or_else(
        || "the input ended".to_owned(),
        |(code, reason)| format!("llhttp's error {code} {reason}"),
    );
    // Where llhttp refused before its first message began, the first is
    // one it took nothing of.
    let messages = if log.messages.is_empty() {
        vec![CaseReading::default()]
    } else {
        log.messages
    };
    let mut at = 0;
    for (index, theirs) in messages.into_iter().enumerate() {
        let message = index + 1;
        let ours = read(at);
        let why = || {
            format!(
                "message {message}, {}",
                ours.stop.clone().unwrap_or_else(|| "waits".to_owned())
            )
        };
        match (&ours.head, &theirs.head) {
            (Some(read), Some(expected)) if read != expected => {
                return Verdict::Fault(format!(
                    "message {message}'s heads differ: {read:?} against {expected:?}"
                ));
            }
            (None, Some(_)) => return Verdict::Stricter(why()),
            (Some(_), None) if ours.end.is_none() => {
                return Verdict::Later(format!("{}; {stopped}", why()));
            }
            _ => {}
        }
        match (ours.end, theirs.end) {
            (Some(end), Some(expected)) => {
                if end != expected || ours.content != theirs.content {
                    return Verdict::Fault(format!(
                        "message {message} differs: {ours:?} against {theirs:?}"
                    ));
                }
                at = end;
            }
            (None, Some(_)) => return Verdict::Stricter(why()),
            // A response to the close: llhttp's harness never closes, and
            // so never ends it; its content is the rest of the input.
            (Some(end), None)
                if case.kind == Kind::Response
                    && log.error.is_none()
                    && theirs.head.is_some()
                    && end == case.input.len()
                    && ours.content == theirs.content =>
            {
                return Verdict::Alike;
            }
            (Some(_), None) => return Verdict::Laxer(format!("message {message}, {stopped}")),
            (None, None) => return Verdict::Alike,
        }
    }
    match &log.error {
        Some((code, _)) if ENDS.contains(code) => Verdict::Alike,
        Some(_) => Verdict::Fault(format!("{stopped} after its messages")),
        // What follows llhttp's messages is empty lines it passes over:
        // atomos-http takes no message of it either.
        None if at == case.input.len() || read(at).end.is_none() => Verdict::Alike,
        None => Verdict::Fault("a message taken after llhttp's last".to_owned()),
    }
}

/// `table` as the outcomes it lists, in the cases' order.
fn owned_outcomes(table: &[(&str, &str, &str)]) -> Vec<(String, String, String)> {
    let mut outcomes: Vec<(String, String, String)> = table
        .iter()
        .map(|(location, heading, why)| {
            (
                (*location).to_owned(),
                (*heading).to_owned(),
                (*why).to_owned(),
            )
        })
        .collect();
    outcomes.sort_by_key(|(location, _, _)| order(location));
    outcomes
}

/// Where a case stands in the suite: its file, then its heading's line.
fn order(location: &str) -> (String, usize) {
    let (file, line) = location.split_once(':').unwrap_or((location, "0"));
    (file.to_owned(), line.parse().unwrap_or(0))
}

/// `outcomes` as the rows of a table in this file.
fn case_rows(outcomes: &[(String, String, String)]) -> String {
    outcomes
        .iter()
        .map(|(location, heading, why)| format!("    ({location:?}, {heading:?}, {why:?}),"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Verifies: M3.238, M4.225, decisions 0336 and 0395. Technique:
/// differential, partition. Oracle: reference -- llhttp v9.5.0's suite,
/// each case's expected reading as its authors wrote it.
#[test]
fn every_message_llhttp_s_suite_takes_atomos_http_takes_alike_or_differs_as_named() {
    let cases = cases();
    let mut faults = Vec::new();
    let mut stricter = Vec::new();
    let mut laxer = Vec::new();
    let mut refused_later = Vec::new();
    let mut alike = 0;
    for case in &cases {
        let named = |why| (case.location.clone(), case.heading.clone(), why);
        match case_judged(case) {
            Verdict::Alike => alike += 1,
            Verdict::Stricter(why) => stricter.push(named(why)),
            Verdict::Laxer(why) => laxer.push(named(why)),
            Verdict::Later(why) => refused_later.push(named(why)),
            Verdict::Fault(fault) => faults.push(format!(
                "{} ({}): {fault}\n  input: {:?}",
                case.location,
                case.heading,
                case.input.escape_ascii().to_string()
            )),
        }
    }
    stricter.sort_by_key(|(location, _, _)| order(location));
    laxer.sort_by_key(|(location, _, _)| order(location));
    refused_later.sort_by_key(|(location, _, _)| order(location));
    assert!(
        faults.is_empty()
            && stricter == owned_outcomes(STRICTER)
            && laxer == owned_outcomes(LAXER)
            && refused_later == owned_outcomes(LATER)
            && cases.len() == CASES,
        "{} cases read ({CASES} expected), {alike} alike; {} faults:\n{}\n\n\
         refused by atomos-http alone:\n{}\n\ntaken by atomos-http alone:\n{}\n\n\
         a head taken by atomos-http alone, its message refused later:\n{}",
        cases.len(),
        faults.len(),
        faults.join("\n"),
        case_rows(&stricter),
        case_rows(&laxer),
        case_rows(&refused_later),
    );
}
