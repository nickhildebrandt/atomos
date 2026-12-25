// SPDX-License-Identifier: Apache-2.0

//! The heads atomos exchanges with a proxy (§7: every parser boundary;
//! PF-3), the first byte picking which: a proxy's answer to `CONNECT`, as
//! the TCP step reads it by the one reader of heads (decision 0336) and
//! judges it before it takes the tunnel, and a request as it is rewritten
//! for a forward proxy. A tunnel opens only where the status line is
//! `HTTP/1.0` or `HTTP/1.1`, a space and a `2xx`; a request is forwarded
//! only as a GET or HEAD of a path, its line in absolute form and the rest
//! of it as it was; and neither the judgement nor the refusal ever says the
//! proxy's credentials.
//!
//! Checksums: none.

use atomos_http::{Head as _, Response};
use atomos_https::{Proxy, Unforwarded};

/// The proxy every input is judged against, with credentials that must
/// never be said, and their base64, which must never be said either.
const PROXY: &str = "http://user:secret@proxy.test:3128";
const CREDENTIALS: &str = "dXNlcjpzZWNyZXQ=";

/// The origin a forwarded request is rewritten for.
const ORIGIN: &str = "http://archive.test:8080";

/// Whether `said` says the proxy's credentials, or their base64, where
/// `head` did not hold them already: a proxy's own words, or a method,
/// said back are not the credentials said.
fn betrays(said: &str, head: &[u8]) -> bool {
    [b"secret".as_slice(), CREDENTIALS.as_bytes()]
        .into_iter()
        .any(|word| {
            said.as_bytes().windows(word.len()).any(|part| part == word)
                && !head.windows(word.len()).any(|part| part == word)
        })
}

/// One run: the first byte picks the head, the rest is it.
fn exercise(data: &[u8]) {
    let Ok(proxy) = Proxy::read(PROXY) else {
        panic!("the proxy every input is judged against reads");
    };
    let Some((&pick, head)) = data.split_first() else {
        return;
    };
    if pick & 1 == 0 {
        let Ok(Some(answer)) = Response::read(head, &Proxy::ANSWER) else {
            return;
        };
        match proxy.opened(&answer.head) {
            Ok(()) => assert!(
                head.starts_with(b"HTTP/1.1 2") || head.starts_with(b"HTTP/1.0 2"),
                "a tunnel opened on {head:?}"
            ),
            Err(refused) => {
                let said = refused.to_string();
                assert!(!betrays(&said, head), "{head:?}");
            }
        }
        return;
    }
    match proxy.forwarded(head, ORIGIN) {
        Ok(forwarded) => {
            let forwarded = forwarded.expose_secret();
            let Some(end) = head.windows(2).position(|pair| pair == b"\r\n") else {
                panic!("a request without a line forwarded: {head:?}");
            };
            assert!(
                head.starts_with(b"GET /") || head.starts_with(b"HEAD /"),
                "{head:?}"
            );
            let space = head.iter().position(|&byte| byte == b' ').unwrap_or(0);
            let mut line = head[..=space].to_vec();
            line.extend_from_slice(ORIGIN.as_bytes());
            line.extend_from_slice(&head[space + 1..end + 2]);
            assert!(forwarded.starts_with(&line), "{forwarded:?}");
            let authorisation = format!("Proxy-Authorization: Basic {CREDENTIALS}\r\n");
            assert!(
                forwarded[line.len()..].starts_with(authorisation.as_bytes()),
                "{forwarded:?}"
            );
            assert_eq!(
                &forwarded[line.len() + authorisation.len()..],
                &head[end + 2..]
            );
        }
        Err(refused) => {
            assert!(
                matches!(refused, Unforwarded::Method { .. } | Unforwarded::Lineless),
                "{head:?}"
            );
            assert!(!betrays(&refused.to_string(), head), "{head:?}");
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("judge_proxy_heads: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
