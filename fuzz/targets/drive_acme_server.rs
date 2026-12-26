// SPDX-License-Identifier: Apache-2.0

//! atomos-acme's server half driven by a client whose requests are read
//! from the input (CONTRIBUTING §7, "A protocol a server keeps state for is
//! driven, not only read"; decision 0385), against the harness's store and
//! authority: requests signed by a real key -- by the key itself or by the
//! account it made -- with the nonce last handed out, so that what is
//! fuzzed is what lies past the signature; unsigned bodies; settlements of
//! the work the server handed out; and requests sent a second time.
//!
//! The input is a run of records: a selector byte -- its low three bits
//! what is done, its high five bits which known URL it is done to -- a
//! length byte, and as many bytes of payload. What the server answers,
//! whatever it is sent, carries the link to the directory, and a fresh
//! nonce where it answers a POST or newNonce, and only there; a problem's
//! body is a problem document whose status is the
//! response's; no request is taken twice; and every work handed out
//! settles once.
//!
//! Verifies: REQ-ACME-6, REQ-ACME-8, REQ-ACME-11, REQ-ACME-12, REQ-ACME-13. Technique: fuzz. Oracle: invariant.

use std::sync::OnceLock;

use atomos_acme::harness::{Memory, Open, Software};
use atomos_acme::http::{Method, Request, Response};
use atomos_acme::jws::sign;
use atomos_acme::nonce::Nonce;
use atomos_acme::problem::{Kind, Problem};
use atomos_acme::resource::{Authorization, Meta, Order, Url};
use atomos_acme::server::{Server, Settings, Work};
use jiff::{SignedDuration, Timestamp};

/// The base every resource lives below.
const BASE: &str = "https://ca.example/acme";

/// One key for the process.
fn key() -> &'static Software {
    static KEY: OnceLock<Software> = OnceLock::new();
    KEY.get_or_init(|| Software::new().expect("a key"))
}

/// What a run has learnt of the server.
struct Run {
    server: Server,
    store: Memory,
    authority: Open,
    now: Timestamp,
    nonce: Option<Nonce>,
    account: Option<Url>,
    known: Vec<Url>,
    work: Vec<Work>,
    last: Option<Request>,
}

impl Run {
    /// `request` sent, its response held to the invariants and learnt from.
    fn send(&mut self, request: &Request) -> Response {
        let handled = self
            .server
            .handle(&mut self.store, &self.authority, request, self.now);
        let response = handled.response;
        let nonce = response.header("Replay-Nonce").map(Nonce::read);
        let asked =
            request.method == Method::Post || request.url.as_str() == format!("{BASE}/new-nonce");
        assert_eq!(
            nonce.is_some(),
            asked,
            "a nonce is in the responses to a POST and to newNonce alone"
        );
        assert_eq!(
            response.header("Link"),
            Some(format!("<{BASE}/directory>;rel=\"index\"").as_str())
        );
        if let Some(nonce) = nonce {
            self.nonce = Some(nonce.expect("a nonce in base64url"));
        }
        if response.is_problem() {
            let problem = Problem::read(&response.body).expect("a problem document");
            assert_eq!(problem.http_status(), response.status);
        } else {
            assert!((200..300).contains(&response.status));
            self.learn(request, &response);
        }
        if let Some(work) = handled.work {
            self.work.push(work);
        }
        response
    }

    /// The URLs `response` names.
    fn learn(&mut self, request: &Request, response: &Response) {
        let mut found = Vec::new();
        if let Some(location) = response.header("Location") {
            let location = Url::new(location);
            if request.url.as_str().ends_with("/new-account") {
                self.account = Some(location.clone());
            }
            found.push(location);
        }
        if let Ok(order) = atomos_acme::json::read_bytes::<Order>("an order", &response.body) {
            found.extend(order.authorizations);
            found.push(order.finalize);
            found.extend(order.certificate);
        }
        if let Ok(authorization) =
            atomos_acme::json::read_bytes::<Authorization>("an authorization", &response.body)
        {
            found.extend(
                authorization
                    .challenges
                    .into_iter()
                    .map(|challenge| challenge.url),
            );
        }
        for url in found {
            if !self.known.contains(&url) {
                self.known.push(url);
            }
        }
    }

    /// `payload` -- none where it is empty -- signed for `url`, by the
    /// account where `by_account` and one is made, else by the key itself.
    fn signed(&self, url: &Url, payload: &[u8], by_account: bool) -> Request {
        let nonce = self
            .nonce
            .clone()
            .unwrap_or_else(|| Nonce::new(b"never handed out"));
        let account = if by_account {
            self.account.as_ref()
        } else {
            None
        };
        let payload = (!payload.is_empty()).then_some(payload);
        let jws = sign(key(), account, &nonce, url, payload).expect("signed");
        Request::post(url.clone(), atomos_acme::json::write(&jws))
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let mut run = Run {
        server: Server::new(
            Settings {
                base: Url::new(BASE),
                meta: Meta::default(),
                order_lifetime: SignedDuration::from_hours(1),
                authorization_lifetime: SignedDuration::from_hours(2),
                nonce_lifetime: SignedDuration::from_mins(5),
                retry_after: 1,
            },
            atomos_cryptography::mac::Key::new(&atomos_secret::Bytes::from(vec![9; 32]))
                .expect("a key"),
        ),
        store: Memory::default(),
        authority: Open::default(),
        now: Timestamp::from_second(1_798_200_000).expect("an instant"),
        nonce: None,
        account: None,
        known: [
            "directory",
            "new-nonce",
            "new-account",
            "new-order",
            "renewal-info",
        ]
        .into_iter()
        .map(|path| Url::new(format!("{BASE}/{path}")))
        .collect(),
        work: Vec::new(),
        last: None,
    };
    let mut rest = data;
    while let [selector, length, tail @ ..] = rest {
        let (payload, after) = tail.split_at(usize::from(*length).min(tail.len()));
        rest = after;
        let url = run.known[usize::from(selector >> 3) % run.known.len()].clone();
        let request = match selector & 7 {
            0 => Request::bodiless(Method::Get, url),
            1 => Request::bodiless(Method::Head, url),
            2 => run.signed(&url, payload, false),
            3 => run.signed(&url, payload, true),
            4 => Request::post(url, payload.to_vec()),
            5 => {
                if !run.work.is_empty() {
                    let valid = payload.first().is_none_or(|byte| byte & 1 == 0);
                    let failed = || Problem::new(Kind::IncorrectResponse, "fuzzed");
                    let settled = match run.work.remove(0) {
                        Work::Validate(validation) => run.server.settle_challenge(
                            &mut run.store,
                            &validation.challenge,
                            if valid { Ok(()) } else { Err(failed()) },
                            run.now,
                        ),
                        Work::Issue(issuance) => run.server.settle_order(
                            &mut run.store,
                            &issuance.order,
                            if valid {
                                Ok(b"chain".to_vec())
                            } else {
                                Err(failed())
                            },
                        ),
                    };
                    settled.expect("work handed out settles once");
                }
                continue;
            }
            6 => {
                let Some(last) = run.last.clone() else {
                    continue;
                };
                let again = run.send(&last);
                assert!(again.status >= 400, "a request was taken twice");
                continue;
            }
            _ => Request::bodiless(
                Method::Get,
                Url::new(format!(
                    "{BASE}/renewal-info/{}",
                    String::from_utf8_lossy(payload)
                )),
            ),
        };
        let response = run.send(&request);
        if request.method == Method::Post && response.status < 400 {
            run.last = Some(request);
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
        eprintln!("drive_acme_server: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
