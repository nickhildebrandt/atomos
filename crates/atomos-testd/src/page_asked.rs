// SPDX-License-Identifier: Apache-2.0

//! A page a project's test has this machine ask of another (a test's `http`
//! with `by`, round 15): asked as any client of the machine asks it -- the
//! host its URL names, as the machine's resolver answers it, over HTTPS
//! alone, its certificate trusted by the machine's store, a test image's
//! world among it (M1.7) -- by atomos's one client
//! ([`atomos_https::Client`]) under its own policy
//! ([`atomos_http_agent::policy::ASKED_PAGES`]), within the seconds the
//! test gives it; its status and its content read by atomos-http.
//!
//! Run as `ask-https <host> <port> <target> <seconds> <status> <text>
//! <turned>`: the page held where it is answered with the status and its
//! content holds the text, where one is given -- or, `turned` 1, where it
//! is answered otherwise. A page not answered at all is neither: a page
//! that is to be answered otherwise is a server saying so.

use std::process::ExitCode;
use std::time::Duration;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_error::said;
use atomos_http_agent::Bound;
use atomos_http_agent::policy::ASKED_PAGES;

/// The usage `ask-https` says when it is called otherwise.
const USAGE: &str = "ask-https: <host> <port> <target> <seconds> <status> <text> <turned>";

/// The most bytes of a page's content read: far past any page a project's
/// test asks of an application, and a bound for one that never ends.
const READ_AT_MOST: u64 = 16 << 20;

/// What a test asks of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Question {
    /// The page's URL, its host as the test names it.
    url: String,
    /// The time the whole of its asking is given.
    within: Duration,
    /// The status it is to be answered with.
    status: u16,
    /// What its content is to hold; nothing where it is empty.
    text: String,
    /// Whether it is to be answered otherwise.
    turned: bool,
}

/// `ask-https <host> <port> <target> <seconds> <status> <text> <turned>`:
/// whether the page is answered as the test asks, by the machine's own
/// client, trusting the machine's store. The page is the test's own
/// world's, which no revocation list names: nothing is judged by one
/// ([`Unchecked::TestAuthority`]).
pub(crate) fn verb(arguments: &[String]) -> ExitCode {
    ended(asked(arguments, |url| {
        atomos_https::Client::new(ASKED_PAGES, Checked::Not(Unchecked::TestAuthority)).reaching(url)
    }))
}

/// Whether the page `arguments` ask is answered as they ask, by the client
/// `client` makes for its URL: what it was answered with where it is, why
/// not where it is not or could not be asked.
pub(crate) fn asked(
    arguments: &[String],
    client: impl FnOnce(&str) -> atomos_https::Client,
) -> Result<String, String> {
    let question = read(arguments)?;
    let (status, content) = answered(&question, &client(&question.url))?;
    judged(&question, status, &content)
}

/// The verb's ending for `held`: what the page was answered with on
/// standard output where it holds, and why not on standard error where it
/// does not, by the prober's one writer of a command's failure.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn ended(held: Result<String, String>) -> ExitCode {
    match held {
        Ok(answer) => {
            println!("{answer}");
            ExitCode::SUCCESS
        }
        Err(why) => crate::program::exited("ask-https", Err(why)),
    }
}

/// The question `arguments` ask, or why they ask none.
pub(crate) fn read(arguments: &[String]) -> Result<Question, String> {
    let [host, port, target, seconds, status, text, turned] = arguments else {
        return Err(USAGE.to_owned());
    };
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("{port:?} is no port: {USAGE}"))?;
    if host.is_empty() || !target.starts_with('/') {
        return Err(format!(
            "{host:?} and {target:?} are no host and target: {USAGE}"
        ));
    }
    let seconds = seconds
        .parse::<u64>()
        .ok()
        .filter(|seconds| *seconds > 0)
        .ok_or_else(|| format!("{seconds:?} is no number of seconds: {USAGE}"))?;
    let status = status
        .parse::<u16>()
        .ok()
        .filter(|status| (100..=599).contains(status))
        .ok_or_else(|| format!("{status:?} is no status: {USAGE}"))?;
    let turned = match turned.as_str() {
        "0" => false,
        "1" => true,
        _ => return Err(format!("{turned:?} is neither 0 nor 1: {USAGE}")),
    };
    // An IPv6 address stands in brackets in a URL (RFC 3986 section
    // 3.2.2), as the test wrote it before its host was read out of it.
    let url = if host.contains(':') {
        format!("https://[{host}]:{port}{target}")
    } else {
        format!("https://{host}:{port}{target}")
    };
    Ok(Question {
        url,
        within: Duration::from_secs(seconds),
        status,
        text: text.clone(),
        turned,
    })
}

/// The status and the content `question`'s page is answered with, asked by
/// `client` within the question's time; why where it is not answered, or
/// its content not read whole.
pub(crate) fn answered(
    question: &Question,
    client: &atomos_https::Client,
) -> Result<(u16, Vec<u8>), String> {
    let url = &question.url;
    let answer = client
        .get(url)
        .within(question.within)
        .call(Bound::new(READ_AT_MOST, question.within))
        .map_err(|failure| format!("{url} is not answered: {}", said(&failure)))?;
    let status = answer.status();
    let content = answer.read().map_err(|unread| {
        format!(
            "{url} is answered with {status}, and its content is not read: {}",
            said(&unread)
        )
    })?;
    Ok((status, content))
}

/// Whether a page answered with `status` and `content` is answered as
/// `question` asks: what it was answered with where it is, why not where
/// it is not.
pub(crate) fn judged(question: &Question, status: u16, content: &[u8]) -> Result<String, String> {
    let url = &question.url;
    let wanted = question.text.as_bytes();
    let holds = wanted.is_empty() || content.windows(wanted.len()).any(|part| part == wanted);
    let holding = if wanted.is_empty() {
        String::new()
    } else {
        format!(", holding {:?}", question.text)
    };
    match (question.turned, status == question.status && holds) {
        (false, true) => Ok(format!("{url} is answered with {status}{holding}")),
        (true, false) if status == question.status => Ok(format!(
            "{url} is answered with {status}, and not{holding}, as it is to be"
        )),
        (true, false) => Ok(format!(
            "{url} is answered with {status}, not {}, as it is to be",
            question.status
        )),
        (false, false) if status == question.status => {
            Err(format!("{url} is answered with {status}, and not{holding}"))
        }
        (false, false) => Err(format!(
            "{url} is answered with {status}, not {}",
            question.status
        )),
        (true, true) => Err(format!(
            "{url} is answered with {status}{holding}, and is to be answered otherwise"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use atomos_cryptography::tls::Server;
    use atomos_cryptography::tls::revocation::{Authority, Checked, Unchecked};
    use atomos_http_agent::policy::ASKED_PAGES;
    use atomos_testkit_servers::http::{self, Answer, Asked, Cut, Greeting, Origin, Settings};

    use super::{Question, asked, ended, judged, read, verb};

    /// The words of a question, as the configuration hands them.
    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// A question of `url`'s page, held to `status` and `text`, turned or
    /// not, given ten seconds.
    fn question(url: &str, status: u16, text: &str, turned: bool) -> Question {
        Question {
            url: url.to_owned(),
            within: Duration::from_secs(10),
            status,
            text: text.to_owned(),
            turned,
        }
    }

    /// Requirement: the verb's words are the configuration's -- a host, a
    /// port, a target, the seconds, the status, the text and whether it is
    /// turned -- each read or refused before anything is asked, an IPv6
    /// address written in brackets. Technique: equivalence partition of
    /// each word. Oracle: the usage, and RFC 3986 section 3.2.2.
    #[test]
    fn the_verb_reads_a_host_port_target_seconds_status_text_and_whether_turned() {
        assert_eq!(
            read(&words(&[
                "wiki.example",
                "8443",
                "/status?full",
                "5",
                "204",
                "ok",
                "1"
            ])),
            Ok(Question {
                url: "https://wiki.example:8443/status?full".to_owned(),
                within: Duration::from_secs(5),
                status: 204,
                text: "ok".to_owned(),
                turned: true,
            })
        );
        assert_eq!(
            read(&words(&["2001:db8::1", "443", "/", "10", "200", "", "0"]))
                .map(|question| (question.url, question.turned)),
            Ok(("https://[2001:db8::1]:443/".to_owned(), false))
        );
        for (given, refusal) in [
            (&["a", "443", "/", "10", "200", ""][..], "ask-https: <host>"),
            (&["a", "x", "/", "10", "200", "", "0"], "\"x\" is no port"),
            (
                &["", "443", "/", "10", "200", "", "0"],
                "\"\" and \"/\" are no",
            ),
            (
                &["a", "443", "status", "10", "200", "", "0"],
                "\"a\" and \"status\"",
            ),
            (
                &["a", "443", "/", "0", "200", "", "0"],
                "\"0\" is no number of seconds",
            ),
            (
                &["a", "443", "/", "x", "200", "", "0"],
                "\"x\" is no number of seconds",
            ),
            (
                &["a", "443", "/", "10", "99", "", "0"],
                "\"99\" is no status",
            ),
            (
                &["a", "443", "/", "10", "600", "", "0"],
                "\"600\" is no status",
            ),
            (
                &["a", "443", "/", "10", "200", "", "2"],
                "\"2\" is neither 0 nor 1",
            ),
        ] {
            assert!(
                read(&words(given)).is_err_and(|why| why.starts_with(refusal)),
                "{given:?}"
            );
        }
    }

    /// Requirement: a page is held where it is answered with its status and
    /// holds its text, and, turned round, where it is answered otherwise --
    /// by its status or by its text -- each said. Technique: decision table
    /// (turned by status by text). Oracle: the shell form it replaces, a
    /// test's `http` with `holds: false`.
    #[test]
    fn a_page_is_held_by_its_status_and_its_text_either_way() {
        let url = "https://wiki.example:443/";
        let shop = question(url, 200, "Shop", false);
        assert_eq!(
            judged(&shop, 200, b"<h1>Shop</h1>"),
            Ok(format!("{url} is answered with 200, holding \"Shop\""))
        );
        assert_eq!(
            judged(&shop, 200, b"<h1>Closed</h1>"),
            Err(format!(
                "{url} is answered with 200, and not, holding \"Shop\""
            ))
        );
        assert_eq!(
            judged(&shop, 404, b"Shop"),
            Err(format!("{url} is answered with 404, not 200"))
        );
        let any = question(url, 204, "", false);
        assert_eq!(
            judged(&any, 204, b""),
            Ok(format!("{url} is answered with 204"))
        );
        let turned = question(url, 200, "Shop", true);
        assert_eq!(
            judged(&turned, 200, b"Shop"),
            Err(format!(
                "{url} is answered with 200, holding \"Shop\", and is to be answered otherwise"
            ))
        );
        assert_eq!(
            judged(&turned, 200, b"Closed"),
            Ok(format!(
                "{url} is answered with 200, and not, holding \"Shop\", as it is to be"
            ))
        );
        assert_eq!(
            judged(&turned, 403, b"Shop"),
            Ok(format!(
                "{url} is answered with 403, not 200, as it is to be"
            ))
        );
    }

    /// The world's page over TLS, as a server of the project's answers it:
    /// `/health` with a status and a text, anything else not found.
    struct Pages {
        tls: Arc<Server>,
    }

    impl Origin for Pages {
        fn greeting(&self) -> Greeting {
            Greeting::Tls(Arc::clone(&self.tls))
        }

        fn answer(&self, asked: &Asked<'_>) -> Answer {
            match asked.request().target() {
                "/health" => Answer::new(200).with_body(b"all well\n".to_vec()),
                // Its content cut short: the connection closed after two
                // of its nine bytes.
                "/cut" => Answer::new(200)
                    .with_body(b"all well\n".to_vec())
                    .cut_after(2, Cut::Closed),
                _ => Answer::new(404).with_body(b"not here\n".to_vec()),
            }
        }
    }

    /// Requirement: the page is asked over HTTPS by atomos's one client,
    /// under the policy of a page a machine asks, its certificate trusted
    /// by the roots its client holds -- a page answered so holds, one
    /// answered otherwise breaks the claim and holds it turned round, and
    /// one not answered at all holds neither way. Technique: integration
    /// over the loopback, the passer and the breaker of the test's `http`.
    /// Oracle: the server's own answers, and its record of what it was
    /// asked.
    #[test]
    fn a_page_is_asked_over_https_and_held_by_what_it_is_answered() {
        let now = SystemTime::now();
        let world =
            atomos_engine::world::signed(now, &["127.0.0.1".to_owned()]).expect("the world");
        let authority = atomos_engine::world::authority().expect("its authority");
        let at_key = world
            .clock
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("its key");
        let (certificate, key) = world.clock.split_at(at_key);
        let mut server = http::Server::start(
            Pages {
                tls: Arc::new(
                    Server::presenting(certificate.as_bytes(), key.as_bytes())
                        .expect("the world's TLS"),
                ),
            },
            Settings::closing("a page of the world's"),
        );
        let port = server.address().port().to_string();
        let page = |target: &str, text: &str, turned: &str| {
            let arguments = words(&[
                "127.0.0.1",
                port.as_str(),
                target,
                "10",
                "200",
                text,
                turned,
            ]);
            asked(&arguments, |url| {
                atomos_https::Client::trusting_only(
                    ASKED_PAGES,
                    &authority,
                    Authority::Project,
                    Checked::Not(Unchecked::TestAuthority),
                )
                .expect("a client of the world's roots")
                .reaching(url)
            })
        };
        // The passer: answered with the status, holding the text.
        assert_eq!(
            page("/health", "all well", "0"),
            Ok(format!(
                "https://127.0.0.1:{port}/health is answered with 200, holding \"all well\""
            ))
        );
        // The breaker: a page answered otherwise, which holds turned round.
        assert_eq!(
            page("/elsewhere", "all well", "0"),
            Err(format!(
                "https://127.0.0.1:{port}/elsewhere is answered with 404, not 200"
            ))
        );
        assert_eq!(
            page("/elsewhere", "", "1"),
            Ok(format!(
                "https://127.0.0.1:{port}/elsewhere is answered with 404, not 200, as it is to be"
            ))
        );
        assert_eq!(
            page("/health", "nowhere", "1"),
            Ok(format!(
                "https://127.0.0.1:{port}/health is answered with 200, and not, holding \"nowhere\", as it is to be"
            ))
        );
        // A content cut short is no answer to judge, whichever way the
        // test is turned.
        for turned in ["0", "1"] {
            assert!(
                page("/cut", "", turned).is_err_and(|why| why.starts_with(&format!(
                    "https://127.0.0.1:{port}/cut is answered with 200, and its content is not read: "
                ))),
                "{turned}"
            );
        }
        let heard = server.record(|record| {
            record
                .exchanges
                .iter()
                .map(|exchange| (exchange.request.method().to_owned(), exchange.status))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            heard,
            [
                ("GET".to_owned(), 200),
                ("GET".to_owned(), 404),
                ("GET".to_owned(), 404),
                ("GET".to_owned(), 200),
                ("GET".to_owned(), 200),
                ("GET".to_owned(), 200)
            ]
        );
        server.away();
        // Not answered at all, whichever way it is turned: nothing listens
        // there while the server is away, its port kept from any other.
        for turned in ["0", "1"] {
            assert!(
                page("/health", "", turned).is_err_and(|why| why.starts_with(&format!(
                    "https://127.0.0.1:{port}/health is not answered: "
                ))),
                "{turned}"
            );
        }
    }

    /// Requirement: the verb ends as its judgment says -- a success where
    /// the page holds, a failure where it does not, could not be asked, or
    /// its words ask nothing -- asking by the machine's own client.
    /// Technique: each ending, and the verb asked where nothing answers.
    /// Oracle: the exit codes a claim's command is held by.
    #[test]
    fn the_verb_ends_as_its_judgment_says() {
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        assert_eq!(
            exit(ended(Ok("answered".to_owned()))),
            exit(std::process::ExitCode::SUCCESS)
        );
        assert_eq!(
            exit(ended(Err("not answered".to_owned()))),
            exit(std::process::ExitCode::FAILURE)
        );
        // Port 1 of the loopback, where nothing listens: asked by the
        // machine's client, and not answered.
        assert_eq!(
            exit(verb(&words(&["127.0.0.1", "1", "/", "5", "200", "", "0"]))),
            exit(std::process::ExitCode::FAILURE)
        );
    }
}
