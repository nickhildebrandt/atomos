// SPDX-License-Identifier: Apache-2.0

//! Pages asked of the machine as a browser there asks them: how curl is asked
//! for one, and what it printed of it.

use std::time::Duration;

use atomos_cryptography::tls::GROUPS;
use atomos_test_world::answer::Answer;

use super::Prober;
use crate::answer::output_within;

/// How curl is asked for a page: its host at the address `resolve` says,
/// given `limit` seconds, trusting `roots` where it is over TLS and offering
/// the groups every client of atomos's offers (decision 0066), through
/// Debian's curl on OpenSSL -- the page printed, and its status on a line of
/// its own after it.
fn curl_asking<'a>(
    resolve: &'a str,
    limit: &'a str,
    roots: Option<&'a str>,
    url: &'a str,
) -> Vec<&'a str> {
    let mut argv = vec![
        "curl",
        "--silent",
        "--show-error",
        "--max-time",
        limit,
        "--resolve",
        resolve,
        "--output",
        "-",
        "--write-out",
        "\\n%{http_code}",
        "--curves",
        GROUPS,
    ];
    if let Some(roots) = roots {
        argv.extend(["--cacert", roots]);
    }
    argv.push(url);
    argv
}

/// What curl printed of a page, as the prober asks it to: the page, and its
/// status on a line of its own after it.
fn page_said(printed: &str) -> Option<(&str, u16)> {
    let (body, code) = printed.rsplit_once('\n')?;
    Some((body, code.trim().parse().ok()?))
}

impl Prober {
    /// The page `url`, asked from `network` as a browser there asks it --
    /// its host at the machine's address on `on`, given `seconds` --
    /// answered with `status` and holding `contains`, or, where not
    /// `should`, answered otherwise. One that is not answered at all is
    /// neither: a page that is to be answered otherwise is a server saying
    /// so.
    pub(super) fn browsed(
        &self,
        (network, on): (&str, &str),
        url: &str,
        (status, seconds, contains): (u16, u32, Option<&str>),
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let Some(page) = crate::page::Page::of(url) else {
            return unasked(format!("{url:?} is no page"));
        };
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let roots = match (page.https, self.roots()) {
            (false, _) => None,
            (true, Ok(roots)) => Some(roots),
            (true, Err(why)) => return unasked(why),
        };
        let (resolve, limit) = (
            format!("{}:{}:{address}", page.host, page.port),
            seconds.to_string(),
        );
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(curl_asking(&resolve, &limit, roots.as_deref(), url));
        let asked = format!("{url} at {address} from {network}");
        match output_within(&argv, Duration::from_secs(u64::from(seconds) + 10)) {
            Ok(ran) if ran.worked => paged(&asked, &ran.printed, (status, contains), should),
            Ok(ran) => unanswered(&asked, &ran.said),
            Err(why) => Answer::Failed(why),
        }
    }
}

/// A page `asked` that curl could not ask for: what curl said why, in its
/// `curl:` line, where it said one.
fn unanswered(asked: &str, said: &str) -> Answer {
    Answer::Failed(format!(
        "{asked} is not answered: {}",
        said.lines()
            .find(|line| line.starts_with("curl:"))
            .unwrap_or("curl failed")
    ))
}

/// What curl `printed` of the page `asked` is to [`Prober::browsed`]:
/// answered with `status` and holding `contains`, where it `should` be, and
/// answered otherwise where not.
fn paged(
    asked: &str,
    printed: &str,
    (status, contains): (u16, Option<&str>),
    should: bool,
) -> Answer {
    let Some((body, code)) = page_said(printed) else {
        return Answer::Failed(format!("{asked}: curl said no status"));
    };
    let holds = contains.is_none_or(|text| body.contains(text));
    let held =
        |text: Option<&str>| text.map_or_else(String::new, |text| format!(", holding {text:?}"));
    match (should, code == status && holds) {
        (true, true) | (false, false) => Answer::Ok,
        (true, false) if code == status => Answer::Failed(format!(
            "{asked} is answered with {code}, and not{}",
            held(contains)
        )),
        (true, false) => Answer::Failed(format!("{asked} is answered with {code}, not {status}")),
        (false, true) => {
            Answer::Failed(format!("{asked} is answered with {code}{}", held(contains)))
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_test_world::answer::Answer;
    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;

    use super::{curl_asking, page_said, paged, unanswered};
    use crate::probe::tests::standing;
    use crate::probe::tls::s_client_asking;
    use crate::probe::{Address, Internet, Network, Side, Stand};

    #[test]
    fn what_curl_printed_is_the_page_and_its_status_after_it() {
        assert_eq!(
            page_said("<p>ok</p>\nsecond line\n200"),
            Some(("<p>ok</p>\nsecond line", 200))
        );
        assert_eq!(page_said("\n404"), Some(("", 404)));
        assert_eq!(page_said("no status"), None);
    }

    #[test]
    fn curl_offers_the_groups_every_client_of_atomos_s_offers() {
        // Told the one list (decision 0066), never left to its default;
        // the roots it trusts where there are any, and the URL last.
        let argv = curl_asking(
            "site.example:443:10.0.0.1",
            "5",
            Some("/roots.pem"),
            "https://x/",
        );
        let curves = argv.iter().position(|word| *word == "--curves");
        assert_eq!(
            curves.and_then(|at| argv.get(at + 1)),
            Some(&atomos_cryptography::tls::GROUPS)
        );
        assert_eq!(
            argv[argv.len() - 3..],
            ["--cacert", "/roots.pem", "https://x/"]
        );
    }

    #[test]
    #[ignore = "an oracle: needs busybox's httpd and curl, and the mechanism stage runs it"]
    fn the_page_is_asked_as_curl_answers_it() {
        // The prober's own arguments, against a server: the host the URL
        // names asked at the address the test says, a page that is there
        // and one that is not, and a port nothing answers on.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-page-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        std::fs::write(root.join("index.html"), "a page of the operator's\n").expect("a page");
        let (mut server, port) = listening::started(
            Transport::Tcp,
            |port| {
                std::process::Command::new("busybox")
                    .args(["httpd", "-f", "-p", &format!("127.0.0.1:{port}"), "-h"])
                    .arg(root)
                    .spawn()
            },
            std::process::Child::id,
        )
        .expect("busybox's httpd listens on a port of its own");
        // Asked once each: the server listens before anything is asked.
        let asked = |port: u16, path: &str| {
            let resolve = format!("wiki.example:{port}:127.0.0.1");
            let url = format!("http://wiki.example:{port}{path}");
            let argv = curl_asking(&resolve, "5", None, &url);
            let out = std::process::Command::new(argv[0])
                .args(&argv[1..])
                .output()
                .expect("curl runs");
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        let (worked, there) = asked(port, "/");
        let (_, missing) = asked(port, "/missing");
        let _ = server.kill();
        let _ = server.wait();
        // How curl fails where nothing listens -- what the prober is asked
        // here, not whether the server ended, which its reaping says -- on a
        // port held where nothing listens: the server's own, given up, could
        // be another test's by now, and answer.
        let (_held, refusing) = listening::refusing();
        let (nobody, _) = asked(refusing.port(), "/");
        assert!(worked, "{there}");
        assert_eq!(page_said(&there), Some(("a page of the operator's\n", 200)));
        assert_eq!(page_said(&missing).map(|(_, status)| status), Some(404));
        assert!(!nobody, "nothing answers where nothing listens");
    }

    #[test]
    fn a_page_or_a_certificate_nobody_answers_fails_in_its_time() {
        // A server that takes the connection and says nothing -- the kernel
        // accepts for a listener that never does. curl gives up at the
        // limit it is handed and fails; OpenSSL's client waits on, and the
        // limit a probe is run under ends it, which the claim takes as
        // failed. Neither holds, and neither waits past its time.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = silent.local_addr().expect("its address").port();
        let resolve = format!("silent.example:{port}:127.0.0.1");
        let url = format!("http://silent.example:{port}/");
        let started = std::time::Instant::now();
        let paged = crate::answer::output_within(
            &curl_asking(&resolve, "1", None, &url),
            Timeout::Start.duration(),
        );
        assert!(
            paged.as_ref().is_ok_and(|ran| !ran.worked),
            "curl, given a second: {:?}",
            paged.map(|ran| ran.said)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        let connect = format!("127.0.0.1:{port}");
        let started = std::time::Instant::now();
        let certified = crate::answer::output_within(
            &s_client_asking(
                &connect,
                "silent.example",
                "/etc/ssl/certs/ca-certificates.crt",
            ),
            std::time::Duration::from_secs(1),
        );
        assert!(
            certified.is_err(),
            "openssl's client: {:?}",
            certified.map(|ran| ran.said)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        drop(silent);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A page is asked only from a network the prober stands on, of a machine whose address
    /// there is known, and over TLS only where the prober has the instance's root to trust it
    /// by (Q-198); otherwise the claim fails as not asked, saying why.
    ///
    /// The cases: of the reasons nothing is asked -- no page, no wire, no root.
    ///
    /// Decided by: the claim's meaning and the reasons `approach` and `instance_root` give.
    #[test]
    fn a_page_that_cannot_be_asked_is_not_asked_and_says_why() {
        let lan = Side {
            network: Network {
                name: "lan".to_owned(),
                provider: true,
                address: Address::Static {
                    address: "192.168.10.1".parse().expect("an address"),
                    prefix: 24,
                },
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "lan".to_owned(),
            stand: Stand::Client,
            named: None,
            another: None,
        };
        let mut prober = standing(vec![lan]);
        prober.targets.insert(
            "lan".to_owned(),
            "192.168.10.1".parse().expect("an address"),
        );
        let asked =
            |url: &str, network: &str| prober.browsed((network, "lan"), url, (200, 5, None), true);
        let unasked = |why: &str| Answer::Failed(format!("not asked: {why}"));
        assert_eq!(
            asked("ftp://wiki.lan/", "lan"),
            unasked("\"ftp://wiki.lan/\" is no page")
        );
        assert_eq!(
            asked("http://wiki.lan/", "dmz"),
            unasked("no wire is on dmz")
        );
        assert_eq!(
            asked("https://wiki.lan/", "lan"),
            unasked(
                "the prober has no root to trust a page over TLS by: the test was handed no \
                 root of the instance's CA: `atomos test` hands the one in the configuration's \
                 keys directory, and an image's with `--keys` (Q-198)"
            )
        );
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A page claim holds where the page is answered with its status and holds its text, and,
    /// where the claim says it is not to be, where it is answered otherwise; a failure says
    /// what came instead.
    ///
    /// The cases: (should, status met, text held), with and without a text to hold, and curl's
    /// output without a status.
    ///
    /// Decided by: the claim's meaning, and curl's `--write-out '\\n%{http_code}'` (curl(1))
    /// putting the status on a line of its own after the page.
    #[test]
    fn a_page_holds_where_its_status_and_its_text_are_what_the_claim_says() {
        let asked = "http://wiki.lan/ at 192.168.10.1 from lan";
        let failed = |why: &str| Answer::Failed(format!("{asked} is answered with {why}"));
        let page = "<p>the operator's wiki</p>\n200";
        let missing = "<p>not found</p>\n404";
        for (printed, (status, contains), should, answer) in [
            (page, (200, Some("wiki")), true, Answer::Ok),
            (page, (200, None), true, Answer::Ok),
            (missing, (200, None), false, Answer::Ok),
            (page, (200, Some("blog")), false, Answer::Ok),
            (
                page,
                (200, Some("blog")),
                true,
                failed("200, and not, holding \"blog\""),
            ),
            (missing, (200, Some("wiki")), true, failed("404, not 200")),
            (
                page,
                (200, Some("wiki")),
                false,
                failed("200, holding \"wiki\""),
            ),
            (page, (200, None), false, failed("200")),
        ] {
            assert_eq!(
                paged(asked, printed, (status, contains), should),
                answer,
                "{printed}"
            );
        }
        assert_eq!(
            paged(asked, "curl printed no status", (200, None), true),
            Answer::Failed(format!("{asked}: curl said no status"))
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A page curl could not ask for fails the claim with curl's own reason.
    ///
    /// The cases: curl said why, curl said nothing.
    ///
    /// Decided by: curl's `--show-error` line, which begins `curl:` (curl(1)).
    #[test]
    fn a_page_curl_could_not_ask_for_fails_with_curl_s_reason() {
        let asked = "http://wiki.lan/ at 192.168.10.1 from lan";
        assert_eq!(
            unanswered(
                asked,
                "\ncurl: (7) Failed to connect to wiki.lan port 80 after 0 ms: Could not \
                 connect to server\n"
            ),
            Answer::Failed(format!(
                "{asked} is not answered: curl: (7) Failed to connect to wiki.lan port 80 \
                 after 0 ms: Could not connect to server"
            ))
        );
        assert_eq!(
            unanswered(asked, ""),
            Answer::Failed(format!("{asked} is not answered: curl failed"))
        );
    }
}
