// SPDX-License-Identifier: Apache-2.0

//! The project's tests a machine asks of the others (round 15), `machine`
//! naming it: each a claim of the machine that asks, `tests:<name>`, said of
//! the project file's lines -- asked on it by its daemon, as any client of
//! the network asks, by the name its resolver answers.
//!
//! What every image has is enough: OpenSSL's client, which connects to a
//! port, the C library's `getent`, and the test daemon, which asks a page
//! by atomos's one client (`ask-https`) and a certificate by OpenSSL's
//! client, judged as the prober judges its own `tls` (`ask-certificate`),
//! its chain checked against the bundle every client reads. Each takes what it asks as
//! arguments, never as a line read again, and whether it is turned round
//! last: a port that answers, a certificate trusted, a page answered so, a
//! name answered -- or, turned round, a port that is reached by its name and
//! not answered, a certificate served and not trusted, a page answered
//! otherwise, a name not answered so.

use atomos_uri::Authority;
use atomos_yaml::Spanned;

use super::{Argv, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Why};
use crate::error::Location;
use crate::schema::address::Read;
use crate::schema::firewall::parse_port;
use crate::schema::operator_tests::{Kind, Test};
use crate::schema::{Config, at};

/// Where a client finds the authorities it trusts: the bundle of the
/// machine's roots, which Debian's `ca-certificates` makes and the trust
/// module writes again with the instance's root.
const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// The groups OpenSSL's client offers in every script, as every TLS client
/// of atomos's offers a server it does not know to be atomos's, never its
/// default (decision 0066 as amended by D-20261227-1555-8): the highest
/// level listed, the middle level's share sent, nothing classical -- which
/// a server of atomos's, asking the highest alone, asks again for. A
/// literal, for the scripts are; held to `atomos_cryptography::tls::GROUPS`,
/// the one list, by a test.
macro_rules! groups {
    () => {
        "SecP384r1MLKEM1024:*X25519MLKEM768"
    };
}

/// A port of `$0`, `$1`, given `$2` seconds: answered at all, which OpenSSL's
/// client says as soon as it is connected, before it says anything of TLS --
/// or, `$3` 1, not answered, by a name that is.
const PORT: &str = concat!(
    "getent ahostsv4 \"$0\" >/dev/null || exit 1
echo | timeout \"$2\" openssl s_client -groups '",
    groups!(),
    "' -connect \"$0:$1\" 2>&1 | grep -q '^CONNECTED('
held=$(( $? == 0 ))
test \"$held\" -ne \"$3\""
);

/// The name `$0`, given `$2` seconds: answered -- with `$1`, where it is
/// not empty, among its addresses -- or, `$3` 1, not so.
const NAME: &str = "said=$(timeout \"$2\" getent ahostsv4 \"$0\")
if [ -n \"$1\" ]; then
  printf '%s\\n' \"$said\" | awk -v a=\"$1\" '$1 == a { found = 1 } END { exit !found }'
else
  test -n \"$said\"
fi
held=$(( $? == 0 ))
test \"$held\" -ne \"$3\"";

/// Where a name a machine is not to be answered with is pointed while the
/// claim is broken, when the test names no address: one of TEST-NET-1's.
const ELSEWHERE: &str = "192.0.2.53";

/// One claim per test the project has this machine ask of another, each as
/// the kind it asks for makes it.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    config
        .asks
        .iter()
        .filter_map(|test| asked(config, test))
        .collect()
}

/// A claim as a kind asked from a machine makes it: the field it is written
/// under and its place, how much it proves, the claim's id and the command
/// that asks it, and how it is broken.
type Made = (&'static str, Location, Level, (String, Argv), Breaker);

/// The claim of `test` that runs `script` with `arguments`, `$0` the first:
/// the `tests:{}` family's, whose script stood at the owner's word.
fn scripted(test: &Test, script: &str, arguments: Vec<String>) -> (String, Argv) {
    let mut words = vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()];
    words.extend(arguments);
    Scripted::TestsAsked.claim(&test.name.value, words)
}

/// The claim of `test` that asks by the test daemon's `words`, no script.
fn asked_by(test: &Test, words: Vec<String>) -> (String, Argv) {
    (super::operators_test(&test.name.value), Argv::new(words))
}

/// One test's claim, asked on this machine.
fn asked(config: &Config, test: &Test) -> Option<Expectation> {
    let (field, place, level, (id, argv), breaker) = match test.kind()? {
        Kind::Port(written) => port(config, test, written)?,
        Kind::Tls(site) => certificate(test, site),
        Kind::Http(url, contains) => browsed(test, url, contains)?,
        Kind::Resolves(name) => named(test, name),
        Kind::Command(_)
        | Kind::File(..)
        | Kind::Directory(_)
        | Kind::Mount(_)
        | Kind::Unit(_)
        | Kind::Process(_)
        | Kind::Sysctl(..)
        | Kind::Kernel(_)
        | Kind::User(_)
        | Kind::Group(_)
        | Kind::Package(..)
        | Kind::Link(..)
        | Kind::Listening(_)
        | Kind::Memory(_)
        | Kind::Disk(..)
        | Kind::Route(..)
        | Kind::Ping(_)
        | Kind::Ntp(_)
        | Kind::Dhcp(_)
        | Kind::Reachable(_)
        | Kind::Encrypted(_)
        | Kind::Audit(_)
        | Kind::Latency(..)
        | Kind::Journal(_) => return None,
    };
    let origin = Origin::in_the_project(field, Some(place));
    Some(Expectation {
        id,
        level,
        origin,
        check: Check::CommandSucceeds { argv },
        breaker,
    })
}

/// How long it is given, and whether it is turned round, as the scripts
/// take them: `1` turned, `0` not.
fn given(test: &Test) -> (String, String) {
    (
        test.timeout_seconds().to_string(),
        u8::from(test.negated()).to_string(),
    )
}

/// A port of the machine `on` names, at its whole name.
fn port(config: &Config, test: &Test, written: &Spanned<String>) -> Option<Made> {
    let number = parse_port(&written.value)?.number;
    let host = whole_name(config, &test.on.as_ref()?.value);
    let (seconds, flag) = given(test);
    Some((
        "tests.port",
        at(written),
        Level::Three,
        scripted(test, PORT, vec![host, number.to_string(), seconds, flag]),
        if test.negated() {
            Breaker::Unbreakable(
                Why::TurnedRound,
                "a port that is to be closed to this machine, which nothing here can open \
                 without serving it itself",
            )
        } else {
            super::dropped_on_the_way_out(&format!("tcp dport {number}"))
        },
    ))
}

/// A site's certificate, at its port or 443, asked by the test daemon
/// (`ask-certificate`) as the prober judges its own `tls`: served, and
/// trusted for the site's name by the bundle every client reads, by its
/// subject alternative names alone (RFC 9525 section 2) -- and, where the
/// test gives a horizon, valid that long from now at least -- or, turned
/// round, served and not trusted.
fn certificate(test: &Test, site: &Read<Authority>) -> Made {
    let (name, port) = crate::schema::address::read_site_or_written(site, 443);
    let (seconds, _) = given(test);
    let mut argv = vec![
        super::reading::TESTD.to_owned(),
        "ask-certificate".to_owned(),
    ];
    if let Some(horizon) = super::operator_tests::horizon(test) {
        argv.extend(["--valid-for".to_owned(), horizon.to_string()]);
    }
    if test.negated() {
        argv.push("--untrusted".to_owned());
    }
    argv.extend([name.clone(), port.to_string(), seconds, BUNDLE.to_owned()]);
    (
        "tests.tls",
        at(site),
        Level::Four,
        asked_by(test, argv),
        pointed_unless_turned(
            &name,
            test.negated(),
            "a certificate that is to be trusted by no root, which nothing here can make the \
             machine serve without serving it itself",
        ),
    )
}

/// A page over TLS, asked by the test daemon as atomos's one client asks
/// it (`ask-https`): its certificate trusted by the machine's store -- in a
/// test image, with the authority of the world that stands for the page
/// beside it (M1.7) -- answered at all, and so -- with the status, and
/// holding the text -- or, turned round, otherwise.
fn browsed(
    test: &Test,
    url: &Spanned<crate::schema::address::Url>,
    contains: Option<&Spanned<String>>,
) -> Option<Made> {
    let (host, port, path) = page(&url.value)?;
    let (seconds, flag) = given(test);
    Some((
        "tests.http",
        at(url),
        Level::Four,
        asked_by(
            test,
            vec![
                super::reading::TESTD.to_owned(),
                "ask-https".to_owned(),
                host.clone(),
                port.to_string(),
                path,
                seconds,
                test.status_or_default().to_string(),
                contains.map_or_else(String::new, |text| text.value.clone()),
                flag,
            ],
        ),
        pointed_unless_turned(
            &host,
            test.negated(),
            "a page that is to be answered otherwise, which nothing here can make the machine \
             answer so without serving it itself",
        ),
    ))
}

/// A name, at an address where the test says one.
fn named(test: &Test, name: &Spanned<String>) -> Made {
    let address = test
        .address
        .as_ref()
        .map_or_else(String::new, |address| address.value.clone());
    let breaker = if test.negated() {
        pointed(
            &name.value,
            if address.is_empty() {
                ELSEWHERE
            } else {
                &address
            },
        )
    } else {
        super::dropped_on_the_way_out(&format!("udp dport {}", atomos_dns::PORT))
    };
    let (seconds, flag) = given(test);
    (
        "tests.resolves",
        at(name),
        Level::Four,
        scripted(test, NAME, vec![name.value.clone(), address, seconds, flag]),
        breaker,
    )
}

/// A machine's name as its network's provider answers it: whole, under the
/// instance's domain, where the project has one.
fn whole_name(config: &Config, machine: &str) -> String {
    config.domain.as_ref().map_or_else(
        || machine.to_owned(),
        |domain| format!("{machine}.{}", domain.value),
    )
}

/// The host, the port and the path a page over TLS is asked at.
pub(super) fn page(url: &atomos_uri::Written) -> Option<(String, u16, String)> {
    let page = crate::schema::address::Page::of(url.reference()?).filter(|page| page.secure)?;
    Some((page.site.name(), page.site.port, page.target))
}

/// How a claim that asks `host` by its name is broken: the name pointed,
/// for a moment, where nothing answers -- and, turned round, not at all, for
/// `why`. Its claim meets another answer, as [`pointed`]'s does.
fn pointed_unless_turned(host: &str, turned: bool, why: &'static str) -> Breaker {
    if turned {
        Breaker::Unbreakable(Why::TurnedRound, why)
    } else {
        pointed(host, NOWHERE)
    }
}

/// Where a name is pointed while a claim that asks it is broken: TEST-NET-1's,
/// which nothing answers.
const NOWHERE: &str = "192.0.2.1";

/// A breaker that points `host` at `address` for a moment, in the hosts
/// file the C library reads before it asks a resolver. Its claim, a script
/// that gives up on what it asks within its own time, meets another
/// answer: the script ends failing.
fn pointed(host: &str, address: &str) -> Breaker {
    Breaker::Commands {
        // First, as the first line of a name is the one that answers it --
        // whether the hosts file had it or not.
        breaks: format!(
            "{{ echo '{address} {host}'; cat /etc/hosts; }} > /run/atomos-hosts && \
             cat /run/atomos-hosts > /etc/hosts && rm /run/atomos-hosts"
        ),
        // Written in place rather than renamed over: the file stays the one
        // it is.
        mends: format!(
            "grep -vx '{address} {host}' /etc/hosts > /run/atomos-hosts; \
             cat /run/atomos-hosts > /etc/hosts && rm /run/atomos-hosts"
        ),
        outcome: Outcome::Otherwise,
    }
}

#[cfg(test)]
mod tests {
    use super::{PORT, asked, page, whole_name};
    use crate::schema::operator_tests::Test;

    /// Requirement: a page a test asks is its URL's host, port and target,
    /// an IPv6 literal read as one host. Technique: partition, a name and
    /// a literal, a port and none, and what is no `https` URL. Oracle: RFC
    /// 3986 section 3.2.2, RFC 9112 section 3.2.1.
    #[test]
    fn a_page_is_its_host_its_port_and_its_target() {
        let at = |host: &str, port, target: &str| Some((host.to_owned(), port, target.to_owned()));
        for (url, asked) in [
            (
                "https://Web.example:8443/a?b",
                at("web.example", 8443, "/a?b"),
            ),
            (
                "https://[2001:db8::1]/health",
                at("2001:db8::1", 443, "/health"),
            ),
            ("https://[2001:db8::1]:8443", at("2001:db8::1", 8443, "/")),
            ("https://2001:db8::1/health", None),
            ("http://web.example/", None),
        ] {
            assert_eq!(page(&atomos_uri::Written::read(url)), asked, "{url}");
        }
    }

    #[test]
    fn every_script_offers_the_groups_every_client_of_atomos_s_offers() {
        // OpenSSL's client in the one script, told the one list (decision
        // 0066), and never left to its default; the test daemon's
        // `ask-certificate` offers `GROUPS` itself, as the prober does.
        let told = format!("-groups '{}' ", atomos_cryptography::tls::GROUPS);
        assert_eq!(PORT.matches("openssl s_client").count(), 1, "{PORT}");
        assert_eq!(PORT.matches(&told).count(), 1, "{PORT}");
    }

    #[test]
    fn what_no_client_asks_is_no_claim_of_the_machine_that_asks() {
        // Read as written, before the project refuses a file asked from a
        // machine: only a port, a certificate, a page or a name is asked.
        let config = crate::recommended::alone("desk.atomos.yaml", "desk", "").expect("a machine");
        let test: Test =
            atomos_yaml::read("name: t\nfile: /etc/hostname\nby: desk\n").expect("a test");
        assert!(asked(&config, &test).is_none());
    }

    /// Requirement: a certificate is asked at the site's host and port, an
    /// IPv6 literal read as one host, never split at its colons.
    /// Technique: partition, a literal with a port and without. Oracle:
    /// RFC 3986 section 3.2.2.
    #[test]
    fn a_certificate_is_asked_at_an_ipv6_literal_whole() {
        let config = crate::recommended::alone("desk.atomos.yaml", "desk", "").expect("a machine");
        for (site, host, port) in [
            ("'[2001:db8::1]:8443'", "2001:db8::1", "8443"),
            ("'[2001:db8::1]'", "2001:db8::1", "443"),
        ] {
            let test: Test =
                atomos_yaml::read(&format!("name: t\ntls: {site}\nby: desk\n")).expect("a test");
            let Some(crate::expectations::Expectation {
                check: crate::expectations::Check::CommandSucceeds { argv },
                ..
            }) = asked(&config, &test)
            else {
                panic!("{site} is asked by no command");
            };
            assert_eq!(
                argv.get(2..4),
                Some(&[host.to_owned(), port.to_owned()][..]),
                "{site}"
            );
        }
    }

    /// Requirement: a page a machine asks of another is asked by the test
    /// daemon's own client (`ask-https`) with the test's host, port and
    /// target, its seconds, status and text and whether it is turned, as
    /// words of their own -- no shell and no request written by hand.
    /// Technique: one test of every word, an IPv6 literal its host. Oracle:
    /// the daemon's usage, `ask-https: <host> <port> <target> <seconds>
    /// <status> <text> <turned>`.
    #[test]
    fn a_page_a_machine_asks_is_asked_by_the_test_daemon_s_own_client() {
        let config = crate::recommended::alone("desk.atomos.yaml", "desk", "").expect("a machine");
        let test: Test = atomos_yaml::read(
            "name: t\nhttp: 'https://[2001:db8::1]:8443/health?full'\nstatus: 204\ncontains: all \
             well\nholds: false\nby: desk\n",
        )
        .expect("a test");
        assert_eq!(
            asked(&config, &test).map(|expectation| expectation.check),
            Some(crate::expectations::Check::CommandSucceeds {
                argv: crate::expectations::Argv::new([
                    crate::expectations::reading::TESTD,
                    "ask-https",
                    "2001:db8::1",
                    "8443",
                    "/health?full",
                    "10",
                    "204",
                    "all well",
                    "1",
                ])
            })
        );
    }

    #[test]
    fn a_machine_is_asked_by_its_name_alone_where_the_instance_has_no_domain() {
        let config = crate::recommended::alone("desk.atomos.yaml", "desk", "").expect("a machine");
        assert_eq!(whole_name(&config, "gw"), "gw");
    }

    /// Verifies: REQ-ARG-17. Technique: equivalence class -- a certificate
    /// trusted and held to its horizon, and one turned round, each asked of
    /// the daemon by its words alone, no shell. Oracle: specification (the
    /// daemon's usage, `ask-certificate [--valid-for=SECONDS] [--untrusted]
    /// HOST PORT SECONDS ROOTS`; atomos-testd's own tests read the golden by
    /// its tree).
    #[test]
    fn a_certificate_a_machine_asks_is_asked_by_the_daemon_s_words_alone() {
        use crate::expectations::reading::TESTD;
        use crate::expectations::reading::tests::{daemon_words, held_by_the_daemon};
        let config = crate::recommended::alone("desk.atomos.yaml", "desk", "").expect("a machine");
        let starts: Vec<Vec<String>> = [
            "name: t\ntls: db.example:4460\nvalid_for: 30d\nby: desk\n",
            "name: t\ntls: db.example:4460\nholds: false\nby: desk\n",
        ]
        .into_iter()
        .map(|written| {
            let test: Test = atomos_yaml::read(written).expect("a test");
            let Some(crate::expectations::Expectation {
                check: crate::expectations::Check::CommandSucceeds { argv },
                ..
            }) = asked(&config, &test)
            else {
                panic!("{written} is asked by no command");
            };
            assert_eq!(argv.first().map(String::as_str), Some(TESTD), "{argv:?}");
            daemon_words(&argv[..])
        })
        .collect();
        held_by_the_daemon("certificate", &starts);
    }
}
