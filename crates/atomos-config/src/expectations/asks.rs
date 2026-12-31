// SPDX-License-Identifier: Apache-2.0

//! The project's tests a machine asks of the others (round 15), `machine`
//! naming it: each a claim of the machine that asks, `tests:<name>`, said of
//! the project file's lines -- asked on it by its daemon, as any client of
//! the network asks, by the name its resolver answers.
//!
//! What every image has is enough: OpenSSL's client, which connects to a
//! port and, over TLS, checks the chain against the bundle every client
//! reads, the C library's `getent`, and the test daemon, which asks a page
//! by atomos's one client (`ask-https`). Each takes what it asks as
//! arguments, never as a line read again, and whether it is turned round
//! last: a port that answers, a certificate trusted, a page answered so, a
//! name answered -- or, turned round, a port that is reached by its name and
//! not answered, a certificate served and not trusted, a page answered
//! otherwise, a name not answered so.

use atomos_yaml::Spanned;

use super::{Breaker, Check, Expectation, Level, Origin, Outcome, Why};
use crate::error::Location;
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

/// The certificate `$0` serves at `$1`, given `$2` seconds: served, and
/// trusted for that name by the bundle `$4`, by its subject alternative
/// names alone -- or, `$3` 1, served and not. Where `$5` is not empty, a
/// trusted certificate is held to that horizon too: valid that many
/// seconds at least from now, as the test daemon `$6` reads its end
/// (`horizon`).
///
/// Trusted is a handshake OpenSSL's client says it established, the line
/// `-brief` writes on every handshake it completes: held to the bundle and
/// the name, it completes none with a certificate they refuse -- whatever
/// the server does after it, as an NTS key exchange closes at once on a
/// client that asks it nothing it reads (RFC 8915 section 4), a race the
/// client reports by its exit status, which so says nothing either way.
/// Served and not trusted is a verify error it says. A server that closes
/// before any handshake serves no certificate, and fails either: its client
/// says it connected all the same, and `Verify return code: 0 (ok)` of the
/// nothing it verified. Read by whole lines, a refusal first: a certificate
/// that fails to verify is printed where it fails, and its subject may say
/// anything. The prober judges its own `tls` so, and reads the names below
/// from the same handshake's trace as well.
///
/// By its subject alternative names alone: OpenSSL's `-verify_hostname`
/// consults the subject's Common Name exactly where the certificate carries
/// no DNS name among its alternative names (`X509_check_host(3)`; no option
/// of the client turns it off), never where it carries one, and RFC 9525
/// forbids a client the Common Name (section 2 and Appendix A). So the
/// certificate the same handshake verified is read too: `-trace` writes
/// each certificate the server shows, the leaf first, with its PEM, on the
/// client's standard output, which `-brief` leaves to it, apart from the
/// verdict on its standard error; OpenSSL's `x509` reads the first PEM and
/// prints its alternative names -- a line naming the extension, then each
/// name as `<kind>:<value>`, `DNS:` a DNS name's, the first on a line of its
/// own after four spaces, each other after `, ` -- and the rest is read to
/// its end, so that the client is never stopped by a pipe nobody reads. A
/// name verified where the leaf carries a DNS name was verified by its
/// alternative names; one where it carries none, by its Common Name, and is
/// not trusted. Where `x509` reads no certificate at all -- as where an
/// OpenSSL built without its trace ignores `-trace` -- what names the
/// certificate carries is not known, and the claim fails either way, as the
/// prober's does. A certificate only a trusted authority could issue, and a
/// public one issues a server none but DNS names and addresses, would
/// mislead the reading: a name of another kind whose value says `, DNS:`,
/// or one whose value holds a line and a PEM of its own before the leaf's.
const CERTIFICATE: &str = concat!(
    "said=$( { names=$(echo | timeout \"$2\" openssl s_client -groups '",
    groups!(),
    "' -connect \"$0:$1\" \
-servername \"$0\" -verify_return_error -verify_hostname \"$0\" -CAfile \"$4\" -no-CApath \
-no-CAstore -brief -trace 2>&3 | { openssl x509 -noout -ext subjectAltName 2>/dev/null; \
ended=$?; cat >/dev/null; exit \"$ended\"; }) || exit 2
case $names in *\"
    DNS:\"*|*\", DNS:\"*) ;; *) exit 1 ;; esac; } 3>&1)
named=$?
nl='
'
case $nl$said$nl in
*\"${nl}verify error:\"*) test \"$3\" -eq 1; exit ;;
*\"${nl}CONNECTION ESTABLISHED${nl}\"*) ;;
*) exit 1 ;;
esac
case $named in
0) test \"$3\" -eq 0 && \
{ test -z \"$5\" || exec \"$6\" horizon \"$0\" \"$1\" \"$0\" \"$4\" \"$5\"; } ;;
1) test \"$3\" -eq 1 ;;
*) exit 1 ;;
esac"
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
/// under and its place, how much it proves, the command that asks it, and
/// how it is broken.
type Made = (&'static str, Location, Level, Vec<String>, Breaker);

/// The command that runs `script` with `arguments`, `$0` the first.
fn scripted(script: &str, arguments: Vec<String>) -> Vec<String> {
    let mut argv = vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()];
    argv.extend(arguments);
    argv
}

/// One test's claim, asked on this machine.
fn asked(config: &Config, test: &Test) -> Option<Expectation> {
    let (field, place, level, argv, breaker) = match test.kind()? {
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
        id: super::operators_test(&test.name.value),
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
        scripted(PORT, vec![host, number.to_string(), seconds, flag]),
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

/// A site's certificate, at its port or 443.
fn certificate(test: &Test, site: &Spanned<String>) -> Made {
    let (name, port) = crate::schema::address::site_or_written(&site.value, 443);
    let (seconds, flag) = given(test);
    (
        "tests.tls",
        at(site),
        Level::Four,
        scripted(
            CERTIFICATE,
            vec![
                name.clone(),
                port.to_string(),
                seconds,
                flag,
                BUNDLE.to_owned(),
                super::operator_tests::horizon(test)
                    .map_or_else(String::new, |seconds| seconds.to_string()),
                super::reading::TESTD.to_owned(),
            ],
        ),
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
        scripted(NAME, vec![name.value.clone(), address, seconds, flag]),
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
    use super::{CERTIFICATE, PORT, asked, page, whole_name};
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
        // OpenSSL's client in each script, every one of it told the one
        // list (decision 0066), and never left to its default.
        let told = format!("-groups '{}' ", atomos_cryptography::tls::GROUPS);
        for script in [PORT, CERTIFICATE] {
            assert_eq!(script.matches("openssl s_client").count(), 1, "{script}");
            assert_eq!(script.matches(&told).count(), 1, "{script}");
        }
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    ///
    /// The certificate whose names are read is the one the verdict's own
    /// handshake verified: one client in the script that judges a
    /// certificate, telling its trace (`-trace`), whose first PEM is the
    /// leaf, to OpenSSL's `x509`, read to its end.
    #[test]
    fn the_names_read_are_those_of_the_certificate_the_handshake_verified() {
        assert_eq!(CERTIFICATE.matches(" -trace ").count(), 1, "{CERTIFICATE}");
        assert_eq!(
            CERTIFICATE
                .matches("| { openssl x509 -noout -ext subjectAltName 2>/dev/null; ")
                .count(),
            1,
            "{CERTIFICATE}"
        );
        // A certificate's own client tells one read with no DNS name from
        // none read at all, which holds neither way.
        assert!(
            CERTIFICATE
                .contains("2>/dev/null; ended=$?; cat >/dev/null; exit \"$ended\"; }) || exit 2\n")
        );
        assert!(CERTIFICATE.contains("-brief -trace 2>&3 |"));
    }

    /// An `openssl` that says what it is given and ends as it is told,
    /// first on the PATH of the directory it is written in: its client
    /// `$OUT` on its standard output and `$ERR` on its standard error,
    /// ending `$ENDS`, and its `x509` the names `$NAMES`, ending `$READ` --
    /// 1 where it read no certificate -- the scripts'
    /// verdicts alone are under test (the oracles in atomos-modules'
    /// trust.rs ask real servers). The directory, and the PATH.
    fn told_openssl() -> (tempfile::TempDir, String) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-certificate-script-")
            .tempdir()
            .expect("a directory of the test's own");
        atomos_testkit::executable::write(
            temporary.path().join("openssl"),
            "#!/bin/sh\ncase $1 in\nx509) printf '%s' \"$NAMES\"; exit \"$READ\" ;;\n\
             *) printf '%s' \"$OUT\"; printf '%s' \"$ERR\" >&2; exit \"$ENDS\" ;;\nesac\n",
            0o755,
        );
        let path = format!(
            "{}:{}",
            temporary.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        (temporary, path)
    }

    /// What OpenSSL's `x509` prints of alternative names that hold the
    /// host's DNS name.
    const NAMED: &str = "X509v3 Subject Alternative Name: \n    DNS:db.example\n";

    /// What OpenSSL's client says, on its standard output and its standard
    /// error, and how it ends.
    type Said<'a> = (&'a str, &'a str, u8);

    /// Whether `script` holds, run with `arguments` by [`told_openssl`]'s
    /// PATH, its client saying `said`, its `x509` saying `names` and ending
    /// `read`.
    fn script_holds(
        (script, arguments): (&str, &[&str]),
        path: &str,
        (printed, complained, ends): Said<'_>,
        (names, read): (&str, u8),
    ) -> bool {
        atomos_testkit::run::command("sh")
            .args(["-c", script])
            .args(arguments)
            .env("PATH", path)
            .env("OUT", printed)
            .env("ERR", complained)
            .env("ENDS", ends.to_string())
            .env("NAMES", names)
            .env("READ", read.to_string())
            .status()
            .expect("sh runs")
            .success()
    }

    #[test]
    fn the_certificate_script_reads_whole_lines_and_lets_a_refusal_decide() {
        let (_temporary, path) = told_openssl();
        // Whether the script holds, asked for a trusted certificate (`0`) or
        // turned round (`1`), for what the client said on its standard error
        // and how it ended, of a certificate that carries the host's DNS
        // name.
        let holds = |said: &str, ends: u8, turned: u8| {
            let turned = turned.to_string();
            let arguments = ["db.example", "4460", "5", &turned, "/roots.crt"];
            script_holds(
                (CERTIFICATE, &arguments),
                &path,
                ("", said, ends),
                (NAMED, 0),
            )
        };
        let established = "Connecting to 10.88.0.1\nCONNECTION ESTABLISHED\n\
                           Verification: OK\n40E7:error:unexpected eof while reading\n";
        assert!(
            holds(established, 1, 0),
            "a handshake through, a close race lost"
        );
        assert!(!holds(established, 1, 1));
        // The subject of a certificate that does not verify, printed where it
        // fails, saying the words OpenSSL writes once a handshake is through.
        let forged = "Connecting to 10.88.0.1\ndepth=0 CN=CONNECTION ESTABLISHED\n\
                      verify error:num=20:unable to get local issuer certificate\n";
        assert!(!holds(forged, 1, 0), "a forged subject is no handshake");
        assert!(holds(forged, 1, 1));
        let forged_alone = "depth=0 CN = x\nCONNECTION ESTABLISHED by its name\n";
        assert!(!holds(forged_alone, 1, 0), "not the line OpenSSL writes");
        let closed = "Connecting to 10.88.0.1\n40E7:error:unexpected eof while reading\n";
        assert!(
            !holds(closed, 1, 0) && !holds(closed, 1, 1),
            "no certificate either way"
        );
        // `-brief` writes the line on every handshake it completes: a client
        // that ends well without it completed none.
        assert!(
            !holds("", 0, 0) && !holds("", 0, 1),
            "an exit status is no handshake"
        );
        // The verdict is its standard error's alone: its trace, on its
        // standard output, says nothing of it.
        let traced = |out: &str, turned: &str| {
            let arguments = ["db.example", "4460", "5", turned, "/roots.crt"];
            script_holds((CERTIFICATE, &arguments), &path, (out, "", 0), (NAMED, 0))
        };
        assert!(
            !traced("CONNECTION ESTABLISHED\n", "0") && !traced("CONNECTION ESTABLISHED\n", "1")
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: decision-table. Oracle: specification.
    ///
    /// What the certificate's alternative names hold -- the host's DNS name first or after another
    /// kind, names of other kinds alone, a name whose value says `DNS:`, none -- for a certificate
    /// trusted and turned round: trusted by the subject alternative names alone, never by the
    /// Common Name (RFC 9525 section 2 and Appendix A). The specification: what OpenSSL's
    /// `x509` prints of the extension, and `X509_check_host(3)`, which consults the Common Name
    /// exactly where no DNS name is.
    #[test]
    fn a_certificate_without_a_dns_name_is_never_trusted_by_its_common_name() {
        let (_temporary, path) = told_openssl();
        let established = "CONNECTION ESTABLISHED\nVerification: OK\n";
        // Whether the certificate's claim holds, and its turned round.
        let asked = |names: (&str, u8)| {
            let certificate = |turned: &str| {
                let arguments = ["db.example", "4460", "5", turned, "/roots.crt"];
                script_holds(
                    (CERTIFICATE, &arguments),
                    &path,
                    ("", established, 0),
                    names,
                )
            };
            [certificate("0"), certificate("1")]
        };
        assert_eq!(asked((NAMED, 0)), [true, false], "a DNS name");
        let after = "X509v3 Subject Alternative Name: \n    IP Address:10.88.0.1, DNS:db.example\n";
        assert_eq!(asked((after, 0)), [true, false], "after another");
        let others = "X509v3 Subject Alternative Name: \n    IP Address:10.88.0.1, \
                      URI:https://db.example/\n";
        assert_eq!(asked((others, 0)), [false, true], "other kinds");
        let inside = "X509v3 Subject Alternative Name: \n    DirName:/CN=a DNS:db.example\n";
        assert_eq!(asked((inside, 0)), [false, true], "inside a value");
        assert_eq!(asked(("", 0)), [false, true], "no names");
        // No certificate read at all -- an OpenSSL that traces nothing:
        // what it names is not known, and nothing holds either way.
        assert_eq!(asked(("", 1)), [false, false], "none read");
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
                panic!("{site} is asked by no script");
            };
            assert_eq!(
                argv.get(3..5),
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
                argv: [
                    crate::expectations::reading::TESTD,
                    "ask-https",
                    "2001:db8::1",
                    "8443",
                    "/health?full",
                    "10",
                    "204",
                    "all well",
                    "1",
                ]
                .map(str::to_owned)
                .to_vec()
            })
        );
    }

    #[test]
    fn a_machine_is_asked_by_its_name_alone_where_the_instance_has_no_domain() {
        let config = crate::recommended::alone("desk.atomos.yaml", "desk", "").expect("a machine");
        assert_eq!(whole_name(&config, "gw"), "gw");
    }

    /// Verifies: REQ-ARG-17. Technique: equivalence class -- a certificate
    /// trusted, its horizon asked of the daemon by the script's own
    /// positional words. Oracle: specification (the words the script
    /// writes; atomos-testd's own tests read the golden by its tree).
    #[test]
    fn the_certificate_s_horizon_is_asked_as_held_for_the_daemon_s_tree() {
        use crate::expectations::reading::TESTD;
        use crate::expectations::reading::tests::{daemon_words_in, held_by_the_daemon};
        let script = CERTIFICATE.replace("\"$6\"", TESTD);
        let given = [
            ("\"$0\"", "db.example"),
            ("\"$1\"", "4460"),
            ("\"$4\"", super::BUNDLE),
            ("\"$5\"", "2592000"),
        ];
        held_by_the_daemon("certificate", &daemon_words_in(&script, &given));
    }
}
