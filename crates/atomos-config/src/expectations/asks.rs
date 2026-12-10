// SPDX-License-Identifier: Apache-2.0

//! The project's tests a machine asks of the others (round 15), `machine`
//! naming it: each a claim of the machine that asks, `tests:<name>`, said of
//! the project file's lines -- asked on it by its daemon, as any client of
//! the network asks, by the name its resolver answers.
//!
//! What every image has is enough: OpenSSL's client, which connects to a
//! port and, over TLS, checks the chain against the bundle every client
//! reads, and the C library's `getent`. Each script takes what it asks as
//! arguments, never as a line read again, and whether it is turned round
//! last: a port that answers, a certificate trusted, a page answered so, a
//! name answered -- or, turned round, a port that is reached by its name and
//! not answered, a certificate served and not trusted, a page answered
//! otherwise, a name not answered so.

use super::{Breaker, Check, Expectation, Level, Origin, Why};
use crate::schema::firewall::parse_port;
use crate::schema::tests::{Kind, Test};
use crate::schema::{Config, Spanned};

/// Where a client finds the authorities it trusts: the bundle
/// `update-ca-certificates` makes.
const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// A port of `$0`, `$1`, given `$2` seconds: answered at all, which OpenSSL's
/// client says as soon as it is connected, before it says anything of TLS --
/// or, `$3` 1, not answered, by a name that is.
const PORT: &str = "getent ahostsv4 \"$0\" >/dev/null || exit 1
echo | timeout \"$2\" openssl s_client -connect \"$0:$1\" 2>&1 | grep -q '^CONNECTED('
held=$(( $? == 0 ))
test \"$held\" -ne \"$3\"";

/// The certificate `$0` serves at `$1`, given `$2` seconds: served, and
/// trusted for that name by the bundle `$4` -- or, `$3` 1, served and not.
///
/// Trusted is a handshake OpenSSL's client says it established, `-brief`, or
/// its exit status 0: held to the bundle and the name, it completes none
/// with a certificate they refuse -- whatever the server does after it, as
/// chrony's key exchange closes at once on a client that offers no `ntske/1`,
/// a race the client reports by its exit status. Served and not trusted is a
/// verify error it says. A server that closes before any handshake serves
/// no certificate, and fails either: its client says it connected all the
/// same, and `Verify return code: 0 (ok)` of the nothing it verified. The
/// prober judges its own `tls` so.
const CERTIFICATE: &str = "said=$(echo | timeout \"$2\" openssl s_client -connect \"$0:$1\" \
-servername \"$0\" -verify_return_error -verify_hostname \"$0\" -CAfile \"$4\" -brief 2>&1)
case $?:$said in
0:*|*'CONNECTION ESTABLISHED'*) test \"$3\" -eq 0 ;;
*'verify error:'*) test \"$3\" -eq 1 ;;
*) exit 1 ;;
esac";

/// The page `$2` of `$0` at `$1`, given `$3` seconds, over TLS with the
/// certificate trusted where OpenSSL looks by default: answered at all, and
/// so -- with the status `$4`, and holding `$5` -- or, `$6` 1, otherwise.
/// Debian's OpenSSL looks in the bundle `update-ca-certificates` makes,
/// which its default file is a link to, and in the directory beside it --
/// which `SSL_CERT_DIR` names instead where it is set: in a test image, with
/// the authority of the world that stands for the page beside it (M1.7).
const PAGE: &str =
    "said=$(printf 'GET %s HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n' \
\"$2\" \"$0\" | timeout \"$3\" openssl s_client -quiet -connect \"$0:$1\" -servername \"$0\" \
-verify_return_error -verify_hostname \"$0\" 2>/dev/null)
line=$(printf '%s\\n' \"$said\" | head -n 1 | tr -d '\\r')
case $line in 'HTTP/1.'[01]' '*) ;; *) exit 1 ;; esac
held=1
case $line in 'HTTP/1.'[01]\" $4 \"*|'HTTP/1.'[01]\" $4\") ;; *) held=0 ;; esac
case $said in *\"$5\"*) ;; *) held=0 ;; esac
test \"$held\" -ne \"$6\"";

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

pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    config
        .asks
        .iter()
        .filter_map(|test| asked(config, test))
        .collect()
}

/// A claim as a kind asked from a machine makes it: the field it is written
/// under and its line, how much it proves, the script and its arguments,
/// and how it is broken.
type Made = (
    &'static str,
    u64,
    Level,
    (&'static str, Vec<String>),
    Breaker,
);

/// One test's claim, asked on this machine.
fn asked(config: &Config, test: &Test) -> Option<Expectation> {
    let (field, line, level, (script, arguments), breaker) = match test.kind()? {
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
        | Kind::Postgres(..)
        | Kind::Route(..)
        | Kind::Ping(_)
        | Kind::Ntp(_)
        | Kind::Dhcp(_)
        | Kind::Exposed(_)
        | Kind::Encrypted(_)
        | Kind::Audit(_)
        | Kind::Latency(..) => return None,
    };
    let mut argv = vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()];
    argv.extend(arguments);
    let origin = Origin::in_the_project(field, Some(line));
    Some(Expectation {
        id: format!("tests:{}", test.name.value),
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
        written.defined.line(),
        Level::Three,
        (PORT, vec![host, number.to_string(), seconds, flag]),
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
    let (name, port) = site.value.rsplit_once(':').unwrap_or((&site.value, "443"));
    let (seconds, flag) = given(test);
    (
        "tests.tls",
        site.defined.line(),
        Level::Four,
        (
            CERTIFICATE,
            vec![
                name.to_owned(),
                port.to_owned(),
                seconds,
                flag,
                BUNDLE.to_owned(),
            ],
        ),
        pointed_unless_turned(
            name,
            test.negated(),
            "a certificate that is to be trusted by no root, which nothing here can make the \
             machine serve without serving it itself",
        ),
    )
}

/// A page over TLS.
fn browsed(test: &Test, url: &Spanned<String>, contains: Option<&Spanned<String>>) -> Option<Made> {
    let (host, port, path) = page(&url.value)?;
    let (seconds, flag) = given(test);
    Some((
        "tests.http",
        url.defined.line(),
        Level::Four,
        (
            PAGE,
            vec![
                host.to_owned(),
                port.to_owned(),
                path,
                seconds,
                test.status_or_default().to_string(),
                contains.map_or_else(String::new, |text| text.value.clone()),
                flag,
            ],
        ),
        pointed_unless_turned(
            host,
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
        super::dropped_on_the_way_out("udp dport 53")
    };
    let (seconds, flag) = given(test);
    (
        "tests.resolves",
        name.defined.line(),
        Level::Four,
        (NAME, vec![name.value.clone(), address, seconds, flag]),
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
pub(super) fn page(url: &str) -> Option<(&str, &str, String)> {
    let rest = url.strip_prefix("https://")?;
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, asked) = rest.split_at(split);
    let (host, port) = authority.rsplit_once(':').unwrap_or((authority, "443"));
    let asked = &asked[..asked.find('#').unwrap_or(asked.len())];
    let path = if asked.starts_with('/') {
        asked.to_owned()
    } else {
        format!("/{asked}")
    };
    Some((host, port, path))
}

/// How a claim that asks `host` by its name is broken: the name pointed,
/// for a moment, where nothing answers -- and, turned round, not at all, for
/// `why`.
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
/// file the C library reads before it asks a resolver.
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
    }
}

#[cfg(test)]
mod tests {
    use super::{asked, whole_name};
    use crate::schema::Config;
    use crate::schema::tests::Test;

    #[test]
    fn what_no_client_asks_is_no_claim_of_the_machine_that_asks() {
        // Read as written, before the project refuses a file asked from a
        // machine: only a port, a certificate, a page or a name is asked.
        let config: Config = serde_saphyr::from_str("name: desk\n").expect("a configuration");
        let test: Test = serde_saphyr::from_str("name: t\nfile: /etc/hostname\nmachine: desk\n")
            .expect("a test");
        assert!(asked(&config, &test).is_none());
    }

    #[test]
    fn a_machine_is_asked_by_its_name_alone_where_the_instance_has_no_domain() {
        let config: Config = serde_saphyr::from_str("name: desk\n").expect("a configuration");
        assert_eq!(whole_name(&config, "gw"), "gw");
    }
}
