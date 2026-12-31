// SPDX-License-Identifier: Apache-2.0

//! The project's declared cryptographic exceptions (decision 0066 as
//! amended by D-20261227-1555-8 and D-20261227-2253-12, Q-412): one server
//! or one served name each, held until the project acknowledges it for its
//! name, said with its cost, and refused where it names anything wider
//! than one host.

mod common;

use atomos_config::schema::acknowledge::Lapse;
use atomos_cryptography::policy::{Allowance, DeclaredException, Named};
use atomos_cryptography::tls::Exceptions;
use atomos_vault::administrator::Day;

use common::projects::{held_by, of_a_project};

/// An exception for a foreign S3's server and one for a name the project
/// serves, as a project's file writes them.
const EXCEPTED: &str = "cryptographic_exceptions:\n  - server: s3.storage.example.net\n    protocol: \
                        tls\n    allows: classical_key_agreement\n  - served: time.example.org\n    \
                        allows: classical_key_agreement\n";

/// Verifies: each declared exception holds the project until it is
/// acknowledged for its name, and its finding says what it lets in and
/// what that costs in plain words; an acknowledgement of one answers that
/// one alone. Technique: state transition -- declared, one acknowledged,
/// both. Oracle: the decision's form, and the digest the refusal says.
#[test]
fn each_exception_is_held_until_acknowledged_for_its_name_and_says_its_cost() {
    let config = of_a_project(EXCEPTED).expect("accepted");
    let held = held_by(&config, "older-cryptography-excepted").expect("held");
    assert!(held.in_the_project);
    assert_eq!(
        held.warning.subject.as_deref(),
        Some("s3.storage.example.net")
    );
    assert!(
        held.warning.text.starts_with(
            "every machine of the project agrees a key agreed in a classical group alone with \
             the server s3.storage.example.net (cryptographic_exceptions, line 2): its key is agreed \
             without a post-quantum exchange: whoever records the connection today can read \
             everything sent over it once a quantum computer breaks the classical group"
        ),
        "{}",
        held.warning.text
    );
    let digest = held.warning.digest().expect("a held finding's");
    // Each acknowledged until a day within the year it may answer for
    // (Q-412).
    let today = Day::of(std::time::SystemTime::now());
    let until = today.days_later(atomos_config::warnings::EXCEPTION_REVIEWED_WITHIN);
    let acknowledged = |subject: &str, digest: &str| {
        format!(
            "acknowledge:\n  - warning: older-cryptography-excepted\n    subject: {subject}\n    \
             digest: {digest}\n    because: no post-quantum exchange can be had there yet\n    \
             expires: {until}\n"
        )
    };
    let config = of_a_project(&format!(
        "{EXCEPTED}{}",
        acknowledged("s3.storage.example.net", &digest)
    ))
    .expect("accepted");
    let served = held_by(&config, "older-cryptography-excepted").expect("the other one held");
    assert_eq!(served.warning.subject.as_deref(), Some("time.example.org"));
    assert!(
        served.warning.text.contains(
            "a key agreed in a classical group alone with a visitor of time.example.org \
             (cryptographic_exceptions, line 5)"
        ),
        "{}",
        served.warning.text
    );
    let both = format!(
        "{EXCEPTED}{}{}",
        acknowledged("s3.storage.example.net", &digest),
        acknowledged(
            "time.example.org",
            &served.warning.digest().expect("a digest")
        )
        .trim_start_matches("acknowledge:\n")
    );
    let config = of_a_project(&both).expect("accepted");
    assert!(held_by(&config, "older-cryptography-excepted").is_none());
    // What every machine's clients are handed: each name, what it allows.
    assert_eq!(
        atomos_config::schema::cryptography::declared(&config.cryptographic_exceptions),
        [
            DeclaredException {
                named: Named::Server("s3.storage.example.net".to_owned()),
                allows: Allowance::ClassicalKeyAgreement,
            },
            DeclaredException {
                named: Named::Site("time.example.org".to_owned()),
                allows: Allowance::ClassicalKeyAgreement,
            },
        ]
    );
    // TLS 1.2 for a server, Q-412's DynDNS provider, says its own cost.
    let config = of_a_project(
        "cryptographic_exceptions:\n  - server: https://dynupdate.no-ip.com\n    allows: tls_1_2\n",
    )
    .expect("accepted");
    let held = held_by(&config, "older-cryptography-excepted").expect("held");
    assert!(
        held.warning.text.contains(
            "TLS 1.2, its key agreed in a classical group with the server dynupdate.no-ip.com \
             (cryptographic_exceptions, line 2)"
        ) && held.warning.text.contains("TLS 1.2 shows the certificates"),
        "{}",
        held.warning.text
    );
    // A project that declares none raises nothing.
    let config = of_a_project("").expect("accepted");
    assert!(config.cryptographic_exceptions.is_empty());
    assert!(held_by(&config, "older-cryptography-excepted").is_none());
}

/// Verifies: an acknowledgement of an exception answers for a year at the
/// most (Q-412): without a last day, or with a later one, the exception
/// holds the build all the same, and says the latest day to write.
/// Technique: boundary -- no day, the year's last day and one after.
/// Oracle: Q-412's year, counted from today.
#[test]
fn an_exception_is_acknowledged_for_a_year_at_the_most() {
    let config = of_a_project(EXCEPTED).expect("accepted");
    let digest = held_by(&config, "older-cryptography-excepted")
        .expect("held")
        .warning
        .digest()
        .expect("a held finding's");
    let acknowledged = |expires: Option<Day>| {
        format!(
            "{EXCEPTED}acknowledge:\n  - warning: older-cryptography-excepted\n    subject: \
             s3.storage.example.net\n    digest: {digest}\n    because: no post-quantum exchange can be \
             had there yet\n{}",
            expires.map_or_else(String::new, |day| format!("    expires: {day}\n"))
        )
    };
    // What each project is held by, read on one day: read again where the
    // day turned while it was read.
    let today = || Day::of(std::time::SystemTime::now());
    let (until, held) = std::iter::repeat_with(|| {
        let day = today();
        let until = day.days_later(atomos_config::warnings::EXCEPTION_REVIEWED_WITHIN);
        let held: Vec<_> = [Some(until), None, Some(until.days_later(1))]
            .into_iter()
            .map(|expires| {
                let config = of_a_project(&acknowledged(expires)).expect("accepted");
                let held = held_by(&config, "older-cryptography-excepted").expect("held");
                (held.warning.subject.clone(), held.lapsed)
            })
            .collect();
        (day, until, held)
    })
    .find(|(day, _, _)| today() == *day)
    .map(|(_, until, held)| (until, held))
    .expect("a day that stayed while the projects were read");
    // Acknowledged to the year's last day, the other exception is what
    // holds; for no while, or for longer than a year, this one holds all
    // the same, and says the latest day to write.
    assert_eq!(
        held,
        [
            (Some("time.example.org".to_owned()), None),
            (
                Some("s3.storage.example.net".to_owned()),
                Some(Lapse::Unbounded { latest: until })
            ),
            (
                Some("s3.storage.example.net".to_owned()),
                Some(Lapse::TooLate {
                    on: until.days_later(1),
                    latest: until,
                })
            ),
        ]
    );
}

/// Verifies: an exception names one host, in lower case or by its IPv4
/// address, once a protocol -- never a wildcard, a network, both directions
/// at once or none -- and what it allows is one of the two words, a site's
/// never TLS 1.2, and no server atomos approves itself over TLS or a time
/// server, which no exception changes; each refused at its line, naming
/// the field. Technique: error guessing over what a person might write for
/// "every server". Oracle: the decision's form.
#[test]
fn an_exception_names_one_host_once_or_is_refused_at_its_line() {
    for (written, field, said) in [
        (
            "  - server: \"*.ptb.de\"\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.server",
            "\"*.ptb.de\" is no host name in lower case",
        ),
        (
            "  - server: 192.0.2.0/24\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.server",
            "\"192.0.2.0/24\" is no host name in lower case",
        ),
        (
            "  - served: Time.example.org\n    allows: tls_1_2\n",
            "cryptographic_exceptions.served",
            "\"Time.example.org\" is no host name in lower case",
        ),
        (
            "  - served: 192.0.2.7\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.served",
            "192.0.2.7 is an address, which no site's certificate is for",
        ),
        (
            "  - served: time.example.org\n    allows: tls_1_2\n",
            "cryptographic_exceptions.allows",
            "TLS 1.2 for the site time.example.org, which no server of atomos's speaks",
        ),
        (
            "  - server: a.example\n    served: a.example\n    allows: tls_1_2\n",
            "cryptographic_exceptions.served",
            "a server and a served name in one exception",
        ),
        (
            "  - allows: tls_1_2\n",
            "cryptographic_exceptions.allows",
            "an exception that names no server and no served name",
        ),
        (
            "  - server: github.com\n    allows: tls_1_2\n",
            "cryptographic_exceptions.server",
            "github.com is a server atomos approves itself, for a build's fetches: it is asked \
             as `classical_key_agreement` with no exception",
        ),
        (
            "  - server: ptbtime1.ptb.de\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.server",
            "ptbtime1.ptb.de is a time server, which NTS asks as `classical_key_agreement` at \
             the least",
        ),
        (
            "  - server: a.example\n    protocol: tls\n    allows: tls_1_2\n  - server: \
             https://a.example\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.server",
            "a.example is excepted already, at line 2",
        ),
    ] {
        refused_at_its_line(written, field, said);
    }
    // The project's own time server is a time server too.
    let refused = of_a_project(
        "time:\n  servers: [clock.example.net]\ncryptographic_exceptions:\n  - server: \
         clock.example.net\n    allows: classical_key_agreement\n",
    )
    .map(drop)
    .expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("clock.example.net is a time server"),
        "{}",
        atomos_error::said(&refused)
    );
    // A server and a served name of one host are two exceptions; so are
    // one server's over TLS and over SSH.
    assert!(
        of_a_project(
            "cryptographic_exceptions:\n  - server: a.example\n    protocol: tls\n    allows: \
             tls_1_2\n  - served: a.example\n    allows: classical_key_agreement\n  - server: \
             ssh://a.example\n    allows: classical_key_agreement\n"
        )
        .is_ok()
    );
    // A device by its IPv4 address is one server.
    assert!(
        of_a_project(
            "cryptographic_exceptions:\n  - server: https://192.0.2.7\n    allows: tls_1_2\n"
        )
        .is_ok()
    );
    // A server atomos approves itself is approved for its TLS alone: its SSH
    // is a person's to except.
    assert!(
        of_a_project(
            "cryptographic_exceptions:\n  - server: ssh://github.com\n    allows: \
             classical_key_agreement\n"
        )
        .is_ok()
    );
    // A word it does not allow is no exception.
    assert!(
        of_a_project("cryptographic_exceptions:\n  - server: a.example\n    allows: tls12\n")
            .is_err()
    );
}

/// That the project of the exceptions `written` is refused, naming `field`
/// and saying `said`.
fn refused_at_its_line(written: &str, field: &str, said: &str) {
    let refused = of_a_project(&format!("cryptographic_exceptions:\n{written}"))
        .map(drop)
        .expect_err("refused");
    let refused = atomos_error::said(&refused);
    assert!(
        refused.contains(field) && refused.contains(said),
        "{written}: {refused}"
    );
}

/// Verifies: the coordinator's ruling of 2026-12-31 on the block
/// sshclientfile -- an exception says the one protocol it is for, by its
/// address's scheme (`https://`, `ssh://`) or `protocol`, never both
/// disagreeing and never neither for a server; a site's never SSH; SSH's
/// never TLS 1.2; one host once a protocol, whichever way it is said.
/// Technique: error guessing over the ways a protocol is said or left
/// out. Oracle: the ruling's form.
#[test]
fn an_exception_says_its_one_protocol_or_is_refused_at_its_line() {
    for (written, field, said) in [
        (
            "  - server: a.example\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.protocol",
            "the exception for a.example says no protocol",
        ),
        (
            "  - server: ftp://a.example\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.server",
            "ftp:// is no scheme an exception reads",
        ),
        (
            "  - server: ssh://a.example\n    protocol: tls\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.protocol",
            "`protocol: tls` for an address whose scheme says SSH",
        ),
        (
            "  - server: https://a.example\n    protocol: ssh\n    allows: \
             classical_key_agreement\n",
            "cryptographic_exceptions.protocol",
            "`protocol: ssh` for an address whose scheme says TLS",
        ),
        (
            "  - served: time.example.org\n    protocol: ssh\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.protocol",
            "a site over SSH, time.example.org",
        ),
        (
            "  - server: a.example\n    protocol: ssh\n    allows: tls_1_2\n",
            "cryptographic_exceptions.allows",
            "TLS 1.2 over SSH, for a.example",
        ),
        (
            "  - server: ssh://a.example\n    allows: classical_key_agreement\n  - server: \
             a.example\n    protocol: ssh\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.server",
            "a.example is excepted already, at line 2",
        ),
        (
            "  - server: \"ssh://*.ptb.de\"\n    allows: classical_key_agreement\n",
            "cryptographic_exceptions.server",
            "\"ssh://*.ptb.de\" is no host name in lower case",
        ),
    ] {
        refused_at_its_line(written, field, said);
    }
}

/// Verifies: what the build writes for the machine's clients is what the
/// project declared, read back by their one reader. Technique: round trip.
/// Oracle: the declaration.
#[test]
fn what_the_project_declares_is_what_the_machine_s_clients_read() {
    let config = of_a_project(EXCEPTED).expect("accepted");
    let declared = atomos_config::schema::cryptography::declared(&config.cryptographic_exceptions);
    let written = Exceptions::of(&declared).written();
    let read = Exceptions::read(&written).expect("read back");
    assert_eq!(
        read.allowed("s3.storage.example.net"),
        Some(Allowance::ClassicalKeyAgreement)
    );
    assert_eq!(
        read.served("time.example.org"),
        Some(Allowance::ClassicalKeyAgreement)
    );
}

/// Verifies: REQ-CRYPTO-157, D-20261227-2253-12, the coordinator's ruling
/// of 2026-12-31 (an exception says its protocol). Technique: partition --
/// over TLS by `protocol`, over SSH by the scheme, both for one host. Oracle:
/// the declaration.
///
/// An exception for a server's HTTPS never opens its SSH, nor the other
/// way: the machine's clients of TLS are handed the exceptions over TLS
/// alone, by their hosts; the SSH client the servers of those over SSH
/// alone; and each is a finding of its own -- over SSH by the subject
/// `ssh://<host>` and facts that say it -- so that an acknowledgement of
/// one never answers the other.
#[test]
fn an_exception_over_tls_never_opens_ssh_nor_the_other_way() {
    let project = "cryptographic_exceptions:\n  - server: s3.storage.example.net\n    protocol: \
                   tls\n    allows: classical_key_agreement\n  - server: \
                   ssh://legacy.example.net\n    allows: classical_key_agreement\n  - server: \
                   https://legacy.example.net\n    allows: tls_1_2\n";
    let config = of_a_project(project).expect("accepted");
    let exceptions = &config.cryptographic_exceptions;
    assert_eq!(
        atomos_config::schema::cryptography::declared(exceptions),
        [
            DeclaredException {
                named: Named::Server("s3.storage.example.net".to_owned()),
                allows: Allowance::ClassicalKeyAgreement,
            },
            DeclaredException {
                named: Named::Server("legacy.example.net".to_owned()),
                allows: Allowance::Tls12,
            },
        ]
    );
    assert_eq!(
        atomos_config::schema::cryptography::over_ssh(exceptions),
        ["legacy.example.net"]
    );
    let held: std::collections::BTreeMap<String, String> =
        atomos_config::warnings::of_the_configuration(&config.clone().into())
            .into_iter()
            .filter(|warning| warning.id() == "older-cryptography-excepted")
            .filter_map(|warning| Some((warning.subject.clone()?, warning.digest()?)))
            .collect();
    assert_eq!(
        held.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "legacy.example.net",
            "s3.storage.example.net",
            "ssh://legacy.example.net"
        ]
    );
    // Acknowledged for its TLS alone, the server's SSH is held still.
    let until = Day::of(std::time::SystemTime::now())
        .days_later(atomos_config::warnings::EXCEPTION_REVIEWED_WITHIN);
    let acknowledged = |subject: &str| {
        format!(
            "  - warning: older-cryptography-excepted\n    subject: {subject}\n    digest: \
             {}\n    because: no post-quantum exchange can be had there yet\n    expires: \
             {until}\n",
            held[subject]
        )
    };
    let config = of_a_project(&format!(
        "{project}acknowledge:\n{}{}",
        acknowledged("s3.storage.example.net"),
        acknowledged("legacy.example.net")
    ))
    .expect("accepted");
    let still = held_by(&config, "older-cryptography-excepted").expect("held");
    assert_eq!(
        still.warning.subject.as_deref(),
        Some("ssh://legacy.example.net")
    );
    assert!(
        still.warning.text.contains(
            "with the server legacy.example.net over SSH -- the classical exchanges after the \
             post-quantum one, and AES-128-GCM or AES in CTR mode beside HMAC-SHA-256 -- \
             (cryptographic_exceptions, line 5)"
        ),
        "{}",
        still.warning.text
    );
}
