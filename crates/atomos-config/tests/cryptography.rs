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
const EXCEPTED: &str = "cryptographic_exceptions:\n  - server: s3.storage.example.net\n    allows: \
                        classical_key_agreement\n  - served: time.example.org\n    allows: \
                        classical_key_agreement\n";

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
             everything sent over it once a quantum computer breaks the classical curve"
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
             (cryptographic_exceptions, line 4)"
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
        "cryptographic_exceptions:\n  - server: dynupdate.no-ip.com\n    allows: tls_1_2\n",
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
                (
                    held.warning.subject.clone(),
                    held.lapsed.map(|lapsed| lapsed.why),
                )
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
/// address, once -- never a wildcard, a network, both directions at once or
/// none -- and what it allows is one of the two words, a site's never TLS
/// 1.2, and no server atomos approves itself or a time server, which no
/// exception changes; each refused at its line, naming the field. Technique: error guessing over what a person might write for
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
            "  - server: a.example\n    allows: tls_1_2\n  - server: a.example\n    allows: \
             classical_key_agreement\n",
            "cryptographic_exceptions.server",
            "a.example is excepted already, at line 2",
        ),
    ] {
        let refused = of_a_project(&format!("cryptographic_exceptions:\n{written}"))
            .map(drop)
            .expect_err("refused");
        let refused = atomos_error::said(&refused);
        assert!(
            refused.contains(field) && refused.contains(said),
            "{written}: {refused}"
        );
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
    // A server and a served name of one host are two exceptions.
    assert!(
        of_a_project(
            "cryptographic_exceptions:\n  - server: a.example\n    allows: tls_1_2\n  - served: \
             a.example\n    allows: classical_key_agreement\n"
        )
        .is_ok()
    );
    // A device by its IPv4 address is one server.
    assert!(
        of_a_project("cryptographic_exceptions:\n  - server: 192.0.2.7\n    allows: tls_1_2\n")
            .is_ok()
    );
    // A word it does not allow is no exception.
    assert!(
        of_a_project("cryptographic_exceptions:\n  - server: a.example\n    allows: tls12\n")
            .is_err()
    );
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

/// What holds the project of `config`, the findings of one file: its
/// project file's.
fn stopped_of(config: &atomos_config::schema::Config) -> atomos_config::warnings::Stopped {
    match atomos_config::warnings::acknowledged(common::projects::FILE, &config.clone().into()) {
        Err(atomos_config::error::Error::Unacknowledged(mut refused))
            if refused.files.len() == 1 =>
        {
            refused.files.remove(0)
        }
        other => panic!("held in one file: {other:?}"),
    }
}

/// Verifies: an exception, answered for a year at the most (Q-412), is
/// proposed with its last day to write; an acknowledgement of it expired is
/// renewed with its reason as written and its last day to write again, and
/// one whose digest no longer matches with its last day as written -- never
/// fewer keys than the acknowledgement it replaces; pasted with the day's
/// placeholder left in, the project is refused at that line. Technique:
/// state transition -- unacknowledged, pasted half edited, acknowledged,
/// expired, renewed; its facts changed. Oracle: Q-412's year and the
/// acknowledgement as written.
#[test]
fn an_exception_is_proposed_and_renewed_with_its_last_day_to_write() {
    use atomos_config::warnings::{BECAUSE_PROPOSED, EXPIRES_PROPOSED};
    let one = "cryptographic_exceptions:\n  - server: s3.storage.example.net\n    allows: \
               classical_key_agreement\n";
    let because = "no post-quantum exchange can be had there yet";
    let first = stopped_of(&of_a_project(one).expect("accepted"));
    let digest = first.stops[0].warning.digest().expect("a held finding's");
    assert_eq!(
        first.block(),
        format!(
            "acknowledge:\n  - warning: older-cryptography-excepted\n    subject: \
             s3.storage.example.net\n    digest: {digest}\n    because: {BECAUSE_PROPOSED}\n    \
             expires: {EXPIRES_PROPOSED}\n"
        )
    );
    let reasoned = format!("{one}{}", first.block().replace(BECAUSE_PROPOSED, because));
    let left_in = common::refusals::expect_invalid_on(&reasoned, "");
    assert_eq!(
        (
            left_in.field.as_str(),
            left_in.location.line,
            left_in.problem.as_str()
        ),
        (
            "acknowledge.expires",
            9,
            atomos_config::diagnostic::PLACEHOLDER_LEFT_IN
        ),
        "{reasoned}"
    );
    // Expired: renewed with every key it was written with, its day to
    // write again, in place of the item at its lines.
    let expired = reasoned.replace(EXPIRES_PROPOSED, "2020-01-31");
    let renewal = stopped_of(&of_a_project(&expired).expect("accepted"));
    assert_eq!(
        renewal.stops[0].lapsed.as_ref().map(|lapsed| &lapsed.why),
        Some(&Lapse::Expired {
            on: "2020-01-31".parse().expect("a day")
        })
    );
    let items = format!(
        "  - warning: older-cryptography-excepted\n    subject: s3.storage.example.net\n    \
         digest: {digest}\n    because: {because}\n    expires: {EXPIRES_PROPOSED}\n"
    );
    assert_eq!(renewal.block(), items);
    assert!(
        renewal.told()[0].contains(
            "add its items to the `acknowledge:` list of the project's file, lines 5 to 9, in \
             place of the items that answer no more, at lines 5 to 9"
        ),
        "{:?}",
        renewal.told()
    );
    let until = Day::of(std::time::SystemTime::now()).days_later(30);
    let renewed = format!(
        "{one}acknowledge:\n{}",
        items.replace(EXPIRES_PROPOSED, &until.to_string())
    );
    let config = of_a_project(&renewed).expect("accepted");
    assert!(held_by(&config, "older-cryptography-excepted").is_none());
    // Its facts changed: renewed for the new digest, its day as written.
    let stale = renewed.replace(&digest, &"0".repeat(64));
    let changed = stopped_of(&of_a_project(&stale).expect("accepted"));
    assert_eq!(
        changed.block(),
        items.replace(EXPIRES_PROPOSED, &until.to_string())
    );
}
