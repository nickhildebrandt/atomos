// SPDX-License-Identifier: Apache-2.0

//! The expiry watch (Q-162, Q-202, Q-485) on a bus of its own, with a
//! systemd of its own: a server's certificate issued again before it ends
//! and given from then on, the units given it restarted by asking systemd as
//! systemd is asked -- and asked for again where it did not answer -- and
//! the end of the machine's issuing intermediate said every day from thirty
//! days before. The days go by as the watch is told the time.

mod common;

use std::sync::{Arc, RwLock, mpsc};
use std::time::{Duration, SystemTime};

use atomos_cryptography::certificate::{self, Certificate};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::password::Cost;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;
use atomos_journal::Priority;
use atomos_keyring::credentials::Table;
use atomos_keyring::issue::{self, Issued};
use atomos_keyring::periods::Periods;
use atomos_keyring::watch::Watch;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_pki::authority::{PairAuthority, Root};
use atomos_secret::SecretBox;
use atomos_testkit::bus::Configuration;
use atomos_testkit::timeout::Timeout;
use atomos_vault::Vault;

use common::Bus;

/// The system bus, of the test's own, named after `topic`: its policy lets
/// the test alone own systemd's name, as an image's lets systemd.
fn systemd_s_bus(topic: &str) -> Bus {
    Bus::configured(
        topic,
        Configuration::system().owning("org.freedesktop.systemd1"),
    )
}

/// What the watch says, each line as the keyring writes it to the journal.
fn lines(said: Vec<(Priority, String)>) -> Vec<String> {
    said.into_iter()
        .map(|(priority, text)| format!("{priority}atomos-keyring: {text}"))
        .collect()
}

/// How long a restart is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// A day.
const DAY: u64 = 24 * 60 * 60;

/// The bus of a watch that has no unit to restart: the testkit's closed
/// address, which nothing can listen at,
/// so that a restart asked by mistake is refused at once rather than put to
/// the systemd of the machine the test runs on, which the watch's client
/// reaches where it is named no bus (CONTRIBUTING §7, decision 0150).
const NO_BUS: &str = atomos_testkit::bus::CLOSED;

/// `days` after `from`.
fn after(from: SystemTime, days: u64) -> SystemTime {
    from + Duration::from_secs(days * DAY)
}

/// `minutes` after `from`: the long run's periods, where a certificate the
/// keyring issues ends an hour after it is issued -- shorter than the
/// machine's intermediate, which a certificate never outlasts -- and is
/// issued again five minutes before.
fn later(from: SystemTime, minutes: u64) -> SystemTime {
    from + Duration::from_secs(minutes * 60)
}

/// The vault entry of the machine's issuing intermediate.
const ISSUING: &str = "ca_issuing_gw";

/// A machine's vault holding the issuing intermediate its project's root,
/// made at `made`, issued it then -- and the root, which the vault does not
/// hold (Q-485).
fn vault_with_issuing(made: SystemTime) -> (Arc<Vault>, Root) {
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    let root = Root::made("office", "office.example.com", made).expect("a root");
    let issuing = root.issuing(made).expect("issued");
    vault.put(ISSUING, &issuing.entry()).expect("put");
    vault
        .put("token", &SecretBox::new(Box::new(b"a token".to_vec())))
        .expect("put");
    (Arc::new(vault), root)
}

/// When the issuing intermediate in `vault` ends, in seconds since 1970.
fn issuing_ends(vault: &Vault) -> i64 {
    atomos_pki::authority::Issued::read(vault.get(ISSUING).expect("held").expose_secret())
        .expect("read")
        .ends()
}

/// A unit that signs issued a server's certificate from the machine's
/// intermediate; a unit given something else.
fn watched_table() -> Table {
    let mut table = Table::default();
    table
        .read(
            "watched",
            "issue\tsigner.service\tserver.pem\tserver.key\tca_issuing_gw\tgw.office.example.com\n\
             give\tother.service\ttoken\ttoken\n",
        )
        .expect("a table");
    table
}

/// A systemd on `bus`, from its own thread: the name held, and each
/// `TryRestartUnit` answered with a job and sent to `restarted`, unit and
/// mode -- once it is there.
fn systemd(bus: &Bus, restarted: mpsc::Sender<(String, String)>) {
    let address = bus.address().to_owned();
    let (there, is_there) = mpsc::channel();
    std::thread::spawn(move || {
        let mut connection = common::connected(&address);
        // Replacing whoever holds it, and not queued: the primary owner.
        assert_eq!(
            connection
                .request_name(
                    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1"),
                    2 | 4,
                    PATIENCE,
                )
                .expect("the name"),
            1
        );
        let _ = there.send(());
        // Until the bus goes, with the test.
        while let Ok(received) = connection.receive(PATIENCE) {
            let Some(call) = received else {
                continue;
            };
            let asked = call.kind() == Kind::MethodCall
                && call
                    .path()
                    .is_some_and(|path| *path == "/org/freedesktop/systemd1")
                && call
                    .interface()
                    .is_some_and(|interface| *interface == "org.freedesktop.systemd1.Manager")
                && call
                    .member()
                    .is_some_and(|member| *member == "TryRestartUnit");
            if let ([unit, mode], true) = (call.body().expect("its body"), asked) {
                let (unit, mode) = (
                    unit.string().expect("a unit"),
                    mode.string().expect("a mode"),
                );
                let _ = restarted.send((unit.to_owned(), mode.to_owned()));
                let job = ObjectPath::read("/org/freedesktop/systemd1/job/1").expect("a path");
                let answer = Message::method_return(&call)
                    .and_then(|answer| answer.with_body(vec![Value::from(job)]))
                    .expect("an answer");
                let _ = connection.send(&answer, PATIENCE);
            }
        }
    });
    atomos_testkit::waited::received(&is_there, Timeout::Answer).expect("systemd is there");
}

/// The server's certificate given now -- the first of its chain -- and its
/// key.
fn given(issued: &RwLock<Issued>) -> (Certificate, Vec<u8>) {
    let table = watched_table();
    let issued = issued.read().expect("not poisoned");
    let certificate = issued
        .get(table.given("signer.service", "server.pem").expect("given"))
        .expect("issued");
    let key = issued
        .get(table.given("signer.service", "server.key").expect("given"))
        .expect("issued");
    (
        Certificate::read_pem(certificate.expose_secret()).expect("a certificate"),
        key.expose_secret().clone(),
    )
}

#[test]
fn a_server_s_certificate_is_issued_again_before_it_ends_and_its_units_restarted() {
    let bus = systemd_s_bus("watch-renewed");
    let made = SystemTime::now();
    let (vault, root) = vault_with_issuing(made);
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, made, Periods::Short).expect("issued"),
    ));
    let mut watch = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        Arc::clone(&issued),
        Periods::Short,
        Some(bus.address().to_owned()),
    );
    let (first, first_key) = given(&issued);
    let first_ends = issued.read().expect("read").validity().expect("valid");

    // At start, and until five minutes before it ends: nothing.
    for minute in [0, 1, 30, 54] {
        assert_eq!(
            lines(watch.look(later(made, minute))),
            Vec::<String>::new(),
            "minute {minute}"
        );
    }
    assert_eq!(given(&issued).1, first_key, "the same as at start");

    // Five minutes before, with no systemd on the bus: issued and given,
    // and the restart said not to have happened, as critical.
    let said = lines(watch.look(later(made, 56)));
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said[0].starts_with(
            "<5>atomos-keyring: issued the certificates of the machine's servers again"
        ),
        "{said:?}"
    );
    assert!(
        said[1].starts_with("<2>atomos-keyring: signer.service was not restarted"),
        "{said:?}"
    );
    let (second, second_key) = given(&issued);
    assert_ne!(second_key, first_key, "a new key");
    assert!(
        second.not_after().expect("its end") > first.not_after().expect("its end"),
        "lasting longer"
    );
    let second_ends = issued.read().expect("read").validity().expect("valid");
    assert!(second_ends.ends > first_ends.ends);
    assert_eq!(second_ends.authority_ends, issuing_ends(&vault));
    // Issued by the machine's intermediate, and chaining to the project's
    // root, on the day it was issued.
    let chain = issued
        .read()
        .expect("read")
        .get(
            watched_table()
                .given("signer.service", "server.pem")
                .expect("given"),
        )
        .expect("issued")
        .expose_secret()
        .clone();
    let chain = Certificate::read_pem_chain(&chain).expect("a chain");
    let anchor =
        Certificate::read_pem(root.certificate().expect("pem").as_bytes()).expect("the root");
    let day = later(made, 56)
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    certificate::verify(
        &second,
        &chain[1..],
        &[anchor],
        &certificate::Verification {
            at: Some(i64::try_from(day).expect("in range")),
            ..certificate::Verification::default()
        },
    )
    .expect("chaining to the root");
    let key = PrivateKey::read_pem(&second_key).expect("a key");
    assert!(second.certifies(&key));

    // A minute on, with systemd there: the unit given the certificate
    // restarted, and none other.
    let (restarted, restarts) = mpsc::channel();
    systemd(&bus, restarted);
    let said = lines(watch.look(later(made, 57)));
    assert_eq!(
        said,
        vec![
            "<5>atomos-keyring: asked systemd to restart signer.service, which takes the new \
             certificate as it starts"
                .to_owned()
        ]
    );
    assert_eq!(
        atomos_testkit::waited::received(&restarts, Timeout::Answer).expect("asked"),
        ("signer.service".to_owned(), "replace".to_owned())
    );
    assert!(
        restarts.try_recv().is_err(),
        "nothing else asked to restart"
    );

    // And then nothing, until the new one is five minutes from its end.
    assert_eq!(lines(watch.look(later(made, 58))), Vec::<String>::new());
    assert!(restarts.try_recv().is_err());
}

#[test]
fn the_machine_s_intermediate_is_said_to_end_every_day_from_thirty_days_before() {
    // Q-485: "the risk analysis when devices lag" -- a machine whose update
    // with an intermediate issued again does not come says so on its console
    // and in its journal, every day from thirty days before: a month after
    // the build issued another.
    let made = SystemTime::now();
    let (vault, _) = vault_with_issuing(made);
    let ends = issuing_ends(&vault);
    let ending =
        std::time::UNIX_EPOCH + Duration::from_secs(u64::try_from(ends).expect("positive"));
    let before_end = |days: u64| ending - Duration::from_secs(days * DAY);
    // Issued seventy days before the intermediate ends: the server's
    // certificate ends with it, and is never issued again, as another would
    // too.
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, before_end(70), Periods::Shipped).expect("issued"),
    ));
    assert_eq!(
        issued.read().expect("read").validity().expect("valid").ends,
        ends
    );
    let mut watch = Watch::new(
        watched_table(),
        vault,
        issued,
        Periods::Shipped,
        Some(NO_BUS.to_owned()),
    );
    assert_eq!(lines(watch.look(before_end(60))), Vec::<String>::new());
    assert_eq!(
        lines(watch.look(before_end(30) - Duration::from_secs(1))),
        Vec::<String>::new()
    );
    for (moment, day, says) in [
        (before_end(30), 30, "in 30 days"),
        (before_end(29), 29, "in 29 days"),
        (before_end(10), 10, "in 10 days"),
        (ending + Duration::from_secs(DAY), 0, "ended on"),
    ] {
        let said = lines(watch.look(moment));
        assert_eq!(said.len(), 1, "day {day}: {said:?}");
        assert!(
            said[0].starts_with(
                "<2>atomos-keyring: this machine's issuing intermediate ca_issuing_gw"
            ),
            "{said:?}"
        );
        assert!(said[0].contains(says), "{says}: {said:?}");
        assert!(
            said[0].contains("a build of the machine where the project's vault is issues another"),
            "{said:?}"
        );
    }
}

#[test]
fn a_machine_started_with_an_intermediate_that_ended_says_so_every_day() {
    // Q-485: "the risk analysis when devices lag" -- a machine whose update
    // never came starts with an intermediate that ended: it issues nothing,
    // says why once, and its watch says the intermediate ended every day.
    use atomos_keyring::device_vault::{FILE, Kept, Place};

    let now = SystemTime::now();
    let (vault, _) = vault_with_issuing(now - Duration::from_secs(400 * DAY));
    let at = tempfile::Builder::new()
        .prefix("atomos-keyring-ended-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let mut kept = Kept::open(
        Place::File(at.path().join(FILE)),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made");
    let (issued, said) =
        issue::issued_or_kept(&watched_table(), &vault, &mut kept, now, Periods::Shipped);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Error, "{said:?}");
    assert!(issued.get("server.pem").is_none(), "given to nobody");
    let mut watch = Watch::new(
        watched_table(),
        vault,
        Arc::new(RwLock::new(issued)),
        Periods::Shipped,
        Some(NO_BUS.to_owned()),
    );
    for day in [0, 1] {
        let said = lines(watch.look(after(now, day)));
        assert!(
            said.iter().any(|line| line.starts_with(
                "<2>atomos-keyring: this machine's issuing intermediate ca_issuing_gw ended on"
            )),
            "day {day}: {said:?}"
        );
    }
}

#[test]
fn a_machine_given_nothing_of_the_ca_s_is_not_watched() {
    let made = SystemTime::now();
    let (vault, _) = vault_with_issuing(made);
    let mut table = Table::default();
    table
        .read("other", "give\tother.service\ttoken\ttoken\n")
        .expect("a table");
    let issued = Arc::new(RwLock::new(
        issue::issued(&table, &vault, made, Periods::Shipped).expect("nothing to issue"),
    ));
    let mut watch = Watch::new(
        table,
        vault,
        issued,
        Periods::Shipped,
        Some(NO_BUS.to_owned()),
    );
    assert_eq!(lines(watch.look(after(made, 3_700))), Vec::<String>::new());
}

#[test]
fn the_long_run_s_periods_issue_again_within_the_hour_and_not_before() {
    let bus = systemd_s_bus("watch-short");
    let made = SystemTime::now();
    let (vault, _) = vault_with_issuing(made);
    let lasting = |vault: &Vault| {
        Arc::new(RwLock::new(
            issue::issued(&watched_table(), vault, made, Periods::Short).expect("issued"),
        ))
    };
    let minutes = |minutes: u64| made + Duration::from_secs(minutes * 60);
    let again = "<5>atomos-keyring: issued the certificates of the machine's servers again";

    // A certificate that ends an hour after it is issued: kept by the long
    // run's periods, nothing ten minutes in -- by an image's, which issue
    // again a month before the end, it is due at once.
    let issued = lasting(&vault);
    let first = issued.read().expect("read").validity().expect("valid");
    let mut watch = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        Arc::clone(&issued),
        Periods::Short,
        Some(bus.address().to_owned()),
    );
    assert_eq!(lines(watch.look(minutes(10))), Vec::<String>::new());
    let mut shipped = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        lasting(&vault),
        Periods::Shipped,
        Some(bus.address().to_owned()),
    );
    let said = lines(shipped.look(minutes(10)));
    assert!(said[0].starts_with(again), "{said:?}");

    // Five minutes before it ends, the long run's issue again too.
    let said = lines(watch.look(minutes(56)));
    assert!(said[0].starts_with(again), "{said:?}");
    let second = issued.read().expect("read").validity().expect("valid");
    assert!(second.ends > first.ends);
}

#[test]
fn a_certificate_issued_by_a_clock_since_set_back_is_issued_again_and_its_units_restarted() {
    // The long run's router (measurement 0108): its clock ran hours ahead
    // between two starts of the clock's server, issued for it, and was
    // stepped back -- and every client found what it served not yet valid.
    let bus = systemd_s_bus("watch-set-back");
    let (restarted, restarts) = mpsc::channel();
    systemd(&bus, restarted);
    let set = SystemTime::now();
    let ahead = set + Duration::from_hours(3);
    let seconds = |time: SystemTime| {
        i64::try_from(
            time.duration_since(SystemTime::UNIX_EPOCH)
                .expect("after 1970")
                .as_secs(),
        )
        .expect("in range")
    };
    let (vault, _) = vault_with_issuing(set);
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, ahead, Periods::Short).expect("issued"),
    ));
    let first = issued.read().expect("read").validity().expect("valid");
    assert_eq!(first.begins, seconds(ahead) - 60 * 60);
    let mut watch = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        Arc::clone(&issued),
        Periods::Short,
        Some(bus.address().to_owned()),
    );

    // By the clock it was issued by, it serves on.
    assert_eq!(lines(watch.look(ahead)), Vec::<String>::new());

    // Set back, with no intermediate to issue from: said as critical, and
    // the one there given on.
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let unheld = Arc::new(Vault::create(&passphrase, Cost::FLOOR).expect("a vault"));
    let mut unissuing = Watch::new(
        watched_table(),
        unheld,
        Arc::clone(&issued),
        Periods::Short,
        Some(NO_BUS.to_owned()),
    );
    let said = lines(unissuing.look(set));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with(&format!(
            "<2>atomos-keyring: a certificate of the machine's servers begins only on {}: this \
             machine's clock was set back before it since it was issued, and another could not \
             be issued: ",
            atomos_pki::authority::written(first.begins)
        )),
        "{said:?}"
    );
    assert_eq!(issued.read().expect("read").validity(), Some(first));

    // Set back three hours, the clock finds it beginning in two: issued
    // again, by the clock as it is, and the unit given it restarted.
    let said = lines(watch.look(set));
    assert_eq!(
        said,
        vec![
            format!(
                "<5>atomos-keyring: issued the certificates of the machine's servers again, as \
                 the one before begins only on {}: this machine's clock was set back before it \
                 since it was issued",
                atomos_pki::authority::written(first.begins)
            ),
            "<5>atomos-keyring: asked systemd to restart signer.service, which takes the new \
             certificate as it starts"
                .to_owned(),
        ]
    );
    assert_eq!(
        atomos_testkit::waited::received(&restarts, Timeout::Answer).expect("asked"),
        ("signer.service".to_owned(), "replace".to_owned())
    );
    let second = issued.read().expect("read").validity().expect("valid");
    assert_eq!(second.begins, seconds(set) - 60 * 60);
    let (certificate, _) = given(&issued);
    assert!(
        certificate.not_before().expect("its start") < seconds(set),
        "what is given is valid by the clock as it is"
    );

    // And a minute on, nothing.
    assert_eq!(
        lines(watch.look(set + Duration::from_mins(1))),
        Vec::<String>::new()
    );
    assert!(restarts.try_recv().is_err());
}

#[test]
fn a_certificate_not_issued_again_is_said_to_end_as_critical() {
    let made = SystemTime::now();
    let (vault, _) = vault_with_issuing(made);
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, made, Periods::Short).expect("issued"),
    ));
    let (first, first_key) = given(&issued);
    // The vault the watch issues from holds no intermediate.
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let unheld = Arc::new(Vault::create(&passphrase, Cost::FLOOR).expect("a vault"));
    let mut watch = Watch::new(
        watched_table(),
        unheld,
        Arc::clone(&issued),
        Periods::Short,
        Some(NO_BUS.to_owned()),
    );
    let said = lines(watch.look(later(made, 56)));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("<2>atomos-keyring: a certificate of the machine's servers ends on ")
            && said[0].contains("another could not be issued")
            && said[0].contains("the build of a machine that needs one makes it"),
        "{said:?}"
    );
    // The one there is is given on, unchanged.
    let (still, still_key) = given(&issued);
    assert_eq!(still.der().expect("der"), first.der().expect("der"));
    assert_eq!(still_key, first_key);
}

/// A pair member's vault, sealed with `passphrase`, holding its pair's
/// authority made at `made`; the table that gives its Kea on `lan` its
/// certificate; and the entry the certificate is given as.
fn a_member(passphrase: &SecretBox<str>, made: SystemTime) -> (Vault, Table, String) {
    let mut vault = Vault::create(passphrase, Cost::FLOOR).expect("a vault");
    let pair = PairAuthority::made("office", "gw", "office.example.com", made).expect("a root");
    vault
        .put("pair_gw", &pair.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "kea-lan",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let certificate = table
        .given("atomos-kea@lan.service", "failover.pem")
        .expect("given")
        .to_owned();
    (vault, table, certificate)
}

#[test]
fn a_pair_member_given_a_kept_certificate_is_issued_another_at_the_next_look_and_restarted() {
    // The keyring started while the vault did not hold the pair's
    // authority, and gave the member's Kea the certificate kept from
    // before (decision 0128, F11). The authority back -- an image built
    // with it -- the watch's next look issues another, keeps it in its
    // place, gives it, and has systemd restart the member's Kea to take it.
    use std::sync::Mutex;

    use atomos_keyring::device_vault::{Kept, Place};

    let bus = systemd_s_bus("watch-kept");
    let made = SystemTime::now();
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let (vault, table, certificate) = a_member(&passphrase, made);
    let mut kept = Kept::open(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made");
    let (_, said) = issue::issued_or_kept(&table, &vault, &mut kept, made, Periods::Shipped);
    assert!(said.is_empty(), "{said:?}");
    let first = kept
        .get(&issue::kept_as(&certificate))
        .expect("kept")
        .expose_secret()
        .clone();

    // Started without the authority: the kept one given.
    let mut without = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    without
        .put("token", &SecretBox::new(Box::new(b"a token".to_vec())))
        .expect("put");
    let (given, _) = issue::issued_or_kept(&table, &without, &mut kept, made, Periods::Shipped);
    assert!(given.holds_a_kept_one());
    let issued = Arc::new(RwLock::new(given));
    let kept = Arc::new(Mutex::new(kept));
    let (restarted, restarts) = mpsc::channel();
    systemd(&bus, restarted);

    // Looked at while the vault still has none: said again, as critical.
    let mut watch = Watch::new(
        table.clone(),
        Arc::new(without),
        Arc::clone(&issued),
        Periods::Shipped,
        Some(bus.address().to_owned()),
    )
    .kept_in(Arc::clone(&kept));
    let said = lines(watch.look(made));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with(
            "<2>atomos-keyring: a router pair member is still given the certificate kept from \
             before, and another could not be issued again"
        ),
        "{said:?}"
    );
    assert!(restarts.try_recv().is_err());

    // With it: issued, kept, given, and the member's Kea restarted.
    let mut watch = Watch::new(
        table,
        Arc::new(vault),
        Arc::clone(&issued),
        Periods::Shipped,
        Some(bus.address().to_owned()),
    )
    .kept_in(Arc::clone(&kept));
    let said = lines(watch.look(after(made, 1)));
    assert_eq!(
        said,
        vec![
            "<5>atomos-keyring: issued a router pair member's certificate again, as the one \
             before was the one kept, given as another could not be issued"
                .to_owned(),
            "<5>atomos-keyring: asked systemd to restart atomos-kea@lan.service, which takes the \
             new certificate as it starts"
                .to_owned(),
        ]
    );
    assert_eq!(
        atomos_testkit::waited::received(&restarts, Timeout::Answer).expect("asked"),
        ("atomos-kea@lan.service".to_owned(), "replace".to_owned())
    );
    let again = issued.read().expect("read");
    assert!(!again.holds_a_kept_one());
    let now_given = again
        .get(&certificate)
        .expect("given")
        .expose_secret()
        .clone();
    assert_ne!(now_given, first);
    assert_eq!(
        kept.lock()
            .expect("not poisoned")
            .get(&issue::kept_as(&certificate))
            .expect("kept")
            .expose_secret()
            .clone(),
        now_given
    );
    drop(again);
    // And then nothing: the one given now is the one issued.
    assert_eq!(lines(watch.look(after(made, 2))), Vec::<String>::new());
}

#[test]
fn a_pair_member_s_certificate_issued_again_that_cannot_be_kept_or_restarted_is_said() {
    // The kept one given, the authority back, and neither the device
    // vault's file writable nor systemd on the bus: what is issued again is
    // given all the same, its keeping said as a warning, and the member's
    // Kea said as critical to serve the certificate kept from before until
    // it is restarted.
    use std::sync::Mutex;

    use atomos_keyring::device_vault::{FILE, Kept, Place};

    let bus = systemd_s_bus("watch-unkept");
    let made = SystemTime::now();
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let (vault, table, certificate) = a_member(&passphrase, made);
    let temporary = tempfile::Builder::new()
        .prefix("atomos-keyring-unkept-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let pool = temporary.path().join("pool");
    std::fs::create_dir(&pool).expect("a directory");
    let mut kept = Kept::open(
        Place::File(pool.join(FILE)),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made");
    let (_, said) = issue::issued_or_kept(&table, &vault, &mut kept, made, Periods::Shipped);
    assert!(said.is_empty(), "{said:?}");
    let mut without = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    without
        .put("token", &SecretBox::new(Box::new(b"a token".to_vec())))
        .expect("put");
    let (given, _) = issue::issued_or_kept(&table, &without, &mut kept, made, Periods::Shipped);
    assert!(given.holds_a_kept_one() && given.watched());
    std::fs::remove_dir_all(&pool).expect("gone");
    let issued = Arc::new(RwLock::new(given));
    let mut watch = Watch::new(
        table,
        Arc::new(vault),
        Arc::clone(&issued),
        Periods::Shipped,
        Some(bus.address().to_owned()),
    )
    .kept_in(Arc::new(Mutex::new(kept)));
    let said = lines(watch.look(after(made, 1)));
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(
        said[0].starts_with(
            "<4>atomos-keyring: a router pair member's certificate was issued again and could \
             not be kept"
        ),
        "{said:?}"
    );
    assert!(
        said[1].starts_with("<5>atomos-keyring: issued a router pair member's certificate again"),
        "{said:?}"
    );
    assert!(
        said[2].starts_with("<2>atomos-keyring: atomos-kea@lan.service was not restarted")
            && said[2].contains("it serves the certificate kept from before until it is"),
        "{said:?}"
    );
    let again = issued.read().expect("read");
    assert!(!again.holds_a_kept_one() && again.get(&certificate).is_some());
}
