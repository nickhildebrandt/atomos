// SPDX-License-Identifier: Apache-2.0

//! The expiry watch (Q-162, Q-202) on a bus of its own, with a systemd of its
//! own: the intermediate issued again before it ends and given from then on,
//! the units given it restarted by asking systemd as systemd is asked -- and
//! asked for again where it did not answer -- and the root's end said every
//! day from sixty days before. The days go by as the watch is told the time.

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
use atomos_secret::SecretBox;
use atomos_testkit::bus::Configuration;
use atomos_testkit::timeout::Timeout;
use atomos_vault::Vault;
use atomos_vault::authority::{ENTRY, Root, SERVERS_CERTIFICATE, SERVERS_KEY};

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

/// A vault holding a root made at `made`, and the root.
fn vault_with_root(made: SystemTime) -> (Arc<Vault>, Root) {
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    let root = Root::made("gw", "office.example.com", made).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("put");
    vault
        .put("token", &SecretBox::new(Box::new(b"a token".to_vec())))
        .expect("put");
    (Arc::new(vault), root)
}

/// A unit that signs given the root's certificate and the intermediate; a
/// browser the root's certificate alone; a unit something else.
fn watched_table() -> Table {
    let mut table = Table::default();
    table
        .read(
            "watched",
            "give\tsigner.service\troot.pem\tca_root_certificate\n\
             give\tsigner.service\tservers.pem\tca_servers_certificate\n\
             give\tsigner.service\tservers.key\tca_servers_key\n\
             give\tbrowser.service\troot.pem\tca_root_certificate\n\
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
                .request_name("org.freedesktop.systemd1", 2 | 4, PATIENCE)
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
    is_there.recv_timeout(PATIENCE).expect("systemd is there");
}

/// The intermediate given now, and its key.
fn given(issued: &RwLock<Issued>) -> (Certificate, Vec<u8>) {
    let issued = issued.read().expect("not poisoned");
    let certificate = issued.get(SERVERS_CERTIFICATE).expect("given");
    let key = issued.get(SERVERS_KEY).expect("given");
    (
        Certificate::read_pem(certificate.expose_secret()).expect("a certificate"),
        key.expose_secret().clone(),
    )
}

#[test]
fn the_intermediate_is_issued_again_before_it_ends_and_its_units_restarted() {
    let bus = systemd_s_bus("watch-renewed");
    let made = SystemTime::now();
    let (vault, root) = vault_with_root(made);
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, made).expect("issued"),
    ));
    let mut watch = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        Arc::clone(&issued),
        Some(bus.address().to_owned()),
    );
    let (first, first_key) = given(&issued);
    let first_ends = issued.read().expect("read").validity().expect("valid");

    // At start, and through the year until thirty days before: nothing.
    for day in [0, 1, 300, 334] {
        assert_eq!(
            lines(watch.look(after(made, day))),
            Vec::<String>::new(),
            "day {day}"
        );
    }
    assert_eq!(given(&issued).1, first_key, "the same as at start");

    // Thirty days before, with no systemd on the bus: issued and given, and
    // the restart said not to have happened, as critical.
    let said = lines(watch.look(after(made, 336)));
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said[0].starts_with("<5>atomos-keyring: issued the internal CA's servers' intermediate"),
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
    assert_eq!(second_ends.root_ends, root.ends().expect("its end"));
    // Issued by the root, and chaining to it, on the day it was issued.
    let anchor =
        Certificate::read_pem(root.certificate().expect("pem").as_bytes()).expect("the root");
    let day = after(made, 336)
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    certificate::verify(
        &second,
        &[],
        &[anchor],
        Some(i64::try_from(day).expect("in range")),
    )
    .expect("issued by the root");
    let key = PrivateKey::read_pem(&second_key).expect("a key");
    assert!(second.certifies(&key));

    // The next day, with systemd there: the unit given the intermediate
    // restarted, and none other -- not the one given the root's certificate
    // alone, which did not change.
    let (restarted, restarts) = mpsc::channel();
    systemd(&bus, restarted);
    let said = lines(watch.look(after(made, 337)));
    assert_eq!(
        said,
        vec![
            "<5>atomos-keyring: asked systemd to restart signer.service, which takes the new \
             intermediate as it starts"
                .to_owned()
        ]
    );
    assert_eq!(
        restarts.recv_timeout(PATIENCE).expect("asked"),
        ("signer.service".to_owned(), "replace".to_owned())
    );
    assert!(
        restarts.try_recv().is_err(),
        "nothing else asked to restart"
    );

    // And then nothing, until the new one is thirty days from its end.
    assert_eq!(lines(watch.look(after(made, 338))), Vec::<String>::new());
    assert!(restarts.try_recv().is_err());
}

#[test]
fn the_root_is_said_to_end_every_day_from_sixty_days_before() {
    let made = SystemTime::now();
    let (vault, root) = vault_with_root(made);
    let ends = root.ends().expect("its end");
    let ten_years = u64::try_from(atomos_vault::authority::ROOT_DAYS).expect("positive");
    // Issued seventy days before the root ends: the intermediate ends with
    // it, and is never issued again, as another would too.
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, after(made, ten_years - 70)).expect("issued"),
    ));
    assert_eq!(
        issued.read().expect("read").validity().expect("valid").ends,
        ends
    );
    let mut watch = Watch::new(watched_table(), vault, issued, Some(NO_BUS.to_owned()));
    assert_eq!(
        lines(watch.look(after(made, ten_years - 61))),
        Vec::<String>::new()
    );
    for (day, says) in [
        (ten_years - 60, "in 60 days"),
        (ten_years - 59, "in 59 days"),
        (ten_years - 10, "in 10 days"),
        (ten_years + 1, "ended on"),
    ] {
        let said = lines(watch.look(after(made, day)));
        assert_eq!(said.len(), 1, "day {day}: {said:?}");
        assert!(
            said[0].starts_with("<2>atomos-keyring: the internal CA's root"),
            "{said:?}"
        );
        assert!(said[0].contains(says), "{says}: {said:?}");
        assert!(
            said[0].contains("`atomos vault rotate ca_root`"),
            "{said:?}"
        );
    }
}

#[test]
fn the_watch_kept_looks_at_once_and_again_after_its_period_and_says_what_it_sees() {
    // Q-202, a state transition: kept, the watch looks at the keyring's
    // start and again after each period, and says each look's lines -- here
    // a root that ends within sixty days, said as critical at every look --
    // until it is told to stop, which ends it. The oracle is the period:
    // each look said once, the next after it.
    let ten_years = u64::try_from(atomos_vault::authority::ROOT_DAYS).expect("positive");
    let made = SystemTime::now() - Duration::from_secs((ten_years - 30) * DAY);
    let (vault, _) = vault_with_root(made);
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, after(made, ten_years - 70)).expect("issued"),
    ));
    let every = Duration::from_millis(100);
    let watch =
        Watch::new(watched_table(), vault, issued, Some(NO_BUS.to_owned())).keeping(Periods {
            every,
            ..Periods::SHIPPED
        });
    let (said, saying) = mpsc::channel();
    let (stop, stopped) = mpsc::channel();
    let (ended, ending) = mpsc::channel();
    // Kept as the keyring keeps it, until it is told to stop.
    std::thread::spawn(move || {
        atomos_keyring::watch::keep(
            watch,
            move |priority, line| {
                // The test listens until it has the two looks it asks for.
                let _ = said.send((std::time::Instant::now(), lines(vec![(priority, line)])));
            },
            &stopped,
        );
        ended.send(()).expect("the test listens");
    });
    let (first, at_once) = saying.recv_timeout(PATIENCE).expect("the first look");
    let (second, again) = saying.recv_timeout(PATIENCE).expect("the next look");
    for said in [&at_once, &again] {
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("<2>atomos-keyring: the internal CA's root")
                && said[0].contains("in 30 days"),
            "{said:?}"
        );
    }
    assert!(second.duration_since(first) >= every);
    // Told to stop, it ends.
    stop.send(()).expect("the watch listens");
    assert_eq!(ending.recv_timeout(PATIENCE), Ok(()));
}

#[test]
fn the_watch_says_the_root_ends_when_the_claim_begins_to_fail() {
    assert_eq!(
        atomos_keyring::watch::WARNED,
        atomos_config::project::Trust::WARNED_DAYS
    );
}

#[test]
fn a_machine_given_nothing_of_the_ca_s_is_not_watched() {
    let made = SystemTime::now();
    let (vault, _) = vault_with_root(made);
    let mut table = Table::default();
    table
        .read("other", "give\tother.service\ttoken\ttoken\n")
        .expect("a table");
    let issued = Arc::new(RwLock::new(
        issue::issued(&table, &vault, made).expect("nothing to issue"),
    ));
    let mut watch = Watch::new(table, vault, issued, Some(NO_BUS.to_owned()));
    assert_eq!(lines(watch.look(after(made, 3_700))), Vec::<String>::new());
}

#[test]
fn the_long_run_s_periods_issue_again_within_the_hour_and_not_before() {
    let bus = systemd_s_bus("watch-short");
    let made = SystemTime::now();
    let (vault, _) = vault_with_root(made);
    let lasting = |vault: &Vault| {
        Arc::new(RwLock::new(
            issue::issued_lasting(&watched_table(), vault, made, Periods::SHORT.lasts)
                .expect("issued"),
        ))
    };
    let minutes = |minutes: u64| made + Duration::from_secs(minutes * 60);
    let again = "<5>atomos-keyring: issued the internal CA's servers' intermediate again";

    // An intermediate that ends an hour after it is issued: kept by the long
    // run's periods, nothing ten minutes in -- by an image's, which issue
    // again a month before the end, it is due at once.
    let issued = lasting(&vault);
    let first = issued.read().expect("read").validity().expect("valid");
    let mut watch = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        Arc::clone(&issued),
        Some(bus.address().to_owned()),
    )
    .keeping(Periods::SHORT);
    assert_eq!(lines(watch.look(minutes(10))), Vec::<String>::new());
    let mut shipped = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        lasting(&vault),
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
fn an_intermediate_issued_by_a_clock_since_set_back_is_issued_again_and_its_units_restarted() {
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
    let (vault, _) = vault_with_root(set);
    let issued = Arc::new(RwLock::new(
        issue::issued_lasting(&watched_table(), &vault, ahead, Periods::SHORT.lasts)
            .expect("issued"),
    ));
    let first = issued.read().expect("read").validity().expect("valid");
    assert_eq!(first.begins, seconds(ahead) - 60 * 60);
    let mut watch = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        Arc::clone(&issued),
        Some(bus.address().to_owned()),
    )
    .keeping(Periods::SHORT);

    // By the clock it was issued by, it serves on.
    assert_eq!(lines(watch.look(ahead)), Vec::<String>::new());

    // Set back, with no root to issue from: said as critical, and the one
    // there given on.
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let rootless = Arc::new(Vault::create(&passphrase, Cost::FLOOR).expect("a vault"));
    let mut unissuing = Watch::new(
        watched_table(),
        rootless,
        Arc::clone(&issued),
        Some(NO_BUS.to_owned()),
    )
    .keeping(Periods::SHORT);
    let said = lines(unissuing.look(set));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with(&format!(
            "<2>atomos-keyring: the internal CA's servers' intermediate begins only on {}: this \
             machine's clock was set back before it since it was issued, and another could not \
             be issued: ",
            atomos_vault::authority::written(first.begins)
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
                "<5>atomos-keyring: issued the internal CA's servers' intermediate again, as the \
                 one before begins only on {}: this machine's clock was set back before it since \
                 it was issued",
                atomos_vault::authority::written(first.begins)
            ),
            "<5>atomos-keyring: asked systemd to restart signer.service, which takes the new \
             intermediate as it starts"
                .to_owned(),
        ]
    );
    assert_eq!(
        restarts.recv_timeout(PATIENCE).expect("asked"),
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
fn an_intermediate_not_issued_again_is_said_to_end_as_critical() {
    let made = SystemTime::now();
    let (vault, _) = vault_with_root(made);
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, made).expect("issued"),
    ));
    let (first, first_key) = given(&issued);
    // The vault the watch issues from holds no root.
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let rootless = Arc::new(Vault::create(&passphrase, Cost::FLOOR).expect("a vault"));
    let mut watch = Watch::new(
        watched_table(),
        rootless,
        Arc::clone(&issued),
        Some(NO_BUS.to_owned()),
    );
    let said = lines(watch.look(after(made, 336)));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("<2>atomos-keyring: the internal CA's servers' intermediate ends on ")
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
    let pair = Root::made("office pair gw", "office.example.com", made).expect("a root");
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

    use atomos_keyring::runtime::{Kept, Place};

    let bus = systemd_s_bus("watch-kept");
    let made = SystemTime::now();
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let (vault, table, certificate) = a_member(&passphrase, made);
    let mut kept = Kept::open(
        Place::Memory,
        vault.runtime_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made");
    let (_, said) = issue::issued_or_kept(&table, &vault, &mut kept, made, 86_400);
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
    let (given, _) = issue::issued_or_kept(&table, &without, &mut kept, made, 86_400);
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
             new intermediate as it starts"
                .to_owned(),
        ]
    );
    assert_eq!(
        restarts.recv_timeout(PATIENCE).expect("asked"),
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
    // The kept one given, the authority back, and neither the runtime
    // vault's file writable nor systemd on the bus: what is issued again is
    // given all the same, its keeping said as a warning, and the member's
    // Kea said as critical to serve the certificate kept from before until
    // it is restarted.
    use std::sync::Mutex;

    use atomos_keyring::runtime::{FILE, Kept, Place};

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
        vault.runtime_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made");
    let (_, said) = issue::issued_or_kept(&table, &vault, &mut kept, made, 86_400);
    assert!(said.is_empty(), "{said:?}");
    let mut without = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    without
        .put("token", &SecretBox::new(Box::new(b"a token".to_vec())))
        .expect("put");
    let (given, _) = issue::issued_or_kept(&table, &without, &mut kept, made, 86_400);
    assert!(given.holds_a_kept_one() && given.watched());
    std::fs::remove_dir_all(&pool).expect("gone");
    let issued = Arc::new(RwLock::new(given));
    let mut watch = Watch::new(
        table,
        Arc::new(vault),
        Arc::clone(&issued),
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
