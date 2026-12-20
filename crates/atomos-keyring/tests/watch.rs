// SPDX-License-Identifier: Apache-2.0

//! The expiry watch (Q-162, Q-202) on a bus of its own, with a systemd of its
//! own: the intermediate issued again before it ends and given from then on,
//! the units given it restarted by asking systemd as systemd is asked -- and
//! asked for again where it did not answer -- and the root's end said every
//! day from sixty days before. The days go by as the watch is told the time.

mod common;

use std::sync::{Arc, RwLock, mpsc};
use std::time::{Duration, SystemTime};

use atomos_cryptography::password::Cost;
use atomos_journal::Priority;
use atomos_keyring::credentials::Table;
use atomos_keyring::issue::{self, Issued};
use atomos_keyring::periods::Periods;
use atomos_keyring::watch::Watch;
use atomos_testkit::timeout::Timeout;
use atomos_vault::Vault;
use atomos_vault::authority::{ENTRY, Root, SERVERS_CERTIFICATE, SERVERS_KEY};
use dbus::Message;
use dbus::channel::{MatchingReceiver as _, Sender as _};
use dbus::message::MatchRule;
use secrecy::{ExposeSecret as _, SecretBox};

use common::Bus;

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
    let address = bus.address.clone();
    let (there, is_there) = mpsc::channel();
    std::thread::spawn(move || {
        let connection = common::connected(&address);
        connection
            .request_name("org.freedesktop.systemd1", false, true, true)
            .expect("the name");
        connection.start_receive(
            MatchRule::new_method_call()
                .with_path("/org/freedesktop/systemd1")
                .with_interface("org.freedesktop.systemd1.Manager"),
            Box::new(move |call: Message, connection| {
                if call.member().as_deref() == Some("TryRestartUnit") {
                    let (unit, mode) = call.read2::<String, String>().expect("a unit and a mode");
                    let _ = restarted.send((unit, mode));
                    let job = dbus::Path::new("/org/freedesktop/systemd1/job/1").expect("a path");
                    let _ = connection.send(call.method_return().append1(job));
                }
                true
            }),
        );
        let _ = there.send(());
        // Until the bus goes, with the test.
        while connection.process(Duration::from_millis(100)).is_ok() {}
    });
    is_there.recv_timeout(PATIENCE).expect("systemd is there");
}

/// The intermediate given now, and its key.
fn given(issued: &RwLock<Issued>) -> (openssl::x509::X509, Vec<u8>) {
    let issued = issued.read().expect("not poisoned");
    let certificate = issued.get(SERVERS_CERTIFICATE).expect("given");
    let key = issued.get(SERVERS_KEY).expect("given");
    (
        openssl::x509::X509::from_pem(certificate.expose_secret()).expect("a certificate"),
        key.expose_secret().clone(),
    )
}

#[test]
fn the_intermediate_is_issued_again_before_it_ends_and_its_units_restarted() {
    let bus = Bus::start("watch-renewed");
    let made = SystemTime::now();
    let (vault, root) = vault_with_root(made);
    let issued = Arc::new(RwLock::new(
        issue::issued(&watched_table(), &vault, made).expect("issued"),
    ));
    let mut watch = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        Arc::clone(&issued),
        Some(bus.address.clone()),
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
    assert!(second.not_after() > first.not_after(), "lasting longer");
    let second_ends = issued.read().expect("read").validity().expect("valid");
    assert!(second_ends.ends > first_ends.ends);
    assert_eq!(second_ends.root_ends, root.ends().expect("its end"));
    assert!(
        second
            .verify(
                &openssl::x509::X509::from_pem(root.certificate().expect("pem").as_bytes())
                    .expect("the root")
                    .public_key()
                    .expect("its key")
            )
            .expect("checked"),
        "issued by the root"
    );
    let key = openssl::pkey::PKey::private_key_from_pem(&second_key).expect("a key");
    assert!(second.public_key().expect("its key").public_eq(&key));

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
    let mut watch = Watch::new(watched_table(), vault, issued, None);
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
    let mut watch = Watch::new(table, vault, issued, None);
    assert_eq!(lines(watch.look(after(made, 3_700))), Vec::<String>::new());
}

#[test]
fn the_long_run_s_periods_issue_again_within_the_hour_and_not_before() {
    let bus = Bus::start("watch-short");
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
        Some(bus.address.clone()),
    )
    .keeping(Periods::SHORT);
    assert_eq!(lines(watch.look(minutes(10))), Vec::<String>::new());
    let mut shipped = Watch::new(
        watched_table(),
        Arc::clone(&vault),
        lasting(&vault),
        Some(bus.address.clone()),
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
    // between two of chrony's starts, issued by it, and was stepped back --
    // and every client found what it served not yet valid.
    let bus = Bus::start("watch-set-back");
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
        Some(bus.address.clone()),
    )
    .keeping(Periods::SHORT);

    // By the clock it was issued by, it serves on.
    assert_eq!(lines(watch.look(ahead)), Vec::<String>::new());

    // Set back, with no root to issue from: said as critical, and the one
    // there given on.
    let passphrase: SecretBox<str> = SecretBox::new(Box::from("a long passphrase"));
    let rootless = Arc::new(Vault::create(&passphrase, Cost::FLOOR).expect("a vault"));
    let mut unissuing =
        Watch::new(watched_table(), rootless, Arc::clone(&issued), None).keeping(Periods::SHORT);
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
        certificate.not_before()
            < openssl::asn1::Asn1Time::from_unix(seconds(set)).expect("a time"),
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
    let mut watch = Watch::new(watched_table(), rootless, Arc::clone(&issued), None);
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
    assert_eq!(still.to_der().expect("der"), first.to_der().expect("der"));
    assert_eq!(still_key, first_key);
}
