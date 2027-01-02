// SPDX-License-Identifier: Apache-2.0

//! A machine that ships its journal (roadmap M7.5, decision 0122): its
//! project naming a receiver the test stands up on the host, which asks the
//! machine for a certificate of the project's internal CA -- and the records
//! it took, read back with the shipper's own reader, each entry by the
//! sequence journald numbered it in.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_node::journal::file::Entry;
use atomos_node::otlp::{self, Record, Request, Value};
use atomos_node::records::{UID, uid};
use atomos_node::selection::{Withheld, shipped};
use atomos_qemu::machine::{Card, Network};
use atomos_testkit::qemu::{Machine, Said, booted_from, card, credential, described, plain};
use atomos_testkit::received::Received;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::building::{
    aired_afresh, built_answering, enrolled_firmware, its_raw_disk, laying, setup_credential,
    started_from,
};
use super::kept::{machine_vault, vault_secret, with_ssh_forwarded};
use super::login::logged_in_as;
use super::vaulted::{PASSPHRASE, admitted, atomos_stored};
use crate::common::fixtures::edited;

/// The project of a virtual machine whose vault opens at boot and which
/// ships its journal.
const SHIPPED: &str = "data/machines/shipped";

/// Its machine's file.
const MACHINE: &str = "shipped.atomos.yaml";

/// The receiver's name under the fixture's domain, its certificate's
/// subject: the project's CA certifies names under the domain alone, never
/// an address -- the test image names it at the host, where the test
/// stands it.
const RECEIVER: &str = "telemetry.shipped.example.com";

/// The receiver the fixture's project names, in whose place the test
/// writes its own port.
const NAMED: &str = "https://telemetry.shipped.example.com:4318";

/// The security receiver's name under the fixture's domain, where a test
/// names one (roadmap M7.55): a SIEM of the test's own, on the host too.
const SIEM: &str = "siem.shipped.example.com";

/// What the shipper says, at a warning, when the receiver did not take a
/// batch: once, as the receiver stops taking it.
pub(crate) const WAITED: &str =
    "the receiver did not take the journal, which waits on the machine until it does";

/// What it says, at a notice, when the receiver takes the journal again.
pub(crate) const RESUMED: &str = "the receiver takes the journal again";

/// The journal's field naming the program an entry is from.
const IDENTIFIER: &str = "SYSLOG_IDENTIFIER";

/// The program the shipper says its own lines as.
const SHIPPER: &str = "atomos-node";

/// When, after the receiver went away, root logs in -- which the system
/// says -- and the machine's cable is pulled for [`PULLED`].
const PULLED_AFTER: Duration = Duration::from_secs(10);

/// How long the cable stays pulled.
const PULLED: Duration = Duration::from_secs(3);

/// How long the receiver stays away after the cable is plugged in again:
/// forty seconds away in all, for the shipper to ask it several times, its
/// backoff doubling from a second.
const AWAY_AFTER: Duration = Duration::from_secs(27);

/// What tells the guest's clock from the host's at either end of the
/// outage: the guest's is its hypervisor's.
const MARGIN: Duration = Duration::from_secs(5);

/// The shipping machine's one card, in the slot its file names: on QEMU's
/// user network `network`, where the host is the receiver -- and a port of
/// the host's forwarded to its sshd.
pub(crate) fn shipped_card(network: Network) -> Card {
    card("52:54:00:00:0b:01", Some(0x10), network)
}

/// A certificate of another authority than the project's for the
/// receiver's name, and its key: the test world's, which a test image's
/// shipper's store is told beside the machine's own -- an authority it
/// would take the receiver by, did it ask its store.
pub(crate) fn certified_by_the_world() -> (String, String) {
    let world = atomos_engine::world::signed(SystemTime::now(), &[RECEIVER.to_owned()])
        .expect("the world's certificate");
    let key = world
        .clock
        .find("-----BEGIN PRIVATE KEY-----")
        .expect("the certificate's key beside it");
    let (certificate, key) = world.clock.split_at(key);
    (certificate.to_owned(), key.to_owned())
}

/// The root of another project's internal CA, made for the occasion: one
/// that issued the machine nothing.
pub(crate) fn another_project_s_root() -> String {
    atomos_pki::authority::Root::made("elsewhere", "elsewhere.example.com", SystemTime::now())
        .and_then(|root| root.certificate())
        .expect("another project's root")
}

/// What a build of the shipping machine leaves a test: the machine's own
/// passphrase, which its hypervisor is handed, and its own vault, which the
/// stand-in for atomos Setup derives its unlock key from, its project's root, which a
/// receiver asks the machine's certificate to be issued by, and the
/// receiver's own certificate, which the project's CA issued.
pub(crate) struct Built {
    /// The machine's passphrase.
    pub(crate) own: String,
    /// The machine's own vault, as its images carry it.
    pub(crate) vault: String,
    /// The root of the project's internal CA, PEM.
    pub(crate) roots: String,
    /// The receiver's certificate, the chain above it and its key, PEM: of
    /// the project's CA, for its name under the project's domain -- the one
    /// the shipper takes it by.
    pub(crate) receiver: (String, String),
    /// The security receiver's, likewise, where the project names one.
    pub(crate) siem: Option<(String, String)>,
}

/// The fixture's project in `at`, shipping to the receiver's name at
/// `port` -- the test's own, on the host -- with an administrator
/// admitted, the machine joining a WLAN besides, which the test stands for
/// ([`WLAN`]) -- its project names it with its name and the passphrase its
/// vault holds, its site the country its radio is told, and its file binds
/// it to its radio ([`shipping_started_on_a_wlan`]) --, built: the build
/// makes the project's vault, its CA root and the machine's certificate,
/// which it keeps beside the project's keys, public.
pub(crate) fn shipping_built_on_a_wlan(at: &Path, port: u16) -> Built {
    built_shipping(at, port, None, true)
}

/// The same, the project naming a security receiver as well, at
/// [`SIEM`]'s name on `security`, the test's own port (roadmap M7.55) --
/// its finding `receiver-outside-retention` acknowledged as `atomos
/// validate` says it to copy.
pub(crate) fn securing_built(at: &Path, port: u16, security: u16) -> Built {
    built_shipping(at, port, Some(security), false)
}

/// [`shipping_built_on_a_wlan`] and [`securing_built`]: the security
/// receiver at `security` where it is one, and the WLAN where `wlan`.
fn built_shipping(at: &Path, port: u16, security: Option<u16>, wlan: bool) -> Built {
    std::fs::create_dir_all(at).expect("a directory for the project");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join(SHIPPED);
    let project = std::fs::read_to_string(fixture.join(atomos_config::project::FILE))
        .expect("the fixture's project");
    let secured = security.map_or_else(String::new, |security| {
        format!("  security:\n    to: https://{SIEM}:{security}\n")
    });
    let project = edited(
        &project,
        &format!("  to: {NAMED}\n"),
        &format!("  to: https://{RECEIVER}:{port}\n{secured}"),
    );
    let own = std::fs::read_to_string(fixture.join(MACHINE)).expect("the machine's file");
    let (project, own) = if wlan {
        (
            edited(
                &edited(
                    &project,
                    "    timezone: UTC\n",
                    "    timezone: UTC\n    country: DE\n",
                ),
                "    internet: none\n",
                &format!(
                    "    internet: none\n  - name: {WLAN}\n    internet: none\n    wifi:\n      \
                     ssid: {SSID}\n      passphrase: vault:{WLAN}-wifi\n"
                ),
            ),
            edited(
                &own,
                "    tagged: false\n",
                &format!(
                    "    tagged: false\n  - network: {WLAN}\n    socket: {RADIO}\n\nhardware: [wifi]\n"
                ),
            ),
        )
    } else {
        (project, own)
    };
    std::fs::write(at.join(atomos_config::project::FILE), project).expect("the project");
    let machine = at.join(MACHINE);
    std::fs::write(&machine, own).expect("the machine");
    admitted(at.as_os_str());
    if wlan {
        atomos_stored(
            (machine.as_os_str(), &format!("{WLAN}-wifi")),
            WLAN_PASSPHRASE,
        );
    }
    if security.is_some() {
        crate::common::administrator::acknowledging(
            at,
            MACHINE,
            &[crate::common::administrator::Acknowledged {
                warning: "receiver-outside-retention",
                because: "the test's SIEM keeps nothing past the test",
            }],
        );
    }
    built_answering(
        at,
        &machine.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    its_raw_disk(at);
    let own = vault_secret(at, "machines/shipped/passphrase");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    let keys = at.join("atomos.project.keys");
    let issued = std::fs::read_to_string(keys.join("telemetry-shipped.crt"))
        .expect("the machine's certificate");
    assert!(issued.contains("-----BEGIN CERTIFICATE-----"), "{issued}");
    // The receiver certified as the project's own: by an issuing
    // intermediate of the root the build made in the vault's compartment
    // signing/ca_root (Q-485).
    let root =
        atomos_pki::authority::Root::read(vault_secret(at, "signing/ca_root/key").as_bytes())
            .expect("the project's CA root");
    let now = SystemTime::now();
    let receiver = root
        .issuing(now)
        .and_then(|servers| servers.server(&[RECEIVER], now, i64::MAX))
        .expect("the receiver's certificate");
    let siem = security.map(|_| {
        let siem = root
            .issuing(now)
            .and_then(|servers| servers.server(&[SIEM], now, i64::MAX))
            .expect("the security receiver's certificate");
        (
            siem.certificate().to_owned(),
            siem.key().expose_secret().to_owned(),
        )
    });
    Built {
        own,
        vault: machine_vault(at, "shipped"),
        roots: std::fs::read_to_string(keys.join("ca-root.crt"))
            .expect("the project's CA root, which the build made"),
        receiver: (
            receiver.certificate().to_owned(),
            receiver.key().expose_secret().to_owned(),
        ),
        siem,
    }
}

/// The shipping machine built in `at` ([`securing_built`], which left
/// `built`), its test image laying `laid` over its root at boot where there
/// is anything to lay ([`laying`]), started on QEMU's user network -- where
/// the host is its receivers -- in 2 GiB, with its sshd forwarded: the
/// machine, and the host's port of its sshd.
pub(crate) fn shipping_started(
    at: &Path,
    built: &Built,
    laid: &[atomos_test_image::fitting::Laid],
) -> (Machine, u16) {
    if !laid.is_empty() {
        laying(at, &at.join(MACHINE), laid);
    }
    booted_on_its_networks(at, built, None)
}

/// The shipping machine built in `at` on a WLAN ([`shipping_built_on_a_wlan`],
/// which left `built`), started as [`shipping_started`] starts it, its test
/// image fitted with the WLAN's access point ([`aired`]) -- the test's own,
/// on a simulated radio beside the machine's, bridged to the wire the test
/// gives it, on which QEMU's DHCP stands for the network's
/// ([`wlan_network`]).
pub(crate) fn shipping_started_on_a_wlan(at: &Path, built: &Built) -> (Machine, u16) {
    aired_afresh(at, &at.join(MACHINE), &[aired()]);
    booted_on_its_networks(at, built, Some(&card(WIRE, Some(0x11), wlan_network())))
}

/// The shipping machine built in `at`, which left `built`, started on
/// QEMU's user network with its sshd forwarded, the access point's wire
/// beside it where it is one.
fn booted_on_its_networks(at: &Path, built: &Built, wire: Option<&Card>) -> (Machine, u16) {
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &atomos_qemu::machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(at))],
                cards: std::iter::once(shipped_card(network))
                    .chain(wire.cloned())
                    .collect(),
                // Beside its passphrase, the image's key the stand-in for
                // atomos Setup installs its vault with at the first start
                // (D-20261224-0120).
                credentials: vec![
                    credential("atomos.vault", &built.own),
                    setup_credential(at, &built.vault, &built.own),
                ],
                ..described(at)
            },
        )
    })
}

/// Every request `received` answered with 200, read as the shipper wrote
/// it, in the order it took them.
fn requests(received: &Received) -> Vec<Request> {
    received
        .bodies(atomos_node::settings::LOGS)
        .iter()
        .filter(|(status, _)| *status == 200)
        .map(|(_, body)| otlp::request::read(body).expect("a request the shipper wrote"))
        .collect()
}

/// Every record `received` took, in order.
fn records(received: &Received) -> Vec<Record> {
    requests(received)
        .into_iter()
        .flat_map(|request| request.records)
        .collect()
}

/// The text of `record`'s attribute `key`, where it has one.
pub(crate) fn attribute<'a>(record: &'a Record, key: &str) -> Option<&'a str> {
    record
        .attributes
        .iter()
        .find_map(|(name, value)| match value {
            Value::String(text) if name == key => Some(text.as_str()),
            _ => None,
        })
}

/// The number of `record`'s attribute `key`, where it has one: an OCSF
/// class's numbers are integers (roadmap M7.55).
pub(crate) fn integer_attribute(record: &Record, key: &str) -> Option<i64> {
    record
        .attributes
        .iter()
        .find_map(|(name, value)| match value {
            Value::Int(number) if name == key => Some(*number),
            _ => None,
        })
}

/// Each of `units` runs under its ceiling, as the machine said in `said`:
/// its claims `hardening:confined/<unit>` and `hardening:running/<unit>`
/// answered.
pub(crate) fn each_runs_confined(said: &Said, units: &[&str]) {
    let reported = super::booted::reported(said);
    for unit in units {
        for claim in [
            format!("hardening:confined/{unit}"),
            format!("hardening:running/{unit}"),
        ] {
            assert!(
                reported
                    .iter()
                    .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
                "{claim} was not answered:\n{}",
                tail(said)
            );
        }
    }
}

/// Every record of `events` is an event of the OCSF class `class` (roadmap
/// M7.55), and names the entry it is: its `ocsf.metadata.uid` is its
/// [`UID`].
pub(crate) fn every_record_is_an_event_of(events: &[Record], class: i64) {
    for event in events {
        assert_eq!(
            integer_attribute(event, "ocsf.class_uid"),
            Some(class),
            "a record of no class of the table: {event:?}"
        );
        let named = attribute(event, "ocsf.metadata.uid");
        assert!(
            named.is_some() && named == attribute(event, UID),
            "{event:?}"
        );
    }
}

/// Whether `record` is the shipper's own line.
fn the_shipper_s(record: &Record) -> bool {
    attribute(record, IDENTIFIER) == Some(SHIPPER)
}

/// The records of `records` the shipper said itself, whose text holds
/// `text`.
pub(crate) fn shipper_said<'a>(records: &'a [Record], text: &str) -> Vec<&'a Record> {
    records
        .iter()
        .filter(|record| {
            the_shipper_s(record)
                && match &record.body {
                    Value::String(said) => said.contains(text),
                    Value::Int(said) => said.to_string().contains(text),
                    Value::Bytes(said) => String::from_utf8_lossy(said).contains(text),
                }
        })
        .collect()
}

/// `moment` in nanoseconds since 1970, as a record's times are.
pub(crate) fn nanoseconds(moment: SystemTime) -> u64 {
    moment.duration_since(UNIX_EPOCH).map_or(0, |since| {
        u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
    })
}

/// Every request `received` took is the machine's: the resource names it.
pub(crate) fn every_request_names_the_machine(received: &Received) {
    let named = Value::String("shipped".to_owned());
    for request in requests(received) {
        assert!(
            request
                .resource
                .iter()
                .any(|(name, value)| name == "host.name" && *value == named),
            "{:?}",
            request.resource
        );
    }
}

/// Waits until `enough` holds of what `received` took, or `patience` is
/// over, and fails with what `machine` said then: what it took, and how
/// long the wait was.
pub(crate) fn taken_until(
    received: &Received,
    machine: &Machine,
    patience: Duration,
    (what, enough): (&str, impl Fn(&[Record]) -> bool),
) -> (Vec<Record>, Duration) {
    let started = Instant::now();
    loop {
        let records = records(received);
        if enough(&records) {
            return (records, started.elapsed());
        }
        assert!(
            started.elapsed() < patience,
            "{what} within {patience:?}: {} records taken, {} connections refused\n{}",
            records.len(),
            received.refused(),
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): what the receiver took, until it is enough, read again every half second; the event it should wait on instead: the receiver's own word of each request it takes, a condition variable atomos_testkit::received signals as it records one"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Waits until `received` counted more connections refused -- by itself
/// or by the client, a handshake that did not complete -- than `before`,
/// or `patience` is over, and fails with what `machine` said then: how long
/// the wait was.
pub(crate) fn refused_within(
    received: &Received,
    machine: &Machine,
    (before, patience): (usize, Duration),
) -> Duration {
    let started = Instant::now();
    assert!(
        received.refused_within(before + 1, patience) > before,
        "no more than {before} connections refused within {patience:?}\n{}",
        tail(&plain(&machine.said()))
    );
    started.elapsed()
}

/// The receiver `received` away, `machine` writing on meanwhile -- root's
/// login through `port` with `key`, which the system says (NetworkManager's
/// word of the cable pulled and plugged in again stays on a machine that
/// learns its network, REQ-OBSERVE-394), and the shipper's own warning --
/// and back on its port, `taken` the records it had taken before: once the
/// shipper says it takes the journal again, what the machine wrote while it
/// was away is among what was taken after. Answers how long it was away,
/// and how long after it was back the shipper said it takes the journal
/// again. Root is waited for until `machine` lets it in, first.
pub(crate) fn away_and_back(
    received: &mut Received,
    machine: &Machine,
    taken: usize,
    (port, key): (u16, &Path),
) -> (Duration, Duration) {
    super::vm::root_logs_in(machine, port, key);
    let away_at = SystemTime::now();
    received.away();
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): ten seconds with the receiver away before the cable is pulled, for the shipper to be refused and warn while it is away; the event it should wait on instead: the receiver's refusal of the shipper's connection and the shipper's warning after it -- a condition variable atomos_testkit::received signals as it records a refusal, and the serial log's IN_MODIFY"
    )]
    std::thread::sleep(PULLED_AFTER);
    // Root's login, which the system says.
    let (logged_in, said) = logged_in_as("root", port, key, "true");
    assert!(
        logged_in,
        "root was not let in while the receiver was away: {said}"
    );
    machine.cable(0, false).expect("the cable pulled");
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): three seconds with the cable out, for NetworkManager to say the carrier is lost; the event it should wait on instead: NetworkManager's carrier-lost line on the serial console, the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
    )]
    std::thread::sleep(PULLED);
    machine.cable(0, true).expect("the cable plugged in again");
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): twenty-seven seconds more with the receiver away, for the shipper to ask it several times, its backoff doubling from a second; the event it should wait on instead: the receiver's count of refused connections reaching those asks, a condition variable atomos_testkit::received signals as it records each"
    )]
    std::thread::sleep(AWAY_AFTER);
    let back_at = SystemTime::now();
    received.back();
    let (after, caught_up) = taken_until(
        received,
        machine,
        Timeout::Boot.duration(),
        (
            "the receiver takes the journal again, after it was away",
            |records: &[_]| shipper_said(records, RESUMED).len() >= 2,
        ),
    );
    let during = |record: &&Record| {
        record.observed_time_unix_nano > nanoseconds(away_at + MARGIN)
            && record.observed_time_unix_nano < nanoseconds(back_at - MARGIN)
    };
    let meanwhile: Vec<&Record> = after[taken..].iter().filter(during).collect();
    let since = |records: &[Record]| {
        format!(
            "away {:?}, back after {:?}:\n{}",
            nanoseconds(away_at),
            back_at.duration_since(away_at).unwrap_or_default(),
            said_since(records, away_at)
        )
    };
    assert!(
        meanwhile.iter().any(|record| !the_shipper_s(record)),
        "nothing the machine wrote while the receiver was away was taken; {}",
        since(&after[taken..])
    );
    // The shipper's warning, the first time it asked and was not answered:
    // at once where it had something to send as the receiver went away,
    // and so taken after its notice of the receiver that refused it --
    // which is in what was taken before -- and said before it was back.
    assert!(
        shipper_said(&after[taken..], WAITED)
            .iter()
            .any(|record| record.observed_time_unix_nano < nanoseconds(back_at)),
        "the shipper said nothing of the receiver that was away; {}",
        since(&after[taken..])
    );
    (
        back_at.duration_since(away_at).unwrap_or_default(),
        caught_up,
    )
}

/// `records` a line each, as a person reads what failed: when journald
/// received each, in seconds from `since` by the host's clock, the program,
/// and what it said.
fn said_since(records: &[Record], since: SystemTime) -> String {
    use std::fmt::Write as _;

    let since = nanoseconds(since);
    let mut out = String::new();
    for record in records {
        let at = i128::from(record.observed_time_unix_nano) - i128::from(since);
        let said = match &record.body {
            Value::String(said) => said.clone(),
            Value::Int(said) => said.to_string(),
            Value::Bytes(said) => String::from_utf8_lossy(said).into_owned(),
        };
        let _ = writeln!(
            out,
            "{:+.1} s {}: {said}",
            // Tenths of a second, for a person's eye.
            f64::from(i32::try_from(at / 100_000_000).unwrap_or(i32::MAX)) / 10.0,
            attribute(record, IDENTIFIER).unwrap_or("-")
        );
    }
    out
}

/// The address QEMU's user network hands the machine by DHCP on its wire,
/// the first of its leases (QEMU's `dhcpstart`): what the machine learns on
/// `lan`, beside the WLAN's ([`WLAN_LEASE`]).
const LEASE: &str = "10.0.2.15";

/// The WLAN the shipping machine joins where a test has it learn one, by
/// its name in the project: somebody else's, which the internet is not on.
const WLAN: &str = "cafe";

/// The name its access point broadcasts: what no line of the machine's
/// says but of what it learnt.
const SSID: &str = "Leasequiet Harbour Cafe";

/// What the access point lets in with, which the project's vault holds for
/// the network.
const WLAN_PASSPHRASE: &str = "the harbour cafe's passphrase";

/// The radio the machine's file binds the WLAN to, by its hardware address,
/// which the test's simulated radio takes on.
const RADIO: &str = "3c:22:fb:5a:10:01";

/// The card the test gives the machine for the access point's wire, which
/// the access point the test stands for takes for its own.
const WIRE: &str = "52:54:00:00:0b:02";

/// The network QEMU stands for on the access point's wire, of an address no
/// other network of the test has: its DHCP hands the machine
/// [`WLAN_LEASE`], its router is [`WLAN_GATEWAY`] and its name server
/// [`WLAN_NAME_SERVER`] (QEMU's `net/slirp.c`).
fn wlan_network() -> Network {
    Network::User {
        forwards: Vec::new(),
        address: atomos_qemu::machine::StaticAddress::new([10, 213, 47, 1].into(), 24),
    }
}

/// The lease the WLAN's DHCP hands the machine: the sixteenth address of
/// [`wlan_network`].
const WLAN_LEASE: &str = "10.213.47.15";

/// The WLAN's router: its second address.
const WLAN_GATEWAY: &str = "10.213.47.2";

/// The WLAN's name server: its third address.
const WLAN_NAME_SERVER: &str = "10.213.47.3";

/// The access point's address (its BSSID): the test's second simulated
/// radio's, which it stands on the air with.
fn access_point() -> String {
    atomos_test_image::fitting::simulated_radio(1)
}

/// The WLAN the test stands for, as the test image is fitted with it.
fn aired() -> atomos_test_image::fitting::Aired<'static> {
    atomos_test_image::fitting::Aired {
        network: WLAN,
        port: Some(RADIO),
        ssid: SSID,
        passphrase: WLAN_PASSPHRASE,
        wire: WIRE,
    }
}

/// The programs that manage the shipping machine's networks in another's
/// words, by their units and their names, as its build names them: the
/// machine learns its networks, whose addresses DHCP hands it.
const WITHHELD: [(&str, &str); 2] = [
    ("NetworkManager.service", "NetworkManager"),
    ("wpa_supplicant.service", "wpa_supplicant"),
];

/// What the shipping machine's settings keep on it: the programs of
/// [`WITHHELD`], the kernel's lines below a warning, its martian lines, its
/// crash records and the firewall's lines -- those of a machine that
/// learns its networks, as the build writes them (atomos-modules' tests
/// hold the build to it).
fn learnt() -> Withheld {
    Withheld::of(
        WITHHELD.map(|(unit, _)| unit.to_owned()),
        WITHHELD.map(|(_, name)| name.to_owned()),
    )
    .and_the_kernel()
    .and_the_firewall(atomos_config::filtering::FIREWALL_SAID.map(str::to_owned))
}

/// The router QEMU stands for on `lan`: its second address, which is the
/// host's, where the receiver stands too.
const GATEWAY: &str = "10.0.2.2";

/// The programs whose lines may name the machine's addresses on `lan` and
/// its router there, each with its carrier: sshd says the addresses of a
/// login's connection at `info` and `VERBOSE`, as the system's -- the block
/// personalstays keeps a login's addresses on the machine (the
/// coordinator's ruling of 2027-01-01, 13:40). Nothing of the WLAN is
/// among what they could name: the test logs in by `lan` alone.
const NAMING_THE_LAN: [(&str, &str); 2] =
    [("sshd", "personalstays"), ("sshd-session", "personalstays")];

/// The name the test image's own daemon says its lines under -- as it
/// answers the claims, and as the access point it stands for
/// (`atomos-test-radios.service`), which say the WLAN's name and the
/// machine's leases as they stand it up and test it: no image that ships
/// carries either. By its name, which a line of its stream always carries,
/// not its slice, which journald reads from the process as the line arrives
/// and may not find (the claim's second run, 2027-01-01).
const THE_TEST_S: &str = "atomos-testd";

/// Where the machine was stays on it (decision 0160, REQ-OBSERVE-394): it
/// joined the WLAN the test stands for, named [`SSID`], by the access
/// point [`access_point`], and took [`WLAN_LEASE`] there; and it took
/// [`LEASE`] on `lan` by [`GATEWAY`]. Read from the journal `machine` hands
/// out as journald writes it (docs/boot/testd.md), by the harness's port,
/// no shell, the test image's own units aside ([`THE_TEST_S`]): lines name
/// each of them, each of which today's selection, which withholds nothing,
/// would send -- the breaker, judged by that very function -- and the
/// machine's selection keeps, but sshd's on `lan` ([`NAMING_THE_LAN`]); and
/// once `received` has taken the journal past the last of them, no record
/// it took names any of them, nor the WLAN's router [`WLAN_GATEWAY`] or its
/// name server [`WLAN_NAME_SERVER`] -- which no line of the machine's
/// names --, in its text or any attribute, but sshd's of `lan`'s. Answers
/// how many lines of the machine's named where it was.
pub(crate) fn where_it_was_stays_on_it(received: &Received, machine: &Machine) -> usize {
    let bssid = access_point();
    let learnt_there = [SSID, bssid.as_str(), WLAN_LEASE];
    let on_lan = [LEASE, GATEWAY];
    let entries: Vec<Entry> = atomos_journal_export::forwarded(&machine.journal())
        .into_iter()
        .map(|exported| Entry {
            sequence: [0; 16],
            seqnum: 0,
            realtime: exported
                .text("__REALTIME_TIMESTAMP")
                .and_then(|realtime| realtime.parse().ok())
                .unwrap_or_default(),
            monotonic: exported.since_the_boot().unwrap_or_default(),
            boot_id: [0; 16],
            fields: exported
                .fields
                .into_iter()
                .filter(|field| !field.name.starts_with(b"__"))
                .map(|field| {
                    (
                        String::from_utf8_lossy(&field.name).into_owned(),
                        field.value,
                    )
                })
                .collect(),
            unread: Vec::new(),
        })
        .filter(|entry| entry.field(IDENTIFIER) != Some(THE_TEST_S.as_bytes()))
        .collect();
    let names = |entry: &Entry, place: &str| {
        entry
            .fields
            .iter()
            .any(|(_, value)| String::from_utf8_lossy(value).contains(place))
    };
    let sshd_s = |identifier: Option<&[u8]>| {
        NAMING_THE_LAN
            .iter()
            .any(|(program, _)| identifier == Some(program.as_bytes()))
    };
    let mut last = 0;
    let mut naming = 0;
    for place in learnt_there.into_iter().chain(on_lan) {
        let said: Vec<&Entry> = entries.iter().filter(|entry| names(entry, place)).collect();
        assert!(
            said.iter()
                .any(|entry| shipped(entry, &Withheld::default())),
            "no line of the machine's journal that today's selection sends names {place:?}"
        );
        for entry in &said {
            assert!(
                !shipped(entry, &learnt())
                    || (on_lan.contains(&place) && sshd_s(entry.field(IDENTIFIER))),
                "{place:?}: {entry:?}"
            );
        }
        last = said.iter().map(|entry| entry.realtime).fold(last, u64::max);
        naming += said.len();
    }
    // Taken past the last of them: the shipper sends the journal in its
    // order, so that what it would have sent of them it had.
    let (records, _) = taken_until(
        received,
        machine,
        Timeout::Boot.duration(),
        (
            "the journal taken past where the machine was",
            |records: &[Record]| {
                records
                    .iter()
                    .any(|record| record.observed_time_unix_nano > last.saturating_mul(1000))
            },
        ),
    );
    for record in records
        .iter()
        .filter(|record| attribute(record, IDENTIFIER) != Some(THE_TEST_S))
    {
        let carried = sshd_s(attribute(record, IDENTIFIER).map(str::as_bytes));
        for place in learnt_there
            .into_iter()
            .chain([WLAN_GATEWAY, WLAN_NAME_SERVER])
        {
            assert!(
                !record_names(record, place),
                "a record names {place:?}: {record:?}"
            );
        }
        for place in on_lan {
            assert!(
                carried || !record_names(record, place),
                "a record names {place:?}: {record:?}"
            );
        }
    }
    naming
}

/// Whether `record` holds `text`: in its body, or in any attribute.
fn record_names(record: &Record, text: &str) -> bool {
    let holds = |value: &Value| match value {
        Value::String(said) => said.contains(text),
        Value::Bytes(said) => String::from_utf8_lossy(said).contains(text),
        Value::Int(_) => false,
    };
    holds(&record.body) || record.attributes.iter().any(|(_, value)| holds(value))
}

/// The machine's journal as it holds it, read as root through `port` with
/// `key`: each of journald's files in its directory -- in memory, under the
/// machine's ID, where the shipper reads it -- each entry in the order the
/// files are listed. An entry journald is still writing at the end of a
/// file is not among them.
fn journal_entries(port: u16, key: &Path) -> Vec<Entry> {
    let directory = "/run/log/journal/$(cat /etc/machine-id)";
    let (listed, names) = logged_in_as("root", port, key, &format!("ls {directory}"));
    assert!(listed, "the journal's directory was not listed: {names}");
    let mut entries = Vec::new();
    for name in names
        .split_whitespace()
        .filter(|name| name.ends_with(".journal"))
    {
        let read = super::login::output_as(
            "root",
            port,
            key,
            &format!("cat {directory}/{name}"),
            Timeout::Scenario,
        );
        let mut file = atomos_node::journal::file::File::open(read.as_slice())
            .unwrap_or_else(|why| panic!("{name} is no journal: {why}"));
        for index in 0..file.entries() {
            // The last, where journald was writing it as it was read.
            let Ok(entry) = file.entry(index) else {
                break;
            };
            entries.push(entry);
        }
    }
    entries
}

/// The machine's journal as it holds it ([`journal_entries`]), each entry
/// by its name, and whether the shipper's own selection lets it leave the
/// machine, as the build tells it ([`learnt`]).
fn journal_held(port: u16, key: &Path) -> BTreeMap<String, bool> {
    journal_entries(port, key)
        .iter()
        .map(|entry| (uid(entry), shipped(entry, &learnt())))
        .collect()
}

/// What `received` took held to the machine's journal, read as root
/// through `port` with `key`: every entry the shipper's own selection lets
/// leave the machine, taken exactly once, up to the last of each sequence
/// taken -- what journald wrote after it the shipper had not sent yet --
/// none it keeps on the machine, and none the journal does not hold.
/// Answers how many entries were taken, and how many the selection kept on
/// the machine. Root is waited for until `machine` lets it in.
pub(crate) fn as_the_journal_holds(
    received: &Received,
    machine: &Machine,
    port: u16,
    key: &Path,
) -> (usize, usize) {
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in_as("root", port, key, "true").0 {
        assert!(
            Instant::now() < until,
            "root could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): root's login over ssh, asked again every three seconds; the event it should wait on instead: sshd's readiness as the guest says it -- `Started ssh.service`, its unit's READY=1, on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once) -- after which the login is asked once"
        )]
        std::thread::sleep(Duration::from_secs(3));
    }
    let records = records(received);
    let mut taken: BTreeMap<String, usize> = BTreeMap::new();
    let mut highest: BTreeMap<String, u64> = BTreeMap::new();
    for record in &records {
        let named =
            attribute(record, UID).unwrap_or_else(|| panic!("a record without {UID}: {record:?}"));
        *taken.entry(named.to_owned()).or_default() += 1;
        let (sequence, number) = named
            .split_once('-')
            .unwrap_or_else(|| panic!("{named:?} is no sequence and number"));
        let number = u64::from_str_radix(number, 16)
            .unwrap_or_else(|_| panic!("{named:?}'s number is not hexadecimal"));
        let last = highest.entry(sequence.to_owned()).or_default();
        *last = (*last).max(number);
    }
    assert_ne!(taken.len(), 0, "nothing taken");
    let held = journal_held(port, key);
    let within = |named: &str| {
        named.split_once('-').is_some_and(|(sequence, number)| {
            u64::from_str_radix(number, 16)
                .is_ok_and(|number| highest.get(sequence).is_some_and(|last| number <= *last))
        })
    };
    let lost: Vec<&String> = held
        .iter()
        .filter(|(named, leaves)| **leaves && within(named) && !taken.contains_key(*named))
        .map(|(named, _)| named)
        .collect();
    assert_eq!(lost, Vec::<&String>::new(), "lost of {} taken", taken.len());
    let twice: Vec<(&String, &usize)> = taken.iter().filter(|(_, times)| **times > 1).collect();
    assert_eq!(
        twice,
        Vec::<(&String, &usize)>::new(),
        "taken more than once"
    );
    let kept: Vec<&String> = held
        .iter()
        .filter(|(_, leaves)| !**leaves)
        .map(|(named, _)| named)
        .collect();
    let unheld: Vec<&String> = taken
        .keys()
        .filter(|named| held.get(*named) != Some(&true))
        .collect();
    assert_eq!(
        unheld,
        Vec::<&String>::new(),
        "taken, and either kept on the machine by the selection or not in its journal at all"
    );
    (taken.len(), kept.len())
}
