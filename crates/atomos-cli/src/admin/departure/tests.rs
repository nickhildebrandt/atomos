// SPDX-License-Identifier: Apache-2.0

//! The tests of a departure from the project's vault: the one table, the act
//! on a vault in memory, the record's next steps and what `atomos publish`
//! proves done -- beside the module, which they reach into.

use std::collections::{BTreeMap, BTreeSet};

use atomos_cryptography::policy::keys::KeyKind;
use atomos_secret::Buffer;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::compartment::{Compartment, Signing};
use atomos_vault::departure::{Leaver, Open, Subject};
use atomos_vault::generation::Generation;
use atomos_vault::project::Vault;

use super::{
    Derives, Held, Plan, Treatment, awaiting, closed, departed, next_step, planned, proven,
};
use crate::derived::Key;

/// The keys a project of a router `gw` with an access `vpn`, a link `ber`,
/// a router pair, a cluster at `berlin`, a backup and the SSH host
/// authority derives, by their entries.
fn keys() -> BTreeMap<String, Key> {
    [
        Key::root(),
        Key::telemetry("gw"),
        Key::access("vpn"),
        Key::end("ber", "gw"),
        Key::receiver("gw"),
        Key::pair_authority("edge"),
        Key::cluster("berlin"),
        Key::ssh_host_authority(),
        Key::backup(
            KeyKind::BackupHost,
            "backup_host_gw".to_owned(),
            "the host key".to_owned(),
        ),
    ]
    .into_iter()
    .map(|key| (key.entry.clone(), key))
    .collect()
}

/// What a project says of a departure, its keys `keys`, a machine `gw`
/// versions are pushed to, one `nas` they are not, one `far` whose file
/// does not read, and two devices of the access to `vpn`: no project read,
/// so nothing is made.
fn derives(keys: Result<BTreeMap<String, Key>, String>) -> Derives {
    Derives {
        keys,
        machines: [
            ("gw".to_owned(), Some(true)),
            ("nas".to_owned(), Some(false)),
            ("far".to_owned(), None),
        ]
        .into_iter()
        .collect(),
        peers: [(
            "vpn".to_owned(),
            ["laptop".to_owned(), "phone".to_owned()]
                .into_iter()
                .collect(),
        )]
        .into_iter()
        .collect(),
        read: None,
    }
}

/// An entry held as `name`, made by atomos where `generated` says, for a
/// workload where `workload` says, no rotation under way.
fn held(name: &str, generated: bool, workload: bool) -> Held {
    Held {
        name: name.to_owned(),
        generated,
        workload,
        under_way: false,
        through: Generation::FIRST,
    }
}

/// bea, who leaves.
fn bea() -> Leaver {
    Leaver {
        fingerprint: "SHA256:bea".to_owned(),
        name: "bea".to_owned(),
    }
}

/// What the table says of each kind, by its treatment's word.
fn word(treatment: &Treatment<'_>) -> &'static str {
    match treatment {
        Treatment::MadeAnew(_) => "made anew",
        Treatment::Staged => "staged",
        Treatment::Open => "open",
        Treatment::NoSecret => "no secret",
    }
}

/// Verifies: REQ-VAULT-176, REQ-VAULT-272, REQ-IDENTITY-249. Technique:
/// decision table over the entry's kind x (generated / entered /
/// device-held) x (the machines read / not). Oracle: decision 0057:105-108
/// -- atomos changes what it generated itself and lists the rest; the
/// root until its rollover (roadmap M4.63), a cluster's authorities
/// (roadmap M5.217), the register's seeds (decision 0349); a workload's
/// secret, a service's password atomos made, staged anew in the act (the
/// brief's item 1, acts-r7) unless a rotation is under way.
#[test]
fn each_kind_of_entry_is_made_anew_by_atomos_or_kept_open_by_one_table() {
    let read = Ok(keys());
    let unread = Err("gw.atomos.yaml: unreadable".to_owned());
    // Entry, generated, for a workload; treatment where the machines read,
    // and where they do not.
    let table = [
        // Entered by a person, by hand or drawn by `vault set --generate`.
        ("isp", false, false, "open", "open"),
        ("wlan-office", false, false, "open", "open"),
        // Made by atomos for a workload: its next generation staged.
        ("shop-key", true, true, "staged", "staged"),
        // Derived: made anew by its kind's rotation.
        ("wireguard_vpn", true, false, "made anew", "open"),
        ("wireguard_ber_gw", true, false, "made anew", "open"),
        // A machine's receiver's: publish takes the machine by it alone.
        ("receiver_gw", true, false, "open", "open"),
        ("pair_edge", true, false, "made anew", "open"),
        ("telemetry_gw", true, false, "made anew", "open"),
        ("ssh_host_authority", true, false, "made anew", "open"),
        ("backup_host_gw", true, false, "made anew", "open"),
        // The root, trusted until its rollover; a cluster's authorities.
        ("ca_root", true, false, "open", "open"),
        ("k3s_berlin", true, false, "open", "open"),
        // Kept by atomos for what no machine derives now.
        ("wireguard_old", true, false, "open", "open"),
        // The register's and the ledger's seeds; what else they keep.
        ("register_checkpoint", true, false, "open", "open"),
        ("ledger_checkpoint", true, false, "open", "open"),
        (
            "ledger_checkpoint_held",
            true,
            false,
            "no secret",
            "no secret",
        ),
    ];
    for (name, generated, workload, when_read, when_unread) in table {
        let entry = held(name, generated, workload);
        assert_eq!(
            word(&super::treated(&entry, &read)),
            when_read,
            "{name}, the machines read"
        );
        assert_eq!(
            word(&super::treated(&entry, &unread)),
            when_unread,
            "{name}, the machines unread"
        );
    }
    // A workload's with a rotation under way: open, its own rotation first.
    let under_way = Held {
        under_way: true,
        ..held("shop-key", true, true)
    };
    assert_eq!(word(&super::treated(&under_way, &read)), "open");
    // The device-held column: a machine's compartment is open, never made
    // anew by atomos alone -- its pools' new root is M19.40's.
    let gw = Compartment::machine("gw").expect("a machine's");
    let plan = planned(&[], std::iter::once(&gw), &derives(Ok(keys())));
    assert_eq!(plan.made.len(), 0);
    assert!(plan.open.contains(&Subject::Compartment(gw)));
    // What holds no secret is neither made anew nor open.
    let plan = planned(
        &[held("ledger_checkpoint_held", true, false)],
        std::iter::empty(),
        &derives(Ok(keys())),
    );
    assert!(plan.made.is_empty() && plan.staged.is_empty());
    assert!(
        !plan
            .open
            .iter()
            .any(|subject| matches!(subject, Subject::Entry { .. })),
        "{:?}",
        plan.open
    );
}

/// Verifies: REQ-VAULT-176. Technique: partition of what a departure
/// keeps open beside the entries. Oracle: the brief's open record -- every
/// machine until it runs a version built since, and each device of an
/// access whose server key is made anew, and no device of an access whose
/// key is not.
#[test]
fn every_machine_and_each_device_of_an_access_made_anew_stays_open() {
    let entries = [
        held("wireguard_vpn", true, false),
        held("isp", false, false),
    ];
    let plan = planned(&entries, std::iter::empty(), &derives(Ok(keys())));
    assert_eq!(
        plan.made
            .iter()
            .map(|key| key.entry.as_str())
            .collect::<Vec<_>>(),
        ["wireguard_vpn"]
    );
    let open: Vec<String> = plan.open.iter().map(ToString::to_string).collect();
    assert_eq!(
        open,
        ["isp", "far", "gw", "nas", "laptop of vpn", "phone of vpn"]
    );
    // The access's key kept: its devices keep theirs too.
    let unread = planned(&entries, std::iter::empty(), &derives(Err("no".to_owned())));
    assert!(
        !unread
            .open
            .iter()
            .any(|subject| matches!(subject, Subject::Peer { .. }))
    );
}

/// Verifies: REQ-VAULT-272. Technique: partition of the open things by
/// kind. Oracle: the brief's next steps -- each says who acts and how
/// atomos knows it is done, and none closes by time.
#[test]
fn each_open_thing_says_its_next_step() {
    let read = derives(Ok(keys()));
    let none = BTreeSet::new();
    let workloads: BTreeSet<String> = ["shop-key".to_owned()].into_iter().collect();
    let step = |subject: Subject, workloads| next_step(&subject, (&read, workloads), "bea");
    let entry = |name: &str| Subject::Entry {
        name: name.to_owned(),
        through: Generation::FIRST,
    };
    for (subject, workloads, says) in [
        (entry("isp"), &none, "`atomos vault set isp`"),
        (
            entry("isp"),
            &none,
            "never changes it to a value nobody uses",
        ),
        (
            entry("isp"),
            &none,
            "used nowhere any more, `atomos vault delete isp` takes it out, and `atomos vault \
             close isp`, confirmed by its name, closes it for good",
        ),
        (
            entry("shop-key"),
            &workloads,
            "its next generation is staged by the departure -- where a rotation was under way, \
             `atomos key rotate workload-secret --of shop-key` stages it once that one ends",
        ),
        (
            entry("ca_root"),
            &none,
            "until the root's rollover distrusts it",
        ),
        (
            entry("k3s_berlin"),
            &none,
            "(roadmap M5.217, 47-k3srotation)",
        ),
        (
            entry("wireguard_old"),
            &none,
            "`atomos vault delete wireguard_old`",
        ),
        (entry("register_checkpoint"), &none, "cannot be rotated yet"),
        // The project's backup key, which no machine here says: kept, never
        // offered to be deleted -- it alone opens what was deposited to it.
        (entry("backup_key"), &none, "kept, never deleted"),
        (
            entry("wireguard_vpn"),
            &none,
            "`atomos key rotate wireguard --of vpn` makes it anew",
        ),
        (
            entry("receiver_gw"),
            &none,
            "`atomos key rotate receiver --of gw` makes it anew, and `atomos publish` takes the \
             machine by the new key alone",
        ),
    ] {
        let said = step(subject, workloads);
        assert!(said.contains(says), "{said}");
    }
    let unread = derives(Err("gw.atomos.yaml: unreadable".to_owned()));
    let said = next_step(&entry("wireguard_vpn"), (&unread, &none), "bea");
    assert!(
        said.contains("they do not read now: gw.atomos.yaml: unreadable"),
        "{said}"
    );
    let backup = next_step(&entry("backup_key"), (&unread, &none), "bea");
    assert!(
        backup.contains("kept, never deleted") && !backup.contains("vault delete"),
        "{backup}"
    );
}

/// Verifies: REQ-VAULT-272. Technique: partition of the open things
/// beside the entries by kind. Oracle: the brief's next steps (attack-r5,
/// acts-r7, acts-r18, acts-r39) -- a compartment's is M19.40's act, `atomos
/// pool rotate`, which 40-poolrotate builds, a machine's its next version,
/// a device's its removal, none by time.
#[test]
fn each_open_thing_beside_the_entries_says_its_next_step() {
    let read = derives(Ok(keys()));
    for (subject, says) in [
        // The project's CA root, kept in a compartment of its own (Q-485).
        (
            Subject::Compartment(Compartment::signing(Signing::CaRoot)),
            "the project's CA root, which signs every machine's issuing intermediate: every \
             machine trusts it until the root's rollover distrusts it (roadmap M4.63)",
        ),
        (
            Subject::Compartment(Compartment::machine("gw").expect("a machine's")),
            "The step is M19.40's: each pool given a new encryption root by `atomos pool \
             rotate` (roadmap M19.40, 40-poolrotate, on 40-lossrekey's re-rooting)",
        ),
        (
            Subject::Compartment(Compartment::machine("gw").expect("a machine's")),
            "the hub's new generation held until a person decides it (01-madeonce), the room \
             the re-encryption needs found or the rekey refused for lack of it -- and the \
             residual of the escrowed key K made anew by 04-escrowrotation",
        ),
        (
            Subject::Compartment(Compartment::machine("gw").expect("a machine's")),
            "changes the passphrase, never the pools' root",
        ),
        (
            Subject::Machine("gw".to_owned()),
            "`atomos publish gw` builds a version and pushes it",
        ),
        (
            Subject::Machine("nas".to_owned()),
            "open until a machine's report of what it runs is read (roadmap M17.17)",
        ),
        (Subject::Machine("gw".to_owned()), "it takes what bea signs"),
        (
            Subject::Machine("far".to_owned()),
            "the project's machines do not read now; once they do, `atomos publish far`",
        ),
        (
            Subject::Peer {
                network: "vpn".to_owned(),
                name: "phone".to_owned(),
            },
            "can stand in for the router to it",
        ),
        (
            Subject::Peer {
                network: "vpn".to_owned(),
                name: "phone".to_owned(),
            },
            "Done once phone is taken out of the project",
        ),
        (
            Subject::Peer {
                network: "vpn".to_owned(),
                name: "phone".to_owned(),
            },
            "Given its new profile, it stays open all the same: that it answers under the new key \
             is not read yet (01-wireguardpeers)",
        ),
    ] {
        let said = next_step(&subject, (&read, &BTreeSet::new()), "bea");
        assert!(said.contains(says), "{said}");
    }
}

/// A project in a directory of its own -- a domain, one machine `gw` -- as
/// a command reads it.
fn a_project() -> (tempfile::TempDir, std::path::PathBuf) {
    let at = tempfile::Builder::new()
        .prefix("atomos-departure-")
        .tempdir()
        .expect("a directory of the test's own");
    let project = at.path().join("atomos.project.yaml");
    std::fs::write(
        &project,
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nmachines:\n  - name: gw\n    instances: one\n",
    )
    .expect("a project");
    (at, project)
}

/// A vault encrypted to `keys`, holding `entries`: each a person's or
/// made by atomos, as its name says.
fn a_vault(keys: &[PrivateKey], entries: &[&str]) -> Vault {
    let public: Vec<_> = keys
        .iter()
        .map(|key| key.public().expect("public"))
        .collect();
    let mut vault = Vault::create(&public).expect("a vault");
    for name in entries {
        let value = Buffer::from(format!("before {name}").as_bytes());
        if atomos_dns::name::is_name(name, atomos_brake::kept::NAME) {
            vault.put(name, &value).expect("put");
        } else {
            vault.put_generated(name, &value).expect("put");
        }
    }
    vault
}

/// `vault` sealed as the project at `project` writes it: through its
/// guard, the one way a vault is sealed.
fn sealed(project: &std::path::Path, vault: &Vault) -> String {
    let guard = crate::vault::Guard::taken(project).expect("taken");
    let prepared = guard.prepared(vault).expect("sealed");
    prepared.text().to_owned()
}

/// `derives` of the project read at `project`, with the keys `keys`.
fn read_with(project: &std::path::Path, keys: BTreeMap<String, Key>) -> Derives {
    Derives {
        read: Some(crate::reading::resolution(project).expect("the project")),
        ..derives(Ok(keys))
    }
}

/// Verifies: REQ-VAULT-176. Technique: state transition of one
/// departure. Oracle: decision 0057:105-108 and :159 -- after the act
/// every entry atomos made anew differs, its public half beside the
/// project's keys in the same write, the SSH host authority's transition
/// ended at once; and the open record lists exactly what it did not make
/// anew. Breaker: an entry a person put in is never changed to a value
/// nobody uses.
#[test]
fn a_departure_makes_anew_what_atomos_made_and_keeps_the_rest_open() {
    let (_at, project) = a_project();
    let (stays, leaves) = (
        PrivateKey::generate().expect("a key"),
        PrivateKey::generate().expect("a key"),
    );
    let mut before = a_vault(
        &[stays.clone(), leaves.clone()],
        &[
            "isp",
            "wlan-office",
            "wireguard_vpn",
            "ssh_host_authority",
            "receiver_gw",
            "k3s_berlin",
        ],
    );
    // A service's password atomos made, and a person's entry taken out,
    // which holds still where it is used.
    before
        .put_made("shop-key", &Buffer::from(b"before shop-key".as_slice()), 10)
        .expect("made");
    assert!(before.remove("wlan-office"));
    let copy = sealed(&project, &before);
    let mut vault = before
        .rekeyed(&[stays.public().expect("public")])
        .expect("rekeyed");
    let derives = read_with(&project, keys());
    let done = departed(&project, &mut vault, &[bea()], &derives).expect("departed");
    let made: Vec<&str> = done
        .plan
        .made
        .iter()
        .map(|key| key.entry.as_str())
        .collect();
    assert_eq!(made, ["ssh_host_authority", "wireguard_vpn"]);
    let old = Vault::open(&copy, &leaves).expect("the copy they kept");
    for entry in &made {
        assert_ne!(
            vault.get(entry).expect("anew").expose_secret(),
            old.get(entry).expect("before").expose_secret(),
            "{entry}"
        );
    }
    // The workload's next generation staged, unknown to the copy; the one
    // read active until the builds that follow retire it.
    assert_eq!(done.plan.staged, ["shop-key"]);
    assert_ne!(staged_value(&vault, "shop-key"), b"before shop-key");
    // The breaker: what a person put in is theirs to change where it is
    // used, never atomos's.
    assert_eq!(
        vault.get("isp").expect("kept").expose_secret(),
        b"before isp"
    );
    let open: Vec<String> = vault
        .open_things()
        .iter()
        .map(|open| open.subject.to_string())
        .collect();
    assert_eq!(
        open,
        [
            "isp",
            "k3s_berlin",
            "receiver_gw",
            "shop-key",
            "wlan-office",
            "far",
            "gw",
            "nas",
            "laptop of vpn",
            "phone of vpn"
        ]
    );
    assert!(vault.open_things().iter().all(|open| open.leaver == bea()));
    // Each public half, and the SSH host authority's previous one taken
    // away: written with the vault, together.
    let keys_at = crate::material::beside(&project);
    let files: Vec<(std::path::PathBuf, bool)> = done
        .files
        .iter()
        .map(|file| (file.path.clone(), file.after.is_some()))
        .collect();
    assert_eq!(
        files,
        [
            (keys_at.join("ssh-host-authority.pub"), true),
            (
                keys_at.join(crate::derived::SSH_HOST_AUTHORITY_PREVIOUS_FILE),
                false
            ),
            (keys_at.join("wireguard-vpn.pub"), true),
        ]
    );
    // The vault written: a key that left opens nothing of it.
    let written = sealed(&project, &vault);
    assert!(Vault::open(&written, &leaves).is_err());
    assert_eq!(
        Vault::open(&written, &stays)
            .expect("opens")
            .open_things()
            .iter()
            .count(),
        10
    );
}

/// The value of the generation of `entry` staged in `vault`.
fn staged_value(vault: &Vault, entry: &str) -> Vec<u8> {
    let generations = vault.generations(entry).expect("held");
    let staged = generations.staged().expect("staged").generation;
    vault
        .get_generation(entry, staged)
        .expect("staged")
        .expose_secret()
        .to_vec()
}

/// Verifies: REQ-VAULT-176. Technique: property over the vault's entries
/// as a departure finds them. Oracle: decision 0057:159 -- a copy of the
/// vault from before the departure opens no entry the act wrote, and
/// every entry it did not write is open in the record.
mod property {
    use atomos_secret::Buffer;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::departure::Subject;
    use atomos_vault::project::Vault;

    use super::{a_project, a_vault, bea, departed, keys, read_with, sealed, staged_value};

    proptest::proptest! {
        // Each case makes up to four keys anew and writes a vault: 24
        // reach every subset of the six entries' kinds, with a workload's
        // and an entry taken out or not, in a test's time.
        #![proptest_config(atomos_testkit::properties::with_cases(24))]

        /// Verifies: REQ-VAULT-176. Technique: property. Oracle: decision
        /// 0057:159 -- no value the act wrote, a key made anew or a
        /// workload's generation staged, is one the copy holds; what it
        /// did not write, a person's entry taken out among them, is open.
        #[test]
        fn a_copy_from_before_opens_nothing_the_departure_wrote(
            chosen in proptest::sample::subsequence(
                vec!["isp", "wlan-office", "wireguard_vpn", "receiver_gw", "ca_root", "k3s_berlin"],
                0..=6,
            ),
            (workload, taken_out) in (proptest::bool::ANY, proptest::bool::ANY),
        ) {
            let (_at, project) = a_project();
            let (stays, leaves) = (
                PrivateKey::generate().expect("a key"),
                PrivateKey::generate().expect("a key"),
            );
            let mut before = a_vault(&[stays.clone(), leaves.clone()], &chosen);
            if workload {
                before
                    .put_made("shop-key", &Buffer::from(b"before shop-key".as_slice()), 10)
                    .expect("made");
            }
            if taken_out {
                before.put("old-uplink", &Buffer::from(b"gone".as_slice())).expect("put");
                proptest::prop_assert!(before.remove("old-uplink"));
            }
            let copy = Vault::open(&sealed(&project, &before), &leaves).expect("opens");
            let mut vault = before.rekeyed(&[stays.public().expect("public")]).expect("rekeyed");
            departed(&project, &mut vault, &[bea()], &read_with(&project, keys()))
                .expect("departed");
            let open: Vec<String> = vault
                .open_things()
                .iter()
                .filter(|open| matches!(open.subject, Subject::Entry { .. }))
                .map(|open| open.subject.to_string())
                .collect();
            for entry in &chosen {
                let differs = vault.get(entry).expect("held").expose_secret()
                    != copy.get(entry).expect("held").expose_secret();
                // Written by the act, and so unknown to the copy -- or open.
                proptest::prop_assert!(differs != open.contains(&(*entry).to_owned()), "{entry}");
            }
            if workload {
                // Staged by the act: no generation of the copy holds it, and
                // the one the copy holds stays open until it is retired.
                let staged = staged_value(&vault, "shop-key");
                let generations = copy.generations("shop-key").expect("held");
                proptest::prop_assert!(generations.staged().is_none());
                for kept in generations.kept() {
                    let held = copy.get_generation("shop-key", kept.generation).expect("held");
                    proptest::prop_assert_ne!(held.expose_secret(), staged.as_slice());
                }
                proptest::prop_assert!(open.contains(&"shop-key".to_owned()));
            }
            // Taken out, it holds still where it is used: open.
            proptest::prop_assert_eq!(open.contains(&"old-uplink".to_owned()), taken_out);
            proptest::prop_assert!(Vault::open(&sealed(&project, &vault), &leaves).is_err());
        }
    }
}

/// Verifies: REQ-VAULT-176. Technique: state transition of a machine's
/// and a device's open things through `atomos publish`. Oracle: the
/// brief's "done is a fact the machines read", and decision 0060 as
/// amended 2026-12-30, "an instant is information, never evidence": a
/// version built now holds the departure, so the machine it is built for
/// is done once it runs it, and a device once its router's version no
/// longer names it; another machine and a device still named never.
#[test]
fn a_version_built_now_proves_its_machine_done_and_a_device_once_it_is_gone() {
    let mut vault = a_vault(&[PrivateKey::generate().expect("a key")], &[]);
    let phone = Subject::Peer {
        network: "vpn".to_owned(),
        name: "phone".to_owned(),
    };
    for subject in [
        Subject::Machine("gw".to_owned()),
        Subject::Machine("nas".to_owned()),
        phone.clone(),
        Subject::Peer {
            network: "vpn".to_owned(),
            name: "laptop".to_owned(),
        },
        Subject::Peer {
            network: "office".to_owned(),
            name: "tablet".to_owned(),
        },
        // What a version proves nothing of: an entry, a compartment.
        Subject::Entry {
            name: "isp".to_owned(),
            through: Generation::FIRST,
        },
        Subject::Compartment(Compartment::machine("gw").expect("a machine's")),
    ] {
        vault.left_open(atomos_vault::departure::Open {
            subject,
            since: 60,
            leaver: bea(),
        });
    }
    // The router `gw` serves the access to vpn, which names `laptop` alone
    // now, and no access to office.
    let served: BTreeMap<String, BTreeSet<String>> = [(
        "vpn".to_owned(),
        ["laptop".to_owned()].into_iter().collect(),
    )]
    .into_iter()
    .collect();
    let subjects =
        |opens: Vec<Open>| -> Vec<Subject> { opens.into_iter().map(|open| open.subject).collect() };
    assert_eq!(
        subjects(proven(vault.open_things(), ("gw", &served))),
        [Subject::Machine("gw".to_owned()), phone]
    );
    assert_eq!(proven(vault.open_things(), ("other", &BTreeMap::new())), []);
}

/// The plan is said with what it made anew, the devices first among what
/// is open, and the SSH host authority's next step for those who stay.
/// Technique: example. Oracle: the brief's preview, "N foreign devices
/// will need a new code: <names>".
#[test]
fn the_plan_is_said_with_the_devices_named_first() {
    let read = derives(Ok(keys()));
    let entries = [
        held("ssh_host_authority", true, false),
        held("wireguard_vpn", true, false),
        held("shop-key", true, true),
    ];
    let plan: Plan = planned(&entries, std::iter::empty(), &read);
    let mut summary = atomos_output::Summary::new("Departure");
    super::said(&mut summary, &plan, &read, &[bea()]);
    let text = summary.to_string();
    for says in [
        "2 will need a new code: laptop of vpn, phone of vpn",
        "`atomos ssh trust` on every administrator's computer who stays",
        "the server key of the access to vpn",
        "its next generation, staged",
    ] {
        assert!(text.contains(says), "{text}");
    }
    let mut empty = atomos_output::Summary::new("Departure");
    super::said(&mut empty, &Plan::default(), &derives(Ok(keys())), &[bea()]);
    let text = empty.to_string();
    assert!(text.contains("nothing atomos makes anew alone"), "{text}");
}

/// Verifies: REQ-VAULT-176. Technique: state transition of the record in
/// the vault's file through `atomos publish`'s two steps. Oracle: decision
/// 0060 as amended 2026-12-31 -- read in the clear before the build, the
/// lines a version built now proves done; once the machine runs it, those
/// lines alone closed, never another departure's of the same machine
/// since, and nothing opened where nothing is done.
#[test]
fn what_a_build_proves_done_is_closed_by_its_lines_alone() {
    let (_at, project) = a_project();
    let key = PrivateKey::generate().expect("a key");
    let output = atomos_output::Output::new(false);
    let served = BTreeMap::new();
    // No vault: nothing awaits, and nothing done opens one.
    assert_eq!(awaiting(&project, ("gw", &served)).expect("read"), []);
    closed(&project, ("gw", &[]), (&key, &output)).expect("nothing done");
    let mut vault = a_vault(std::slice::from_ref(&key), &[]);
    vault
        .anchored(&crate::vault::anchor_now(&project).expect("the anchor"))
        .expect("anchored");
    let machine = Open {
        subject: Subject::Machine("gw".to_owned()),
        since: 60,
        leaver: bea(),
    };
    vault.left_open(machine.clone());
    let path = crate::vault::beside(&project);
    std::fs::write(&path, sealed(&project, &vault)).expect("written");
    let done = awaiting(&project, ("gw", &served)).expect("read");
    assert_eq!(done, std::slice::from_ref(&machine));
    // Another departure since the build read the vault: its line stays.
    let mut later = crate::vault::Guard::taken(&project)
        .expect("taken")
        .opened_with(&key)
        .expect("opens");
    let since = Open {
        since: 120,
        ..machine
    };
    later.left_open(since.clone());
    std::fs::write(&path, sealed(&project, &later)).expect("written");
    closed(&project, ("gw", &done), (&key, &output)).expect("closed");
    let read = std::fs::read_to_string(&path).expect("read");
    let left = atomos_vault::project::read(&read).expect("a vault");
    assert_eq!(left.left_open().iter().collect::<Vec<_>>(), [&since]);
}

/// Verifies: REQ-VAULT-176. Technique: example. Oracle: the brief's open
/// record -- every machine the project's file names stays open, read or
/// not.
#[test]
fn a_project_read_for_a_departure_names_its_machines() {
    let (_at, project) = a_project();
    let derives = Derives::of(&project);
    assert!(
        derives.machines.contains_key("gw"),
        "{:?}",
        derives.machines
    );
}

/// Verifies: REQ-VAULT-176. Technique: partition of what the project says
/// -- an access with its devices, a file that does not read. Oracle: the
/// brief's open record -- each device an access names, by its network; no
/// keys, no machines and no devices where nothing reads, and why.
#[test]
fn a_project_read_for_a_departure_names_each_access_s_devices() {
    let at = tempfile::Builder::new()
        .prefix("atomos-departure-")
        .tempdir()
        .expect("a directory of the test's own");
    let project = at.path().join("atomos.project.yaml");
    std::fs::write(
        &project,
        "name: office\ndomain: home.arpa\nnetworks:\n  - name: lan\n    internet: exposed\n  - \
         name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      port: 51821\n      peers:\n        \
         - name: phone\n          address: 10.99.0.2\n          key: \
         AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nmachines:\n  - name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.path().join("gw.atomos.yaml"),
        "networks:\n  - network: lan\n  - network: vpn\n    role: provider\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&project).expect("its choices written");
    let read = Derives::of(&project);
    let keys = read.keys.as_ref().expect("the machines read");
    assert!(keys.contains_key("wireguard_vpn"), "{:?}", keys.keys());
    assert!(read.read.is_some());
    assert_eq!(
        read.machines.keys().map(String::as_str).collect::<Vec<_>>(),
        ["gw"]
    );
    let phone: BTreeSet<String> = ["phone".to_owned()].into_iter().collect();
    assert_eq!(
        read.peers,
        [("vpn".to_owned(), phone)]
            .into_iter()
            .collect::<BTreeMap<_, _>>()
    );
    // A file that does not read: why, and nothing else.
    std::fs::write(&project, "name: [\n").expect("broken");
    let unread = Derives::of(&project);
    assert!(unread.keys.is_err());
    assert!(unread.read.is_none());
    assert!(unread.machines.is_empty() && unread.peers.is_empty());
}

/// Verifies: REQ-VAULT-176. Technique: partition of a departure where the
/// machines do not read -- nothing to make anew, a derived key to make
/// anew -- and where a key cannot be made. Oracle: decision 0057:105-108
/// -- what is not made anew stays open; a derived key that cannot be made
/// refuses the act, naming the entry, before anything is written.
#[test]
fn a_departure_that_cannot_make_a_key_anew_refuses_and_one_with_none_keeps_all_open() {
    let (_at, project) = a_project();
    let key = PrivateKey::generate().expect("a key");
    let unread = derives(Ok(keys()));
    let mut vault = a_vault(std::slice::from_ref(&key), &["isp"]);
    let done = departed(&project, &mut vault, &[bea()], &unread).expect("departed");
    assert!(done.plan.made.is_empty() && done.files.is_empty());
    assert!(
        vault
            .open_things()
            .iter()
            .any(|open| open.subject.to_string() == "isp")
    );
    let mut vault = a_vault(std::slice::from_ref(&key), &["wireguard_vpn"]);
    let refused = departed(&project, &mut vault, &[bea()], &unread)
        .err()
        .expect("not read");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("cannot be made anew"), "{said}");
    // The telemetry client's certificate is issued by the root, which this
    // vault does not hold.
    let mut vault = a_vault(std::slice::from_ref(&key), &["telemetry_gw"]);
    let refused = departed(&project, &mut vault, &[bea()], &read_with(&project, keys()))
        .err()
        .expect("no root");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("making telemetry_gw anew"), "{said}");
    assert!(vault.open_things().is_empty());
}

/// Verifies: REQ-VAULT-176. Technique: boundary -- a record with nothing
/// open; a vault file that is missing and one that is no vault. Oracle:
/// `atomos vault list` says no section where nothing is open; a file that
/// does not read is refused, naming it.
#[test]
fn an_empty_record_is_not_said_and_a_vault_that_does_not_read_is_refused() {
    let (_at, project) = a_project();
    let vault = a_vault(&[PrivateKey::generate().expect("a key")], &["isp"]);
    let read = atomos_vault::project::read(&sealed(&project, &vault)).expect("a vault");
    let mut summary = atomos_output::Summary::new("Vault");
    super::record_said(&mut summary, &read, (&derives(Ok(keys())), None));
    let text = summary.to_string();
    assert!(!text.contains("Open since a departure"), "{text}");
    let path = crate::vault::beside(&project);
    let missing = super::sealed_at(&path).expect_err("no file");
    let said = atomos_error::said(missing.as_ref());
    assert!(said.contains("cannot read the vault at"), "{said}");
    std::fs::write(&path, "no vault\n").expect("written");
    let garbage = super::sealed_at(&path).expect_err("no vault");
    let said = atomos_error::said(garbage.as_ref());
    assert!(said.contains("reading "), "{said}");
}

/// Verifies: M18.23 (R3-2). Technique: partition of the key that signed a
/// closing -- one an administrator of the project holds, the project's
/// recovery key, another under an administrator's name, one where the
/// project does not read -- x a record with open lines beside the closing
/// and one with the closing alone. Oracle: interdiff7's finding 1 -- a
/// closing names who closed it by the project's register, looked up by the
/// key that signed it, never by the name the line gives itself;
/// interdiff8's finding 2 -- the recovery key is said as no person's; and
/// `atomos vault list` says once, wherever it shows the record, that it
/// read it in the clear.
#[test]
fn a_closing_is_said_by_whoever_holds_its_key_never_by_the_name_it_gives() {
    let (_at, project) = a_project();
    let ada = PrivateKey::generate().expect("ada's key");
    let another = PrivateKey::generate().expect("another key");
    let recovery = PrivateKey::generate().expect("the recovery key");
    let fingerprint = |key: &PrivateKey| key.public().expect("public").fingerprint();
    let holders = BTreeMap::from([
        (fingerprint(&ada), "Ada".to_owned()),
        (fingerprint(&recovery), crate::admin::RECOVERY.to_owned()),
    ]);
    let bare = |text: &str| -> String {
        text.chars()
            .filter(|character| {
                !character.is_whitespace() && !('\u{2500}'..='\u{257f}').contains(character)
            })
            .collect()
    };
    let said = |key: &PrivateKey, open: bool, holders: Option<&BTreeMap<String, String>>| {
        let mut vault = a_vault(std::slice::from_ref(&ada), &["isp"]);
        vault.left_open(Open {
            subject: Subject::Entry {
                name: "isp".to_owned(),
                through: Generation::FIRST,
            },
            since: 60,
            leaver: bea(),
        });
        if open {
            vault.left_open(Open {
                subject: Subject::Machine("gw".to_owned()),
                since: 60,
                leaver: bea(),
            });
        }
        assert!(vault.remove("isp"));
        // Whoever signs names themselves "ada" in the line.
        assert_eq!(
            vault.forget("isp", (key, "ada", 120)).expect("signed"),
            Some(1)
        );
        let read = atomos_vault::project::read(&sealed(&project, &vault)).expect("a vault");
        let mut summary = atomos_output::Summary::new("Vault");
        super::record_said(&mut summary, &read, (&derives(Ok(keys())), holders));
        bare(&summary.to_string())
    };
    let seal = bare("its seal is checked where the vault is opened");
    for open in [false, true] {
        let text = said(&ada, open, Some(&holders));
        assert!(
            text.contains(&bare(
                "isp since bea left on 1970-01-01: closed on 1970-01-01, as used nowhere any \
                 more, by Ada, signed with their key"
            )),
            "{text}"
        );
        assert_eq!(text.matches(&seal).count(), 1, "{text}");
        let text = said(&another, open, Some(&holders));
        assert!(
            text.contains(&bare(&format!(
                "as used nowhere any more, by a key no administrator of the project holds now, \
                 {} -- not by anyone the project names",
                fingerprint(&another)
            ))),
            "{text}"
        );
        assert!(
            !text.contains("byada") && !text.contains("Ada") && !text.contains("theirkey"),
            "{text}"
        );
        assert_eq!(text.matches(&seal).count(), 1, "{text}");
        // The recovery key is no person: signed with it, not with "their"
        // key (interdiff8's finding 2).
        let text = said(&recovery, open, Some(&holders));
        assert!(
            text.contains(&bare(
                "as used nowhere any more, by the recovery key, signed with it"
            )) && !text.contains("theirkey"),
            "{text}"
        );
        let text = said(&ada, open, None);
        assert!(
            text.contains(&bare(&format!(
                "by the key {}, whose holder the project, which does not read, cannot name",
                fingerprint(&ada)
            ))) && !text.contains("byada"),
            "{text}"
        );
    }
    // The register is the project's: this one lists no administrator.
    assert_eq!(super::holders(&project).expect("read"), BTreeMap::new());
}
