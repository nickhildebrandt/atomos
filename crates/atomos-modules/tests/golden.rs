// SPDX-License-Identifier: Apache-2.0

//! What each module writes, held to its golden copy (Q-230, analysis A1's
//! golden files): every path a module's steps declare, its kind, mode and
//! owner, and a file's text, for each case -- a whole configuration, built in
//! process against the stand-in image; or, for what a module lays where no
//! configuration asks it yet, the call that lays it, into an image of
//! nothing else. A line changed is a reviewed diff:
//! `ATOMOS_BLESS=1 cargo test -p atomos-modules --test golden` writes the
//! copies again, and `git diff` is what to read before committing them.
//!
//! The cases are named `<module>/<case>`, under `tests/golden/`; the `contract`
//! stage refuses a module that writes files and has none.

mod common;

use std::fmt::Write as _;

use atomos_config::project::Trust;
use atomos_modulekit::rootfs::{Content, Entry};

use common::{built, built_assembled, built_example, built_on};

/// Every module that writes something for `built`, each held to its golden
/// copy as the case `<module>/<case>` -- but each module `alike` names,
/// whose text is asserted to be what it wrote for the case it is equal to
/// by design, which that case's test holds to its golden copy once.
fn every_writer(built: &common::Built, case: &str, alike: &[Alike<'_>]) {
    let writers = built.writers();
    for same in alike {
        assert!(
            writers.contains(&same.module),
            "{} writes nothing for {case}, which it writes as {} does",
            same.module,
            same.case
        );
    }
    for module in writers {
        match alike.iter().find(|same| same.module == module) {
            Some(same) => assert_eq!(
                built.written_by(module),
                same.built.written_by(module),
                "{module} writes for {case} what it writes for {}: {}",
                same.case,
                same.because
            ),
            None => built.golden(module, &format!("{module}/{case}")),
        }
    }
}

/// A module whose text for a case is by design its text for another case,
/// `<module>/<case>`, which is held to its golden copy: asserted equal to
/// it, never pinned as a copy of it.
struct Alike<'a> {
    /// The module.
    module: &'static str,
    /// The other case's build.
    built: &'a common::Built,
    /// The other case's golden copy, `<module>/<case>`.
    case: &'static str,
    /// Why the two are equal.
    because: &'static str,
}

/// The memory module, as every image without a seat session has it (Q-229):
/// its compressed swap and its bounds on a login, each a share of the
/// machine's memory.
fn memory_as_every_image_has_it(every_image: &common::Built) -> Alike<'_> {
    Alike {
        module: "memory",
        built: every_image,
        case: "memory/every-image",
        because: "an image without a seat session bounds its memory by shares, the same on every one",
    }
}

/// Every image: nothing declared but what each has.
const EVERY_IMAGE: &str = "";

/// A site in Berlin: its machines' clocks on Europe/Berlin.
const BERLIN: &str = "sites:\n  - name: berlin\n    timezone: Europe/Berlin\n";

/// A machine that speaks German.
const GERMAN: &str = "locale: de_DE.UTF-8\n";

/// A gateway's start: its name, `gate`, and the domain of its project.
/// The desktop's golden case: one person's session.
const A_PERSON: &str =
    "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

const NAMED: &str =
    "name: office\ndomain: office.example.com\nmachines:\n  - name: gate\n    instances: one\n";

/// A machine whose first pool is encrypted, and so has an early key: the
/// pool's units as storage writes them, its early key's among them.
const ENCRYPTED_FIRST: &str = "\
vault:
  unlock: passphrase
pools:
  - name: system
    disks: 1
    encrypted: true
    datasets:
      - name: srv
        path: /srv
";

/// Each file a golden copy names by its source in place of its text
/// (`common::TAKEN_WHOLE`) is laid by the module the table names, on every
/// image: a row whose file nobody lays any more names nothing. Technique:
/// every row of the table. Oracle: the build's record of which module's
/// steps wrote a path.
#[test]
fn every_file_a_golden_copy_names_by_its_source_is_laid_by_its_module() {
    let every_image = built(EVERY_IMAGE);
    for taken in &common::TAKEN_WHOLE {
        assert_eq!(
            every_image.writers_of(taken.path),
            [taken.module],
            "/{}",
            taken.path
        );
    }
}

#[test]
fn storage_writes_an_early_key_s_goldens() {
    built(ENCRYPTED_FIRST).golden("storage", "storage/encrypted-first");
}

#[test]
fn storage_writes_a_person_s_goldens() {
    // A home a pool's dataset holds at its top, and the places of a desktop
    // person's home the session sees: the rule systemd-tmpfiles applies to
    // the dataset's top at every start, a repair that ships today
    // (ci/repairs.tsv, study stopgaps A-1) until roadmap M6.39's homes are
    // made once; a mount holds no home (D-20261229-1348).
    built(
        "target: vm\nusers:\n  - name: ada\n    shell: /bin/bash\n    service: false\n\
         pools:\n  - name: data\n    capacity: 2GiB\n    disks: 1\n    datasets:\n      \
         - name: ada\n        path: /home/ada\n\
         desktop:\n  users: [ada]\n",
    )
    .golden("storage", "storage/a-person");
}

#[test]
fn hostname_writes_its_goldens() {
    built_assembled(common::projects::machine(NAMED, "gate", "").expect("assembled"))
        .golden("hostname", "hostname/named");
    built("").golden("hostname", "hostname/unnamed");
}

#[test]
fn timezone_writes_its_goldens() {
    built_on(BERLIN, "").golden("timezone", "timezone/berlin");
}

#[test]
fn time_writes_its_goldens() {
    // A virtual machine's clock (round 16, M5.7): the hypervisor's read by
    // the time service, where that is KVM.
    built("target: vm\n").golden("time", "time/kvm-guest");
}

#[test]
fn layers_writes_its_goldens() {
    built(EVERY_IMAGE).golden("layers", "layers/every-image");
}

#[test]
fn memory_writes_its_goldens() {
    built(EVERY_IMAGE).golden("memory", "memory/every-image");
    // A seat session's machine: its logins hold all but the services'
    // floor, and the services are guaranteed their share of it -- one memory
    // model, the same files for a desktop session and for a kiosk.
    for seat in [
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://intranet.example.com/lobby\n",
    ] {
        built(seat).golden("memory", "memory/a-seat-session");
    }
}

#[test]
fn setup_writes_its_goldens() {
    // atomos Setup's target, the same in every image (decision 0260).
    built(EVERY_IMAGE).golden("setup", "setup/every-image");
}

#[test]
fn locale_writes_its_goldens() {
    built(GERMAN).golden("locale", "locale/german");
}

#[test]
fn keyboard_writes_its_goldens() {
    built("keyboard: de\n").golden("keyboard", "keyboard/german");
}

#[test]
fn sleep_writes_its_goldens() {
    built("sleep: never\n").golden("sleep", "sleep/never");
    // Allowed, the default, said or not: neither of never's files -- the
    // module lays the power service, as on every machine (tests/power.rs),
    // and the service that holds the way to sleep and back in memory
    // (decision 0400).
    for source in ["", "sleep: allowed\n"] {
        let built = built(source);
        for file in [
            atomos_config::expectations::SLEEP_LOGIND,
            atomos_config::expectations::SLEEP_CONFIGURATION,
        ] {
            let path = file.trim_start_matches('/');
            assert!(built.writers_of(path).is_empty(), "{source}: {file}");
        }
    }
    // Said, as a machine of no declaration has it unsaid
    // (`sleep/every-image`, tests/power.rs): the same files.
    built("sleep: allowed\n").golden("sleep", "sleep/every-image");
}

#[test]
fn updates_writes_its_goldens() {
    // Every machine, each on a disk with its slots (decisions 0061 and
    // 0063), the virtual machine's among them.
    built("").golden("updates", "updates/on-a-disk");
    let virtual_machine = built("target: vm\n");
    assert!(virtual_machine.writers().contains(&"updates"));
}

#[test]
fn keyring_writes_its_goldens() {
    // A vault a person opens at the console, on a machine whose first pool
    // is encrypted: the keyring, the early key's unit before the local
    // filesystems, and the serial line's password agent (Q-115, Q-399).
    let pooled = "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
                  encrypted: true\n    datasets:\n      - name: srv\n        \
                  path: /srv\n";
    built(pooled).golden("keyring", "keyring/asked-on-an-encrypted-pool");
    // The same machine whose hypervisor hands the passphrase in: no agent,
    // the credential imported, a span for the derivation (decision 0031).
    let mut handed = common::alone(pooled);
    if let Some(vault) = handed.vault.as_mut() {
        vault.value.unlock.value = atomos_config::schema::vault::Unlock::Hypervisor;
    }
    built_assembled(handed).golden("keyring", "keyring/handed-in-by-the-hypervisor");
    // A vault its TPM opens (decision 0258): the keyring after the unit that
    // opens the passphrase, the units that open, seal and mark it and keep
    // its directory, and decision 0065's barrier.
    built_on(
        "networks:\n  - name: external\n    internet: exposed\n",
        "networks:\n  - network: external\n    pppoe:\n      username: isp\n      password: \
         vault:isp\nvault:\n  unlock: tpm\n",
    )
    .golden("keyring", "keyring/tpm");
}

/// Requirement: archreview-r3, archreview-r16 R16-5 -- every unit in a
/// built image is the unit builder's, told by the tree's record of units
/// rather than by the steps' record or a header, which any writer can give
/// a file. No module can write one beside the builder -- the tree refuses
/// it -- so the unit is brought the one other way a path changes, as
/// somebody else's software in the sandbox brings one, header and all, and
/// noted as a step's write. Technique: error guessing. Oracle: the tree's
/// record ([`atomos_modulekit::rootfs::Rootfs::placed_units`]).
#[test]
#[should_panic(expected = "units in the image the unit builder did not place")]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_unit_brought_beside_the_builder_fails_the_units_oracle_header_and_all() {
    let mut virtual_machine = built("target: vm\n");
    let path = "etc/systemd/system/beside-the-builder.service";
    let refused = virtual_machine.image.write(
        &format!("/{path}"),
        b"# Written by atomos: a unit no builder rendered.\n[Service]\nExecStart=/bin/true\n",
        0o644,
    );
    assert!(matches!(
        refused,
        Err(atomos_modulekit::rootfs::Error::Reserved { .. })
    ));
    virtual_machine
        .image
        .undergo(
            &[],
            vec![(format!("/{path}").trim_start_matches('/').to_owned(), Entry::file(
            b"# Written by atomos: a unit no builder rendered.\n[Service]\nExecStart=/bin/true\n"
                .to_vec(),
            0o644,
        ))],
        )
        .expect("laid as a package lays it");
    if let Some(last) = virtual_machine.report.wrote.last_mut() {
        last.insert(path.to_owned());
    }
    virtual_machine.units_are_the_builders();
}

/// Requirement: archreview-r3, archreview-r16 R16-5 -- as above, for a
/// link no builder placed: systemd loads a link in a unit directory as the
/// unit it points at, so a file kept elsewhere and linked into a target's
/// `.wants` is a unit. Technique: error guessing -- such a link, brought as
/// the sandbox brings one and noted as a step's write. Oracle:
/// systemd.unit(5)'s load path and the tree's record.
#[test]
#[should_panic(expected = "units in the image the unit builder did not place")]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_link_into_a_unit_directory_beside_the_builder_fails_the_units_oracle() {
    let mut virtual_machine = built("target: vm\n");
    let link = "etc/systemd/system/multi-user.target.wants/beside-the-builder.service";
    virtual_machine
        .image
        .undergo(
            &[],
            vec![(
                format!("/{link}").trim_start_matches('/').to_owned(),
                Entry::symlink("/usr/lib/atomos/beside-the-builder.service"),
            )],
        )
        .expect("laid as a package lays it");
    if let Some(last) = virtual_machine.report.wrote.last_mut() {
        last.insert(link.to_owned());
    }
    virtual_machine.units_are_the_builders();
}

/// Requirement: archreview-r3, archreview-r16 R16-5 -- as above, for a
/// link: systemd loads a link in a unit directory as the unit it points
/// at, so a file kept elsewhere and linked into a target's `.wants` is a
/// unit -- and one the builder placed and something else changed after is
/// no longer the builder's. Technique: error guessing -- a link the builder
/// placed, pointed elsewhere by the sandbox's work. Oracle: systemd.unit(5)'s
/// load path and the tree's record.
#[test]
#[should_panic(expected = "units in the image the unit builder did not place")]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_link_of_the_builder_s_changed_after_it_fails_the_units_oracle() {
    let mut virtual_machine = built("target: vm\n");
    let link = virtual_machine
        .image
        .placed_units()
        .iter()
        .find(|(_, entry)| matches!(entry.content, Content::Symlink(_)))
        .map(|(path, _)| path.clone())
        .expect("a link the builder placed");
    virtual_machine
        .image
        .undergo(
            &[],
            vec![(
                link,
                Entry::symlink("/usr/lib/atomos/beside-the-builder.service"),
            )],
        )
        .expect("brought");
    virtual_machine.units_are_the_builders();
}

/// Requirement: archreview-r16 R16-5 -- in every image a build makes, every
/// unit, drop-in and link in systemd's directories that no package lays is
/// the unit builder's: in the tree's record of units with its bytes or
/// target, its mode and its owner, and the record names nothing the image
/// does not hold. Technique: combinatorial over the example projects --
/// every machine of each, each built as a build builds it on the stand-in
/// for what Debian lays -- and an equality of two enumerations, the
/// image's and the record's. Oracle: the tree's record
/// ([`atomos_modulekit::rootfs::Rootfs::placed_units`]), which the unit
/// builder alone adds to.
#[test]
fn every_unit_of_every_example_machine_is_the_unit_builder_s_by_its_record() {
    let machines = common::example_machines();
    assert!(machines.len() >= 5, "{machines:?}");
    for machine in machines {
        let built = built_example(&machine);
        assert!(
            !built.image.placed_units().is_empty(),
            "{machine}: no unit at all"
        );
        built.units_are_the_builders();
    }
}

/// A machine of a project that admits an administrator (decision 0098), on
/// the network it provides, which the receiver answers on, its vault opened
/// at boot to give the receiver its key, and the project's recovery key.
fn pushed_to() -> atomos_config::schema::Config {
    let mut config = common::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    );
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 9, column: 9 },
        administrators: vec![atomos_vault::administrator::Administrator {
            name: "nick".to_owned(),
            key: atomos_vault::administrator::PublicKey::read(NICK).expect("a key"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        }],
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    config.recovery = Some(recovery_key());
    // The network versions are pushed from, as the machine's file writes it.
    config.updates =
        atomos_config::project::image("gw.atomos.yaml", "updates: { reachable_from: [lan] }\n")
            .expect("it reads")
            .updates;
    config
}

/// The administrator [`pushed_to`]'s project admits.
const NICK: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER";

/// The public half of [`pushed_to`]'s project's recovery key.
const RECOVERY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIi";

/// Verifies: M21.33 (research pppoe-experience section 4.2) -- a machine
/// versions are pushed to defers a renewal while its receiver relays a push,
/// the one unit its vetoes name for its updates, which its image carries;
/// one that takes them by stick alone names none. Technique: partition
/// (pushed to, by stick alone). Oracle: the image the updates module
/// writes.
#[test]
fn a_machine_versions_are_pushed_to_vetoes_a_renewal_by_the_receiver_its_image_carries() {
    let config = pushed_to();
    let units: Vec<String> = config.vetoes().into_iter().map(|veto| veto.unit).collect();
    assert_eq!(units, [atomos_config::schema::update::RECEIVER]);
    let built = built_assembled(config);
    assert!(
        built
            .text("/etc/systemd/system/atomos-update-receive@.service")
            .contains("[Service]\n")
    );
    let mut by_stick = pushed_to();
    by_stick.updates = None;
    assert_eq!(
        by_stick
            .vetoes()
            .into_iter()
            .map(|veto| veto.unit)
            .collect::<Vec<_>>(),
        [] as [String; 0]
    );
}

/// [`RECOVERY`], as a machine of its project is told of it.
fn recovery_key() -> atomos_config::schema::update::RecoveryKey {
    atomos_config::schema::update::RecoveryKey {
        key: atomos_vault::administrator::PublicKey::read(RECOVERY).expect("a key"),
        at: atomos_config::error::Location {
            line: 12,
            column: 8,
        },
    }
}

/// The recovery key `built` carries, as the updater and atomos Setup read
/// it: by the updater's own reader.
fn carried_recovery(built: &common::Built) -> String {
    atomos_update::administrators::recovery(&built.text(atomos_config::schema::update::RECOVERY))
        .expect("read")
        .to_string()
}

#[test]
fn updates_writes_the_brake_s_limits_and_the_recovery_key_where_there_is_one() {
    // Without a recovery key, nothing is written of one.
    let mut unrecovered = pushed_to();
    unrecovered.recovery = None;
    let written = built_assembled(unrecovered).written_by("updates");
    assert!(
        written.contains("== /etc/atomos/brake ") && !written.contains("== /etc/atomos/recovery "),
        "{written}"
    );
    let built = built_assembled(pushed_to());
    // The velocity brake's limits, as the writer reads them (decision 0097).
    assert_eq!(
        atomos_brake::limits::Limits::read(built.text(atomos_brake::limits::IN_IMAGE).as_bytes())
            .expect("read"),
        atomos_brake::limits::Limits::default()
    );
    assert_eq!(carried_recovery(&built), RECOVERY);
}

/// Verifies: REQ-VAULT-341. Technique: decision-table. Oracle: specification.
///
/// Whether an image carries the recovery key follows from the project's
/// having one alone, never from what the image is told of the project's
/// administrators: every row of the table -- a key or none, an owner who
/// holds `full` or none -- read back from the image by the updater's own
/// reader, which atomos Setup reads it with too. A project's file cannot
/// write a key with no owner, whom its `recovery` block is vouched for by;
/// the row holds the writer to the key alone all the same.
#[test]
fn every_image_of_a_project_with_a_recovery_key_carries_it_whoever_administers_it() {
    for (owner, carried) in [(true, true), (false, true), (true, false), (false, false)] {
        let mut config = if owner {
            pushed_to()
        } else {
            common::alone("")
        };
        config.recovery = carried.then(recovery_key);
        let built = built_assembled(config);
        let written = built.written_by("updates");
        assert_eq!(
            written.contains("== /etc/atomos/recovery "),
            carried,
            "owner: {owner}, key: {carried}\n{written}"
        );
        // The brake is the owner's alone: no owner, nobody signs what it
        // counts.
        assert_eq!(
            written.contains("== /etc/atomos/brake "),
            owner,
            "{written}"
        );
        if carried {
            assert_eq!(carried_recovery(&built), RECOVERY);
        }
    }
}

/// A second administrator's key, beside [`NICK`].
const ANNA: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz";

#[test]
fn what_the_image_carries_in_etc_atomos_digests_to_what_its_build_stamps() {
    // The successor of the sixth check at start (decision 0078): the
    // writer holds the files the image carries of whom it trusts and how
    // it brakes, as `Machine::declared` reads them, to the digest the
    // build stamps into the signed `.osrel` -- the project's declaration.
    // Two administrators, so that their order counts.
    let mut config = pushed_to();
    config
        .published
        .as_mut()
        .expect("published")
        .administrators
        .push(atomos_vault::administrator::Administrator {
            name: "anna".to_owned(),
            key: atomos_vault::administrator::PublicKey::read(ANNA).expect("a key"),
            created: "2026-12-20".parse().expect("a day"),
            expires: "2027-12-20".parse().expect("a day"),
        });
    let stamped = config.declaration().expect("published").digest();
    let built = built_assembled(config);
    let root = tempfile::tempdir().expect("a directory");
    let carried = |administrators: &str| {
        for (path, text) in [
            (
                atomos_update::administrators::FILE,
                administrators.to_owned(),
            ),
            (
                atomos_update::administrators::RECOVERY,
                built.text(&format!("/{}", atomos_update::administrators::RECOVERY)),
            ),
            (
                atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
                built.text(atomos_brake::limits::IN_IMAGE),
            ),
            (
                atomos_brake::kept::IN_IMAGE.trim_start_matches('/'),
                built.text(atomos_brake::kept::IN_IMAGE),
            ),
        ] {
            let at = root.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        }
        atomos_update::machine::Machine::under(root.path())
            .declared()
            .expect("read")
            .declaration()
            .digest()
    };
    let listed = built.text(&format!("/{}", atomos_update::administrators::FILE));
    assert_eq!(carried(&listed), stamped);
    // The administrators in another order, or one of them left out: another
    // digest, which the writer refuses beside the stamped one.
    let lines: Vec<&str> = listed.lines().filter(|line| !line.is_empty()).collect();
    let entries: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(entries.len(), 2, "{listed}");
    let reordered: String = lines
        .iter()
        .map(|line| match *line {
            line if line == entries[0] => entries[1],
            line if line == entries[1] => entries[0],
            line => line,
        })
        .flat_map(|line| [line, "\n"])
        .collect();
    assert_ne!(carried(&reordered), stamped);
    let filtered: String = lines
        .iter()
        .filter(|line| **line != entries[1])
        .flat_map(|line| [line, "\n"])
        .collect();
    assert_ne!(carried(&filtered), stamped);
}

/// Requirement: decision 0097 as amended 2026-12-25 and roadmap M5.87 --
/// the image of a member of the cluster carries the entries its version
/// keeps, so that the updater counts each one a newer version no longer
/// keeps. Technique: golden comparison, and the file read back by the
/// updater's own reader. Oracle: the entries the configuration publishes.
#[test]
fn updates_writes_the_entries_a_member_keeps() {
    let mut config = pushed_to();
    let kept = atomos_brake::kept::Kept::read(
        "database_cluster shop-db\ndatabase shop-db/shop\nbucket shop-media\nvolume search-index\n",
    )
    .expect("entries");
    if let Some(published) = &mut config.published {
        published.entries = kept.clone();
    }
    let built = built_assembled(config);
    built.golden("updates", "updates/keeps-entries");
    assert_eq!(
        atomos_brake::kept::Kept::read(&built.text(atomos_brake::kept::IN_IMAGE)),
        Ok(kept)
    );
}

#[test]
fn updates_writes_the_updater_for_a_machine_an_administrator_pushes_versions_to() {
    // The names the build's units and the program share, and what it is
    // told -- each file read back by the program's own readers.
    let built = built_assembled(pushed_to());
    built.golden("updates", "updates/takes-updates");
    assert!(!built.installs("tpm2-tools"));
    let settings =
        atomos_update::settings::read(built.text(atomos_update::settings::FILE).as_bytes())
            .expect("read");
    assert_eq!(
        (settings.project.as_str(), settings.machine.as_str()),
        ("office", "gw")
    );
    // The account the receiver runs as, which logs in nowhere, and the
    // keyring's table that gives it the key the project made for the
    // machine: the entry the vault holds it under, for each connection's
    // unit.
    let passwd = built.text("/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with("atomos-receive:")
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
    let given: Vec<String> = built
        .text(&atomos_config::schema::update::receiver_table())
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(
        given,
        [format!(
            "give\t{}\t{}\treceiver_gw",
            atomos_config::schema::update::RECEIVER,
            atomos_update::program::RECEIVER_KEY
        )]
    );
    let listed = atomos_update::administrators::read(&built.text("/etc/atomos/administrators"))
        .expect("read");
    assert_eq!(listed[0].name, "nick");
    assert_eq!(listed[0].key.to_string(), NICK);
    // Where the units the build writes beside the program say it listens,
    // and what they call it: the program's own names.
    for slot in atomos_config::schema::update::SLOTS {
        assert_eq!(
            atomos_config::schema::update::pushed_at(slot),
            format!("/{}{slot}", atomos_update::program::PUSHED_AT)
        );
    }
    assert_eq!(
        atomos_config::schema::update::REPORTED_AT,
        format!("/{}", atomos_update::program::REPORTED_AT)
    );
    assert_eq!(
        atomos_config::schema::update::TAKE_REFUSED,
        atomos_update::program::REFUSED
    );
    assert_eq!(
        atomos_config::schema::update::RECEIVER_KEY,
        atomos_update::program::RECEIVER_KEY
    );
    assert_eq!(
        atomos_config::schema::update::SLOTS.to_vec(),
        atomos_update::machine::SlotName::ALL.map(atomos_update::machine::SlotName::word)
    );
    assert_eq!(
        atomos_program_manifest::facts::SLOT_LINKS,
        atomos_update::machine::LINKS
    );
    // Where the units that decide a restart leave their reason, and the
    // restart's condition looks: where the program leaves it.
    assert_eq!(
        atomos_config::schema::update::RESTART,
        format!("/{}", atomos_update::machine::RESTART)
    );
    // Where a server of a cluster's admission and rejoin say how they
    // stand, and the names k3s's client of etcd is handed them under: the
    // program's own (roadmap M5.244).
    assert_eq!(
        atomos_config::schema::update::ADMISSION_STANDING,
        format!("/{}", atomos_update::quorum::ADMISSION)
    );
    assert_eq!(
        atomos_config::schema::update::REJOIN_STANDING,
        format!("/{}", atomos_update::quorum::REJOIN)
    );
    assert_eq!(
        atomos_config::schema::update::ETCD_CREDENTIALS.map(|(name, _)| name),
        atomos_update::quorum::ETCD_FILES
    );
    // The verified root it tells the running slot by, as atomos-init
    // names it.
    assert_eq!(
        atomos_update::machine::VERIFIED_ROOT,
        atomos_init::verity::NAME
    );
}

/// A server of a site's cluster that versions are pushed to.
///
/// Requirement: roadmap M5.244 -- its restart into a version written is
/// admitted by its cluster's quorum, asked as an account of its own that
/// keeps how it stands past its run (§12b). Technique: equivalence
/// partitioning, a server of a cluster against a machine of none. Oracle:
/// the program's own reader of its settings, and the account database.
#[test]
fn updates_asks_a_server_s_cluster_before_it_restarts_as_an_account_of_its_own() {
    let built = built_assembled(a_pushed_server());
    let settings =
        atomos_update::settings::read(built.text(atomos_update::settings::FILE).as_bytes())
            .expect("read");
    assert_eq!(settings.cluster.as_deref(), Some("lab"));
    let account = |built: &common::Built| {
        built.text("/etc/passwd").lines().any(|line| {
            line.starts_with(&format!(
                "{}:",
                atomos_config::schema::update::QUORUM_ACCOUNT
            )) && line.ends_with(":/nonexistent:/usr/sbin/nologin")
        })
    };
    assert!(account(&built), "{}", built.text("/etc/passwd"));
    for unit in [
        atomos_config::schema::update::ADMISSION,
        atomos_config::schema::update::RENEWAL,
        atomos_config::schema::update::REJOIN,
    ] {
        let text = built.text(&format!("/etc/systemd/system/{unit}"));
        assert!(
            text.lines().any(|line| line == "User=atomos-quorum"),
            "{unit}:\n{text}"
        );
    }
    // A machine of no cluster has neither the account nor the units.
    assert!(!account(&built_assembled(pushed_to())));
}

/// A server of a site's cluster that versions are pushed to, its second
/// member: k3s and the units of its cluster's turn.
fn a_pushed_server() -> atomos_config::schema::Config {
    let mut member = common::cluster().swap_remove(1);
    member.published = pushed_to().published;
    member.updates =
        atomos_config::project::image("node2.atomos.yaml", "updates: { reachable_from: [lab] }\n")
            .expect("it reads")
            .updates;
    assert!(member.receives_pushes());
    member
}

/// Requirement: REQ-UPDATE-246 -- the boot of a server of a site's cluster
/// waits for no network: k3s, after `network-online.target`, and the
/// cluster's renewal, after k3s, are each waited for by no target, so that
/// a server whose uplink never answers still completes its boot.
/// Technique: scenario -- a pushed server built as a build builds it.
/// Oracle: the image's audit
/// (`atomos_engine::audit::no_boot_target_waits_for_the_network`), over
/// what the k3s and updates modules write, which no unit is excused from.
#[test]
fn a_server_of_a_site_s_cluster_starts_without_waiting_for_its_network() {
    let built = built_assembled(a_pushed_server());
    for unit in [
        atomos_config::project::K3S_UNIT,
        atomos_config::schema::update::RENEWAL,
    ] {
        let path = format!("/etc/systemd/system/{unit}");
        assert!(built.image.exists(&path), "{path}");
    }
    if let Err(refused) = atomos_engine::audit::no_boot_target_waits_for_the_network(&built.image) {
        panic!("{}", atomos_error::said(&refused));
    }
}

#[test]
fn identity_writes_its_goldens() {
    built("description: The office's gateway\n").golden("identity", "identity/described");
    // The office's file store, which greets a login as atomos does: its
    // description, and no copy of its own over the greeting (roadmap
    // M18.55). The gateway's own greeting replaces atomos's, and is in its
    // files' golden (`the_office_gateway`).
    built_example("office/files.atomos.yaml").golden("identity", "identity/office-files");
}

#[test]
fn dyndns_writes_its_goldens() {
    let keyed = "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n  \
                 rfc2136: ns1.example.net:5353\n  key_name: office-update.example.net\n  key: \
                 vault:tsig\n";
    built_on(
        "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n",
        keyed,
    )
    .golden("dyndns", "dyndns/rfc2136");
    let behind = "networks:\n  - network: lan\nvault:\n  unlock: passphrase\ndyndns:\n  \
                  dyndns2: https://dyndns.example.net/nic/update\n  username: office\n  \
                  password: vault:dyndns\n  address_from: https://checkip.example.net\n";
    built_on(
        "domain: office.example.com\nnetworks:\n  - name: lan\n    internet: outbound\n",
        behind,
    )
    .golden("dyndns", "dyndns/behind-nat");
}

#[test]
fn reflect_writes_its_goldens() {
    // A route between two networks the router provides, and a network
    // whose clients are kept apart beside a server of the project's.
    built_on(common::reflected::ROUTED_PROJECT, common::reflected::ROUTER)
        .golden("reflect", "reflect/routed");
    built_assembled(common::reflected::isolated_router()).golden("reflect", "reflect/isolated");
}

#[test]
fn telemetry_writes_its_goldens() {
    // A machine of a project that names a receiver, whose vault opens at
    // boot: its journal in memory, and on a pool -- the shipper's cursor
    // kept beside it.
    let project = "domain: office.example.com\ntelemetry:\n  to: \
                   https://telemetry.office.example.com:4318\nnetworks:\n  - name: lan\n    \
                   internet: outbound\n";
    let shipping = "networks:\n  - network: lan\nvault:\n  unlock: passphrase\n";
    built_on(project, shipping).golden("telemetry", "telemetry/in-memory");
    let pooled = format!(
        "{shipping}pools:\n  - name: data\n    disks: 1\n    datasets:\n      \
         - name: srv\n        path: /srv\n"
    );
    built_on(project, &pooled).golden("telemetry", "telemetry/kept");
    // And a security receiver beside the journal's (roadmap M7.55): a unit
    // of its own, its settings and its line of the keyring's table.
    let secured = project.replace(
        ":4318\n",
        ":4318\n  security:\n    to: https://siem.office.example.com:4318\n",
    );
    built_on(&secured, shipping).golden("telemetry", "telemetry/secured");
}

#[test]
fn backup_writes_its_goldens() {
    // A site of two: `keeper`, whose pool holds the backups, and `files`,
    // which it pulls (Q-454) -- each public half of the backup's keys read
    // as the build reads them from beside the project.
    let project = "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - \
                   name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: \
                   keeper\n    instances: one\n  - name: files\n    instances: one\n";
    let keeper = "networks:\n  - network: lab\n    address: 10.9.0.2\nvault:\n  unlock: \
                  passphrase\npools:\n  - name: backups\n    disks: 2\n    holds: [backups]\n";
    let files = "networks:\n  - network: lab\n    address: 10.9.0.20\nvault:\n  unlock: \
                 passphrase\npools:\n  - name: data\n    disks: 1\n    \
                 encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n";
    let public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let machines = common::projects::every(project, &[keeper, files]).expect("assembled");
    for (mut config, case) in machines.into_iter().zip(["backup/hub", "backup/pulled"]) {
        if let Some(backup) = config.backup.as_mut() {
            if let Some(hub) = backup.to.as_mut() {
                hub.key = Some(public.to_owned());
                hub.host_key = Some(public.to_owned());
                backup.signer = Some(public.to_owned());
                backup.deposit = Some(public.to_owned());
            }
            if let Some(holding) = backup.holding.as_mut() {
                for source in &mut holding.sources {
                    source.key = Some(public.to_owned());
                    source.host_key = Some(public.to_owned());
                }
            }
        }
        built_assembled(config).golden("backup", case);
    }
}

#[test]
fn services_writes_its_goldens() {
    // The test laptop's release page (Q-332): Debian's nginx, on port 80 of
    // the home network, reading the releases' directory -- and a program the
    // image has already, on a port above 1024, reading nothing.
    common::built_case(common::RELEASE_PAGE).golden("services", "services/release-page");
    let unprivileged = "networks:\n  - network: home\nservices:\n  - name: echo\n    command: \
                        [/usr/bin/socat, \"TCP-LISTEN:7000,fork\", \"EXEC:/usr/bin/cat\"]\n    \
                        speaks: [tcp/7000]\n    reachable_from: [home]\n";
    built_on(common::RELEASE_PAGE.0, unprivileged).golden("services", "services/unprivileged");
}

#[test]
fn a_public_server_answers_its_handshakes_through_the_syn_proxy() {
    // The page of RELEASE_PAGE on a network the internet reaches into: its
    // port answered by the SYN proxy, its senders counted once they answered
    // the cookie, bogons refused there, and the table a share of the memory.
    let (project, machine) = common::RELEASE_PAGE;
    let public = project.replace(
        "internet: outbound\n    range: 192.168.1.0/24",
        "internet: exposed",
    );
    built_on(&public, machine).golden("firewall", "firewall/public-server");
}

/// A machine with SSH and no pool: its vault keeps no host key, so the key
/// is sealed to its TPM and kept on the ESP (Q-114, decision 0065).
const SEALED_ON_THE_ESP: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: \
                                 private\n    role: provider\nusers:\n  - name: nick\n    \
                                 service: false\nssh:\n  reachable_from: [private]\n  users:\n    \
                                 - user: nick\n      keys:\n        - ssh-ed25519 \
                                 AAAAC3NzaC1lZDI1NTE5AAAAIExample nick@x\n";

#[test]
fn ssh_writes_its_golden_where_the_tpm_keeps_the_host_key() {
    // The units of the ESP: the one that makes the key's directory there
    // where it is missing, and the one that seals a key made at this boot
    // -- which the seventeenth rule's property over every golden reads
    // (tests/tmpfiles.rs).
    built_on(
        "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
         vlan: 10\n",
        SEALED_ON_THE_ESP,
    )
    .golden("ssh", "ssh/sealed-to-the-tpm");
}

#[test]
fn a_machine_that_joins_a_network_takes_ipv6_there_as_ipv4() {
    // RELEASE_PAGE's page on home, a network somebody else runs, which the
    // machine joins as a client (A-6): the same default deny over IPv6, the
    // ICMPv6 a host needs, IPv6's bogons, and the page over both families,
    // narrowed alike.
    let (project, machine) = common::RELEASE_PAGE;
    built_on(project, machine).golden("firewall", "firewall/joined");
}

#[test]
fn the_office_gateway() {
    // Everything the example declares: a router with a network of its own, an
    // uplink by PPPoE, SSH, accounts, a file copied, packages, the firewall
    // -- and what every image has, the hardening, the journal, the kernel.
    // Its memory is every image's; its layers are its own, since a
    // workload's bound counts its compressed memory; it is a machine of the
    // office's one site, in Berlin, as the example's project declares, and
    // speaks German, as its own file says.
    let every_image = built(EVERY_IMAGE);
    let (berlin, german) = (built_on(BERLIN, ""), built(GERMAN));
    every_writer(
        &built_example("office/gw01.atomos.yaml"),
        "office-gateway",
        &[
            memory_as_every_image_has_it(&every_image),
            Alike {
                module: "timezone",
                built: &berlin,
                case: "timezone/berlin",
                because: "the office's one site is in Berlin, as its project declares, and the zone is all the module writes",
            },
            Alike {
                module: "locale",
                built: &german,
                case: "locale/german",
                because: "the gateway's own file speaks German, and the language is all the module writes",
            },
        ],
    );
}

#[test]
fn a_member_of_a_site_s_cluster() {
    // The founder of a cluster of three (decision 0148): k3s, its units and
    // its settings, the openings to the other two, the kernel's settings
    // the kubelet needs, and k3s's dataset on its pool.
    // Its memory is every image's; its layers are its own.
    let every_image = built(EVERY_IMAGE);
    every_writer(
        &built_assembled(common::cluster().swap_remove(0)),
        "cluster-member",
        &[memory_as_every_image_has_it(&every_image)],
    );
}

#[test]
fn a_router_answers_the_other_machines_of_its_project() {
    // One with an address of its own, one that takes its address by DHCP:
    // answered as its address, and by its lease.
    built_assembled(common::neighbouring_router()).golden("networks", "networks/neighbours");
}

#[test]
fn a_machine_of_a_project_trusts_the_instance_s_root() {
    // The router of a project, which serves its network NTS with a
    // certificate of the internal CA, with the root the build made
    // bound to it.
    let mut gw = common::neighbouring_router();
    gw.trust
        .as_mut()
        .expect("the router's clock is of the internal CA")
        .root = Some(include_str!("fixtures/trust/office-root.pem").to_owned());
    let built = built_assembled(gw);
    // The root, and the bundle and its links written with it: by the
    // module, and no program the sandbox ran but the package module's.
    built.golden("trust", "trust/root");
    assert!(
        built
            .asked
            .iter()
            .all(|command| command.first().map(String::as_str) == Some("/usr/bin/dpkg")),
        "{:?}",
        built.asked
    );
    assert!(built.installs("ca-certificates"));
}

#[test]
fn a_root_without_a_last_line_break_is_written_with_one_and_is_the_bundle_s_member_whole() {
    // The claim's breaker takes the root's member off the bundle's end by
    // the root file's size: the file and the member are one, byte for
    // byte, however the root came.
    let root = include_str!("fixtures/trust/office-root.pem");
    let mut gw = common::neighbouring_router();
    gw.trust.as_mut().expect("trusted").root = Some(root.trim_end().to_owned());
    let built = built_assembled(gw);
    let file = built.image.read(Trust::FILE).expect("the root");
    assert_eq!(file, root.as_bytes());
    let bundle = built.image.read(Trust::BUNDLE).expect("the bundle");
    assert!(
        bundle.ends_with(file),
        "{}",
        String::from_utf8_lossy(bundle)
    );
}

/// The organisation's authority of these tests, as the project names it
/// under `office.example.com`, with the anchor and cross-certificate a build
/// made for it bound: fixtures the `openssl` command made with the
/// profiles' extensions -- their name constraints the profiles' own, which
/// `the_fixture_pair_carries_the_constraint_the_profiles_write` holds;
/// the anchor's name aside, which the module does not read -- so that the
/// golden stays one.
fn organisation() -> atomos_config::project::authorities::Authority {
    let certificate = include_str!("fixtures/trust/organisation-root.pem");
    let read = atomos_cryptography::certificate::Certificate::read_pem(certificate.as_bytes())
        .expect("a certificate");
    let fingerprint =
        atomos_hexadecimal::encode_upper_separated(read.fingerprint().expect("a fingerprint"), ':');
    atomos_config::project::authorities::Authority {
        certificate: certificate.to_owned(),
        name: "Example Office Root".to_owned(),
        fingerprint,
        ends: read.not_after().expect("its end"),
        domain: "office.example.com".to_owned(),
        names: vec!["office.example.com".to_owned()],
        entered: atomos_config::error::Location { line: 4, column: 5 },
        constrained: Some(include_str!("fixtures/trust/organisation-pair.pem").to_owned()),
    }
}

/// Verifies: the fixture pair carries, on the anchor and on the
/// cross-certificate alike, the name constraints `atomos-pki`'s profiles
/// write for an authority of no constraints of its own under its domain
/// (decision 0391 and its amendment of 2027-01-01), so that the golden
/// shows the pair a build lays. Technique: specification-based. Oracle:
/// `ProjectDomain::anchored`.
#[test]
fn the_fixture_pair_carries_the_constraint_the_profiles_write() {
    let domain = atomos_pki::domain::ProjectDomain::read("office.example.com").expect("a domain");
    let held = domain.anchored();
    let pair = atomos_cryptography::certificate::Certificate::read_pem_chain(
        include_str!("fixtures/trust/organisation-pair.pem").as_bytes(),
    )
    .expect("two certificates");
    assert_eq!(pair.len(), 2);
    for certificate in &pair {
        assert_eq!(
            certificate.name_constraints().expect("read"),
            Some(held.der())
        );
    }
}

#[test]
fn a_machine_of_a_project_trusts_the_organisation_s_authority_by_its_anchor() {
    // A machine of a project that names an organisation's authority, and
    // has no instance's root: the anchor and the cross-certificate laid
    // among the machine's own roots, the bundle and its links written with
    // them, and atomos's own store written beside it of every root but
    // theirs (Q-568).
    let mut gw = common::neighbouring_router();
    gw.trust = None;
    gw.authorities = vec![organisation()];
    let built = built_assembled(gw);
    built.golden("trust", "trust/authorities");
    let pair = include_str!("fixtures/trust/organisation-pair.pem");
    let people =
        String::from_utf8_lossy(built.image.read(Trust::BUNDLE).expect("the bundle")).into_owned();
    let own = String::from_utf8_lossy(
        built
            .image
            .read(atomos_cryptography::tls::trust::ATOMOS)
            .expect("atomos's own store"),
    )
    .into_owned();
    let mut without = people.clone();
    for certificate in pair.split_inclusive("-----END CERTIFICATE-----\n") {
        assert!(people.contains(certificate), "{certificate}");
        without = without.replacen(certificate, "", 1);
    }
    assert_eq!(own, without);
    assert!(built.installs("ca-certificates"));
}

#[test]
fn an_authority_whose_pair_the_build_did_not_bind_is_planned_and_its_run_refused() {
    // Planned before the build binds the pair -- what the machines need of
    // each other, and `validate` -- the step names the authority; run so,
    // it is refused, saying which, rather than shipping a machine that
    // trusts nothing of it.
    let mut gw = common::neighbouring_router();
    gw.trust = None;
    let mut authority = organisation();
    authority.constrained = None;
    gw.authorities = vec![authority];
    let refused = common::refused_to_build(&gw);
    assert!(
        refused.contains(
            "the organisation's authority Example Office Root has no anchor to hold it to the \
             project's domain"
        ),
        "{refused}"
    );
}

#[test]
fn a_desktop_s_browser_is_told_the_organisation_s_authority_for_the_domain_alone() {
    // Chromium reads no bundle of the machine's: its managed policy names
    // the authority, with the domain the one name it counts for -- the
    // policy text the claim `trust:browser_told` holds it to.
    let mut desk = common::on(
        "domain: office.example.com\n",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: \
         [ada]\n",
    );
    desk.trust = None;
    desk.authorities = vec![organisation()];
    let built = built_assembled(desk);
    let policy = built
        .image
        .read(atomos_config::project::authorities::BROWSER_POLICY)
        .expect("the browser's policy");
    assert!(policy.ends_with(b"}\n"));
    let der = atomos_cryptography::certificate::Certificate::read_pem(
        include_str!("fixtures/trust/organisation-root.pem").as_bytes(),
    )
    .and_then(|certificate| certificate.der())
    .expect("its DER");
    let read: atomos_json::Value = atomos_json::from_slice(policy).expect("JSON");
    assert_eq!(
        read,
        atomos_json::json!({
            "CACertificatesWithConstraints": [{
                "certificate": atomos_cryptography::base64::encode(&der),
                "constraints": {
                    "permitted_dns_names": ["office.example.com"],
                    "permitted_cidrs": ["0.0.0.0/32", "::/128"],
                },
            }],
        })
    );
}

#[test]
fn a_machine_whose_root_is_not_made_trusts_nothing_of_the_instance_s() {
    // Nothing of the instance's is laid, and atomos's own store is written
    // all the same, the bundle's roots: the one store atomos's programs
    // read on every image (Q-568).
    let built = built_assembled(common::neighbouring_router());
    let written = built.written_by("trust");
    assert!(!written.contains(Trust::FILE), "{written}");
    assert_eq!(
        built
            .image
            .read(atomos_cryptography::tls::trust::ATOMOS)
            .expect("atomos's own store"),
        built.image.read(Trust::BUNDLE).expect("the bundle")
    );
}

#[test]
fn kiosk_writes_its_goldens() {
    built_example("lobby/kiosk01.atomos.yaml").golden("kiosk", "kiosk/example");
}

#[test]
fn desktop_writes_its_goldens() {
    // The browser's defaults for a person's desktop session: what a page
    // handed to it opens in. And its hardening, which the session decides
    // one setting of: Yama's ptrace scope, 1 (Q-577).
    let built = built(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
    );
    built.golden("desktop", "desktop/a-person");
    built.golden("hardening", "hardening/a-person");
}

/// Requirement: the session is observed only in an image fitted for a test
/// (the session road, D-20261227-1526-4; the coordinator's condition of
/// 2026-12-31 on coretech-r116 N-E1): a machine's own image -- a person's
/// desktop, as its modules build it -- lays no road marker, so its
/// compositor binds no observation socket and admits nobody, the test
/// agent's unit run as root among them, wherever such a unit runs.
/// Technique: scenario. Oracle: the compositor reads the marker at
/// `atomos_image_names::ROAD` alone (`observation::admission::declared`),
/// and a root without it serves nothing (atomos-compositor's
/// tests/observation.rs).
#[test]
fn a_machine_s_own_desktop_image_lays_no_road_to_observe_it_by() {
    let built = built(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
    );
    assert!(
        built
            .image
            .entries()
            .iter()
            .all(|(path, _)| !path.starts_with(atomos_image_names::ROAD)),
        "a road below {}",
        atomos_image_names::ROAD
    );
}

/// Requirement: REQ-OBSERVE-392 -- every unit the desktop module writes
/// with systemd's watchdog (`WatchdogSec=`) is one
/// `atomos_modules::desktop::watched_units` names, with its time, which
/// the untouched desktop's test holds to its rest: read from what the
/// module writes for its golden case, and counted -- at block
/// watchdogatrest's base two, the session's compositor and the session
/// manager -- so that a unit watched anew is seen here first. Technique:
/// scenario, the golden case built. Oracle: the unit files the module
/// writes.
#[test]
fn every_unit_the_desktop_watches_is_named_with_its_time_and_counted() {
    let written = built(A_PERSON).written_by("desktop");
    let mut from_its_files = Vec::new();
    let mut unit = None;
    for line in written.lines() {
        if let Some(header) = line.strip_prefix("== ") {
            unit = header
                .split_whitespace()
                .next()
                .and_then(|path| path.strip_prefix("/etc/systemd/system/"))
                .filter(|name| name.ends_with(".service"))
                .map(str::to_owned);
        } else if let (Some(name), Some(time)) = (&unit, line.strip_prefix("WatchdogSec=")) {
            from_its_files.push((name.clone(), time.to_owned()));
        }
    }
    let mut named = atomos_modules::desktop::watched_units("ada");
    from_its_files.sort();
    named.sort();
    assert_eq!(named, from_its_files);
    assert_eq!(
        named,
        [
            ("atomos-desktop.service".to_owned(), "10s".to_owned()),
            (
                "atomos-session-manager.service".to_owned(),
                "120s".to_owned()
            ),
        ]
    );
}

/// Requirement: decision 0352 section 3 -- an image that raises a component
/// raises every service the component's module writes for it: the session's
/// compositor, the session manager and the shell's parts among the
/// desktop's, whose module declares no program and no package's unit, and
/// whose raised machine said no debug entry (QA's run of lj-cut8
/// b9511ece0e5, 2027-01-01). Technique: scenario -- the desktop, a module
/// that names its services by its steps alone, some of which install
/// packages and so may write anywhere. Oracle: the unit files the
/// module writes, each beside its drop-in.
#[test]
fn every_service_a_raised_component_s_module_writes_is_given_the_signal() {
    let raised = built(&format!(
        "{A_PERSON}diagnostics:\n  debug: [desktop]\n  expires: {}\n",
        atomos_vault::administrator::Day::of(std::time::SystemTime::now()).days_later(30)
    ));
    let services: Vec<String> = raised
        .written_by("desktop")
        .lines()
        .filter_map(|line| line.strip_prefix("== "))
        .filter_map(|header| header.split_whitespace().next())
        .filter_map(|path| path.strip_prefix("/etc/systemd/system/"))
        .filter(|unit| unit.ends_with(".service") && !unit.contains('/'))
        .map(str::to_owned)
        .collect();
    for unit in [
        "atomos-desktop.service",
        "atomos-session-manager.service",
        "atomos-shell-panel.service",
        "atomos-search-feed@.service",
    ] {
        assert!(services.contains(&unit.to_owned()), "{unit}: {services:?}");
    }
    let without: Vec<&String> = services
        .iter()
        .filter(|unit| {
            let drop_in = format!(
                "/etc/systemd/system/{unit}.d/{}.conf",
                atomos_modules::diagnostics::DROP_IN
            );
            !raised.image.exists(&drop_in)
        })
        .collect();
    assert!(without.is_empty(), "not raised: {without:?}");
}

/// The scan service as a session's step lays it where the Desktop root
/// takes it, which no configuration does yet (M22.130): its account, its
/// unit and socket, and its listing beside them -- the case the listing's
/// page is read from (`tests/rights.rs`).
#[test]
fn desktop_writes_the_scan_service_s_goldens() {
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    atomos_modules::desktop::scans_laid(&mut image)
        .unwrap_or_else(|error| panic!("laid: {}", atomos_error::said(&error)));
    common::golden_text("desktop/scan-service", &common::every_entry(&image));
}

/// The signer as a module whose unit it admits lays it (decision 0065),
/// which no module does yet: its account, its unit and socket, its
/// admissions, the barrier held, and its listing beside them -- the case
/// the listing's page is read from (`tests/rights.rs`).
#[test]
fn signer_writes_its_goldens() {
    use atomos_modules::signer;
    use atomos_signer::admission::{Admission, Admissions};
    use atomos_signer::protocol::Operation;

    let step = atomos_modules::systemd::using_the_tpm(atomos_modules::apt::installing(
        atomos_modulekit::step::Step::new(
            signer::ID,
            "Install the signer",
            atomos_modules::limits::INSTALLS,
        ),
        signer::LINKS.iter().copied(),
    ));
    let admissions =
        Admissions::of([
            Admission::new("atomos-test-caller.service", Operation::SignBootStart).expect("a unit"),
        ]);
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    signer::install(&mut image, &step, &admissions)
        .unwrap_or_else(|error| panic!("laid: {}", atomos_error::said(&error)));
    common::golden_text("signer/admitted", &common::every_entry(&image));
}

/// Requirement: REQ-LOGIN-169 -- every unit the kiosk's and the desktop's
/// modules write that holds a terminal is one the image's audit lets hold
/// one, so that a module's console and the audit's declared set cannot part.
/// Technique: scenario -- the kiosk's and the desktop's cases of their
/// goldens, built as a build builds them. Oracle: the image's audit
/// (`atomos_engine::audit::every_console_is_declared`), over what the
/// modules write.
#[test]
fn the_consoles_the_kiosk_and_the_desktop_write_are_the_audit_s_declared_ones() {
    // Each case built as its turn comes: two built machines at once are
    // more than a stack holds.
    for case in ["kiosk/example", "desktop/a-person"] {
        let built = if case == "kiosk/example" {
            built_example("lobby/kiosk01.atomos.yaml")
        } else {
            built(A_PERSON)
        };
        // The case holds a console at all: its session and its holder.
        let module = case.split('/').next().unwrap_or(case);
        let holder = format!("/etc/systemd/system/atomos-{module}-console.service");
        assert!(built.image.exists(&holder), "{case}: {holder}");
        if let Err(refused) = atomos_engine::audit::every_console_is_declared(&built.image) {
            panic!("{case}: {}", atomos_error::said(&refused));
        }
    }
}

#[test]
fn media_writes_its_goldens() {
    // Decision 0220, D-20261223-0822: PipeWire's three programs, each a
    // unit of the system's manager run as the person -- the same for a
    // sound card as for a desktop session.
    built("hardware: [audio]\nusers:\n  - name: ada\n    service: false\n")
        .golden("media", "media/a-sound-card");
}

#[test]
fn drivers_writes_its_goldens() {
    built_on(
        "sites:\n  - name: berlin\n    timezone: Europe/Berlin\n    country: DE\n",
        "hardware: [amd_graphics, intel_graphics, audio, wifi]\n",
    )
    .golden("drivers", "drivers/four");
}

#[test]
fn wireguard_writes_its_goldens() {
    let project = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
                   name: vpn\n    range: 10.99.0.0/24\n    vpn:\n      peers:\n        - \
                   name: branch-office\n          address: 10.99.0.2\n          key: \
                   AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - name: office\n    range: \
                   10.98.0.0/24\n    vlan: 20\n    vpn:\n      port: 51821\n      \
                   peers:\n        - name: sensor-hall\n          address: 10.98.0.2\n          key: \
                   +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=\n";
    let gateway = "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\n  - \
                   network: office\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
                   149.112.112.112]\nvault:\n  unlock: passphrase\n";
    built_on(project, gateway).golden("wireguard", "wireguard/two-networks");
}

/// The modules that write nothing in their own name, and why: what they
/// answer for is something else, held elsewhere. The `contract` stage reads
/// this list beside `tests/golden/`.
const WRITE_NOTHING: &[(&str, &str)] = &[
    (
        "system-file",
        "a base module: what it writes is its caller's",
    ),
    (
        "systemd-unit",
        "a base module: what it writes is its caller's",
    ),
    ("account", "a base module: what it writes is its caller's"),
    (
        "signer",
        "a base module: what it writes is its caller's, the admissions a module asking the signer names",
    ),
    (
        "apt",
        "a base module: what it writes is its caller's, and the packages'",
    ),
    ("unbound", "a base module: what it writes is the networks'"),
    ("kea", "a base module: what it writes is the networks'"),
    (
        "networkmanager",
        "a base module: what it writes is the networks'",
    ),
    ("manuals", "it installs the manual's reader"),
    ("bus", "it installs the system bus"),
    (
        "nss",
        "it installs systemd's module of the name service switch",
    ),
    ("packages", "it installs what the configuration lists"),
    (
        "zfs",
        "it installs the package it built, atomos-openzfs, and what it depends on",
    ),
];

#[test]
fn what_writes_nothing_of_its_own_writes_nothing() {
    // In every case here: a module on the list that started writing would
    // need golden cases of its own.
    //
    // Each example built as its turn comes: two built machines at once are
    // more than a stack holds.
    for example in ["office/gw01.atomos.yaml", "lobby/kiosk01.atomos.yaml"] {
        let built = built_example(example);
        for (module, why) in WRITE_NOTHING {
            assert_eq!(built.written_by(module), "", "{module}: {why}");
        }
        for writer in built.writers() {
            assert!(
                WRITE_NOTHING.iter().all(|(module, _)| *module != writer),
                "{writer} writes"
            );
        }
    }
}

#[test]
fn the_modules_run_in_levels_each_after_what_it_names() {
    // A level is every module whose named ones run in levels before it, in
    // the order of the names: the library modules others write through
    // first, then what writes through them -- the order a build's steps
    // start from, worked out by the one dependency model's engine (decision
    // 0159). A module that names another, or names one no longer, moves a
    // line here: a reviewed diff.
    let registry =
        atomos_modules::registry().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut written = String::new();
    for (level, modules) in registry.levels().iter().enumerate() {
        written.push_str(&(level + 1).to_string());
        written.push_str(": ");
        let names: Vec<&str> = modules.iter().map(|id| id.word()).collect();
        written.push_str(&names.join(" "));
        written.push('\n');
    }
    common::golden_text("registry/levels", &written);
}

/// Verifies: STD-SEC-38, M4.9. Technique: scenario. Oracle: approved.
///
/// Every enforced `AppArmor` profile in the images of four examples
/// (roadmap M4.9, Q-576; the block enforcedonly): the office's gateway and
/// the studio's router, which route; the studio's file server, which
/// keeps; and the laptop of the desktop's example, which enforces its
/// consoles' unit at a halt and its pool's -- each profile as the unit
/// builder lays it under `/etc/apparmor.d`, held to its golden copy
/// `apparmor/<example>.txt`, so that a rule a manifest's change adds or
/// drops is a reviewed diff.
#[test]
fn the_examples_profiles_are_held_to_their_goldens() {
    for (example, case) in [
        ("office/gw01.atomos.yaml", "office-gateway"),
        ("studio/router.atomos.yaml", "studio-router"),
        ("studio/files.atomos.yaml", "studio-files"),
        ("laptop-desktop/kq7zvx.atomos.yaml", "laptop-desktop"),
    ] {
        let built = common::built_example(example);
        let mut profiles = String::new();
        for (path, _) in built.image.under("/etc/apparmor.d") {
            let _ = writeln!(profiles, "== /{path}");
            profiles.push_str(&built.text(&format!("/{path}")));
        }
        assert_ne!(profiles, "", "{example} enforces a profile");
        common::golden_text(&format!("apparmor/{case}"), &profiles);
    }
}

/// Requirement: no unit, drop-in or `AppArmor` profile of any example
/// machine names atomos's directory on the ESP otherwise than by its one
/// spelling, which the kernel names it by. Technique: exhaustive over the
/// examples' machines, each built in process, held to the build audit's own
/// rule. Oracle: systemd 257, which leaves a unit's place read-only where it
/// differs from the kernel's name by a byte (the `EROFS` of
/// `atomos-pool-create-data` on d28b778dd4c).
#[test]
fn no_example_s_unit_names_atomos_s_esp_directory_otherwise() {
    let machines = common::example_machines();
    assert!(
        machines.len() >= 9,
        "the examples' machines are read: {machines:?}"
    );
    for example in machines {
        let built = common::built_example(&example);
        if let Err(carries) =
            atomos_engine::audit::every_esp_place_is_spelt_as_its_owner(&built.image)
        {
            panic!("{example}: {}", atomos_error::said(&carries));
        }
    }
}

/// Verifies: REQ-LOGIN-192. Technique: exhaustive over the examples'
/// machines, each built in process, Linux-PAM's library laid beside what
/// the modules wrote as the root's `libpam0g` lays it on a real build,
/// held to the build audit's own two rules of PAM. Oracle: the rules
/// (`atomos_engine::audit::the_fallback_refuses`,
/// `every_session_s_service_has_its_stack`), over what the modules write:
/// the fallback the memory module lays, and the services of the units the
/// desktop, the login screen and the kiosk open sessions through.
#[test]
fn every_example_s_pam_fallback_refuses_and_each_session_has_its_own_stack() {
    let machines = common::example_machines();
    assert!(
        machines.len() >= 9,
        "the examples' machines are read: {machines:?}"
    );
    let mut sessions = 0;
    for example in machines {
        let mut built = built_example(&example);
        built
            .image
            .write("/usr/lib/x86_64-linux-gnu/libpam.so.0", b"\x7fELF", 0o644)
            .unwrap_or_else(|error| panic!("{example}: {}", atomos_error::said(&error)));
        for rule in [
            atomos_engine::audit::the_fallback_refuses,
            atomos_engine::audit::every_session_s_service_has_its_stack,
        ] {
            if let Err(carries) = rule(&built.image) {
                panic!("{example}: {}", atomos_error::said(&carries));
            }
        }
        sessions += built
            .image
            .placed_units()
            .values()
            .filter(|entry| match &entry.content {
                Content::File(text) => String::from_utf8_lossy(text)
                    .lines()
                    .any(|line| line.len() > "PAMName=".len() && line.starts_with("PAMName=")),
                _ => false,
            })
            .count();
    }
    // The rule of a session's service met a session at all: the kiosk's
    // and the desktop's.
    assert!(sessions >= 2, "{sessions} sessions through PAM");
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: scenario, over the
/// examples whose profiles are held to their goldens. Oracle: the claims'
/// own list (`atomos_config::expectations::enforced_on`).
///
/// The units an example's image writes with `AppArmorProfile=` are exactly
/// those the claims ask enforced on that machine -- the manifests'
/// `Enforcement` and the claims' list are one fact -- each named by its own
/// profile, wanting and ordered after the one loader of every enforced
/// profile, whose unit runs the parser once on exactly those profiles and
/// is the image's one unit that names the parser; no such loader where
/// none is enforced; and the image installs `AppArmor`'s parser where one
/// is or the machine is a cluster's member, and only there.
#[test]
fn the_units_an_image_enforces_are_the_claims_and_each_is_loaded_first() {
    for example in [
        "office/gw01.atomos.yaml",
        "studio/router.atomos.yaml",
        "studio/files.atomos.yaml",
        "laptop-desktop/kq7zvx.atomos.yaml",
    ] {
        let built = common::built_example(example);
        let loader = atomos_config::expectations::profiles_loader_unit();
        let mut attached = Vec::new();
        let mut naming_the_parser = Vec::new();
        for (path, _) in built.image.under("/etc/systemd/system") {
            // A unit's own file, directly in the directory: not a link of a
            // target's wants, nor a drop-in.
            let Some(unit) = path
                .strip_prefix("etc/systemd/system/")
                .filter(|unit| unit.ends_with(".service") && !unit.contains('/'))
            else {
                continue;
            };
            let Some(text) = built
                .image
                .read(&format!("/{path}"))
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            else {
                continue;
            };
            if text.contains("apparmor_parser") {
                naming_the_parser.push(unit.to_owned());
            }
            let profiles: Vec<&str> = text
                .lines()
                .filter_map(|line| line.strip_prefix("AppArmorProfile="))
                .collect();
            if profiles.is_empty() {
                continue;
            }
            let profile = unit.trim_end_matches(".service");
            assert_eq!(profiles, [profile], "{example}: {unit}");
            for directive in ["Wants", "After"] {
                assert!(
                    text.lines()
                        .any(|line| line == format!("{directive}={loader}")),
                    "{example}: {unit} says {directive}={loader}"
                );
            }
            attached.push(unit.to_owned());
        }
        attached.sort();
        let mut claimed = atomos_config::expectations::enforced_on(&built.config);
        claimed.sort();
        assert_eq!(attached, claimed, "{example}");
        if attached.is_empty() {
            assert_eq!(naming_the_parser, Vec::<String>::new(), "{example}");
        } else {
            assert_eq!(
                naming_the_parser,
                std::slice::from_ref(&loader),
                "{example}"
            );
            let loading = built.text(&format!("/etc/systemd/system/{loader}"));
            let profiles: Vec<String> = attached
                .iter()
                .map(|unit| format!("/etc/apparmor.d/{}", unit.trim_end_matches(".service")))
                .collect();
            assert_eq!(
                loading
                    .lines()
                    .filter(|line| line.starts_with("ExecStart="))
                    .collect::<Vec<_>>(),
                [format!(
                    "ExecStart=/usr/sbin/apparmor_parser --replace --skip-cache -- {}",
                    profiles.join(" ")
                )],
                "{example}: {loading}"
            );
        }
        assert_eq!(
            built.plan.steps.iter().any(|planned| planned
                .step
                .installs
                .iter()
                .any(|name| name == "apparmor")),
            atomos_config::expectations::parser_on(&built.config),
            "{example}"
        );
    }
}

/// The plan each machine of the examples the project's layout was tried on
/// builds (decision 0282, amended 2026-12-25, L7): the studio, the office,
/// the lobby and the company, each step's module and summary in the order
/// it runs, held to its golden copy `plans/<project>-<machine>.txt` -- one
/// directory deep, as every case is -- a step a change of layout adds,
/// drops or moves is a reviewed diff. The keys are left out: they hang on
/// the modules' epochs, which every module's change moves.
///
/// Verifies: S-FILE-1. Technique: scenario. Oracle: approved.
#[test]
fn the_examples_plans_are_held_to_their_goldens() {
    for project in ["company", "lobby", "office", "studio"] {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples")
            .join(project);
        let mut machines: Vec<String> = std::fs::read_dir(&directory)
            .expect("the example")
            .map(|entry| {
                entry
                    .expect("a file")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter_map(|name| name.strip_suffix(".atomos.yaml").map(str::to_owned))
            .collect();
        machines.sort();
        assert_ne!(machines, Vec::<String>::new(), "{project}");
        for machine in machines {
            let plan = common::plan_of(&format!("{project}/{machine}.atomos.yaml"));
            let mut steps = String::new();
            for planned in &plan.steps {
                let _ = writeln!(steps, "{}\t{}", planned.module, planned.step.summary);
            }
            common::golden_text(&format!("plans/{project}-{machine}"), &steps);
        }
    }
}

/// The uuid of [`pushed_to`]'s profile of `lan`, as its keyfile has it.
const LAN_UUID: &str = "6f1d2c3b-4a59-5e6f-8a7b-9c0d1e2f3a4b";

/// [`pushed_to`] bound to its machine, `lan` on the card in the PCI slot
/// `0000:00:11.0`, with its profile as the build writes it for the machine:
/// its name, its uuid and its interface.
fn pushed_to_on_its_card(bound: bool) -> atomos_config::schema::Config {
    let mut config = pushed_to();
    config
        .bind(atomos_config::machine::Machine {
            hostname: "gw".to_owned(),
            profiles: vec![atomos_config::machine::Profile {
                path: "etc/NetworkManager/system-connections/lan.nmconnection".to_owned(),
                mode: 0o600,
                contents: format!(
                    "[connection]\nid=lan\nuuid={LAN_UUID}\ntype=vlan\ninterface-name=lan\n"
                ),
            }],
            bound: if bound {
                vec!["lan".to_owned()]
            } else {
                Vec::new()
            },
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: if bound {
                vec![("lan".to_owned(), "pci-0000:00:11.0".to_owned())]
            } else {
                Vec::new()
            },
        })
        .expect("bound");
    config
}

/// Verifies: REQ-UPDATE-247. Technique: partition. Oracle: specification.
#[test]
fn updates_checks_at_every_start_that_the_network_versions_are_pushed_from_comes_up() {
    let built = built_assembled(pushed_to_on_its_card(true));
    built.golden("updates", "updates/checks-networks");
    let unit = built.text(&format!(
        "/etc/systemd/system/{}",
        atomos_config::schema::update::NETWORKS
    ));
    assert!(
        unit.contains(&format!(
            "ExecStart=/usr/lib/atomos/atomos-update networks held lan:{LAN_UUID}\n"
        )),
        "{unit}"
    );
    // After NetworkManager, whose word it judges, and never after the
    // network: a network that never answers holds no boot.
    let after: Vec<&str> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("After="))
        .flat_map(str::split_whitespace)
        .collect();
    assert!(after.contains(&"NetworkManager.service"), "{unit}");
    assert!(!after.contains(&"network-online.target"), "{unit}");
    assert!(unit.contains("RestrictAddressFamilies=AF_UNIX\n"), "{unit}");
    // Its own account, which the system bus lets in: never a user of the
    // moment, whose connection Debian's bus closes as it opens.
    let user = format!("User={}", atomos_config::schema::update::NETWORKS_ACCOUNT);
    assert!(unit.lines().any(|line| line == user), "{unit}");
    assert!(!unit.contains("DynamicUser=yes"), "{unit}");
    // A check of the boot's assessment: required by, and before,
    // `boot-complete.target`.
    let requires = format!(
        "/etc/systemd/system/boot-complete.target.requires/{}",
        atomos_config::schema::update::NETWORKS
    );
    assert!(
        built.written_by("updates").contains(&requires),
        "{requires}"
    );
    // Its first verdict stands: never restarted, which would hold the
    // version on trial for good where it fails.
    let check = built.text(&format!(
        "/etc/systemd/system/{}.d/{}",
        atomos_config::schema::update::NETWORKS,
        atomos_modules::systemd::BOOT_CHECK
    ));
    assert!(check.contains("OnFailure="), "{check}");
    assert!(!check.contains("Restart=on-failure"), "{check}");
    // A machine that binds the network to no card has none to check: an
    // image an installer binds has no profile of it yet.
    let unbound = built_assembled(pushed_to_on_its_card(false)).written_by("updates");
    assert!(
        !unbound.contains(atomos_config::schema::update::NETWORKS),
        "{unbound}"
    );
}
