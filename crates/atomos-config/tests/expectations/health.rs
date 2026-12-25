// SPDX-License-Identifier: Apache-2.0

//! The hardware's health: a sensor past its marks, and a kernel's crash
//! records written, read and journalled (decision 0250).

use atomos_config::expectations::{Breaker, Check, Level, Why};

use super::check_of;
use super::common::claims::claims;

#[test]
fn the_hardware_s_claims_ask_the_running_watch_and_its_own_verdict() {
    // M7.16: the claims ask the watch, never a copy of it -- its unit
    // active, which a unit of `Type=notify` is once the watch read the
    // machine, and its verdict as it told systemd. A sensor past a high
    // mark is the journal's warning and leaves the verdict holding; a
    // fan's alarm, or a counted memory error, breaks it.
    use atomos_hardware::edac::{Controller, Counts};
    use atomos_hardware::hwmon::Severity;
    use atomos_node_health::observation::{Observed, Past, Sensor};
    use atomos_node_health::verdict::status;

    let claims = claims("");
    let unit = "atomos-node-health.service";
    for id in ["health:sensors_watched", "health:memory_errors_watched"] {
        let Check::CommandSucceeds { argv } = check_of(&claims, id) else {
            panic!("{id} asks systemd");
        };
        assert_eq!(
            argv[..],
            ["systemctl", "is-active", "--quiet", unit],
            "{id}"
        );
        assert_eq!(
            breaker_of(id),
            (
                format!("systemctl stop {unit}"),
                format!("systemctl start {unit}")
            )
        );
    }
    let told = |now: &Observed| format!("StatusText={}\n", status(now));
    let past = |severity| {
        let mut now = Observed::default();
        now.monitors.insert("hwmon1".to_owned());
        now.sensors.insert(
            Sensor {
                device: "hwmon1".to_owned(),
                attribute: "fan1_alarm".to_owned(),
            },
            Past {
                chip: Some("nct6775".to_owned()),
                severity,
                mark: None,
            },
        );
        now
    };
    let mut counted = Observed::default();
    counted.memory.insert(
        "mc0".to_owned(),
        Controller {
            name: "mc0".to_owned(),
            counts: Some(Counts {
                corrected: 1,
                uncorrected: 0,
            }),
            modules: Vec::new(),
        },
    );
    for (id, holding, broken) in [
        (
            "health:sensors_within_limits",
            vec![Observed::default(), past(Severity::Limit), counted.clone()],
            past(Severity::Critical),
        ),
        (
            "health:memory_errors",
            vec![Observed::default(), past(Severity::Critical)],
            counted.clone(),
        ),
    ] {
        let Check::CommandOutputContains { argv, needle } = check_of(&claims, id) else {
            panic!("{id} reads the watch's verdict");
        };
        assert_eq!(
            argv[..],
            ["systemctl", "show", "--property=StatusText", unit],
            "{id}"
        );
        for now in &holding {
            assert!(told(now).contains(&needle), "{id}: {}", told(now));
        }
        assert!(!told(&broken).contains(&needle), "{id}: {}", told(&broken));
    }
}

/// A tree laid out as the kernel's `/sys` is, in a directory of the test's
/// own: each file with its value, each path ending in `/` a directory.
fn sys(tree: &[(&str, &str)]) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-claim-sys-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    for (path, value) in tree {
        let file = temporary.path().join(path);
        if path.ends_with('/') {
            std::fs::create_dir_all(&file).expect("made");
        } else {
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(&file, value).expect("written");
        }
    }
    temporary
}

/// `script` run by `sh` with `/sys/` read as `root`, as the claims' own
/// scripts and their breakers run on a machine: whether it succeeded, and
/// what it said.
fn ran_over(root: &std::path::Path, script: &str) -> (bool, String) {
    let script = script.replace("/sys/", &format!("{}/sys/", root.display()));
    let out = atomos_testkit::run::command("sh")
        .args(["-c", &script])
        .output()
        .expect("sh runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// The script of the claim `id`, on every machine.
fn script_of(id: &str) -> String {
    let Check::CommandSucceeds { argv } = check_of(&claims(""), id) else {
        panic!("{id} is a script");
    };
    assert_eq!(argv[..2], ["sh", "-c"], "{id}");
    argv[2].clone()
}

/// The breaker of the claim `id`: what breaks it and what mends it.
fn breaker_of(id: &str) -> (String, String) {
    let claims = claims("");
    let claim = claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| panic!("no claim {id}"));
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("{id} has commands that break it");
    };
    (breaks.clone(), mends.clone())
}

/// The firmware's store as `efi_pstore` and pstore show it, registered and
/// writing; pstore's file system an empty directory, as it is mounted.
const REGISTERED: &[(&str, &str)] = &[
    ("sys/module/pstore/parameters/backend", "efi_pstore\n"),
    ("sys/module/efi_pstore/initstate", "live\n"),
    ("sys/module/efi_pstore/parameters/pstore_disable", "N\n"),
    ("sys/fs/pstore/", ""),
    ("sys/firmware/efi/efivars/", ""),
];

#[test]
fn every_machine_claims_its_crash_records_are_written_read_and_journalled() {
    // Decision 0250: the four claims on every machine, whatever it declares
    // -- one with nothing written, a virtual machine and real hardware
    // alike, each booted by UEFI.
    for source in ["", "target: vm\n"] {
        let claims = claims(source);
        for (id, level) in [
            ("health:crash_store", Level::Two),
            ("health:crash_room", Level::Three),
            ("health:crash_records_read", Level::Three),
            ("health:crash_records_journalled", Level::Two),
        ] {
            let claim = claims
                .iter()
                .find(|claim| claim.id == id)
                .unwrap_or_else(|| panic!("no claim {id} in {source:?}"));
            assert_eq!(claim.level, level, "{id}");
            assert_eq!(claim.origin.field, "health", "{id}");
        }
    }
    // The store is the one the kernel command line names.
    assert_eq!(atomos_config::expectations::CRASH_STORE, "efi_pstore");
    let (breaks, mends) = breaker_of("health:crash_store");
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        ("rmmod efi_pstore", "modprobe efi_pstore")
    );
    let claims = claims("");
    let room = claims
        .iter()
        .find(|claim| claim.id == "health:crash_room")
        .expect("the room's claim");
    assert!(
        matches!(room.breaker, Breaker::Unbreakable(Why::Hardware, _)),
        "{:?}",
        room.breaker
    );
}

#[test]
fn the_crash_store_holds_registered_and_fails_unregistered_disabled_or_unmounted() {
    // pstore's file system asked of the tree, as findmnt asks the machine.
    let script = script_of("health:crash_store").replace("findmnt -n -t pstore ", "test -d ");
    let registered = sys(REGISTERED);
    assert_eq!(ran_over(registered.path(), &script), (true, String::new()));
    // Unloaded, as the breaker leaves it: pstore names no backend.
    let unregistered = sys(&[
        ("sys/module/pstore/parameters/backend", "(null)\n"),
        ("sys/fs/pstore/", ""),
    ]);
    let (held, said) = ran_over(unregistered.path(), &script);
    assert!(!held, "{said}");
    assert_eq!(said, "pstore writes to (null)\n");
    // Another store took pstore -- ACPI's ERST, say.
    let erst = sys(&[("sys/module/pstore/parameters/backend", "erst\n")]);
    assert_eq!(
        ran_over(erst.path(), &script),
        (false, "pstore writes to erst\n".to_owned())
    );
    // Loaded, and told to write nothing.
    let mut disabled = REGISTERED.to_vec();
    disabled[2] = ("sys/module/efi_pstore/parameters/pstore_disable", "Y\n");
    let disabled = sys(&disabled);
    assert_eq!(
        ran_over(disabled.path(), &script),
        (
            false,
            "efi_pstore is not loaded, or writes nothing\n".to_owned()
        )
    );
    // Registered, and no pstore file system to read a record back from.
    let unmounted = sys(&REGISTERED[..3]);
    assert_eq!(
        ran_over(unmounted.path(), &script),
        (
            false,
            format!(
                "no pstore file system at {}/sys/fs/pstore\n",
                unmounted.path().display()
            )
        )
    );
}

#[test]
fn a_record_left_in_the_store_or_in_pstore_breaks_the_claim_and_the_breaker_bites() {
    let script = script_of("health:crash_records_read");
    let clean = sys(REGISTERED);
    assert_eq!(ran_over(clean.path(), &script), (true, String::new()));
    // The breaker writes a part of a record into the store, as efi_pstore
    // names one, and the claim fails naming it; mended, it holds again.
    let (breaks, mends) = breaker_of("health:crash_records_read");
    assert!(ran_over(clean.path(), &breaks).0, "{breaks}");
    let (held, said) = ran_over(clean.path(), &script);
    assert!(!held);
    assert_eq!(
        said,
        "crash records unread: dump-type0-1-1-1-D-cfc8fc79-be2e-4ddc-97f0-9f98bfe298a0\n"
    );
    assert!(ran_over(clean.path(), &mends).0, "{mends}");
    assert_eq!(ran_over(clean.path(), &script), (true, String::new()));
    // A record pstore shows and nobody took out.
    let mut shown = REGISTERED.to_vec();
    shown.push((
        "sys/fs/pstore/dmesg-efi_pstore-173456789001",
        "Panic#1 Part1\n",
    ));
    let shown = sys(&shown);
    assert_eq!(
        ran_over(shown.path(), &script),
        (
            false,
            "crash records unread: dmesg-efi_pstore-173456789001\n".to_owned()
        )
    );
    // A part efivarfs still lists after efi_pstore erased it -- it lists
    // what the store held as it was mounted -- reads as empty, and is no
    // part of the store (measured, decision 0250).
    let mut erased = REGISTERED.to_vec();
    erased.push((
        "sys/firmware/efi/efivars/dump-type0-1-1-1797889980-C-cfc8fc79-be2e-4ddc-97f0-9f98bfe298a0",
        "",
    ));
    let erased = sys(&erased);
    assert_eq!(ran_over(erased.path(), &script), (true, String::new()));
    // A variable of that name under another vendor's GUID is no part of a
    // record efi_pstore wrote, nor read.
    let mut foreign = REGISTERED.to_vec();
    foreign.push((
        "sys/firmware/efi/efivars/dump-type0-1-1-1-D-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        "\u{7}\0\0\0x",
    ));
    let foreign = sys(&foreign);
    assert_eq!(ran_over(foreign.path(), &script), (true, String::new()));
    // Another variable of the firmware's is none of a crash's.
    let mut other = REGISTERED.to_vec();
    other.push((
        "sys/firmware/efi/efivars/BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        "\u{7}",
    ));
    let other = sys(&other);
    assert_eq!(ran_over(other.path(), &script), (true, String::new()));
}

#[test]
fn the_store_s_room_is_held_to_a_record_s() {
    // statfs over a directory of the test's, which has room for one; and
    // the same with less room than a record takes, as a full store has.
    let script = script_of("health:crash_room");
    let roomy = sys(REGISTERED);
    assert_eq!(ran_over(roomy.path(), &script), (true, String::new()));
    let (held, said) = ran_over(
        roomy.path(),
        &script.replace("echo $((blocks * size))", "echo 4096"),
    );
    assert!(!held);
    assert_eq!(
        said,
        "the firmware's store has 4096 bytes free, and a panic's record needs 16384\n"
    );
}

#[test]
fn systemd_pstore_writes_into_the_journal_and_clears_the_store_and_the_breaker_bites() {
    // What systemd-analyze shows of the configuration, as a file: the
    // vendor's commented defaults, then atomos's drop-in, then the
    // breaker's, read last.
    let script = script_of("health:crash_records_journalled");
    let configuration = sys(&[(
        "pstore.conf",
        "# /usr/lib/systemd/pstore.conf\n[PStore]\n#Storage=external\n#Unlink=yes\n\n\
         # /etc/systemd/pstore.conf.d/atomos.conf\n[PStore]\nStorage=journal\nUnlink=yes\n",
    )]);
    let shown = |root: &std::path::Path| {
        script.replace(
            "systemd-analyze cat-config systemd/pstore.conf",
            &format!("cat {}/pstore.conf", root.display()),
        )
    };
    assert_eq!(
        ran_over(configuration.path(), &shown(configuration.path())),
        (true, String::new())
    );
    let (breaks, mends) = breaker_of("health:crash_records_journalled");
    assert!(breaks.contains("Storage=external") && breaks.contains("/run/systemd/pstore.conf.d/"));
    assert_eq!(mends, "rm /run/systemd/pstore.conf.d/zz-atomos-broken.conf");
    let file = configuration.path().join("pstore.conf");
    let atomos = std::fs::read_to_string(&file).expect("read");
    for (appended, why) in [
        (
            "\n# /run/systemd/pstore.conf.d/zz-atomos-broken.conf\n[PStore]\nStorage=external\n",
            "kept beside",
        ),
        ("\n# a drop-in\n[PStore]\nUnlink=no\n", "left in the store"),
    ] {
        std::fs::write(&file, format!("{atomos}{appended}")).expect("written");
        let (held, said) = ran_over(configuration.path(), &shown(configuration.path()));
        assert!(!held, "{why}");
        assert!(
            said.starts_with("systemd-pstore keeps its records elsewhere"),
            "{said}"
        );
    }
}
