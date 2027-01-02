// SPDX-License-Identifier: Apache-2.0

//! The units that run the keyring, as each way of opening the vault writes
//! them: rendered through the unit module into an image, and read back as
//! systemd reads them -- line by line, each line one directive.

use std::collections::BTreeSet;

use atomos_config::accounts::{MACHINE_PIDS, STOP_ANSWERED};
use atomos_config::machine::Subsystem;
use atomos_config::schema::Config;
use atomos_config::schema::vault::{
    EARLY_UNIT, KEPT_UNIT, KEYRING_UNIT, NETWORKS_DIRECTORY, OPENED_UNIT, RECORD_UNIT, Unlock,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::{Place, Places};
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sandbox::Refusing;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;
use atomos_program_manifest::{ProgramManifest, Root, Shown};
use atomos_vault::CREDENTIAL_TABLES;

use super::{
    DEVICE_VAULT, EARLY_POOL, ENDED_UNIT, GIVEN, Issue, KEEPING, KEPT, Keyring, NOT_KEPT, Named,
    REASON_WIDTH, UNLOCK, barrier, early_unit, end_said, holding_a_key, keyring,
    named_by_the_tables, reason, serial_watch, services,
};

/// Where the unit module writes a unit.
const UNITS: &str = "/etc/systemd/system";

/// A machine whose vault opens with a passphrase and whose one pool,
/// `data`, is encrypted: the vault's key is what opens it. Each case
/// changes the way and the pool of the configuration read, rather than
/// writing one of its own that would have to pass the configuration's
/// own rules first.
const POOLED: &str = "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
         encrypted: true\n    datasets:\n      - name: srv\n        \
         path: /srv\n";

/// The ways a vault opens at boot, which the keyring's units are written
/// for: every way (decision 0258).
const AT_BOOT: [Unlock; 3] = [Unlock::Hypervisor, Unlock::Passphrase, Unlock::Tpm];

/// The layout the tests' machine types its passphrase in.
const LAYOUT: &str = "de";

/// What the keyring is told before its other arguments where `way` asks a
/// person: the layout the question names.
fn told(way: Unlock) -> &'static str {
    if way == Unlock::Passphrase {
        "--keyboard de "
    } else {
        ""
    }
}

/// Requirement: decision 0327 -- what a holder of a key is shown of
/// `/run` is its case's, chosen once: the keyring and the early key
/// keep every path their holding shows, and add to it alone. Technique:
/// equivalence partitioning over the ways a vault opens, the device
/// vault kept or not, and the two holders. Oracle: `holding_a_key`'s
/// own list, as each case's unit must see it.
#[test]
fn each_holder_of_a_key_keeps_what_its_holding_shows_of_run() {
    let shown = |program: &ProgramManifest| program.own_run.clone().unwrap_or_default();
    let held = |case, way| shown(&holding_a_key(ProgramManifest::new("x", "x"), case, way));
    for way in AT_BOOT {
        for (holder, case) in [
            (keyring(way, false, LAYOUT, false), Root::Vault),
            (keyring(way, true, LAYOUT, false), Root::Vault),
            (
                early_unit(
                    way,
                    Some("data"),
                    true,
                    LAYOUT,
                    crate::systemd::Failed::Said,
                ),
                Root::EarlyKey,
            ),
            (
                early_unit(way, None, true, LAYOUT, crate::systemd::Failed::Said),
                Root::EarlyKey,
            ),
        ] {
            let own = shown(&holder.program);
            assert!(
                own.starts_with(&held(case, way)),
                "{}, {way:?}: {own:?} drops or changes {:?}",
                holder.program.name,
                held(case, way)
            );
        }
    }
    // Where the TPM opens the vault, the early unit opens the seal by the
    // image's signed PCR policy and the keyring holds one to it to say
    // why it was handed nothing; both read it and neither writes it
    // (decision 0258 as amended 2026-12-29). Both read too the sets of
    // the vault's files the machine record hands on, whose seals come
    // before the seal of the ESP's tree (decision 0304 §3).
    let [key, signature] = atomos_program_manifest::PCR_POLICY;
    let policy = [key, signature, atomos_machine_record::handed::VAULTS].map(Shown::read);
    assert_eq!(held(Root::Vault, Unlock::Tpm), policy);
    assert_eq!(held(Root::EarlyKey, Unlock::Tpm), policy);
}

/// The units `services(way, device_vault, early, halted, failed, (LAYOUT, false))` names -- the
/// device vault, where it is kept, on the pool `data` -- installed
/// into an empty image, and the serial line's agent's path unit where a
/// person types the passphrase, as the step writes them: the vault's
/// gate failing said, as on a machine no administrator signs versions
/// for, unless `falls_back`; the barrier's halt said on the machine's
/// consoles, as on a machine without a desktop.
fn installed_failing(
    way: Unlock,
    device_vault: bool,
    early: Option<&str>,
    falls_back: bool,
) -> Rootfs {
    let failed = if falls_back {
        crate::systemd::Failed::FallsBack
    } else {
        crate::systemd::Failed::Said
    };
    let mut image = Rootfs::new();
    for service in services(
        way,
        device_vault.then_some("data"),
        early,
        crate::systemd::Halted::OnItsConsoles,
        failed,
        (LAYOUT, false),
    ) {
        crate::systemd::install(&mut image, super::ID, &service).unwrap_or_else(|error| {
            panic!(
                "the {} unit is written: {}",
                service.program.name,
                atomos_error::said(&error)
            )
        });
    }
    if way == Unlock::Passphrase {
        crate::systemd::watch(&mut image, super::ID, &serial_watch()).unwrap_or_else(|error| {
            panic!("the path unit is written: {}", atomos_error::said(&error))
        });
    }
    image
}

/// [`installed_failing`] on a machine whose versions nobody signs.
fn installed(way: Unlock, device_vault: bool, early: Option<&str>) -> Rootfs {
    installed_failing(way, device_vault, early, false)
}

/// The unit `file` of `image`, as text.
fn unit(image: &Rootfs, file: &str) -> String {
    let path = format!("{UNITS}/{file}");
    String::from_utf8(
        image
            .read(&path)
            .unwrap_or_else(|| panic!("{path} is written"))
            .to_vec(),
    )
    .expect("a unit is text")
}

/// Whether `unit` holds `line` as one of its lines.
fn holds(unit: &str, line: &str) -> bool {
    unit.lines().any(|written| written == line)
}

/// The lines of `unit` that set `directive`.
fn set(unit: &str, directive: &str) -> Vec<String> {
    let prefix = format!("{directive}=");
    unit.lines()
        .filter(|line| line.starts_with(&prefix))
        .map(str::to_owned)
        .collect()
}

/// That `unit` runs under its `AppArmor` profile `profile`, enforced:
/// named without `-`, so that systemd does not start it where the
/// profile is not loaded (roadmap M4.9).
fn runs_enforced(unit: &str, profile: &str) {
    assert_eq!(
        set(unit, "AppArmorProfile"),
        [format!("AppArmorProfile={profile}")],
        "{unit}"
    );
    // After the profiles' one loader, which it wants.
    for wanted in [
        "Wants=atomos-apparmor-profiles.service",
        "After=atomos-apparmor-profiles.service",
    ] {
        assert!(holds(unit, wanted), "{wanted:?} in:\n{unit}");
    }
}

/// What the vault's coherence rules accept, read, and then opened `way`
/// on a pool that is `pool`: none, plain or encrypted.
fn configured(way: Unlock, pool: Pool) -> Config {
    let mut config = atomos_config::recommended::alone("files.atomos.yaml", "files", POOLED)
        .unwrap_or_else(|error| panic!("it reads: {}", atomos_error::said(&error)));
    if let Some(vault) = config.vault.as_mut() {
        vault.value.unlock.value = way;
    }
    match pool {
        Pool::None => config.pools.clear(),
        Pool::Plain => {
            for each in &mut config.pools {
                each.encrypted = None;
            }
        }
        Pool::Encrypted => {}
    }
    config
}

/// The machine's pool, as far as the keyring's units go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pool {
    /// No pool: no device vault, no early key.
    None,
    /// One that is not encrypted: a device vault, no early key.
    Plain,
    /// One that is: a device vault, and the early key derived for it.
    Encrypted,
}

/// That the keyring's `unit` for `way` is ordered and granted as
/// decision 0152 §7 and decision 0258 as amended 2026-12-23 say.
fn ordered_and_granted(unit: &str, way: Unlock) {
    // Nothing the network is up by waits for it (decision 0152 §7):
    // ordered before the agent that would stop the console's, where it
    // asks a person there, and before nothing at all where the
    // hypervisor hands the passphrase over.
    // A vault that does not open stops nothing else; the keyring's end
    // is said, by the unit it starts as it fails, and nothing else
    // (the coordinator's ruling on speed-r15 D-1 (a), 2026-12-31).
    assert!(set(unit, "FailureAction").is_empty(), "{unit}");
    assert_eq!(
        set(unit, "OnFailure"),
        ["OnFailure=atomos-keyring-ended.service"],
        "{unit}"
    );
    // The TPM's starts in the one moment the image's signed policy
    // opens the seal in, before sysinit.target, after every unit
    // of systemd's that measures into a PCR before then, without
    // systemd's default dependencies, which would order it after
    // (decision 0258 as amended 2026-12-23).
    // After systemd's tmpfiles whichever way, which make the bus's
    // directory it is shown (decision 0327 as amended 2026-12-28).
    let (before, after) = match way {
        Unlock::Tpm => (
            vec!["Before=sysinit.target shutdown.target"],
            vec![
                "After=tpm2.target systemd-tpm2-setup-early.service \
                     systemd-tpm2-setup.service systemd-pcrmachine.service \
                     systemd-pcrfs-root.service systemd-tmpfiles-setup.service \
                     atomos-early-unlock.service",
            ],
        ),
        // Where it asks a person, after the console's keymap is
        // loaded, which the unit builder orders, and its loader wanted.
        Unlock::Passphrase => (
            vec!["Before=systemd-ask-password-wall.service"],
            vec!["After=dbus.service systemd-tmpfiles-setup.service keyboard-setup.service"],
        ),
        Unlock::Hypervisor => (
            Vec::new(),
            vec!["After=dbus.service systemd-tmpfiles-setup.service"],
        ),
    };
    assert_eq!(set(unit, "Before"), before, "{unit}");
    assert_eq!(set(unit, "After"), after, "{unit}");
    // And the keymap's loader where it asks -- never the early unit,
    // which the target reached once it runs wants (REQ-VAULT-117).
    let wants = match way {
        Unlock::Passphrase => "Wants=systemd-tmpfiles-setup.service keyboard-setup.service",
        Unlock::Tpm | Unlock::Hypervisor => "Wants=systemd-tmpfiles-setup.service",
    };
    assert_eq!(set(unit, "Wants"), [wants], "{unit}");
    assert_eq!(
        holds(unit, "DefaultDependencies=no"),
        way == Unlock::Tpm,
        "{unit}"
    );
    // The TPM, in its role, for the one way; a `/dev` of its own,
    // with no device, for the others.
    let devices: Vec<&str> = match way {
        Unlock::Tpm => vec!["DeviceAllow=/dev/tpmrm0 rw"],
        Unlock::Hypervisor | Unlock::Passphrase => Vec::new(),
    };
    assert_eq!(set(unit, "DeviceAllow"), devices, "{unit}");
    assert_eq!(
        holds(unit, "PrivateDevices=yes"),
        way != Unlock::Tpm,
        "{unit}"
    );
    assert_eq!(
        holds(unit, "SupplementaryGroups=tss"),
        way == Unlock::Tpm,
        "{unit}"
    );
}

/// Requirement: REQ-VAULT-363 and decision 0065 as amended 2026-12-31 --
/// a keyring that keeps a device vault holds it to its anchor in the
/// TPM whichever way the vault opens: it is given the TPM in its role
/// and ordered after the TPM the firmware names; one that keeps none is
/// given the TPM on the TPM's way alone. Technique: decision table over
/// the way the vault opens and whether a device vault is kept. Oracle:
/// systemd.exec(5) (`DeviceAllow=`, `PrivateDevices=`,
/// `SupplementaryGroups=`) and systemd.unit(5) (`After=`), as the role
/// grants the device and its group.
#[test]
fn a_keyring_that_keeps_a_device_vault_is_given_the_tpm_whichever_way_the_vault_opens() {
    for way in AT_BOOT {
        for device_vault in [false, true] {
            let image = installed(way, device_vault, None);
            let unit = unit(&image, "atomos-keyring.service");
            let given = device_vault || way == Unlock::Tpm;
            let case = format!("{way:?}, a device vault kept: {device_vault}");
            let devices: Vec<&str> = if given {
                vec!["DeviceAllow=/dev/tpmrm0 rw"]
            } else {
                Vec::new()
            };
            assert_eq!(set(&unit, "DeviceAllow"), devices, "{case}:\n{unit}");
            assert_eq!(
                holds(&unit, "SupplementaryGroups=tss"),
                given,
                "{case}:\n{unit}"
            );
            assert_eq!(
                holds(&unit, "PrivateDevices=yes"),
                !given,
                "{case}:\n{unit}"
            );
            let after_the_tpm = set(&unit, "After")
                .iter()
                .any(|line| line.split([' ', '=']).any(|word| word == "tpm2.target"));
            assert_eq!(after_the_tpm, given, "{case}:\n{unit}");
        }
    }
}

/// Requirement: Q-115 and decision 0031 -- the keyring opens the vault
/// the one way the configuration names, ready once it is open or known
/// not to, with no fallback and no retry; Q-499 -- a vault that does not
/// open stops nothing but what needs it, its cause on the console;
/// decision 0152 §7 -- it stands in the trust layer and nothing the
/// network is up by waits for it; Q-120 -- a hypervisor's passphrase is
/// imported as a credential; and it stops before the system bus its
/// secret agent talks over (the owner, 2026-12-23 07:20: no retry loop on
/// the bus). Technique: equivalence partitioning over the ways a vault
/// opens at boot, each unit rendered through the unit module and read
/// line by line. Oracle: systemd.service(5), systemd.unit(5)
/// (`FailureAction=` defaults to `none`; stopping is ordered in reverse
/// of starting) and systemd.exec(5) -- the directives that say each
/// requirement -- Q-499 and decision 0152.
#[test]
fn the_keyring_opens_the_vault_the_one_way_its_unit_names() {
    for way in AT_BOOT {
        let image = installed(way, false, None);
        let unit = unit(&image, "atomos-keyring.service");
        for wanted in [
            format!(
                "ExecStart=/usr/lib/atomos/atomos-keyring {}{}",
                told(way),
                way.word()
            ),
            // Ready when the vault is open, or known not to; the cause
            // on its console.
            "Type=notify".to_owned(),
            "Restart=no".to_owned(),
            "StandardError=journal+console".to_owned(),
            "WantedBy=multi-user.target".to_owned(),
            // In the trust layer's slice (decision 0152).
            "Slice=base-trust.slice".to_owned(),
            // Its own runtime directory, which no one else reads.
            "RuntimeDirectory=atomos-keyring".to_owned(),
            "RuntimeDirectoryMode=0700".to_owned(),
            // Root, and nothing a root process could otherwise do.
            "User=root".to_owned(),
            "CapabilityBoundingSet=".to_owned(),
            "NoNewPrivileges=yes".to_owned(),
            "ProtectSystem=strict".to_owned(),
            "ProcSubset=pid".to_owned(),
            "DevicePolicy=closed".to_owned(),
            // Local sockets alone.
            "PrivateNetwork=yes".to_owned(),
            "IPAddressDeny=any".to_owned(),
            "RestrictAddressFamilies=AF_UNIX".to_owned(),
            // None of the calls that need a capability or change what the
            // kernel grants, each group refused on its own line.
            "SystemCallFilter=@system-service memfd_secret".to_owned(),
            "SystemCallFilter=~@privileged".to_owned(),
            "SystemCallFilter=~@resources".to_owned(),
            // Nothing of the open vault swapped out or dumped.
            "MemorySwapMax=0".to_owned(),
            "MemoryZSwapMax=0".to_owned(),
            "LimitCORE=0".to_owned(),
        ] {
            assert!(holds(&unit, &wanted), "{wanted:?} in:\n{unit}");
        }
        // Among the machine's processes, which it reads the asker's unit
        // from, said where the audit reads it -- and no PID namespace of
        // its own, which would hide them.
        assert_eq!(set(&unit, MACHINE_PIDS).len(), 1, "{unit}");
        // The machine's processes seen by number: hidepid= would hide them.
        assert!(set(&unit, "ProtectProc").is_empty(), "{unit}");
        assert_eq!(set(&unit, "ProcSubset"), ["ProcSubset=pid"], "{unit}");
        assert!(!holds(&unit, "PrivatePIDs=yes"), "{unit}");
        ordered_and_granted(&unit, way);
        // The hypervisor's credential for the one way, the password
        // agents' directory for the other, and neither for the rest.
        assert_eq!(
            holds(&unit, "ImportCredential=atomos.vault"),
            way == Unlock::Hypervisor,
            "{unit}"
        );
        assert_eq!(
            holds(&unit, "BindPaths=/run/systemd/ask-password"),
            way == Unlock::Passphrase,
            "{unit}"
        );
        // A person's, or the wait for readiness, as the unit had it
        // before (decision 0031); the TPM's a minute, a TPM that does not
        // answer holding `sysinit.target` up no longer.
        let patience = match way {
            Unlock::Tpm => "TimeoutStartSec=1min",
            Unlock::Hypervisor | Unlock::Passphrase => "TimeoutStartSec=infinity",
        };
        assert_eq!(set(&unit, "TimeoutStartSec"), [patience], "{unit}");
        // Without default dependencies, what they would say of shutdown.
        assert_eq!(
            holds(&unit, "Conflicts=shutdown.target"),
            way == Unlock::Tpm,
            "{unit}"
        );
        assert!(set(&unit, "ImportCredential").len() <= 1, "{unit}");
        // The TPM's: nothing of `/run` it writes, the image's signed
        // PCR policy shown to read, which the early unit opens the seal
        // by and the keyring holds one to, to say why it was handed
        // nothing -- never a question (decision 0258 as amended
        // 2026-12-29, Q-484).
        assert!(!holds(&unit, "BindPaths=-/run/atomos-vault"), "{unit}");
        for policy in [
            "BindReadOnlyPaths=-/run/systemd/tpm2-pcr-public-key.pem",
            "BindReadOnlyPaths=-/run/systemd/tpm2-pcr-signature.json",
        ] {
            assert_eq!(holds(&unit, policy), way == Unlock::Tpm, "{unit}");
        }
        // No device vault, no mount named.
        assert!(!unit.contains("atomos\\x2dkeyring"), "{unit}");
        assert!(set(&unit, "Requires").is_empty(), "{unit}");
    }
}

/// Verifies: REQ-VAULT-367. Requirement: decision 0152 §7 as Q-499
/// amends it (2026-12-26 and 2026-12-30), with decisions 0067 and 0078
/// -- on a machine an administrator signs versions for, the vault's gate
/// and the early key that fail start the updater's fallback, which
/// starts the version before where this one is on trial; on any other
/// neither does more than fail, said; the keyring stays up and, as it
/// fails, starts the one unit that says its end and nothing else -- no
/// fallback, no action of the machine's (the coordinator's ruling on
/// speed-r15 D-1 (a), 2026-12-31) --; nothing halts the machine.
/// Technique: equivalence partitioning over the ways a vault opens and
/// the two failures a machine has. Oracle: systemd.unit(5) --
/// `OnFailure=` starts its units as the unit enters the failed state,
/// `FailureAction=` acts on the machine -- and Q-499.
#[test]
fn the_vault_s_gate_and_the_early_key_fall_back_where_versions_are_signed_and_never_halt() {
    for way in AT_BOOT {
        for falls_back in [true, false] {
            let image = installed_failing(way, true, Some("data"), falls_back);
            let fallback = if falls_back {
                vec!["OnFailure=atomos-update-check-failed.target".to_owned()]
            } else {
                Vec::new()
            };
            let gate = unit(&image, OPENED_UNIT);
            let early = unit(&image, atomos_config::schema::vault::EARLY_UNIT);
            for failing in [&gate, &early] {
                assert_eq!(set(failing, "OnFailure"), fallback, "{failing}");
                assert!(set(failing, "FailureAction").is_empty(), "{failing}");
            }
            let keyring = unit(&image, "atomos-keyring.service");
            assert_eq!(
                set(&keyring, "OnFailure"),
                ["OnFailure=atomos-keyring-ended.service"],
                "{keyring}"
            );
            assert!(set(&keyring, "FailureAction").is_empty(), "{keyring}");
        }
    }
}

/// The keyring's tables of a router that serves NTS, backs up and keeps
/// its SSH host key in its device vault, each verb the keyring reads
/// once, beside a line for a person.
const TABLES: [&str; 2] = [
    "# Written by atomos.\n\
     take\tatomos-ssh-host-key-agent.service\tssh_host_ed25519_key\tssh_host_ed25519_key\n\
     keep\tsshd-keygen.service\tssh_host_ed25519_key\n",
    "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw\t\
     gw.office.example.com\n\
     peer\tatomos-pair.service\tpair.pem\tpair.key\tpair.anchor\tpair_gw\tgw.office.example.com\n\
     pool\tatomos-pool-import.service\tkey\tdata\n\
     give\tatomos-backup.service\tkey\tbackup\n",
];

/// Verifies: the units the build names to the unit that says the
/// keyring's end are the keyring's own reading of its tables -- given a
/// secret as systemd starts them, and taking it themselves -- and the
/// keyring's program reads the unit's words back as the same (the
/// coordinator's decision on the review of keyringend, 2026-12-31).
/// Technique: equivalence partitioning over the tables' verbs. Oracle:
/// `atomos_keyring::credentials::Table` and
/// `atomos_keyring::ended::Named`, the program's own.
#[test]
fn the_units_named_are_the_keyring_s_own_reading_of_its_tables() {
    assert_eq!(
        (GIVEN, KEEPING),
        (atomos_keyring::ended::GIVEN, atomos_keyring::ended::KEEPING)
    );
    let mut table = atomos_keyring::credentials::Table::default();
    for (index, text) in TABLES.iter().enumerate() {
        table
            .read(&index.to_string(), text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let named = named_by_the_tables(TABLES);
    let owned = |units: BTreeSet<&str>| -> BTreeSet<String> {
        units.into_iter().map(str::to_owned).collect()
    };
    assert_eq!(named.given, owned(table.units_started_with_a_secret()));
    assert_eq!(named.keeping, owned(table.units_taking()));
    assert_eq!(named.given.len(), 4, "{named:?}");
    let mut image = Rootfs::new();
    crate::systemd::install(&mut image, super::ID, &end_said(&named))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = unit(&image, ENDED_UNIT);
    let start = set(&written, "ExecStart");
    let words: Vec<String> = start
        .first()
        .and_then(|line| line.split_once(" ended"))
        .map_or_else(
            || panic!("{written}"),
            |(_, words)| words.split_whitespace().map(str::to_owned).collect(),
        );
    let read = atomos_keyring::ended::Named::of(&words).expect("words it reads");
    assert_eq!((read.given, read.keeping), (named.given, named.keeping));
    // No table, no unit named: the program's words alone.
    assert_eq!(named_by_the_tables([]), Named::default());
    let mut image = Rootfs::new();
    crate::systemd::install(&mut image, super::ID, &end_said(&Named::default()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        set(&unit(&image, ENDED_UNIT), "ExecStart")
            .iter()
            .any(|line| line.ends_with("/atomos-keyring ended")),
        "{}",
        unit(&image, ENDED_UNIT)
    );
}

/// Requirement: the coordinator's ruling on speed-r15 D-1 (a),
/// 2026-12-31, and its decision on the review of keyringend -- the
/// keyring's end is said, critical, on the console and in the journal,
/// by a unit the keyring's starts as it fails, a user of the moment
/// with no credential, no network and nothing of the vault or of the
/// machine's files a root's would read, started by nothing else and
/// starting nothing as it fails itself. Technique: one case, the unit
/// as written. Oracle: systemd.unit(5) (`OnFailure=`) and
/// systemd.exec(5) (`DynamicUser=`, `StandardError=journal+console`,
/// `PrivateNetwork=`).
#[test]
fn the_keyring_s_end_is_said_by_a_user_of_the_moment_with_nothing_of_the_vault() {
    let mut image = Rootfs::new();
    crate::systemd::install(
        &mut image,
        super::ID,
        &end_said(&named_by_the_tables(TABLES)),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let ended = unit(&image, ENDED_UNIT);
    for line in [
        "Type=oneshot",
        "DynamicUser=yes",
        "StandardError=journal+console",
        "PrivateNetwork=yes",
        "PrivateDevices=yes",
    ] {
        assert!(holds(&ended, line), "{line}: {ended}");
    }
    for directive in [
        "User",
        "LoadCredential",
        "SetCredential",
        "ImportCredential",
        "Requires",
        "Wants",
        "WantedBy",
        "OnFailure",
        "FailureAction",
        "Restart",
    ] {
        assert!(
            set(&ended, directive)
                .iter()
                .all(|line| directive == "Restart" && line == "Restart=no"),
            "{directive}: {ended}"
        );
    }
    for path in [atomos_config::schema::vault::GIVE, CREDENTIAL_TABLES] {
        assert!(!ended.contains(path), "{path}: {ended}");
    }
}

/// Verifies: REQ-VAULT-367. Requirement: decision 0152 §7 as amended
/// 2026-12-29 -- the keyring's failure starts the fallback rather than
/// stopping the machine: the early unit that holds the unlock key for it
/// stops with it (`BindsTo=`), and ends inactive, never failed, so that
/// its `OnFailure=` does not fire. Technique: decision table over
/// the ways a vault opens at boot -- the unit bound to the keyring on
/// every way, in the machine's PID namespace, and its stop a clean
/// one. Oracle: systemd.service(5) -- `SIGTERM`, the stop's signal
/// where `KillSignal=` is not set (systemd.kill(5)), is a clean exit for
/// a unit that is not a oneshot, and `SuccessExitStatus=` only adds to
/// what is clean -- `pid_namespaces(7)` -- the first process of a PID
/// namespace of its own is sent only the signals it handles, so the unit
/// shares the machine's -- systemd.unit(5) (`BindsTo=`, `OnFailure=`,
/// which a unit that ends inactive does not take), and the build's one
/// answer to whether the early unit's program handles `SIGTERM` itself
/// ([`Root::answers_its_stop`]).
#[test]
fn the_early_key_stopped_with_the_keyring_ends_inactive_and_halts_nothing() {
    // The early unit's program handles no `SIGTERM` of its own: the
    // signal ends it, a clean exit.
    assert_eq!(Root::EarlyKey.answers_its_stop(), None);
    for way in AT_BOOT {
        let image = installed_failing(way, true, Some("data"), true);
        let early = unit(&image, atomos_config::schema::vault::EARLY_UNIT);
        assert_eq!(
            set(&early, "BindsTo"),
            ["BindsTo=atomos-keyring.service"],
            "{early}"
        );
        // Not a oneshot, for which `SIGTERM` would not be clean.
        assert_eq!(set(&early, "Type"), ["Type=notify"], "{early}");
        // In the machine's PID namespace, not one of its own, whose first
        // process the kernel sends no `SIGTERM` it does not handle: the
        // stop would be dropped, `SIGKILL` follow at the stop's timeout,
        // and the unit end failed.
        assert!(set(&early, "PrivatePIDs").is_empty(), "{early}");
        assert_eq!(set(&early, MACHINE_PIDS).len(), 1, "{early}");
        // Stopped by `SIGTERM`, the default, with nothing run at the stop
        // that could fail it, no `SIGKILL` sent first, and the stop's
        // timeout the default.
        for directive in [
            "KillSignal",
            "RestartKillSignal",
            "SendSIGKILL",
            "TimeoutStopSec",
            // Which sets the stop's timeout as well as the start's
            // (systemd.service(5)).
            "TimeoutSec",
            "ExecStop",
            "ExecStopPost",
            STOP_ANSWERED,
        ] {
            assert!(
                set(&early, directive).is_empty(),
                "{directive} in:\n{early}"
            );
        }
        // What counts as its success beside the clean exits: the measured
        // state's status alone.
        assert_eq!(
            set(&early, "SuccessExitStatus"),
            ["SuccessExitStatus=69"],
            "{early}"
        );
        // The fallback, which a failure alone takes, and no halt
        // (attack-r20-1).
        assert_eq!(
            set(&early, "OnFailure"),
            ["OnFailure=atomos-update-check-failed.target"],
            "{early}"
        );
        assert!(set(&early, "FailureAction").is_empty(), "{early}");
    }
}

/// Requirement: Q-128 with the coordinator's K3 of 2026-12-30 -- where
/// the machine keeps a device vault the keyring is told where it is and
/// neither waits for its mount nor wants it: the start's two units that
/// place it do ([`placed_on_its_mount`]), so that the vault it answers,
/// NetworkManager's secrets among it, waits for no device vault's mount.
/// Technique: equivalence partitioning over the ways a vault opens,
/// with the device vault kept. Oracle: systemd.unit(5) -- `Wants=` and
/// `After=` as each line says them -- and systemd.exec(5), whose `-`
/// prefix makes a path that is not there no failure.
#[test]
fn where_the_machine_keeps_a_device_vault_the_keyring_is_told_where_and_waits_for_no_mount() {
    for way in AT_BOOT {
        let image = installed(way, true, None);
        let unit = unit(&image, "atomos-keyring.service");
        for wanted in [
            format!(
                "ExecStart=/usr/lib/atomos/atomos-keyring {}{} /var/lib/atomos-keyring/vault",
                told(way),
                way.word()
            ),
            "ProtectSystem=strict".to_owned(),
        ] {
            assert!(holds(&unit, &wanted), "{wanted:?} in:\n{unit}");
        }
        // systemd's tmpfiles wanted -- and the keymap's loader where it
        // asks --, never the device vault's mount, nor the early unit,
        // which the target reached once it runs wants (roadmap M4.60).
        let wants = match way {
            Unlock::Passphrase => "Wants=systemd-tmpfiles-setup.service keyboard-setup.service",
            Unlock::Tpm | Unlock::Hypervisor => "Wants=systemd-tmpfiles-setup.service",
        };
        assert_eq!(set(&unit, "Wants"), [wants], "{unit}");
        assert!(set(&unit, "Requires").is_empty(), "{unit}");
        // After the bus, the TPM its anchor is read from and nothing of a
        // pool -- and, for the TPM's way, after every unit of systemd's
        // that measures into a PCR before sysinit.target and after nothing
        // of the bus's, which comes after sysinit.target: one directive,
        // every unit.
        let after = match way {
            Unlock::Tpm => {
                "After=tpm2.target systemd-tpm2-setup-early.service \
                     systemd-tpm2-setup.service systemd-pcrmachine.service \
                     systemd-pcrfs-root.service systemd-tmpfiles-setup.service atomos-early-unlock.service"
            }
            Unlock::Hypervisor => "After=dbus.service systemd-tmpfiles-setup.service tpm2.target",
            Unlock::Passphrase => {
                "After=dbus.service systemd-tmpfiles-setup.service tpm2.target \
                 keyboard-setup.service"
            }
        };
        assert_eq!(set(&unit, "After"), [after], "{unit}");
        // The one place it writes beside its own directory, whichever
        // way; what it writes of `/run` -- for a passphrase the
        // question's -- is in its own `/run`, shown to write (decision
        // 0327).
        assert_eq!(
            set(&unit, "ReadWritePaths"),
            ["ReadWritePaths=-/var/lib/atomos-keyring/vault"],
            "{unit}"
        );
        let shown = match way {
            Unlock::Passphrase => vec!["BindPaths=/run/systemd/ask-password"],
            Unlock::Hypervisor | Unlock::Tpm => vec![],
        };
        assert_eq!(set(&unit, "BindPaths"), shown, "{unit}");
        // The unlock key the early unit opened the vault with, taken
        // where there is one, on every way -- the TPM's too, whose seal
        // the early unit opens before any pool is read (Q-399, decision
        // 0258 as amended 2026-12-23; roadmap M4.60) -- so that it is
        // taken and the early unit ends.
        assert!(
            holds(&unit, "BindReadOnlyPaths=-/run/atomos-early"),
            "{unit}"
        );
    }
}

/// Verifies: REQ-VAULT-257. Requirement: the keyring's unit, the vault's
/// gate and the early unit each say a ceiling of 1.2 at most, for every
/// way a vault opens at boot, with and without the device vault -- the bound the
/// vault's design holds them to, which a wall taken away would cross --
/// and so does the device vault's gate, the unit that reads its record
/// 1.5 (D-20261225-0413-3).
/// Technique: boundary values, the bound against each unit's derived
/// ceiling. Oracle: REQ-VAULT-257, the ceiling as `systemd-analyze
/// security` scores it (the unit module's oracle holds the derivation
/// to it).
#[test]
fn the_keyring_and_its_early_unit_say_a_ceiling_of_1_2_at_most() {
    use crate::systemd::exposure::{Exposure, said};
    for way in AT_BOOT {
        // The early unit where the first pool is encrypted, as a device
        // vault is kept there; the keyring's and the gate's with and
        // without it.
        for (device_vault, early) in [(false, None), (true, Some("data"))] {
            let image = installed(way, device_vault, early);
            let names = [
                "atomos-keyring.service",
                atomos_config::schema::vault::OPENED_UNIT,
                atomos_config::schema::vault::EARLY_UNIT,
            ];
            for name in names.iter().take(if early.is_some() { 3 } else { 2 }) {
                let text = unit(&image, name);
                let ceiling = said(&text);
                assert!(
                    ceiling.is_some_and(|ceiling| ceiling <= Exposure(12)),
                    "{name}, {way:?}: {ceiling:?}"
                );
            }
            // The device vault's gate under the keyring's bound, and the
            // unit that reads its record, root where ZFS answers, under
            // 1.5 (D-20261225-0413-3).
            if device_vault {
                for (name, bound) in [(KEPT_UNIT, 12), (RECORD_UNIT, 15)] {
                    let ceiling = said(&unit(&image, name));
                    assert!(
                        ceiling.is_some_and(|ceiling| ceiling <= Exposure(bound)),
                        "{name}, {way:?}: {ceiling:?}"
                    );
                }
            }
        }
    }
}

/// Requirement: the review of block earlywindow (finding 6) -- the
/// barrier before the pools says a ceiling of 1.0 at most on every way
/// a vault opens at boot: root's, as systemd's measuring service answers
/// root alone, in a user namespace of its own with no capability and a
/// local socket alone, which its derived score holds it to; a wall taken
/// away would cross it. Technique: boundary value, the bound against the
/// unit's derived ceiling. Oracle: the ceiling as `systemd-analyze
/// security` scores it (the unit module's oracles hold the derivation
/// to it).
#[test]
fn the_barrier_before_the_pools_says_a_ceiling_of_1_0_at_most() {
    use crate::systemd::exposure::{Exposure, said};
    for way in AT_BOOT {
        let image = installed(way, true, Some("data"));
        let name = atomos_config::schema::vault::BARRIER_UNIT;
        let ceiling = said(&unit(&image, name));
        assert!(
            ceiling.is_some_and(|ceiling| ceiling <= Exposure(10)),
            "{name}, {way:?}: {ceiling:?}"
        );
    }
}

/// Verifies: REQ-MODULE-140. Requirement: the serial line's password
/// agent's unit says a ceiling of 1.6 at most -- the bound its record
/// holds it to, where Debian's unconfined unit scored 9.4. Technique:
/// boundary value, the requirement's bound against the unit's derived
/// ceiling. Oracle: REQ-MODULE-140; the derivation is held to
/// `systemd-analyze security` by the unit module's oracles.
#[test]
fn the_serial_line_s_password_agent_says_a_ceiling_of_1_6_at_most() {
    use crate::systemd::exposure::{Exposure, said};
    let agent = "atomos-ask-password-serial.service";
    let text = unit(&installed(Unlock::Passphrase, false, None), agent);
    let ceiling = said(&text);
    assert!(
        ceiling.is_some_and(|ceiling| ceiling <= Exposure(16)),
        "{agent}: {ceiling:?}"
    );
}

/// What each of the device vault's two units holds to, `wanted` beside
/// it: a oneshot once a boot, only where the vault opened, root's in the
/// narrow case `Root::DeviceVault` -- no device, its own users and PIDs,
/// no capability, no bus, no machine's processes (decision 0327 as
/// amended 2026-12-27: a narrowing, held here so that nobody widens it
/// unseen) --, the keyring's one socket it asks at its one path of
/// `/run`, a refusal declared its success, and nothing that falls back;
/// under its `AppArmor` profile `profile`, enforced, which the
/// profiles' one loader loads before it starts (roadmap M4.9).
fn asks_the_keyring_as_its_narrow_case(unit: &str, profile: &str, wanted: &[&str]) {
    let decided = atomos_config::schema::vault::DECIDED;
    for wanted in wanted.iter().chain(&[
        "Type=oneshot",
        "RemainAfterExit=yes",
        "Restart=no",
        "StartLimitBurst=1",
        "WantedBy=multi-user.target",
        "User=root",
        "PrivateDevices=yes",
        "PrivateUsers=yes",
        "PrivatePIDs=yes",
        "CapabilityBoundingSet=",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "SystemCallFilter=~@privileged",
        "SystemCallFilter=~@resources",
        // A refusal, the machine's state, declared success.
        "SuccessExitStatus=69",
    ]) {
        assert!(holds(unit, wanted), "{wanted:?} in:\n{unit}");
    }
    // Only where the vault opened, after the keyring; and once its
    // profile is loaded ([`runs_enforced`]).
    assert_eq!(
        set(unit, "Requires"),
        [format!("Requires={OPENED_UNIT}")],
        "{unit}"
    );
    runs_enforced(unit, profile);
    // Neither reads ZFS, nor asks anything of the manager.
    assert!(set(unit, "ExecCondition").is_empty(), "{unit}");
    assert!(set(unit, "DeviceAllow").is_empty(), "{unit}");
    assert!(set(unit, "AmbientCapabilities").is_empty(), "{unit}");
    assert!(!unit.contains("\nX-AtomosManagerByBus="), "{unit}");
    assert!(!unit.contains("\nX-AtomosMachinePIDs="), "{unit}");
    assert!(!holds(unit, "BindReadOnlyPaths=-/run/dbus"), "{unit}");
    // The keyring's one socket they ask at, of its `/run`.
    assert!(
        holds(unit, &format!("BindReadOnlyPaths=-{decided}")),
        "{unit}"
    );
    assert!(
        !set(unit, "BindReadOnlyPaths")
            .iter()
            .chain(&set(unit, "BindPaths"))
            .any(|line| line.contains("/run/atomos-keyring/") && !line.ends_with(decided)),
        "{unit}"
    );
    // Nothing falls back: a lost device vault is no version's.
    assert!(set(unit, "OnFailure").is_empty(), "{unit}");
    assert!(set(unit, "FailureAction").is_empty(), "{unit}");
}

/// Verifies: D-20261225-0413-3, REQ-VAULT-342, REQ-VAULT-343,
/// REQ-VAULT-345. Requirement: the device vault's entry in its pool's
/// record is read by one unit of the pools' program, which tells the
/// keyring over its one socket, and a second unit, the gate, stands for
/// it being kept, which what takes from it requires; both only where the
/// vault opened, the gate after the other, and neither where the machine
/// keeps no device vault. Technique: decision table over the device
/// vault kept or not, for each way a vault opens. Oracle:
/// systemd.service(5) -- `Type=oneshot` with `RemainAfterExit=` stays
/// active -- systemd.unit(5) (`Requires=`, `Wants=`, `After=`) and the
/// coordinator's rulings of 2026-12-29: one program reads and writes the
/// record, no fact of it is laid in `/run`, the gate stays as narrow as
/// vaultkept made it, and the record's unit is shown the keyring's one
/// socket alone; and the coordinator's K3 of 2026-12-30 -- both after
/// the job of the device vault's mount, which they want and never
/// require, for the keyring places the device vault at the first
/// question of either.
#[test]
fn a_device_vault_s_record_is_told_by_one_unit_and_kept_by_another() {
    let give = atomos_config::schema::vault::GIVE;
    let decided = atomos_config::schema::vault::DECIDED;
    for way in AT_BOOT {
        let image = installed(way, true, None);
        let record = unit(&image, RECORD_UNIT);
        let kept = unit(&image, KEPT_UNIT);
        asks_the_keyring_as_its_narrow_case(
            &kept,
            "atomos-device-vault-kept",
            &[
                "ExecStart=/usr/lib/atomos/atomos-keyring kept",
                "TimeoutStartSec=10s",
            ],
        );
        // The record's unit: the pools' program, root in the machine's
        // user namespace where ZFS answers, the right to administer and
        // /dev/zfs alone, local sockets, the keyring's one socket of its
        // `/run`, its own processes, and nothing that falls back.
        for wanted in [
            "ExecStart=/usr/lib/atomos/atomos-pools vault data data/atomos-keyring",
            "TimeoutStartSec=1min",
            "Type=oneshot",
            "RemainAfterExit=yes",
            "User=root",
            "CapabilityBoundingSet=CAP_SYS_ADMIN",
            "DeviceAllow=/dev/zfs rw",
            "RestrictAddressFamilies=AF_UNIX",
            "WantedBy=multi-user.target",
        ] {
            assert!(holds(&record, wanted), "{wanted:?} in:\n{record}");
        }
        assert!(!holds(&record, "PrivateUsers=yes"), "{record}");
        assert!(!record.contains("\nX-AtomosMachinePIDs="), "{record}");
        assert!(!record.contains("\nX-AtomosManagerByBus="), "{record}");
        assert!(
            holds(&record, &format!("BindReadOnlyPaths=-{decided}")),
            "{record}"
        );
        assert!(
            !set(&record, "BindReadOnlyPaths")
                .iter()
                .chain(&set(&record, "BindPaths"))
                .any(|line| line.contains("/run/atomos-keyring/") && !line.ends_with(decided)),
            "{record}"
        );
        assert!(set(&record, "OnFailure").is_empty(), "{record}");
        runs_enforced(&record, "atomos-device-vault-record");
        // No fact of the record anywhere: both are conditioned on the
        // vault open alone, and on their profiles loaded.
        for (written, profile) in [
            (&record, "atomos-device-vault-record"),
            (&kept, "atomos-device-vault-kept"),
        ] {
            assert_eq!(
                set(written, "ConditionPathExists"),
                [format!("ConditionPathExists={give}")],
                "{written}"
            );
            assert_eq!(
                set(written, "Requires"),
                [format!("Requires={OPENED_UNIT}")],
                "{written}"
            );
            runs_enforced(written, profile);
        }
        // The record's unit tells first, after the keyring and the
        // device vault's mount; the gate after it, which it wants.
        let mount = "var-lib-atomos\\x2dkeyring-vault.mount";
        assert_eq!(
            set(&record, "After"),
            [
                format!("After=atomos-keyring.service {OPENED_UNIT} {mount}"),
                "After=atomos-apparmor-profiles.service".to_owned(),
            ],
            "{record}"
        );
        assert_eq!(
            set(&kept, "After"),
            [
                format!("After=atomos-keyring.service {OPENED_UNIT} {mount} {RECORD_UNIT}"),
                "After=atomos-apparmor-profiles.service".to_owned(),
            ],
            "{kept}"
        );
        let gated = format!(" {RECORD_UNIT}");
        for (written, also) in [(&record, ""), (&kept, gated.as_str())] {
            assert_eq!(
                set(written, "Wants"),
                [
                    format!("Wants=atomos-keyring.service {mount}{also}"),
                    "Wants=atomos-apparmor-profiles.service".to_owned(),
                ],
                "{written}"
            );
        }
        // What the units that need the device vault are conditioned on,
        // its marks' directory, is in the keyring's runtime directory,
        // which systemd removes as the keyring ends: no stale one lets
        // the SSH server start.
        let keyring = unit(&image, "atomos-keyring.service");
        assert!(
            holds(&keyring, "RuntimeDirectory=atomos-keyring")
                && set(&keyring, "RuntimeDirectoryPreserve").is_empty()
                && atomos_config::schema::vault::KEPT.starts_with("/run/atomos-keyring/"),
            "{keyring}"
        );
        // No device vault: neither unit.
        let none = installed(way, false, None);
        for file in [RECORD_UNIT, KEPT_UNIT] {
            assert!(!none.exists(&format!("{UNITS}/{file}")), "{way:?}: {file}");
        }
    }
    // The keyring's socket is the one the pools' program tells at.
    assert_eq!(decided, atomos_pools_model::datasets::things::SOCKET);
}

/// Requirement: Q-399 as amended 2026-12-23 and roadmap M4.60 -- the
/// early key is derived as the vault opens, before the local
/// filesystems and before the unit that loads the key it gives -- where
/// the TPM opens the vault before any pool is read, and otherwise once
/// its pool is imported --, confined as the keyring is, nothing read
/// from the pool and no device but the TPM where it opens the seal, and
/// the unlock key held for the keyring on every way. Technique:
/// equivalence partitioning over the ways a vault opens at boot. Oracle:
/// systemd.unit(5) (`DefaultDependencies=no`, ordering, `BindsTo=`),
/// systemd.service(5) (`TimeoutStartSec=`) and systemd.exec(5)
/// (`DeviceAllow=`, `PrivateDevices=`, `RuntimeDirectoryMode=`).
#[test]
fn the_early_key_opens_the_way_the_vault_does_before_the_local_filesystems() {
    for way in AT_BOOT {
        let image = installed(way, true, Some("data"));
        let unit = unit(&image, atomos_config::schema::vault::EARLY_UNIT);
        for wanted in [
            // Before the local filesystems, and before the unit that
            // loads the key it gives; ended by a shutdown, as every early
            // unit is.
            "DefaultDependencies=no".to_owned(),
            // Ready once the key is open; a key that does not open is
            // said on its console too, the alarm (Q-499), in the storage
            // layer's slice -- with the status declared its success
            // where the machine's measured state keeps it shut.
            "Type=notify".to_owned(),
            "Restart=no".to_owned(),
            "SuccessExitStatus=69".to_owned(),
            "Slice=base-storage.slice".to_owned(),
            "StandardError=journal+console".to_owned(),
            "RuntimeDirectory=atomos-early".to_owned(),
            "RuntimeDirectoryMode=0700".to_owned(),
            // The vault opened and the early key derived: nothing read
            // from the pool before it.
            format!(
                "ExecStart=/usr/lib/atomos/atomos-keyring {}early {}",
                told(way),
                way.word()
            ),
            // Root, and nothing a root process could otherwise do.
            "User=root".to_owned(),
            "CapabilityBoundingSet=".to_owned(),
            "NoNewPrivileges=yes".to_owned(),
            "ProtectSystem=strict".to_owned(),
            "DevicePolicy=closed".to_owned(),
            "PrivateNetwork=yes".to_owned(),
            "IPAddressDeny=any".to_owned(),
            "RestrictAddressFamilies=AF_UNIX".to_owned(),
            "SystemCallFilter=~@privileged".to_owned(),
            "SystemCallFilter=~@resources".to_owned(),
            "MemorySwapMax=0".to_owned(),
            "MemoryZSwapMax=0".to_owned(),
            "LimitCORE=0".to_owned(),
        ] {
            assert!(holds(&unit, &wanted), "{wanted:?} in:\n{unit}");
        }
        // No device but, for the TPM, the TPM, in its role, whose seal
        // it opens; a `/dev` of its own otherwise.
        let devices: Vec<&str> = match way {
            Unlock::Tpm => vec!["DeviceAllow=/dev/tpmrm0 rw"],
            Unlock::Hypervisor | Unlock::Passphrase => vec![],
        };
        assert_eq!(set(&unit, "DeviceAllow"), devices, "{unit}");
        assert_eq!(
            holds(&unit, "PrivateDevices=yes"),
            way != Unlock::Tpm,
            "{unit}"
        );
        assert!(set(&unit, "ExecStartPre").is_empty(), "{unit}");
        assert_eq!(set(&unit, MACHINE_PIDS).len(), 1, "{unit}");
        // The machine's processes seen by number: hidepid= would hide them.
        assert!(set(&unit, "ProtectProc").is_empty(), "{unit}");
        assert_eq!(set(&unit, "ProcSubset"), ["ProcSubset=pid"], "{unit}");
        assert!(!holds(&unit, "PrivatePIDs=yes"), "{unit}");
        // The hypervisor's credential for the one way, with a time limit;
        // a person, who may be a while, for the other.
        assert_eq!(
            holds(&unit, "ImportCredential=atomos.vault"),
            way == Unlock::Hypervisor,
            "{unit}"
        );
        assert_eq!(
            holds(&unit, "BindPaths=/run/systemd/ask-password"),
            way == Unlock::Passphrase,
            "{unit}"
        );
        // No person for the hypervisor's or the TPM's: the start has a
        // minute.
        let patience = match way {
            Unlock::Hypervisor | Unlock::Tpm => "TimeoutStartSec=1min",
            Unlock::Passphrase => "TimeoutStartSec=infinity",
        };
        assert_eq!(set(&unit, "TimeoutStartSec"), [patience], "{unit}");
        // For the TPM, after every unit of systemd's that measures into
        // a PCR before sysinit.target, and before it -- the moment it
        // opens the seal in -- and before any pool is read: nothing of a
        // pool's ordered before it, and the barrier that ends the
        // moment after it (roadmap M4.60). Otherwise once the pool is
        // imported, which it requires. Before the unit that loads the
        // key, whichever way.
        let (after, before, requires) = match way {
            // Not after `systemd-tpm2-setup.service`, which makes nothing
            // the opening needs (`systemd::BEFORE_THE_POOLS`).
            Unlock::Tpm => (
                "After=tpm2.target systemd-tpm2-setup-early.service \
                     systemd-pcrmachine.service systemd-pcrfs-root.service",
                "Before=sysinit.target atomos-early-key.service shutdown.target",
                vec![],
            ),
            Unlock::Hypervisor => (
                "After=atomos-pool-import-data.service",
                "Before=atomos-early-key.service shutdown.target",
                vec!["Requires=atomos-pool-import-data.service"],
            ),
            // Where it asks a person, once the console's keymap is
            // loaded, which needs no root of its own: Debian's unit runs
            // before the local filesystems, as this one does.
            Unlock::Passphrase => (
                "After=atomos-pool-import-data.service keyboard-setup.service",
                "Before=atomos-early-key.service shutdown.target",
                vec!["Requires=atomos-pool-import-data.service"],
            ),
        };
        assert_eq!(set(&unit, "After"), [after], "{unit}");
        assert_eq!(set(&unit, "Before"), [before], "{unit}");
        assert_eq!(set(&unit, "Requires"), requires, "{unit}");
        // The unlock key held for the keyring no longer than the keyring
        // runs, on every way: the keyring's bind of the early unit's
        // directory is there on every way too.
        assert_eq!(
            set(&unit, "BindsTo"),
            ["BindsTo=atomos-keyring.service"],
            "{unit}"
        );
        // Ended by a shutdown, as every early unit is, and by the
        // emergency target, which cancels the hand-over's job.
        let conflicts = ["Conflicts=emergency.target shutdown.target"];
        assert_eq!(set(&unit, "Conflicts"), conflicts, "{unit}");
        // Nothing of the vault's in atomos Setup.
        assert_eq!(
            set(&unit, "ConditionKernelCommandLine"),
            ["ConditionKernelCommandLine=!systemd.unit=atomos-setup.target"],
            "{unit}"
        );
        // Pulled in by what needs it, never started for nothing.
        assert!(!unit.contains("[Install]"), "{unit}");
    }
}

/// Requirement: REQ-BOOT-124, REQ-VAULT-117 and roadmap M4.60 -- where
/// the TPM opens the vault of a machine whose pool is not encrypted, or
/// that has none, the early unit opens the seal -- before any pool is
/// read -- all the same, derives no early key and gives the keyring the
/// unlock key alone; it halts nothing where it fails, as nothing but
/// the keyring waits for it. Technique: equivalence partitioning -- the
/// TPM's way with no early key, a pool and none. Oracle: the unit as
/// systemd reads it.
#[test]
fn the_tpm_s_early_unit_without_an_early_key_opens_the_seal_for_the_keyring_alone() {
    for device_vault in [false, true] {
        the_tpm_s_early_unit_without_an_early_key(device_vault);
    }
}

/// [`the_tpm_s_early_unit_without_an_early_key_opens_the_seal_for_the_keyring_alone`]
/// on a machine with a pool where `device_vault`, and without one.
fn the_tpm_s_early_unit_without_an_early_key(device_vault: bool) {
    let image = installed(Unlock::Tpm, device_vault, None);
    let unit = unit(&image, atomos_config::schema::vault::EARLY_UNIT);
    for wanted in [
        "ExecStart=/usr/lib/atomos/atomos-keyring early tpm without-early-key",
        "DefaultDependencies=no",
        "Type=notify",
        "SuccessExitStatus=69",
        "BindsTo=atomos-keyring.service",
        "DeviceAllow=/dev/tpmrm0 rw",
        "Before=sysinit.target shutdown.target",
    ] {
        assert!(holds(&unit, wanted), "{wanted:?} in:\n{unit}");
    }
    assert!(set(&unit, "FailureAction").is_empty(), "{unit}");
    assert!(set(&unit, "Requires").is_empty(), "{unit}");
    assert!(!unit.contains("atomos-early-key.service"), "{unit}");
}

/// Requirement: REQ-BOOT-124, REQ-VAULT-113 and roadmap M4.60 -- the
/// barrier before the pools has systemd's own measuring service measure
/// `atomos-pools` into PCR 11, after that service's socket, systemd's
/// early TPM units and, where the TPM opens the vault, the early unit;
/// halts the machine where it fails; is skipped where systemd's stub
/// measured no image and in atomos Setup; and is root's, with no TPM of
/// its own, a local socket alone, and of `/run` the service's socket
/// alone -- under its own `AppArmor` profile, enforced, which its loader
/// loads before it (D-20261230-0038-3), and which attaches what no mount
/// of its namespace holds beneath one place and reads it there alone
/// (the coordinator's ruling of 2026-12-30 14:55). Technique: equivalence
/// partitioning over the ways a vault opens. Oracle: systemd 257's
/// `io.systemd.PCRExtend` interface (`pcr` and `text`, `varlinkctl(1)`
/// `call`), systemd.unit(5) (`ConditionSecurity=measured-uki`,
/// `Requires=`), systemd.exec(5) (`AppArmorProfile=`) and decision
/// 0065's barrier (`FailureAction=halt`).
#[test]
fn the_barrier_before_the_pools_measures_its_phase_after_the_seal_s_opening() {
    for way in AT_BOOT {
        let image = installed(way, true, Some("data"));
        let unit = unit(&image, atomos_config::schema::vault::BARRIER_UNIT);
        for wanted in [
            "ExecStart=/usr/bin/varlinkctl call /run/systemd/io.systemd.PCRExtend \
                 io.systemd.PCRExtend.Extend {\\\"pcr\\\":11,\\\"text\\\":\\\"atomos-pools\\\"}",
            "Type=oneshot",
            "RemainAfterExit=yes",
            "Restart=no",
            "FailureAction=halt",
            "DefaultDependencies=no",
            "Conflicts=shutdown.target",
            "ConditionSecurity=measured-uki",
            "StandardError=journal+console",
            "Slice=base-storage.slice",
            "User=root",
            "CapabilityBoundingSet=",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "DevicePolicy=closed",
            "TimeoutStartSec=1min",
            "PrivateNetwork=yes",
            "PrivateUsers=yes",
            "PrivatePIDs=yes",
            "ProtectProc=invisible",
            "RestrictAddressFamilies=AF_UNIX",
            "BindReadOnlyPaths=/run/systemd/io.systemd.PCRExtend",
            "Requires=systemd-pcrextend.socket",
        ] {
            assert!(holds(&unit, wanted), "{wanted:?} in:\n{unit}");
        }
        // No TPM of its own: the service reaches it.
        assert!(!unit.contains("tpmrm0"), "{unit}");
        assert!(!unit.contains("SupplementaryGroups=tss"), "{unit}");
        assert!(set(&unit, MACHINE_PIDS).is_empty(), "{unit}");
        let after = if way == Unlock::Tpm {
            "After=tpm2.target systemd-pcrextend.socket systemd-tpm2-setup-early.service \
                 systemd-pcrmachine.service systemd-pcrfs-root.service atomos-early-unlock.service"
        } else {
            "After=tpm2.target systemd-pcrextend.socket systemd-tpm2-setup-early.service \
                 systemd-pcrmachine.service systemd-pcrfs-root.service"
        };
        assert_eq!(
            set(&unit, "After"),
            [after, "After=atomos-apparmor-profiles.service"],
            "{unit}"
        );
        assert_eq!(
            set(&unit, "Requires"),
            ["Requires=systemd-pcrextend.socket"],
            "{unit}"
        );
        runs_enforced(&unit, "atomos-pcrphase-pools");
        // Its profile attaches what no mount of its namespace holds
        // beneath that one place, and reads it there alone.
        let path = "/etc/apparmor.d/atomos-pcrphase-pools";
        let profile = String::from_utf8(
            image
                .read(path)
                .unwrap_or_else(|| panic!("{path} is written"))
                .to_vec(),
        )
        .expect("a profile is text");
        let place = atomos_program_manifest::facts::DISCONNECTED;
        assert!(
            profile.contains(&format!(
                "profile \"atomos-pcrphase-pools\" flags=(attach_disconnected, \
                     attach_disconnected.path={place}) {{"
            )) && profile.contains(&format!("\n  {place} r,\n")),
            "{profile}"
        );
        // Pulled in by the pools' creation and import, which require it.
        assert!(!unit.contains("[Install]"), "{unit}");
        assert_eq!(
            set(&unit, "ConditionKernelCommandLine"),
            ["ConditionKernelCommandLine=!systemd.unit=atomos-setup.target"],
            "{unit}"
        );
    }
    // Without a pool, nothing is read before sysinit: no barrier but
    // systemd's own.
    for way in AT_BOOT {
        let image = installed(way, false, None);
        assert!(
            !image.exists(&format!(
                "{UNITS}/{}",
                atomos_config::schema::vault::BARRIER_UNIT
            )),
            "{way:?}"
        );
    }
    assert_eq!(
        barrier(Unlock::Tpm, crate::systemd::Halted::OnItsConsoles)
            .program
            .name,
        "atomos-pcrphase-pools"
    );
}

/// Requirement: REQ-VAULT-117, roadmap M4.60 and the coordinator's word
/// of 2027-01-01 05:1x -- where the TPM opens the vault of a machine
/// with a pool, the early unit runs once a start: skipped where the
/// barrier's directory is, which systemd makes as the barrier starts,
/// root's alone, and keeps until the machine stops; on the passphrase's
/// and the hypervisor's ways, which start it after the pool's import and
/// so after the barrier, and without a pool, where there is no barrier,
/// no such condition. The barrier's profile grants it that directory
/// alone under `/run` beside the measuring socket. Technique: equivalence
/// partitioning over the three ways, with a pool and without. Oracle:
/// systemd.unit(5) (`ConditionPathExists=!`) and systemd.exec(5)
/// (`RuntimeDirectoryPreserve=yes`, `RuntimeDirectoryMode=`).
#[test]
fn the_tpm_s_early_unit_runs_once_a_start_by_the_barrier_s_directory() {
    let directory = atomos_config::schema::vault::POOLS_PHASE_DIRECTORY;
    let skipped = format!("ConditionPathExists=!{directory}");
    for way in AT_BOOT {
        let image = installed(way, true, Some("data"));
        let early = unit(&image, atomos_config::schema::vault::EARLY_UNIT);
        let conditions: Vec<&str> = if way == Unlock::Tpm {
            vec![skipped.as_str()]
        } else {
            Vec::new()
        };
        assert_eq!(
            set(&early, "ConditionPathExists"),
            conditions,
            "{way:?}:\n{early}"
        );
        let barrier = unit(&image, atomos_config::schema::vault::BARRIER_UNIT);
        for wanted in [
            "RuntimeDirectory=atomos-pools-phase",
            "RuntimeDirectoryPreserve=yes",
            "RuntimeDirectoryMode=0700",
        ] {
            assert!(holds(&barrier, wanted), "{wanted:?} in:\n{barrier}");
        }
        let path = "/etc/apparmor.d/atomos-pcrphase-pools";
        let profile = String::from_utf8(
            image
                .read(path)
                .unwrap_or_else(|| panic!("{path} is written"))
                .to_vec(),
        )
        .expect("a profile is text");
        let mut under_run: Vec<&str> = profile
            .lines()
            .map(str::trim)
            .filter(|rule| rule.starts_with("/run/"))
            .collect();
        under_run.sort_unstable();
        assert_eq!(
            under_run,
            [
                "/run/atomos-pools-phase/ rwkl,",
                "/run/atomos-pools-phase/** rwkl,",
                "/run/systemd/io.systemd.PCRExtend w,",
            ],
            "{profile}"
        );
    }
    // Without a pool there is no barrier, and no condition on it.
    for device_vault in [false, true] {
        let image = installed(Unlock::Tpm, device_vault, None);
        let early = unit(&image, atomos_config::schema::vault::EARLY_UNIT);
        let conditions: Vec<&str> = if device_vault {
            vec![skipped.as_str()]
        } else {
            Vec::new()
        };
        assert_eq!(
            set(&early, "ConditionPathExists"),
            conditions,
            "{device_vault}:\n{early}"
        );
    }
}

/// Requirement: R173-7 (c) -- the early unit's keys are held no longer
/// than the keyring's start: the two targets and the drop-in that ends
/// it, the keyring wanting it no more and waiting for it on every way,
/// the emergency target stopping it, its stop by `SIGTERM` with systemd's
/// own timeout.
/// Technique: equivalence partitioning over the three ways and the pool
/// (none, plain, encrypted), each image as the step writes it. Oracle:
/// systemd.unit(5) (`Requisite=`, `OnFailure=`, `Conflicts=`) and
/// systemd.target(5) (`DefaultDependencies=`).
#[test]
fn the_early_unit_is_ended_where_the_keyring_s_start_ends_without_a_running_keyring() {
    use atomos_config::schema::vault::{EARLY_ENDED_TARGET, EARLY_HANDED_TARGET};
    let directives = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| !line.starts_with('#') && line.contains('='))
            .map(str::to_owned)
            .collect()
    };
    let drop_in = "multi-user.target.d/20-atomos-early-handed.conf";
    for way in AT_BOOT {
        for pool in [Pool::None, Pool::Plain, Pool::Encrypted] {
            let step = units_step(&configured(way, pool))
                .unwrap_or_else(|| panic!("{way:?} on {pool:?} writes the keyring's units"));
            let image = ran(&step);
            let early = pool == Pool::Encrypted || way == Unlock::Tpm;
            for written in [EARLY_HANDED_TARGET, EARLY_ENDED_TARGET, drop_in] {
                assert_eq!(
                    image.exists(&format!("{UNITS}/{written}")),
                    early,
                    "{written} on {way:?} on {pool:?}"
                );
            }
            let keyring = unit(&image, KEYRING_UNIT);
            assert!(
                !set(&keyring, "Wants").concat().contains(EARLY_UNIT),
                "{way:?} on {pool:?}:\n{keyring}"
            );
            // Waiting for the early unit wherever one is written, so that it
            // never runs beside the key the early unit holds for it.
            assert_eq!(
                set(&keyring, "After")
                    .concat()
                    .split(' ')
                    .any(|unit| unit == EARLY_UNIT),
                early,
                "{way:?} on {pool:?}:\n{keyring}"
            );
            if !early {
                continue;
            }
            let wants: Vec<String> = if way == Unlock::Tpm {
                vec![format!("Wants={EARLY_UNIT}")]
            } else {
                Vec::new()
            };
            assert_eq!(
                directives(&unit(&image, EARLY_HANDED_TARGET)),
                [
                    vec![
                        "Description=The keyring running, which the early unit held the \
                             vault's unlock key for"
                            .to_owned(),
                        "DefaultDependencies=no".to_owned(),
                    ],
                    wants,
                    vec![
                        format!("Requisite={KEYRING_UNIT}"),
                        format!("After={KEYRING_UNIT}"),
                        format!("OnFailure={EARLY_ENDED_TARGET}"),
                    ],
                ]
                .concat(),
                "{way:?} on {pool:?}"
            );
            assert_eq!(
                directives(&unit(&image, EARLY_ENDED_TARGET)),
                [
                    "Description=The early unit ended, as the keyring's start ended \
                         without a running keyring"
                        .to_owned(),
                    "DefaultDependencies=no".to_owned(),
                    format!("Conflicts={EARLY_UNIT}"),
                ],
                "{way:?} on {pool:?}"
            );
            assert_eq!(
                directives(&unit(&image, drop_in)),
                [format!("Wants={EARLY_HANDED_TARGET}")],
                "{way:?} on {pool:?}"
            );
            let early = unit(&image, EARLY_UNIT);
            assert!(set(&early, "TimeoutStopSec").is_empty(), "{early}");
            assert!(set(&early, "PrivatePIDs").is_empty(), "{early}");
            assert!(set(&early, "KillSignal").is_empty(), "{early}");
            assert!(set(&early, "FileDescriptorStoreMax").is_empty(), "{early}");
            assert_eq!(set(&early, "BindsTo"), [format!("BindsTo={KEYRING_UNIT}")]);
            // Stopped where the emergency target starts, which cancels the
            // hand-over's job and so starts nothing on its failure.
            assert_eq!(
                set(&early, "Conflicts"),
                ["Conflicts=emergency.target shutdown.target"],
                "{early}"
            );
        }
    }
}

/// Verifies: REQ-VAULT-367. Requirement: Q-499, roadmap M7.34 and the
/// coordinator's ruling of 2026-12-24 -- one unit stands for the vault at
/// this start: it looks once the keyring started, stays active where the
/// vault opened, ends with the status declared its success where the
/// machine's measured state keeps it shut, and fails otherwise, once a
/// boot; a keyring stopped takes it nowhere; and the one link to it is
/// `multi-user.target`'s. Technique: equivalence partitioning over the ways
/// a vault opens, the unit and every link to it read back from the image
/// the step wrote. Oracle: systemd.service(5) (`Type=oneshot`,
/// `RemainAfterExit=`, `SuccessExitStatus=`), systemd.unit(5) (`Wants=`,
/// `After=`, `StartLimitBurst=`, a `.wants/` or `.requires/` link is a
/// dependency on the unit it names).
#[test]
fn the_vault_s_gate_looks_once_the_keyring_started_and_declares_the_machine_s_cause() {
    let gate = atomos_config::schema::vault::OPENED_UNIT;
    assert_eq!(atomos_config::schema::vault::MEASURED_STATE_CHANGED, 69);
    for way in AT_BOOT {
        let step = units_step(&configured(way, Pool::None)).expect("the units step");
        let image = ran(&step);
        let unit = unit(&image, gate);
        for wanted in [
            "ExecStart=/usr/lib/atomos/atomos-keyring opened",
            "Type=oneshot",
            "RemainAfterExit=yes",
            "Restart=no",
            "SuccessExitStatus=69",
            "Wants=atomos-keyring.service",
            "After=atomos-keyring.service",
            "StartLimitIntervalSec=infinity",
            "StartLimitBurst=1",
            "WantedBy=multi-user.target",
            "User=root",
            "CapabilityBoundingSet=",
            "PrivateDevices=yes",
            "PrivateNetwork=yes",
            "RestrictAddressFamilies=none",
            "SystemCallFilter=~@privileged",
            "SystemCallFilter=~@resources",
            "TimeoutStartSec=10s",
        ] {
            assert!(holds(&unit, wanted), "{wanted:?} in:\n{unit}");
        }
        let linked: Vec<String> = image
            .entries()
            .keys()
            .map(|path| format!("/{}", path.trim_start_matches('/')))
            .filter(|path| path.ends_with(&format!("/{gate}")) && path.starts_with(UNITS))
            .filter(|path| *path != format!("{UNITS}/{gate}"))
            .collect();
        assert_eq!(
            linked,
            [format!("{UNITS}/multi-user.target.wants/{gate}")],
            "{way:?}"
        );
    }
}

/// Requirement: Q-115 -- where the vault opens with a passphrase, the
/// serial line asks for it as the console does, where there is a serial
/// line and it is not the kernel's console already; archreview-r21 --
/// asked while a question is there, by an agent that answers the ones
/// there are and ends, not one watching the whole uptime. Technique:
/// equivalence partitioning over the ways a vault opens at boot -- the
/// agent for the one, none for the other. Oracle: systemd.path(5)
/// (`DirectoryNotEmpty=`), systemd.unit(5) (`ConditionKernelCommandLine=`,
/// `ConditionPathExists=`, the `.wants/` link `[Install]` makes),
/// systemd.exec(5) (`DeviceAllow=`) and systemd-tty-ask-password-agent(1):
/// `--query` answers the questions there are and exits, `--watch` keeps
/// watching.
#[test]
fn a_passphrase_is_asked_on_the_serial_line_while_a_question_is_there() {
    let agent = "atomos-ask-password-serial.service";
    let watcher = "atomos-ask-password-serial.path";
    let link = format!("{UNITS}/atomos-keyring.service.wants/{watcher}");
    let image = installed(Unlock::Passphrase, false, None);
    let unit = unit(&image, agent);
    for wanted in [
        "ExecStart=/usr/bin/systemd-tty-ask-password-agent --query --console=/dev/ttyS0",
        "Restart=no",
        "User=root",
        "CapabilityBoundingSet=",
        "DevicePolicy=closed",
        "DeviceAllow=/dev/ttyS0 rw",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        // What it reads is read once the console's keymap is loaded, as
        // every reader of a question is: one rule, though the terminal
        // at the line's other end types in its own layout.
        "After=keyboard-setup.service",
    ] {
        assert!(holds(&unit, wanted), "{wanted:?} in:\n{unit}");
    }
    // Started by its path unit alone, which holds the conditions.
    assert!(!unit.contains("[Install]"), "{unit}");
    assert!(set(&unit, "ConditionPathExists").is_empty(), "{unit}");
    assert_eq!(
        set(&unit, "DeviceAllow"),
        ["DeviceAllow=/dev/ttyS0 rw"],
        "{unit}"
    );
    // Of `/run` the password agents' directory alone: the questions, and
    // the sockets they are answered on beside them (decision 0327).
    assert_eq!(
        set(&unit, "TemporaryFileSystem"),
        [
            "TemporaryFileSystem=/run:noexec",
            "TemporaryFileSystem=/dev/shm:mode=1777,noexec"
        ],
        "{unit}"
    );
    assert_eq!(
        set(&unit, "BindReadOnlyPaths"),
        ["BindReadOnlyPaths=/run/systemd/ask-password"],
        "{unit}"
    );
    assert_eq!(set(&unit, MACHINE_PIDS).len(), 1, "{unit}");
    // The machine's processes seen by number: hidepid= would hide them.
    assert!(set(&unit, "ProtectProc").is_empty(), "{unit}");
    assert_eq!(set(&unit, "ProcSubset"), ["ProcSubset=pid"], "{unit}");
    assert!(!holds(&unit, "PrivatePIDs=yes"), "{unit}");
    let path = self::unit(&image, watcher);
    for wanted in [
        "ConditionKernelCommandLine=!console=ttyS0",
        "ConditionPathExists=/dev/ttyS0",
        "DirectoryNotEmpty=/run/systemd/ask-password",
        "MakeDirectory=yes",
        "Unit=atomos-ask-password-serial.service",
        "WantedBy=atomos-keyring.service",
    ] {
        assert!(holds(&path, wanted), "{wanted:?} in:\n{path}");
    }
    assert_eq!(
        image.entry(&link).map(|entry| &entry.content),
        Some(&Content::Symlink(format!("../{watcher}")))
    );
    // A hypervisor hands the passphrase over: nobody is asked.
    let handed = installed(Unlock::Hypervisor, false, None);
    assert!(!handed.exists(&format!("{UNITS}/{agent}")));
    assert!(!handed.exists(&format!("{UNITS}/{watcher}")));
    assert!(!handed.exists(&link));
}

/// Requirement: decision 0260 point 4 -- atomos Setup runs no keyring
/// and no vault, nor anything of a pool's (Q-370); an encrypted pool's
/// units, which Setup's local filesystems pull in, require the early
/// unit and the vault's gate, which wants the keyring, and a unit pulled
/// in runs unless its own condition skips it (systemd.unit(5),
/// Conditions): the early unit halted Setup's start (encryptmeasure,
/// run C2). Technique: equivalence partitioning over the ways a vault
/// opens at boot, the device vault kept and the first pool encrypted.
/// Oracle:
/// the parameter `atomos-init` admits as the last of Setup's kernel
/// line (decision 0260 point 3), negated as systemd.unit(5)'s
/// `ConditionKernelCommandLine=` reads an assignment after a `!`.
#[test]
fn nothing_of_the_vault_starts_in_atomos_setup() {
    let (key, value) = atomos_init::boot::SETUP_PARAMETER;
    let skipped = format!("ConditionKernelCommandLine=!{key}={value}");
    for way in AT_BOOT {
        let image = installed(way, true, Some("data"));
        for file in [
            KEYRING_UNIT,
            OPENED_UNIT,
            RECORD_UNIT,
            KEPT_UNIT,
            EARLY_UNIT,
        ] {
            let unit = unit(&image, file);
            assert!(holds(&unit, &skipped), "{way:?}, {file}:\n{unit}");
        }
    }
    // The serial line's agent's watch, which the keyring wants, where a
    // person types the passphrase: its own conditions kept beside it.
    let path = unit(
        &installed(Unlock::Passphrase, false, None),
        "atomos-ask-password-serial.path",
    );
    for wanted in [
        "ConditionKernelCommandLine=!console=ttyS0",
        "ConditionPathExists=/dev/ttyS0",
        skipped.as_str(),
    ] {
        assert!(holds(&path, wanted), "{wanted:?} in:\n{path}");
    }
}

/// Verifies: REQ-VAULT-352. Technique: partition. Oracle: specification.
/// S9 of the clarity review's fifth round -- a passphrase is typed in
/// the machine's layout, a right one refused where it is not, so every
/// unit that asks for it or reads what is typed starts once the console's
/// keymap is loaded: the keyring's, the early key's, the serial line's
/// agent and systemd's console agent; and nothing is ordered so where
/// nobody is asked. Technique: equivalence partitioning over the ways a
/// vault opens at boot, with the early key. Oracle: systemd.unit(5) --
/// `After=` orders the start, in a unit or in a drop-in over a
/// package's -- and the loader's one name, `systemd::KEYMAP_LOADED`.
#[test]
fn a_person_types_the_passphrase_once_the_console_s_keymap_is_loaded() {
    let agent = format!(
        "{UNITS}/systemd-ask-password-console.service.d/20-atomos-keymap-atomos-keyring.conf"
    );
    let early = atomos_config::schema::vault::EARLY_UNIT;
    for way in AT_BOOT {
        let image = installed(way, true, Some("data"));
        let asked = way == Unlock::Passphrase;
        for file in ["atomos-keyring.service", early] {
            let unit = unit(&image, file);
            let after = set(&unit, "After");
            assert_eq!(
                after.iter().any(|line| line
                    .split(['=', ' '])
                    .any(|unit| unit == crate::systemd::KEYMAP_LOADED)),
                asked,
                "{file}:\n{unit}"
            );
        }
        match image.read(&agent) {
            Some(drop_in) if asked => {
                let drop_in = String::from_utf8_lossy(drop_in);
                assert!(
                    drop_in.contains(
                        "\n[Unit]\nWants=keyboard-setup.service\nAfter=keyboard-setup.service\n"
                    ),
                    "{drop_in}"
                );
            }
            None if !asked => {}
            other => panic!("{way:?}: {agent}: {other:?}"),
        }
    }
}

/// The step that writes the units, of the steps `config` plans: the one
/// that says the way the vault opens.
fn units_step(config: &Config) -> Option<Step> {
    Keyring
        .steps(config, &Generated::default())
        .unwrap_or_else(|error| panic!("planned: {}", atomos_error::said(&error)))
        .into_iter()
        .find(|step| step.inputs.contains_key(UNLOCK))
}

/// Requirement: Q-399, Q-128, REQ-VAULT-117 and roadmap M4.60 -- the
/// early unit is written where the first pool is encrypted, and
/// wherever the TPM opens the vault, which opens its seal before any
/// pool is read; the device vault is kept, and the barrier before the
/// pools written, wherever there is a pool, for every way the vault
/// opens (decision 0258). Technique: equivalence partitioning over the
/// way the vault opens and the pool (none, plain, encrypted), and
/// decision table over the inputs the step carries. Oracle: Q-399,
/// Q-128 and M4.60 as decided -- the step's inputs, and the early unit
/// and the barrier present exactly where they say.
#[test]
fn the_early_unit_is_written_where_the_first_pool_is_encrypted_or_its_seal_is_the_tpm_s() {
    for way in AT_BOOT {
        for pool in [Pool::None, Pool::Plain, Pool::Encrypted] {
            let step = units_step(&configured(way, pool))
                .unwrap_or_else(|| panic!("{way:?} on {pool:?} writes the keyring's units"));
            let input = |key: &str| step.inputs.get(key).map(String::as_str);
            assert_eq!(input(UNLOCK), Some(way.word()));
            assert_eq!(
                input(DEVICE_VAULT),
                Some(if pool == Pool::None { NOT_KEPT } else { KEPT }),
                "{way:?} on {pool:?}"
            );
            assert_eq!(
                input(EARLY_POOL),
                (pool == Pool::Encrypted).then_some("data"),
                "{way:?} on {pool:?}"
            );
            let image = ran(&step);
            assert_eq!(
                image.exists(&format!(
                    "{UNITS}/{}",
                    atomos_config::schema::vault::EARLY_UNIT
                )),
                pool == Pool::Encrypted || way == Unlock::Tpm,
                "{way:?} on {pool:?}"
            );
            assert_eq!(
                image.exists(&format!(
                    "{UNITS}/{}",
                    atomos_config::schema::vault::BARRIER_UNIT
                )),
                pool != Pool::None,
                "{way:?} on {pool:?}"
            );
        }
    }
}

/// Requirement: decision 0327 as amended 2026-12-28 -- the bus's
/// directory is bound into the keyring's `/run` always, never left out
/// where it is not there yet, and is there before the keyring starts
/// whichever way the vault opens: a rule of systemd's tmpfiles the
/// units step writes, which the keyring is ordered after and wants.
/// Technique: equivalence partitioning over the way the vault opens and
/// the pool (none, plain, encrypted). Oracle: the decision's rule, as
/// `dbus.socket` makes the directory (root's, `0755`), and
/// systemd.exec(5) -- a bind path without `-` is one the unit cannot
/// start without.
#[test]
fn the_bus_s_directory_is_made_before_the_keyring_and_bound_into_its_run_always() {
    for way in AT_BOOT {
        for pool in [Pool::None, Pool::Plain, Pool::Encrypted] {
            let step = units_step(&configured(way, pool))
                .unwrap_or_else(|| panic!("{way:?} on {pool:?} writes the keyring's units"));
            let image = ran(&step);
            let rule = String::from_utf8(
                image
                    .read(super::bus_directory(false).expect("the file").path())
                    .unwrap_or_else(|| panic!("{way:?} on {pool:?}: the rule is written"))
                    .to_vec(),
            )
            .expect("a rule is text");
            let rules: Vec<&str> = rule.lines().filter(|line| !line.starts_with('#')).collect();
            assert_eq!(rules, ["d /run/dbus 0755 root root -"], "{rule}");
            let keyring = unit(&image, "atomos-keyring.service");
            assert!(
                holds(&keyring, "BindReadOnlyPaths=/run/dbus")
                    && !keyring.contains("BindReadOnlyPaths=-/run/dbus"),
                "{way:?} on {pool:?}:\n{keyring}"
            );
            for directive in ["After", "Wants"] {
                assert!(
                    set(&keyring, directive).iter().any(|line| line
                        .split(['=', ' '])
                        .any(|unit| unit == "systemd-tmpfiles-setup.service")),
                    "{way:?} on {pool:?}, {directive}:\n{keyring}"
                );
            }
        }
    }
}

/// Requirement: REQ-VAULT-138 and the coordinator's ruling of 2026-12-31
/// on netaround2's review -- the networks' socket in a directory of its
/// own, reachable by the atomos Network Manager's account alone, where
/// that program owns the machine's links, and nowhere else. Technique:
/// equivalence partitioning over the subsystem that owns the links.
/// Oracle: tmpfiles.d(5) (`d`, its mode, user and group), inode(7) (a
/// directory's set-group-ID bit) and systemd.exec(5) (`BindPaths=`).
#[test]
fn the_networks_socket_has_a_directory_the_network_manager_s_group_alone_enters() {
    for subsystem in [Subsystem::AtomosNetworkManager, Subsystem::NetworkManager] {
        let mut config = configured(Unlock::Passphrase, Pool::Plain);
        // The networks of a gateway's machine, which the files machine
        // of the vault does not have: which ones is no matter here.
        config.networks = atomos_config::recommended::assembled(
            atomos_config::project::FILE,
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
             vlan: 10\nname: office\nmachines:\n  - name: gw\n    instances: one\n",
            &[(
                "gw",
                "gw.atomos.yaml",
                "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: \
                 passphrase\n",
            )],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .remove(0)
        .networks;
        assert!(!config.networks.is_empty(), "a machine with networks");
        config.subsystem = subsystem;
        let step = units_step(&config).expect("the keyring's units");
        let image = ran(&step);
        let rule = String::from_utf8(
            image
                .read(super::bus_directory(false).expect("the file").path())
                .expect("the rules are written")
                .to_vec(),
        )
        .expect("rules are text");
        let rules: Vec<&str> = rule.lines().filter(|line| !line.starts_with('#')).collect();
        let keyring = unit(&image, "atomos-keyring.service");
        let bound = format!("BindPaths=-{NETWORKS_DIRECTORY}");
        if subsystem == Subsystem::AtomosNetworkManager {
            assert_eq!(
                rules,
                [
                    "d /run/dbus 0755 root root -",
                    "d /run/atomos-keyring-networks 2750 root atomos-network -",
                ],
                "{rule}"
            );
            assert!(holds(&keyring, &bound), "{keyring}");
            assert!(
                keyring.contains(&format!("-{}", atomos_network_plan::PLACE)),
                "the plan read: {keyring}"
            );
        } else {
            assert_eq!(rules, ["d /run/dbus 0755 root root -"], "{rule}");
            assert!(!keyring.contains(NETWORKS_DIRECTORY), "{keyring}");
        }
    }
}

/// `step` run on an empty image.
fn ran(step: &Step) -> Rootfs {
    let mut image = Rootfs::new();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &Written::default(),
    };
    Keyring
        .run(step, &mut build)
        .unwrap_or_else(|error| panic!("ran: {}", atomos_error::said(&error)));
    image
}

/// Requirement: Q-399 and decision 0258 -- the keyring's units are
/// written for the three ways a vault opens alone. Technique: error
/// guessing -- a step carrying a word no way is, or none, which the
/// planner never gives it. Oracle: the three ways as decided -- such a
/// step is refused by name and writes nothing.
#[test]
fn a_way_the_planner_never_gives_the_units_step_is_refused_and_writes_nothing() {
    let way = units_step(&configured(Unlock::Passphrase, Pool::None)).expect("the units step");
    for other in ["fido", ""] {
        let step = way.clone().with(UNLOCK, other);
        let mut image = Rootfs::new();
        let mut build = Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Refusing,
            written: &Written::default(),
        };
        let said = atomos_error::said(
            &Keyring
                .run(&step, &mut build)
                .expect_err("a way the planner never gives is refused"),
        );
        assert!(said.contains(&format!("{other:?}")), "{said}");
        assert!(image.changes().is_empty(), "{other}");
    }
}

/// Verifies: REQ-VAULT-353. Technique: error-guessing. Oracle: specification.
/// A units step for a vault asked for at boot that carries no keyboard
/// layout, which the planner never gives it: refused by name, nothing
/// written -- no question is asked under a layout nobody named.
#[test]
fn a_vault_asked_for_with_no_layout_to_ask_under_is_refused_and_writes_nothing() {
    let mut step = units_step(&configured(Unlock::Passphrase, Pool::None)).expect("the units step");
    assert!(step.inputs.remove(super::KEYBOARD).is_some(), "{step:?}");
    let mut image = Rootfs::new();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &Written::default(),
    };
    let said = atomos_error::said(
        &Keyring
            .run(&step, &mut build)
            .expect_err("no layout is refused"),
    );
    assert!(said.contains("no keyboard layout"), "{said}");
    assert!(image.changes().is_empty());
}

/// Requirement: section 11c -- one file has one writer, which the engine
/// holds a step to by the places it declares. Technique: equivalence
/// partitioning over the way the vault opens and the pool, the declared
/// places compared with what running the step wrote. Oracle: the image
/// itself -- every file and link the step left, against the places its
/// plan declares, both ways.
#[test]
fn the_units_step_writes_exactly_the_places_it_declares() {
    for way in AT_BOOT {
        for pool in [Pool::None, Pool::Plain, Pool::Encrypted] {
            let step = units_step(&configured(way, pool)).expect("the units step");
            let Some(Places::These(places)) = &step.writes else {
                panic!("{way:?} on {pool:?}: the step declares its places")
            };
            let declared: BTreeSet<String> = places
                .iter()
                .map(|place| match place {
                    Place::Path(path) => path.clone(),
                    Place::Under(path) => panic!("{path}: a unit is one path"),
                })
                .collect();
            let image = ran(&step);
            let written: BTreeSet<String> = image
                .changes()
                .iter()
                .filter(|path| {
                    image
                        .entries()
                        .get(path.as_str())
                        .is_some_and(|entry| entry.content != Content::Directory)
                })
                .cloned()
                .collect();
            assert_eq!(declared, written, "{way:?} on {pool:?}");
        }
    }
}

/// Technique: property. Oracle: the words given.
///
/// The one writer of a table's `issue` line says its reason in lines of
/// at most [`REASON_WIDTH`] columns, each a comment, the reason's words
/// in their order and a full stop after them; a word longer than a line
/// is a line alone, never split.
#[test]
fn a_table_s_reason_is_its_words_in_comment_lines_no_wider_than_its_width() {
    let long = "x".repeat(REASON_WIDTH + 5);
    for why in [
        "short",
        "the resolver is issued a certificate for this machine's names, and its key, from \
             the instance's CA at every start, to serve DNS over TLS with (Q-634)",
        long.as_str(),
    ] {
        let issue = Issue {
            table: "/t",
            unit: "u.service",
            certificate: "c.pem",
            key: "c.key",
            issuing: "ca_issuing_gw",
            names: &[],
            why,
        };
        let said = reason(&issue);
        let lines: Vec<&str> = said.lines().collect();
        for line in &lines {
            assert!(line.starts_with('#'), "{said}");
            assert!(
                line.len() <= REASON_WIDTH || !line[1..].trim().contains(' '),
                "{said}"
            );
        }
        let words: Vec<&str> = said
            .split_whitespace()
            .filter(|word| *word != "#")
            .collect();
        let mut expected = vec!["Written", "by", "atomos:"];
        expected.extend(why.split_whitespace());
        let last = expected.len() - 1;
        let stopped = format!("{}.", expected[last]);
        expected[last] = &stopped;
        assert_eq!(words, expected, "{said}");
    }
}

/// Where the link laid among the tables points: a file no table is.
const TABLES_LINKED: &str = "/etc/hostname";

/// Requirement: section 11c and Q-106 -- the step that writes the unit
/// that says the keyring's end reads the keyring's tables' directory,
/// so that the plan orders it after every step that writes one, writes
/// exactly the places it declares, and names the units the tables the
/// image holds name (the coordinator's decision on the review of
/// keyringend, 2026-12-31). Technique: one case per way the vault
/// opens, the tables laid in the image first, and a link beside them
/// that is no table. Oracle: the image -- what the step wrote against
/// its plan -- and the tables' own reading.
#[test]
fn the_end_s_step_reads_the_tables_and_writes_the_unit_naming_their_units() {
    for way in AT_BOOT {
        let step = Keyring
            .steps(&configured(way, Pool::None), &Generated::default())
            .unwrap_or_else(|error| panic!("planned: {}", atomos_error::said(&error)))
            .into_iter()
            .find(|step| step.inputs.contains_key(super::ENDED_INPUT))
            .unwrap_or_else(|| panic!("{way:?}: the end's step"));
        assert!(
            matches!(&step.reads, Some(Places::These(places))
                if places.contains(&Place::under(CREDENTIAL_TABLES))),
            "{way:?}: {:?}",
            step.reads
        );
        let mut image = Rootfs::new();
        for (index, text) in TABLES.iter().enumerate() {
            image
                .write(
                    &format!("{CREDENTIAL_TABLES}/{index}"),
                    text.as_bytes(),
                    0o600,
                )
                .expect("a table");
        }
        // What is no file there names no unit.
        image
            .link(&format!("{CREDENTIAL_TABLES}/linked"), TABLES_LINKED)
            .expect("a link");
        let tables: BTreeSet<String> = image.changes().iter().cloned().collect();
        let mut build = Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Refusing,
            written: &Written::default(),
        };
        Keyring
            .run(&step, &mut build)
            .unwrap_or_else(|error| panic!("ran: {}", atomos_error::said(&error)));
        let Some(Places::These(places)) = &step.writes else {
            panic!("{way:?}: the step declares its places")
        };
        let declared: BTreeSet<String> = places
            .iter()
            .map(|place| match place {
                Place::Path(path) => path.clone(),
                Place::Under(path) => panic!("{path}: a unit is one path"),
            })
            .collect();
        let written: BTreeSet<String> = image
            .changes()
            .iter()
            .filter(|path| !tables.contains(*path))
            .filter(|path| {
                image
                    .entries()
                    .get(path.as_str())
                    .is_some_and(|entry| entry.content != Content::Directory)
            })
            .cloned()
            .collect();
        assert_eq!(declared, written, "{way:?}");
        assert!(
            set(&unit(&image, ENDED_UNIT), "ExecStart")
                .iter()
                .any(|line| line.ends_with(
                    "/atomos-keyring ended given atomos-backup.service atomos-pair.service \
                 atomos-pool-import.service atomos-time-serve.service keeping \
                 atomos-ssh-host-key-agent.service"
                )),
            "{way:?}: {}",
            unit(&image, ENDED_UNIT)
        );
    }
}
