// SPDX-License-Identifier: Apache-2.0

//! The vault fitted into an image whose vault opens at boot (Q-115): the
//! vault as it was written, the keyring that opens it and holds it, the
//! programs whose secrets it gives -- `atomos-dyndns`, `atomos-node` -- and
//! the units that run it: the keyring's, the early key's where the first
//! pool is encrypted (Q-399), the runtime vault's mount on the pool
//! (Q-128), and the serial line's password agent where a person types the
//! passphrase.
//!
//! The units are written here rather than through the unit module: each
//! runs as root, holding the vault's keys, which the unit module offers no
//! service to do, on purpose (§12). Each is confined by what it is written
//! with instead, and placed in its layer's slice as every unit atomos
//! writes is (decision 0152).

use atomos_config::schema::Config;
use atomos_modulekit::rootfs::{self, Rootfs};

use super::Error;
use crate::deliver;

/// Where the image carries the keyring that opens the vault and holds it.
const KEYRING: &str = atomos_config::schema::vault::PROGRAM;

/// And the vault, as it was written.
const VAULT: &str = atomos_config::schema::vault::CARRIED;

/// The keyring's unit.
pub(super) const KEYRING_UNIT: &str = "/etc/systemd/system/atomos-keyring.service";

/// The early unit's (Q-399): [`atomos_config::schema::vault::EARLY_UNIT`].
const EARLY_UNIT_FILE: &str = "/etc/systemd/system/atomos-early-unlock.service";

/// Where the unit goes that asks for the passphrase on the serial line too.
const SERIAL_ASKING: &str = "/etc/systemd/system/atomos-ask-password-serial.service";

/// The serial line's password agent, systemd's own, beside the console's
/// (Q-115). Where the kernel's console is the serial line -- a virtual
/// machine's, a test's -- the console's agent already asks there, and two on
/// one line would ask twice.
pub(super) const SERIAL_ASKING_UNIT: &str = "[Unit]\n\
     Description=Ask for passwords on the serial line as well as the console\n\
     ConditionKernelCommandLine=!console=ttyS0\n\
     ConditionPathExists=/dev/ttyS0\n\
     \n\
     [Service]\n\
     Slice=base-trust.slice\n\
     ExecStart=/usr/bin/systemd-tty-ask-password-agent --watch --console=/dev/ttyS0\n\
     X-AtomosMachinePIDs=it asks whether the process behind a question is still there, by \
     the number the question gives\n";

/// Puts the vault into the image, with the keyring that opens it at boot and
/// the unit that runs it (Q-115).
///
/// The unit is written here rather than through the unit module: the keyring
/// runs as root -- it holds the vault's keys, and answers NetworkManager,
/// which is root (Q-120) -- and the unit module offers no root service, on
/// purpose (§12). It is confined by what it is written with instead: no
/// capability, no network but a Unix socket, the file system read-only but
/// for the one directory a question for the passphrase goes in, and no core
/// dump, which would be the keys on a disk.
pub(super) fn fit_the_vault(
    config: &Config,
    rootfs: &mut Rootfs,
    vaulted: deliver::Vaulted<'_>,
) -> Result<(), Error> {
    let tree = |error: rootfs::Error| Error::Vault(Box::new(error));
    let Some(way) = config.vault.as_ref().map(|vault| vault.value.unlock.value) else {
        return Err(Error::Vaulting(false));
    };
    // Linked against the image's own libraries (decision 0039): the image has
    // them, or the build stops here rather than the machine at boot.
    deliver::loadable(rootfs, vaulted.keyring, "atomos-keyring")?;
    rootfs
        .write(KEYRING, vaulted.keyring, 0o755)
        .map_err(tree)?;
    // The program that keeps the domain, whose secret the keyring gives it.
    match (vaulted.dyndns, config.dyndns.is_some()) {
        (Some(program), true) => {
            deliver::loadable(rootfs, program, "atomos-dyndns")?;
            rootfs
                .write(atomos_config::schema::dyndns::PROGRAM, program, 0o755)
                .map_err(tree)?;
        }
        (None, false) => {}
        (_, keeps) => return Err(Error::Dyndns(keeps)),
    }
    // The program that ships the journal, whose certificate the keyring
    // gives it.
    match (vaulted.node, config.ships_its_journal()) {
        (Some(program), true) => {
            deliver::loadable(rootfs, program, "atomos-node")?;
            rootfs
                .write(atomos_config::schema::telemetry::PROGRAM, program, 0o755)
                .map_err(tree)?;
        }
        (None, false) => {}
        (_, ships) => return Err(Error::Node(ships)),
    }
    // Root's alone: the entries are sealed, and the names are nobody else's
    // business either.
    rootfs
        .write(VAULT, vaulted.vault.as_bytes(), 0o600)
        .map_err(tree)?;
    let runtime = config.runtime_vault_pool();
    if let Some(pool) = runtime {
        keep_on(rootfs, &pool.name.value, config.early_key_pool().is_some()).map_err(tree)?;
    }
    early_written(config, way, rootfs).map_err(tree)?;
    rootfs
        .write(
            KEYRING_UNIT,
            keyring_unit(way, runtime.is_some()).as_bytes(),
            0o644,
        )
        .map_err(tree)?;
    rootfs
        .link(
            "/etc/systemd/system/multi-user.target.wants/atomos-keyring.service",
            KEYRING_UNIT,
        )
        .map_err(tree)?;
    if way == atomos_config::schema::vault::Unlock::Passphrase {
        rootfs
            .write(SERIAL_ASKING, SERIAL_ASKING_UNIT.as_bytes(), 0o644)
            .map_err(tree)?;
        rootfs
            .link(
                "/etc/systemd/system/atomos-keyring.service.wants/atomos-ask-password-serial.service",
                SERIAL_ASKING,
            )
            .map_err(tree)?;
    }
    Ok(())
}

/// The runtime vault's place (Q-128): a directory root's alone, and in it
/// the mount of its dataset of the pool `pool`, at boot, once the pool is
/// imported -- by its unit, which has a time limit of its own (decision
/// 0054) -- and, where the pool is `encrypted`, once its early key is loaded
/// (Q-399): never a key the vault derives, which the keyring the mount is
/// for gives.
fn keep_on(rootfs: &mut Rootfs, pool: &str, encrypted: bool) -> Result<(), rootfs::Error> {
    use atomos_config::schema::mounts::escaped_path;
    use atomos_config::schema::storage::{EARLY_KEY_UNIT, dataset, import_unit};
    use atomos_config::schema::vault::{RUNTIME_DATASET, RUNTIME_DIRECTORY, RUNTIME_MOUNT};
    rootfs.directory(RUNTIME_DIRECTORY, 0o700, rootfs::Owner::ROOT)?;
    rootfs.directory(RUNTIME_MOUNT, 0o700, rootfs::Owner::ROOT)?;
    let mount = format!("{}.mount", escaped_path(RUNTIME_MOUNT));
    let imported = if encrypted {
        format!("{} {EARLY_KEY_UNIT}", import_unit(pool))
    } else {
        import_unit(pool)
    };
    rootfs.write(
        &format!("/etc/systemd/system/{mount}"),
        format!(
            "[Unit]\n\
             Description=This machine's runtime vault, on its first pool (Q-128)\n\
             Requires={imported}\n\
             After={imported}\n\
             \n\
             [Mount]\n\
             What={}\n\
             Where={RUNTIME_MOUNT}\n\
             Type=zfs\n\
             Options=nodev,nosuid,noexec\n\
             TimeoutSec=10s\n\
             \n\
             [Install]\n\
             WantedBy=local-fs.target\n",
            dataset(pool, RUNTIME_DATASET)
        )
        .as_bytes(),
        0o644,
    )?;
    rootfs.link(
        &format!("/etc/systemd/system/local-fs.target.wants/{mount}"),
        &format!("../{mount}"),
    )
}

/// The early unit, where the first pool is encrypted (Q-399): the early key
/// opened `way`, the way the vault is, before the local filesystems are
/// mounted. Nothing where it is plain.
fn early_written(
    config: &Config,
    way: atomos_config::schema::vault::Unlock,
    rootfs: &mut Rootfs,
) -> Result<(), rootfs::Error> {
    match config.early_key_pool() {
        Some(pool) => rootfs.write(
            EARLY_UNIT_FILE,
            early_unit(way, &pool.name.value).as_bytes(),
            0o644,
        ),
        None => Ok(()),
    }
}

/// The early unit (Q-399): `atomos-keyring early`, opening the early key
/// the pool `pool` keeps sealed the way the vault opens -- `way` -- before
/// the local filesystems are mounted, and giving it to the unit that loads
/// it, and the passphrase a person typed to the keyring.
///
/// Written here, as the keyring's is, for the same reason: it runs as root,
/// holding a key, which the unit module offers no service to do (§12). It is
/// confined as the keyring is, with what it needs beside: the one device
/// `zfs get` reads the sealed key through, before the program starts, into
/// a runtime directory of its own. Ready once the key is open; a key that
/// does not open stops the machine, the reason on its console, as a vault
/// that does not open does (decision 0031): no other way, and no retry.
pub(super) fn early_unit(way: atomos_config::schema::vault::Unlock, pool: &str) -> String {
    use atomos_config::accounts::MACHINE_PIDS;
    use atomos_config::schema::storage::{EARLY_KEY_PROPERTY, EARLY_KEY_UNIT, import_unit};
    use atomos_config::schema::vault::{EARLY_SEALED, Unlock};
    let (credential, questions, patience) = match way {
        // The passphrase the hypervisor passed: no person, so a time limit
        // of its own -- the derivation, with room.
        Unlock::Hypervisor => ("ImportCredential=atomos.vault\n", "", "1min"),
        // A person at the console may be a while, as for the vault.
        _ => ("", "ReadWritePaths=/run/systemd/ask-password\n", "infinity"),
    };
    let imported = import_unit(pool);
    format!(
        "[Unit]\n\
         Description=Open this machine's early key, which its vault needs first (Q-399)\n\
         DefaultDependencies=no\n\
         Requires={imported}\n\
         After={imported}\n\
         Before={EARLY_KEY_UNIT}\n\
         # A key that does not open is never worked around: the machine stops,\n\
         # with the reason on its console.\n\
         FailureAction=halt\n\
         \n\
         [Service]\n\
         Type=notify\n\
         {slice}\n\
         NotifyAccess=main\n\
         # The early key as the pool keeps it, sealed: never the key itself.\n\
         ExecStartPre=/bin/sh -c '/usr/sbin/zfs get -H -o value {EARLY_KEY_PROPERTY} {pool} > \
         {EARLY_SEALED}'\n\
         ExecStart={KEYRING} early {way} {EARLY_SEALED}\n\
         {credential}\
         TimeoutStartSec={patience}\n\
         StandardError=journal+console\n\
         RuntimeDirectory=atomos-early\n\
         RuntimeDirectoryMode=0700\n\
         UMask=0077\n\
         LimitCORE=0\n\
         {MACHINE_PIDS}=it reads which unit asks it for the early key from /proc/<pid>, by the \
         number the kernel gives the process that asks\n\
         ProtectSystem=strict\n\
         {questions}\
         ProtectHome=yes\n\
         # /dev/zfs alone of the devices, which zfs get reads the pool through.\n\
         DevicePolicy=closed\n\
         DeviceAllow=/dev/zfs rw\n\
         PrivateNetwork=yes\n\
         IPAddressDeny=any\n\
         ProcSubset=pid\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectControlGroups=yes\n\
         ProtectClock=yes\n\
         ProtectHostname=yes\n\
         RestrictAddressFamilies=AF_UNIX\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         NoNewPrivileges=yes\n\
         CapabilityBoundingSet=\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         SystemCallFilter=~@privileged @resources\n",
        way = way.word(),
        slice = atomos_config::layers::placing(atomos_config::schema::vault::EARLY_UNIT),
    )
}

/// The keyring's unit, opening the vault `way` -- and the runtime vault where
/// the machine keeps one.
pub(super) fn keyring_unit(way: atomos_config::schema::vault::Unlock, runtime: bool) -> String {
    use atomos_config::accounts::MACHINE_PIDS;
    use atomos_config::schema::mounts::escaped_path;
    use atomos_config::schema::update::FALLBACK;
    use atomos_config::schema::vault::{RUNTIME_MOUNT, Unlock};
    let (credential, questions, console) = match way {
        // The passphrase the hypervisor passed, which systemd imports from
        // it at boot (SMBIOS type 11) and hands the keyring alone.
        Unlock::Hypervisor => ("ImportCredential=atomos.vault\n", "", ""),
        // A question for the password agents, in the one directory the keyring
        // may write to -- and the console left to it while it asks: the
        // login prompts on it wait (`getty-pre.target`, systemd's place for
        // what uses the console before them), and so does the agent that
        // forwards questions to every login, which stops the console's as
        // it starts once logins are allowed. With nothing below the keyring
        // waiting for it, logins are allowed long before a person typed the
        // passphrase: on the first QEMU run of decision 0152 a login prompt
        // took the serial line, the console's agent was stopped, and the
        // question went unasked. Nothing the network is up by waits.
        _ => (
            "",
            "ReadWritePaths=/run/systemd/ask-password\n",
            "Wants=getty-pre.target\n\
             Before=getty-pre.target systemd-ask-password-wall.service\n",
        ),
    };
    // The runtime vault's mount, waited for and wanted -- not required: a
    // pool that is not there leaves the keyring its directory, which it reads
    // as no pool and says so, rather than a machine that stops.
    let (after, kept, writes) = if runtime {
        let mount = escaped_path(RUNTIME_MOUNT);
        (
            format!("After={mount}.mount\nWants={mount}.mount\n"),
            format!(" {RUNTIME_MOUNT}"),
            format!("ReadWritePaths=-{RUNTIME_MOUNT}\n"),
        )
    } else {
        (String::new(), String::new(), String::new())
    };
    format!(
        "[Unit]\n\
         Description=Open this machine's vault and hold it\n\
         # Nothing below it waits for it (decision 0152): NetworkManager asks it\n\
         # as its secret agent, and a connection that needs a secret comes up\n\
         # once the agent is there -- the network itself never waits for a\n\
         # person at the console.\n\
         {after}\
         {console}\
         # A vault that does not open is never worked around: what needs a\n\
         # secret does not start, and says so; the base runs on. A version on\n\
         # trial whose vault does not open starts the version before.\n\
         OnFailure={FALLBACK}\n\
         \n\
         [Service]\n\
         Type=notify\n\
         {slice}\n\
         NotifyAccess=main\n\
         ExecStart={KEYRING} {way}{kept}\n\
         {credential}\
         # A person at the console may be a while: only what needs a secret\n\
         # waits.\n\
         TimeoutStartSec=infinity\n\
         StandardError=journal+console\n\
         RuntimeDirectory=atomos-keyring\n\
         RuntimeDirectoryMode=0700\n\
         {MACHINE_PIDS}=it reads which unit asks it from /proc/<pid>, by the number the kernel \
         gives the process that asks\n\
         UMask=0077\n\
         LimitCORE=0\n\
         ProtectSystem=strict\n\
         {questions}\
         {writes}\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         PrivateNetwork=yes\n\
         # And no address at all, said where systemd scores it.\n\
         IPAddressDeny=any\n\
         # Of /proc, the processes alone: it reads a caller's cgroup there to\n\
         # know which unit asks. Not ProtectProc=, which leaves root unaffected\n\
         # (systemd.exec(5)) and would buy a score and no protection; nor\n\
         # PrivateUsers=, under which every caller but root reads as nobody.\n\
         ProcSubset=pid\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectControlGroups=yes\n\
         ProtectClock=yes\n\
         ProtectHostname=yes\n\
         RestrictAddressFamilies=AF_UNIX\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         NoNewPrivileges=yes\n\
         CapabilityBoundingSet=\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         SystemCallFilter=~@privileged @resources\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        way = way.word(),
        slice = atomos_config::layers::placing("atomos-keyring.service"),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_unit_the_build_writes_itself_says_its_layer_s_slice() {
        // Decision 0152: the units no module writes -- the vault's, the
        // serial line's password agent, the updater's -- each in the slice
        // the layers' table names for it, as a module's are; a service left
        // out of it would run in the workload, below the floor it serves.
        use atomos_config::layers::placing;
        use atomos_config::schema::vault::{EARLY_UNIT, Unlock};
        let mut written = vec![(
            "atomos-ask-password-serial.service".to_owned(),
            super::SERIAL_ASKING_UNIT.to_owned(),
        )];
        for way in [Unlock::Passphrase, Unlock::Tpm, Unlock::Hypervisor] {
            written.push((EARLY_UNIT.to_owned(), super::early_unit(way, "system")));
            for runtime in [false, true] {
                written.push((
                    "atomos-keyring.service".to_owned(),
                    super::keyring_unit(way, runtime),
                ));
            }
        }
        for pushed in [false, true] {
            for settable in [false, true] {
                written.extend(crate::build::updater_units(pushed, settable));
            }
        }
        let services: Vec<_> = written
            .iter()
            .filter(|(name, _)| name.ends_with(".service"))
            .collect();
        assert!(services.len() > 10, "{services:?}");
        for (name, text) in services {
            let slice = placing(name);
            assert!(slice.starts_with("Slice=base-"), "{name}: {slice}");
            let service = text.split("\n[Service]\n").nth(1).unwrap_or_default();
            assert!(
                service.lines().any(|line| line == slice),
                "{name} does not say {slice} in its [Service] section:\n{text}"
            );
        }
    }

    mod vault {
        //! The unit that opens the vault, as each way writes it.

        use atomos_config::schema::vault::Unlock;

        use crate::build::vault::{EARLY_UNIT_FILE, early_unit, early_written, keyring_unit};

        #[test]
        fn the_keyring_opens_the_vault_the_one_way_its_unit_names() {
            for way in [Unlock::Hypervisor, Unlock::Passphrase] {
                let unit = keyring_unit(way, false);
                let line = |line: &str| unit.lines().any(|written| written == line);
                assert!(
                    line(&format!(
                        "ExecStart=/usr/lib/atomos/atomos-keyring {}",
                        way.word()
                    )),
                    "{unit}"
                );
                // Ready when the vault is open, and a vault that does not open
                // stops nothing but what needs a secret -- no retry by another
                // way -- and starts a version on trial again; nothing below it
                // waits for it (decision 0152).
                assert!(line("Type=notify"), "{unit}");
                assert!(!unit.contains("FailureAction="), "{unit}");
                assert!(line("OnFailure=atomos-update-fallback.service"), "{unit}");
                // Before nothing but the console's logins and the agent that
                // would stop the console's, where it asks there: a login
                // prompt on the console took the serial line from the
                // question, and the agent for logins stopped the console's
                // (the passphrase test's QEMU run of 2026-12-21).
                let before: Vec<&str> = unit
                    .lines()
                    .filter_map(|written| written.strip_prefix("Before="))
                    .collect();
                if way == Unlock::Passphrase {
                    assert_eq!(
                        before,
                        ["getty-pre.target systemd-ask-password-wall.service"],
                        "{unit}"
                    );
                    assert!(line("Wants=getty-pre.target"), "{unit}");
                } else {
                    assert!(before.is_empty(), "{unit}");
                    assert!(!unit.contains("getty-pre.target"), "{unit}");
                }
                assert!(line("Slice=base-trust.slice"), "{unit}");
                // Root, and nothing a root process could otherwise do.
                assert!(
                    line("CapabilityBoundingSet=") && line("NoNewPrivileges=yes"),
                    "{unit}"
                );
                assert!(
                    line("RestrictAddressFamilies=AF_UNIX") && line("LimitCORE=0"),
                    "{unit}"
                );
                assert!(line("ProtectSystem=strict"), "{unit}");
                assert!(
                    line("IPAddressDeny=any") && line("ProcSubset=pid"),
                    "{unit}"
                );
                // The hypervisor's credential for the one way, the password
                // agents' directory for the other, and neither for both.
                assert_eq!(
                    line("ImportCredential=atomos.vault"),
                    way == Unlock::Hypervisor,
                    "{unit}"
                );
                assert_eq!(
                    line("ReadWritePaths=/run/systemd/ask-password"),
                    way == Unlock::Passphrase,
                    "{unit}"
                );
                assert!(!unit.contains("atomos\\x2dkeyring"), "{unit}");
            }
        }

        #[test]
        fn the_early_key_opens_the_way_the_vault_does_before_the_local_filesystems() {
            assert!(EARLY_UNIT_FILE.ends_with(atomos_config::schema::vault::EARLY_UNIT));
            for way in [Unlock::Hypervisor, Unlock::Passphrase] {
                let unit = early_unit(way, "data");
                let line = |line: &str| unit.lines().any(|written| written == line);
                // Before the local filesystems, once the pool is imported, and
                // before the unit that loads the key it gives.
                for wanted in [
                    "DefaultDependencies=no",
                    "Requires=atomos-pool-import-data.service",
                    "After=atomos-pool-import-data.service",
                    "Before=atomos-early-key.service",
                    // Ready once the key is open, and a key that does not
                    // open stops the machine, the reason on its console.
                    "Type=notify",
                    "FailureAction=halt",
                    "StandardError=journal+console",
                    "Slice=base-storage.slice",
                    "RuntimeDirectory=atomos-early",
                    "RuntimeDirectoryMode=0700",
                    // The sealed key read from the pool, and opened.
                    "ExecStartPre=/bin/sh -c '/usr/sbin/zfs get -H -o value atomos:early-key \
                     data > /run/atomos-early/sealed'",
                    &format!(
                        "ExecStart=/usr/lib/atomos/atomos-keyring early {} \
                         /run/atomos-early/sealed",
                        way.word()
                    ),
                    // Root, and nothing a root process could otherwise do but
                    // reach the one device the pool is read through.
                    "CapabilityBoundingSet=",
                    "NoNewPrivileges=yes",
                    "ProtectSystem=strict",
                    "DevicePolicy=closed",
                    "DeviceAllow=/dev/zfs rw",
                    "RestrictAddressFamilies=AF_UNIX",
                    "LimitCORE=0",
                ] {
                    assert!(line(wanted), "{wanted:?} in:\n{unit}");
                }
                // The hypervisor's credential for the one way, with a time
                // limit; a person, who may be a while, for the other.
                assert_eq!(
                    line("ImportCredential=atomos.vault"),
                    way == Unlock::Hypervisor,
                    "{unit}"
                );
                assert_eq!(
                    line("ReadWritePaths=/run/systemd/ask-password"),
                    way == Unlock::Passphrase,
                    "{unit}"
                );
                assert_eq!(
                    line("TimeoutStartSec=1min"),
                    way == Unlock::Hypervisor,
                    "{unit}"
                );
                // Pulled in by what needs it, never started for nothing.
                assert!(!unit.contains("[Install]"), "{unit}");
            }
        }

        /// Every unit the build writes the keyring's program into, as each
        /// way of opening writes it: the keyring's and the early unit's
        /// (Q-399), each held to the keyring's ceiling.
        fn confined_units() -> Vec<(String, String)> {
            let mut out: Vec<(String, String)> = [
                (Unlock::Hypervisor, false),
                (Unlock::Passphrase, false),
                (Unlock::Hypervisor, true),
            ]
            .into_iter()
            .map(|(way, runtime)| {
                (
                    format!("the keyring, {} {runtime}", way.word()),
                    keyring_unit(way, runtime),
                )
            })
            .collect();
            for way in [Unlock::Hypervisor, Unlock::Passphrase] {
                out.push((
                    format!("the early unit, {}", way.word()),
                    early_unit(way, "data"),
                ));
            }
            out
        }

        #[test]
        fn the_early_unit_is_written_where_the_first_pool_is_encrypted_alone() {
            use atomos_modulekit::rootfs::Rootfs;
            let written = |encrypted: bool| {
                let config = atomos_config::recommended::alone(
                    "gw.atomos.yaml",
                    "gw",
                    &format!(
                        "{vault}pools:\n  \
                         - name: data\n    disks: 1\n    mirrored: false\n    \
                         encrypted: {encrypted}\n    datasets:\n      - name: srv\n        \
                         path: /srv\n",
                        // A vault nothing reads is refused.
                        vault = if encrypted {
                            "vault:\n  unlock: passphrase\n"
                        } else {
                            ""
                        },
                    ),
                )
                .expect("it reads");
                let mut rootfs = Rootfs::new();
                early_written(&config, Unlock::Passphrase, &mut rootfs).expect("written");
                rootfs
                    .read(EARLY_UNIT_FILE)
                    .map(|unit| String::from_utf8_lossy(unit).into_owned())
            };
            let unit = written(true).expect("the early unit");
            assert_eq!(unit, early_unit(Unlock::Passphrase, "data"));
            assert!(written(false).is_none());
            // And every unit the oracle scores is one of the ways written.
            let units = confined_units();
            assert_eq!(units.len(), 5);
            assert!(units.iter().any(|(_, written)| *written == unit));
        }

        /// The unit as `systemd-analyze security` scores it offline, in tenths.
        fn scored(unit: &str) -> u32 {
            let temporary = tempfile::Builder::new()
                .prefix("atomos-keyring-unit-")
                .tempdir()
                .expect("a directory of the test's own");
            let root = temporary.path();
            let units = root.join("etc/systemd/system");
            std::fs::create_dir_all(&units).expect("a tree");
            std::fs::write(units.join("atomos-keyring.service"), unit).expect("the unit");
            let program = root.join("usr/lib/atomos/atomos-keyring");
            std::fs::create_dir_all(program.parent().expect("a directory")).expect("a tree");
            std::fs::write(&program, b"").expect("the program");
            let out = std::process::Command::new("systemd-analyze")
                .args(["security", "--offline=true"])
                .arg(format!("--root={}", root.display()))
                .arg("atomos-keyring.service")
                .env("LANG", "C")
                .output()
                .expect("systemd-analyze is installed; the mechanism stage checks for it");
            let said = String::from_utf8_lossy(&out.stdout);
            let level = said
                .lines()
                .find_map(|line| line.split("atomos-keyring.service: ").nth(1))
                .and_then(|rest| rest.split_whitespace().next())
                .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
            let (whole, tenth) = level.split_once('.').expect("one decimal");
            whole.parse::<u32>().expect("a number") * 10 + tenth.parse::<u32>().expect("a number")
        }

        #[test]
        #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
        fn systemd_analyze_scores_the_keyring_under_its_ceiling() {
            // The same ceiling the booted machine is held to
            // (`hardening:confined/atomos-keyring.service`), asked of every way
            // the unit is written.
            use atomos_config::expectations::KEYRING_EXPOSURE;
            for (what, unit) in confined_units() {
                let score = scored(&unit);
                assert!(
                    score <= KEYRING_EXPOSURE,
                    "{what}: {score} over {KEYRING_EXPOSURE}"
                );
            }
        }

        #[test]
        fn where_the_machine_keeps_a_runtime_vault_the_keyring_is_told_where_and_waits_for_it() {
            let unit = keyring_unit(Unlock::Hypervisor, true);
            let line = |line: &str| unit.lines().any(|written| written == line);
            assert!(
                line(
                    "ExecStart=/usr/lib/atomos/atomos-keyring hypervisor /var/lib/atomos-keyring/vault"
                ),
                "{unit}"
            );
            // Wanted and waited for, never required: a pool that is not there
            // is said by the keyring, not a machine that stops.
            assert!(
                line("After=var-lib-atomos\\x2dkeyring-vault.mount"),
                "{unit}"
            );
            assert!(
                line("Wants=var-lib-atomos\\x2dkeyring-vault.mount"),
                "{unit}"
            );
            assert!(!unit.contains("Requires="), "{unit}");
            // The one place it writes, beside its own directory.
            assert!(
                line("ReadWritePaths=-/var/lib/atomos-keyring/vault"),
                "{unit}"
            );
            assert!(line("ProtectSystem=strict"), "{unit}");
        }

        #[test]
        fn the_runtime_vault_is_mounted_from_its_dataset_once_the_pool_is_imported() {
            use atomos_modulekit::rootfs::{Content, Rootfs};
            let mut rootfs = Rootfs::new();
            crate::build::vault::keep_on(&mut rootfs, "data", false).expect("written");
            let mount = String::from_utf8(
                rootfs
                    .read("/etc/systemd/system/var-lib-atomos\\x2dkeyring-vault.mount")
                    .expect("the mount")
                    .to_vec(),
            )
            .expect("text");
            for line in [
                "Requires=atomos-pool-import-data.service",
                "After=atomos-pool-import-data.service",
                "What=data/atomos-keyring",
                "Where=/var/lib/atomos-keyring/vault",
                "Type=zfs",
                "Options=nodev,nosuid,noexec",
                "TimeoutSec=10s",
                "WantedBy=local-fs.target",
            ] {
                assert!(
                    mount.lines().any(|written| written == line),
                    "{line} in:\n{mount}"
                );
            }
            // Never waiting for a key the vault derives: the keyring it is
            // for gives those -- and on a plain pool, for none.
            assert!(!mount.contains("pool-key"), "{mount}");
            assert!(!mount.contains("early"), "{mount}");
            // On an encrypted pool, for the early key (Q-399).
            let mut encrypted = Rootfs::new();
            crate::build::vault::keep_on(&mut encrypted, "data", true).expect("written");
            let mount = String::from_utf8(
                encrypted
                    .read("/etc/systemd/system/var-lib-atomos\\x2dkeyring-vault.mount")
                    .expect("the mount")
                    .to_vec(),
            )
            .expect("text");
            for line in [
                "Requires=atomos-pool-import-data.service atomos-early-key.service",
                "After=atomos-pool-import-data.service atomos-early-key.service",
            ] {
                assert!(
                    mount.lines().any(|written| written == line),
                    "{line} in:\n{mount}"
                );
            }
            assert!(matches!(
                rootfs
                    .entry(
                        "/etc/systemd/system/local-fs.target.wants/\
                         var-lib-atomos\\x2dkeyring-vault.mount"
                    )
                    .map(|entry| &entry.content),
                Some(Content::Symlink(_))
            ));
            assert_eq!(
                rootfs
                    .entry("/var/lib/atomos-keyring")
                    .map(|entry| entry.mode & 0o777),
                Some(0o700)
            );
        }
    }

    mod fitting {
        //! The vault fitted as each way of opening it asks, and a fitting
        //! that cannot be done refused, naming why.

        use atomos_modulekit::rootfs::{Owner, Rootfs};

        use crate::build::tests::program;
        use crate::build::vault::{SERIAL_ASKING, VAULT, fit_the_vault};
        use crate::build::{Error, deliver};

        /// A pool the vault opens, encrypted, which a machine's vault is for:
        /// what each virtual machine here has after its `vault` block.
        const POOL: &str = "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
                            encrypted: true\n    capacity: 8GiB\n    datasets:\n      - name: \
                            srv\n        path: /srv\n";

        /// The vault of the virtual machine `source`, and [`POOL`], fitted
        /// into `rootfs`.
        fn fitted(source: &str, rootfs: &mut Rootfs) -> Result<(), Error> {
            let config = atomos_config::recommended::on("", &format!("target: vm\n{source}{POOL}"))
                .expect("the machine assembles");
            fit_the_vault(
                &config,
                rootfs,
                deliver::Vaulted {
                    keyring: &program(),
                    dyndns: None,
                    node: None,
                    vault: "the vault",
                },
            )
        }

        #[test]
        fn a_machine_whose_vault_opens_by_itself_has_no_password_agent_of_its_own() {
            // The hypervisor hands the passphrase over: nobody is asked on
            // the serial line, so no agent asks there.
            let mut handed = Rootfs::new();
            fitted("vault:\n  unlock: hypervisor\n", &mut handed).expect("fitted");
            assert!(handed.read(VAULT).is_some());
            assert!(handed.entries().get(&SERIAL_ASKING[1..]).is_none());
            // Typed at the console: the serial line asks as well.
            let mut typed = Rootfs::new();
            fitted("vault:\n  unlock: passphrase\n", &mut typed).expect("fitted");
            assert!(typed.entries().get(&SERIAL_ASKING[1..]).is_some());
        }

        #[test]
        fn a_machine_with_no_vault_to_open_is_not_fitted_with_one() {
            // The caller's mistake: a vault handed for a machine whose
            // configuration opens none.
            let config = atomos_config::recommended::on("", "").expect("the machine assembles");
            let refused = fit_the_vault(
                &config,
                &mut Rootfs::new(),
                deliver::Vaulted {
                    keyring: &program(),
                    dyndns: None,
                    node: None,
                    vault: "the vault",
                },
            )
            .expect_err("refused");
            assert!(
                matches!(refused, Error::Vaulting(false)),
                "{}",
                atomos_journal::said(&refused)
            );
        }

        #[test]
        fn a_vault_the_tree_has_no_room_for_is_said_as_the_vault_s() {
            // A directory where the vault goes: the tree refuses the file,
            // and the build says it was the vault it could not put there.
            let mut rootfs = Rootfs::new();
            rootfs
                .directory(VAULT, 0o700, Owner::ROOT)
                .expect("a directory in the way");
            let refused =
                fitted("vault:\n  unlock: passphrase\n", &mut rootfs).expect_err("refused");
            assert!(
                matches!(refused, Error::Vault(_)),
                "{}",
                atomos_journal::said(&refused)
            );
        }
    }

    mod dyndns {
        //! `atomos-dyndns`, put into the image with the vault whose keyring gives
        //! it its secret -- and the build handed one when, and only when, the
        //! configuration keeps its domain.

        use atomos_config::schema::dyndns::PROGRAM;
        use atomos_modulekit::rootfs::Rootfs;

        use crate::build::tests::program;
        use crate::build::vault::fit_the_vault;
        use crate::build::{Error, deliver};

        /// The project of a machine that keeps its domain: the domain, and
        /// the uplink the record points at.
        const KEPT: &str = "domain: office.example.com\nnetworks:\n  - name: wan\n    \
         internet: exposed\n";

        const KEEPING: &str = "networks:\n  - network: wan\nvault:\n  unlock: passphrase\n\
         dyndns:\n  rfc2136: ns1.example.net\n  \
         key_name: office-update.example.net\n  key: vault:tsig\n";

        /// The machine `gw` whose file is `source`, in the project whose
        /// blocks are `blocks`.
        fn on(blocks: &str, source: &str) -> atomos_config::schema::Config {
            atomos_config::recommended::on(blocks, source).expect("the machine assembles")
        }

        fn fitted(source: &str, dyndns: Option<&[u8]>) -> Result<Rootfs, Error> {
            fitted_with(KEPT, source, (dyndns, None))
        }

        /// The vault of the machine `source` of the project `blocks` fitted,
        /// with `atomos-dyndns` and `atomos-node` where they are handed.
        pub(super) fn fitted_with(
            blocks: &str,
            source: &str,
            (dyndns, node): (Option<&[u8]>, Option<&[u8]>),
        ) -> Result<Rootfs, Error> {
            let config = on(blocks, source);
            let mut rootfs = Rootfs::new();
            fit_the_vault(
                &config,
                &mut rootfs,
                deliver::Vaulted {
                    keyring: &program(),
                    dyndns,
                    node,
                    vault: "the vault",
                },
            )
            .map(|()| rootfs)
        }

        #[test]
        fn the_program_is_where_its_unit_runs_it_and_runs() {
            let rootfs = fitted(KEEPING, Some(&program())).expect("fitted");
            assert_eq!(rootfs.read(PROGRAM), Some(&program()[..]));
            assert_eq!(
                rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
                Some(0o755)
            );
        }

        #[test]
        fn a_build_handed_the_wrong_programs_is_refused() {
            assert!(matches!(fitted(KEEPING, None), Err(Error::Dyndns(true))));
            // A vault that opens for a PPPoE password, and no domain kept.
            let keeping_nothing = "networks:\n  - network: wan\n    pppoe:\n      \
             username: atomos\n      password: vault:isp\nvault:\n  unlock: passphrase\n";
            assert!(matches!(
                fitted(keeping_nothing, Some(&program())),
                Err(Error::Dyndns(false))
            ));
            assert!(fitted(keeping_nothing, None).is_ok());
        }
    }

    mod node {
        //! `atomos-node`, put into the image with the vault whose keyring
        //! gives it the machine's certificate -- and the build handed one
        //! when, and only when, the machine ships its journal.

        use atomos_config::schema::telemetry::PROGRAM;

        use super::dyndns::fitted_with;
        use crate::build::Error;
        use crate::build::tests::program;

        /// A project that names a receiver.
        const RECEIVED: &str = "domain: office.example.com\ntelemetry:\n  to: \
                                https://telemetry.office.example.com:4318\nnetworks:\n  - \
                                name: wan\n    internet: outbound\n";

        /// Its machine, whose vault opens at boot.
        const SHIPPING: &str = "networks:\n  - network: wan\nvault:\n  unlock: passphrase\n";

        #[test]
        fn the_program_is_where_its_unit_runs_it_and_runs() {
            let rootfs = fitted_with(RECEIVED, SHIPPING, (None, Some(&program()))).expect("fitted");
            assert_eq!(rootfs.read(PROGRAM), Some(&program()[..]));
            assert_eq!(
                rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
                Some(0o755)
            );
        }

        #[test]
        fn a_build_handed_the_wrong_node_program_is_refused() {
            let missing = fitted_with(RECEIVED, SHIPPING, (None, None)).expect_err("none");
            assert!(matches!(missing, Error::Node(true)), "{missing:?}");
            assert_eq!(
                missing.to_string(),
                "the configuration ships its journal, and the build was handed no atomos-node \
                 for it"
            );
            // A vault that opens for a PPPoE password, and no receiver named.
            let shipping_nothing = "networks:\n  - network: wan\n    pppoe:\n      \
             username: atomos\n      password: vault:isp\nvault:\n  unlock: passphrase\n";
            let blocks = "domain: office.example.com\nnetworks:\n  - name: wan\n    internet: \
                          outbound\n";
            let handed = fitted_with(blocks, shipping_nothing, (None, Some(&program())))
                .expect_err("not shipping");
            assert!(matches!(handed, Error::Node(false)), "{handed:?}");
            assert_eq!(
                handed.to_string(),
                "the configuration ships no journal, and the build was handed an atomos-node \
                 for it"
            );
            assert!(fitted_with(blocks, shipping_nothing, (None, None)).is_ok());
            // One the image cannot run is refused before the machine starts.
            assert!(matches!(
                fitted_with(RECEIVED, SHIPPING, (None, Some(b"no program"))),
                Err(Error::Deliver(_))
            ));
        }
    }
}
