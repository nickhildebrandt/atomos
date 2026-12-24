// SPDX-License-Identifier: Apache-2.0

//! `keyring` -- what `atomos-keyring`, the open vault on a running machine
//! ([decision 0031](../../../docs/decisions/0031-the-vault-opened-at-boot.md)),
//! needs of the image: the libraries it is linked against, from Debian
//! ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)).
//!
//! The program and its vault are not written here: the build puts them into
//! the image with the vault the configuration names, and refuses an image
//! that lacks a library the program asks for. What this module does is make
//! sure the image has it by asking for its package -- rather than counting
//! on a package somebody else asked for to bring it along (§6a: nothing in
//! the shadow) -- and write the units that run it, for a vault that opens
//! at boot (Q-115):
//!
//! - **the keyring's**, which opens the vault the way the configuration
//!   says and holds it, root's ([`Root::Vault`]): no capability, local
//!   sockets alone, the file system read-only but for the one directory a
//!   question for the passphrase goes in and the runtime vault, nothing of
//!   its memory swapped or dumped; a vault that does not open stops the
//!   machine, the reason on its console (decision 0031);
//! - **the early key's**, where the first pool is encrypted (Q-399): the
//!   key the pool keeps sealed, opened the same way before the local
//!   filesystems are mounted, confined as the keyring is, with the one
//!   device `zfs get` reads the sealed key through ([`Root::EarlyKey`]);
//! - **systemd's password agent on the serial line**, beside the console's,
//!   where the vault opens with a passphrase ([`Root::PasswordAgent`]).
//!
//! Where the TPM opens the vault (decision 0258 as amended 2026-12-23), the
//! keyring and the early key each open the passphrase from its seal on the
//! ESP themselves, through the TPM, and never ask for it (Q-484): each in
//! its own unit, given the TPM in its role ([`TpmRole::VaultOpener`]),
//! before `sysinit.target` -- the one moment the image's signed PCR policy
//! opens it (decision 0065) -- with decision 0065's barrier. No unit seals:
//! the seal is atomos Setup's, made once at installation, and no secret is
//! handed from one unit to another.
//!
//! Each written through the unit module, under the baseline every unit of
//! atomos's carries (§12).

use atomos_config::schema::storage::{EARLY_KEY_PROPERTY, EARLY_KEY_UNIT, import_unit};
use atomos_config::schema::vault::{
    EARLY_SEALED, EARLY_UNIT, KEYRING_UNIT, PROGRAM, RUNTIME_MOUNT, Unlock,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{
    self, Device, Failing, Kind, Network, PASSWORD_QUESTIONS, PCR_POLICY, Patience, Restart, Root,
    Service, Shown, SystemCalls, TpmRole, User,
};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("keyring");

/// Debian's packages of the libraries the program is linked against, beside
/// the C library every image has: OpenSSL, which the vault derives, opens and
/// seals with (decision 0040); and the TPM Software Stack -- ESAPI, its
/// marshalling, the response codes, its loader of TCTIs and the device's
/// TCTI it loads ([`systemd::TPM_STACK`]) -- which it opens the vault's seal
/// through (decision 0074 as amended 2026-12-23): one program, built once,
/// for every way a vault opens. NetworkManager is answered through
/// atomos's own D-Bus client, which links nothing (decision 0150).
pub const LINKS: [&str; 6] = [
    "libssl3t64",
    systemd::TPM_STACK[0],
    systemd::TPM_STACK[1],
    systemd::TPM_STACK[2],
    systemd::TPM_STACK[3],
    "libtss2-tctildr0t64",
];

/// The module.
#[derive(Debug)]
pub struct Keyring;

impl Module for Keyring {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[apt::ID, systemd::ID]
    }

    /// `atomos-keyring`, everyone's to run.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::KEYRING,
            mode: 0o755,
        }]
    }

    /// For a vault, which opens at boot: the condition its units are
    /// written on.
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        config.vault.is_some()
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The keyring comes with the vault, and with nothing else.
        let Some(vault) = &config.vault else {
            return Ok(Vec::new());
        };
        let way = vault.value.unlock.value;
        let mut libraries = apt::installing(
            Step::new(
                ID,
                "Install the libraries atomos-keyring links",
                crate::limits::INSTALLS,
            ),
            LINKS.iter().copied(),
        )
        .declared("vault", at(vault));
        // Where the TPM opens it, decision 0065's barrier, one file of one
        // writer: laid by the SSH step where the host key is sealed too.
        if way == Unlock::Tpm && !config.seals_its_host_key() {
            libraries = libraries.with(BARRIER_INPUT, "laid here");
        }
        let mut steps = vec![libraries];
        // Its units, for the way the vault opens at boot.
        let runtime = config.runtime_vault_pool().is_some();
        let early = config.early_key_pool().map(|pool| pool.name.value.as_str());
        let mut units = Step::new(
            ID,
            "Write the units that run atomos-keyring",
            crate::limits::WRITES,
        )
        .declared("vault", at(vault))
        .with(UNLOCK, way.word())
        .with(RUNTIME, if runtime { KEPT } else { NOT_KEPT });
        if let Some(pool) = early {
            units = units.with(EARLY_POOL, pool);
        }
        for service in services(way, runtime, early) {
            for place in systemd::written_by(&service) {
                units = units.writes(place);
            }
        }
        steps.push(units);
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(way) = step.inputs.get(UNLOCK) else {
            apt::install(build, &Request::declared(step)?)?;
            if step.inputs.contains_key(BARRIER_INPUT) {
                systemd::hold_the_pcr_barrier(build.image, step)?;
            }
            return Ok(());
        };
        let way = match way.as_str() {
            "passphrase" => Unlock::Passphrase,
            "hypervisor" => Unlock::Hypervisor,
            "tpm" => Unlock::Tpm,
            other => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a vault opened at boot by {other:?}, which the planner does not produce"
                    ),
                });
            }
        };
        let runtime = step.inputs.get(RUNTIME).map(String::as_str) == Some(KEPT);
        let early = step.inputs.get(EARLY_POOL).map(String::as_str);
        for service in services(way, runtime, early) {
            systemd::install(build.image, &service)?;
        }
        Ok(())
    }
}

/// The input the way the vault opens is under: [`Unlock::word`].
const UNLOCK: &str = "unlock";

/// The input whether the machine keeps a runtime vault is under (Q-128):
/// [`KEPT`] or [`NOT_KEPT`].
const RUNTIME: &str = "runtime vault";

/// A runtime vault kept, on the first pool.
const KEPT: &str = "kept";

/// No runtime vault.
const NOT_KEPT: &str = "none";

/// The input the pool whose early key the early unit opens is under
/// (Q-399), where the first pool is encrypted.
const EARLY_POOL: &str = "early key of";

/// The credential a hypervisor hands the passphrase over as (Q-120),
/// which systemd imports from it at boot (SMBIOS type 11) and hands the
/// keyring alone.
const IMPORTED: &str = "atomos.vault";

/// The serial line's password agent, systemd's own, beside the console's.
const SERIAL_AGENT: &str = "atomos-ask-password-serial";

/// The units that run the keyring for a vault that opens `way`: the
/// keyring's, keeping the runtime vault where `runtime`; the early key's,
/// where the first pool -- `early` -- is encrypted; and the serial line's
/// password agent, where a person types the passphrase.
fn services(way: Unlock, runtime: bool, early: Option<&str>) -> Vec<Service> {
    let mut services = vec![keyring(way, runtime)];
    services.extend(early.map(|pool| early_key(way, pool)));
    if way == Unlock::Passphrase {
        services.push(serial_agent());
    }
    services
}

/// What the keyring's and the early key's units share: root's
/// ([`Root::Vault`] or [`Root::EarlyKey`]), ready once the vault or the key
/// is open (`sd_notify`), never started again -- one that does not open stops
/// the machine, the reason on its console (decision 0031): no other way,
/// and no retry. The halt is interim: Q-499 replaces it by the verified
/// image running without secrets, built as roadmap M7.34 -- the passphrase
/// imported from the hypervisor or asked of a
/// person, local sockets alone and no capability, none of the calls that
/// need one or change what the kernel grants it, a runtime directory its
/// own, and nothing of its memory swapped or dumped. Of `/run` one of its
/// own, as every case of root's that may open a local socket sees
/// ([`Root::local_sockets`]): the password agents' directory shown to
/// write where a person is asked, and the image's signed PCR policy to
/// read where the TPM opens the vault, which each opens the vault's seal
/// by itself (decision 0258 as amended 2026-12-23).
fn holding_a_key(mut service: Service, case: Root, way: Unlock) -> Service {
    service.kind = Kind::Notify;
    service.user = User::Root(case);
    service.restart = Restart::Never;
    service.failing = Failing::Halts;
    service.network = Network::Unix;
    service.refused_calls = vec![SystemCalls::Privileged, SystemCalls::Resources];
    service.directories.private_runtime = true;
    service.limits.unswapped = true;
    match way {
        Unlock::Hypervisor => {
            service.imported_credentials = vec![IMPORTED.to_owned()];
            // Until it is ready, as with a person: the early unit sets a span
            // of its own over this.
            service.start_patience = Some(Patience::ItsReadiness);
        }
        Unlock::Tpm => {
            // Opened from its seal by this unit itself, in the moment before
            // `sysinit.target` -- after every unit of systemd's that
            // measures into a PCR before then -- and never a question
            // (Q-484, decision 0258 as amended 2026-12-23): the image's
            // signed PCR policy shown to read of its `/run`.
            // Without default dependencies -- the unit module says what they
            // would of a shutdown, as of every early unit. And a TPM that
            // does not answer holds `sysinit.target` up a minute at most,
            // then stops the machine, said: the derivation has a minute, as
            // the early key's has.
            service = TpmRole::VaultOpener.granted(service);
            service.early = true;
            service.after.extend(
                std::iter::once("tpm2.target")
                    .chain(systemd::EARLY_TPM_UNITS)
                    .map(str::to_owned),
            );
            service.before.push("sysinit.target".to_owned());
            service.start_patience = Some(Patience::Span("1min"));
            service.own_run = Some(PCR_POLICY.into_iter().map(Shown::read).collect());
        }
        Unlock::Passphrase => {
            // A person at the console may be a while.
            service.start_patience = Some(Patience::APerson);
            service.own_run = Some(vec![Shown {
                needed: true,
                ..Shown::written(PASSWORD_QUESTIONS)
            }]);
        }
    }
    service
}

/// The keyring's unit, opening the vault `way` -- and the runtime vault,
/// where the machine keeps one: its mount waited for and wanted, not
/// required -- a pool that is not there leaves the keyring its directory,
/// which it reads as no pool and says so, rather than a machine that stops.
/// Before the network is set up, which may ask it for a secret: what asks
/// it orders itself after it. After the system bus, NetworkManager's way to
/// ask, so that it stops before the bus does (systemd.unit(5): stopping is
/// ordered in reverse) and its secret agent never outlives the bus -- but
/// for the TPM's way, which opens the vault before `sysinit.target`, before
/// the bus can start.
fn keyring(way: Unlock, runtime: bool) -> Service {
    let name = KEYRING_UNIT.trim_end_matches(".service");
    let mut start = vec![PROGRAM, way.word()];
    if runtime {
        start.push(RUNTIME_MOUNT);
    }
    let mut service = holding_a_key(
        Service::new(name, "Open this machine's vault and hold it")
            .running(&start)
            .wanted_by("multi-user.target"),
        Root::Vault,
        way,
    );
    service.directories.runtime = vec![name.to_owned()];
    // A `/dev` of its own where it is granted no device: the TPM's way
    // grants it the TPM.
    service.private_devices = service.devices.is_empty();
    service.before.push("network-pre.target".to_owned());
    // After the system bus but where the TPM opens the vault: that is
    // before `sysinit.target`, which the bus comes after, and an order after
    // the bus as well would be a cycle, which systemd breaks by dropping a
    // job.
    if way != Unlock::Tpm {
        service.after.push(crate::bus::UNIT.to_owned());
    }
    if way == Unlock::Passphrase {
        // What the person typed for the early key, where there is one, given
        // on the early unit's socket in its runtime directory (Q-399): a
        // machine without one asks the person.
        service
            .own_run
            .get_or_insert_with(Vec::new)
            .push(Shown::read(atomos_config::schema::vault::EARLY_DIRECTORY));
    }
    if runtime {
        let mount = format!(
            "{}.mount",
            atomos_config::schema::mounts::escaped_path(RUNTIME_MOUNT)
        );
        service.after.push(mount.clone());
        service.wants = vec![mount];
        // Made by another unit, which may not have mounted it.
        service.writable.push(format!("-{RUNTIME_MOUNT}"));
    }
    service
}

/// The early unit (Q-399): `atomos-keyring early`, opening the early key the
/// pool `pool` keeps sealed the way the vault opens -- `way` -- before the
/// local filesystems are mounted, and giving it to the unit that loads it.
/// The sealed key read by `zfs get` through `/dev/zfs`, the one device it
/// is granted, before the program starts, into its runtime directory. A
/// passphrase the hypervisor handed over, or the TPM opened, needs no
/// person: the derivation has a minute.
fn early_key(way: Unlock, pool: &str) -> Service {
    let name = EARLY_UNIT.trim_end_matches(".service");
    let mut service = holding_a_key(
        Service::new(
            name,
            "Open this machine's early key, which its vault needs first (Q-399)",
        )
        .running(&[PROGRAM, "early", way.word(), EARLY_SEALED]),
        Root::EarlyKey,
        way,
    );
    // The early key as the pool keeps it, sealed: never the key itself.
    service.start_before = vec![vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        format!("/usr/sbin/zfs get -H -o value {EARLY_KEY_PROPERTY} {pool} > {EARLY_SEALED}"),
    ]];
    if way != Unlock::Passphrase {
        service.start_patience = Some(Patience::Span("1min"));
    }
    service.directories.runtime = vec![
        atomos_config::schema::vault::EARLY_DIRECTORY
            .trim_start_matches("/run/")
            .to_owned(),
    ];
    service.devices.push(Device::Zfs);
    service.early = true;
    let imported = import_unit(pool);
    service.requires = vec![imported.clone()];
    service.after.push(imported);
    service.before.push(EARLY_KEY_UNIT.to_owned());
    service
}

/// The serial line's password agent, systemd's own, beside the console's
/// (Q-115): started with the keyring, where the first serial line is there
/// and the kernel's console is not it -- a virtual machine's, a test's,
/// where the console's agent already asks there, and two on one line would
/// ask twice. Root's ([`Root::PasswordAgent`]), with the line its one
/// device and local sockets alone; of `/run` one of its own, in which it
/// sees the password agents' directory alone: the questions there, and the
/// sockets the keyring and the early key are answered on beside them.
fn serial_agent() -> Service {
    let mut service = Service::new(
        SERIAL_AGENT,
        "Ask for passwords on the serial line as well as the console",
    )
    .running(&[
        "/usr/bin/systemd-tty-ask-password-agent",
        "--watch",
        "--console=/dev/ttyS0",
    ])
    .wanted_by(KEYRING_UNIT);
    service.user = User::Root(Root::PasswordAgent);
    service.restart = Restart::Never;
    service.network = Network::Unix;
    service.devices = vec![Device::SerialLine];
    service.own_run = Some(vec![Shown {
        needed: true,
        ..Shown::read(PASSWORD_QUESTIONS)
    }]);
    service.conditions = vec![
        (
            "ConditionKernelCommandLine".to_owned(),
            "!console=ttyS0".to_owned(),
        ),
        ("ConditionPathExists".to_owned(), "/dev/ttyS0".to_owned()),
    ];
    service
}

/// The input that says the libraries' step lays decision 0065's barrier:
/// where the TPM opens the vault and the SSH step, which seals the host key
/// too, does not lay it.
const BARRIER_INPUT: &str = "barrier";

#[cfg(test)]
mod tests {
    //! The units that run the keyring, as each way of opening the vault writes
    //! them: rendered through the unit module into an image, and read back as
    //! systemd reads them -- line by line, each line one directive.

    use std::collections::BTreeSet;

    use atomos_config::accounts::MACHINE_PIDS;
    use atomos_config::schema::Config;
    use atomos_config::schema::vault::Unlock;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::effects::{Place, Places};
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::rootfs::{Content, Rootfs};
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    use atomos_modulekit::written::Written;

    use super::{
        EARLY_POOL, KEPT, Keyring, NOT_KEPT, RUNTIME, UNLOCK, early_key, holding_a_key, keyring,
        services,
    };
    use crate::systemd::{Root, Service, Shown};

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

    /// Requirement: decision 0327 -- what a holder of a key is shown of
    /// `/run` is its case's, chosen once: the keyring and the early key
    /// keep every path their holding shows, and add to it alone. Technique:
    /// equivalence partitioning over the ways a vault opens, the runtime
    /// vault kept or not, and the two holders. Oracle: `holding_a_key`'s
    /// own list, as each case's unit must see it.
    #[test]
    fn each_holder_of_a_key_keeps_what_its_holding_shows_of_run() {
        let shown = |service: &Service| service.own_run.clone().unwrap_or_default();
        for way in AT_BOOT {
            for (holder, case) in [
                (keyring(way, false), Root::Vault),
                (keyring(way, true), Root::Vault),
                (early_key(way, "data"), Root::EarlyKey),
            ] {
                let held = shown(&holding_a_key(Service::new("x", "x"), case, way));
                let own = shown(&holder);
                assert!(
                    own.starts_with(&held),
                    "{}, {way:?}: {own:?} drops or changes {held:?}",
                    holder.name
                );
            }
        }
        // Where the TPM opens the vault, each opens the seal itself by the
        // image's signed PCR policy, which both read and neither writes
        // (decision 0258 as amended 2026-12-23).
        let tpm = |case| shown(&holding_a_key(Service::new("x", "x"), case, Unlock::Tpm));
        let policy = crate::systemd::PCR_POLICY.map(Shown::read);
        assert_eq!(tpm(Root::Vault), policy);
        assert_eq!(tpm(Root::EarlyKey), policy);
    }

    /// The units `services(way, runtime, early)` names, installed into an
    /// empty image.
    fn installed(way: Unlock, runtime: bool, early: Option<&str>) -> Rootfs {
        let mut image = Rootfs::new();
        for service in services(way, runtime, early) {
            crate::systemd::install(&mut image, &service).unwrap_or_else(|error| {
                panic!(
                    "the {} unit is written: {}",
                    service.name,
                    atomos_error::said(&error)
                )
            });
        }
        image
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
        /// No pool: no runtime vault, no early key.
        None,
        /// One that is not encrypted: a runtime vault, no early key.
        Plain,
        /// One that is: a runtime vault, and the early key it keeps sealed.
        Encrypted,
    }

    /// Requirement: Q-115 and decision 0031 -- the keyring opens the vault
    /// the one way the configuration names, ready once it is open, and a
    /// vault that does not open stops the machine with no fallback and no
    /// retry; Q-120 -- a hypervisor's passphrase is imported as a credential;
    /// and it stops before the system bus its secret agent talks over (the
    /// owner, 2026-12-23 07:20: no retry loop on the bus). Technique:
    /// equivalence partitioning over the ways a vault opens at boot, each
    /// unit rendered through the unit module and read line by line. Oracle:
    /// systemd.service(5), systemd.exec(5) and systemd.unit(5) -- the
    /// directives that say each requirement, and stopping ordered in
    /// reverse of starting -- and decision 0031.
    #[test]
    fn the_keyring_opens_the_vault_the_one_way_its_unit_names() {
        for way in AT_BOOT {
            let image = installed(way, false, None);
            let unit = unit(&image, "atomos-keyring.service");
            for wanted in [
                format!("ExecStart=/usr/lib/atomos/atomos-keyring {}", way.word()),
                // Ready when the vault is open, and a vault that does not open
                // stops the machine, the reason on its console.
                "Type=notify".to_owned(),
                "Restart=no".to_owned(),
                "FailureAction=halt".to_owned(),
                "StandardError=journal+console".to_owned(),
                "WantedBy=multi-user.target".to_owned(),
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
                "SystemCallFilter=@system-service".to_owned(),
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
            // Before the network is set up; what asks it for a secret orders
            // itself after it -- NetworkManager is not named.
            // The TPM's opens the seal itself in the one moment the image's
            // signed policy opens it, before sysinit.target, after every unit
            // of systemd's that measures into a PCR before then, without
            // systemd's default dependencies, which would order it after
            // (decision 0258 as amended 2026-12-23).
            let (before, after) = match way {
                Unlock::Tpm => (
                    "Before=sysinit.target network-pre.target shutdown.target",
                    vec![
                        "After=tpm2.target systemd-tpm2-setup-early.service \
                         systemd-tpm2-setup.service systemd-pcrmachine.service \
                         systemd-pcrfs-root.service",
                    ],
                ),
                Unlock::Hypervisor | Unlock::Passphrase => {
                    ("Before=network-pre.target", vec!["After=dbus.service"])
                }
            };
            assert_eq!(set(&unit, "Before"), [before], "{unit}");
            assert_eq!(set(&unit, "After"), after, "{unit}");
            assert_eq!(
                holds(&unit, "DefaultDependencies=no"),
                way == Unlock::Tpm,
                "{unit}"
            );
            // The TPM, in its role, for the one way; a `/dev` of its own,
            // with no device, for the others.
            let devices: Vec<&str> = match way {
                Unlock::Tpm => vec!["DeviceAllow=/dev/tpmrm0 rw"],
                Unlock::Hypervisor | Unlock::Passphrase => Vec::new(),
            };
            assert_eq!(set(&unit, "DeviceAllow"), devices, "{unit}");
            assert_eq!(
                holds(&unit, "PrivateDevices=yes"),
                way != Unlock::Tpm,
                "{unit}"
            );
            assert_eq!(
                holds(&unit, "SupplementaryGroups=tss"),
                way == Unlock::Tpm,
                "{unit}"
            );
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
            // The TPM's: nothing handed to it by another unit, nothing of
            // `/run` it writes, the image's signed PCR policy shown to read,
            // which it opens the seal by itself -- never a question (decision
            // 0258 as amended 2026-12-23, Q-484).
            assert!(!holds(&unit, "BindPaths=-/run/atomos-vault"), "{unit}");
            for policy in [
                "BindReadOnlyPaths=-/run/systemd/tpm2-pcr-public-key.pem",
                "BindReadOnlyPaths=-/run/systemd/tpm2-pcr-signature.json",
            ] {
                assert_eq!(holds(&unit, policy), way == Unlock::Tpm, "{unit}");
            }
            // No runtime vault, no mount named.
            assert!(!unit.contains("atomos\\x2dkeyring"), "{unit}");
            assert!(set(&unit, "Requires").is_empty(), "{unit}");
        }
    }

    /// Requirement: Q-128 -- where the machine keeps a runtime vault the
    /// keyring is told where it is and waits for its mount, which it wants
    /// and never requires: a pool that is not there is said by the keyring,
    /// not a machine that stops. Technique: equivalence partitioning over
    /// the ways a vault opens, with the runtime vault kept. Oracle:
    /// systemd.unit(5) -- `Wants=` and `After=` start and order without
    /// failing with the unit, `Requires=` would -- and systemd.exec(5),
    /// whose `-` prefix makes a path that is not there no failure.
    #[test]
    fn where_the_machine_keeps_a_runtime_vault_the_keyring_is_told_where_and_waits_for_it() {
        for way in AT_BOOT {
            let image = installed(way, true, None);
            let unit = unit(&image, "atomos-keyring.service");
            for wanted in [
                format!(
                    "ExecStart=/usr/lib/atomos/atomos-keyring {} /var/lib/atomos-keyring/vault",
                    way.word()
                ),
                "Wants=var-lib-atomos\\x2dkeyring-vault.mount".to_owned(),
                "ProtectSystem=strict".to_owned(),
            ] {
                assert!(holds(&unit, &wanted), "{wanted:?} in:\n{unit}");
            }
            assert!(set(&unit, "Requires").is_empty(), "{unit}");
            // After the bus and the mount -- and, for the TPM, after every
            // unit of systemd's that measures into a PCR before
            // sysinit.target and after nothing of the bus's, which comes
            // after sysinit.target: one directive, every unit.
            let after = match way {
                Unlock::Tpm => {
                    "After=tpm2.target systemd-tpm2-setup-early.service \
                     systemd-tpm2-setup.service systemd-pcrmachine.service \
                     systemd-pcrfs-root.service var-lib-atomos\\x2dkeyring-vault.mount"
                }
                Unlock::Hypervisor | Unlock::Passphrase => {
                    "After=dbus.service var-lib-atomos\\x2dkeyring-vault.mount"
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
            // What the person typed for the early key, given where there is
            // one, for a passphrase alone (Q-399).
            assert_eq!(
                holds(&unit, "BindReadOnlyPaths=-/run/atomos-early"),
                way == Unlock::Passphrase,
                "{unit}"
            );
        }
    }

    /// Requirement: Q-399 -- the early key opens the way the vault does,
    /// once its pool is imported, before the local filesystems and before
    /// the unit that loads the key it gives, confined as the keyring is with
    /// the one device the sealed key is read through. Technique: equivalence
    /// partitioning over the ways a vault opens at boot. Oracle:
    /// systemd.unit(5) (`DefaultDependencies=no`, ordering),
    /// systemd.service(5) (`ExecStartPre=` word quoting, `TimeoutStartSec=`)
    /// and systemd.exec(5) (`DeviceAllow=`, `RuntimeDirectoryMode=`).
    #[test]
    fn the_early_key_opens_the_way_the_vault_does_before_the_local_filesystems() {
        for way in AT_BOOT {
            let image = installed(way, true, Some("data"));
            let unit = unit(&image, atomos_config::schema::vault::EARLY_UNIT);
            for wanted in [
                // Before the local filesystems, once the pool is imported, and
                // before the unit that loads the key it gives; ended by a
                // shutdown, as every early unit is.
                "DefaultDependencies=no".to_owned(),
                "Requires=atomos-pool-import-data.service".to_owned(),
                // Ready once the key is open, and a key that does not open
                // stops the machine, the reason on its console.
                "Type=notify".to_owned(),
                "Restart=no".to_owned(),
                "FailureAction=halt".to_owned(),
                "StandardError=journal+console".to_owned(),
                "RuntimeDirectory=atomos-early".to_owned(),
                "RuntimeDirectoryMode=0700".to_owned(),
                // The sealed key read from the pool -- one word to the shell,
                // quoted for systemd -- and opened.
                "ExecStartPre=/bin/sh -c \"/usr/sbin/zfs get -H -o value atomos:early-key data \
                 > /run/atomos-early/sealed\""
                    .to_owned(),
                format!(
                    "ExecStart=/usr/lib/atomos/atomos-keyring early {} /run/atomos-early/sealed",
                    way.word()
                ),
                // Root, and nothing a root process could otherwise do but
                // reach the one device the pool is read through.
                "User=root".to_owned(),
                "CapabilityBoundingSet=".to_owned(),
                "NoNewPrivileges=yes".to_owned(),
                "ProtectSystem=strict".to_owned(),
                "DevicePolicy=closed".to_owned(),
                "DeviceAllow=/dev/zfs rw".to_owned(),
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
            // The one device the sealed key is read through -- and, for the
            // TPM, the TPM, in its role, which opens the seal itself.
            let devices: Vec<&str> = match way {
                Unlock::Tpm => vec!["DeviceAllow=/dev/tpmrm0 rw", "DeviceAllow=/dev/zfs rw"],
                Unlock::Hypervisor | Unlock::Passphrase => vec!["DeviceAllow=/dev/zfs rw"],
            };
            let mut allowed = set(&unit, "DeviceAllow");
            allowed.sort();
            assert_eq!(allowed, devices, "{unit}");
            assert!(!holds(&unit, "PrivateDevices=yes"), "{unit}");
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
            // No person for the hypervisor's or the TPM's: the derivation has
            // a minute.
            let patience = match way {
                Unlock::Hypervisor | Unlock::Tpm => "TimeoutStartSec=1min",
                Unlock::Passphrase => "TimeoutStartSec=infinity",
            };
            assert_eq!(set(&unit, "TimeoutStartSec"), [patience], "{unit}");
            // Once the pool is imported, before the unit that loads the key
            // -- and, for the TPM, after every unit of systemd's that
            // measures into a PCR before sysinit.target, and before it: the
            // moment it opens the seal itself in (decision 0258 as amended
            // 2026-12-23).
            let (after, before) = match way {
                Unlock::Tpm => (
                    "After=tpm2.target systemd-tpm2-setup-early.service \
                     systemd-tpm2-setup.service systemd-pcrmachine.service \
                     systemd-pcrfs-root.service atomos-pool-import-data.service",
                    "Before=sysinit.target atomos-early-key.service shutdown.target",
                ),
                Unlock::Hypervisor | Unlock::Passphrase => (
                    "After=atomos-pool-import-data.service",
                    "Before=atomos-early-key.service shutdown.target",
                ),
            };
            assert_eq!(set(&unit, "After"), [after], "{unit}");
            assert_eq!(set(&unit, "Before"), [before], "{unit}");
            // Ended by a shutdown, as every early unit is.
            assert!(holds(&unit, "Conflicts=shutdown.target"), "{unit}");
            // Pulled in by what needs it, never started for nothing.
            assert!(!unit.contains("[Install]"), "{unit}");
        }
    }

    /// Requirement: Q-115 -- where the vault opens with a passphrase, the
    /// serial line asks for it as the console does, where there is a serial
    /// line and it is not the kernel's console already. Technique:
    /// equivalence partitioning over the ways a vault opens at boot -- the
    /// agent for the one, none for the other. Oracle: systemd.unit(5)
    /// (`ConditionKernelCommandLine=`, `ConditionPathExists=`, the
    /// `.wants/` link `[Install]` makes) and systemd.exec(5) (`DeviceAllow=`).
    #[test]
    fn a_passphrase_is_asked_on_the_serial_line_where_the_console_is_not_it() {
        let agent = "atomos-ask-password-serial.service";
        let link = format!("{UNITS}/atomos-keyring.service.wants/{agent}");
        let image = installed(Unlock::Passphrase, false, None);
        let unit = unit(&image, agent);
        for wanted in [
            "ExecStart=/usr/bin/systemd-tty-ask-password-agent --watch --console=/dev/ttyS0",
            "ConditionKernelCommandLine=!console=ttyS0",
            "ConditionPathExists=/dev/ttyS0",
            "Restart=no",
            "User=root",
            "CapabilityBoundingSet=",
            "DevicePolicy=closed",
            "DeviceAllow=/dev/ttyS0 rw",
            "PrivateNetwork=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "WantedBy=atomos-keyring.service",
        ] {
            assert!(holds(&unit, wanted), "{wanted:?} in:\n{unit}");
        }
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
                "TemporaryFileSystem=/run",
                "TemporaryFileSystem=/dev/shm:mode=1777"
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
        assert_eq!(
            image.entry(&link).map(|entry| &entry.content),
            Some(&Content::Symlink(format!("../{agent}")))
        );
        // A hypervisor hands the passphrase over: nobody is asked.
        let handed = installed(Unlock::Hypervisor, false, None);
        assert!(!handed.exists(&format!("{UNITS}/{agent}")));
        assert!(!handed.exists(&link));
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

    /// Requirement: Q-399 and Q-128 -- the early unit is written only where
    /// the first pool is encrypted, and the runtime vault is kept wherever
    /// there is a pool, for every way the vault opens (decision 0258).
    /// Technique: equivalence partitioning over the way the vault opens and
    /// the pool (none, plain, encrypted), and decision table over the inputs
    /// the step carries. Oracle: Q-399 and Q-128 as decided -- the step's
    /// inputs, and the early unit present exactly where the pool is
    /// encrypted.
    #[test]
    fn the_early_unit_is_written_where_the_first_pool_is_encrypted_alone() {
        for way in AT_BOOT {
            for pool in [Pool::None, Pool::Plain, Pool::Encrypted] {
                let step = units_step(&configured(way, pool))
                    .unwrap_or_else(|| panic!("{way:?} on {pool:?} writes the keyring's units"));
                let input = |key: &str| step.inputs.get(key).map(String::as_str);
                assert_eq!(input(UNLOCK), Some(way.word()));
                assert_eq!(
                    input(RUNTIME),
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
                    pool == Pool::Encrypted,
                    "{way:?} on {pool:?}"
                );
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

    /// The unit `file`, as `systemd-analyze security` scores it offline, in
    /// tenths: under a root of its own, beside a stand-in for each program
    /// it runs.
    fn scored(file: &str, unit: &str) -> u32 {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-keyring-unit-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let units = root.join("etc/systemd/system");
        std::fs::create_dir_all(&units).expect("a tree");
        std::fs::write(units.join(file), unit).expect("the unit");
        for line in unit.lines().filter(|line| line.starts_with("Exec")) {
            let program = line
                .split_once('=')
                .and_then(|(_, command)| command.split_whitespace().next())
                .expect("a program");
            let program = root.join(program.trim_start_matches('/'));
            std::fs::create_dir_all(program.parent().expect("a directory")).expect("a tree");
            std::fs::write(&program, b"").expect("the program");
        }
        let out = atomos_testkit::run::command("systemd-analyze")
            .args(["security", "--offline=true"])
            .arg(format!("--root={}", root.display()))
            .arg(file)
            .env("LANG", "C")
            .output()
            .expect("systemd-analyze is installed; the mechanism stage checks for it");
        let said = String::from_utf8_lossy(&out.stdout);
        let level = said
            .lines()
            .find_map(|line| line.split(&format!("{file}: ")).nth(1))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
        let (whole, tenth) = level.split_once('.').expect("one decimal");
        whole.parse::<u32>().expect("a number") * 10 + tenth.parse::<u32>().expect("a number")
    }

    /// Requirement: decision 0031 and section 12 -- the keyring and the
    /// early key are confined under the same ceiling the booted machine is
    /// held to (`hardening:confined/atomos-keyring.service`). Technique:
    /// equivalence partitioning over every way the units are written -- the
    /// keyring for each way with and without the runtime vault, the early
    /// unit for each way -- and the serial line's agent under a ceiling of
    /// its own. Oracle: `systemd-analyze security`, systemd's own exposure
    /// score, against [`atomos_config::expectations::KEYRING_EXPOSURE`] and
    /// `PASSWORD_AGENT_EXPOSURE`.
    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_analyze_scores_the_keyring_under_its_ceiling() {
        use atomos_config::expectations::KEYRING_EXPOSURE;
        let early = atomos_config::schema::vault::EARLY_UNIT;
        for way in AT_BOOT {
            for runtime in [false, true] {
                let image = installed(way, runtime, Some("data"));
                for file in ["atomos-keyring.service", early] {
                    if file == early && !runtime {
                        // The early unit does not change with the runtime vault.
                        continue;
                    }
                    let score = scored(file, &unit(&image, file));
                    eprintln!("{file}, {} {runtime}: {score}", way.word());
                    assert!(
                        score <= KEYRING_EXPOSURE,
                        "{file}, {} {runtime}: {score} over {KEYRING_EXPOSURE}",
                        way.word()
                    );
                }
            }
        }
        let agent = "atomos-ask-password-serial.service";
        let image = installed(Unlock::Passphrase, false, None);
        let score = scored(agent, &unit(&image, agent));
        eprintln!("{agent}: {score}");
        assert!(
            score <= PASSWORD_AGENT_EXPOSURE,
            "{agent}: {score} over {PASSWORD_AGENT_EXPOSURE}"
        );
    }

    /// The ceiling for the serial line's password agent, in tenths: systemd's
    /// own agent in the unit builder's case `Root::PasswordAgent`, scoring
    /// 1.3 -- root, among the machine's processes, on local sockets alone,
    /// the line its one device; unconfined, as Debian ships it, it scored
    /// 9.4. 1.6 leaves the room a systemd update moving a weight needs, as
    /// the keyring's ceiling does.
    const PASSWORD_AGENT_EXPOSURE: u32 = 16;
}
