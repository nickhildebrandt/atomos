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
//!   question for the passphrase goes in and the device vault, nothing of
//!   its memory swapped or dumped; a vault that does not open fails what
//!   needs a secret and leaves the base serving, a version on trial falling
//!   back (decision 0152 §7, which replaced decision 0031's halt) -- ordered
//!   before nothing the network is up by, and before the console's logins
//!   where it asks a person there;
//! - **the early key's**, where the first pool is encrypted (Q-399): the
//!   key the pool keeps sealed, opened the same way before the local
//!   filesystems are mounted, confined as the keyring is, with the one
//!   device `zfs get` reads the sealed key through ([`Root::EarlyKey`]);
//! - **systemd's password agent on the serial line**, beside the console's,
//!   where the vault opens with a passphrase ([`Root::PasswordAgent`]).
//!
//! Where the TPM opens the vault (decision 0258), the keyring and the early
//! key read the passphrase the unit that opens it left, and never ask for it
//! (Q-484); and a second step installs the TPM Software Stack
//! `systemd-creds` reaches the TPM through, with four units of atomos's own,
//! each root's ([`Root::VaultPassphrase`]) with the TPM alone of the devices
//! where it reaches it, no socket and no capability -- one that opens the
//! passphrase `atomos-init` handed on, before `sysinit.target`, the one
//! moment the image's signed PCR policy opens it (decision 0065); one that
//! seals it again in full where it was opened from the seal atomos Setup
//! staged; one that marks in the TPM that it is sealed in full; and one that
//! makes the directory of the ESP it is kept in -- with decision 0065's
//! barrier.
//!
//! Each written through the unit module, under the baseline every unit of
//! atomos's carries (§12).

use atomos_config::layers::Layer;
use atomos_config::schema::storage::{EARLY_KEY_PROPERTY, EARLY_KEY_UNIT, import_unit};
use atomos_config::schema::vault::{
    CREDENTIAL, DEVICE_VAULT_MOUNT, DIRECTORY_UNIT, EARLY_SEALED, EARLY_UNIT, HANDED,
    KEYBOARD_OPTION, KEYRING_UNIT, MARK_ATTRIBUTES, MARK_INDEX, MARK_UNIT, OPEN_UNIT, OPENED,
    OPENED_DIRECTORY, SEAL_UNIT, SEALED, SEALED_DIRECTORY, SEALED_IN_FULL, SEALING, STAGED,
    TO_SEAL, TO_SEAL_DIRECTORY, Unlock,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Device, Failing, Kind, Network, Output, Patience, ProgramManifest, Restart, Root, SystemCalls,
    User,
};

use crate::apt::{self, Request};
use crate::systemd::{self, Service, Stage, TpmRole};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("keyring");

/// Debian's packages of the libraries the program is linked against, beside
/// the C library every image has: OpenSSL, which the vault derives, opens and
/// seals with (decision 0040). NetworkManager is answered through atomos's
/// own D-Bus client, which links nothing (decision 0150).
pub const LINKS: &[&str] = &["libssl3t64"];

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
        config.vault_opened_at_boot().is_some()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Keyring {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The keyring comes with the vault, and with nothing else.
        let Some(vault) = config.vault_opened_at_boot() else {
            return Ok(Vec::new());
        };
        let mut steps = vec![
            apt::installing(
                Step::new(
                    ID,
                    "Install the libraries atomos-keyring links",
                    crate::limits::INSTALLS,
                ),
                LINKS.iter().copied(),
            )
            .declared("vault", at(vault)),
        ];
        // Its units, for the way the vault opens at boot.
        let way = vault.value.unlock.value;
        let device_vault = config.device_vault_pool().is_some();
        let early = config.early_key_pool().map(|pool| pool.name.value.as_str());
        let failed = systemd::Failed::of(config);
        let keyboard = config.keyboard.value.as_str();
        let mut units = systemd::Failed::carried(
            Step::new(
                ID,
                "Write the units that run atomos-keyring",
                crate::limits::WRITES,
            )
            .declared("vault", at(vault))
            .with(UNLOCK, way.word())
            .with(DEVICE_VAULT, if device_vault { KEPT } else { NOT_KEPT }),
            config,
        );
        if let Some(pool) = early {
            units = units.with(EARLY_POOL, pool);
        }
        // The layout a person types the passphrase in, which the question
        // names.
        if way == Unlock::Passphrase {
            units = units
                .declared("keyboard", at(&config.keyboard))
                .with(KEYBOARD, keyboard);
        }
        for service in services(way, device_vault, early, failed, keyboard) {
            for place in systemd::written_by(&service) {
                units = units.writes(place);
            }
        }
        // Where the TPM opens it, what seals it to the TPM (decision 0258):
        // a step that runs a program, before the one that only writes files.
        if way == Unlock::Tpm {
            steps.push(
                apt::installing(
                    Step::new(
                        ID,
                        "Keep the vault's passphrase sealed to the TPM",
                        crate::limits::INSTALLS,
                    ),
                    systemd::TPM_STACK.iter().copied().chain([TPM_TOOLS]),
                )
                .with(SEALED_INPUT, "tpm")
                // Decision 0065's barrier, one file of one writer: laid by
                // the SSH step where the host key is sealed too.
                .with(
                    BARRIER_INPUT,
                    if config.seals_its_host_key() {
                        "laid by ssh"
                    } else {
                        "laid here"
                    },
                )
                .declared("vault.unlock", at(&vault.value.unlock)),
            );
        }
        steps.push(units);
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(way) = step.inputs.get(UNLOCK) else {
            apt::install(build, &Request::declared(step)?)?;
            if step.inputs.contains_key(SEALED_INPUT) {
                sealed_to_the_tpm(build.image, step)?;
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
        let device_vault = step.inputs.get(DEVICE_VAULT).map(String::as_str) == Some(KEPT);
        let early = step.inputs.get(EARLY_POOL).map(String::as_str);
        let failed = systemd::Failed::declared(step)?;
        let keyboard = match (way, step.inputs.get(KEYBOARD)) {
            (Unlock::Passphrase, Some(keyboard)) => keyboard.as_str(),
            (Unlock::Passphrase, None) => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: "a vault asked for at boot with no keyboard layout to ask under, \
                              which the planner does not produce"
                        .to_owned(),
                });
            }
            (Unlock::Hypervisor | Unlock::Tpm, _) => "",
        };
        for service in services(way, device_vault, early, failed, keyboard) {
            systemd::install(build.image, ID, &service)?;
        }
        Ok(())
    }
}

/// The input the way the vault opens is under: [`Unlock::word`].
const UNLOCK: &str = "unlock";

/// The input whether the machine keeps a device vault is under (Q-128):
/// [`KEPT`] or [`NOT_KEPT`].
const DEVICE_VAULT: &str = "device vault";

/// A device vault kept, on the first pool.
const KEPT: &str = "kept";

/// No device vault.
const NOT_KEPT: &str = "none";

/// The input the pool whose early key the early unit opens is under
/// (Q-399), where the first pool is encrypted.
const EARLY_POOL: &str = "early key of";

/// The credential a hypervisor hands the passphrase over as (Q-120),
/// which systemd imports from it at boot (SMBIOS type 11) and hands the
/// keyring alone.
const IMPORTED: &str = "atomos.vault";

/// The input the keyboard layout is under, where a person types the
/// passphrase: the configuration's `keyboard`.
const KEYBOARD: &str = "keyboard";

/// Where systemd's password agents read a question for a passphrase, and
/// the keyring writes one: the one directory it may write to, beside the
/// device vault, where a person types the passphrase -- which orders it
/// after the console's keymap (`systemd::takes_what_is_typed`).
const QUESTIONS: &str = systemd::QUESTIONS;

/// The serial line's password agent, systemd's own, beside the console's.
const SERIAL_AGENT: &str = atomos_config::expectations::SERIAL_PASSWORD_AGENT;

/// systemd's agent that forwards a question for a passphrase to every
/// login, and stops the console's as it starts.
const WALL_AGENT: &str = "systemd-ask-password-wall.service";

/// The units that run the keyring for a vault that opens `way`: the
/// keyring's, keeping the device vault where `device_vault`; the early key's,
/// where the first pool -- `early` -- is encrypted; and the serial line's
/// password agent, where a person types the passphrase -- in the layout
/// `keyboard`, which the question names. A vault that does not open fails
/// as `failed` says a failed check does on this machine.
fn services(
    way: Unlock,
    device_vault: bool,
    early: Option<&str>,
    failed: systemd::Failed,
    keyboard: &str,
) -> Vec<Service> {
    let mut services = vec![keyring(way, device_vault, failed, keyboard)];
    services.extend(early.map(|pool| early_key(way, pool, keyboard)));
    if way == Unlock::Passphrase {
        services.push(serial_agent());
    }
    services
}

/// What the keyring's and the early key's units share: root's
/// ([`Root::Vault`] or [`Root::EarlyKey`]), ready once the vault or the key
/// is open (`sd_notify`), never started again -- one that does not open
/// fails as `failing` says: no other way, and no retry -- the passphrase
/// imported from the hypervisor or asked of a
/// person, local sockets alone and no capability, none of the calls that
/// need one or change what the kernel grants it, a runtime directory its
/// own, and nothing of its memory swapped or dumped.
fn holding_a_key(
    mut program: ProgramManifest,
    case: Root,
    way: Unlock,
    failing: Failing,
) -> ProgramManifest {
    program.kind = Kind::Notify;
    program.user = User::Root(case);
    program.restart = Restart::Never;
    program.failing = failing;
    // Where it does not open, the reason on the console as well: somebody
    // at the machine reads it there (decision 0031).
    program.standard_error = Output::JournalAndConsole;
    program.network = Network::Unix;
    program.refused_calls = vec![SystemCalls::Privileged, SystemCalls::Resources];
    program.directories.alone.runtime = true;
    program.limits.unswapped = true;
    match way {
        Unlock::Hypervisor => {
            program.imported_credentials = vec![IMPORTED.to_owned()];
            // Until it is ready, as with a person: the early unit sets a span
            // of its own over this.
            program.start_patience = Some(Patience::ItsReadiness);
        }
        Unlock::Tpm => {
            program.start_patience = Some(Patience::ItsReadiness);
        }
        Unlock::Passphrase => {
            // A person at the console may be a while.
            program.start_patience = Some(Patience::APerson);
            program.writable.push(QUESTIONS.to_owned());
        }
    }
    program
}

/// The unit of `program`, a program [`holding_a_key`] opened `way`: after
/// the unit that opens it, where the TPM does -- what that unit left, read
/// once it ended, never a question (Q-484, decision 0258).
fn holding(program: ProgramManifest, way: Unlock) -> Service {
    let mut service = Service::declared(program);
    if way == Unlock::Tpm {
        service.after.push(OPEN_UNIT.to_owned());
    }
    service
}

/// The keyring's unit, opening the vault `way` -- and the device vault,
/// where the machine keeps one: its mount waited for and wanted, not
/// required -- a pool that is not there leaves the keyring its directory,
/// which it reads as no pool and says so, rather than a machine that stops.
///
/// Above the network, and nothing below it waits for it (decision 0152 §7):
/// NetworkManager asks it as its secret agent, and a connection that needs a
/// secret comes up once the agent is there. Where it asks a person, the
/// console is its while it asks -- no login is on any console
/// (D-20261226-1715) -- and the agent that forwards questions to every
/// login, which stops the console's as it starts, waits for it: with
/// nothing below the keyring waiting for it, logins over SSH are allowed
/// long before a person typed. A vault
/// that does not open fails what needs a secret, the base serving on, and
/// does as a failed check does on this machine, `failed`: a version on
/// trial falls back (decisions 0067, 0078). After the system bus,
/// NetworkManager's way to ask, so that it stops before the bus does
/// (systemd.unit(5): stopping is ordered in reverse) and its secret agent
/// never outlives the bus.
fn keyring(way: Unlock, device_vault: bool, failed: systemd::Failed, keyboard: &str) -> Service {
    let mut service = holding(manifest(way, device_vault, failed, keyboard), way)
        .in_layer(Layer::Trust)
        .at_boot(
            Stage::MultiUser,
            "the vault is opened as the machine starts, and its secrets are asked of it at any \
             time",
        );
    service.after.push(crate::bus::UNIT.to_owned());
    if way == Unlock::Passphrase {
        service.before = vec![WALL_AGENT.to_owned()];
    }
    if device_vault {
        let mount = format!(
            "{}.mount",
            atomos_config::schema::mounts::escaped_path(DEVICE_VAULT_MOUNT)
        );
        service.after.push(mount.clone());
        service.wants.push(mount);
    }
    service
}

/// atomos-keyring, as the build knows it (decision 0323): the program
/// [`keyring`]'s unit runs, failing as `failed` says, and asking under the
/// layout `keyboard` where it asks.
fn manifest(
    way: Unlock,
    device_vault: bool,
    failed: systemd::Failed,
    keyboard: &str,
) -> ProgramManifest {
    let name = KEYRING_UNIT.trim_end_matches(".service");
    let mut arguments = asking_under(way, keyboard);
    arguments.push(way.word());
    if device_vault {
        arguments.push(DEVICE_VAULT_MOUNT);
    }
    let mut program = holding_a_key(
        ProgramManifest::new(name, "Open this machine's vault and hold it")
            .program(&atomos_programs::KEYRING, &arguments),
        Root::Vault,
        way,
        Failing::from(failed),
    );
    program.directories.runtime = vec![name.to_owned()];
    program.private_devices = true;
    if way == Unlock::Tpm {
        // What the TPM opened, which it takes away once it read it; and the
        // passphrase left to be sealed again in full, in its own runtime
        // directory (decision 0258).
        program.writable.push(format!("-{OPENED_DIRECTORY}"));
    }
    if device_vault {
        // Made by another unit, which may not have mounted it.
        program.writable.push(format!("-{DEVICE_VAULT_MOUNT}"));
    }
    program
}

/// What the keyring is told before its other arguments where it asks a
/// person -- `way` is the passphrase's -- the layout `keyboard` the question
/// names ([`KEYBOARD_OPTION`]); nothing for a way that asks nobody.
fn asking_under(way: Unlock, keyboard: &str) -> Vec<&str> {
    if way == Unlock::Passphrase {
        vec![KEYBOARD_OPTION, keyboard]
    } else {
        Vec::new()
    }
}

/// The early unit (Q-399): `atomos-keyring early`, opening the early key the
/// pool `pool` keeps sealed the way the vault opens -- `way` -- before the
/// local filesystems are mounted, and giving it to the unit that loads it.
/// The sealed key read by `zfs get` through `/dev/zfs`, the one device it
/// is granted, before the program starts, into its runtime directory. A
/// passphrase the hypervisor handed over, or the TPM opened, needs no
/// person: the derivation has a minute.
fn early_key(way: Unlock, pool: &str, keyboard: &str) -> Service {
    let name = EARLY_UNIT.trim_end_matches(".service");
    let mut arguments = asking_under(way, keyboard);
    arguments.extend(["early", way.word(), EARLY_SEALED]);
    let mut program = holding_a_key(
        ProgramManifest::new(
            name,
            "Open this machine's early key, which its vault needs first (Q-399)",
        )
        .program(&atomos_programs::KEYRING, &arguments),
        Root::EarlyKey,
        way,
        // The early key that does not load leaves the encrypted journal's
        // dataset unmounted, and journald would write beneath it: storage's
        // own failure, which stops the machine (decision 0152, Consequences).
        Failing::Halts,
    );
    if way != Unlock::Passphrase {
        program.start_patience = Some(Patience::Span("1min"));
    }
    program.directories.runtime = vec![
        atomos_config::schema::vault::EARLY_DIRECTORY
            .trim_start_matches("/run/")
            .to_owned(),
    ];
    program.devices = vec![Device::Zfs];
    // The early key as the pool keeps it, sealed: never the key itself.
    program.start_before = vec![vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        format!("/usr/sbin/zfs get -H -o value {EARLY_KEY_PROPERTY} {pool} > {EARLY_SEALED}"),
    ]];
    // Before the local filesystems, once the pool is imported, which it
    // needs.
    let imported = import_unit(pool);
    let mut service = holding(program, way).in_layer(Layer::Storage);
    service.after.push(imported.clone());
    service.before = vec![EARLY_KEY_UNIT.to_owned()];
    service.early = true;
    service.requires = vec![imported];
    service
}

/// The serial line's password agent, systemd's own, beside the console's
/// (Q-115): started with the keyring, where the first serial line is there
/// and the kernel's console is not it -- a virtual machine's, a test's,
/// where the console's agent already asks there, and two on one line would
/// ask twice. Root's ([`Root::PasswordAgent`]), with the line its one
/// device and local sockets alone.
fn serial_agent() -> Service {
    let mut program = ProgramManifest::new(
        SERIAL_AGENT,
        "Ask for passwords on the serial line as well as the console",
    )
    .running(atomos_config::expectations::SERIAL_PASSWORD_AGENT_RUNS);
    program.user = User::Root(Root::PasswordAgent);
    program.restart = Restart::Never;
    program.network = Network::Unix;
    program.devices = vec![Device::SerialLine];
    let mut service = Service::declared(program).in_layer(Layer::Trust).with(
        KEYRING_UNIT,
        "the keyring may ask for the vault's password, on the serial line too",
    );
    service.conditions = vec![
        (
            "ConditionKernelCommandLine".to_owned(),
            "!console=ttyS0".to_owned(),
        ),
        ("ConditionPathExists".to_owned(), "/dev/ttyS0".to_owned()),
    ];
    service
}

/// The input that names the step that keeps the vault's passphrase sealed
/// to the TPM.
const SEALED_INPUT: &str = "sealed";

/// The input that says whether that step lays decision 0065's barrier, or
/// the SSH step that seals the host key does.
const BARRIER_INPUT: &str = "barrier";

/// The image's PCR public key, as `atomos-init` hands it to systemd: what
/// the passphrase is sealed to for PCR 11 (decision 0065).
const POLICY_KEY: &str = "/run/systemd/tpm2-pcr-public-key.pem";

/// The signature of PCR 11 as the image leaves it, which opens what is
/// sealed to [`POLICY_KEY`].
const POLICY_SIGNATURE: &str = "/run/systemd/tpm2-pcr-signature.json";

/// The tools the units ask the TPM for its NV indices with, and define the
/// vault's mark with ([`MARK_INDEX`]), as the updater's units keep the
/// minimum version.
const TPM_TOOLS: &str = "tpm2-tools";

/// What `tpm2-tools` reaches the TPM through: its resource manager.
const TCTI: (&str, &str) = ("TPM2TOOLS_TCTI", "device:/dev/tpmrm0");

/// How long opening or sealing may take: one TPM operation each.
const SEALING_LIMIT: &str = "1min";

/// The ESP's directory of atomos's, where `atomos-init` keeps the machine
/// ID and [`SEALED_DIRECTORY`] is made.
const ESP_DIRECTORY: &str = "/efi/EFI/atomos";

/// What the unit that seals runs first: PCR 12 read as noughts, or nothing
/// sealed -- a seal bound to what configured this boot from outside the
/// image would open at such a boot alone (decision 0065).
fn sealed_unconfigured() -> String {
    systemd::unconfigured(
        "this machine has no TPM to seal its vault to: the seal staged for it stays, and its next \
         start seals again",
        "and the vault is not sealed to it (decision 0065): the seal staged for it stays, and its \
         next start seals again",
    )
}

/// What the unit that opens runs first where the seal is the one atomos
/// Setup staged ([`STAGED`]), which PCR 12 does not bind: PCR 12 read as
/// noughts, or nothing opened -- so that a staged seal opens at a boot
/// nothing configured from outside the image alone, as one sealed in full
/// does -- and the TPM asked for its NV indices, nothing opened where it
/// keeps the mark of a seal made in full ([`MARK_INDEX`]) or cannot say:
/// a staged seal opens at the first start alone, never one put back after
/// (decision 0258).
fn opened_unconfigured() -> String {
    format!(
        "test -e {STAGED} || exit 0; {}; {}",
        systemd::unconfigured(
            "PCR 12 cannot be read, and a seal atomos Setup staged opens only at a boot nothing \
             configured from outside its image (decision 0258): the vault stays shut",
            "and a seal atomos Setup staged opens only at a boot nothing configured from outside \
             its image (decision 0258): the vault stays shut",
        ),
        unmarked(
            "the TPM keeps the mark that this machine sealed its vault in full, and a seal atomos \
             Setup staged is never opened after that (decision 0258): the vault stays shut",
        )
    )
}

/// A shell line that ends well where the TPM lists its NV indices without
/// [`MARK_INDEX`], and otherwise fails: saying `marked` where it is there,
/// and what the TPM said where it could not be asked.
fn unmarked(marked: &str) -> String {
    format!(
        "listed=$(/usr/bin/tpm2_nvreadpublic) || {{ echo 'the TPM could not be asked for its NV \
         indices, and a seal atomos Setup staged is opened only where it says it keeps no mark \
         (decision 0258): the vault stays shut' >&2; exit 1; }}; \
         case \"$listed\" in *{MARK_INDEX:#x}:*) echo '{marked}' >&2; exit 1;; esac"
    )
}

/// What the unit that marks runs: the TPM asked for its NV indices, and
/// [`MARK_INDEX`] defined with [`MARK_ATTRIBUTES`] and counted once where it
/// is not there -- nothing where it is.
fn marked() -> String {
    format!(
        "i={MARK_INDEX:#x}; listed=$(/usr/bin/tpm2_nvreadpublic) || exit 1; \
         case \"$listed\" in *\"$i:\"*) exit 0;; esac; \
         /usr/bin/tpm2_nvdefine \"$i\" -C o -s 8 -a {MARK_ATTRIBUTES:#x} >/dev/null && \
         /usr/bin/tpm2_nvincrement -C \"$i\" \"$i\" && \
         echo 'the TPM keeps the mark that the vault is sealed in full: a seal atomos Setup \
         staged is never opened again (decision 0258)'"
    )
}

/// The three units that keep the vault's passphrase sealed to the TPM
/// (decision 0258), as root ([`Root::VaultPassphrase`]) with the TPM alone of the
/// devices, no socket and no capability, and decision 0065's barrier where
/// the SSH step does not lay it.
fn sealed_to_the_tpm(image: &mut Rootfs, step: &Step) -> Result<(), Error> {
    let open = opening();
    let seal = sealing();
    let directory = directory_of_the_seal();
    let mark = marking();
    systemd::install(image, ID, &directory)?;
    systemd::install(image, ID, &open)?;
    systemd::install(image, ID, &seal)?;
    systemd::install(image, ID, &mark)?;
    if step.inputs.get(BARRIER_INPUT).map(String::as_str) == Some("laid here") {
        systemd::hold_the_pcr_barrier(image, step)?;
    }
    Ok(())
}

/// How the TPM is reached by the units of [`sealed_to_the_tpm`]'s, `reach`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TpmReach {
    /// Not at all: the one that makes the directory.
    None,
    /// Through `systemd-creds`, which finds it itself.
    Creds,
    /// Through the TPM2 tools as well, told the device by [`TCTI`].
    Tools,
    /// As [`TpmReach::Tools`], in the moment, through its role
    /// ([`TpmRole::EarlyVaultOpener`]): the opener's.
    Opener,
}

/// `program` as each unit of [`sealed_to_the_tpm`]'s runs: once, standing,
/// as root for the vault's passphrase, its reason for a vault that did not
/// open leaving the machine as it is said, within [`SEALING_LIMIT`] -- and
/// with the TPM where it reaches it (`reach`).
fn of_the_seal(mut program: ProgramManifest, reach: TpmReach) -> ProgramManifest {
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::VaultPassphrase);
    // Why the vault did not open leaves the machine as it is said.
    program.standard_error = Output::JournalAndConsole;
    program.limits.time = Some(SEALING_LIMIT.to_owned());
    // The seal and the mark reach the TPM after the moment, role-less
    // (decision 0065 as amended); the opener holds it in its role.
    match reach {
        TpmReach::None => {}
        TpmReach::Creds | TpmReach::Tools => {
            program.devices = vec![Device::Tpm];
            program.groups = vec![systemd::TPM_GROUP.to_owned()];
        }
        TpmReach::Opener => program = TpmRole::EarlyVaultOpener.granted(program),
    }
    if matches!(reach, TpmReach::Tools | TpmReach::Opener) {
        program
            .environment
            .insert(TCTI.0.to_owned(), TCTI.1.to_owned());
    }
    program
}

/// The unit that opens the passphrase `atomos-init` handed on into
/// [`OPENED`], in a runtime directory of its own that outlasts it, before
/// `sysinit.target` and the keyring. Nothing for it to open where none was
/// handed on: a machine nothing staged a seal for, or a seal refused. A
/// staged one at a boot configured from outside the image -- PCR 12 not
/// noughts -- is not opened, as PCR 12 binds a full one. One
/// that does not open -- another TPM, another Secure Boot state -- fails,
/// said on the console. Either way the keyring opens nothing and says the
/// vault is recovered through atomos Setup: the vault's passphrase is never
/// asked for on the machine (Q-484).
fn opening() -> Service {
    let mut program = ProgramManifest::new(
        OPEN_UNIT.trim_end_matches(".service"),
        "Open the passphrase of this machine's vault, which its TPM keeps",
    )
    .running(&[
        "/usr/bin/systemd-creds",
        "decrypt",
        &format!("--name={CREDENTIAL}"),
        &format!("--tpm2-signature={POLICY_SIGNATURE}"),
        HANDED,
        OPENED,
    ]);
    program.directories.runtime = vec![OPENED_DIRECTORY.trim_start_matches("/run/").to_owned()];
    // The keyring reads it after this unit ended.
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    program.start_before = vec![vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        opened_unconfigured(),
    ]];
    let mut open = Service::declared(of_the_seal(program, TpmReach::Opener))
        .in_layer(Layer::Trust)
        .at_boot(
            Stage::SystemInitialisation,
            "the vault's passphrase atomos-init handed on is opened before the keyring starts",
        );
    open.early = true;
    open.after = std::iter::once("tpm2.target")
        .chain(systemd::EARLY_TPM_UNITS.iter().copied())
        .map(str::to_owned)
        .collect();
    open.before = vec![
        "sysinit.target".to_owned(),
        EARLY_UNIT.to_owned(),
        KEYRING_UNIT.to_owned(),
    ];
    open.conditions = vec![("ConditionPathExists".to_owned(), HANDED.to_owned())];
    open
}

/// The unit that seals the passphrase the keyring left in [`TO_SEAL`] to the
/// image's policy key for PCR 11 and to PCR 7 and PCR 12 by their values --
/// PCR 12 read as noughts first -- under a name of its own on the ESP,
/// synced before it takes [`SEALED`]'s name, the ESP synced again. What the
/// keyring left is taken away however it ended.
fn sealing() -> Service {
    let mut program = ProgramManifest::new(
        SEAL_UNIT.trim_end_matches(".service"),
        "Seal the passphrase of this machine's vault to its TPM",
    )
    .running(&[
        "/usr/bin/systemd-creds",
        "encrypt",
        &format!("--name={CREDENTIAL}"),
        "--with-key=tpm2-with-public-key",
        &format!("--tpm2-public-key={POLICY_KEY}"),
        "--tpm2-public-key-pcrs=11",
        "--tpm2-pcrs=7+12",
        TO_SEAL,
        SEALING,
    ]);
    program.start_before = vec![
        vec!["/bin/sh".to_owned(), "-c".to_owned(), sealed_unconfigured()],
        // What a sealing cut short left, which `systemd-creds` would not
        // write over.
        vec![
            "/usr/bin/rm".to_owned(),
            "-f".to_owned(),
            SEALING.to_owned(),
        ],
    ];
    program.start_after = vec![
        // On the disk before it takes the seal's name: FAT renames nothing
        // atomically, and a rename cut short must find the new seal written.
        vec![
            "/usr/bin/sync".to_owned(),
            "-f".to_owned(),
            SEALING.to_owned(),
        ],
        vec![
            "/usr/bin/mv".to_owned(),
            "-T".to_owned(),
            SEALING.to_owned(),
            SEALED.to_owned(),
        ],
        vec![
            "/usr/bin/sync".to_owned(),
            "-f".to_owned(),
            SEALED.to_owned(),
        ],
        // Said for the unit that marks it: sealed in full, at this start.
        vec!["/usr/bin/touch".to_owned(), SEALED_IN_FULL.to_owned()],
    ];
    // The passphrase taken away whether the sealing held or not: it was left
    // for this unit alone.
    program.stop_after = vec![vec![
        "/usr/bin/rm".to_owned(),
        "-f".to_owned(),
        TO_SEAL.to_owned(),
    ]];
    // Each optional, and the directory wanted rather than required: a
    // sandbox that cannot be set up, or a dependency that failed, would skip
    // `ExecStopPost=`, and leave the passphrase in `/run` until the machine
    // stops.
    program.writable = vec![
        format!("-{SEALED_DIRECTORY}"),
        format!("-{TO_SEAL_DIRECTORY}"),
    ];
    let mut seal = Service::declared(of_the_seal(program, TpmReach::Creds))
        .in_layer(Layer::Trust)
        .at_boot(
            Stage::MultiUser,
            "a passphrase the keyring left to seal is sealed at the start it was made",
        );
    seal.after = vec![
        KEYRING_UNIT.to_owned(),
        "tpm2.target".to_owned(),
        DIRECTORY_UNIT.to_owned(),
    ];
    // Its directory there before its sandbox is: `ReadWritePaths=` names it.
    seal.wants = vec![DIRECTORY_UNIT.to_owned()];
    seal.conditions = vec![("ConditionPathExists".to_owned(), TO_SEAL.to_owned())];
    seal
}

/// The unit that defines the TPM's mark that the vault's passphrase is
/// sealed in full ([`MARK_INDEX`], decision 0258): once the passphrase
/// opened from the full seal, or [`SEAL_UNIT`] sealed it in full at this
/// start -- never while the seal on the ESP is the staged one alone, which
/// the mark would then keep shut for good. Retried at every start until it
/// holds.
fn marking() -> Service {
    let mut mark = Service::declared(of_the_seal(
        ProgramManifest::new(
            MARK_UNIT.trim_end_matches(".service"),
            "Mark in the TPM that this machine's vault is sealed in full",
        )
        .running(&["/bin/sh", "-c", &marked()]),
        TpmReach::Tools,
    ))
    .in_layer(Layer::Trust)
    .at_boot(
        Stage::MultiUser,
        "the TPM's mark is retried at every start until it holds",
    );
    // Only after the opening held: a seal that did not open proves nothing.
    mark.requires = vec![OPEN_UNIT.to_owned()];
    mark.after = vec![
        OPEN_UNIT.to_owned(),
        SEAL_UNIT.to_owned(),
        "tpm2.target".to_owned(),
    ];
    mark.conditions = vec![
        ("ConditionPathExists".to_owned(), HANDED.to_owned()),
        ("ConditionPathExists".to_owned(), format!("|!{STAGED}")),
        (
            "ConditionPathExists".to_owned(),
            format!("|{SEALED_IN_FULL}"),
        ),
    ];
    mark
}

/// The unit that makes [`SEALED_DIRECTORY`] on an ESP that has none: the one
/// program that may write the ESP's atomos directory, and it runs `mkdir`
/// alone -- so that the unit that seals writes that directory and nothing
/// beside it, the machine ID least of all.
fn directory_of_the_seal() -> Service {
    let mut program = ProgramManifest::new(
        DIRECTORY_UNIT.trim_end_matches(".service"),
        "Make the directory of the ESP this machine's vault is kept sealed in",
    )
    .running(&["/usr/bin/mkdir", SEALED_DIRECTORY]);
    program.writable = vec![ESP_DIRECTORY.to_owned()];
    let mut directory =
        Service::declared(of_the_seal(program, TpmReach::None)).in_layer(Layer::Trust);
    directory.conditions = vec![(
        "ConditionPathIsDirectory".to_owned(),
        format!("!{SEALED_DIRECTORY}"),
    )];
    directory
}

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
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::rootfs::{Content, Rootfs};
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    use atomos_modulekit::written::Written;

    use super::{DEVICE_VAULT, EARLY_POOL, KEPT, Keyring, NOT_KEPT, UNLOCK, services};

    /// Where the unit module writes a unit.
    const UNITS: &str = "/etc/systemd/system";

    /// A machine whose vault opens with a passphrase and whose one pool,
    /// `data`, is encrypted: the vault's key is what opens it. Each case
    /// changes the way and the pool of the configuration read, rather than
    /// writing one of its own that would have to pass the configuration's
    /// own rules first.
    const POOLED: &str = "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
         mirrored: false\n    encrypted: true\n    datasets:\n      - name: srv\n        \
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

    /// The units `services(way, device_vault, early, failed, LAYOUT)` names,
    /// installed into an empty image: a vault that does not open said, as on
    /// a machine no administrator signs versions for, unless `falls_back`.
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
        for service in services(way, device_vault, early, failed, LAYOUT) {
            crate::systemd::install(&mut image, super::ID, &service).unwrap_or_else(|error| {
                panic!(
                    "the {} unit is written: {}",
                    service.program.name,
                    atomos_error::said(&error)
                )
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
        /// One that is: a device vault, and the early key it keeps sealed.
        Encrypted,
    }

    /// Requirement: Q-115 and decision 0031 -- the keyring opens the vault
    /// the one way the configuration names, ready once it is open, and a
    /// vault that does not open is never retried; decision 0152 §7 -- it
    /// stands in the trust layer, nothing the network is up by waits for it,
    /// and its failure stops nothing but what needs a secret; Q-120 -- a
    /// hypervisor's passphrase is imported as a credential; and it stops
    /// before the system bus its secret agent talks over (the owner,
    /// 2026-12-23 07:20: no retry loop on the bus). Technique: equivalence
    /// partitioning over the ways a vault opens at boot, each unit rendered
    /// through the unit module and read line by line. Oracle:
    /// systemd.service(5), systemd.exec(5) and systemd.unit(5) -- the
    /// directives that say each requirement, and stopping ordered in reverse
    /// of starting -- and decisions 0031 and 0152.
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
                // Ready when the vault is open, never retried, the reason on
                // the console where it does not open.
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
                "PrivateDevices=yes".to_owned(),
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
            // Nothing the network is up by waits for it (decision 0152 §7):
            // ordered before the agent that would stop the console's, where
            // it asks a person there, and before nothing at all where the
            // hypervisor hands the passphrase over.
            // A vault that does not open stops nothing else.
            assert!(set(&unit, "FailureAction").is_empty(), "{unit}");
            assert!(set(&unit, "OnFailure").is_empty(), "{unit}");
            if way == Unlock::Passphrase {
                assert_eq!(
                    set(&unit, "Before"),
                    ["Before=systemd-ask-password-wall.service"],
                    "{unit}"
                );
            } else {
                assert!(set(&unit, "Before").is_empty(), "{unit}");
            }
            // Nothing wanted but, where it asks a person, the keymap's loader.
            if way == Unlock::Passphrase {
                assert_eq!(
                    set(&unit, "Wants"),
                    ["Wants=keyboard-setup.service"],
                    "{unit}"
                );
            } else {
                assert!(set(&unit, "Wants").is_empty(), "{unit}");
            }
            // The hypervisor's credential for the one way, the password
            // agents' directory for the other, and neither for both; no
            // limit on the start either way -- a person's, or the wait for
            // readiness, as the unit had it before (decision 0031).
            assert_eq!(
                holds(&unit, "ImportCredential=atomos.vault"),
                way == Unlock::Hypervisor,
                "{unit}"
            );
            assert_eq!(
                holds(&unit, "ReadWritePaths=/run/systemd/ask-password"),
                way == Unlock::Passphrase,
                "{unit}"
            );
            assert!(holds(&unit, "TimeoutStartSec=infinity"), "{unit}");
            assert!(set(&unit, "ImportCredential").len() <= 1, "{unit}");
            // After the system bus, so that it stops before the bus does
            // (systemd.unit(5): stopping is ordered in reverse) -- and, for
            // the TPM, after what the unit that opens it left, once that
            // unit ended, read and taken away -- never a question (decision
            // 0258, Q-484): one directive, both units. Where it asks a
            // person, after the console's keymap is loaded, which the unit
            // builder orders.
            let after = match way {
                Unlock::Tpm => "After=atomos-vault-open.service dbus.service",
                Unlock::Hypervisor => "After=dbus.service",
                Unlock::Passphrase => "After=dbus.service keyboard-setup.service",
            };
            assert_eq!(set(&unit, "After"), [after], "{unit}");
            assert_eq!(
                holds(&unit, "ReadWritePaths=-/run/atomos-vault"),
                way == Unlock::Tpm,
                "{unit}"
            );
            // No device vault, no mount named.
            assert!(!unit.contains("atomos\\x2dkeyring"), "{unit}");
            assert!(set(&unit, "Requires").is_empty(), "{unit}");
        }
    }

    /// Requirement: decision 0152 §7 with decisions 0067 and 0078 -- on a
    /// machine an administrator signs versions for, a vault that does not
    /// open starts the updater's fallback, which starts the version before
    /// where this one is on trial; the early key still stops the machine,
    /// storage's own failure. Technique: equivalence partitioning over the
    /// ways a vault opens, the fallback asked. Oracle: systemd.unit(5) --
    /// `OnFailure=` starts its units as the unit enters the failed state --
    /// and decision 0152's Consequences.
    #[test]
    fn a_vault_that_does_not_open_falls_back_where_versions_are_signed_and_the_early_key_halts() {
        for way in AT_BOOT {
            let image = installed_failing(way, true, Some("data"), true);
            let keyring = unit(&image, "atomos-keyring.service");
            assert_eq!(
                set(&keyring, "OnFailure"),
                ["OnFailure=atomos-update-fallback.service"],
                "{keyring}"
            );
            assert!(set(&keyring, "FailureAction").is_empty(), "{keyring}");
            let early = unit(&image, atomos_config::schema::vault::EARLY_UNIT);
            assert_eq!(
                set(&early, "FailureAction"),
                ["FailureAction=halt"],
                "{early}"
            );
            assert!(set(&early, "OnFailure").is_empty(), "{early}");
        }
    }

    /// Requirement: Q-128 -- where the machine keeps a device vault the
    /// keyring is told where it is and waits for its mount, which it wants
    /// and never requires: a pool that is not there is said by the keyring,
    /// not a machine that stops. Technique: equivalence partitioning over
    /// the ways a vault opens, with the device vault kept. Oracle:
    /// systemd.unit(5) -- `Wants=` and `After=` start and order without
    /// failing with the unit, `Requires=` would -- and systemd.exec(5),
    /// whose `-` prefix makes a path that is not there no failure.
    #[test]
    fn where_the_machine_keeps_a_device_vault_the_keyring_is_told_where_and_waits_for_it() {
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
            // The mount wanted -- and the keymap's loader where it asks.
            let wanted = if way == Unlock::Passphrase {
                "Wants=var-lib-atomos\\x2dkeyring-vault.mount keyboard-setup.service"
            } else {
                "Wants=var-lib-atomos\\x2dkeyring-vault.mount"
            };
            assert_eq!(set(&unit, "Wants"), [wanted], "{unit}");
            assert!(set(&unit, "Requires").is_empty(), "{unit}");
            // After the bus and the mount -- and, for the TPM, after the unit
            // that opens the passphrase: one directive, every unit.
            let after = match way {
                Unlock::Tpm => {
                    "After=atomos-vault-open.service dbus.service \
                     var-lib-atomos\\x2dkeyring-vault.mount"
                }
                Unlock::Hypervisor => "After=dbus.service var-lib-atomos\\x2dkeyring-vault.mount",
                Unlock::Passphrase => {
                    "After=dbus.service var-lib-atomos\\x2dkeyring-vault.mount \
                     keyboard-setup.service"
                }
            };
            assert_eq!(set(&unit, "After"), [after], "{unit}");
            // The one place it writes beside its own directory -- and, for a
            // passphrase, the question's, for the TPM what it opened: one
            // directive, both paths.
            let writable = match way {
                Unlock::Passphrase => {
                    "ReadWritePaths=/run/systemd/ask-password -/var/lib/atomos-keyring/vault"
                }
                Unlock::Tpm => "ReadWritePaths=-/run/atomos-vault -/var/lib/atomos-keyring/vault",
                Unlock::Hypervisor => "ReadWritePaths=-/var/lib/atomos-keyring/vault",
            };
            assert_eq!(set(&unit, "ReadWritePaths"), [writable], "{unit}");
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
                "Conflicts=shutdown.target".to_owned(),
                "Before=atomos-early-key.service shutdown.target".to_owned(),
                // Ready once the key is open, and a key that does not open
                // stops the machine, the reason on its console: storage's own
                // failure (decision 0152), in the storage layer's slice.
                "Type=notify".to_owned(),
                "Restart=no".to_owned(),
                "FailureAction=halt".to_owned(),
                "Slice=base-storage.slice".to_owned(),
                "StandardError=journal+console".to_owned(),
                "RuntimeDirectory=atomos-early".to_owned(),
                "RuntimeDirectoryMode=0700".to_owned(),
                // The sealed key read from the pool -- one word to the shell,
                // quoted for systemd -- and opened.
                "ExecStartPre=/bin/sh -c \"/usr/sbin/zfs get -H -o value atomos:early-key data \
                 > /run/atomos-early/sealed\""
                    .to_owned(),
                format!(
                    "ExecStart=/usr/lib/atomos/atomos-keyring {}early {} /run/atomos-early/sealed",
                    told(way),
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
            assert_eq!(
                set(&unit, "DeviceAllow"),
                ["DeviceAllow=/dev/zfs rw"],
                "{unit}"
            );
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
                holds(&unit, "ReadWritePaths=/run/systemd/ask-password"),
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
            // Once the pool is imported -- and, for the TPM, once the unit
            // that opens the passphrase ended (decision 0258); where it asks
            // a person, once the console's keymap is loaded, which needs no
            // root of its own: Debian's unit runs before the local
            // filesystems, as this one does.
            let after = match way {
                Unlock::Tpm => "After=atomos-vault-open.service atomos-pool-import-data.service",
                Unlock::Hypervisor => "After=atomos-pool-import-data.service",
                Unlock::Passphrase => {
                    "After=atomos-pool-import-data.service keyboard-setup.service"
                }
            };
            assert_eq!(set(&unit, "After"), [after], "{unit}");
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
            // What it reads is read once the console's keymap is loaded, as
            // every reader of a question is: one rule, though the terminal
            // at the line's other end types in its own layout.
            "After=keyboard-setup.service",
        ] {
            assert!(holds(&unit, wanted), "{wanted:?} in:\n{unit}");
        }
        assert_eq!(
            set(&unit, "DeviceAllow"),
            ["DeviceAllow=/dev/ttyS0 rw"],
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

    /// Verifies: REQ-VAULT-352. Technique: partition. Oracle: specification.
    /// S9 of the clarity review's fifth round -- a passphrase is typed in
    /// the machine's layout (REQ-VAULT-98's tries counted), so every unit
    /// that asks for it or reads what is typed starts once the console's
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

    /// Requirement: Q-399 and Q-128 -- the early unit is written only where
    /// the first pool is encrypted, and the device vault is kept wherever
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

    /// Verifies: REQ-VAULT-353. Technique: error-guessing. Oracle: specification.
    /// A units step for a vault asked for at boot that carries no keyboard
    /// layout, which the planner never gives it: refused by name, nothing
    /// written -- no question is asked under a layout nobody named.
    #[test]
    fn a_vault_asked_for_with_no_layout_to_ask_under_is_refused_and_writes_nothing() {
        let mut step =
            units_step(&configured(Unlock::Passphrase, Pool::None)).expect("the units step");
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

    /// Requirement: decision 0031 and section 12 -- the keyring and the
    /// early key are confined under the same ceiling the booted machine is
    /// held to (`hardening:confined/atomos-keyring.service`). Technique:
    /// equivalence partitioning over every way the units are written -- the
    /// keyring for each way with and without the device vault, the early
    /// unit for each way -- and the serial line's agent under a ceiling of
    /// its own. Oracle: `systemd-analyze security`, systemd's own exposure
    /// score, against [`atomos_config::expectations::KEYRING_EXPOSURE`] and
    /// `PASSWORD_AGENT_EXPOSURE`.
    #[test]
    #[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
    fn systemd_analyze_scores_the_keyring_under_its_ceiling() {
        use atomos_config::expectations::KEYRING_EXPOSURE;
        let early = atomos_config::schema::vault::EARLY_UNIT;
        for way in AT_BOOT {
            for device_vault in [false, true] {
                let image = installed(way, device_vault, Some("data"));
                for file in ["atomos-keyring.service", early] {
                    if file == early && !device_vault {
                        // The early unit does not change with the device vault.
                        continue;
                    }
                    let score = crate::systemd::tests::scored(file, &unit(&image, file));
                    eprintln!("{file}, {} {device_vault}: {score}", way.word());
                    assert!(
                        score <= KEYRING_EXPOSURE,
                        "{file}, {} {device_vault}: {score} over {KEYRING_EXPOSURE}",
                        way.word()
                    );
                }
            }
        }
        let agent = "atomos-ask-password-serial.service";
        let image = installed(Unlock::Passphrase, false, None);
        let score = crate::systemd::tests::scored(agent, &unit(&image, agent));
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
