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
//!   its memory swapped or dumped, the bus's directory made for it by
//!   systemd's tmpfiles before it starts (decision 0327 as amended
//!   2026-12-28); a vault that does not open leaves the
//!   machine running without its secrets, the cause and the way back on its
//!   console at every start (Q-499, replacing decision 0031's halt and
//!   amending decision 0152 §7's failed unit) -- ordered before nothing the
//!   network is up by, and before the console's logins where it asks a
//!   person there;
//! - **the vault's gate**, `atomos-vault-opened.service`
//!   ([`Root::VaultOpened`]): what cannot start without a secret of the
//!   vault requires it and is conditioned on the keyring's socket that
//!   gives secrets, by the unit module's one rule
//!   ([`atomos_program_manifest::ProgramManifest::credentials`]); it fails
//!   where the vault did not open, as a failed check does on the machine --
//!   a version on trial falls back to the one before (decision 0067) -- but
//!   for the one cause that is the machine's, its measured state changed,
//!   where it ends with the status declared its success;
//! - **the device vault's two units**, where a pool keeps it: one reads its
//!   entry in its pool's record and tells the keyring what it says
//!   ([`Root::DeviceVaultRecord`]) -- `make` where the record holds it
//!   planned, `lost` where it holds it made --, the other is its gate
//!   ([`Root::DeviceVault`]) -- what takes from it starts only where the
//!   keyring holds it open, and a refusal ends the gate with the status
//!   declared its success (D-20261225-0413-3);
//! - **the early key's**, where the first pool is encrypted (Q-399): the
//!   vault opened the same way before the local filesystems are mounted and
//!   the early key derived from the unlock key that opened it, kept nowhere,
//!   confined as the keyring is, with no device but the TPM where the TPM
//!   opens the vault ([`Root::EarlyKey`]); a key that does not open leaves
//!   the datasets it opens shut, and nothing else;
//! - **systemd's password agent on the serial line**, beside the console's,
//!   where the vault opens with a passphrase ([`Root::PasswordAgent`]).
//!
//! Where the TPM opens the vault (decision 0258 as amended 2026-12-23), the
//! keyring and the early unit each open the vault's unlock key from its seal
//! on the ESP themselves, through the TPM, and never ask for it (Q-484): each in
//! its own unit, given the TPM in its role ([`TpmRole::VaultOpener`]),
//! before `sysinit.target` -- the one moment the image's signed PCR policy
//! opens it (decision 0065) -- with decision 0065's barrier. No unit seals:
//! the seal is atomos Setup's, made once at installation, and no secret is
//! handed from one unit to another.
//!
//! Nothing of the vault starts in atomos Setup, which runs no keyring and no
//! vault (decision 0260 point 4): the keyring's, the gates' and the device
//! vault's units, the early unit and the serial line's agent's watch are
//! each kept out by their own condition, as the units of a pool are --
//! those pull them into Setup's start, and a unit pulled in runs unless it
//! is skipped itself.
//!
//! Each written through the unit module, under the baseline every unit of
//! atomos's carries (§12).

use atomos_config::layers::Layer;
use atomos_config::schema::storage::{EARLY_KEY_UNIT, import_unit};
use atomos_config::schema::vault::{
    BARRIER_UNIT, DECIDED, DEVICE_VAULT_MOUNT, DEVICE_VAULT_REFUSED, EARLY_ENDED_TARGET,
    EARLY_HANDED_TARGET, EARLY_UNIT, GIVE, IMPORTED, KEPT_UNIT, KEYBOARD_OPTION, KEYRING_UNIT,
    MEASURED_STATE_CHANGED, OPENED_UNIT, POOLS_PHASE, POOLS_PHASE_DIRECTORY, RECORD_UNIT, Unlock,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Capability, Device, Disconnected, Enforcement, Failing, Kind, Network, Output,
    PASSWORD_QUESTIONS, PCR_POLICY, Patience, Preserved, ProgramManifest, Restart, Root, Shown,
    Stopped, SystemCalls, User,
};

use crate::apt::{self, Request};
use crate::systemd::{self, Service, Stage, TpmRole, Watch, Watched};
use crate::tmpfiles::{self, Directory, Setting};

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

/// A certificate the keyring is to issue a server's unit at every start,
/// for its names, from the machine's issuing intermediate (Q-263, Q-485):
/// what its table's `issue` line says (`atomos_keyring::credentials`).
#[derive(Debug, Clone, Copy)]
pub struct Issue<'a> {
    /// The table it is said in: a file of the keyring's tables, named for
    /// the unit, as every table is.
    pub table: &'a str,
    /// The unit it is issued to.
    pub unit: &'a str,
    /// The credential the certificate is given as, the chain a client is
    /// handed.
    pub certificate: &'a str,
    /// The credential its key is given as.
    pub key: &'a str,
    /// The vault entry of the machine's issuing intermediate it is issued
    /// from (Q-485), and never a root's.
    pub issuing: &'a str,
    /// The names it is for, each a name and never an address (Q-365).
    pub names: &'a [String],
    /// Why, for whoever reads the table.
    pub why: &'a str,
}

/// The line of a table that has the keyring issue `issue`: the one writer
/// of an `issue` line, which the clock's server and the resolver are
/// issued theirs by.
#[must_use]
pub fn issue_line(issue: &Issue<'_>) -> String {
    format!(
        "issue\t{}\t{}\t{}\t{}\t{}\n",
        issue.unit,
        issue.certificate,
        issue.key,
        issue.issuing,
        issue.names.join(",")
    )
}

/// The columns a line of the table's reason fills at most, but for a word
/// longer than a line alone.
const REASON_WIDTH: usize = 80;

/// `issue`'s reason as the table's comment: `# Written by atomos:`, the
/// reason and a full stop, its words wrapped at [`REASON_WIDTH`].
fn reason(issue: &Issue<'_>) -> String {
    let mut out = String::new();
    let mut line = String::from("# Written by atomos:");
    for word in issue.why.split_whitespace() {
        if line.len() + 1 + word.len() > REASON_WIDTH && line != "#" {
            out.push_str(&line);
            out.push('\n');
            line = String::from("#");
        }
        line.push(' ');
        line.push_str(word);
    }
    out.push_str(&line);
    out.push_str(".\n");
    out
}

/// Write `issue`'s table into `image`, for `module`: its reason, then its
/// line ([`issue_line`]), the keyring's alone to read.
///
/// # Errors
///
/// [`Error::Tree`] naming the table, where it cannot be written.
pub fn issue(image: &mut Rootfs, module: ModuleId, issue: &Issue<'_>) -> Result<(), Error> {
    let table = format!("{}{}", reason(issue), issue_line(issue));
    image
        .write(issue.table, table.as_bytes(), 0o600)
        .map_err(|error| Error::tree(module, "a table of the keyring's certificates", error))
}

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
        // Where the TPM opens it, its units use the TPM Software Stack; and
        // decision 0065's barrier, one file of one writer: laid by the SSH
        // step where the host key is sealed too.
        if way == Unlock::Tpm {
            libraries = libraries.using(systemd::tpm_stack());
            if !config.seals_its_host_key() {
                // With where the halt its failure makes says why.
                libraries =
                    systemd::Halted::carried(libraries.with(BARRIER_INPUT, "laid here"), config);
            }
        }
        let mut steps = vec![libraries];
        // Its units, for the way the vault opens at boot.
        let device_vault = config
            .device_vault_pool()
            .map(|pool| pool.name.value.as_str());
        let early = config.early_key_pool().map(|pool| pool.name.value.as_str());
        let failed = systemd::Failed::of(config);
        let keyboard = config.keyboard.value.as_str();
        let halted = systemd::Halted::of(config);
        let mut units = systemd::Failed::carried(
            Step::new(
                ID,
                "Write the units that run atomos-keyring",
                crate::limits::WRITES,
            )
            .declared("vault", at(vault))
            .with(UNLOCK, way.word())
            .with(
                DEVICE_VAULT,
                if device_vault.is_some() {
                    KEPT
                } else {
                    NOT_KEPT
                },
            ),
            config,
        );
        if let Some(pool) = device_vault {
            units = units.with(DEVICE_VAULT_POOL, pool);
        }
        if let Some(pool) = early {
            units = units.with(EARLY_POOL, pool);
        }
        // Where a unit of its halts the machine -- the early key's, the
        // barrier before the pools --, with where the halt says why.
        if halts(early, device_vault) {
            units = systemd::Halted::carried(units, config);
        }
        // The layout a person types the passphrase in, which the question
        // names.
        if way == Unlock::Passphrase {
            units = units
                .declared("keyboard", at(&config.keyboard))
                .with(KEYBOARD, keyboard);
        }
        for service in services(way, device_vault, early, halted, failed, keyboard) {
            for place in systemd::written_by(&service) {
                units = units.writes(place);
            }
        }
        if has_an_early_unit(way, early) {
            for place in ended_by() {
                units = units.writes(place);
            }
        }
        if way == Unlock::Passphrase {
            for place in systemd::watched_by(&serial_watch()) {
                units = units.writes(place);
            }
        }
        units = units.writes(Place::path(bus_directory()?.path()));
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
        let device_vault = match (
            step.inputs.get(DEVICE_VAULT).map(String::as_str),
            step.inputs.get(DEVICE_VAULT_POOL),
        ) {
            (Some(KEPT), Some(pool)) => Some(pool.as_str()),
            (Some(KEPT), None) => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: "a device vault kept on no pool, which the planner does not produce"
                        .to_owned(),
                });
            }
            _ => None,
        };
        let early = step.inputs.get(EARLY_POOL).map(String::as_str);
        // Read where a unit of its halts the machine; elsewhere none says it.
        let halted = if halts(early, device_vault) {
            systemd::Halted::declared(step)?
        } else {
            systemd::Halted::OnItsConsoles
        };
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
        for service in services(way, device_vault, early, halted, failed, keyboard) {
            systemd::install(build.image, ID, &service)?;
        }
        if has_an_early_unit(way, early) {
            systemd::point(build.image, &handed_over(way))?;
            systemd::point(build.image, &ended())?;
            wanted_at_boot(build)?;
        }
        if way == Unlock::Passphrase {
            systemd::watch(build.image, ID, &serial_watch())?;
        }
        tmpfiles::install(build.image, &bus_directory()?)
    }
}

/// The keyring module's one file among `tmpfiles.d(5)`'s,
/// `/etc/tmpfiles.d/atomos-keyring.conf`, written by the one writer of
/// such lines for a place in memory. Its one line,
/// `d /run/dbus 0755 root root -`, makes the system bus's directory
/// ([`atomos_program_manifest::BUS_DIRECTORY`]) at every start, by
/// systemd's tmpfiles (`systemd-tmpfiles-setup.service`), as
/// `dbus.socket` would make it: root's, `0755` -- `DirectoryMode=`'s
/// default (systemd.socket(5)), which every account connecting to the bus
/// passes through -- and never cleaned.
///
/// The keyring's `/run` is one of its own (decision 0327), into which its
/// unit binds the bus's directory, and the bind is made once, as the
/// keyring starts. Where the TPM opens the vault the keyring starts before
/// `sysinit.target`, and `dbus.socket` makes the directory only after it:
/// a bind left out where the directory was not there would leave the
/// keyring a `/run` in which the bus never appears, and its agent waiting
/// for it for good (the QEMU runs of 2026-12-28 on 62550bff816). So the
/// directory is there before the keyring starts, made by this rule, which
/// the keyring's unit is ordered after ([`TMPFILES`]); its socket the bus
/// makes in it when it listens, which the keyring's agent waits for by its
/// event (decision 0032 as amended 2026-12-28). Neither Debian's `dbus`
/// nor systemd's own rules make the directory (`dbus-daemon`'s
/// `/usr/lib/tmpfiles.d/dbus.conf` makes `/var/lib/dbus` alone, 1.16.2-2).
fn bus_directory() -> Result<tmpfiles::File, Error> {
    let mut file = tmpfiles::File::volatile(
        "keyring",
        "the system bus's directory, there before the keyring starts, which it is shown \
         whatever starts first (decision 0327 as amended 2026-12-28)",
    )?;
    let directory = Directory {
        place: tmpfiles::Place::volatile(atomos_program_manifest::BUS_DIRECTORY)?,
        mode: 0o755,
        user: "root".to_owned(),
        group: "root".to_owned(),
        setting: Setting::Always,
    };
    file.directory(directory)?;
    Ok(file)
}

/// systemd's unit that runs the rules of `tmpfiles.d(5)` at every start:
/// after the local filesystems, before `sysinit.target`.
const TMPFILES: &str = "systemd-tmpfiles-setup.service";

/// The input the way the vault opens is under: [`Unlock::word`].
const UNLOCK: &str = "unlock";

/// The input whether the machine keeps a device vault is under (Q-128):
/// [`KEPT`] or [`NOT_KEPT`].
const DEVICE_VAULT: &str = "device vault";

/// A device vault kept, on the first pool.
const KEPT: &str = "kept";

/// The input the pool the device vault is kept on is under, where it is
/// kept: whose record of what it was given the unit that tells the keyring
/// reads ([`record`]).
const DEVICE_VAULT_POOL: &str = "device vault's pool";

/// No device vault.
const NOT_KEPT: &str = "none";

/// The input the pool whose early key the early unit opens is under
/// (Q-399), where the first pool is encrypted.
const EARLY_POOL: &str = "early key of";

/// The input the keyboard layout is under, where a person types the
/// passphrase: the configuration's `keyboard`.
const KEYBOARD: &str = "keyboard";

/// The serial line's password agent, systemd's own, beside the console's.
const SERIAL_AGENT: &str = atomos_config::expectations::SERIAL_PASSWORD_AGENT;

/// systemd's agent that forwards a question for a passphrase to every
/// login, and stops the console's as it starts.
const WALL_AGENT: &str = "systemd-ask-password-wall.service";

/// Whether a unit of the keyring's halts the machine as it fails: the early
/// key's, where the first pool -- `early` -- is encrypted, and the barrier
/// before the pools, on a machine with a pool -- `device_vault`, where the
/// device vault is kept (roadmap M4.60).
fn halts(early: Option<&str>, device_vault: Option<&str>) -> bool {
    early.is_some() || device_vault.is_some()
}

/// The units that run the keyring for a vault that opens `way`: the
/// keyring's, keeping the device vault where it is kept -- on the pool
/// `device_vault` -- with the unit that tells the keyring what that pool's
/// record says of it and the device vault's gate; the vault's gate, failing as
/// `failed` says a failed check does on this machine; the early unit, where
/// the first pool -- `early` -- is encrypted, and wherever the TPM opens the
/// vault, which then opens its seal, before any pool is read, and hands the
/// keyring the unlock key (REQ-VAULT-117); the barrier before the pools, on a
/// machine with a pool (roadmap M4.60); each unit of them whose failure
/// halts the machine with where the halt says why, as `halted` says; and the
/// serial line's password agent, where a person types the passphrase -- in
/// the layout `keyboard`, which the question names.
///
/// None of the vault's own units starts in atomos Setup, which runs no
/// keyring and no vault (decision 0260 point 4), nor the early unit or the
/// barrier before the pools: each is kept out by its own condition
/// ([`systemd::outside_setup`]). The conditions of the units that pull them
/// in would not keep them out: an encrypted pool's early key unit, which
/// Setup's local filesystems pull in, requires the early unit, and its key
/// unit the vault's gate, which wants the keyring -- the early unit bound to
/// the keyring --; and systemd starts what a unit requires, wants or is bound
/// to whether or not that unit's own condition then skips it
/// (systemd.unit(5), Conditions). The early unit would find no seal it opens
/// there and halt Setup, the gate fail, and with it every unit that requires
/// it.
fn services(
    way: Unlock,
    device_vault: Option<&str>,
    early: Option<&str>,
    halted: systemd::Halted,
    failed: systemd::Failed,
    keyboard: &str,
) -> Vec<Service> {
    let mut services = vec![
        keyring(way, device_vault.is_some(), keyboard),
        opened(failed),
    ];
    if let Some(pool) = device_vault {
        services.extend([record(pool), kept()]);
    }
    for service in &mut services {
        service.conditions.push(systemd::outside_setup());
    }
    if has_an_early_unit(way, early) {
        services.push(early_unit(
            way,
            early,
            device_vault.is_some(),
            keyboard,
            halted,
        ));
    }
    if device_vault.is_some() {
        services.push(barrier(way, halted));
    }
    if way == Unlock::Passphrase {
        services.push(serial_agent());
    }
    services
}

/// What the keyring's and the early key's units share: root's
/// ([`Root::Vault`] or [`Root::EarlyKey`]), ready once the vault or the key
/// is open, or the keyring once it is known not to (`sd_notify`), never
/// started again -- no other way, and no retry -- and what they say on the
/// console as well: the cause and the way back, where it does not open
/// (Q-499, roadmap M7.34; decision 0031's halt replaced); the passphrase
/// imported from the hypervisor or asked of a person, local sockets alone
/// and no capability, none of the calls that need one or change what the
/// kernel grants it, a runtime directory its own, and nothing of its memory
/// swapped or dumped. Of `/run` one of its own, as every case of root's that
/// may open a local socket sees ([`Root::local_sockets`]): the password
/// agents' directory shown to write where a person is asked, and the
/// image's signed PCR policy to read where the TPM opens the vault: the
/// early unit opens the vault's seal by it, and the keyring holds a seal to
/// it to say why, where it was handed nothing, never opening one (decision
/// 0258 as amended 2026-12-29).
fn holding_a_key(mut program: ProgramManifest, case: Root, way: Unlock) -> ProgramManifest {
    program.kind = Kind::Notify;
    program.user = User::Root(case);
    program.restart = Restart::Never;
    // Where it does not open, the cause and the way back on the console as
    // well: somebody at the machine reads it there (Q-499).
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
            // Opened with the unlock key the early unit opened from the
            // seal and handed on, and never a question (Q-484, decision 0258
            // as amended 2026-12-29); where it was handed nothing, the seal
            // is loaded and held to the moment to say why -- never opened by
            // this program (REQ-VAULT-117): the TPM in its role, and the
            // image's signed PCR policy shown to read of its `/run`. A TPM
            // that does not answer holds `sysinit.target` up a minute at
            // most, then the unit fails, said: the start has a minute, as
            // the early unit's has.
            // Each file of the policy left out where it is not there:
            // `atomos-init` hands on what the UKI carries, and an image
            // that carries no policy hands on none
            // (`atomos_init::policy::Handed::Nothing`), which the program
            // says as the seal that does not open, naming the file. And the
            // sets of the vault's files `atomos-init` hands on from the ESPs'
            // machine record, which it tries before the seal of the ESP's
            // tree (decision 0304 §3): left out where none was handed, as on
            // a machine whose record was never begun.
            program = TpmRole::VaultOpener.granted(program);
            program.start_patience = Some(Patience::Span("1min"));
            program.own_run = Some(
                PCR_POLICY
                    .into_iter()
                    .chain([atomos_machine_record::handed::VAULTS])
                    .map(Shown::read)
                    .collect(),
            );
        }
        Unlock::Passphrase => {
            // A person at the console may be a while.
            program.start_patience = Some(Patience::APerson);
            program.own_run = Some(vec![Shown {
                needed: true,
                ..Shown::written(PASSWORD_QUESTIONS)
            }]);
        }
    }
    program
}

/// The unit of `program`, a program [`holding_a_key`] opened `way`: where
/// the TPM opens it, in the moment before `sysinit.target`, after `waited`
/// -- systemd's units that measure into a PCR before then, and what makes
/// the storage root key (decision 0258 as amended 2026-12-23) -- without
/// default dependencies, the unit module
/// saying what they would of a shutdown, as of every early unit.
fn holding(program: ProgramManifest, way: Unlock, waited: &[&str]) -> Service {
    let mut service = Service::declared(program);
    if way == Unlock::Tpm {
        service.ordering = systemd::Ordering::Early;
        service.after.extend(
            std::iter::once("tpm2.target")
                .chain(waited.iter().copied())
                .map(str::to_owned),
        );
        service.before.push("sysinit.target".to_owned());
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
/// long before a person typed. A vault that does not open leaves it
/// running, ready all the same (Q-499): what needs a secret stays down
/// behind the vault's gate ([`opened`]), the base serving on. After the
/// system bus,
/// NetworkManager's way to ask, so that it stops before the bus does
/// (systemd.unit(5): stopping is ordered in reverse) and its secret agent
/// never outlives the bus -- but for the TPM's way, which opens the vault
/// before `sysinit.target`, before the bus can start. After systemd's
/// tmpfiles, whichever way, which make the bus's directory the keyring is
/// shown before it starts ([`bus_directory`]; decision 0327 as amended
/// 2026-12-28).
fn keyring(way: Unlock, device_vault: bool, keyboard: &str) -> Service {
    let mut service = holding(
        manifest(way, device_vault, keyboard),
        way,
        &systemd::EARLY_TPM_UNITS,
    )
    .in_layer(Layer::Trust)
    .at_boot(
        Stage::MultiUser,
        "the vault is opened as the machine starts, and its secrets are asked of it at any \
             time",
    );
    // After the system bus but where the TPM opens the vault: that is
    // before `sysinit.target`, which the bus comes after, and an order after
    // the bus as well would be a cycle, which systemd breaks by dropping a
    // job.
    if way != Unlock::Tpm {
        service.after.push(crate::bus::UNIT.to_owned());
    }
    if way == Unlock::Passphrase {
        service.before = vec![WALL_AGENT.to_owned()];
    }
    // The bus's directory there as it starts, whichever way: made by
    // systemd's tmpfiles, which it wants and waits for
    // ([`bus_directory`]).
    service.after.push(TMPFILES.to_owned());
    service.wants.push(TMPFILES.to_owned());
    // The device vault's mount neither waited for nor wanted: the keyring
    // answers the vault the image carries from its start, NetworkManager's
    // secrets among it, and places the device vault once the start's two
    // units ask, each after that mount's job ([`placed_on_its_mount`]; the
    // coordinator's K3 of 2026-12-30).
    // Where the TPM opens the vault, the early unit opens its seal -- before
    // any pool is read -- and hands the keyring the unlock key (roadmap
    // M4.60, REQ-VAULT-117): waited for by the keyring, and wanted by the
    // target reached once the keyring runs ([`handed_over`]), never by the
    // keyring itself -- that target requires the keyring running, so a
    // keyring that wanted the unit that wants it would close a ring, whose
    // jobs keep each other past systemd's collection of a transaction's
    // garbage: a keyring started again by an unrelated start.
    if way == Unlock::Tpm {
        service.after.push(EARLY_UNIT.to_owned());
    }
    service
}

/// The device vault's mount, which [`record`] and [`kept`] want and are
/// ordered after: the keyring places the device vault at the first question
/// of either, once the mount's job has ended -- the pool's dataset mounted,
/// or its import failed, whose end alone `After=` waits for -- never at its
/// own start (the coordinator's K3 of 2026-12-30). Wanted, never required:
/// a mount that fails is the keyring's to refuse as not open, said by the
/// gate (D-20261230-0055).
fn placed_on_its_mount(service: &mut Service) {
    let mount = atomos_config::schema::storage::mount_point::mount_unit(DEVICE_VAULT_MOUNT);
    service.after.extend(mount.clone());
    service.wants.extend(mount);
}

/// atomos-keyring, as the build knows it (decision 0323): the program
/// [`keyring`]'s unit runs, asking under the layout `keyboard` where it
/// asks.
fn manifest(way: Unlock, device_vault: bool, keyboard: &str) -> ProgramManifest {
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
    );
    program.directories.runtime = vec![name.to_owned()];
    // A `/dev` of its own where it is granted no device: the TPM's way
    // grants it the TPM.
    program.private_devices = program.devices.is_empty();
    // The unlock key the early unit opened the vault with, where there is
    // one, given on its socket in its runtime directory (Q-399, decision
    // 0258 as amended 2026-12-23; roadmap M4.60), whichever way it opened
    // -- so that what it holds is taken and it ends, and the vault opens once
    // a start: a machine without one opens the vault itself, by a person or
    // the hypervisor's credential; on the TPM's way there is always one.
    program
        .own_run
        .get_or_insert_with(Vec::new)
        .push(Shown::read(atomos_config::schema::vault::EARLY_DIRECTORY));
    if device_vault {
        // Made by another unit, which may not have mounted it.
        program.writable.push(format!("-{DEVICE_VAULT_MOUNT}"));
    }
    program
}

/// The vault's gate (Q-499, roadmap M7.34): `atomos-keyring opened`, once
/// the keyring is ready, ends well where the keyring made its socket that
/// gives secrets, which it makes where the vault opened alone; ends with
/// [`MEASURED_STATE_CHANGED`], declared its success, where the machine's
/// measured state keeps the vault shut -- the one cause that is never the
/// version's --; and fails for every other, as `failed` says a failed check
/// does on this machine: a version on trial falls back to the one before,
/// which may well open the vault (the coordinator's ruling of 2026-12-24).
/// A oneshot that stays active: what requires it, conditioned on that
/// socket, starts exactly where the vault is open. Root's
/// ([`Root::VaultOpened`]), as that socket is in a directory root's alone;
/// no socket of its own, and no network. Started once a boot, its verdict
/// standing ([`Restart::OnceABoot`]): a start requested for each connection
/// to a socket that starts a unit behind it runs nothing again. It wants the
/// keyring rather than requiring it, so that a keyring stopped or started
/// again takes nothing down that already has its secret.
fn opened(failed: systemd::Failed) -> Service {
    let mut program = ProgramManifest::new(
        OPENED_UNIT.trim_end_matches(".service"),
        "Hold back what needs a secret of this machine's vault until it is open",
    )
    .program(&atomos_programs::KEYRING, &["opened"]);
    program.kind = Kind::Standing;
    program.restart = Restart::OnceABoot;
    program.user = User::Root(Root::VaultOpened);
    program.network = Network::None;
    program.private_devices = true;
    program.refused_calls = vec![SystemCalls::Privileged, SystemCalls::Resources];
    program.declared_status = Some(MEASURED_STATE_CHANGED);
    program.failing = Failing::from(failed);
    // One look at a path.
    program.limits.time = Some(GATE_LIMIT.to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Trust).at_boot(
        Stage::MultiUser,
        "what needs a secret of the vault is held back at every start until the vault is open",
    );
    service.wants = vec![KEYRING_UNIT.to_owned()];
    service.after = vec![KEYRING_UNIT.to_owned()];
    service
}

/// How long the vault's gate may take: one look at a path.
const GATE_LIMIT: &str = "10s";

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

/// How long the unit that reads the device vault's record may take: the
/// record read, and where it plans the device vault, a file written and
/// flushed by the keyring, at the one start that makes it, which a slow
/// disk never cuts short.
const RECORD_LIMIT: &str = "1min";

/// The unit that reads the device vault's entry in the record of what its
/// pool `pool` was given and tells the keyring what it says (decision 0033
/// as amended 2026-12-27; the coordinator's rulings of 2026-12-29):
/// `atomos-pools vault <pool> <dataset>`, which says `make` where the
/// record holds it planned -- the pool's creation plans it -- and records
/// it made once the keyring made it or holds it, `lost` where the record
/// holds it made or has no entry of it, and nothing where the record says
/// nothing: the keyring takes silence for not known, never for a loss. The
/// one program that reads and writes the record, so that no fact of it is
/// laid anywhere else. After the keyring, once it is ready, and only where
/// the vault is open, as every unit that needs it. Root's in the machine's
/// user namespace ([`Root::DeviceVaultRecord`]), where alone ZFS answers,
/// with the right to administer and `/dev/zfs` alone of the devices, shown
/// the one socket of the keyring's it tells at, and refused the calls that
/// need a capability and those that change what the kernel grants it, as
/// the keyring's own units are: ZFS asks its one capability on the ioctls
/// of `/dev/zfs`, which are none of them. A oneshot that stays
/// active, started once a boot; failing, said, where the keyring does not
/// answer or the record is not written -- nothing falls back for it.
fn record(pool: &str) -> Service {
    let dataset = format!(
        "{pool}/{}",
        atomos_config::schema::vault::DEVICE_VAULT_DATASET
    );
    let mut program = ProgramManifest::new(
        RECORD_UNIT.trim_end_matches(".service"),
        "Tell the keyring what this machine's pool records of its device vault",
    )
    .program(&atomos_programs::POOLS, &[VAULT_ACT, pool, &dataset]);
    program.kind = Kind::Standing;
    program.restart = Restart::OnceABoot;
    program.user = User::Root(Root::DeviceVaultRecord);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    program.network = Network::Unix;
    program.refused_calls = vec![SystemCalls::Privileged, SystemCalls::Resources];
    program.failing = Failing::Said;
    program.own_run = Some(vec![Shown::read(DECIDED)]);
    program.limits.time = Some(RECORD_LIMIT.to_owned());
    // Its profile's trace is whole -- libzfs's reads of the module beside
    // `/dev/zfs` and the keyring's one socket -- and it runs under it, never
    // unconfined (roadmap M4.9).
    program.apparmor = Enforcement::Enforced;
    let mut service = Service::declared(program).in_layer(Layer::Trust).at_boot(
        Stage::MultiUser,
        "the device vault's entry in its pool's record is told the keyring once a start",
    );
    gated(&mut service);
    placed_on_its_mount(&mut service);
    service
}

/// The act of `atomos-pools` that reads the device vault's entry and tells
/// the keyring (`atomos_pools_model::acts::Act::Vault`).
const VAULT_ACT: &str = "vault";

/// The device vault's gate (D-20261225-0413-3): `atomos-keyring kept`, once
/// the unit that reads its pool's record had its turn ([`record`]), ends
/// well where the keyring keeps it, and with [`DEVICE_VAULT_REFUSED`],
/// declared its success, where it is refused -- lost, not made, not open,
/// or not known --
/// which the keyring says then, once, at the error level on the console and
/// in the journal. What hands the keyring something to keep, or is given an
/// entry of the device vault's, requires it and is conditioned on the
/// device vault open ([`atomos_config::schema::vault::KEPT`]), by the unit
/// module's rule and the SSH module's agent and server: none of it starts
/// where the device vault is refused -- skipped, never failed, so that a
/// version on trial is not taken for the cause: a device vault lost is no
/// version's, and the version before finds it lost as well -- and
/// everything else runs. It fails where the keyring does not answer. No
/// device.
fn kept() -> Service {
    let mut program = ProgramManifest::new(
        KEPT_UNIT.trim_end_matches(".service"),
        "Hold back what takes from this machine's device vault until it is kept",
    )
    .program(&atomos_programs::KEYRING, &[KEPT_ASKED]);
    asking(&mut program);
    program.private_devices = true;
    // Its profile's trace is whole -- the keyring's one socket it asks at --
    // and it runs under it, never unconfined (roadmap M4.9).
    program.apparmor = Enforcement::Enforced;
    let mut service = Service::declared(program).in_layer(Layer::Trust).at_boot(
        Stage::MultiUser,
        "what takes from the device vault is held back at every start until it is kept",
    );
    gated(&mut service);
    placed_on_its_mount(&mut service);
    service.wants.push(RECORD_UNIT.to_owned());
    service.after.push(RECORD_UNIT.to_owned());
    service
}

/// The device vault's gate's verb (`atomos_keyring::decided::KEPT`).
const KEPT_ASKED: &str = "kept";

/// What [`kept`] holds to: a oneshot that stays active, started
/// once a boot, ending with [`DEVICE_VAULT_REFUSED`] -- declared its
/// success -- where the keyring refuses the device vault, root's
/// ([`Root::DeviceVault`]) with local sockets alone, a PID namespace of its
/// own, shown
/// the one socket of the keyring's it asks at ([`DECIDED`]), no capability
/// and none of the calls that need one, and the gate's time.
fn asking(program: &mut ProgramManifest) {
    program.kind = Kind::Standing;
    // A refusal is the machine's state, never the version's: declared the
    // unit's success, what needs the device vault skipped by its condition.
    program.declared_status = Some(DEVICE_VAULT_REFUSED);
    program.restart = Restart::OnceABoot;
    program.user = User::Root(Root::DeviceVault);
    program.network = Network::Unix;
    program.refused_calls = vec![SystemCalls::Privileged, SystemCalls::Resources];
    program.failing = Failing::Said;
    program.own_run = Some(vec![Shown::read(DECIDED)]);
    program.limits.time = Some(GATE_LIMIT.to_owned());
}

/// What [`record`] and [`kept`] are ordered by: after the keyring, which they
/// want, and only where the vault opened -- the vault's gate required and
/// the keyring's socket that gives secrets there -- as every unit that
/// needs a secret of it.
fn gated(service: &mut Service) {
    service.wants = vec![KEYRING_UNIT.to_owned()];
    service.requires = vec![OPENED_UNIT.to_owned()];
    service.after = vec![KEYRING_UNIT.to_owned(), OPENED_UNIT.to_owned()];
    service
        .conditions
        .push(("ConditionPathExists".to_owned(), GIVE.to_owned()));
}

/// The early unit (Q-399): `atomos-keyring early`, opening the vault the way
/// it opens -- `way` -- before the local filesystems are mounted, deriving
/// the early key from the unlock key that opened it and giving it to the
/// unit that loads it into the datasets of the pool `pool` -- where the
/// state pool is encrypted, and `None` where it is not -- and giving the
/// keyring the unlock key, so that a start opens the vault once. Nothing is
/// read from the pool: the key is kept nowhere. A `/dev` of its own where it
/// is granted no device: the TPM's way grants it the TPM, whose seal it
/// opens -- the one unit that does (REQ-VAULT-117). An unlock key the TPM
/// opens, or a passphrase the hypervisor handed over, needs no person: the
/// start has a minute. Where
/// the machine's measured state keeps the vault shut, it ends with
/// [`MEASURED_STATE_CHANGED`], declared its success, and the unit that
/// loads the key is not started, by its condition on the socket that gives
/// it (Q-499).
///
/// Where the TPM opens the vault it opens the seal before any pool is read
/// -- before the barrier that ends the moment it opens in, which every
/// pool's creation and import wait for ([`barrier`], roadmap M4.60) -- and
/// so it is written for a machine with a pool whether the pool is
/// encrypted or not. On the passphrase's and the hypervisor's ways nothing
/// of the vault is sealed to the moment, and it starts once its pool is
/// imported: a pool that is not there asks nobody for a passphrase, nor
/// holds a key for nothing.
///
/// Where the TPM opens the vault of a machine with a pool -- `barred`, the
/// barrier there -- it runs once a start: not where the barrier's directory
/// is ([`POOLS_PHASE_DIRECTORY`]), made as the barrier starts, after it, and
/// kept until the machine stops. A later start of it -- the keyring's
/// restart, which restarts the target that wants it ([`handed_over`]), or
/// the early key's unit started again, which requires it -- is skipped, which is no failure: it would ask the TPM
/// after the moment its seal opens in, be refused, and stop the machine.
/// The keyring started again is handed nothing then, and says so, opening
/// no seal itself; the early key's unit finds no socket and is skipped too.
/// On the passphrase's and the hypervisor's ways it starts after the pool's
/// import, so after the barrier, and asks nothing of the TPM: no condition.
/// Without a pool there is no barrier, and systemd's own `sysinit` phase
/// ends the moment: a later start is refused by the TPM and fails,
/// stopping nothing (no [`Failing::Halts`] without an early key). Where an
/// early key is derived its failure halts the machine, which says why as
/// `halted` says.
fn early_unit(
    way: Unlock,
    pool: Option<&str>,
    barred: bool,
    keyboard: &str,
    halted: systemd::Halted,
) -> Service {
    let name = EARLY_UNIT.trim_end_matches(".service");
    let mut arguments = asking_under(way, keyboard);
    arguments.extend(["early", way.word()]);
    if pool.is_none() {
        arguments.push(atomos_vault::WITHOUT_EARLY_KEY);
    }
    let what = if pool.is_some() {
        "Derive this machine's early key, which its vault needs first (Q-399)"
    } else {
        "Open this machine's vault before any pool is read, for the keyring"
    };
    let mut program = holding_a_key(
        ProgramManifest::new(name, what).program(&atomos_programs::KEYRING, &arguments),
        Root::EarlyKey,
        way,
    );
    if pool.is_some() {
        // The early key that does not open leaves the encrypted journal's
        // dataset unmounted, and journald would write beneath it: storage's
        // own failure, which stops the machine (decision 0152 §7 and its
        // Consequences) -- but where the machine's measured state keeps the
        // vault shut, which ends it with the status declared its success
        // (Q-499). Without an early key nothing waits for it but the
        // keyring, which opens the vault by its own way where it was given
        // nothing -- on the TPM's, says why the seal stays shut, never
        // opening it -- and runs without it where it does not open (Q-499).
        program.failing = Failing::Halts;
    }
    program.private_devices = program.devices.is_empty();
    // Stopped by `SIGTERM`, which ends it by its default action -- it runs
    // among the machine's processes --, and what is left killed five
    // seconds after, never a minute and a half with its keys in memory
    // ([`ended`]).
    program.stopped = Stopped::WithinSeconds;
    program.declared_status = Some(MEASURED_STATE_CHANGED);
    if way != Unlock::Passphrase {
        program.start_patience = Some(Patience::Span("1min"));
    }
    program.directories.runtime = vec![
        atomos_config::schema::vault::EARLY_DIRECTORY
            .trim_start_matches("/run/")
            .to_owned(),
    ];
    // Before the pools, after what the opening needs alone
    // ([`systemd::BEFORE_THE_POOLS`]).
    let mut service = holding(program, way, &systemd::BEFORE_THE_POOLS).in_layer(Layer::Storage);
    if let Some(pool) = pool {
        service.before.push(EARLY_KEY_UNIT.to_owned());
        if way != Unlock::Tpm {
            let imported = import_unit(pool);
            service.after.push(imported.clone());
            service.requires = vec![imported];
        }
    }
    service.ordering = systemd::Ordering::Early;
    // Nothing of the vault's in atomos Setup, whose start measures another
    // PCR 11 than the one the seal's policy is signed for, and where no
    // vault is open (the setup module): the mounts that need the early key
    // pull it in there as well, and are kept from starting themselves.
    service.conditions = vec![systemd::outside_setup()];
    if way == Unlock::Tpm && barred {
        service.conditions.push((
            "ConditionPathExists".to_owned(),
            format!("!{POOLS_PHASE_DIRECTORY}"),
        ));
    }
    // The unlock key it holds for the keyring is held no longer than the
    // keyring runs (`BindsTo=`, systemd.unit(5)): a keyring that fails, or
    // is stopped, stops this unit at once, its key with it -- and with no
    // order after it, which would be a cycle, a keyring yet to start stops
    // nothing; one whose start ends without it running ever stops it by
    // the target reached once it runs, which fails then ([`handed_over`],
    // [`ended`]). The keyring starts after the local filesystems -- after the
    // system bus, or, where the TPM opens the vault, after the device
    // vault's mount --, the encrypted journal's among them, whose key this
    // unit gave before: nothing of the early key is cut short so.
    service.bound_to = vec![KEYRING_UNIT.to_owned()];
    // Where its failure halts the machine, where the halt says why.
    service.halted = pool.map(|_| halted);
    service
}

/// Whether the keyring module writes the early unit, for a vault that opens
/// `way` where the first pool -- `early` -- is encrypted or not: where an
/// early key is derived, and wherever the TPM opens the vault.
fn has_an_early_unit(way: Unlock, early: Option<&str>) -> bool {
    early.is_some() || way == Unlock::Tpm
}

/// The target reached once the keyring runs ([`EARLY_HANDED_TARGET`]),
/// whose failure starts [`ended`]: `BindsTo=` stops the early unit where a
/// keyring that ran stops, never where one never ran -- a start skipped
/// counts as failed to `Requisite=`. Where the TPM opens the vault it wants
/// the early unit, which the keyring waits for and wants no more.
fn handed_over(way: Unlock) -> systemd::Point<'static> {
    systemd::Point {
        name: EARLY_HANDED_TARGET,
        description: "The keyring running, which the early unit held the vault's unlock key for",
        wants: &[EARLY_UNIT][..usize::from(way == Unlock::Tpm)],
        requisite: &[KEYRING_UNIT],
        after: &[KEYRING_UNIT],
        conflicts: &[],
        on_failure: &[EARLY_ENDED_TARGET],
        because: "the point the early unit's keys are held to: reached once the keyring runs",
        comment: &[
            "Without default dependencies: multi-user.target, which wants it, is ordered after",
            "it by none, and waits for the keyring no more than before. A later start of",
            "multi-user.target -- an isolate by hand, or Enter in the emergency mode, which",
            "starts default.target again -- tries the keyring and this target again, and",
            "where the keyring then does not run, ends the early unit again: meant, a person's",
            "own try. Nothing of atomos starts multi-user.target by itself, on a timer or an",
            "update. A soft reboot keeps /run and the TPM's PCRs: where the TPM opens the vault",
            "the early unit is skipped then, as the moment its seal opens in is over, the",
            "keyring is handed nothing, and the vault stays shut, said on the console; a full",
            "restart, the machine started again, opens it.",
        ],
    }
}

/// The target whose start stops the early unit ([`EARLY_ENDED_TARGET`],
/// `Conflicts=`): started where [`handed_over`] fails.
fn ended() -> systemd::Point<'static> {
    systemd::Point {
        name: EARLY_ENDED_TARGET,
        description: "The early unit ended, as the keyring's start ended without a running keyring",
        wants: &[],
        requisite: &[],
        after: &[],
        conflicts: &[EARLY_UNIT],
        on_failure: &[],
        because: "what stops the early unit where the keyring it held the unlock key for never ran",
        comment: &[
            "The early unit's keys end with its process: held in secret memory, no descriptor",
            "of which leaves it -- it writes the keys' bytes on its socket, starts no child, and",
            "hands systemd no descriptor to keep -- so its end frees their pages, which the",
            "kernel zeroes as it frees any (init_on_free=1, claimed of the kernel's line). It",
            "runs among the machine's processes, no PID namespace of its own, so SIGTERM ends",
            "it by its default action at once; what does not end is killed five seconds after.",
        ],
    }
}

/// The drop-in by which `multi-user.target`, which wants the keyring, wants
/// [`handed_over`] too.
const WANTED_AT_BOOT: &str = "20-atomos-early-handed";

/// [`handed_over`] wanted by `multi-user.target` ([`WANTED_AT_BOOT`]).
fn wanted_at_boot(build: &mut Build<'_>) -> Result<(), Error> {
    systemd::change(
        build.image,
        &systemd::Changed {
            unit: Stage::MultiUser.target(),
            name: WANTED_AT_BOOT,
            slice: None,
            because: &[
                "the point the early unit's keys are held to, wanted where the keyring is: its",
                "failure, the keyring's start ended without a running keyring, ends the early unit.",
            ],
            description: None,
            requires: &[],
            after: &[],
            bound_to: &[],
            wants: &[EARLY_HANDED_TARGET],
            part_of: &[],
            start_before: &[],
            start: &[],
            then: &[],
            stop: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            reloaded: &[],
            reload_cleared: false,
        },
    )
}

/// What [`handed_over`], [`ended`] and [`wanted_at_boot`] write.
fn ended_by() -> [Place; 3] {
    [
        systemd::point_by(EARLY_HANDED_TARGET),
        systemd::point_by(EARLY_ENDED_TARGET),
        Place::path(format!(
            "{}/{}.d/{WANTED_AT_BOOT}.conf",
            systemd::DIRECTORY,
            Stage::MultiUser.target()
        )),
    ]
}

/// The barrier before the pools (roadmap M4.60; decision 0065 as amended
/// 2026-12-29): [`POOLS_PHASE`] measured into PCR 11 by systemd's own
/// `systemd-pcrextend`, as systemd's own barrier measures `sysinit`, once
/// every unit of systemd's that measures into a PCR before it has -- and,
/// where the TPM opens the vault, once the early unit has opened its seal --
/// and before any pool is created or imported, each of which requires it
/// and waits for it ([`atomos_config::schema::vault::BARRIER_UNIT`]). So the
/// moment the image's signed PCR policy opens the vault's seal in is over
/// before the machine reads storage nobody signed: whatever a pool on the
/// disks does to the kernel as it is read meets a TPM that opens the seal
/// for nobody, root included. Where it cannot measure, the moment stays
/// open while the pools are read, so the machine stops
/// (`FailureAction=halt`), as at `sysinit`'s barrier.
///
/// Asked of systemd's measuring service over Varlink
/// ([`atomos_program_manifest::PCR_EXTENSION`], `varlinkctl call`) rather
/// than run here: systemd-pcrextend appends each measurement to systemd's
/// record with the boot's identifier, which it reads from `/proc/sys` --
/// hidden by the baseline's `ProcSubset=pid` -- after it has marked the
/// record as being written (the sticky bit, systemd 257), so run in this
/// unit's walls it measured, left the record marked unfinished and every
/// later measurement unrecorded, `sysinit`'s among them (seen under QEMU,
/// 2026-12-29); and in a PID namespace of its own it takes itself for a
/// container's, and `--graceful` measures nothing and succeeds. The
/// service runs in systemd's own unit for it, among the machine's
/// processes, and answers with the measurement made or its error, which
/// fails this unit. Where systemd's stub did not measure the image there is
/// no moment to end (`ConditionSecurity=measured-uki`, as the service's
/// socket has). Root's ([`Root::Barrier`]): the service answers root alone.
/// Never in atomos Setup, where no pool is read. Its failure halts the
/// machine, which says why as `halted` says (decision 0269 point 3).
fn barrier(way: Unlock, halted: systemd::Halted) -> Service {
    // The method's parameters as one JSON object, written by the one JSON
    // (decision 0007 as amended): `{"pcr":11,"text":"atomos-pools"}`.
    let extension = atomos_json::json!({"pcr": 11, "text": POOLS_PHASE}).to_string();
    let mut program = ProgramManifest::new(
        BARRIER_UNIT.trim_end_matches(".service"),
        "Measure the phase atomos-pools into PCR 11 before any pool is read",
    )
    .running(&[
        VARLINKCTL,
        "call",
        atomos_program_manifest::PCR_EXTENSION,
        EXTEND_METHOD,
        &extension,
    ]);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Barrier);
    program.network = Network::Unix;
    program.failing = Failing::Halts;
    program.standard_error = Output::JournalAndConsole;
    program.limits.time = Some(BARRIER_LIMIT.to_owned());
    // Its own profile, from this manifest, enforced from its first start and
    // loaded by its own loader before it (the coordinator's ruling of
    // 2026-12-30 00:38, D-20261230-0038-3): `varlinkctl`, the libraries
    // every program reads, and the measuring service's socket, which the
    // profile grants a case that asks for a measurement
    // (`Root::asks_for_a_measurement`). It never runs unconfined: where the
    // profile is not loaded, systemd does not start it, and the pools wait.
    program.apparmor = Enforcement::Enforced;
    // `varlinkctl` asks the kind of what no mount of its namespace holds as
    // it ends, once for its own PID namespace and once for its own `/run`
    // (under QEMU, 2026-12-30): read where its profile attaches such names,
    // and nowhere else (the coordinator's ruling of 2026-12-30 14:55).
    program.disconnected = Some(Disconnected::SystemdAtItsEnd);
    // A directory of its own, root's alone, made by systemd as it starts and
    // kept until the machine stops, whatever stops it -- its socket's stop
    // among them, which it requires: the mark that the moment is over, by
    // which the early unit runs once a start ([`early_unit`]). It writes
    // nothing there.
    program.directories.runtime =
        vec![POOLS_PHASE_DIRECTORY.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = Preserved::Yes;
    program.directories.alone.runtime = true;
    let mut service = Service::declared(program).in_layer(Layer::Storage);
    service.ordering = systemd::Ordering::Early;
    service.requires = vec![MEASURING_SOCKET.to_owned()];
    service.after = ["tpm2.target", MEASURING_SOCKET]
        .into_iter()
        .chain(systemd::BEFORE_THE_POOLS)
        .chain((way == Unlock::Tpm).then_some(EARLY_UNIT))
        .map(str::to_owned)
        .collect();
    service.conditions = vec![
        ("ConditionSecurity".to_owned(), "measured-uki".to_owned()),
        systemd::outside_setup(),
    ];
    // Its failure halts the machine, which says why as `halted` says.
    service.halted = Some(halted);
    service
}

/// systemd's client of a Varlink service, which calls a method and fails
/// where the service answers with an error.
const VARLINKCTL: &str = "/usr/bin/varlinkctl";

/// The method of systemd's measuring service that extends a PCR by a text
/// (`io.systemd.PCRExtend`, systemd 257: `pcr`, and `text` or `data`).
const EXTEND_METHOD: &str = "io.systemd.PCRExtend.Extend";

/// The socket unit of systemd's measuring service, which listens on
/// [`atomos_program_manifest::PCR_EXTENSION`] before `sockets.target`,
/// after `tpm2.target`, where systemd's stub measured the image.
const MEASURING_SOCKET: &str = "systemd-pcrextend.socket";

/// How long the barrier may take: one extension of one PCR, which a TPM that
/// does not answer holds no longer.
const BARRIER_LIMIT: &str = "1min";

/// The serial line's password agent, systemd's own, beside the console's
/// (Q-115): run once for the questions there are, while there are any --
/// not watching the whole uptime (archreview-r21) -- and started by
/// [`serial_watch`]. Root's ([`Root::PasswordAgent`]), with the line its
/// one device and local sockets alone; of `/run` one of its own, in which it sees
/// the password agents' directory alone: the questions there, and the
/// sockets the keyring and the early key are answered on beside them.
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
    program.own_run = Some(vec![Shown {
        needed: true,
        ..Shown::read(PASSWORD_QUESTIONS)
    }]);
    Service::declared(program).in_layer(Layer::Trust)
}

/// What starts the serial line's password agent: a question in
/// [`PASSWORD_QUESTIONS`], watched from the keyring's start on -- systemd's own wall
/// agent is started so as well -- where the first serial line is there and
/// the kernel's console is not it: a virtual machine's, and the test image's
/// made from one, where the console's agent already asks there, and two on
/// one line would ask twice.
/// The conditions are the path unit's: a service skipped by its own would
/// leave the question there, and the path unit starting it again at once.
/// A question answered on the console is taken back, and the agent stops
/// asking for it. Never in atomos Setup, where the keyring that wants it is
/// skipped ([`services`]) and nothing of the vault asks.
fn serial_watch() -> Watch<'static> {
    Watch {
        service: SERIAL_AGENT,
        description: "Ask on the serial line while the system asks for a password",
        file: PASSWORD_QUESTIONS,
        watched: Watched::HoldsOne,
        conditions: &[
            ("ConditionKernelCommandLine", "!console=ttyS0"),
            ("ConditionPathExists", "/dev/ttyS0"),
            systemd::OUTSIDE_SETUP,
        ],
        wanted_by: KEYRING_UNIT,
    }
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

    use atomos_config::accounts::{MACHINE_PIDS, STOP_ANSWERED};
    use atomos_config::schema::Config;
    use atomos_config::schema::vault::{
        EARLY_UNIT, KEPT_UNIT, KEYRING_UNIT, OPENED_UNIT, RECORD_UNIT, Unlock,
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

    use super::{
        DEVICE_VAULT, EARLY_POOL, Issue, KEPT, Keyring, NOT_KEPT, REASON_WIDTH, UNLOCK, barrier,
        early_unit, holding_a_key, keyring, reason, serial_watch, services,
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
                (keyring(way, false, LAYOUT), Root::Vault),
                (keyring(way, true, LAYOUT), Root::Vault),
                (
                    early_unit(
                        way,
                        Some("data"),
                        true,
                        LAYOUT,
                        crate::systemd::Halted::OnItsConsoles,
                    ),
                    Root::EarlyKey,
                ),
                (
                    early_unit(
                        way,
                        None,
                        true,
                        LAYOUT,
                        crate::systemd::Halted::OnItsConsoles,
                    ),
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

    /// The units `services(way, device_vault, early, halted, failed, LAYOUT)` names -- the
    /// device vault, where it is kept, on the pool `data` -- installed
    /// into an empty image, and the serial line's agent's path unit where a
    /// person types the passphrase, as the step writes them: the vault's
    /// gate failing said, as on a machine no administrator signs versions
    /// for, unless `falls_back`; the early key's halt said on the machine's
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
            LAYOUT,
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
        // A vault that does not open stops nothing else.
        assert!(set(unit, "FailureAction").is_empty(), "{unit}");
        assert!(set(unit, "OnFailure").is_empty(), "{unit}");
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
    /// amends it, with decisions 0067 and 0078 -- on a machine an
    /// administrator signs versions for, the vault's gate that fails starts
    /// the updater's fallback, which starts the version before where this
    /// one is on trial; the keyring stays up and starts nothing; the early
    /// key still stops the machine, storage's own failure. Technique:
    /// equivalence partitioning over the ways a vault opens, the fallback
    /// asked. Oracle: systemd.unit(5) --
    /// `OnFailure=` starts its units as the unit enters the failed state --
    /// and decision 0152's Consequences.
    #[test]
    fn the_vault_s_gate_falls_back_where_versions_are_signed_and_the_early_key_halts() {
        for way in AT_BOOT {
            let image = installed_failing(way, true, Some("data"), true);
            let gate = unit(&image, OPENED_UNIT);
            assert_eq!(
                set(&gate, "OnFailure"),
                ["OnFailure=atomos-update-fallback.service"],
                "{gate}"
            );
            assert!(set(&gate, "FailureAction").is_empty(), "{gate}");
            let keyring = unit(&image, "atomos-keyring.service");
            assert!(set(&keyring, "OnFailure").is_empty(), "{keyring}");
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

    /// Verifies: REQ-VAULT-367. Requirement: decision 0152 §7 as amended
    /// 2026-12-29 -- the keyring's failure starts the fallback rather than
    /// stopping the machine: the early unit that holds the unlock key for it
    /// stops with it (`BindsTo=`), and ends inactive, never failed, so that
    /// its `FailureAction=halt` does not fire. Technique: decision table over
    /// the ways a vault opens at boot -- the unit bound to the keyring on
    /// every way, in the machine's PID namespace, and its stop a clean
    /// one. Oracle: systemd.service(5) -- `SIGTERM`, the stop's signal
    /// where `KillSignal=` is not set (systemd.kill(5)), is a clean exit for
    /// a unit that is not a oneshot, and `SuccessExitStatus=` only adds to
    /// what is clean -- `pid_namespaces(7)` -- the first process of a PID
    /// namespace of its own is sent only the signals it handles, so the unit
    /// shares the machine's -- systemd.unit(5) (`BindsTo=`, `FailureAction=`,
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
            // The halt, which a failure alone takes.
            assert_eq!(
                set(&early, "FailureAction"),
                ["FailureAction=halt"],
                "{early}"
            );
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
            // After the bus and nothing of a pool -- and, for the TPM, after every
            // unit of systemd's that measures into a PCR before
            // sysinit.target and after nothing of the bus's, which comes
            // after sysinit.target: one directive, every unit.
            let after = match way {
                Unlock::Tpm => {
                    "After=tpm2.target systemd-tpm2-setup-early.service \
                     systemd-tpm2-setup.service systemd-pcrmachine.service \
                     systemd-pcrfs-root.service systemd-tmpfiles-setup.service atomos-early-unlock.service"
                }
                Unlock::Hypervisor => "After=dbus.service systemd-tmpfiles-setup.service",
                Unlock::Passphrase => {
                    "After=dbus.service systemd-tmpfiles-setup.service keyboard-setup.service"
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
                // Ready once the key is open, and a key that does not open
                // stops the machine, the reason on its console: storage's own
                // failure (decision 0152), in the storage layer's slice --
                // but with the status declared its success where the
                // machine's measured state keeps it shut (Q-499).
                "Type=notify".to_owned(),
                "Restart=no".to_owned(),
                "FailureAction=halt".to_owned(),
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
            // Ended by a shutdown, as every early unit is.
            assert!(holds(&unit, "Conflicts=shutdown.target"), "{unit}");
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
    /// it, the keyring wanting it no more, its stop within seconds.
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
                assert_eq!(
                    set(&early, "TimeoutStopSec"),
                    ["TimeoutStopSec=5s"],
                    "{early}"
                );
                assert!(set(&early, "PrivatePIDs").is_empty(), "{early}");
                assert!(set(&early, "KillSignal").is_empty(), "{early}");
                assert!(set(&early, "FileDescriptorStoreMax").is_empty(), "{early}");
                assert_eq!(set(&early, "BindsTo"), [format!("BindsTo={KEYRING_UNIT}")]);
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
                        .read(super::bus_directory().expect("the file").path())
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
}
