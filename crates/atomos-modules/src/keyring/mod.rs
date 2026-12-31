// SPDX-License-Identifier: Apache-2.0

//! `keyring` -- what `atomos-keyring`, the open vault on a running machine
//! ([decision 0031](../../../../docs/decisions/0031-the-vault-opened-at-boot.md)),
//! needs of the image: the libraries it is linked against, from Debian
//! ([decision 0039](../../../../docs/decisions/0039-linked-against-debian.md)).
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
//!   the datasets it opens shut, and nothing else, failing as the vault's
//!   gate does -- or ending with the status declared its success where the
//!   machine's measured state keeps it shut -- never halting (Q-499);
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

use std::collections::BTreeSet;

use atomos_config::layers::Layer;
use atomos_config::machine::Subsystem;
use atomos_config::schema::storage::{EARLY_KEY_UNIT, import_unit};
use atomos_config::schema::vault::{
    BARRIER_UNIT, DECIDED, DEVICE_VAULT_MOUNT, DEVICE_VAULT_REFUSED, EARLY_ENDED_TARGET,
    EARLY_HANDED_TARGET, EARLY_UNIT, GIVE, IMPORTED, KEPT_UNIT, KEYBOARD_OPTION, KEYRING_UNIT,
    MEASURED_STATE_CHANGED, NETWORKS_DIRECTORY, OPENED_UNIT, POOLS_PHASE, POOLS_PHASE_DIRECTORY,
    RECORD_UNIT, Unlock,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Capability, Device, Disconnected, Enforcement, Failing, Kind, Network, Output,
    PASSWORD_QUESTIONS, PCR_POLICY, Patience, Preserved, ProgramManifest, Restart, Root, Shown,
    SystemCalls, User,
};
use atomos_vault::CREDENTIAL_TABLES;

use crate::apt::{self, Request};
use crate::systemd::{self, Service, Stage, TpmRole, Watch, Watched};
use crate::tmpfiles::{self, Directory, Setting};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("keyring");

/// Debian's packages of the libraries the program is linked against, beside
/// the C library every image has: OpenSSL, which the vault derives, opens and
/// seals with (decision 0040); and the TPM Software Stack -- ESAPI, its
/// marshalling and the response codes, over atomos's own transmission
/// interface to `/dev/tpmrm0` --, which it opens the vault's seal through
/// (decision 0074 as amended 2026-12-23): one program, built once, for
/// every way a vault opens. The stack comes whole, the device's TCTI with
/// it ([`systemd::TPM_STACK`]), for systemd's measurements the vault's
/// barrier waits for (decision 0065). NetworkManager is answered through
/// atomos's own D-Bus client, which links nothing (decision 0150).
pub const LINKS: [&str; 5] = [
    "libssl3t64",
    systemd::TPM_STACK[0],
    systemd::TPM_STACK[1],
    systemd::TPM_STACK[2],
    systemd::TPM_STACK[3],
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
        // The unit that says the keyring's end, before the keyring's own: it
        // reads the tables alone, so every step that reads what it writes
        // waits for it -- a desktop's faces among them -- and the keyring's
        // units, which read what the desktop's accounts write, wait for
        // nothing of it; after them, the module's order and the faces' read
        // would close a circle.
        let mut steps = vec![libraries, ended_step().declared("vault", at(vault))];
        // Its units, for the way the vault opens at boot.
        let device_vault = config
            .device_vault_pool()
            .map(|pool| pool.name.value.as_str());
        let early = config.early_key_pool().map(|pool| pool.name.value.as_str());
        let failed = systemd::Failed::of(config);
        let keyboard = config.keyboard.value.as_str();
        let halted = systemd::Halted::of(config);
        let networks =
            !config.networks.is_empty() && Subsystem::of(config) == Subsystem::AtomosNetworkManager;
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
        // Where a unit of its halts the machine -- the barrier before the
        // pools --, with where the halt says why.
        if halts(device_vault) {
            units = systemd::Halted::carried(units, config);
        }
        // The layout a person types the passphrase in, which the question
        // names.
        if way == Unlock::Passphrase {
            units = units
                .declared("keyboard", at(&config.keyboard))
                .with(KEYBOARD, keyboard);
        }
        for service in services(
            way,
            device_vault,
            early,
            halted,
            failed,
            (keyboard, networks),
        ) {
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
        // The networks' secrets the keyring answers the atomos Network
        // Manager, where that owns the machine's links: their socket's
        // directory, made by the rule beside the bus's.
        if networks {
            units = units.with(NETWORK_SECRETS, ANSWERED);
        }
        units = units.writes(Place::path(bus_directory(networks)?.path()));
        steps.push(units);
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.contains_key(ENDED_INPUT) {
            return say_the_end(build);
        }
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
        let halted = if halts(device_vault) {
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
        let networks = step.inputs.contains_key(NETWORK_SECRETS);
        for service in services(
            way,
            device_vault,
            early,
            halted,
            failed,
            (keyboard, networks),
        ) {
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
        tmpfiles::install(build.image, &bus_directory(networks)?)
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
///
/// Where the keyring answers the atomos Network Manager its networks'
/// secrets (`networks`), a second line makes their socket's directory
/// ([`atomos_config::schema::vault::NETWORKS_DIRECTORY`]): root's, its
/// group the Network Manager's account's, `2750` -- that group alone enters
/// it, and the socket the keyring makes in it is that group's -- and never
/// cleaned. Made before the keyring starts, as the bus's is, and shown to
/// it in its own `/run` (decision 0032 as amended 2026-12-31; the
/// coordinator's ruling of 2026-12-31 on netaround2's review).
fn bus_directory(networks: bool) -> Result<tmpfiles::File, Error> {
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
    if networks {
        file.directory(Directory {
            place: tmpfiles::Place::volatile(NETWORKS_DIRECTORY)?,
            mode: 0o2750,
            user: "root".to_owned(),
            group: atomos_config::accounts::NETWORK_MANAGER.name.to_owned(),
            setting: Setting::Always,
        })?;
    }
    Ok(file)
}

/// The input whether the keyring answers the atomos Network Manager its
/// networks' secrets is under: [`ANSWERED`] where it does.
const NETWORK_SECRETS: &str = "networks' secrets";

/// The keyring answers the networks' secrets.
const ANSWERED: &str = "answered";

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

/// systemd's emergency target, which a start whose local filesystems failed
/// reaches (`local-fs.target`'s `OnFailure=`), and which the early unit
/// conflicts with.
const EMERGENCY: &str = "emergency.target";

/// Whether a unit of the keyring's halts the machine as it fails: the
/// barrier before the pools, on a machine with a pool -- `device_vault`,
/// where the device vault is kept (roadmap M4.60). The early unit never
/// does: it fails as the vault's gate does (attack-r20-1).
fn halts(device_vault: Option<&str>) -> bool {
    device_vault.is_some()
}

/// The units that run the keyring for a vault that opens `way`: the
/// keyring's, keeping the device vault where it is kept -- on the pool
/// `device_vault` -- with the unit that tells the keyring what that pool's
/// record says of it and the device vault's gate; the vault's gate, failing as
/// `failed` says a failed check does on this machine; the early unit, where
/// the first pool -- `early` -- is encrypted, and wherever the TPM opens the
/// vault, which then opens its seal, before any pool is read, and hands the
/// keyring the unlock key (REQ-VAULT-117); the barrier before the pools, on a
/// machine with a pool (roadmap M4.60), whose failure halts the machine
/// with where the halt says why, as `halted` says; and the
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
    (keyboard, networks): (&str, bool),
) -> Vec<Service> {
    let mut keyring = keyring(way, device_vault.is_some(), keyboard, networks);
    // The early unit opens the unlock key -- where the TPM opens the vault,
    // its seal before any pool is read (roadmap M4.60, REQ-VAULT-117) -- and
    // hands it the keyring, which waits for it on every way that writes it:
    // a keyring started before it would run without the key, beside the
    // key it then holds for nobody. Wanted by the target reached once the
    // keyring runs where the TPM opens the vault ([`handed_over`]), never by
    // the keyring itself -- that target requires the keyring running, so a
    // keyring that wanted the unit that wants it would close a ring, whose
    // jobs keep each other past systemd's collection of a transaction's
    // garbage: a keyring started again by an unrelated start.
    if has_an_early_unit(way, early) {
        keyring.after.push(EARLY_UNIT.to_owned());
    }
    let mut services = vec![keyring, opened(failed)];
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
            failed,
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
/// started again -- no other way, and no retry: a unit that holds a secret
/// already keeps it, and the way back is the machine's next start, where
/// the vault opens; the keyring's end after its start is said, critical, by
/// the unit its own starts as it fails ([`end_said`]; the coordinator's ruling
/// on speed-r15 D-1 (a), 2026-12-31) -- and what they say on the console as
/// well: the cause and the way back, where it does not open (Q-499, roadmap
/// M7.34; decision 0031's halt replaced); the passphrase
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
            for policy in PCR_POLICY {
                program.reason(
                    policy,
                    "the image's signed PCR policy, by which the TPM opens the vault's seal",
                );
            }
            program.reason(
                atomos_machine_record::handed::VAULTS,
                "the sets of the vault's files atomos-init hands on from the ESPs' machine \
                 record, which it tries before the seal of the ESP's tree",
            );
        }
        Unlock::Passphrase => {
            // A person at the console may be a while.
            program.start_patience = Some(Patience::APerson);
            program.own_run = Some(vec![Shown {
                needed: true,
                ..Shown::written(PASSWORD_QUESTIONS)
            }]);
            program.reason(
                PASSWORD_QUESTIONS,
                "it asks the person at the console for the vault's passphrase there",
            );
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
fn keyring(way: Unlock, device_vault: bool, keyboard: &str, networks: bool) -> Service {
    let mut program = manifest(way, device_vault, keyboard);
    if networks {
        // The networks' socket's directory, made before it starts
        // ([`bus_directory`]), where it binds the socket the Network
        // Manager asks at.
        program
            .own_run
            .get_or_insert_with(Vec::new)
            .push(Shown::written(NETWORKS_DIRECTORY));
        program.reason(
            NETWORKS_DIRECTORY,
            "it binds there the socket the Network Manager asks a network's secret at",
        );
        // The plan that says which network's secret is which; one it
        // cannot read it says, and starts all the same.
        program
            .readable
            .push(format!("-{}", atomos_network_plan::PLACE));
    }
    let mut service = holding(program, way, &systemd::EARLY_TPM_UNITS)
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
    // Waiting for the early unit, where one is written: [`services`].
    // Its end said, where it did not say it itself ([`end_said`]).
    service.on_failure = vec![ENDED_UNIT.to_owned()];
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

/// The unit the keyring's starts as it fails (`OnFailure=`).
const ENDED_UNIT: &str = "atomos-keyring-ended.service";

/// The keyring's end said (the coordinator's ruling on speed-r15 D-1 (a),
/// 2026-12-31): `atomos-keyring ended`, which the keyring's unit starts as
/// it fails -- killed, or ended otherwise than by the stop it says itself
/// -- says one line, critical, on the console and in the journal: what
/// ended, that no secret of the vault is given until it runs again, and
/// the way back, naming the runtime catalogue's `unit-failed`, and the
/// units that do not start again -- each the keyring's tables give a secret
/// to as systemd starts it, the NTS server's among them where the machine
/// serves NTS (speed-r16-3) -- and those whose own program keeps what it
/// took. The build names them, `named` ([`named_by_the_tables`]), as its
/// words: the unit reads what systemd tells it of the end
/// (`$MONITOR_SERVICE_RESULT`, `$MONITOR_EXIT_CODE`,
/// `$MONITOR_EXIT_STATUS`) and nothing of the machine's -- a user of the
/// moment, no network, no device, no credential and nothing of the vault
/// (the coordinator's decision on the review of keyringend, 2026-12-31: a
/// fault in it reads no root's file). Where the keyring said its own end --
/// it stopped, said, with its own status
/// ([`atomos_keyring::ended::STOPPED`]) -- it adds nothing. On demand
/// alone, never at boot; no failure of its own starts anything
/// (`FailureAction=` stays empty: the machine runs on without its
/// secrets).
fn end_said(named: &Named) -> Service {
    let mut words = vec!["ended"];
    for (word, units) in [(GIVEN, &named.given), (KEEPING, &named.keeping)] {
        if !units.is_empty() {
            words.push(word);
            words.extend(units.iter().map(String::as_str));
        }
    }
    let mut program = ProgramManifest::new(
        ENDED_UNIT.trim_end_matches(".service"),
        "Say on the console that this machine's keyring ended",
    )
    .program(&atomos_programs::KEYRING, &words);
    program.kind = Kind::Oneshot;
    program.user = User::Dynamic;
    program.restart = Restart::Never;
    program.standard_error = Output::JournalAndConsole;
    program.network = Network::None;
    program.private_devices = true;
    program.refused_calls = vec![SystemCalls::Privileged, SystemCalls::Resources];
    // One line said.
    program.limits.time = Some(GATE_LIMIT.to_owned());
    Service::declared(program).in_layer(Layer::Trust)
}

/// The word before the units given a secret, in [`end_said`]'s words:
/// `atomos-keyring ended`'s own (`atomos_keyring::ended::GIVEN`).
const GIVEN: &str = "given";

/// The word before the units keeping what they took
/// (`atomos_keyring::ended::KEEPING`).
const KEEPING: &str = "keeping";

/// The units the keyring's tables name, as [`end_said`] names them.
#[derive(Debug, PartialEq, Eq, Default)]
struct Named {
    /// Each given a secret of the vault's as systemd starts it: a `give`,
    /// `issue`, `peer` or `pool` line's unit.
    given: BTreeSet<String>,
    /// Each whose own program takes its secret itself: a `take` line's.
    keeping: BTreeSet<String>,
}

/// The units the keyring's tables `tables` -- each a file's text, as the
/// build wrote them into [`CREDENTIAL_TABLES`] -- name, as the keyring
/// reads them (`atomos_keyring::credentials::Table`, held to this by this
/// module's tests): a line's unit is its second field; lines for a person
/// and lines of what a unit keeps name none.
fn named_by_the_tables<'a>(tables: impl IntoIterator<Item = &'a str>) -> Named {
    let mut named = Named::default();
    for line in tables.into_iter().flat_map(str::lines) {
        let mut fields = line.split('\t');
        match (fields.next(), fields.next()) {
            (Some("give" | "issue" | "peer" | "pool"), Some(unit)) => {
                named.given.insert(unit.to_owned());
            }
            (Some("take"), Some(unit)) => {
                named.keeping.insert(unit.to_owned());
            }
            _ => {}
        }
    }
    named
}

/// What the step that writes [`end_said`]'s unit is told by: that it is the
/// one.
const ENDED_INPUT: &str = "the keyring's end";

/// The step that writes [`end_said`]'s unit: after every step that writes a
/// table of the keyring's, whose units it names -- it reads the tables'
/// directory, which orders it after them (Q-106).
fn ended_step() -> Step {
    let mut step = Step::new(
        ID,
        "Write the unit that says the keyring's end",
        crate::limits::WRITES,
    )
    .with(ENDED_INPUT, "said")
    .reads(Place::under(CREDENTIAL_TABLES));
    for place in systemd::written_by(&end_said(&Named::default())) {
        step = step.writes(place);
    }
    step
}

/// [`ended_step`]'s run: the tables the image holds read, and the unit
/// that names their units written.
fn say_the_end(build: &mut Build<'_>) -> Result<(), Error> {
    let tables: Vec<String> = build
        .image
        .under(CREDENTIAL_TABLES)
        .into_iter()
        .filter_map(|(_, entry)| match &entry.content {
            Content::File(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        })
        .collect();
    let named = named_by_the_tables(tables.iter().map(String::as_str));
    systemd::install(build.image, ID, &end_said(&named))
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
    program.reason(
        atomos_config::schema::vault::EARLY_DIRECTORY,
        "it takes the unlock key the early unit opened the vault with from its socket there",
    );
    if device_vault {
        // Made by another unit, which may not have mounted it.
        program.writable.push(format!("-{DEVICE_VAULT_MOUNT}"));
        program.reason(
            DEVICE_VAULT_MOUNT,
            "it keeps the device vault in its dataset there",
        );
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
    program.reason(
        DECIDED,
        "it tells the keyring over its socket there what the pool records of the device vault",
    );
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
    program.reason(
        DECIDED,
        "it asks the keyring over its socket there whether the device vault is kept",
    );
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
/// it (Q-499); for any other cause it fails as `failed` says a failed
/// check does on this machine, as the vault's gate does ([`opened`]).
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
/// the early key's unit started again, which requires it -- is skipped,
/// which is no failure: it would ask the TPM after the moment its seal
/// opens in, be refused, and fail. The keyring started again is handed
/// nothing then, and says so, opening no seal itself; the early key's unit
/// finds no socket and is skipped too. On the passphrase's and the
/// hypervisor's ways it starts after the pool's import, so after the
/// barrier, and asks nothing of the TPM: no condition. Without a pool there
/// is no barrier, and systemd's own `sysinit` phase ends the moment: a
/// later start is refused by the TPM and fails, stopping nothing. It never
/// halts the machine (attack-r20-1): a first start that fails fails as
/// `failed` says, as the vault's gate does.
fn early_unit(
    way: Unlock,
    pool: Option<&str>,
    barred: bool,
    keyboard: &str,
    failed: systemd::Failed,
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
        // An early key that does not open fails as the vault's gate does
        // (Q-499; decision 0152 §7 as amended 2026-12-30): a version on
        // trial falls back, a try counted off, and one that already ran well
        // runs on without what the key opens -- never a halt; the datasets
        // it opens stay unmounted, and what keeps its state there is skipped
        // by the unit module's rule, but Kea and the feeds' fetcher, which
        // keep it in memory for that start. Where the machine's measured
        // state keeps the vault shut, it ends with the status declared its
        // success instead. Without an early key nothing waits for it but the
        // keyring, which opens the vault by its own way where it was given
        // nothing -- on the TPM's, says why the seal stays shut, never
        // opening it -- and runs without it where it does not open (Q-499).
        program.failing = Failing::from(failed);
        // The alarm, where somebody at the machine reads it.
        program.standard_error = Output::JournalAndConsole;
    }
    program.private_devices = program.devices.is_empty();
    // Stopped by `SIGTERM`, which ends it by its default action at once --
    // it handles none, and runs among the machine's processes -- with the
    // stop's timeout systemd's default, not a short one: a stop that timed
    // out kills it and fails the unit, which a TPM only slow to answer
    // would not earn, and a call it cannot leave is ended by the default
    // timeout all the same ([`ended`]).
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
    // Stopped as the emergency target starts: a start whose local
    // filesystems failed reaches it with the default target's jobs
    // cancelled -- the target reached once the keyring runs among them --,
    // and a cancelled job starts nothing on its failure.
    service.conflicts = vec![EMERGENCY.to_owned()];
    service
}

/// Whether the keyring module writes the early unit, for a vault that opens
/// `way` where the first pool -- `early` -- is encrypted or not: where an
/// early key is derived, and wherever the TPM opens the vault.
fn has_an_early_unit(way: Unlock, early: Option<&str>) -> bool {
    early.is_some() || way == Unlock::Tpm
}

/// The target reached once the keyring runs ([`EARLY_HANDED_TARGET`]),
/// whose failure starts [`ended`]: `BindsTo=` stops the early unit where the
/// keyring becomes inactive or failed, never where its start ends with its
/// state unchanged -- cut short by a unit it needs, cancelled, or skipped,
/// which counts as failed to `Requisite=`. Where the TPM opens the vault it
/// wants the early unit, which the keyring waits for and wants no more.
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
            "it by its default action at once; a call it cannot leave ends at the stop's timeout.",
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
            layer: None,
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
            logs: None,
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
    program.reason(
        PASSWORD_QUESTIONS,
        "it reads there the questions for a password it asks on the serial line",
    );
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
mod tests;
