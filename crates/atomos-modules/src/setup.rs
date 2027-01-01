// SPDX-License-Identifier: Apache-2.0

//! `setup` -- atomos Setup's boot, in every image (storage design §9.1,
//! decision 0260, roadmap M8.24).
//!
//! Every image's UKI carries atomos Setup as its second profile, whose
//! command line names [`SETUP_TARGET`] to systemd; this module writes that
//! target, through the unit module (§5a). Not a field: every image carries
//! Setup (Q-370 as amended), so every image carries the target it starts
//! into.
//!
//! **What the target holds, and what it does not.** `sysinit.target` and
//! nothing else, as systemd's own `rescue.target` holds it: the local
//! filesystems, the device manager, the journal and the firewall, and none
//! of `basic.target` -- whose `sockets.target`, `timers.target` and
//! `paths.target` would start the image's listeners (the update receiver's
//! socket, `ssh.socket`) and its timers -- nor anything of
//! `multi-user.target`: no keyring and no vault, no network, no login on a
//! console. Isolated to, so nothing else of the image's runs beside it.
//! Nothing sealed opens there in any case: the Setup profile measures
//! another PCR 11 than the one the image's policy is signed for, and its
//! start leaves PCR 12 apart from the noughts every seal is bound to; a unit
//! `sysinit.target` wants that asks the TPM for a seal -- the SSH host key's
//! opener -- is refused there, as it must be, and is kept from starting
//! there (`systemd::outside_setup`).
//!
//! **What Setup runs** (roadmap M8.29): its install program,
//! `atomos-setup` ([`atomos_programs::SETUP`]), which every image carries,
//! once the target's initialisation is done -- the
//! image the machine started installed onto the disks the settings on its
//! ESP name, by the installer's one library (`atomos_installer`), and the
//! machine started again, its disks first in the firmware's boot order.
//! What the program lays out is what the image declares
//! ([`atomos_installer::declared`]): this module derives it from the
//! configuration ([`declared()`]), as `atomos install` does, and writes it
//! into every image, which the program reads -- it knows nothing of the
//! configuration. The pools are not created there: each pool's units, and
//! the mounts of its datasets, start only outside Setup
//! (`systemd::outside_setup`), and
//! the installed machine creates its pools at its first start (Q-370), as
//! before. So do the vault's units, which an encrypted pool's pull in: a
//! unit skipped by its condition still pulls in what it requires, and each
//! unit pulled in by skipped units alone is kept out by its own.

use atomos_config::layers::Layer;
use atomos_config::schema::{Config, SETUP_TARGET};
use atomos_installer::declared::{self, Declared};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Device, Input, Kind, Network, Output, ProgramManifest, Restart, Root, Succeeding, User,
};

use crate::apt::{self, Request};
use crate::systemd::{self, Service, Target};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("setup");

/// atomos Setup's target, as the unit module writes it.
const TARGET: Target<'static> = Target {
    name: SETUP_TARGET,
    description: "atomos Setup",
    requires: &["sysinit.target"],
    conflicts: &["rescue.service", "rescue.target"],
    because: "atomos Setup (roadmap M8.24)",
};

/// atomos Setup's install program's service, by its name: the unit the
/// device signer admits to make keys (`atomos_signer::admission::INSTALLATION`);
/// on a machine with a screen a session draws on, the desktop module lays
/// the drop-in over its unit that puts the consoles on the screen before it
/// (decision 0269 point 3 as amended 2026-12-28).
pub(crate) const SERVICE: &str = "atomos-setup";

/// What atomos Setup's install program links beside the C library, as
/// Debian packages them: OpenSSL, whose generator its machine's ID is drawn
/// from (decision 0074) and which the generator starts with its TLS half.
/// Every image carries the program, so every image carries it.
pub const LINKS: &[&str] = &["libssl3t64"];

/// What starts the machine again once it is installed, by its name.
const RESTART: &str = "atomos-setup-restart";

/// The target the install program's mark that it installed the machine
/// reaches ([`atomos_installer::installation::INSTALLED`]), which starts
/// [`RESTART`]; its path unit has its name.
const INSTALLED: &str = "atomos-setup-installed.target";

/// The step's input that carries what the image declares, as
/// [`declared::FILE`] holds it.
const DECLARED: &str = "declared";

/// How long the install program may run: the two hours its writing has --
/// every disk written and read back, a terabyte's worth of zeroing aside;
/// what was there is zeroed by the disk itself where it can -- after the
/// most it waits for the disks its settings name
/// (`atomos_installer::attached::RECORDED_WITHIN`, a minute) and for a
/// person to confirm an erasure at the console
/// (`atomos_installer::erasure::ANSWERED_WITHIN`, half an hour): so that the
/// write has its whole time whenever the answer comes, never what the wait
/// left of one sum (the coordinator, 2026-12-30, on the independent review
/// of realuse-r4-1, decision 2). In minutes, as a duration is written in
/// one unit.
const INSTALL_LIMIT: &str = "151min";

/// What the image `config` declares its installation is held to and lays
/// out ([`atomos_installer::declared`]): its machine's name and who names
/// it -- a class's device its image, a single machine its settings -- the
/// networks it addresses by PPPoE, what its configuration asks of the
/// machine's hardware ([`atomos_config::requirements::asked`], every boot
/// disk's fixed share [`atomos_image::disk::BOOT_DISK`], the record
/// [`atomos_hardware::asked::Asked`] the UKI closes) and acknowledges below
/// the recommended level, and each pool -- on how many disks,
/// the least room a member's partition must have ([`Config::least_member`],
/// room for what the first pool reserves among it), and whether a member
/// may be on a disk anybody can take out. The one derivation, which the
/// build writes into every image for atomos Setup and `atomos install`
/// installs from.
#[must_use]
pub fn declared(config: &Config) -> Declared {
    Declared {
        machine: config.name.value.host_name().to_owned(),
        naming: if config.device_of().is_some() {
            atomos_settings::Naming::ByItsImage
        } else {
            atomos_settings::Naming::Itself
        },
        sessions: config
            .networks
            .iter()
            .filter(|network| {
                !config.is_tunnel(network)
                    && matches!(
                        network.address.value,
                        atomos_config::schema::networks::Addressing::Pppoe
                    )
            })
            .map(|network| network.name.value.clone())
            .collect(),
        // Every way a vault opens at boot opens it with the device's own
        // key (D-20261224-0120): the one check the build's
        // `unbuilt-tpm-staging` asks too.
        keyed: config.vault_opened_at_boot().is_some(),
        hardware: atomos_config::requirements::asked(config, atomos_image::disk::BOOT_DISK),
        acknowledged: atomos_config::requirements::acknowledged_findings(config),
        configuration: atomos_config::requirements::configuration(config),
        pools: config
            .pools
            .iter()
            .map(|pool| declared::Pool {
                name: pool.name.value.clone(),
                disks: pool.disks.value,
                least: config.least_member(&pool.name.value),
                external: pool.is_external(),
            })
            .collect(),
    }
}

/// What atomos Setup needs at most, in bytes: its own program and the
/// buffers of what it writes, what its unit is throttled above with a
/// quarter to spare (decision 0411 item 8). From what it does; the claim
/// `memory:within-bounds` reads its peak against it on every run.
const SETUP_HELD: u64 = 256 << 20;

/// Setup's tasks: its threads and the tools it runs, and room.
const SETUP_TASKS: u32 = 64;

/// atomos Setup's install program's service: wanted by [`SETUP_TARGET`]
/// and ordered after the system's initialisation, with none of systemd's
/// default dependencies, which would pull in `basic.target` (decision
/// 0260). Root's ([`Root::Install`]), run once, for [`INSTALL_LIMIT`] at
/// most, a batch that stands ([`Kind::StandingBatch`]): started as its
/// program runs (`Type=exec`), so that systemd says nothing of it after the
/// program's own last line -- the way out of a Setup that stopped short --,
/// and active still once its program ended (`RemainAfterExit=yes`), so that
/// an end systemd 257 counts while the program still runs (the earlydone
/// study, row S2) stops nothing of it: the program runs to its end and says
/// it, and what follows is started by its own mark, never by systemd's word
/// that it succeeded. A stop -- a halt, a restart, the limit --
/// is `SIGTERM`, which the program answers by ending at once, as a power
/// cut would, saying how far it came
/// (`atomos_installer::installation::stop`). The disks to write, the verified
/// system to read and the firmware's variables to write its boot entries
/// into, and an empty directory of `/run` its own, where the writer lays
/// each disk out before it writes it. The machine's own network namespace,
/// whose interfaces the hardware hold counts the network ports by (decision
/// 0099) -- as the updater's unit that records the hardware reads them --
/// and no socket of any family: a disk not attached yet is asked for again
/// each time the kernel or udev reports a block device in `/dev`, the
/// host's, watched as files are (`atomos_installer::attached`). What it
/// says, and the summary it ends with, go to the console as well, where
/// whoever installs reads them; and it reads the console, where a person
/// confirms the erasure of what a disk holds by the machine's name typed
/// out (`atomos_installer::erasure`) -- its own PID namespace's first
/// process, it takes no signal the console's keys send. Its manager hands
/// it the kernel's command line, which its `ProcSubset=pid` hides
/// ([`atomos_hardware::vulnerability::COMMAND_LINE_HANDED`]). Done, the
/// machine starts again ([`restart`]) -- from the disks it wrote, first in
/// the firmware's boot order; failed, it stays in Setup, the reason said.
fn service() -> Service {
    let mut program = ProgramManifest::new(
        SERVICE,
        "atomos Setup: install this image onto the disks its settings name",
    )
    .running(&[atomos_programs::SETUP.path])
    .reaching(Network::Interfaces);
    program.kind = Kind::StandingBatch;
    // Throttled above what it needs writing the image with a quarter to
    // spare: what it writes passes through its memory, which the kernel
    // takes back first where it holds more.
    program.limits = atomos_program_manifest::Limits::throttled(SETUP_HELD, SETUP_TASKS);
    program.restart = Restart::Never;
    program.user = User::Root(Root::Install);
    program.devices = vec![Device::Disks, Device::VerifiedSystem];
    program.writable = vec![atomos_uefi_variables::EFIVARS.to_owned()];
    // What it cannot start without: the ESP it reads the UKI from, what
    // the image declares it lays out, and the certificates it admits the
    // UKI by (roadmap M8.51) -- an image without one is refused by systemd,
    // saying which, before the program runs.
    program.readable = vec![
        "/efi".to_owned(),
        declared::FILE.to_owned(),
        atomos_image::admission::SIGNERS.to_owned(),
    ];
    program.directories.runtime = vec![SERVICE.to_owned()];
    program.directories.alone.runtime = true;
    // Its mark that it installed the machine, kept past its run for the
    // restart's condition ([`restart`]).
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    program.standard_error = Output::JournalAndConsole;
    program.standard_output = Output::JournalAndConsole;
    // Where a person at the machine confirms the erasure of what a disk
    // holds, by the machine's name typed out (realuse-r4-1).
    program.standard_input = Input::Console;
    program.limits.time = Some(INSTALL_LIMIT.to_owned());
    // The kernel's command line -- whether it was started with
    // mitigations=off, which decides a processor's flaw the kernel says --,
    // hidden from it by ProcSubset=pid and handed to it by its manager.
    program.proc_reads = vec![atomos_hardware::vulnerability::COMMAND_LINE.to_owned()];
    program.credentials = vec![(
        atomos_hardware::vulnerability::COMMAND_LINE_HANDED.to_owned(),
        atomos_hardware::vulnerability::COMMAND_LINE.to_owned(),
    )];
    let mut service = Service::declared(program).in_layer(Layer::Agent).with(
        SETUP_TARGET,
        "a machine started from atomos Setup's medium is installed as it reaches its setup",
    );
    service.ordering = systemd::Ordering::Early;
    service.after = vec!["sysinit.target".to_owned()];
    service
}

/// What reaches [`INSTALLED`]: the mark the install program leaves once it
/// installed the machine and wrote its boot entry first
/// ([`atomos_installer::installation::INSTALLED`]), its path unit enabled
/// for Setup's own target -- Setup holds none of `basic.target`, so nothing
/// there pulls in `paths.target`.
fn installed() -> systemd::Marked<'static> {
    systemd::Marked {
        target: INSTALLED,
        description: "atomos Setup installed this machine",
        file: atomos_installer::installation::INSTALLED,
    }
}

/// What starts the machine again once the install program has installed
/// it, and only then (`SuccessAction=reboot`): running nothing -- systemd
/// starts the machine again as it succeeds -- started by [`INSTALLED`],
/// which the program's mark reaches ([`installed`]), and on a condition of
/// systemd's alone, that mark, as the updater's restart is. The mark alone
/// decides, never the program's end: its service is started as the
/// program runs (`Type=exec`), so ordered after it (`After=`) the restart
/// waits only for the program's start, and is stopped before it as the
/// machine goes down. The mark is the program's last act, after its
/// summary; a stop that reaches the program between the mark and its exit
/// is said as one after every disk was installed and read back, which is
/// so. A program that failed leaves no mark, and starts it not; the machine
/// stays in Setup, the reason said.
fn restart() -> Service {
    let mut program = ProgramManifest::new(
        RESTART,
        "atomos Setup: start the machine again from the disks it installed",
    );
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.succeeding = Succeeding::Restarts;
    let mut service = Service::declared(program).in_layer(Layer::Agent).with(
        INSTALLED,
        "a machine atomos Setup installed starts again from the disks it wrote",
    );
    service.ordering = systemd::Ordering::Early;
    service.after = vec![format!("{SERVICE}.service")];
    service.conditions = vec![(
        "ConditionPathExists".to_owned(),
        atomos_installer::installation::INSTALLED.to_owned(),
    )];
    service
}

/// The module.
#[derive(Debug)]
pub struct Setup;

impl Module for Setup {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The modules it installs and writes through, registered before it.
        &[apt::ID, systemfile::ID, systemd::ID]
    }

    /// atomos Setup's install program, root's alone to run.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::SETUP,
            mode: 0o700,
        }]
    }

    /// For every image: every image carries Setup (Q-370 as amended), and
    /// Setup runs its install program.
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Setup {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let unit = |name: &str| Place::path(format!("{}/{name}", systemd::DIRECTORY));
        let writing = systemd::presets::deciding(Step::new(
            ID,
            "Write atomos Setup's target, its install program's service and what the image \
             declares its installation lays out",
            crate::limits::WRITES,
        ))
        .with(DECLARED, declared(config).written())
        .writes(unit(SETUP_TARGET))
        .writes(unit(&format!("{SERVICE}.service")))
        .writes(systemd::profile_beside(SERVICE))
        .writes(unit(&format!("{SETUP_TARGET}.wants/{SERVICE}.service")))
        .writes(unit(&format!("{RESTART}.service")))
        .writes(systemd::profile_beside(RESTART))
        .writes(unit(&format!("{INSTALLED}.wants/{RESTART}.service")))
        .writes(Place::path(declared::FILE));
        // The target the program's mark reaches, and its path unit, enabled
        // for Setup's own target ([`installed`]).
        let writing = systemd::marked_for_by(INSTALLED, SETUP_TARGET)
            .into_iter()
            .fold(writing, Step::writes);
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    "Install the libraries atomos Setup's install program links",
                    crate::limits::INSTALLS,
                ),
                LINKS.iter().copied(),
            ),
            writing,
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(written) = step.inputs.get(DECLARED) else {
            return apt::install(build, &Request::declared(step)?);
        };
        systemd::target(build.image, &TARGET)?;
        systemd::install(build.image, ID, &service())?;
        systemd::marked_for(build.image, ID, &installed(), SETUP_TARGET)?;
        systemd::install(build.image, ID, &restart())?;
        // A format of its own, without comments: read line by line by the
        // program, as `atomos_installer::declared` writes it.
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: declared::FILE.to_owned(),
                contents: written.clone(),
                because: "what the image declares its installation lays out, which atomos \
                          Setup's install program reads (roadmap M8.29)"
                    .to_owned(),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::Rootfs;

    use super::{SERVICE, SETUP_TARGET, TARGET};
    use crate::systemd::outside_setup;

    #[test]
    fn setup_s_limit_is_its_writing_s_two_hours_after_its_longest_waits() {
        // Requirement: the coordinator's ruling of 2026-12-30 on the
        // independent review of realuse-r4-1, decision 2 -- the write gets
        // its whole two hours whenever the answer comes. Technique: example.
        // Oracle: the installer's own bounds of its two waits.
        let minutes = |wait: std::time::Duration| wait.as_secs().div_ceil(60);
        assert_eq!(
            super::INSTALL_LIMIT,
            format!(
                "{}min",
                120 + minutes(atomos_installer::attached::RECORDED_WITHIN)
                    + minutes(atomos_installer::erasure::ANSWERED_WITHIN)
            )
        );
    }

    #[test]
    fn setup_s_unit_is_the_one_the_signer_admits_to_make_keys() {
        // Requirement: REQ-TPM-33, a key made at the installation alone.
        // Technique: example. Oracle: the signer's one name of Setup's
        // installation unit, the one unit an operation that makes a key is
        // admitted to (`atomos_signer::admission::INSTALLATION`).
        assert_eq!(
            format!("{SERVICE}.service"),
            atomos_signer::admission::INSTALLATION
        );
    }

    #[test]
    fn a_unit_is_kept_out_of_setup_by_the_parameter_atomos_init_admits() {
        // Requirement: M8.29, nothing of a pool's and not the SSH host key's
        // opener starts in Setup. Technique: example. Oracle: the parameter
        // `atomos-init` lets the kernel's line end in (decision 0260), as
        // systemd.unit(5)'s ConditionKernelCommandLine= reads an assignment
        // and a `!` before it; and the firmware's variables where
        // `atomos-init` mounts them.
        let (key, value) = atomos_init::boot::SETUP_PARAMETER;
        assert_eq!(
            outside_setup(),
            (
                "ConditionKernelCommandLine".to_owned(),
                format!("!{key}={value}")
            )
        );
    }

    #[test]
    fn a_member_is_named_as_the_claim_of_its_partition_finds_it() {
        // Requirement: M8.29, the disks Setup lays out and the claims of
        // the configuration name a pool's member alike. The installer names a member through the image crate,
        // `atomos-pools` finds it by its own as the machine starts, and the
        // claim of its partition finds it on the machine by the
        // configuration's: three crates that do not know each other, held
        // to one name here, where the configuration meets what the
        // installation lays out. Technique: examples, a name with every
        // character a pool's may have. Oracle: each crate's own function.
        for (pool, number) in [("data", 1), ("safe", 2), ("a-b_c", 17)] {
            let written = atomos_image::disk::member(pool, number);
            assert_eq!(written, atomos_pool_members::member(pool, number));
            assert_eq!(
                written,
                atomos_config::schema::storage::member(pool, number)
            );
            assert_eq!(
                atomos_pool_members::member_of(&written),
                Some((pool, number))
            );
        }
    }

    #[test]
    fn the_target_is_atomos_init_s_and_holds_the_system_s_initialisation_and_nothing_more() {
        // The name the Setup profile's command line gives systemd, which
        // `atomos-init` lets the kernel's line end in.
        assert_eq!(
            atomos_init::boot::SETUP_PARAMETER,
            ("systemd.unit", SETUP_TARGET)
        );
        assert_eq!(atomos_init::boot::SETUP_TARGET, SETUP_TARGET);
        // Reached once the system's initialisation is, as `rescue.target`
        // is, and nothing of `basic.target`, whose `sockets.target` would
        // start the image's listeners.
        assert_eq!(TARGET.requires, ["sysinit.target"]);
        let mut rootfs = Rootfs::new();
        crate::systemd::target(&mut rootfs, &TARGET).expect("written");
        let text = String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{SETUP_TARGET}"))
                .expect("there")
                .to_vec(),
        )
        .expect("text");
        for unwanted in ["basic.target", "sockets.target", "multi-user", "Wants="] {
            assert!(!text.contains(unwanted), "{unwanted} in {text}");
        }
        assert!(text.contains("\nAllowIsolate=yes\n"), "{text}");
    }

    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_verifies_every_line_of_the_target() {
        let mut rootfs = Rootfs::new();
        crate::systemd::target(&mut rootfs, &TARGET).expect("written");
        let temporary = tempfile::tempdir().expect("a directory");
        let path = temporary.path().join(SETUP_TARGET);
        std::fs::write(
            &path,
            rootfs
                .read(&format!("/etc/systemd/system/{SETUP_TARGET}"))
                .expect("there"),
        )
        .expect("written");
        let argv = atomos_testkit::systemd::verify(&[path]);
        let out = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("systemd-analyze runs");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{said}");
        assert!(
            !["ignoring", "bad unit file setting", "fatal error"]
                .iter()
                .any(|bad| said.contains(bad)),
            "{said}"
        );
    }
}
