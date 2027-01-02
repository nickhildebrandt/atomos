// SPDX-License-Identifier: Apache-2.0

//! The test fitting: every way the image a test boots differs from the
//! image that ships, declared once, each by the decision that makes it.
//!
//! A test image is made from the image a build wrote (Q-184, Q-185), and
//! differs from it in three places alone: its command line, an archive
//! after the image's own in its initrd, which `atomos-init` lays over the
//! root before it enters it, and the signed PCR policy it leaves out. What
//! goes into any of them is a [`Fitting`]: the command line's parameters in
//! [`Fitting::parameter`], the archive's files each laid under the fitting
//! that lays it ([`crate::layer::Entry`]), the sections left out in
//! [`Fitting::left_out`]. A difference no fitting names cannot be written,
//! and what a [`TestFitting`] asks for is what the test image carries.

use std::borrow::Cow;

use atomos_image::uki::Section;
use atomos_initramfs::Content;

/// One way a test image differs from the image it is made from, named by
/// the decision that makes it ([`Fitting::decision`]).
///
/// Declared in the order a test image applies them: the command line's
/// parameters in the order they follow the image's own line, then the
/// archive's parts in the order it holds them, then the sections it leaves
/// out as it is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fitting {
    /// The daemon breaks what it asked, once it has, and asks again
    /// (Q-230): [`atomos_image_names::BREAK`].
    Breaking,
    /// `SELinux` started in `AppArmor`'s place, the exclusive security module
    /// the kernel starts: [`atomos_image_names::SELINUX_FIRST`], the line
    /// kernel's order with `selinux` where `apparmor` stands, for the `SELinux`
    /// blocks' guests, which develop the policy before it enforces on every
    /// image (D-20261229-2247). A development switch of the test image's own
    /// signed line, which no image that ships names. Such a machine runs
    /// without `AppArmor`, so a test that asks for it asks no claim that
    /// reads `AppArmor`. It ends where `SELinux` takes `AppArmor`'s place in
    /// the line kernel's order (brief selinuxenforce).
    SelinuxFirst,
    /// The kernel's console on a serial line the harness reads with a pipe
    /// and nothing else (Q-184: "a console on the serial line"), every
    /// console the image names kept one, so that what reads the consoles
    /// evaluates as on the machine that ships -- the keyring's agent of the
    /// serial line among it (decision 0031, archreview-r9 item 3). Where the
    /// image names a serial console of its own, a virtual machine's `ttyS0`
    /// (Q-075), that one is the harness's, and nothing is added: the kernel
    /// binds one port of a kind, the first named ([`read_on_its_serial_console`]).
    /// Where it names none, a second serial line is named,
    /// [`atomos_image_names::HARNESS_CONSOLE`], and the console the machine
    /// shows named again after it ([`shown_console`]): the last console
    /// named is the kernel's `/dev/console`, so what the machine says there
    /// -- systemd's word of each unit, a failure, a password agent's
    /// question -- stays on its screen, as on the machine that ships
    /// (archreview-r9 §8), and the first serial line stays the machine's
    /// own. What the harness reads is written to the second line by name:
    /// the kernel's log on every console, and the journal, the test's
    /// units' among it, forwarded there by journald's `TTYPath=`
    /// ([`atomos_image_names::HARNESS_TTY`], laid with [`Fitting::Daemon`]).
    Console,
    /// Every record of the kernel's audit in its log: with no audit daemon,
    /// `kauditd` prints each record under the printk rate limit -- ten lines
    /// in five seconds, for every caller at once -- and drops the rest
    /// uncounted, so that a refusal of `AppArmor`'s could pass unseen behind
    /// a burst of profiles loaded. The test's daemon fails
    /// `hardening:nothing_refused` where the limit is on (roadmap
    /// M4.97); the kernel takes the word before its first program starts.
    KernelLogUnlimited,
    /// debugfs, which the line's kernel gives only where its command line
    /// asks (`CONFIG_DEBUG_FS_ALLOW_NONE`, roadmap M24.106): the acceptance
    /// tests read DRM's state in it and the hardware harness a panel's, and
    /// no machine that ships has it.
    DebugFs,
    /// Every refusal of a unit's system-call filter in the kernel's audit
    /// records: systemd lays its filters with the kernel's flag to record
    /// what they refuse (`SECCOMP_FILTER_FLAG_LOG`) only where
    /// `SYSTEMD_LOG_SECCOMP` is true in its environment (systemd 257,
    /// `src/shared/seccomp-util.c`, `seccomp_init_for_arch`), which the
    /// kernel hands the first program from its command line, and
    /// `atomos-init` hands on to systemd with the rest of its environment.
    /// Without it, a filter's `EPERM` is silent, and a wall that breaks a
    /// function passes every test (roadmap M4.283).
    SeccompLogged,
    /// The same for the filters a person's service manager lays on a
    /// person's units: `user@.service` starts it with the system manager's
    /// default environment, never PID 1's own, which `systemd.setenv=`
    /// hands it (systemd 257, `systemd(1)`), and the claim asks each
    /// running one for it (denialsall's review, finding 1).
    PersonsSeccompLogged,
    /// The journal on the console: a service that failed says why there,
    /// where a harness that cannot log in reads it (Q-184). A drop-in of
    /// journald's, [`atomos_test_world::JOURNAL_ON_THE_CONSOLE`], not the kernel's parameter
    /// `systemd.journald.forward_to_console`, which overrides every file of
    /// journald's: the test daemon takes the journal off the console for
    /// the attack round ([`atomos_test_world::ROUND_OFF_THE_CONSOLE`]), as no installed machine
    /// forwards it, so that journald, starved beside a fork bomb while it
    /// holds the console's lock, holds no start of PID 1's with it
    /// (measurement 0491; the coordinator's ruling of 2026-12-28).
    JournalOnTheConsole,
    /// The assertion daemon, the claims it answers, the networks, the world
    /// and the breakers it reads, and its unit (Q-184, Q-230); and the unit
    /// that hands the machine's journal to the harness on the port it gives
    /// it, with the rule that starts it there (docs/boot/testd.md, "Its
    /// journal, as it is written").
    Daemon,
    /// The test's own device on each network of the machine's own
    /// `WireGuard` makes that has room for one, let in by the tunnel's
    /// profile laid over the image's (Q-251).
    Devices,
    /// The world's trust: the key its names are signed with, for the
    /// resolver the machine runs, and the authority its servers are
    /// certified by, for each program that asks one of them (Q-150, Q-151,
    /// Q-169; Q-135, decision 0089, roadmap M1.7 and M7.5).
    WorldTrust,
    /// The test's certificate periods made short, for the long run
    /// (Q-266), which a run asks for by its own word and no clock does (the
    /// coordinator's ruling of 2026-12-31): the one place a test says so,
    /// the configuration of the program that keeps them -- the keyring's,
    /// [`atomos_keyring::configuration::FILE`], saying `short`, written by
    /// the keyring's own writer.
    ShortCertificatePeriods,
    /// Each slot's writer of a machine an administrator pushes versions to
    /// says what it does on the console as well (decision 0098).
    UpdatesSaid,
    /// The keyring's start held back, so that the vault opens late, where
    /// a claim asks that a `PPPoE` session waits for its password: a
    /// session dialled before its password is there is then dialled while
    /// the vault is shut, and the claim sees the provider refuse it
    /// (decision 0032). Laid by the claims the image carries, never asked.
    VaultOpenedLate,
    /// The test's copy of the vault, under a passphrase of the run's own,
    /// over the one the image carries (Q-170).
    Vault,
    /// The certificates a version is admitted by
    /// ([`atomos_image::admission::SIGNERS`]) over the image's own: the
    /// project's, and the one of the run's own key, which signs what the
    /// test makes of an image -- so that atomos Setup and the updater of a
    /// test's machine admit a UKI the test made as they admit one the
    /// project signed (roadmap M8.51). In the test's layer alone: an image
    /// that ships names the key it was signed with, never a run's.
    Signers,
    /// The access points of the WLANs the image joins, stood for on the
    /// kernel's simulated radios (decision 0243).
    Radios,
    /// The stand-in for atomos Setup, for an image whose TPM opens its
    /// vault (decision 0258), and for one that takes updates, whose NV
    /// indices Setup defines (decision 0094 as amended 2026-12-26).
    SetupStandIn,
    /// The journal at the file sizes a test measures a reader by, side by
    /// side in one boot ([`TestFitting::journal_sizes`]): a namespace of
    /// journald's own for each size, its file size its configuration, so
    /// that no journald is told another size while it runs; a unit that
    /// floods each namespace, and the unit that measures what each costs a
    /// reader -- laid at rest, and started on the daemon's line (decisions
    /// 0094 and 0100 as amended 2026-12-25; decision 0414, point 2).
    JournalSizes,
    /// A compositor taken over: the person's session run by the daemon's
    /// stand-in in the compositor's place from the machine's start, one way
    /// of letting the console go a boot ([`TestFitting::taken_over`]), by a
    /// drop-in over the session's unit laid at rest -- never over a running
    /// unit (decision 0293, rule 2; decision 0414, point 2).
    CompositorTakenOver,
    /// The loads a test lays in a person's slice, each a unit of the
    /// person's own service manager laid at rest
    /// ([`TestFitting::session_loads`]): started by her manager by itself
    /// once the daemon, asked on its line, connects to the load's socket of
    /// hers as root -- never a transient unit, never a program the daemon
    /// or a login starts, and no one's identity taken (decision 0414,
    /// points 2 and 4).
    SessionLoads,
    /// The session road (D-20261227-1526-4, roadmap M22.709): the marker
    /// at [`atomos_image_names::ROAD`] that names the test agent's unit,
    /// to which alone the desktop's compositor then tells what the session
    /// shows -- its read-only observation, which the agent drives the
    /// session by as a person drives it, typing through the kernel. Asked
    /// for, never laid unasked: a test image without it serves no
    /// observation.
    Road,
    /// The files a test stands in with for a part the image does not carry
    /// yet -- a module no configuration asks for before its first caller,
    /// rendered by that module's own function -- or with which it sets a
    /// part of the image aside for itself, a drop-in over a unit of the
    /// image's that the test holds still, where no credential reaches
    /// systemd (decision 0337); or with which a measurement draws a part of
    /// the image another way than it ships -- the shell's memory measured
    /// with its parts drawn on llvmpipe, or without transparent huge pages
    /// (measurement 0193's division) -- by drop-ins and a tmpfiles line
    /// laid at rest, never over a running part (decision 0414, point 2;
    /// roadmap M3.387); laid over the root, each once (roadmap M4.69,
    /// REQ-TPM-14). `atomos test` lays none: no option and no key of a
    /// configuration reaches it.
    Laid,
    /// The files the operator's tests place (roadmap M3.151).
    Fixtures,
    /// The record of what each file the image copies was copied from --
    /// each source's SHA-256 and the mode it gives, never its bytes -- which
    /// the daemon holds the copies' claims to (roadmap M3.227): laid where
    /// the test was handed the project the image was built from.
    Sources,
    /// In a coverage run, a drop-in over each service of the machine's own
    /// it measures: a state directory of the test's, and the variable that
    /// has the service's runtime write what of its code ran there, which
    /// the daemon reads once it stopped the service (decision 0277 §9).
    Measured,
    /// The test's command line over the image's own in the initrd, where
    /// `atomos-init` reads the line it holds the kernel's to (decision
    /// 0102): the archive's last file. atomos Setup's profile is given a
    /// line made from it as a build makes Setup's from the image's
    /// (decision 0260).
    CommandLine,
    /// No signed PCR policy (decision 0065): the signature of the image it
    /// is made from covers bytes a test image no longer has, so `.pcrpkey`
    /// and `.pcrsig` are left out, and the archive of the `ready` phase's
    /// key taken from the end of its initramfs
    /// (`atomos_image::pcr::unlaid`), until a test that boots the TPM
    /// path gives it a policy of keys of the run's own
    /// (`atomos_engine::deliver::with_policy`).
    Policy,
}

impl Fitting {
    /// Every fitting, in the order a test image applies them.
    pub const ALL: [Self; 28] = [
        Self::Breaking,
        Self::SelinuxFirst,
        Self::Console,
        Self::KernelLogUnlimited,
        Self::DebugFs,
        Self::SeccompLogged,
        Self::PersonsSeccompLogged,
        Self::JournalOnTheConsole,
        Self::Daemon,
        Self::Devices,
        Self::WorldTrust,
        Self::ShortCertificatePeriods,
        Self::UpdatesSaid,
        Self::VaultOpenedLate,
        Self::Vault,
        Self::Signers,
        Self::Radios,
        Self::SetupStandIn,
        Self::JournalSizes,
        Self::CompositorTakenOver,
        Self::SessionLoads,
        Self::Road,
        Self::Laid,
        Self::Fixtures,
        Self::Sources,
        Self::Measured,
        Self::CommandLine,
        Self::Policy,
    ];

    /// The decision, question or roadmap row that makes it.
    #[must_use]
    pub const fn decision(self) -> &'static str {
        match self {
            Self::Breaking => "Q-230",
            Self::SelinuxFirst => "roadmap M24.103",
            Self::ShortCertificatePeriods => "Q-266",
            Self::Console => "Q-184, decision 0031",
            Self::Daemon => "Q-184",
            Self::JournalOnTheConsole => "Q-184, roadmap M4.222",
            Self::KernelLogUnlimited => "roadmap M4.97",
            Self::SeccompLogged | Self::PersonsSeccompLogged => "roadmap M4.283",
            Self::DebugFs => "roadmap M24.106, decision 0263",
            Self::CommandLine => "decision 0102, decision 0260",
            Self::Policy => "decision 0065",
            Self::Devices => "Q-251",
            Self::WorldTrust => "Q-150, Q-151, Q-169",
            Self::UpdatesSaid => "decision 0098",
            Self::VaultOpenedLate => "decision 0032",
            Self::Vault => "Q-170",
            Self::Signers => "roadmap M8.51",
            Self::Radios => "decision 0243",
            Self::SetupStandIn => "decision 0258, decision 0094",
            Self::JournalSizes => "decision 0094, decision 0100, decision 0414, roadmap M3.387",
            Self::CompositorTakenOver => "decision 0293, decision 0414, roadmap M3.387",
            Self::SessionLoads => "decision 0414, roadmap M3.387",
            Self::Road => "roadmap M22.709",
            Self::Laid => "roadmap M4.69, decision 0414, roadmap M3.387",
            Self::Fixtures => "roadmap M3.151",
            Self::Sources => "roadmap M3.227",
            Self::Measured => "decision 0277",
        }
    }

    /// The parameter it adds to the kernel's command line, one word;
    /// `None` for a fitting of the archive or of the sections.
    #[must_use]
    pub const fn parameter(self) -> Option<&'static str> {
        match self {
            Self::Breaking => Some(atomos_image_names::BREAK),
            Self::SelinuxFirst => Some(atomos_image_names::SELINUX_FIRST),
            Self::Console => Some(atomos_image_names::HARNESS_CONSOLE),
            Self::KernelLogUnlimited => Some(atomos_image_names::KERNEL_LOG_UNLIMITED),
            Self::DebugFs => Some(atomos_image_names::DEBUG_FS),
            Self::SeccompLogged => Some(atomos_image_names::SECCOMP_LOGGED),
            Self::PersonsSeccompLogged => Some(atomos_image_names::PERSONS_SECCOMP_LOGGED),
            Self::JournalOnTheConsole
            | Self::Daemon
            | Self::Devices
            | Self::WorldTrust
            | Self::ShortCertificatePeriods
            | Self::UpdatesSaid
            | Self::VaultOpenedLate
            | Self::Vault
            | Self::Signers
            | Self::Radios
            | Self::SetupStandIn
            | Self::JournalSizes
            | Self::CompositorTakenOver
            | Self::SessionLoads
            | Self::Road
            | Self::Laid
            | Self::Fixtures
            | Self::Sources
            | Self::Measured
            | Self::CommandLine
            | Self::Policy => None,
        }
    }

    /// The sections of the image it is made from a test image leaves out;
    /// none for a fitting of the line or of the archive.
    #[must_use]
    pub const fn left_out(self) -> &'static [Section] {
        match self {
            Self::Policy => &[Section::PcrPublicKey, Section::PcrSignature],
            Self::Breaking
            | Self::SelinuxFirst
            | Self::ShortCertificatePeriods
            | Self::Console
            | Self::JournalOnTheConsole
            | Self::KernelLogUnlimited
            | Self::DebugFs
            | Self::SeccompLogged
            | Self::PersonsSeccompLogged
            | Self::Daemon
            | Self::Devices
            | Self::WorldTrust
            | Self::UpdatesSaid
            | Self::VaultOpenedLate
            | Self::Vault
            | Self::Signers
            | Self::Radios
            | Self::SetupStandIn
            | Self::JournalSizes
            | Self::CompositorTakenOver
            | Self::SessionLoads
            | Self::Road
            | Self::Laid
            | Self::Fixtures
            | Self::Sources
            | Self::Measured
            | Self::CommandLine => &[],
        }
    }
}

/// The fittings every test image has, whatever it is asked: the ones a
/// harness reads it by -- whose parameters end its command line, by which
/// a test image is told apart
/// ([`atomos_image_names::fitted_for_a_test`]) -- the daemon, the
/// world's key and clock, which every machine asks, the directory the
/// operator's files are placed from, there where a test places none, the
/// test's line where `atomos-init` reads it, and no policy of the machine's.
pub const ALWAYS: [Fitting; 11] = [
    Fitting::Console,
    Fitting::KernelLogUnlimited,
    Fitting::DebugFs,
    Fitting::SeccompLogged,
    Fitting::PersonsSeccompLogged,
    Fitting::JournalOnTheConsole,
    Fitting::Daemon,
    Fitting::WorldTrust,
    Fitting::Fixtures,
    Fitting::CommandLine,
    Fitting::Policy,
];

/// The exclusive security module the kernel of a test image starts, of
/// those its order names one alone (`security/Kconfig:268@v7.3.10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusiveModule {
    /// The one the image's own line starts, as it ships: its kernel's
    /// order, `AppArmor` first.
    AsShipped,
    /// `SELinux` in `AppArmor`'s place ([`Fitting::SelinuxFirst`]), for the
    /// guests that develop its policy until it enforces on every image.
    Selinux,
}

impl ExclusiveModule {
    /// Its word, as a kept test image's name takes it ([`crate::kept_as`]).
    #[must_use]
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::AsShipped => "as-shipped",
            Self::Selinux => "selinux",
        }
    }
}

/// The test fitting: what a test image is made with beyond the image it is
/// made from -- each field a [`Fitting`] or the value one is laid with.
/// Shown for debugging without what it lays: the vault's copy and the
/// operator's files are secrets wherever they are printed. The record of
/// the copies' sources is shown by its size alone as well -- its digests
/// tell nothing the image does not, but a debugging print is no place to
/// judge which of an operator's names may be shown.
#[derive(Clone)]
pub struct TestFitting<'a> {
    /// The assertion daemon's program ([`Fitting::Daemon`]).
    pub daemon: &'a [u8],
    /// The files the operator's tests place ([`Fitting::Fixtures`]).
    pub fixtures: Vec<Fixture<'a>>,
    /// The record of what each file the image copies was copied from
    /// ([`Fitting::Sources`], [`atomos_test_world::sources`]): none for an
    /// image tested without its project.
    pub sources: Option<&'a str>,
    /// Whether the daemon breaks what it asked ([`Fitting::Breaking`]).
    pub breaking: bool,
    /// The exclusive security module the kernel starts: the image's own,
    /// or `SELinux` in `AppArmor`'s place ([`Fitting::SelinuxFirst`]).
    pub exclusive_module: ExclusiveModule,
    /// Whether the test's certificate periods are short
    /// ([`Fitting::ShortCertificatePeriods`]).
    pub short_certificate_periods: bool,
    /// For an image whose vault opens at boot, the vault the test opens
    /// instead ([`Fitting::Vault`]): the operator's under a passphrase of
    /// the run's own.
    pub vault: Option<&'a str>,
    /// The certificates, in PEM, of the keys a version the machine is
    /// handed may be signed with, laid over the image's own list
    /// ([`Fitting::Signers`]): the project's, and the run's own key's,
    /// which signs what the test makes of an image. None leaves the
    /// image's list as it ships.
    pub signers: Option<&'a str>,
    /// The WLANs the image joins, whose access points the test stands for
    /// ([`Fitting::Radios`]).
    pub aired: &'a [Aired<'a>],
    /// The stand-in for atomos Setup ([`Fitting::SetupStandIn`]),
    /// `atomos-test-setup`'s program, and the way the image's vault opens,
    /// for an image whose vault opens at boot (decision 0258 as amended
    /// 2026-12-23, D-20261224-0120): at the machine's first start, the
    /// device's own key made and the vault installed with the unlock key of
    /// the test's copy, handed as the credential [`SETUP_CREDENTIAL`] -- the
    /// key sealed once by the TPM under the moment of the next start where
    /// the TPM opens the vault, wrapped under the copy's key where a
    /// passphrase does -- on the ESP, and the machine started again where
    /// the TPM's seal asks for the next start, so that the keyring opens it
    /// there at every start as it opens what Setup installs.
    pub setup: Option<(&'a [u8], atomos_config::schema::vault::Unlock)>,
    /// The stand-in for atomos Setup's definition of atomos's NV indices
    /// ([`Fitting::SetupStandIn`]), for an image that takes updates
    /// (decision 0094 as amended 2026-12-26): `atomos-test-setup`'s program
    /// and the count of the installed version's day, which at every start
    /// before the minimum is read it defines every index of atomos's with,
    /// as Setup defines them at installation, where the TPM holds no
    /// minimum yet -- nothing at run time defines one.
    pub provisioning: Option<Provisioning<'a>>,
    /// Whom the desktop's compositor tells what the session shows
    /// ([`Fitting::Road`]): the test agent's unit where the test drives the
    /// session as a person does.
    pub road: Observer,
    /// Whether the machine is one an administrator pushes versions to
    /// ([`Fitting::UpdatesSaid`]).
    pub updates_said: bool,
    /// The journal's file sizes a test measures a reader by
    /// ([`Fitting::JournalSizes`]); none in any other test.
    pub journal_sizes: Option<JournalSizes<'a>>,
    /// The way a compositor taken over lets the console go, the daemon's
    /// stand-in in its place ([`Fitting::CompositorTakenOver`]); none in
    /// any other test.
    pub taken_over: Option<atomos_test_world::fitted::TakenOver>,
    /// The loads a test lays in a person's slice
    /// ([`Fitting::SessionLoads`]); none in any other test.
    pub session_loads: &'a [SessionLoad],
    /// The files laid over the root that the test stands in with, or sets
    /// a part of the image aside with ([`Fitting::Laid`]).
    pub laid: &'a [Laid],
    /// The services of the machine's own a coverage run measures, by name
    /// ([`Fitting::Measured`]): each told by a drop-in of the test's where
    /// its runtime writes what of its code ran. None in any other run.
    pub measured: Vec<&'a str>,
}

impl std::fmt::Debug for TestFitting<'_> {
    /// The switches, the program's and each file's size, and whether a vault
    /// is laid -- never a byte of the vault or of a file.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TestFitting")
            .field("daemon", &format_args!("{} bytes", self.daemon.len()))
            .field("fixtures", &self.fixtures)
            .field(
                "sources",
                &self.sources.map(|record| format!("{} bytes", record.len())),
            )
            .field("breaking", &self.breaking)
            .field("exclusive_module", &self.exclusive_module)
            .field("short_certificate_periods", &self.short_certificate_periods)
            .field("vault", &self.vault.map(|_| "the test's copy"))
            .field("signers", &self.signers.map(str::len))
            .field("aired", &self.aired)
            .field("setup", &self.setup.is_some())
            .field(
                "provisioning",
                &self.provisioning.map(|(_, installed)| installed),
            )
            .field("road", &self.road)
            .field("updates_said", &self.updates_said)
            .field("journal_sizes", &self.journal_sizes)
            .field("taken_over", &self.taken_over)
            .field("session_loads", &self.session_loads)
            .field(
                "laid",
                &self.laid.iter().map(|file| &file.path).collect::<Vec<_>>(),
            )
            .field("measured", &self.measured)
            .finish()
    }
}

impl<'a> TestFitting<'a> {
    /// The fitting every test image has and nothing else, with the daemon
    /// `daemon`.
    #[must_use]
    pub fn alone(daemon: &'a [u8]) -> Self {
        Self {
            daemon,
            fixtures: Vec::new(),
            sources: None,
            breaking: false,
            exclusive_module: ExclusiveModule::AsShipped,
            short_certificate_periods: false,
            vault: None,
            signers: None,
            aired: &[],
            setup: None,
            provisioning: None,
            road: Observer::Nobody,
            updates_said: false,
            journal_sizes: None,
            taken_over: None,
            session_loads: &[],
            laid: &[],
            measured: Vec::new(),
        }
    }

    /// This fitting with the stand-ins for atomos Setup `stand_ins`: the
    /// one that installs the device's key ([`TestFitting::setup`]) and the one that
    /// defines atomos's NV indices ([`TestFitting::provisioning`]).
    #[must_use]
    pub fn stood_in(self, (setup, provisioning): StandIns<'a>) -> Self {
        Self {
            setup,
            provisioning,
            ..self
        }
    }

    /// The fittings of the command line this fitting asks for, in the
    /// order their parameters follow the image's own line.
    #[must_use]
    pub fn on_the_command_line(&self) -> Vec<Fitting> {
        Fitting::ALL
            .into_iter()
            .filter(|fitting| fitting.parameter().is_some())
            .filter(|fitting| match fitting {
                Fitting::Breaking => self.breaking,
                Fitting::SelinuxFirst => self.exclusive_module == ExclusiveModule::Selinux,
                _ => ALWAYS.contains(fitting),
            })
            .collect()
    }

    /// Every field of the fitting, each as a field of a framed digest, which
    /// a kept test image is named by beside the image it is made from
    /// ([`crate::kept_as`]): destructured whole, so that a field added to
    /// the fitting is a field of the name, or the reason the image is never
    /// kept, before it compiles (CONTRIBUTING §13). None where the image is
    /// the run's own and never kept: a file a test places
    /// ([`TestFitting::fixtures`]), the vault's copy ([`TestFitting::vault`])
    /// and a WLAN's passphrase, which the copy holds ([`TestFitting::aired`]),
    /// each of which may be a project's secret, where the cache is no place
    /// of the project's (roadmap M3.151); and the services a coverage run
    /// measures ([`TestFitting::measured`]), whose counts are the run's own
    /// (decision 0277 §9).
    ///
    /// An optional field is its presence, then its parts where it is there;
    /// a list its count, then each item's parts, so that no two fittings
    /// feed one list of fields.
    #[must_use]
    pub(crate) fn kept_fields(&self) -> Option<Vec<Cow<'a, [u8]>>> {
        let Self {
            daemon,
            fixtures,
            sources,
            breaking,
            exclusive_module,
            short_certificate_periods,
            vault,
            signers,
            aired,
            setup,
            provisioning,
            road,
            updates_said,
            journal_sizes,
            taken_over,
            session_loads,
            laid,
            measured,
        } = self;
        if !fixtures.is_empty() || vault.is_some() || !aired.is_empty() || !measured.is_empty() {
            return None;
        }
        let switch = |on: bool| Cow::Owned(vec![u8::from(on)]);
        let word = |said: &'static str| Cow::Borrowed(said.as_bytes());
        let mut fields = vec![
            Cow::Borrowed(*daemon),
            switch(*breaking),
            word(exclusive_module.word()),
            switch(*short_certificate_periods),
            switch(*updates_said),
            word(match road {
                Observer::Nobody => "nobody",
                Observer::Agent => "agent",
            }),
            switch(signers.is_some()),
        ];
        fields.extend(signers.map(|pem| Cow::Borrowed(pem.as_bytes())));
        fields.push(switch(sources.is_some()));
        fields.extend(sources.map(|record| Cow::Borrowed(record.as_bytes())));
        fields.push(switch(setup.is_some()));
        if let Some((program, way)) = setup {
            fields.extend([Cow::Borrowed(*program), word(way.word())]);
        }
        fields.push(switch(provisioning.is_some()));
        if let Some((program, installed)) = provisioning {
            fields.extend([
                Cow::Borrowed(*program),
                Cow::Owned(installed.to_le_bytes().to_vec()),
            ]);
        }
        fields.push(switch(journal_sizes.is_some()));
        if let Some(JournalSizes {
            shipped,
            mebibytes,
            lines,
            rounds,
        }) = *journal_sizes
        {
            fields.push(Cow::Borrowed(shipped.as_bytes()));
            fields.push(Cow::Owned((mebibytes.len() as u64).to_le_bytes().to_vec()));
            fields.extend(
                mebibytes
                    .iter()
                    .map(|size| Cow::Owned(size.to_le_bytes().to_vec())),
            );
            fields.extend([
                Cow::Owned(lines.to_le_bytes().to_vec()),
                Cow::Owned(rounds.to_le_bytes().to_vec()),
            ]);
        }
        fields.push(switch(taken_over.is_some()));
        fields.extend(taken_over.map(|way| word(way.word())));
        fields.push(Cow::Owned(
            (session_loads.len() as u64).to_le_bytes().to_vec(),
        ));
        fields.extend(session_loads.iter().map(|load| match load {
            SessionLoad::Ballast => word("ballast"),
        }));
        fields.push(Cow::Owned((laid.len() as u64).to_le_bytes().to_vec()));
        for Laid {
            path,
            mode,
            content,
        } in *laid
        {
            fields.extend([
                Cow::Borrowed(path.as_bytes()),
                Cow::Owned(mode.to_le_bytes().to_vec()),
            ]);
            fields.extend(match content {
                Content::Directory => vec![word("directory")],
                Content::File(bytes) => vec![word("file"), Cow::Borrowed(bytes.as_slice())],
                Content::Symlink(target) => vec![word("link"), Cow::Borrowed(target.as_bytes())],
            });
        }
        Some(fields)
    }

    /// The command line of the test image made from an image whose line is
    /// `shipped`: the image's own, whole, and then the parameters of
    /// [`TestFitting::on_the_command_line`] -- [`Fitting::Console`]'s only
    /// where `shipped` names no serial console, and the console the machine
    /// shows ([`shown_console`]) named after it, so that the consoles the
    /// image has stay its own beside the harness's and the last of them
    /// stays `/dev/console`.
    #[must_use]
    pub fn command_line(&self, shipped: &str) -> String {
        let mut line = shipped.to_owned();
        for fitting in self.on_the_command_line() {
            let parameter = match fitting {
                Fitting::Console if read_on_its_serial_console(shipped) => None,
                Fitting::Console => {
                    line.push(' ');
                    line.push_str(atomos_image_names::HARNESS_CONSOLE);
                    Some(shown_console(shipped))
                }
                _ => fitting.parameter(),
            };
            if let Some(parameter) = parameter {
                line.push(' ');
                line.push_str(parameter);
            }
        }
        line
    }
}

/// Whether a test's harness reads a machine started from an image whose
/// line is `line` -- one that ships, or a test image made from it -- on the
/// machine's first serial line, `ttyS0`: where the line names that one a
/// console, as a virtual machine's does (Q-075). Linux binds a serial
/// console to one port, the first named of its kind ("one console per
/// device type", Documentation/admin-guide/serial-console.rst), so a
/// second serial line named after it would be no console. Elsewhere the
/// harness reads the second serial line, which [`Fitting::Console`] names.
#[must_use]
pub fn read_on_its_serial_console(line: &str) -> bool {
    atomos_image_names::harness_tty(line) == atomos_image_names::FIRST_TTY
}

/// The console Linux takes where its command line names none: the first
/// virtual terminal, `tty0` -- the screen's, which the line's kernel builds
/// in (`CONFIG_VT_CONSOLE=y`, Linux's default with the console's `VT`,
/// `crates/atomos-base-line/data/configurations`) -- named by a test
/// image's line where the image's names none, so that a console named for
/// the harness ([`Fitting::Console`]) takes it from no machine that has
/// it.
pub const DEFAULT_CONSOLE: &str = "console=tty0";

/// The console a machine started from an image whose line is `line` shows
/// what it says on, its `/dev/console`: the last the line names -- the
/// kernel's preferred console is the last `console=` named, and naming one
/// again makes it the last (`Documentation/admin-guide/serial-console.rst`)
/// -- or [`DEFAULT_CONSOLE`] where it names none.
#[must_use]
pub fn shown_console(line: &str) -> &str {
    line.split_ascii_whitespace()
        .rfind(|word| word.starts_with("console="))
        .unwrap_or(DEFAULT_CONSOLE)
}

/// A file a test lays over the root at boot ([`Fitting::Laid`]): its
/// place, an absolute path of the root's, and what lies there -- a file of
/// a mode, or a link, as a module's units are enabled by one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    /// Where it is laid, absolute.
    pub(crate) path: String,
    /// Its mode: a link's is every permission, as a link's always is.
    pub(crate) mode: u32,
    /// What lies there.
    pub(crate) content: Content,
}

impl Laid {
    /// The file `bytes` of `mode`, laid at `path`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Unplaced`] where `path` is not absolute, or holds a
    /// component that is empty, `.` or `..`.
    pub fn file(path: &str, mode: u32, bytes: Vec<u8>) -> Result<Self, crate::Error> {
        Self::placed(path, mode, Content::File(bytes))
    }

    /// A link at `path` to `target`.
    ///
    /// # Errors
    ///
    /// As [`Laid::file`].
    pub fn link(path: &str, target: &str) -> Result<Self, crate::Error> {
        Self::placed(path, 0o777, Content::Symlink(target.to_owned()))
    }

    /// `content` of `mode` at `path`, a place of the root's.
    fn placed(path: &str, mode: u32, content: Content) -> Result<Self, crate::Error> {
        let unplaced = |why| {
            Err(crate::Error::Unplaced {
                path: path.to_owned(),
                why,
            })
        };
        let Some(relative) = path.strip_prefix('/') else {
            return unplaced("it is not absolute");
        };
        if relative
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
        {
            return unplaced("a component of it is empty, `.` or `..`");
        }
        Ok(Self {
            path: path.to_owned(),
            mode,
            content,
        })
    }
}

/// Whom a desktop's compositor tells what its session shows
/// ([`TestFitting::road`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Observer {
    /// Nobody: it serves no observation, as a shipped image's compositor.
    #[default]
    Nobody,
    /// The test agent's unit, which drives the session as a person does
    /// ([`Fitting::Road`]).
    Agent,
}

/// The journal's file sizes a test measures a reader by
/// ([`Fitting::JournalSizes`]): each a namespace of journald's own
/// ([`atomos_test_world::fitted::namespace`]), flooded with as many lines,
/// then every namespace read whole by turns, as many rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalSizes<'a> {
    /// journald's configuration as the machine ships it
    /// (`atomos_modules::journal::configuration` for its pool and days):
    /// each namespace's is this one, but its `SystemMaxFileSize=` the size
    /// measured and no rate limit, so that every line of a flood is kept --
    /// so that what is measured is the journal that ships.
    pub shipped: &'a str,
    /// The file sizes, in MiB, each once.
    pub mebibytes: &'a [u32],
    /// The lines each namespace is flooded with.
    pub lines: u32,
    /// How often each namespace is read whole.
    pub rounds: u32,
}

/// A load a test lays in a person's slice ([`Fitting::SessionLoads`]): a
/// unit of her own service manager, laid at rest, started by her manager
/// once the daemon, asked on its line, connects to its socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLoad {
    /// Memory held past a budget, as many MiB as the daemon asks on its
    /// socket (`atomos_test_world::fitted::BALLAST`).
    Ballast,
}

/// A file an operator's test places (roadmap M3.151), as the test's layer
/// carries it: at its path on the machine below
/// [`atomos_test_world::FIXTURES`], with the mode it is placed with. Never
/// in what ships: the build reads no such file, and only a test's layer
/// holds one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fixture<'a> {
    /// The absolute path on the machine it is placed at.
    pub to: &'a str,
    /// The mode it is placed with: the test's, or Git's.
    pub mode: u32,
    /// What it holds.
    pub content: &'a [u8],
}

impl std::fmt::Debug for Fixture<'_> {
    /// Its place, its mode and its size, never what it holds: an operator's
    /// file may be a secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Fixture")
            .field("to", &self.to)
            .field("mode", &format_args!("{:o}", self.mode))
            .field("content", &format_args!("{} bytes", self.content.len()))
            .finish()
    }
}

/// A WLAN the image joins, as the test stands for its access point: a
/// simulated radio of the test's own, in a network namespace of its own,
/// beside the radio the machine is given -- both the kernel's
/// `mac80211_hwsim`, which shares one air between them -- bridged to a wire
/// the prober stands on the network at.
#[derive(Clone, Copy)]
pub struct Aired<'a> {
    /// The network, by its name: what the machine's radio is called.
    pub network: &'a str,
    /// The radio the image binds the network to, by its hardware address,
    /// which the machine's simulated one is given; none where it is bound
    /// by its slot or by nothing, and is only named.
    pub port: Option<&'a str>,
    /// The name the access point broadcasts.
    pub ssid: &'a str,
    /// What it lets in with: the passphrase the test's copy of the vault
    /// holds for the network.
    pub passphrase: &'a str,
    /// The hardware address of the card the test gives the machine for the
    /// access point's wire, which the access point takes for its own.
    pub wire: &'a str,
}

impl std::fmt::Debug for Aired<'_> {
    /// Without the passphrase, which is a secret wherever it is printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Aired")
            .field("network", &self.network)
            .field("port", &self.port)
            .field("ssid", &self.ssid)
            .field("wire", &self.wire)
            .finish_non_exhaustive()
    }
}

/// The hardware address `mac80211_hwsim` gives its `index`th radio, which
/// is how the test tells its radios apart: the machine's first, the
/// access points' after them.
#[must_use]
pub fn simulated_radio(index: usize) -> String {
    format!(
        "02:00:00:{:02x}:{:02x}:00",
        (index >> 8) & 0xff,
        index & 0xff
    )
}

/// The credential the test hands a machine whose vault opens at boot,
/// which it stands in for atomos Setup with ([`TestFitting::setup`]): the
/// unlock key of the test's copy of the vault, its 32 bytes, as the
/// administrators hand Setup the image's key (decision 0258, as amended
/// 2026-12-23; Q-484) -- handed as a binary credential, derived on the
/// test's side, so that the installation derives nothing from a
/// passphrase.
pub const SETUP_CREDENTIAL: &str = "atomos.test.setup";

/// Whether a test stands in for atomos Setup ([`TestFitting::setup`]) for
/// an image whose vault opens `unlock` at boot -- `None` where it opens at
/// none: on every way a vault opens at boot, since every installed device's
/// vault opens with its own key, which Setup makes (D-20261224-0120) --
/// sealed to the TPM, or wrapped under the image's key a passphrase gives.
/// Decided here once, for `atomos test` and the acceptance tests alike.
#[must_use]
pub fn stands_in_for_setup(unlock: Option<atomos_config::schema::vault::Unlock>) -> bool {
    unlock.is_some()
}

/// Whether a machine whose claims are `claims` -- a line each, its id
/// first, as an image carries them -- takes updates: every such machine,
/// and no other, is held to the minimum version
/// ([`atomos_config::schema::update::FLOOR_CLAIM`]), and atomos Setup lays
/// atomos's NV indices as it installs it, which a test stands in for
/// ([`TestFitting::provisioning`], decision 0094 as amended 2026-12-27).
/// Decided here once, for `atomos test` and the acceptance tests alike.
#[must_use]
pub fn takes_updates(claims: &str) -> bool {
    claims
        .lines()
        .filter_map(|line| line.split('\t').next())
        .any(|id| id == atomos_config::schema::update::FLOOR_CLAIM)
}

/// What the stand-in for atomos Setup says once the seal is on the ESP, as
/// the machine starts again, as the console shows it: the name of its
/// message, [`TEST_SETUP_INSTALLED`](atomos_journal::message::test_setup::TEST_SETUP_INSTALLED),
/// at the head of the entry's text, by which a test finds the line after
/// which it lets a reboot it asks for end it again -- by the message's
/// identity, never its words (decision 0256 §2).
#[must_use]
pub fn setup_installed() -> String {
    atomos_journal::message::test_setup::installed_said()
}

/// The stand-in for atomos Setup's definition of atomos's NV indices
/// ([`TestFitting::provisioning`]): `atomos-test-setup`'s program, and the
/// count of the installed version's day it counts the minimum to.
pub type Provisioning<'a> = (&'a [u8], u64);

/// The stand-ins for atomos Setup a machine is given, each where it needs
/// it: the program that installs the device's key, with the way its vault
/// opens ([`TestFitting::setup`]), and the definition of atomos's NV
/// indices ([`TestFitting::provisioning`]).
pub type StandIns<'a> = (
    Option<(&'a [u8], atomos_config::schema::vault::Unlock)>,
    Option<Provisioning<'a>>,
);

/// Where the stand-in for atomos Setup's program goes, beside the test's
/// daemon.
pub const SETUP_PROGRAM: &str = atomos_test_world::SETUP_PROGRAM;

#[cfg(test)]
mod tests {
    use super::{
        ALWAYS, Aired, ExclusiveModule, Fitting, TestFitting, setup_installed, stands_in_for_setup,
    };

    /// Verifies: REQ-TESTIMAGE-8. Technique: partition -- the stand-in's
    /// line that the vault is installed, and its line of another message.
    /// Oracle: specification: as a console shows a line after the unit's
    /// name, its message's name in brackets at the head of its text, the
    /// first holds the mark a test finds it by, the other not.
    #[test]
    fn the_stand_in_s_installed_line_is_found_by_its_message_s_name() {
        let installed = setup_installed();
        assert_eq!(installed, "[test-setup-installed] ");
        for (line, found) in [
            (
                "atomos-test-setup[431]: [test-setup-installed] the device's vault is installed",
                true,
            ),
            (
                "atomos-test-setup[431]: [test-setup-key-made] the device's own key is made",
                false,
            ),
        ] {
            assert_eq!(line.contains(&installed), found, "{line}");
        }
    }

    /// Verifies: REQ-TESTIMAGE-12, REQ-TESTIMAGE-15. Technique: decision-table. Oracle: specification.
    ///
    /// Every rule of the three switches a test asks for, all eight, on an image that
    /// names no console -- hardware's --, on one that names a virtual
    /// machine's two, on one that names the screen's alone and on one that
    /// names the first serial line with its speed; the parameters are the
    /// ones Q-184, Q-230, roadmap M24.103, M4.97 and M24.106 name, in the
    /// order the line has always had them -- `SELinux` first's after the
    /// breaking run's, the harness's after them, debugfs's last -- and every
    /// console the image has stays one: the
    /// harness's second line named before the console the machine shows,
    /// which the kernel takes, named last, for `/dev/console`
    /// (archreview-r9 §8, the coordinator's ruling of 2026-12-28), where the
    /// image names no serial console, and none added where it names one, as
    /// the kernel binds one serial port
    /// (`Documentation/admin-guide/serial-console.rst`). The long run's
    /// short periods (Q-266) are no word of the line: they are the keyring's
    /// configuration, in the layer.
    #[test]
    fn the_command_line_adds_exactly_the_fittings_asked_for() {
        let hardware = "atomos.upper_size=50% roothash=x";
        let vm = format!("{hardware} console=tty0 console=ttyS0");
        let screen = format!("{hardware} console=tty0");
        let fast = format!("{hardware} console=ttyS0,115200n8");
        let selinux = " lsm=landlock,lockdown,yama,selinux,ipe,bpf";
        let (shipped, first) = (ExclusiveModule::AsShipped, ExclusiveModule::Selinux);
        for (breaking, exclusive_module, short_certificate_periods, said) in [
            (false, shipped, false, String::new()),
            (true, shipped, false, " atomos.break".to_owned()),
            (false, shipped, true, String::new()),
            (true, shipped, true, " atomos.break".to_owned()),
            (false, first, false, selinux.to_owned()),
            (true, first, false, format!(" atomos.break{selinux}")),
            (false, first, true, selinux.to_owned()),
            (true, first, true, format!(" atomos.break{selinux}")),
        ] {
            let fitting = TestFitting {
                breaking,
                exclusive_module,
                short_certificate_periods,
                ..TestFitting::alone(b"a daemon")
            };
            for (image, consoles, own, shown) in [
                (
                    hardware,
                    " console=ttyS1 console=tty0",
                    false,
                    "console=tty0",
                ),
                (vm.as_str(), "", true, "console=ttyS0"),
                (
                    screen.as_str(),
                    " console=ttyS1 console=tty0",
                    false,
                    "console=tty0",
                ),
                (fast.as_str(), "", true, "console=ttyS0,115200n8"),
            ] {
                assert_eq!(super::read_on_its_serial_console(image), own, "{image}");
                let line = fitting.command_line(image);
                // And of the test image made from it, which a test may be
                // handed as it is; the console it shows on the one the
                // image shows on.
                assert_eq!(super::read_on_its_serial_console(&line), own, "{line}");
                assert_eq!(super::shown_console(image), shown, "{image}");
                assert_eq!(super::shown_console(&line), shown, "{line}");
                assert_eq!(
                    line,
                    format!(
                        "{image}{said}{consoles} sysctl.kernel.printk_ratelimit=0 debugfs=on \
                         SYSTEMD_LOG_SECCOMP=1 systemd.setenv=SYSTEMD_LOG_SECCOMP=1"
                    )
                );
                assert!(line.starts_with(image), "{line}");
                assert!(atomos_image_names::fitted_for_a_test(&line), "{line}");
            }
        }
        assert!(!atomos_image_names::fitted_for_a_test(hardware));
        assert!(!atomos_image_names::fitted_for_a_test(&vm));
    }

    /// Verifies: REQ-BOOT-254. Technique: exhaustive -- every fitting every
    /// test image has. Oracle: specification: the parameters of [`ALWAYS`]
    /// but the harness's console, which a test image adds only where its
    /// image names no serial console of its own, in the order
    /// [`TestFitting::command_line`] writes them, are the words
    /// `atomos-init` and `atomos test` tell a test image's line by
    /// (`atomos_image_names::TEST_LINE_END`), so that every line the fitting
    /// writes is one `atomos-init` lays a test's parts under.
    #[test]
    fn the_fittings_every_test_image_has_end_its_line_in_the_words_it_is_told_by() {
        let ended: Vec<&str> = ALWAYS
            .into_iter()
            .filter(|fitting| *fitting != Fitting::Console)
            .filter_map(Fitting::parameter)
            .collect();
        assert_eq!(ended, atomos_image_names::TEST_LINE_END);
    }

    /// The fitting `ALL` holds at `fitting`'s place, by a match the
    /// compiler holds exhaustive: a fitting declared and left out of
    /// `ALL` fails to compile here.
    const fn place_of(fitting: Fitting) -> usize {
        match fitting {
            Fitting::Breaking => 0,
            Fitting::SelinuxFirst => 1,
            Fitting::Console => 2,
            Fitting::KernelLogUnlimited => 3,
            Fitting::DebugFs => 4,
            Fitting::SeccompLogged => 5,
            Fitting::PersonsSeccompLogged => 6,
            Fitting::JournalOnTheConsole => 7,
            Fitting::Daemon => 8,
            Fitting::Devices => 9,
            Fitting::WorldTrust => 10,
            Fitting::ShortCertificatePeriods => 11,
            Fitting::UpdatesSaid => 12,
            Fitting::VaultOpenedLate => 13,
            Fitting::Vault => 14,
            Fitting::Signers => 15,
            Fitting::Radios => 16,
            Fitting::SetupStandIn => 17,
            Fitting::JournalSizes => 18,
            Fitting::CompositorTakenOver => 19,
            Fitting::SessionLoads => 20,
            Fitting::Road => 21,
            Fitting::Laid => 22,
            Fitting::Fixtures => 23,
            Fitting::Sources => 24,
            Fitting::Measured => 25,
            Fitting::CommandLine => 26,
            Fitting::Policy => 27,
        }
    }

    /// Whether the repository records `id` -- `Q-<n>` a settled question of
    /// `docs/QUESTIONS.md`, `decision <n>` a record of `docs/decisions/`,
    /// `roadmap <row>` a row of the roadmap.
    fn recorded(id: &str) -> bool {
        let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
        let read = |path: &str| std::fs::read_to_string(docs.join(path)).expect("readable");
        if let Some(number) = id.strip_prefix("decision ") {
            std::fs::read_dir(docs.join("decisions"))
                .expect("readable")
                .any(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .starts_with(&format!("{number}-"))
                })
        } else if let Some(row) = id.strip_prefix("roadmap ") {
            read("planning/roadmap.md").contains(&format!("\n| {row} |"))
        } else {
            id.starts_with("Q-") && read("QUESTIONS.md").contains(&format!("\n| {id} |"))
        }
    }

    /// Verifies: decision 0414 point 2, roadmap M3.387. Technique:
    /// example-based. Oracle: specification.
    ///
    /// A measurement's drawing of a part of the image -- the shell's memory
    /// measured another way than it ships -- is laid at rest as the files
    /// laid over the root are, and that fitting names the decision and the
    /// row that made it so, beside its own.
    #[test]
    fn a_measurement_s_drawing_is_declared_by_the_files_laid_over_the_root() {
        for id in ["roadmap M4.69", "decision 0414", "roadmap M3.387"] {
            assert!(
                Fitting::Laid
                    .decision()
                    .split(", ")
                    .any(|named| named == id),
                "{id} in {}",
                Fitting::Laid.decision()
            );
        }
    }

    /// Verifies: REQ-TESTIMAGE-3. Technique: exhaustive. Oracle: specification.
    ///
    /// Every fitting is listed once, at its place, with the decisions that
    /// make it, each a record the repository keeps; the parameters are
    /// exactly the command line's fittings, each one word; the sections left
    /// out exactly the policy's (decision 0065); and the ones a test image
    /// has unasked are those among [`ALWAYS`] (archreview-r9 A-4).
    #[test]
    fn every_fitting_is_declared_once_with_its_decision() {
        for (place, fitting) in Fitting::ALL.into_iter().enumerate() {
            assert_eq!(place_of(fitting), place, "{fitting:?}");
            for id in fitting.decision().split(", ") {
                assert!(recorded(id), "{fitting:?}: {id} is recorded nowhere");
            }
            if let Some(parameter) = fitting.parameter() {
                assert!(!parameter.is_empty(), "{fitting:?}");
                assert!(!parameter.contains(char::is_whitespace), "{fitting:?}");
            }
        }
        assert!(!recorded("Q-0"));
        // Split, so that the records' rule reads no reference here.
        assert!(!recorded(concat!("decision ", "9999")));
        assert!(!recorded("roadmap M0.0"));
        let left_out: Vec<(Fitting, &[atomos_image::uki::Section])> = Fitting::ALL
            .into_iter()
            .filter(|fitting| !fitting.left_out().is_empty())
            .map(|fitting| (fitting, fitting.left_out()))
            .collect();
        assert_eq!(
            left_out,
            [(
                Fitting::Policy,
                &[
                    atomos_image::uki::Section::PcrPublicKey,
                    atomos_image::uki::Section::PcrSignature
                ][..]
            )]
        );
        let on_the_line: Vec<Fitting> = Fitting::ALL
            .into_iter()
            .filter(|fitting| fitting.parameter().is_some())
            .collect();
        assert_eq!(
            on_the_line,
            [
                Fitting::Breaking,
                Fitting::SelinuxFirst,
                Fitting::Console,
                Fitting::KernelLogUnlimited,
                Fitting::DebugFs,
                Fitting::SeccompLogged,
                Fitting::PersonsSeccompLogged
            ]
        );
        assert_eq!(
            TestFitting::alone(b"a daemon").on_the_command_line(),
            [
                Fitting::Console,
                Fitting::KernelLogUnlimited,
                Fitting::DebugFs,
                Fitting::SeccompLogged,
                Fitting::PersonsSeccompLogged
            ]
        );
        assert!(ALWAYS.iter().all(|fitting| Fitting::ALL.contains(fitting)));
    }

    /// Verifies: REQ-TESTIMAGE-6. Technique: partition. Oracle: specification.
    ///
    /// Every value that holds a secret, as `Debug` shows it -- the fitting
    /// with the vault's copy and an operator's file, each kind of entry of
    /// the layer, and a WLAN's passphrase -- shown by what it is, never by
    /// what it holds (CONTRIBUTING §12).
    #[test]
    fn what_is_shown_for_debugging_says_no_secret() {
        let fixtures = vec![super::Fixture {
            to: "/srv/import/key.pem",
            mode: 0o600,
            content: b"an operator's private key",
        }];
        let fitting = TestFitting {
            fixtures,
            sources: Some("file\t/etc/motd\t\t4f1c\t644\n"),
            vault: Some("atomos vault\nthe run's passphrase\n"),
            ..TestFitting::alone(b"a daemon")
        };
        let shown = format!("{fitting:?}");
        assert_eq!(
            shown,
            "TestFitting { daemon: 8 bytes, fixtures: [Fixture { to: \"/srv/import/key.pem\", \
             mode: 600, content: 25 bytes }], sources: Some(\"25 bytes\"), breaking: false, \
             exclusive_module: AsShipped, short_certificate_periods: false, \
             vault: Some(\"the test's copy\"), signers: None, aired: [], setup: false, \
             provisioning: None, road: Nobody, updates_said: false, journal_sizes: None, \
             taken_over: None, session_loads: [], laid: [], measured: [] }"
        );
        let entries = [
            crate::layer::Entry {
                fitting: Fitting::Vault,
                path: "atomos/test/etc/atomos/vault".to_owned(),
                mode: 0o600,
                content: atomos_initramfs::Content::File(b"the run's passphrase".to_vec()),
            },
            crate::layer::Entry {
                fitting: Fitting::Fixtures,
                path: "atomos/test/usr/lib/atomos/fixtures".to_owned(),
                mode: 0o700,
                content: atomos_initramfs::Content::Directory,
            },
            crate::layer::Entry {
                fitting: Fitting::Daemon,
                path: "atomos/test/etc/systemd/system/multi-user.target.wants/a.service".to_owned(),
                mode: 0o777,
                content: atomos_initramfs::Content::Symlink("/a.service".to_owned()),
            },
        ];
        assert_eq!(
            format!("{entries:?}"),
            "[Entry { fitting: Vault, path: \"atomos/test/etc/atomos/vault\", mode: 600, \
             content: 20 bytes }, Entry { fitting: Fixtures, path: \
             \"atomos/test/usr/lib/atomos/fixtures\", mode: 700, content: a directory }, \
             Entry { fitting: Daemon, path: \
             \"atomos/test/etc/systemd/system/multi-user.target.wants/a.service\", mode: 777, \
             content: a link to /a.service }]"
        );
        let aired = Aired {
            network: "office",
            port: Some("02:00:00:00:00:01"),
            ssid: "atomos",
            passphrase: "the network's passphrase",
            wire: "02:00:00:00:00:02",
        };
        assert_eq!(
            format!("{aired:?}"),
            "Aired { network: \"office\", port: Some(\"02:00:00:00:00:01\"), ssid: \"atomos\", \
             wire: \"02:00:00:00:00:02\", .. }"
        );
    }

    /// Verifies: REQ-TESTIMAGE-8. Technique: exhaustive. Oracle: specification.
    ///
    /// Every way a vault opens; the test stands in for Setup wherever the
    /// vault opens at boot (decision 0258, D-20261224-0120), and nowhere
    /// else.
    #[test]
    fn a_test_stands_in_for_setup_wherever_the_vault_opens_at_boot() {
        use atomos_config::schema::vault::Unlock;
        for unlock in [Unlock::Tpm, Unlock::Hypervisor, Unlock::Passphrase] {
            assert!(stands_in_for_setup(Some(unlock)), "{unlock:?}");
        }
        assert!(!stands_in_for_setup(None));
    }

    /// Verifies: REQ-TPM-22. Technique: partition -- the minimum's claim
    /// first on a line, the minimum's id inside another's line or as the
    /// prefix of another id, no claims. Oracle: specification: a machine
    /// takes updates exactly where it claims the minimum.
    #[test]
    fn a_machine_takes_updates_exactly_where_it_claims_the_minimum() {
        use atomos_config::schema::update::FLOOR_CLAIM;
        assert!(super::takes_updates(&format!(
            "net:up\tip link\n{FLOOR_CLAIM}\tread it\n"
        )));
        for claims in [
            String::new(),
            format!("net:up\tsays {FLOOR_CLAIM}\n"),
            format!("{FLOOR_CLAIM}_raised\tread it\n"),
        ] {
            assert!(!super::takes_updates(&claims), "{claims:?}");
        }
    }

    /// Verifies: REQ-TPM-19, REQ-TPM-22. Technique: partition -- both
    /// stand-ins, one, none. Oracle: specification: a fitting stood in for
    /// holds exactly the stand-ins it was given, and everything else as it
    /// was.
    #[test]
    fn a_fitting_stood_in_for_holds_the_stand_ins_it_is_given() {
        use atomos_config::schema::vault::Unlock;
        let daemon = b"the daemon";
        let program = &b"the stand-in"[..];
        for stand_ins in [
            (Some((program, Unlock::Tpm)), Some((program, 7))),
            (Some((program, Unlock::Passphrase)), None),
            (None, Some((program, 7))),
            (None, None),
        ] {
            let fitting = TestFitting::alone(daemon).stood_in(stand_ins);
            assert_eq!((fitting.setup, fitting.provisioning), stand_ins);
            assert_eq!(fitting.daemon, daemon);
        }
    }
}
