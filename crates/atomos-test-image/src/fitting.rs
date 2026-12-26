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

use atomos_image::initramfs::Content;
use atomos_image::uki::Section;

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
    /// What the machine times by made short, for the long run on the
    /// virtual clock (Q-266): systemd gives every unit
    /// `ATOMOS_PERIODS=short`, the keyring's own word.
    ShortPeriods,
    /// Every new USB device held until the admission service decides, the
    /// QEMU world of new hardware at a locked machine (decision 0310):
    /// [`atomos_config::expectations::USB_HOLDING`], which no shipped image
    /// carries before the test laptop proves it
    /// ([`atomos_config::expectations::USB_HOLDING_SHIPPED`]).
    UsbHeld,
    /// The kernel's console on the serial line, which a harness reads with
    /// a pipe and nothing else (Q-184: "a console on the serial line").
    Console,
    /// The journal on that console: a service that failed says why there,
    /// where a harness that cannot log in reads it (Q-184).
    JournalOnTheConsole,
    /// The rescue shell, which every initramfs carries, asked for: a test
    /// boot that fails before the root is up is one somebody looks into
    /// (Q-094). With it asked for, `atomos-init` keeps the whole initramfs
    /// in memory, where the shipped machine frees it: a bound of memory a
    /// test holds holds on the shipped machine too, which has more free,
    /// but what freeing the initramfs saves no test shows (archreview-r9
    /// W2).
    Rescue,
    /// The assertion daemon, the claims it answers, the networks, the world
    /// and the breakers it reads, and its unit (Q-184, Q-230).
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
    /// The access points of the WLANs the image joins, stood for on the
    /// kernel's simulated radios (decision 0243).
    Radios,
    /// The stand-in for atomos Setup, for an image whose TPM opens its
    /// vault (decision 0258).
    SetupStandIn,
    /// The files a test stands in with for a part the image does not carry
    /// yet -- a module no configuration asks for before its first caller,
    /// rendered by that module's own function -- or with which it sets a
    /// part of the image aside for itself, a drop-in over a unit of the
    /// image's that the test holds still, where no credential reaches
    /// systemd (decision 0337); laid over the root, each once (roadmap
    /// M4.69, REQ-TPM-14). `atomos test` lays none: no option and no key of
    /// a configuration reaches it.
    Laid,
    /// The files the operator's tests place (roadmap M3.151).
    Fixtures,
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
    /// and `.pcrsig` are left out, until a test that boots the TPM path
    /// gives it a policy of a key of the run's own
    /// (`atomos_engine::deliver::with_policy`).
    Policy,
}

impl Fitting {
    /// Every fitting, in the order a test image applies them.
    pub const ALL: [Self; 19] = [
        Self::Breaking,
        Self::ShortPeriods,
        Self::UsbHeld,
        Self::Console,
        Self::JournalOnTheConsole,
        Self::Rescue,
        Self::Daemon,
        Self::Devices,
        Self::WorldTrust,
        Self::UpdatesSaid,
        Self::VaultOpenedLate,
        Self::Vault,
        Self::Radios,
        Self::SetupStandIn,
        Self::Laid,
        Self::Fixtures,
        Self::Measured,
        Self::CommandLine,
        Self::Policy,
    ];

    /// The decision, question or roadmap row that makes it.
    #[must_use]
    pub const fn decision(self) -> &'static str {
        match self {
            Self::Breaking => "Q-230",
            Self::ShortPeriods => "Q-266",
            Self::UsbHeld => "decision 0310",
            Self::Console | Self::JournalOnTheConsole | Self::Daemon => "Q-184",
            Self::Rescue => "Q-094",
            Self::CommandLine => "decision 0102, decision 0260",
            Self::Policy => "decision 0065",
            Self::Devices => "Q-251",
            Self::WorldTrust => "Q-150, Q-151, Q-169",
            Self::UpdatesSaid => "decision 0098",
            Self::VaultOpenedLate => "decision 0032",
            Self::Vault => "Q-170",
            Self::Radios => "decision 0243",
            Self::SetupStandIn => "decision 0258",
            Self::Laid => "roadmap M4.69",
            Self::Fixtures => "roadmap M3.151",
            Self::Measured => "decision 0277",
        }
    }

    /// The parameter it adds to the kernel's command line, one word;
    /// `None` for a fitting of the archive or of the sections.
    #[must_use]
    pub const fn parameter(self) -> Option<&'static str> {
        match self {
            Self::Breaking => Some(atomos_image_names::BREAK),
            Self::ShortPeriods => Some("systemd.setenv=ATOMOS_PERIODS=short"),
            Self::UsbHeld => Some(atomos_config::expectations::USB_HOLDING),
            Self::Console => Some("console=ttyS0"),
            Self::JournalOnTheConsole => Some("systemd.journald.forward_to_console=1"),
            Self::Rescue => Some(atomos_image_names::RESCUE),
            Self::Daemon
            | Self::Devices
            | Self::WorldTrust
            | Self::UpdatesSaid
            | Self::VaultOpenedLate
            | Self::Vault
            | Self::Radios
            | Self::SetupStandIn
            | Self::Laid
            | Self::Fixtures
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
            | Self::ShortPeriods
            | Self::UsbHeld
            | Self::Console
            | Self::JournalOnTheConsole
            | Self::Rescue
            | Self::Daemon
            | Self::Devices
            | Self::WorldTrust
            | Self::UpdatesSaid
            | Self::VaultOpenedLate
            | Self::Vault
            | Self::Radios
            | Self::SetupStandIn
            | Self::Laid
            | Self::Fixtures
            | Self::Measured
            | Self::CommandLine => &[],
        }
    }
}

/// The fittings every test image has, whatever it is asked: the ones a
/// harness reads it by -- whose parameters end its command line, by which
/// a test image is told apart ([`fitted_for_a_test`]) -- the daemon, the
/// world's key and clock, which every machine asks, the directory the
/// operator's files are placed from, there where a test places none, the
/// test's line where `atomos-init` reads it, and no policy of the machine's.
pub const ALWAYS: [Fitting; 8] = [
    Fitting::Console,
    Fitting::JournalOnTheConsole,
    Fitting::Rescue,
    Fitting::Daemon,
    Fitting::WorldTrust,
    Fitting::Fixtures,
    Fitting::CommandLine,
    Fitting::Policy,
];

/// What makes the periods of a machine under test short (Q-266): the
/// parameter [`Fitting::ShortPeriods`] adds, which this crate's tests hold
/// to the keyring's own word.
pub const SHORT_PERIODS: &str = match Fitting::ShortPeriods.parameter() {
    Some(parameter) => parameter,
    None => "",
};

/// The test fitting: what a test image is made with beyond the image it is
/// made from -- each field a [`Fitting`] or the value one is laid with.
/// Shown for debugging without what it lays: the vault's copy and the
/// operator's files are secrets wherever they are printed.
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each switch is a fitting of its own, asked for or not independently of the others"
)]
pub struct TestFitting<'a> {
    /// The assertion daemon's program ([`Fitting::Daemon`]).
    pub daemon: &'a [u8],
    /// The files the operator's tests place ([`Fitting::Fixtures`]).
    pub fixtures: Vec<Fixture<'a>>,
    /// Whether the daemon breaks what it asked ([`Fitting::Breaking`]).
    pub breaking: bool,
    /// Whether the machine's periods are short ([`Fitting::ShortPeriods`]).
    pub short_periods: bool,
    /// What the machine's kernel does with a new USB device
    /// ([`Fitting::UsbHeld`]).
    pub usb: Usb,
    /// For an image whose vault opens at boot, the vault the test opens
    /// instead ([`Fitting::Vault`]): the operator's under a passphrase of
    /// the run's own.
    pub vault: Option<&'a str>,
    /// The WLANs the image joins, whose access points the test stands for
    /// ([`Fitting::Radios`]).
    pub aired: &'a [Aired<'a>],
    /// Whether the test stands in for atomos Setup
    /// ([`Fitting::SetupStandIn`]): at the machine's first start, the
    /// passphrase of the test's copy of the vault, handed as the credential
    /// [`SETUP_CREDENTIAL`], sealed to the TPM as Setup stages it -- the
    /// image's signed policy for PCR 11 and PCR 7 by its value -- on the
    /// ESP, and the machine started again, so that `atomos-init` reads it
    /// there and hands it on as it hands on what Setup staged.
    pub setup: bool,
    /// Whether the machine is one an administrator pushes versions to
    /// ([`Fitting::UpdatesSaid`]).
    pub updates_said: bool,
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
            .field("breaking", &self.breaking)
            .field("short_periods", &self.short_periods)
            .field("usb", &self.usb)
            .field("vault", &self.vault.map(|_| "the test's copy"))
            .field("aired", &self.aired)
            .field("setup", &self.setup)
            .field("updates_said", &self.updates_said)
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
            breaking: false,
            short_periods: false,
            usb: Usb::AsShipped,
            vault: None,
            aired: &[],
            setup: false,
            updates_said: false,
            laid: &[],
            measured: Vec::new(),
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
                Fitting::ShortPeriods => self.short_periods,
                Fitting::UsbHeld => self.usb == Usb::Held,
                _ => ALWAYS.contains(fitting),
            })
            .collect()
    }

    /// The command line of the test image made from an image whose line is
    /// `shipped`: the image's own, but for the consoles of a virtual
    /// machine's ([`atomos_engine::deliver::VM_CONSOLE`]), which
    /// [`Fitting::Console`] names again, and then the parameters of
    /// [`TestFitting::on_the_command_line`].
    #[must_use]
    pub fn command_line(&self, shipped: &str) -> String {
        let mut line = shipped
            .strip_suffix(atomos_engine::deliver::VM_CONSOLE)
            .unwrap_or(shipped)
            .to_owned();
        for parameter in self
            .on_the_command_line()
            .into_iter()
            .filter_map(Fitting::parameter)
        {
            line.push(' ');
            line.push_str(parameter);
        }
        line
    }
}

/// What the kernel of a test's machine does with a new USB device
/// (decision 0310).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Usb {
    /// What its image says
    /// ([`atomos_config::expectations::USB_HOLDING_SHIPPED`]).
    #[default]
    AsShipped,
    /// Every new device held until the admission service decides
    /// ([`Fitting::UsbHeld`]).
    Held,
}

/// Whether an image's command line is a test image's: what `atomos test`
/// asks of an image it is handed, to know whether a daemon in it will
/// answer. A test image's line ends in the parameters every test image
/// has.
#[must_use]
pub fn fitted_for_a_test(cmdline: &str) -> bool {
    let mut always = String::new();
    for parameter in ALWAYS.into_iter().filter_map(Fitting::parameter) {
        always.push(' ');
        always.push_str(parameter);
    }
    cmdline.ends_with(&always)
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

/// The credential the test hands a machine whose TPM opens its vault, which
/// it stands in for atomos Setup with ([`TestFitting::setup`]): the
/// passphrase of the test's copy of the vault.
pub const SETUP_CREDENTIAL: &str = "atomos.test.setup";

/// Whether a test stands in for atomos Setup ([`TestFitting::setup`]) for
/// an image whose vault opens `unlock` at boot -- `None` where it opens at
/// none: where its TPM opens it, which Setup seals it to (decision 0258).
/// Decided here once, for `atomos test` and the acceptance tests alike.
#[must_use]
pub fn stands_in_for_setup(unlock: Option<atomos_config::schema::vault::Unlock>) -> bool {
    unlock == Some(atomos_config::schema::vault::Unlock::Tpm)
}

/// What the stand-in for atomos Setup says once the seal is on the ESP, as
/// the machine starts again: the line after which a test lets a reboot it
/// asks for end it again.
pub const SETUP_STAGED: &str = "atomos-test: the vault is staged for its first start, as atomos \
                                Setup stages it, and the machine starts again";

#[cfg(test)]
mod tests {
    use super::{
        ALWAYS, Aired, Fitting, SHORT_PERIODS, TestFitting, Usb, fitted_for_a_test,
        stands_in_for_setup,
    };

    /// Verifies: REQ-TESTIMAGE-2. Technique: decision-table. Oracle: specification.
    ///
    /// Every rule of the three switches a test asks for; the parameters are
    /// the ones Q-184, Q-094, Q-230, Q-266 and decision 0310 name, in the
    /// order the line has always had them: the kernel's hold of new USB
    /// devices after the others a test asks for, before the ones every test
    /// image has.
    #[test]
    fn the_command_line_adds_exactly_the_fittings_asked_for() {
        let image = "atomos.upper_size=50% roothash=x";
        for (breaking, short_periods, usb, said) in [
            (false, false, Usb::AsShipped, ""),
            (true, false, Usb::AsShipped, " atomos.break"),
            (
                false,
                true,
                Usb::AsShipped,
                " systemd.setenv=ATOMOS_PERIODS=short",
            ),
            (
                true,
                true,
                Usb::AsShipped,
                " atomos.break systemd.setenv=ATOMOS_PERIODS=short",
            ),
            (false, false, Usb::Held, " usbcore.authorized_default=0"),
            (
                true,
                false,
                Usb::Held,
                " atomos.break usbcore.authorized_default=0",
            ),
            (
                false,
                true,
                Usb::Held,
                " systemd.setenv=ATOMOS_PERIODS=short usbcore.authorized_default=0",
            ),
            (
                true,
                true,
                Usb::Held,
                " atomos.break systemd.setenv=ATOMOS_PERIODS=short usbcore.authorized_default=0",
            ),
        ] {
            let fitting = TestFitting {
                breaking,
                short_periods,
                usb,
                ..TestFitting::alone(b"a daemon")
            };
            let line = fitting.command_line(image);
            assert_eq!(
                line,
                format!(
                    "{image}{said} console=ttyS0 systemd.journald.forward_to_console=1 \
                     atomos.rescue"
                )
            );
            assert!(fitted_for_a_test(&line), "{line}");
            // A virtual machine's consoles are the test's one console.
            assert_eq!(
                fitting.command_line(&format!("{image} console=tty0 console=ttyS0")),
                line
            );
        }
        assert!(!fitted_for_a_test(image));
        assert_eq!(SHORT_PERIODS, "systemd.setenv=ATOMOS_PERIODS=short");
    }

    /// The fitting `ALL` holds at `fitting`'s place, by a match the
    /// compiler holds exhaustive: a fitting declared and left out of
    /// `ALL` fails to compile here.
    const fn place_of(fitting: Fitting) -> usize {
        match fitting {
            Fitting::Breaking => 0,
            Fitting::ShortPeriods => 1,
            Fitting::UsbHeld => 2,
            Fitting::Console => 3,
            Fitting::JournalOnTheConsole => 4,
            Fitting::Rescue => 5,
            Fitting::Daemon => 6,
            Fitting::Devices => 7,
            Fitting::WorldTrust => 8,
            Fitting::UpdatesSaid => 9,
            Fitting::VaultOpenedLate => 10,
            Fitting::Vault => 11,
            Fitting::Radios => 12,
            Fitting::SetupStandIn => 13,
            Fitting::Laid => 14,
            Fitting::Fixtures => 15,
            Fitting::Measured => 16,
            Fitting::CommandLine => 17,
            Fitting::Policy => 18,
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
                Fitting::ShortPeriods,
                Fitting::UsbHeld,
                Fitting::Console,
                Fitting::JournalOnTheConsole,
                Fitting::Rescue
            ]
        );
        assert_eq!(
            TestFitting::alone(b"a daemon").on_the_command_line(),
            [
                Fitting::Console,
                Fitting::JournalOnTheConsole,
                Fitting::Rescue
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
            vault: Some("atomos vault\nthe run's passphrase\n"),
            ..TestFitting::alone(b"a daemon")
        };
        let shown = format!("{fitting:?}");
        assert_eq!(
            shown,
            "TestFitting { daemon: 8 bytes, fixtures: [Fixture { to: \"/srv/import/key.pem\", \
             mode: 600, content: 25 bytes }], breaking: false, short_periods: false, usb: \
             AsShipped, vault: Some(\"the test's copy\"), aired: [], setup: false, updates_said: \
             false, laid: [], measured: [] }"
        );
        let entries = [
            crate::layer::Entry {
                fitting: Fitting::Vault,
                path: "atomos/test/etc/atomos/vault".to_owned(),
                mode: 0o600,
                content: atomos_image::initramfs::Content::File(b"the run's passphrase".to_vec()),
            },
            crate::layer::Entry {
                fitting: Fitting::Fixtures,
                path: "atomos/test/usr/lib/atomos/fixtures".to_owned(),
                mode: 0o700,
                content: atomos_image::initramfs::Content::Directory,
            },
            crate::layer::Entry {
                fitting: Fitting::Daemon,
                path: "atomos/test/etc/systemd/system/multi-user.target.wants/a.service".to_owned(),
                mode: 0o777,
                content: atomos_image::initramfs::Content::Symlink("/a.service".to_owned()),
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
    /// Every way a vault opens; decision 0258 stands in for Setup where the
    /// TPM alone opens it.
    #[test]
    fn a_test_stands_in_for_setup_where_the_tpm_opens_the_vault_alone() {
        use atomos_config::schema::vault::Unlock;
        assert!(stands_in_for_setup(Some(Unlock::Tpm)));
        for unlock in [Some(Unlock::Hypervisor), Some(Unlock::Passphrase), None] {
            assert!(!stands_in_for_setup(unlock), "{unlock:?}");
        }
    }
}
