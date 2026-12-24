// SPDX-License-Identifier: Apache-2.0

//! What an image still ships that the owner's hard rule refuses: a closed
//! list that only shrinks (the owner, 2026-12-23).
//!
//! An atomos image starts its programs as typed, confined processes. Three
//! things depart from that, and a fourth hides whether they do; each is a
//! makeshift whoever wrote it:
//!
//! - **a command a command interpreter runs** ([`Kind::Interpreted`]): a
//!   unit's, a udev rule's, a PAM stack's or a bus file's command whose
//!   program is a shell or another interpreter (`/bin/sh -c`, `bash`,
//!   `env sh`, `busybox`, `awk`, `python3`), a unit's command with the
//!   shell's `|` prefix, and a forced command of SSH's, which sshd hands to
//!   the account's shell;
//! - **a command run with privileges the unit does not give it**
//!   ([`Kind::Privileged`]): a unit's command with the prefix `+`, `!` or
//!   `!!`, which systemd runs past the unit's user, its capabilities or its
//!   whole sandbox;
//! - **a script** ([`Kind::Script`]): an executable whose content begins
//!   with an interpreter line (`#!`) -- wherever a program of the system,
//!   not a person at a prompt, runs it: anywhere outside the directories of
//!   the commands a person types, and there too where a unit, a rule, a PAM
//!   stack or a forced command starts it;
//! - **a start that cannot be read** ([`Kind::Unreadable`]): a line whose
//!   program the audit cannot determine as systemd, udev or the wrapper
//!   determines it. What the audit cannot read is a finding, never skipped.
//!
//! Every such finding in a finished image is a member of [`Makeshift`], or
//! the image is not built (`atomos_engine::audit`). The list is closed: a
//! member is a variant, each naming the places it covers, its kinds, what
//! it is, the last day it may ship -- no later than [`LATEST`] -- and the
//! roadmap's rows that remove it. It only shrinks: a member of
//! atomos's own writing that no configuration writes fails its test, and a member,
//! a place or a kind the base commit's list does not have fails the
//! contract (`atomos_conformance::makeshift`), as does a day later than
//! the base's, a day past, or a row the roadmap does not have. Nobody adds
//! one, or moves its day, but the owner. A person's own services, those a project declares (`services:`),
//! are the person's: their findings are said, not refused.

use crate::wrapped::Wrapped;

/// The three ways a start departs from a typed, confined one, and the
/// fourth finding: a start the audit cannot read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A command a command interpreter runs.
    Interpreted,
    /// A unit's command with the prefix `+`, `!` or `!!`.
    Privileged,
    /// An executable whose content is a script.
    Script,
    /// A start whose program the audit cannot determine: an escape its
    /// reader does not decode, a token of a rule it does not understand, a
    /// program a variable or a specifier names, a wrapper's words its
    /// grammar does not read. What cannot be read is never taken for clean.
    Unreadable,
}

impl Kind {
    /// The kind as the build says it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Interpreted => "a command a command interpreter runs",
            Self::Privileged => "a command run past its unit's confinement (+, ! or !!)",
            Self::Script => "a script a program of the system runs",
            Self::Unreadable => "a start whose program cannot be read",
        }
    }
}

/// One finding of the image's: the file that carries it, its kind, and the
/// lines that are it -- for a script, its interpreter line.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// The file, as the image keys it: no leading slash.
    pub path: String,
    /// Its kind.
    pub kind: Kind,
    /// The lines, each as the file says it.
    pub lines: Vec<String>,
}

/// What a member of the list is: the places it covers, its kinds, what it
/// is, and who removes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The files it covers, as the image keys them, each a pattern whose
    /// `*` stands for any run of characters but `/` -- a unit named for a
    /// pool, an instance or an interface -- and `**` for any run, `/` too:
    /// a package's tree of scripts.
    pub places: &'static [&'static str],
    /// The kinds it covers in them.
    pub kinds: &'static [Kind],
    /// What it is, in a line.
    pub what: &'static str,
    /// The last day it may ship, `YYYY-MM-DD`: a makeshift is tolerated a
    /// short time only, never months nor several weeks (the owner,
    /// D-20261223-0809-8 and D-20261223-0824), so no later than
    /// [`LATEST`]. The day after, the lint set fails; a date is never
    /// moved later but by the owner (`atomos_conformance::makeshift`).
    pub until: &'static str,
    /// The roadmap's rows that remove it, each `M<milestone>.<row>`, a row
    /// of `docs/planning/roadmap.md` above its table of what was dropped
    /// or changed: at least one, each held to exist by the lint set.
    pub carriers: &'static [&'static str],
}

/// The latest day any member may ship (the owner, D-20261223-0824: "not
/// months and really not several weeks"); a later one is the owner's.
pub const LATEST: &str = "2027-01-15";

impl Record {
    /// Who removes it, as the build and the status say it: its rows.
    #[must_use]
    pub fn carried_by(&self) -> String {
        self.carriers.join(", ")
    }

    /// Whether atomos writes it rather than a package bringing it: every
    /// place one only atomos writes -- its own units, programs and
    /// configuration, and a file it lays into another program's directory
    /// under its own name (`90-atomos-`). What atomos writes, the
    /// repository's configurations hold before any package is installed;
    /// what a package brings, only a built image holds.
    #[must_use]
    pub fn atomos_s_own(&self) -> bool {
        self.places.iter().all(|place| {
            [
                "etc/systemd/system/atomos-",
                "usr/lib/atomos/",
                "etc/atomos/",
            ]
            .iter()
            .any(|own| place.starts_with(own))
                || place
                    .rsplit('/')
                    .next()
                    .is_some_and(|name| name.starts_with("90-atomos-"))
        })
    }
}

/// The programs that run a script handed to them: the shells, and the
/// interpreters of the languages a line or a file is written in.
pub const INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "bash-static",
    "rbash",
    "dash",
    "ash",
    "ksh",
    "lksh",
    "mksh",
    "mksh-static",
    "loksh",
    "posh",
    "sash",
    "zsh",
    "zsh-static",
    "yash",
    "csh",
    "bsd-csh",
    "tcsh",
    "fish",
    "busybox",
    "toybox",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "perl",
    "python",
    "pypy",
    "ruby",
    "lua",
    "luajit",
    "tclsh",
    "wish",
    "expect",
    "node",
    "nodejs",
    "php",
    "pwsh",
];

/// Whether the command `words` runs an interpreter by its words alone: its
/// program is one, or its program is a wrapper ([`crate::wrapped`]) whose
/// command, read by the wrapper's own grammar, runs one or is a line a
/// shell runs (`su -c`, `env -S 'sh -c x'`, `timeout 5 /bin/sh`). What a
/// link makes of a name is the audit's, which reads the tree.
///
/// # Errors
///
/// Why the words cannot be read: a wrapper's option its grammar does not
/// know, a value missing, a split string that quotes or substitutes, an
/// interpreter handed to a program no grammar reads. What cannot be read is
/// never taken for what it seems.
pub fn runs_an_interpreter<W: AsRef<str>>(words: &[W]) -> Result<bool, Error> {
    let named = |word: &str| word.rsplit('/').next().unwrap_or(word).to_owned();
    let mut words: Vec<String> = words.iter().map(|word| word.as_ref().to_owned()).collect();
    // Each turn takes a wrapper's program off the words, so the words run
    // out; the bound says so to the reader.
    for _ in 0..=crate::wrapped::DEPTH {
        let Some((program, rest)) = words.split_first() else {
            return Ok(false);
        };
        if program.contains(crate::wrapped::UNKNOWN) {
            return Err(Error::FilledIn {
                program: program.clone(),
            });
        }
        let program = named(program);
        if an_interpreter(&program) {
            return Ok(true);
        }
        match crate::wrapped::wrapped(&program, rest) {
            // A program no grammar reads, handed an interpreter among its
            // words: whether it runs it, its words do not say.
            Wrapped::Not
                if rest.iter().flat_map(|word| handed(word)).any(|word| {
                    (word.starts_with('/') || !word.contains('/')) && an_interpreter(&named(word))
                }) =>
            {
                return Err(Error::HandedAnInterpreter { program });
            }
            Wrapped::Not | Wrapped::Nothing => return Ok(false),
            Wrapped::Shell => return Ok(true),
            Wrapped::Unread(why) => return Err(Error::Unread { why }),
            Wrapped::Command(inner) => words = inner,
        }
    }
    Err(Error::TooDeep)
}

/// What an argument `word` may hand a program as a program of its own:
/// itself, a value written in it (`--exec=/bin/sh`, `EXEC:/bin/sh`), the
/// first word of a line written as one, and a path attached to a short
/// option (`-e/bin/sh`).
#[must_use]
pub fn handed(word: &str) -> Vec<&str> {
    let mut said = vec![word];
    // Each part a `=`, a `:` or a `,` begins, and its first word: an
    // option's value (`--exec=/bin/sh`), an address's (`EXEC:/bin/sh`), a
    // line in one word (`--run=/bin/sh -c x`).
    for (at, _) in word.match_indices(['=', ':', ',']) {
        if let Some(part) = word[at + 1..].split_whitespace().next() {
            said.push(part);
        }
    }
    if let Some(first) = word
        .split_whitespace()
        .next()
        .filter(|first| *first != word)
    {
        said.push(first);
    }
    // A path attached to a short option (`-e/bin/sh`).
    if word.starts_with('-')
        && let Some(at) = word.find('/')
    {
        said.push(word[at..].split_whitespace().next().unwrap_or_default());
    }
    said
}

/// Why the words of a command do not say whether it runs an interpreter.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A program a wrapper fills in from its input.
    #[error("its program {program:?} is filled in from a wrapper's input")]
    FilledIn {
        /// The program's word.
        program: String,
    },
    /// A program no grammar reads, handed an interpreter among its words.
    #[error("{program} is no wrapper whose grammar is read, and it is handed an interpreter")]
    HandedAnInterpreter {
        /// The program's name.
        program: String,
    },
    /// A wrapper's words its grammar does not read.
    #[error("{why}")]
    Unread {
        /// Why, as the grammar says it.
        why: String,
    },
    /// More wrappers around the command than are read.
    #[error("it wraps a command in more than {} wrappers", crate::wrapped::DEPTH)]
    TooDeep,
}

/// Whether a program of the file name `name` is an interpreter: one of
/// [`INTERPRETERS`], or a version of one (`python3.13`, `lua5.4`).
#[must_use]
pub fn an_interpreter(name: &str) -> bool {
    let bare = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    INTERPRETERS.contains(&name) || INTERPRETERS.contains(&bare)
}

/// Whether the closed list admits `kind` in the file `path`: what the unit
/// builder asks before it writes a shell line or a `+` into a unit of its
/// own, so that a makeshift no member covers is never written at all.
#[must_use]
pub fn admitted(path: &str, kind: Kind) -> bool {
    Makeshift::covering(&Finding {
        path: path.to_owned(),
        kind,
        lines: Vec::new(),
    })
    .is_some()
}

/// Whether `path` is one `pattern` names: its `**` any run of characters,
/// its `*` any run but `/`, everything else itself.
#[must_use]
pub fn matches(pattern: &str, path: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == path,
        Some((head, tail)) => path.strip_prefix(head).is_some_and(|rest| {
            // `**` takes any run, `/` too; `*` a run up to the next `/`. The
            // rest of the pattern names what follows it.
            let (tail, run) = match tail.strip_prefix('*') {
                Some(tail) => (tail, rest.len()),
                None => (tail, rest.find('/').unwrap_or(rest.len())),
            };
            (0..=run)
                .filter(|at| rest.is_char_boundary(*at))
                .any(|at| matches(tail, &rest[at..]))
        }),
    }
}

impl Makeshift {
    /// The member that covers `finding`: the first whose places name its
    /// file and whose kinds have its kind.
    #[must_use]
    pub fn covering(finding: &Finding) -> Option<Self> {
        Self::ALL.iter().copied().find(|member| {
            let record = member.record();
            record.kinds.contains(&finding.kind)
                && record
                    .places
                    .iter()
                    .any(|place| matches(place, &finding.path))
        })
    }
}

/// Every makeshift an image may still hold: a closed list that only
/// shrinks (the module's documentation). The `F` numbers are the makeshift
/// inventory's of 2026-12-23.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Makeshift {
    /// The reboot after a version that failed its trial: `+/bin/sh -c` around `systemctl reboot`
    /// (F7).
    UpdateReboot,
    /// The wait for a set clock before the updater judges: `+/bin/sh -c` around `chronyc waitsync`
    /// (F5).
    UpdateClock,
    /// The fallback to the version before: `+atomos-update trial` and `+systemctl reboot` (F7).
    UpdateFallback,
    /// The minimum version in the TPM: its NV index read and defined in a shell, and the wait for
    /// the clock (F4, F5).
    UpdateFloor,
    /// The minimum version raised: whether the version is marked good, read by `systemd-bless-boot`
    /// in a shell run as root, the clock waited for, the NV counter raised in a shell (F4, F5, F6).
    UpdateRaise,
    /// The brake's anchor of the TPM's clock, read and kept in a shell (F4).
    UpdateBrakeClock,
    /// The memory controllers' corrected errors, counted by a shell over EDAC's files (F10).
    MemoryErrors,
    /// The hardware monitors' alarms, read by a shell in an endless loop with a pause (F10).
    Sensors,
    /// The wait for the hypervisor's clock device, polled by a shell (F5).
    PtpKvm,
    /// The SSH host key held by an agent, sealed to the TPM and set aside, in shells (F12).
    SshHostKey,
    /// The vault's seal, its mark, the check of PCR 12 before it opens and the early unlock's
    /// dataset key, read and written in shells (F4, F8).
    Vault,
    /// The pools created, imported, kept roomy, trimmed and watched for errors, by `zpool` and
    /// `zfs` in shells (F8).
    Pools,
    /// The backup's ten programs, shell scripts around `zfs` and `ssh`, one of them an account's
    /// login shell at the network's edge, and the keys that force that shell's commands (F1).
    Backup,
    /// The names of the DHCP leases told to Unbound, a shell daemon over `awk`, `tail -F` and
    /// `unbound-control` (F2).
    LeaseNames,
    /// The diagnostics account's login shell, a shell script (F3).
    Diagnose,
    /// What atomos's own OpenZFS package brings: the scrub and trim units' shells, the vdev helper
    /// and the event daemon's scripts (F9).
    OpenZfs,
    /// Debian's init scripts, of which systemd runs none where a unit of the name exists.
    SysvScripts,
    /// The helper `systemctl enable` hands a System V init script to, systemd's.
    SysvInstall,
    /// The packages' maintainer scripts in dpkg's database, which ships only where the package
    /// tooling stays (Q-402), and dpkg's, apt's and debconf's own scripts: of the images the
    /// tests build, the prober alone carries them.
    MaintainerScripts,
    /// console-setup's cached font, keyboard and terminal scripts, run by its units and udev rules
    /// (B2-06).
    ConsoleSetup,
    /// man-db's daily and weekly scripts and its unit's command run as root past the unit.
    ManDb,
    /// The hooks of a kernel's installation and the initramfs's, which an image built whole never
    /// runs.
    KernelHooks,
    /// chrony's hooks for ifupdown, PPP and NetworkManager, its helper, and its daemon run past the
    /// unit's user (`!`).
    Chrony,
    /// pppd's hook scripts and Debian's run-parts behind them.
    Ppp,
    /// Unbound's resolvconf hook, its helper script and the reload its unit runs as root past the
    /// unit (B2-10, B3-11).
    Unbound,
    /// `pam_namespace`'s initialisation script and its helper.
    PamNamespace,
    /// smartd's warning scripts.
    Smartmontools,
    /// OpenSSH's service directory for runit, which no atomos machine runs.
    Runit,
    /// The scripts that write the message of the day.
    Motd,
    /// The X session's scripts of x11-common.
    X11,
    /// systemd's debug shell, a root shell on a console, started only from the kernel's command
    /// line.
    DebugShell,
    /// systemd-networkd started past its unit's capabilities (`!!`), for kernels without ambient
    /// capabilities.
    Networkd,
    /// wg-quick's reload, a bash line.
    WireguardQuick,
    /// systemd's and NetworkManager's udev rules that run a shell line, and
    /// systemd's default rule that runs the program a device's
    /// environment names (`RUN+="$env{REMOVE_CMD}"`).
    UdevShells,
    /// A router pair member's Kea, started by a shell line that picks its configuration by
    /// whether the keyring gave its certificate (F13); pairs are refused at build until M5.5.
    KeaPair,
    /// OpenSSH's session clean-up, a shell script its unit runs at a session's end, and the SFTP
    /// subsystem Debian's `sshd_config` starts through the account's shell.
    OpenSsh,
    /// The example scripts of nftables', shadow's, util-linux's and adduser's documentation,
    /// executable as shipped.
    DocumentationExamples,
    /// The modules of Python's standard library that are scripts of their own, which Debian's
    /// Unbound brings: it links libpython3.13, which depends on libpython3.13-stdlib; and the
    /// prober's Python, which ssh-audit brings: its helpers and its desktop entry.
    Python,
    /// Debian's launcher of Chromium, a shell script its desktop entry starts.
    ChromiumLauncher,
    /// OpenSSL's certificate authority and timestamp helpers, Perl scripts.
    OpenSslMisc,
    /// groff's font generator, mysql-common's maintainer helper, and the packages' reportbug
    /// hooks the prober carries.
    PackageHelpers,
    /// libgcrypt's maintainer helper.
    LibgcryptHelper,
    /// The example scripts of the documentation of packages no recipe names yet: mawk and socat.
    UnrecipedExamples,
    /// The example scripts of ca-certificates' documentation.
    RootStoreExamples,
    /// OpenZFS's test suite, which the owner decided leaves the images (2026-12-20): an open debt,
    /// not an accepted member.
    ZfsTestSuite,
    /// vim-runtime's `less.sh` macro, a shell script. Seed, found late: the office gateway's
    /// image held it before the rule (2026-12-24).
    VimMacros,
    /// wpasupplicant's hooks for ifupdown, ifplugd and pm-utils, shell scripts no program of
    /// atomos's runs. Seed, found late: the wireless machine's image held them before the rule
    /// (2026-12-24).
    WpaHooks,
    /// alsa-utils' udev rule that notes an HD-audio card's analog output with a shell line,
    /// which udev runs as every such card appears: work to replace (M4.165). Seed, found late:
    /// the wireless machine's image held it before the rule (2026-12-24).
    AlsaRestore,
    /// libvdpau1's hook for reportbug, a shell script only reportbug runs, which no image
    /// carries: a script no image runs, to leave out (M4.148). Seed, found late: the laptop
    /// desktop example's image held it before the rule (2026-12-24).
    ReportbugHooks,
}

impl Makeshift {
    /// Every member, in the order of the list.
    pub const ALL: &'static [Self] = &[
        Self::UpdateReboot,
        Self::UpdateClock,
        Self::UpdateFallback,
        Self::UpdateFloor,
        Self::UpdateRaise,
        Self::UpdateBrakeClock,
        Self::MemoryErrors,
        Self::Sensors,
        Self::PtpKvm,
        Self::SshHostKey,
        Self::Vault,
        Self::Pools,
        Self::Backup,
        Self::LeaseNames,
        Self::Diagnose,
        Self::OpenZfs,
        Self::SysvScripts,
        Self::SysvInstall,
        Self::MaintainerScripts,
        Self::ConsoleSetup,
        Self::ManDb,
        Self::KernelHooks,
        Self::Chrony,
        Self::Ppp,
        Self::Unbound,
        Self::PamNamespace,
        Self::Smartmontools,
        Self::Runit,
        Self::Motd,
        Self::X11,
        Self::DebugShell,
        Self::Networkd,
        Self::WireguardQuick,
        Self::UdevShells,
        Self::KeaPair,
        Self::OpenSsh,
        Self::DocumentationExamples,
        Self::Python,
        Self::ChromiumLauncher,
        Self::OpenSslMisc,
        Self::PackageHelpers,
        Self::LibgcryptHelper,
        Self::UnrecipedExamples,
        Self::RootStoreExamples,
        Self::ZfsTestSuite,
        Self::VimMacros,
        Self::WpaHooks,
        Self::AlsaRestore,
        Self::ReportbugHooks,
    ];

    /// What the member is.
    #[must_use]
    pub const fn record(self) -> Record {
        match self {
            Self::UpdateReboot => UPDATE_REBOOT,
            Self::UpdateClock => UPDATE_CLOCK,
            Self::UpdateFallback => UPDATE_FALLBACK,
            Self::UpdateFloor => UPDATE_FLOOR,
            Self::UpdateRaise => UPDATE_RAISE,
            Self::UpdateBrakeClock => UPDATE_BRAKE_CLOCK,
            Self::MemoryErrors => MEMORY_ERRORS,
            Self::Sensors => SENSORS,
            Self::PtpKvm => PTP_KVM,
            Self::SshHostKey => SSH_HOST_KEY,
            Self::Vault => VAULT,
            Self::Pools => POOLS,
            Self::Backup => BACKUP,
            Self::LeaseNames => LEASE_NAMES,
            Self::Diagnose => DIAGNOSE,
            Self::OpenZfs => OPEN_ZFS,
            Self::SysvScripts => SYSV_SCRIPTS,
            Self::SysvInstall => SYSV_INSTALL,
            Self::MaintainerScripts => MAINTAINER_SCRIPTS,
            Self::ConsoleSetup => CONSOLE_SETUP,
            Self::ManDb => MAN_DB,
            Self::KernelHooks => KERNEL_HOOKS,
            Self::Chrony => CHRONY,
            Self::Ppp => PPP,
            Self::Unbound => UNBOUND,
            Self::PamNamespace => PAM_NAMESPACE,
            Self::Smartmontools => SMARTMONTOOLS,
            Self::Runit => RUNIT,
            Self::Motd => MOTD,
            Self::X11 => X11,
            Self::DebugShell => DEBUG_SHELL,
            Self::Networkd => NETWORKD,
            Self::WireguardQuick => WIREGUARD_QUICK,
            Self::UdevShells => UDEV_SHELLS,
            Self::KeaPair => KEA_PAIR,
            Self::OpenSsh => OPEN_SSH,
            Self::DocumentationExamples => DOCUMENTATION_EXAMPLES,
            Self::Python => PYTHON,
            Self::ChromiumLauncher => CHROMIUM_LAUNCHER,
            Self::OpenSslMisc => OPEN_SSL_MISC,
            Self::PackageHelpers => PACKAGE_HELPERS,
            Self::LibgcryptHelper => LIBGCRYPT_HELPER,
            Self::UnrecipedExamples => UNRECIPED_EXAMPLES,
            Self::RootStoreExamples => ROOT_STORE_EXAMPLES,
            Self::ZfsTestSuite => ZFS_TEST_SUITE,
            Self::VimMacros => VIM_MACROS,
            Self::WpaHooks => WPA_HOOKS,
            Self::AlsaRestore => ALSA_RESTORE,
            Self::ReportbugHooks => REPORTBUG_HOOKS,
        }
    }
}

/// The record of [`Makeshift::UpdateReboot`].
const UPDATE_REBOOT: Record = Record {
    places: &["etc/systemd/system/atomos-update-reboot@.service"],
    kinds: &[Kind::Interpreted, Kind::Privileged],
    what: "the reboot of a failed trial, a shell run as root past the unit",
    until: "2027-01-15",
    carriers: &["M4.145", "M9.2", "M9.22"],
};

/// The record of [`Makeshift::UpdateClock`].
const UPDATE_CLOCK: Record = Record {
    places: &["etc/systemd/system/atomos-update-clock.service"],
    kinds: &[Kind::Interpreted, Kind::Privileged],
    what: "the wait for the clock, a shell run as root past the unit",
    until: "2027-01-15",
    carriers: &["M9.75"],
};

/// The record of [`Makeshift::UpdateFallback`].
const UPDATE_FALLBACK: Record = Record {
    places: &["etc/systemd/system/atomos-update-fallback.service"],
    kinds: &[Kind::Privileged],
    what: "the fallback, its condition and its reboot run as root past the unit",
    until: "2027-01-15",
    carriers: &["M4.145", "M9.2", "M9.22"],
};

/// The record of [`Makeshift::UpdateFloor`].
const UPDATE_FLOOR: Record = Record {
    places: &["etc/systemd/system/atomos-update-floor.service"],
    kinds: &[Kind::Interpreted, Kind::Privileged],
    what: "the TPM-held minimum version, kept by tpm2-tools in a shell",
    until: "2027-01-15",
    carriers: &["M18.4", "M4.64", "M9.75"],
};

/// The record of [`Makeshift::UpdateRaise`].
const UPDATE_RAISE: Record = Record {
    places: &["etc/systemd/system/atomos-update-raise.service"],
    kinds: &[Kind::Interpreted, Kind::Privileged],
    what: "the raise of the minimum version, in shells, two run as root past the unit",
    until: "2027-01-15",
    carriers: &["M18.4", "M9.75", "M9.22"],
};

/// The record of [`Makeshift::UpdateBrakeClock`].
const UPDATE_BRAKE_CLOCK: Record = Record {
    places: &["etc/systemd/system/atomos-update-brake-clock.service"],
    kinds: &[Kind::Interpreted],
    what: "the brake's anchor in the TPM's clock, kept in a shell",
    until: "2027-01-15",
    carriers: &["M18.4"],
};

/// The record of [`Makeshift::MemoryErrors`].
const MEMORY_ERRORS: Record = Record {
    places: &["etc/systemd/system/atomos-memory-errors.service"],
    kinds: &[Kind::Interpreted],
    what: "the memory's corrected errors, counted in a shell",
    until: "2027-01-15",
    carriers: &["M7.16"],
};

/// The record of [`Makeshift::Sensors`].
const SENSORS: Record = Record {
    places: &["etc/systemd/system/atomos-sensors.service"],
    kinds: &[Kind::Interpreted],
    what: "the sensors' alarms, polled by a shell",
    until: "2027-01-15",
    carriers: &["M7.16"],
};

/// The record of [`Makeshift::PtpKvm`].
const PTP_KVM: Record = Record {
    places: &["etc/systemd/system/atomos-ptp-kvm.service"],
    kinds: &[Kind::Interpreted],
    what: "the wait for the hypervisor's clock, polled by a shell",
    until: "2027-01-15",
    carriers: &["M4.73"],
};

/// The record of [`Makeshift::SshHostKey`].
const SSH_HOST_KEY: Record = Record {
    places: &[
        "etc/systemd/system/atomos-ssh-host-key-agent.service",
        "etc/systemd/system/atomos-ssh-host-key-seal.service",
    ],
    kinds: &[Kind::Interpreted],
    what: "the SSH host key kept and sealed in shells",
    until: "2027-01-15",
    carriers: &["M4.54"],
};

/// The record of [`Makeshift::Vault`].
const VAULT: Record = Record {
    places: &[
        "etc/systemd/system/atomos-vault-seal.service",
        "etc/systemd/system/atomos-vault-open.service",
        "etc/systemd/system/atomos-vault-mark.service",
        "etc/systemd/system/atomos-early-unlock.service",
        "etc/systemd/system/atomos-early-key.service",
    ],
    kinds: &[Kind::Interpreted],
    what: "the vault's seal, mark and early key, in shells",
    until: "2027-01-15",
    carriers: &["M8.30", "M8.20", "M8.39", "M18.4"],
};

/// The record of [`Makeshift::Pools`].
const POOLS: Record = Record {
    places: &[
        "etc/systemd/system/atomos-pool-create-*.service",
        "etc/systemd/system/atomos-pool-import-*.service",
        "etc/systemd/system/atomos-pool-key-*.service",
        "etc/systemd/system/atomos-pool-reserve-*.service",
        "etc/systemd/system/atomos-pool-room-*.service",
        "etc/systemd/system/atomos-trim-*.service",
        "etc/systemd/system/atomos-device-errors-*.service",
    ],
    kinds: &[Kind::Interpreted],
    what: "the pools kept by zpool and zfs in shells",
    until: "2027-01-15",
    carriers: &["M19.49", "M19.34", "M8.24", "M7.16"],
};

/// The record of [`Makeshift::Backup`].
const BACKUP: Record = Record {
    places: &[
        "usr/lib/atomos/mark-a-pool",
        "usr/lib/atomos/snapshot-a-pool",
        "usr/lib/atomos/send-a-backup",
        "usr/lib/atomos/pull-a-backup",
        "usr/lib/atomos/thin-the-backups",
        "usr/lib/atomos/fetch-a-restore",
        "usr/lib/atomos/check-a-restore",
        "usr/lib/atomos/restore-a-pool",
        "usr/lib/atomos/release-a-restore",
        "usr/lib/atomos/delegate-the-backup",
        "etc/atomos/backup/authorized_keys",
    ],
    kinds: &[Kind::Interpreted, Kind::Script],
    what: "the backup's programs, shell scripts",
    until: "2027-01-15",
    carriers: &["M10.24", "M19.49", "M10.46"],
};

/// The record of [`Makeshift::LeaseNames`].
const LEASE_NAMES: Record = Record {
    places: &["usr/lib/atomos/lease-names"],
    kinds: &[Kind::Script],
    what: "the leases' names, a shell daemon",
    until: "2027-01-15",
    carriers: &["M4.73"],
};

/// The record of [`Makeshift::Diagnose`].
const DIAGNOSE: Record = Record {
    places: &["usr/lib/atomos/diagnose"],
    kinds: &[Kind::Script],
    what: "the diagnostics account's login shell, a script",
    until: "2027-01-15",
    carriers: &["M17.53"],
};

/// The record of [`Makeshift::OpenZfs`].
const OPEN_ZFS: Record = Record {
    places: &[
        "usr/lib/systemd/system/zfs-scrub@.service",
        "usr/lib/systemd/system/zfs-trim@.service",
        "usr/lib/udev/vdev_id",
        "usr/lib/zfs-linux/*",
        "usr/libexec/zfs/**",
        "etc/zfs/zed.d/*",
        "usr/share/zfs/*",
        "usr/bin/zvol_wait",
    ],
    kinds: &[Kind::Interpreted, Kind::Script],
    what: "OpenZFS's own shell units, helper, event and `zpool -c` scripts",
    until: "2027-01-15",
    carriers: &["M7.16", "M19.44", "M19.49", "M4.149"],
};

/// The record of [`Makeshift::SysvScripts`].
const SYSV_SCRIPTS: Record = Record {
    places: &["etc/init.d/*", "usr/lib/init/init-d-script"],
    kinds: &[Kind::Script],
    what: "Debian's SysV init scripts",
    until: "2027-01-15",
    carriers: &["M4.148"],
};

/// The record of [`Makeshift::SysvInstall`].
const SYSV_INSTALL: Record = Record {
    places: &["usr/lib/systemd/systemd-sysv-install"],
    kinds: &[Kind::Script],
    what: "systemd's helper that enables a SysV script",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::MaintainerScripts`].
///
/// The places of dpkg, apt and debconf are no new grant but debt the audit sees from the day it reads
/// the prober, the image `atomos test` builds and no machine runs
/// (`crates/atomos-cli/data/prober.atomos.yaml`): they complete the first
/// list by the coordinator's ruling of 2026-12-23. Their end is the prober
/// leaving apt, dpkg and debconf out as every other image does, a block of its own; the
/// row carries the rest.
const MAINTAINER_SCRIPTS: Record = Record {
    places: &[
        "var/lib/dpkg/info/*",
        "etc/cron.daily/apt-compat",
        "etc/cron.daily/dpkg",
        "usr/lib/apt/apt.systemd.daily",
        "usr/lib/dpkg/methods/apt/*",
        "usr/libexec/dpkg/dpkg-db-backup",
        "usr/libexec/dpkg/dpkg-db-keeper",
        "usr/share/debconf/fix_db.pl",
        "usr/share/debconf/frontend",
    ],
    kinds: &[Kind::Script],
    what: "the packages' maintainer scripts, where dpkg's database stays, and dpkg's, apt's and debconf's own scripts, which the prober keeps",
    until: "2027-01-15",
    carriers: &["M24.3"],
};

/// The record of [`Makeshift::ConsoleSetup`].
const CONSOLE_SETUP: Record = Record {
    places: &[
        "etc/console-setup/cached_setup_*.sh",
        "usr/lib/console-setup/*.sh",
        "usr/share/console-setup/kbdnames-maker",
    ],
    kinds: &[Kind::Script],
    what: "console-setup's scripts",
    until: "2027-01-15",
    carriers: &["M24.21"],
};

/// The record of [`Makeshift::ManDb`].
const MAN_DB: Record = Record {
    places: &[
        "etc/cron.daily/man-db",
        "etc/cron.weekly/man-db",
        "usr/lib/systemd/system/man-db.service",
    ],
    kinds: &[Kind::Script, Kind::Privileged],
    what: "man-db's cache upkeep",
    until: "2027-01-15",
    carriers: &["M4.149"],
};

/// The record of [`Makeshift::KernelHooks`].
const KERNEL_HOOKS: Record = Record {
    places: &[
        "etc/kernel/postinst.d/*",
        "etc/kernel/postrm.d/*",
        "etc/kernel/preinst.d/*",
        "etc/kernel/prerm.d/*",
        "etc/initramfs/post-update.d/*",
        "usr/lib/kernel/install.d/*",
        "usr/share/initramfs-tools/**",
    ],
    kinds: &[Kind::Script],
    what: "the kernel's installation hooks, and initramfs-tools' hooks and scripts",
    until: "2027-01-15",
    carriers: &["M24.19", "M24.13"],
};

/// The record of [`Makeshift::Chrony`].
const CHRONY: Record = Record {
    places: &[
        "etc/network/if-up.d/chrony",
        "etc/network/if-post-down.d/chrony",
        "etc/ppp/ip-up.d/chrony",
        "etc/ppp/ip-down.d/chrony",
        "usr/lib/NetworkManager/dispatcher.d/20-chrony-*",
        "usr/libexec/chrony/*",
        "usr/lib/systemd/system/chrony.service",
        "usr/lib/systemd/system/chrony-*.service",
    ],
    kinds: &[Kind::Script, Kind::Privileged],
    what: "chrony's hooks, helper and privileged start",
    until: "2027-01-15",
    carriers: &["M5.133", "M5.155"],
};

/// The record of [`Makeshift::Ppp`].
const PPP: Record = Record {
    places: &[
        "etc/ppp/ip-up",
        "etc/ppp/ip-down",
        "etc/ppp/ip-pre-up",
        "etc/ppp/ipv6-up",
        "etc/ppp/ipv6-down",
        "etc/ppp/ip-up.d/*",
        "etc/ppp/ip-down.d/*",
        "etc/ppp/ipv6-up.d/*",
        "etc/ppp/ipv6-down.d/*",
        "usr/share/doc/ppp/**",
    ],
    kinds: &[Kind::Script],
    what: "pppd's hooks and its documentation's examples",
    until: "2027-01-15",
    carriers: &["M21.10"],
};

/// The record of [`Makeshift::Unbound`].
const UNBOUND: Record = Record {
    places: &[
        "etc/resolvconf/update.d/unbound",
        "usr/lib/resolvconf/dpkg-event.d/unbound",
        "usr/libexec/unbound-helper",
        "usr/lib/systemd/system/unbound.service",
        "usr/share/munin/plugins/unbound_munin_",
    ],
    kinds: &[Kind::Script, Kind::Privileged],
    what: "Unbound's helper, hook and privileged reload",
    until: "2027-01-15",
    carriers: &["M4.141"],
};

/// The record of [`Makeshift::PamNamespace`].
const PAM_NAMESPACE: Record = Record {
    places: &[
        "etc/security/namespace.init",
        "usr/sbin/pam_namespace_helper",
    ],
    kinds: &[Kind::Script],
    what: "pam_namespace's scripts",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::Smartmontools`].
const SMARTMONTOOLS: Record = Record {
    places: &[
        "etc/smartmontools/run.d/*",
        "usr/share/smartmontools/*",
        "usr/libexec/smartmontools/*",
        "usr/share/doc/smartmontools/**",
    ],
    kinds: &[Kind::Script],
    what: "smartd's warning scripts and its documentation's examples",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::Runit`].
const RUNIT: Record = Record {
    places: &[
        "etc/sv/*/*",
        "etc/sv/*/log/*",
        "usr/lib/runit-helper/runit-helper",
    ],
    kinds: &[Kind::Script],
    what: "runit's service directory for sshd",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::Motd`].
const MOTD: Record = Record {
    places: &["etc/update-motd.d/*"],
    kinds: &[Kind::Script],
    what: "the message of the day's scripts",
    until: "2027-01-15",
    carriers: &["M4.148"],
};

/// The record of [`Makeshift::X11`].
const X11: Record = Record {
    places: &[
        "etc/X11/Xsession",
        "etc/X11/Xreset",
        "etc/X11/Xsession.d/*",
        "etc/X11/xinit/*",
    ],
    kinds: &[Kind::Script],
    what: "the X session's scripts",
    until: "2027-01-15",
    carriers: &["M4.148"],
};

/// The record of [`Makeshift::DebugShell`].
const DEBUG_SHELL: Record = Record {
    places: &["usr/lib/systemd/system/debug-shell.service"],
    kinds: &[Kind::Interpreted],
    what: "systemd's debug shell",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::Networkd`].
const NETWORKD: Record = Record {
    places: &["usr/lib/systemd/system/systemd-networkd.service"],
    kinds: &[Kind::Privileged],
    what: "networkd's start past its unit",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::WireguardQuick`].
const WIREGUARD_QUICK: Record = Record {
    places: &[
        "usr/lib/systemd/system/wg-quick@.service",
        "usr/bin/wg-quick",
        "usr/share/doc/wireguard-tools/**",
    ],
    kinds: &[Kind::Interpreted, Kind::Script],
    what: "wg-quick, a bash script, its unit's reload, a bash line, and its documentation's examples",
    until: "2027-01-15",
    carriers: &["M21.10"],
};

/// The record of [`Makeshift::UdevShells`].
///
/// `50-udev-default.rules` and the kind [`Kind::Unreadable`] are no new
/// makeshift: every image has shipped the rule since the first, and the
/// audit sees it from the day it reads a udev rule's environment programs
/// as udev reads them. They complete the first list, which lands whole
/// (the coordinator's ruling of 2026-12-23): no growth, and no precedent.
/// Its carrier takes the rule out without patching systemd: by atomos's
/// own rules or by not taking the file into the image, proven meanwhile
/// that nothing sets `REMOVE_CMD`.
const UDEV_SHELLS: Record = Record {
    places: &[
        "usr/lib/udev/rules.d/73-special-net-names.rules",
        "usr/lib/udev/rules.d/84-nm-drivers.rules",
        "usr/lib/udev/rules.d/50-udev-default.rules",
    ],
    kinds: &[Kind::Interpreted, Kind::Unreadable],
    what: "udev rules that run shell lines, and one whose program a device's environment names",
    until: "2027-01-15",
    carriers: &["M24.19", "M4.148"],
};

/// The record of [`Makeshift::KeaPair`].
const KEA_PAIR: Record = Record {
    places: &["etc/systemd/system/atomos-kea@*.service"],
    kinds: &[Kind::Interpreted],
    what: "a pair member's Kea start, a shell line choosing its configuration",
    until: "2027-01-15",
    carriers: &["M5.5", "M21.11"],
};

/// The record of [`Makeshift::OpenSsh`].
///
/// `etc/ssh/sshd_config` is no new grant but an old start the audit sees
/// from the day it reads sshd's `Subsystem`: Debian's file starts
/// `sftp-server` through the account's shell. It completes the first list
/// by the coordinator's ruling of 2026-12-23. Its simplest end needs no
/// OpenSSH of atomos's own: atomos writes `sshd_config` whole, with
/// `internal-sftp`, or without SFTP where nobody needs it.
const OPEN_SSH: Record = Record {
    places: &["usr/lib/openssh/ssh-session-cleanup", "etc/ssh/sshd_config"],
    kinds: &[Kind::Script, Kind::Interpreted],
    what: "OpenSSH's session clean-up script, and the SFTP subsystem Debian's sshd_config starts through the account's shell",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::DocumentationExamples`].
///
/// `usr/share/doc/adduser` is no new grant but debt the audit sees from the
/// day it reads the prober, the image `atomos test` builds and no machine
/// runs: it completes the first list by the coordinator's ruling of
/// 2026-12-23.
const DOCUMENTATION_EXAMPLES: Record = Record {
    places: &[
        "usr/share/doc/nftables/**",
        "usr/share/doc/passwd/**",
        "usr/share/doc/util-linux/**",
        "usr/share/doc/adduser/**",
    ],
    kinds: &[Kind::Script],
    what: "the example scripts of nftables', shadow's, util-linux's and adduser's documentation",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::Python`].
///
/// `usr/share/python3` and Python's desktop entry are no new grant but debt the audit sees from the day it reads
/// the prober, the image `atomos test` builds and no machine runs
/// (`crates/atomos-cli/data/prober.atomos.yaml`): they complete the first
/// list by the coordinator's ruling of 2026-12-23. Their end is the prober
/// leaving Python out as every other image does, a block of its own; the
/// row carries the rest.
const PYTHON: Record = Record {
    places: &[
        "usr/lib/python3*/**",
        "usr/share/python3/**",
        "usr/share/applications/python3*.desktop",
    ],
    kinds: &[Kind::Script, Kind::Interpreted],
    what: "Python's standard library's runnable modules, which Debian's Unbound brings by its Python module (unbound, libpython3.13, libpython3.13-stdlib), and the prober's Python for ssh-audit: its helpers and its desktop entry",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::ChromiumLauncher`].
const CHROMIUM_LAUNCHER: Record = Record {
    places: &["usr/bin/chromium"],
    kinds: &[Kind::Script],
    what: "Debian's Chromium launcher script",
    until: "2027-01-15",
    carriers: &["M12.3", "M24.24"],
};

/// The record of [`Makeshift::OpenSslMisc`].
const OPEN_SSL_MISC: Record = Record {
    places: &["usr/lib/ssl/misc/*"],
    kinds: &[Kind::Script],
    what: "OpenSSL's Perl helpers",
    until: "2027-01-15",
    carriers: &["M24.18"],
};

/// The record of [`Makeshift::PackageHelpers`].
///
/// reportbug's hooks (`usr/share/bug`) are no new grant but debt the audit sees from the day it reads
/// the prober, the image `atomos test` builds and no machine runs
/// (`crates/atomos-cli/data/prober.atomos.yaml`): they complete the first
/// list by the coordinator's ruling of 2026-12-23. Their end is the prober
/// leaving reportbug's hooks out as every other image does, a block of its own; the
/// row carries the rest.
const PACKAGE_HELPERS: Record = Record {
    places: &[
        "usr/share/groff/**",
        "usr/share/mysql-common/configure-symlinks",
        "usr/share/bug/*/script",
    ],
    kinds: &[Kind::Script],
    what: "groff's font generator, mysql-common's maintainer helper, and the packages' reportbug hooks, which the prober keeps",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::LibgcryptHelper`].
const LIBGCRYPT_HELPER: Record = Record {
    places: &["usr/share/libgcrypt20/clean-up-unmanaged-libraries"],
    kinds: &[Kind::Script],
    what: "libgcrypt's maintainer helper",
    until: "2027-01-15",
    carriers: &["M24.18"],
};

/// The record of [`Makeshift::UnrecipedExamples`].
const UNRECIPED_EXAMPLES: Record = Record {
    places: &["usr/share/doc/mawk/**", "usr/share/doc/socat/**"],
    kinds: &[Kind::Script],
    what: "the example scripts of mawk's and socat's documentation, packages no recipe names yet",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::RootStoreExamples`].
const ROOT_STORE_EXAMPLES: Record = Record {
    places: &["usr/share/doc/ca-certificates/**"],
    kinds: &[Kind::Script],
    what: "the example scripts of ca-certificates' documentation",
    until: "2027-01-15",
    carriers: &["M24.21"],
};

/// The record of [`Makeshift::ZfsTestSuite`].
const ZFS_TEST_SUITE: Record = Record {
    places: &["usr/share/zfs/zfs-tests/**", "usr/share/zfs/test-runner/**"],
    kinds: &[Kind::Script],
    what: "OpenZFS's test suite, of atomos's own build, decided out of the images (2026-12-20)",
    until: "2027-01-15",
    carriers: &["M19.44"],
};

/// The record of [`Makeshift::VimMacros`].
const VIM_MACROS: Record = Record {
    places: &["usr/share/vim/vim91/macros/less.sh"],
    kinds: &[Kind::Script],
    what: "vim-runtime's less.sh macro, a seed member found late (2026-12-24)",
    until: "2027-01-15",
    carriers: &["M24.21"],
};

/// The record of [`Makeshift::WpaHooks`].
const WPA_HOOKS: Record = Record {
    places: &[
        "etc/ifplugd/action.d/action_wpa",
        "etc/network/if-down.d/wpasupplicant",
        "etc/network/if-post-down.d/wpasupplicant",
        "etc/network/if-pre-up.d/wpasupplicant",
        "etc/network/if-up.d/wpasupplicant",
        "etc/wpa_supplicant/action_wpa.sh",
        "etc/wpa_supplicant/ifupdown.sh",
        "usr/lib/pm-utils/sleep.d/60_wpa_supplicant",
    ],
    kinds: &[Kind::Script],
    what: "wpasupplicant's hooks for ifupdown, ifplugd and pm-utils, a seed member found late (2026-12-24)",
    until: "2027-01-15",
    carriers: &["M24.19"],
};

/// The record of [`Makeshift::AlsaRestore`].
const ALSA_RESTORE: Record = Record {
    places: &["usr/lib/udev/rules.d/90-alsa-restore.rules"],
    kinds: &[Kind::Interpreted],
    what: "alsa-utils' udev rule noting an HD-audio card's analog output in a shell line, run as each such card appears; a seed member found late (2026-12-24)",
    until: "2027-01-15",
    carriers: &["M4.165"],
};

/// The record of [`Makeshift::ReportbugHooks`].
const REPORTBUG_HOOKS: Record = Record {
    places: &["usr/share/bug/libvdpau1"],
    kinds: &[Kind::Script],
    what: "libvdpau1's reportbug hook, a shell script only reportbug runs, and no image carries reportbug; a seed member found late (2026-12-24)",
    until: "2027-01-15",
    carriers: &["M4.148"],
};

#[cfg(test)]
mod tests {
    //! The list's own reading: its patterns, its interpreters and its
    //! members (technique: equivalence partitioning of a pattern's star --
    //! none, one, several, at either end, against a `/`; oracle: the
    //! patterns' definition on [`Record::places`]).

    use super::{
        Error, Finding, Kind, LATEST, Makeshift, Record, admitted, an_interpreter, matches,
        runs_an_interpreter,
    };

    #[test]
    fn a_star_stands_for_any_run_of_characters_but_a_slash() {
        for (pattern, path, matched) in [
            ("etc/a", "etc/a", true),
            ("etc/a", "etc/ab", false),
            ("etc/*", "etc/a", true),
            ("etc/*", "etc/", true),
            ("etc/*", "etc/a/b", false),
            ("etc/*.sh", "etc/a.sh", true),
            ("etc/*.sh", "etc/a.shx", false),
            ("etc/*.sh", "etc/a/b.sh", false),
            ("etc/a-*-b-*.service", "etc/a-x-b-y.service", true),
            ("etc/a-*-b-*.service", "etc/a-x-b-.service", true),
            ("etc/a-*-b-*.service", "etc/a-x/b-y.service", false),
            ("etc/*/*", "etc/x/y", true),
            ("etc/*/*", "etc/x/y/z", false),
            ("usr/*", "etc/a", false),
            ("usr/share/zfs/**", "usr/share/zfs/a/b/c.sh", true),
            ("usr/share/zfs/**", "usr/share/zfs/a", true),
            ("usr/share/zfs/**", "usr/share/zfsx/a", false),
            ("usr/lib/python3*/**", "usr/lib/python3.13/test/a.py", true),
            ("usr/lib/python3*/**", "usr/lib/python3/a.py", true),
            ("usr/lib/python3*/**", "usr/lib/python2/a.py", false),
        ] {
            assert_eq!(matches(pattern, path), matched, "{pattern} {path}");
        }
    }

    #[test]
    fn an_interpreter_is_known_by_its_name_and_by_a_version_of_it() {
        for name in [
            "sh",
            "dash",
            "busybox",
            "python3",
            "python3.13",
            "lua5.4",
            "perl",
        ] {
            assert!(an_interpreter(name), "{name}");
        }
        for name in ["true", "systemctl", "shx", "3", ""] {
            assert!(!an_interpreter(name), "{name}");
        }
    }

    #[test]
    fn a_command_runs_an_interpreter_itself_or_through_a_program_that_runs_one() {
        for words in [
            &["/bin/sh", "-c", "x"][..],
            &["/usr/bin/env", "-S", "sh -c x"],
            &["/usr/bin/env", "-u", "HOME", "bash"],
            &["/usr/bin/timeout", "5", "/bin/dash", "-c", "x"],
            &["nice", "-n", "5", "python3", "x.py"],
            &["/usr/bin/su", "-c", "true", "root"],
            &["/usr/bin/su", "root"],
            &["/usr/sbin/runuser", "--command=true"],
            &["/usr/bin/flock", "/run/x", "-c", "true"],
            &["/usr/bin/watch", "true"],
            &["/usr/bin/setpriv", "--nnp", "/usr/bin/nice", "/bin/sh"],
            &[
                "/usr/bin/systemd-run",
                "--wait",
                "-p",
                "A=b",
                "/usr/bin/bash",
            ],
            &["/usr/sbin/chroot", "/srv"],
        ] {
            assert_eq!(runs_an_interpreter(words), Ok(true), "{words:?}");
        }
        for words in [
            &[][..],
            &["/usr/bin/true"],
            &["/usr/bin/env", "SHELL=sh", "/usr/bin/true"],
            &["/usr/bin/timeout", "--signal=sh", "5", "/usr/bin/true"],
            &["/usr/bin/watch", "-x", "true"],
            &["/usr/bin/tool", "./sh"],
            &["/usr/bin/ionice", "-p", "1"],
            &["/usr/bin/tool", "--exec="],
        ] {
            assert_eq!(runs_an_interpreter(words), Ok(false), "{words:?}");
        }
        // One wrapper more than are read: the bound, not a guess.
        let mut deep = vec!["/usr/bin/env"; crate::wrapped::DEPTH + 1];
        deep.push("/usr/bin/true");
        assert_eq!(runs_an_interpreter(&deep), Err(Error::TooDeep));
        deep.remove(0);
        assert_eq!(runs_an_interpreter(&deep), Ok(false));
        for words in [
            &["/usr/bin/tool", "sh"][..],
            &["/usr/bin/tool", "--with", "/bin/bash"],
            &["/usr/bin/tool", "--exec=/bin/sh"],
            &["/usr/bin/tool", "--shell=bash"],
            &["/usr/bin/tool", "-e/bin/sh"],
            &["/usr/bin/socat", "-", "EXEC:/bin/sh"],
            &["/usr/bin/tool", "--run=/bin/sh -c x"],
            &["/usr/bin/tool", "key=lksh"],
            &["/usr/bin/timeout", "--frobnicate", "5", "/usr/bin/true"],
            &["/usr/bin/env", "-S", "'sh' -c x"],
            &["/usr/bin/nice", "-n"],
            &["/usr/bin/xargs", "env"],
        ] {
            assert!(runs_an_interpreter(words).is_err(), "{words:?}");
        }
    }

    #[test]
    fn a_member_covers_its_places_in_its_kinds_alone() {
        let place = "etc/systemd/system/atomos-update-reboot@.service";
        assert!(admitted(place, Kind::Privileged));
        assert!(!admitted(place, Kind::Script));
        assert!(!admitted(
            "etc/systemd/system/thing.service",
            Kind::Interpreted
        ));
        let finding = Finding {
            path: place.to_owned(),
            kind: Kind::Interpreted,
            lines: Vec::new(),
        };
        assert_eq!(Makeshift::covering(&finding), Some(Makeshift::UpdateReboot));
    }

    #[test]
    fn the_seed_found_late_covers_what_the_images_held_and_its_neighbours_not() {
        // Technique: specification-based, the ten findings the effect run of
        // 17becce470 named (the office gateway's and the wireless machine's
        // images), each covered by its member in its kind alone; boundary:
        // a file beside each, and another kind, covered by none.
        let covered = |path: &str, kind: Kind| {
            Makeshift::covering(&Finding {
                path: path.to_owned(),
                kind,
                lines: Vec::new(),
            })
        };
        for (path, kind, member) in [
            (
                "usr/share/vim/vim91/macros/less.sh",
                Kind::Script,
                Makeshift::VimMacros,
            ),
            (
                "etc/ifplugd/action.d/action_wpa",
                Kind::Script,
                Makeshift::WpaHooks,
            ),
            (
                "etc/network/if-down.d/wpasupplicant",
                Kind::Script,
                Makeshift::WpaHooks,
            ),
            (
                "etc/network/if-post-down.d/wpasupplicant",
                Kind::Script,
                Makeshift::WpaHooks,
            ),
            (
                "etc/network/if-pre-up.d/wpasupplicant",
                Kind::Script,
                Makeshift::WpaHooks,
            ),
            (
                "etc/network/if-up.d/wpasupplicant",
                Kind::Script,
                Makeshift::WpaHooks,
            ),
            (
                "etc/wpa_supplicant/action_wpa.sh",
                Kind::Script,
                Makeshift::WpaHooks,
            ),
            (
                "etc/wpa_supplicant/ifupdown.sh",
                Kind::Script,
                Makeshift::WpaHooks,
            ),
            (
                "usr/lib/pm-utils/sleep.d/60_wpa_supplicant",
                Kind::Script,
                Makeshift::WpaHooks,
            ),
            (
                "usr/lib/udev/rules.d/90-alsa-restore.rules",
                Kind::Interpreted,
                Makeshift::AlsaRestore,
            ),
            (
                "usr/share/bug/libvdpau1",
                Kind::Script,
                Makeshift::ReportbugHooks,
            ),
        ] {
            assert_eq!(covered(path, kind), Some(member), "{path}");
            assert_eq!(covered(path, Kind::Privileged), None, "{path}");
        }
        for neighbour in [
            "usr/share/vim/vim91/macros/other.sh",
            "etc/network/if-up.d/other",
            "etc/wpa_supplicant/other.sh",
            "usr/lib/pm-utils/sleep.d/61_other",
            "usr/lib/udev/rules.d/90-alsa-other.rules",
            "usr/share/bug/libvdpau-va-gl1",
            "usr/share/bug/libvdpau1/presubj",
        ] {
            assert_eq!(covered(neighbour, Kind::Script), None, "{neighbour}");
            assert_eq!(covered(neighbour, Kind::Interpreted), None, "{neighbour}");
        }
    }

    /// A member is atomos's own when every place is one only atomos writes,
    /// and a package's as soon as one place is not (technique: equivalence
    /// partitioning -- each of the four own prefixes, a place beside each,
    /// and a member mixing both; oracle: [`Record::atomos_s_own`]'s
    /// definition).
    #[test]
    fn a_member_is_atomos_s_own_only_where_every_place_is_atomos_s() {
        let of = |places: &'static [&'static str]| Record {
            places,
            kinds: &[Kind::Script],
            what: "a member",
            until: LATEST,
            carriers: &["M4.129"],
        };
        let owns: [&'static [&'static str]; 4] = [
            &["etc/systemd/system/atomos-update-clock.service"],
            &["usr/lib/atomos/atomos-pools"],
            &["etc/atomos/backup.toml"],
            &["usr/lib/udev/rules.d/90-atomos-pools.rules"],
        ];
        for own in owns {
            assert!(of(own).atomos_s_own(), "{own:?}");
        }
        let brought: [&'static [&'static str]; 4] = [
            &["etc/systemd/system/zfs-zed.service"],
            &["usr/lib/atomosx/helper"],
            &["etc/atomosx/helper"],
            &["usr/lib/udev/rules.d/90-alsa-restore.rules"],
        ];
        for brought in brought {
            assert!(!of(brought).atomos_s_own(), "{brought:?}");
        }
        assert!(
            !of(&[
                "usr/lib/atomos/atomos-pools",
                "usr/lib/udev/rules.d/90-zfs.rules"
            ])
            .atomos_s_own()
        );
        assert!(Makeshift::Vault.record().atomos_s_own());
        assert!(!Makeshift::AlsaRestore.record().atomos_s_own());
    }

    #[test]
    fn every_member_names_its_places_its_kinds_what_it_is_and_its_carrier() {
        for member in Makeshift::ALL {
            let record = member.record();
            assert!(!record.places.is_empty(), "{member:?}");
            assert!(!record.kinds.is_empty(), "{member:?}");
            assert!(!record.what.is_empty(), "{member:?}");
            assert!(!record.carriers.is_empty(), "{member:?} has no carrier");
            assert_eq!(record.carried_by(), record.carriers.join(", "));
            // ISO 8601's calendar dates order as their text does.
            assert_eq!(record.until.len(), LATEST.len(), "{member:?}");
            assert!(record.until <= LATEST, "{member:?} ships past {LATEST}");
        }
        for kind in [
            Kind::Interpreted,
            Kind::Privileged,
            Kind::Script,
            Kind::Unreadable,
        ] {
            assert_ne!(kind.said(), "");
        }
    }
}
