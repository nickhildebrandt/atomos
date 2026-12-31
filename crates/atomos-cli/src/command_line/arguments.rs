// SPDX-License-Identifier: Apache-2.0

//! Every command, argument and option `atomos` takes, as clap reads them:
//! the grammar of the command line, apart from what each command does.
//!
//! The program parses its arguments with these types; the workspace's own
//! tasks render the manual's command reference from
//! them ([`crate::command_line::command`]), so that neither can describe an option the
//! parser does not take.

use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;

use clap::{Parser, Subcommand};

// The help that names atomos's own things and acts -- the installation
// medium, a disk to erase, atomos Setup -- takes the terms from
// `atomos-terms` (CONTRIBUTING §8a), through their macros: a help text and a
// doc attribute take a literal, never a constant. Each is the text clap's
// derive would make of the doc comment: its summary without the full stop,
// its paragraphs apart by a blank line.

/// `--yes`'s help.
macro_rules! yes_help {
    () => {
        concat!(
            "Nobody is there to ask: every confirmation counts as given, and nothing is typed -- \
             every answer comes from an argument, and a secret from the file its \
             `--<secret>-file <PATH|->` flag names, standard input for `-`, which one secret of \
             a run names at the most. What a run without a person would lack is said before the \
             first step, naming the flag that gives it. Erasing a ",
            atomos_terms::disk!(),
            ", or deleting a ",
            atomos_terms::machine!(),
            "'s vault, which a person would confirm by typing its name, takes that name as the \
             value, `--yes=sdc`: given for another, or not given, nothing is changed. Locking an \
             infrastructure ",
            atomos_terms::machine!(),
            " is confirmed by its name the same way, `--yes=gw`"
        )
    };
}

/// `atomos installer`'s line.
macro_rules! installer_about {
    () => {
        concat!(
            "Make the project's ",
            atomos_terms::installation_medium!(),
            ": a stick or a disk carrying every machine the project installs, or a file standing \
             for one (decision 0133, Q-324) -- or a virtual machine's disk, the one raw file every \
             hypervisor starts (decision 0141, Q-427)"
        )
    };
}

/// `atomos install`'s line.
macro_rules! install_about {
    () => {
        "Install a machine whose wiring is known in advance onto its disks (Q-139): built bound \
         to the one machine its settings describe, its disks found by their serials, each said by \
         name and held to what it must hold, written -- the partition table, an ESP with the UKI, \
         the machine's ID and its settings, the pool's partition -- and read back"
    };
}

/// `atomos install`'s description, its line the first paragraph.
macro_rules! install_long {
    () => {
        concat!(
            install_about!(),
            ".\n\nErasing a ",
            atomos_terms::disk!(),
            " is confirmed by typing the machine's name, or with `--yes`. A pool of several disks \
             is not installed yet (Q-290).\n\nWith `--beside`, onto one disk that holds another \
             system (decision 0061): its ESP shared, the slots made in its free space, and nothing \
             else on it touched -- said in full before it is confirmed. Where the ESP's fallback \
             path is the other system's, a boot entry naming atomos's boot loader goes first in \
             this machine's firmware, which must start from the disk and, under Secure Boot, trust \
             the project's db certificate."
        )
    };
}

/// `atomos installer write`'s line.
macro_rules! write_about {
    () => {
        concat!(
            "Write the project's ",
            atomos_terms::installation_medium!(),
            " onto a stick or a disk, or into a file standing for one: every machine of the \
             project whose target is an installation, each its finished build -- its system on \
             partitions of its own beside the ESP, its UKI, its settings and an entry for it in \
             systemd-boot's menu -- laid out in the logical sectors of the disk it is written \
             onto, 512 bytes or 4096 (decision 0133, Q-324). The entry chosen starts ",
            atomos_terms::atomos_setup!(),
            ", which every image carries (decision 0260), and Setup installs that machine onto \
             the disks its settings name, by their serials, and starts it from them (M8.29). A \
             virtual machine is no machine a medium carries: named, its own disk is written \
             instead, into a file named `.img` or `.raw`, as the one sparse raw image every \
             hypervisor imports, with the descriptor VMware reads it through beside it (`.vmdk`) \
             -- laid out in the sectors the hypervisor presents it in (decision 0141, Q-427). \
             Everything that would stop it is asked first: whether this is root, which writing \
             onto a ",
            atomos_terms::disk!(),
            " needs, whether it is a whole ",
            atomos_terms::disk!(),
            ", large enough and in use by nothing. Then the ",
            atomos_terms::disk!(),
            " is named -- its name, maker, model, size and serial -- and erasing it has to be \
             confirmed by typing its name, or with `--yes=<name>`"
        )
    };
}

/// Build a bootable system image from one declarative file.
#[derive(Debug, Parser)]
// The crate's description is written for a reader of the workspace; the line
// under `atomos --help` is for whoever runs it.
#[command(
    name = "atomos",
    version = atomos_version::STATED,
    about = "Turn a short YAML file into one bootable image",
    long_about = None
)]
pub struct Cli {
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,

    /// Show everything: every line every part of atomos logs, laid out
    /// between the steps. Without it, the steps, the warnings and the summary.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[doc = concat!(yes_help!(), ".")]
    #[arg(
        help = yes_help!(),
        short,
        long,
        global = true,
        value_name = "NAME",
        num_args = 0..=1,
        require_equals = true,
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    pub yes: Option<Option<String>>,
}

impl Cli {
    /// Whether nobody is there to ask: `--yes`, with a name or without.
    #[must_use]
    pub const fn unattended(&self) -> bool {
        self.yes.is_some()
    }

    /// The name `--yes` was given, which confirms erasing the disk of that
    /// name, or deleting the vault of the machine of that name.
    #[must_use]
    pub fn yes_to(&self) -> Option<&str> {
        self.yes.as_ref().and_then(Option::as_deref)
    }
}

/// The heading the options for developing atomos stand under, hidden from
/// `-h` and shown by `--help`, the manual's command reference and
/// completion (CLI-075).
pub const DEVELOPMENT: &str = "Development options";

/// Where atomos's own programs for the images are (`--programs`): one
/// option, one definition, of every command that builds an image (Q-501,
/// M3.41). What it names is read by `shipped::Directory`, each program
/// where a machine needs it.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct Programs {
    /// The directory atomos's own programs for the images are in --
    /// `atomos-init` and every other program a release puts beside this one,
    /// with the atomos Manual (`manual`), the atomos Desktop (`desktop`) and
    /// the list of the crates each program is built from (`crates`) -- as a
    /// working copy's `target/release` holds them once built and laid.
    /// Defaults to the directory this program is in, where a release puts
    /// them. Each is read where a machine needs it.
    #[arg(
        id = "programs",
        long = "programs",
        value_name = "DIRECTORY",
        help_heading = DEVELOPMENT,
        hide_short_help = true
    )]
    pub directory: Option<PathBuf>,
}

/// The commands, each with what it is told.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check a configuration without building anything.
    Validate {
        /// The project, its directory, or one of its machines -- by its file,
        /// or in the project's directory by its name; the project in the
        /// working directory where none is named.
        config: Option<PathBuf>,

        /// Also list the expectations the configuration implies.
        #[arg(long)]
        expectations: bool,

        /// Also list the steps a build would take, in order.
        #[arg(long)]
        plan: bool,

        /// A machine's settings file. Named alone, it is checked by itself,
        /// also in a project's directory: read, refused where it contradicts
        /// itself, and what it binds said -- a file written by hand, how a
        /// machine built for its wiring gets its bindings, is checked so
        /// before an installer exists. Named with a configuration, the
        /// machine its `hostname` names is bound by it as `atomos build
        /// --settings` binds it (Q-052), by the same functions: what that
        /// build would refuse is refused here -- a stateless image's network
        /// bound nowhere among it -- and the expectations and the plan are
        /// the machine's as bound. Given again for each machine, or for each
        /// file checked alone. `--expectations` and `--plan` are refused with
        /// files alone, which have neither.
        #[arg(long, value_name = "FILE")]
        settings: Vec<PathBuf>,

        /// The findings, for a forge's code scanning to read:
        /// `sarif=<file>`, SARIF 2.1.0, each finding at the line of the
        /// file that raised it, an acknowledged one with its reason --
        /// written whether the configuration holds or not.
        #[arg(long, value_name = "FORMAT=FILE")]
        report: Vec<Report>,
    },

    #[doc = concat!(installer_about!(), ".")]
    #[command(about = installer_about!())]
    Installer {
        /// What to do.
        #[command(subcommand)]
        what: Medium,
    },

    #[doc = install_long!()]
    #[command(about = install_about!(), long_about = install_long!())]
    Install {
        /// The project, its directory, or one of its machines, as `atomos
        /// build` takes it.
        config: Option<PathBuf>,

        /// The settings of the machine: its name, its wiring and which disk
        /// is each pool's, by its serial. Its `hostname` names the machine
        /// installed.
        #[arg(long, value_name = "FILE")]
        settings: PathBuf,

        /// A disk by its serial and where it is, `<serial>=<path>`, where it
        /// is not attached to be found: a block device, or a file of the
        /// disk's size, made that size first. A block device the kernel shows another
        /// serial of is refused. Given again for each.
        #[arg(long = "disk", value_name = "SERIAL=PATH")]
        disks: Vec<String>,

        /// Where atomos's own programs for the image are (`--programs`).
        #[command(flatten)]
        programs: Programs,

        /// Where results are kept between builds. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Where the machine's cryptographic material is kept, as `atomos
        /// build` keeps it.
        #[arg(long)]
        keys: Option<PathBuf>,

        /// A disk that holds another system, to install beside it: a block
        /// device, or a file standing for one. Its ESP of 1 GiB or more is shared,
        /// the slots go into its free space, and no other partition is
        /// touched; a machine with a pool is installed on disks of its own.
        #[arg(long, value_name = "DISK", conflicts_with = "disks")]
        beside: Option<PathBuf>,

        /// The disks are for another machine: its hardware is not held to
        /// the image here, which its updates and `atomos doctor` on it do
        /// (decision 0099). A disk that is a file, or carried by what
        /// anybody takes out, is another machine's without it. With
        /// `--beside`, where the fallback path is the other system's, the
        /// boot entry that starts atomos is said, never written into this
        /// machine's firmware; without it, a disk of this machine whose ESP
        /// no boot entry of its firmware names, and whose root is
        /// elsewhere, is refused.
        #[arg(long)]
        for_another_machine: bool,

        /// A finished build to install, rather than building one: the UKI
        /// `atomos build --settings` wrote, with the system and the record it
        /// wrote beside it, each held to the record -- and the UKI to the
        /// project's db certificate -- before anything is written. Run as
        /// root, an installation takes one: root never builds.
        #[arg(long, value_name = "UKI")]
        image: Option<PathBuf>,

        /// The logical sector size, in bytes, of the disks given as files:
        /// 512 -- where it is not given, as every hypervisor's virtual disk
        /// answers -- or 4096 for a disk of native 4096-byte sectors (4Kn)
        /// the file is written onto later. Each disk is laid out in it. A
        /// block device answers for itself, as the kernel says it, is laid out in
        /// its own, and is refused this.
        #[arg(long, value_name = "BYTES", value_parser = a_sector_size)]
        sector_size: Option<atomos_boot_disk::sector::Size>,

        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },

    /// Make a project's first configuration (Q-223): named after the
    /// directory, every block but the name commented out, its first
    /// administrator -- you, with your key, made where you have none -- its
    /// recovery key, its words shown once, its vault encrypted to both, its keys
    /// directory, and the lines `.gitignore` needs for the keys and the
    /// project's cache.
    Init(InitArguments),

    /// Be the inside of a build sandbox. Not for people.
    ///
    /// The build starts a copy of this binary under this name, because only
    /// our own code may run between `unshare` and `pivot_root` (§14, §15.5).
    #[command(name = "__sandbox", hide = true)]
    Sandbox {
        /// The directory the build and the sandbox share.
        work: PathBuf,

        /// The program to run inside, and its arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Be the signer beside a build. Not for people.
    ///
    /// The build starts a copy of this binary under this name, which opens
    /// the keys the build never holds and answers its requests for what
    /// they make (roadmap M15.155).
    #[command(name = "__sign", hide = true)]
    Signer(SignerArguments),

    /// Build the bootable image a configuration describes.
    Build {
        /// The project, its directory, or one of its machines -- by its file,
        /// or in the project's directory by its name; the project in the
        /// working directory where none is named.
        config: Option<PathBuf>,

        /// What to name the files, before their endings: the UKI (`gw.efi`),
        /// the system and its verity partition (`gw.root.raw`,
        /// `gw.root-verity.raw`), the boot loader (`gw.loader.efi`), the
        /// record and the bill of materials. Defaults to the configuration's
        /// `name` here; the UKI's ending is taken off.
        #[arg(long, short)]
        output: Option<PathBuf>,

        /// Where atomos's own programs for the image are (`--programs`).
        #[command(flatten)]
        programs: Programs,

        /// Where results are kept between builds. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// The build host's cap: how much the whole cache may keep, a
        /// size, `80GiB`. Defaults to `ATOMOS_CACHE_SIZE`, and without it to
        /// no cap (Q-213). A project's `cache.size` bounds what its own
        /// builds alone use, beside it.
        #[arg(long, value_parser = a_cache_size)]
        cache_size: Option<u64>,

        /// Where the cryptographic material this build produces is kept, and
        /// read from again so that an update keeps the machine's identity.
        /// Defaults to the machine's own directory in the project's keys,
        /// `atomos.project.keys/<machine>/`.
        #[arg(long)]
        keys: Option<PathBuf>,

        /// A machine's settings, when its wiring is known when it is built --
        /// a virtual machine's, a test's: its networks are bound to its
        /// sockets as the installer would bind them (Q-052). Given again for
        /// each machine, each file to the machine its `hostname` names; one
        /// that names none, to the one machine built.
        #[arg(long, value_name = "FILE")]
        settings: Vec<PathBuf>,

        /// Do every step again, and keep what they produce.
        #[arg(long)]
        fresh: bool,

        /// Then test it, as `atomos test` does: boot it as the image made from
        /// it for a test, beside the prober, and ask every claim it carries.
        /// The image the build placed is what ships either way; the one made
        /// for the test stays in the cache. Without QEMU, its firmware, swtpm
        /// and KVM, it is built and not tested, and the build says so.
        #[arg(long = "test")]
        for_a_test: bool,

        /// A report for a CI or an agent to read: `sarif=<file>`, the
        /// build's findings as SARIF 2.1.0, each at the line that raised
        /// it; and with `--test`, a report of the test, as `atomos test`
        /// writes one -- among them `coverage=<file>`, what the run saw of
        /// the machine's surface; never `lcov` or `cobertura`, which only
        /// `atomos test --coverage` writes. Given again for each; a report
        /// of the test is refused without `--test`.
        #[arg(long, value_name = "FORMAT=FILE")]
        report: Vec<Report>,

        /// What the test leaves out -- the breaking run, a disturbance, or
        /// claims -- as `atomos test` is told it. Refused without `--test`.
        #[arg(long = "leave-out", value_name = "WHAT", requires = "for_a_test")]
        leave_out: Vec<LeftOut>,

        /// An earlier build's record, `<name>.manifest.json`, the command
        /// takes what it takes of a build from: `build` builds from exactly
        /// its inputs -- the archive's state and every package, the root's
        /// among them, from the cache, from the archive where it is still in
        /// that state, or from `snapshot.debian.org` as they were, never
        /// another state of the archive -- refused where one cannot be had
        /// as recorded (Q-328); `lock update` takes each variable's
        /// command's value from it and runs none, and without it takes the
        /// project's newest finished record the cache keeps.
        #[arg(long, value_name = "RECORD")]
        from_record: Option<PathBuf>,

        /// Build from the project's lock list, `atomos.project.lock`, and
        /// nothing beyond it: a package step that asks for a package it does
        /// not pin is refused, and so is an image that holds one -- for CI,
        /// and for what is published. Without it a build takes the lock list
        /// too, and adds to it what it installs beyond it, and says so.
        #[arg(long, conflicts_with = "from_record")]
        locked: bool,

        /// Build only the configuration's recipes -- what its steps build
        /// from source, the firmware releases' manifest, OpenZFS for the
        /// image's kernel and the XDP ingress program -- into the cache,
        /// and say of each whether it was there or built: for a build
        /// machine whose cache is to hold them before its builds start. No
        /// image, record or key is written, and so no option of one is
        /// taken.
        #[arg(
            long,
            help_heading = DEVELOPMENT,
            hide_short_help = true,
            conflicts_with_all = [
                "output", "programs", "keys", "settings", "for_a_test", "from_record",
                "locked", "cache_size",
            ]
        )]
        recipes_only: bool,

        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },

    /// Test an image: boot it beside a machine on every one of its networks,
    /// and ask every claim it carries.
    ///
    /// Any file a build or the installer wrote -- the UKI, or a virtual
    /// machine's raw disk -- built here or elsewhere: what is asked travels in the image. Or a
    /// configuration, whose image is built first, as `atomos build` builds
    /// it, into the cache rather than beside it. The image is booted as the
    /// image made from it for a test: its root, its kernel, everything it
    /// carries, with the daemon that answers from inside laid over it, kept in
    /// the cache under the image's digest; a disk is beside it, with its pools.
    /// Nothing is written to the image. Needs QEMU, its firmware, swtpm for
    /// every machine's TPM, and KVM; the
    /// machine on the other end of the wires, the prober, is built the first
    /// time.
    Test(TestArguments),

    /// The software-advisory step on finished images: what each one's bill
    /// of materials names, held to Debian's security tracker, OSV, NVD,
    /// CISA's catalogue of vulnerabilities known to be exploited (KEV) and
    /// FIRST's scores of exploitation (EPSS), and to atomos's own list of
    /// what runs against its principles.
    ///
    /// Each finding is a hint, a warning or an error, weighed by the risk of
    /// the machine `--machine` names; its file acknowledges a warning with a
    /// reason, and only this step runs again. The feeds are fetched
    /// where they changed and kept in the cache, each by its digest, which
    /// the report names; `--feeds` reproduces an earlier report from exactly
    /// its feeds. Run where images are built, never on a machine.
    ///
    /// Exits with 0 where every image was assessed against current feeds and
    /// nothing holds one back; 4 where the step holds an image back -- an
    /// error, a warning not acknowledged, or an acknowledgement that
    /// answers no finding any more; 3 where the scan holds no
    /// verdict on all it was given -- a Debian package it could not assess,
    /// or feeds older than a day; 1 where it could not be made; 2 for a
    /// usage error.
    Scan(ScanArguments),
    /// Push a new version of a machine to it, signed with your
    /// administrator key (decision 0098).
    ///
    /// Built here, as `atomos install` builds one, or a finished build
    /// named with `--image`, held to its record. The machine is reached at
    /// `--at` over mutual TLS -- taken by the key its project made for it,
    /// you by a certificate your key issues for it alone -- and held to its
    /// report first: nothing is pushed to a machine that says it is
    /// another. A machine generations behind is pushed each
    /// generation's first version in turn; after each, its report is read
    /// until it runs the version, marked good, before the next.
    /// Run again after an interruption, it goes on where the machine is.
    Publish(PublishArguments),

    /// Approve what the velocity brake holds (decision 0097): a publication
    /// a machine blocked, or one `atomos publish` held back -- every one
    /// that wants four eyes, or with `--planned`.
    ///
    /// The approval names each act it covers -- its class, how many, and
    /// what -- as each machine counts the publication against the version
    /// published before it, and every act is shown before it is signed. A
    /// machine takes it only where it names every act the machine counts.
    /// It is signed by two administrators where the project has several --
    /// the second running the same command, and shown what the first
    /// signed -- by the one where it has one, or with the recovery key.
    /// Once complete, `atomos publish` pushes what was held back, and hands
    /// the machine the approval with it.
    Approve(ApproveArguments),

    /// What the velocity brake counts of what this project published from
    /// here (decision 0097).
    Brake {
        /// What to do.
        #[command(subcommand)]
        what: Brakes,
    },
    /// The project ledger: the project's acts, each verified where it stands
    ///
    /// Versions and publications, the vault's writes, incidents and
    /// erasures -- each an entry its actor alone signed, judged against the
    /// admission register, which alone says who may sign.
    Ledger {
        /// What to do.
        #[command(subcommand)]
        what: Ledgers,
    },
    /// Order a restore of a machine's pools from its hub's backups (Q-300).
    ///
    /// Written beside the machine's keys, and carried by its next image --
    /// `atomos publish` or `atomos install`: as it
    /// starts, the machine fetches the backups of one moment, reads each
    /// whole with the pool's key, starts again and puts them in place,
    /// keeping what they replace aside until `--confirm`.
    Restore(RestoreArguments),

    /// Hold this computer to what it needs as a build host, as the computer
    /// `atomos test` runs on and as a target (Q-318): every requirement of the one table
    /// the build's start and `atomos test` judge too, each by its id, and
    /// as a target each dimension of its hardware -- memory, processors,
    /// capabilities, disks, network ports -- as its kernel says it, beside
    /// the image's minimum and its recommended level.
    ///
    /// A requirement that refuses, or a target below the image's minimum,
    /// fails it, as the build, the test, the installer and every update
    /// refuse; one that warns is said, as the installer warns until the
    /// machine's configuration acknowledges it.
    Doctor(DoctorArguments),

    /// Show what a change of the project changes in each image
    ///
    /// Before anything is built: each machine of the project and of its
    /// baseline is read and planned as `atomos validate` reads and plans
    /// it, by its name in both, and the two are compared, machine by
    /// machine -- the steps a build takes anew, and why each, its first
    /// change named by every step built on it; the packages its steps
    /// install, added or gone; every decision that is
    /// another, from what to what; what the firewall opens, on which
    /// network; every claim the image makes added, gone or asking
    /// otherwise, with the line it comes from; every finding added or gone;
    /// and the risk where it is another. A line that moved and says the
    /// same is no change. Reads both and the files they name, runs no
    /// command a variable names -- a command's value is not run here, its
    /// declaration compared, and what it feeds said as depending on it --
    /// asks nothing of the network itself, and writes nothing.
    ///
    /// Exits with 0 whether or not anything changed: the summary, or the
    /// answer `--json` gives, says what.
    Diff(DiffArguments),

    /// A machine's journal and the project ledger, verified off the machine
    ///
    /// Whether what was written stays as written (roadmap M4.123, decision
    /// 0349).
    Journal {
        /// What to do.
        #[command(subcommand)]
        what: Journals,
    },

    /// Keep the project's lock list: every package its images install,
    /// pinned, and the state of Debian's archive they were resolved against.
    Lock {
        /// What to do.
        #[command(subcommand)]
        what: Pins,
    },

    /// Keep the build host's cache in bounds: where it stands, pruned
    /// now, or emptied.
    ///
    /// Every command that builds does it already, once it ends: what no
    /// image, project or record uses any more goes, and past a cap what has
    /// gone longest unused goes after it -- never what a running build
    /// holds.
    Cache {
        /// What to do.
        #[command(subcommand)]
        what: Kept,
    },

    /// Keep the secrets a configuration refers to.
    ///
    /// The configuration never holds one: it holds `vault:<entry>`, and this
    /// is where the entry itself is typed. There is no way to print a secret
    /// back out, which is deliberate -- what needs one is the machine.
    Vault {
        /// What to do.
        #[command(subcommand)]
        what: Secrets,
    },

    /// The project's administrators (decision 0057): each with a key of
    /// their own, which signs and opens the project's vault.
    Admin {
        /// What to do.
        #[command(subcommand)]
        what: Administrators,
    },

    /// Key material of the project and of its administrators.
    ///
    /// Each key by its kind: the project's recovery key, your key as an
    /// administrator, a machine's PCR policy keys, and what the project
    /// derives into its vault -- the project's CA root, `WireGuard` keys,
    /// a router pair's authority, a receiver's key, the backup's SSH keys
    /// and the SSH host authority. A key is made (`create`), replaced by a
    /// new one, the old recorded as replaced (`rotate`), and the replaced
    /// one taken away once nothing needs it (`retire`).
    Key {
        /// What to do.
        #[command(subcommand)]
        what: Keys,
    },

    /// The devices a project's networks let in over WireGuard
    ///
    /// A device atomos does not build -- a phone, a laptop, a sensor --
    /// let into a network of the project by its public key, written in
    /// the project's file, with a preshared key kept in the project's vault
    /// (decision 0066, D-20261229-2152-19).
    Vpn {
        /// What to do.
        #[command(subcommand)]
        what: Vpns,
    },

    /// The project's SSH host certificates (decision 0268): each machine's
    /// host key recorded once, certified by the project's authority at every
    /// build, and trusted by every client with one `@cert-authority` line.
    Ssh {
        /// What to do.
        #[command(subcommand)]
        what: SshHosts,
    },

    /// Admit, lock or revoke the project's machines, or order a wipe
    ///
    /// The project's admission register, where it has no plane: each
    /// machine admitted, locked, unlocked, revoked or lifted, or its wipe
    /// ordered, by an act your key signs, which the register logs and every
    /// push reads.
    ///
    /// The project's vault keeps the seed of the register's checkpoint key,
    /// `register_checkpoint`, from its first act on: where it does and
    /// `atomos.project.register`, its verifier or its log is not there, the
    /// register is lost (D-20261225-0413-3). Every push, to any machine, and
    /// every act of the register, its rehearsal too, is refused with exit 1
    /// until the directory is put back whole from the newest copy the
    /// project keeps, its version control or another copy of it; a machine
    /// the register holds as locked, to be wiped or revoked stays so, and no
    /// command begins a new register in its place.
    Device {
        /// What to do.
        #[command(subcommand)]
        what: Devices,
    },

    /// Print what a shell needs to complete atomos's commands and options.
    ///
    /// For bash, `atomos completion bash > ~/.local/share/bash-completion/completions/atomos`;
    /// the documentation says where every other shell looks.
    Completion {
        /// The shell.
        shell: ShellName,
    },

    /// How much of its declared surface a project's own tests reach.
    ///
    /// The surface each machine declares for its own software, beside the
    /// claims atomos derives for it (decision 0277 §9).
    Coverage {
        /// What to do.
        #[command(subcommand)]
        what: Coverages,
    },

    /// Each machine's protection matrix: which layer holds each flow
    ///
    /// For each class of flow through each network a machine runs or
    /// stands on, each protection layer the class requires and what holds
    /// it: the claim that proves it, or why it is absent, another
    /// machine's, known at run time, not built yet, or a gap (Q-494).
    Protection {
        /// What to do.
        #[command(subcommand)]
        what: Protections,
    },

    /// The project's release document, as its model
    ///
    /// The document every release of the project carries (decision 0314):
    /// its model, `atomos.doc/1`, collected from the configuration, the
    /// risk analysis, the claims the build carries and each image's bill of
    /// materials.
    Doc {
        /// What to do.
        #[command(subcommand)]
        what: Docs,
    },

    /// Ask what a machine's resolver refuses as a DNS threat, and why
    /// (decision 0089).
    Dns {
        /// What to ask.
        #[command(subcommand)]
        what: Refusals,
    },

    /// The modules atomos builds images from, and what each needs
    ///
    /// Each with what it needs on its machine and in its project, and what
    /// needs it.
    Module {
        /// What to ask.
        #[command(subcommand)]
        what: Modules,
    },
}

/// What can be asked of the modules.
#[derive(Debug, Subcommand)]
pub enum Modules {
    /// List every module in the order their steps run, with its needs
    List,

    /// Show one module: its needs, what it comes after and what needs it
    ///
    /// What it needs on its machine and in its project, what it comes
    /// after, and which modules need it on theirs.
    Show {
        /// The module, by its name: `zfs`.
        name: String,
    },
}

/// What can be asked of the project's release document.
#[derive(Debug, Subcommand)]
pub enum Docs {
    /// Show the release document's model, as canonical JSON
    ///
    /// The model, `atomos.doc/1` (decision 0314), written to standard
    /// output as `model.json` holds it: canonical JSON by RFC 8785, with no
    /// line end after it, so that what is stored is what its digest is
    /// taken of. Its schema is in the manual's reference. It holds the
    /// project's metadata, the sites and machines, each machine's
    /// protection matrix, its risk analysis and findings, the claims each
    /// test image carries and the emergency contacts, and each image's bill
    /// of materials named by `--bill`. Reads the configuration, the keys
    /// kept beside the project that bind each machine as a build does, and
    /// the bills, and writes nothing.
    Show(DocShowArguments),
}

/// What `atomos doc show` is told.
#[derive(Debug, clap::Args)]
pub struct DocShowArguments {
    /// The project: its file, or its directory. Defaults to the project in
    /// the working directory.
    #[arg(short, long, value_name = "PATH")]
    pub project: Option<PathBuf>,

    /// A bill of materials `atomos build` wrote for an image of the
    /// project: the image's software inventory. Given again for each.
    #[arg(long = "bill", value_name = "BILL")]
    pub bills: Vec<PathBuf>,
}

/// What can be asked of the coverage of a project's surface.
#[derive(Debug, Subcommand)]
pub enum Coverages {
    /// Show each part of a machine's declared surface and what asks it.
    ///
    /// The surface is each service's ports, each by every network that
    /// reaches it, its unit, the paths it reads and the datasets that hold
    /// them. Beside each part, the claims atomos derives that ask it, and
    /// the project's own tests that do: by what each asks -- a port from its
    /// network, a page by its URL's port, a unit's or a path's name -- and,
    /// with `--record`, by what a run saw: the tests in whose time the port
    /// took a connection.
    ///
    /// For each part no test of the project's reaches, a test to copy is
    /// written to standard output: every part atomos knows filled, and the
    /// one only you know left open -- `<page>`, `<file>` -- which `atomos
    /// validate` refuses until it is written. A test that asks exactly what
    /// a derived claim asks is said beside the claim, as information. Reads
    /// the configuration, bound as `atomos validate` binds it, and the
    /// record, and writes nothing.
    Show(CoverageShowArguments),
}

/// The project a command is about, and which of its machines: scope, the
/// project's one definition of `-p/--project` ([`Project`]) and the one
/// definition of `-m/--machine` beside it (CLI-022, CLI-023, CLI-035).
#[derive(Debug, clap::Args)]
pub struct Scope {
    /// The project.
    #[command(flatten)]
    pub project: Project,

    /// A machine, by its name: the command is about it alone. Given again
    /// for each; every machine the command is about where none is.
    #[arg(short, long = "machine", value_name = "NAME")]
    pub machines: Vec<String>,
}

/// What `atomos diff` is told.
#[derive(Debug, clap::Args)]
pub struct DiffArguments {
    /// The project, and which of its machines.
    #[command(flatten)]
    pub scope: Scope,

    /// The project's baseline, which it is compared with: its directory or
    /// its atomos.project.yaml -- an earlier commit's checkout, which `git
    /// worktree add <PATH> <COMMIT>` makes.
    #[arg(long, value_name = "PATH")]
    pub baseline: PathBuf,

    /// Answer with every change as JSON on standard output, in place of
    /// the summaries.
    #[arg(long)]
    pub json: bool,
}

/// What `atomos coverage show` is told.
#[derive(Debug, clap::Args)]
pub struct CoverageShowArguments {
    /// The project, and which of its machines.
    #[command(flatten)]
    pub scope: Scope,

    /// What a run of `atomos test` saw, as its `--report coverage=<file>`
    /// wrote it: the tests in whose time each port took a connection.
    #[arg(long, value_name = "FILE")]
    pub record: Option<PathBuf>,
}

/// What can be asked of a machine's protection matrix.
#[derive(Debug, Subcommand)]
pub enum Protections {
    /// Show each machine's protection matrix, per network and flow class
    ///
    /// For each class of flow through each network a machine runs or
    /// stands on -- a client to another client, one network to another, the
    /// internet reaching in -- each protection layer the class requires and
    /// what it is there: held, with the one claim that proves it on the
    /// running machine; absent by design, with why; another machine's; known
    /// only at run time, or not built yet, with the roadmap row; or a gap a
    /// weakening the configuration writes opens, with the finding that says
    /// it. Reads the configuration, binds it as `atomos validate` does --
    /// the root it trusts, its SSH host certificate, the sockets it names --
    /// so that each claim named is one `validate --expectations` lists, and
    /// writes nothing.
    Show(ProtectionShowArguments),
}

/// What `atomos protection show` is told.
#[derive(Debug, clap::Args)]
pub struct ProtectionShowArguments {
    /// The project.
    #[command(flatten)]
    pub project: Project,

    /// A machine of the project, by its name: that machine alone. Given
    /// again for each; every machine of the project where none is.
    #[arg(short, long = "machine", value_name = "NAME")]
    pub machines: Vec<String>,
}

/// What can be asked of a machine's DNS threat protection.
#[derive(Debug, Subcommand)]
pub enum Refusals {
    /// Say why a machine refuses a name, or would, and give the lines that
    /// let it through.
    ///
    /// A name the machine never refuses -- its domain, what it serves or
    /// reaches -- is said with why; so is one the project's `allowances`
    /// lets through, with its reason and for whom. Otherwise the machine's
    /// resolver is asked the name now, at its address on a network it
    /// serves, with the version of each feed it keeps; a resolver it asks
    /// upstream is asked the name too, and is sent it, for the answer
    /// without the feeds; and Feodo Tracker's list is fetched, to say which
    /// of that answer's addresses it lists. A name a feed lists by name is
    /// answered NXDOMAIN with authority and without recursion; an answer
    /// refused for an address in it is NXDOMAIN with recursion, as a name
    /// that does not exist is, and the upstream answer tells them apart. The
    /// machine's journal line that shows each refusal is always said. Where
    /// the machine refuses the name, or might, the lines that let it through
    /// follow the summary, to go into the project's `allowances`. The
    /// `atomos` command is not on the machine: this is asked where its
    /// configuration is.
    Why {
        /// The name: `files.vendor.example.net`.
        name: String,

        /// The project, its directory, or one of its machines -- by its file,
        /// or in the project's directory by its name; the project in the
        /// working directory where none is named.
        config: Option<PathBuf>,
    },
}

/// What can be done off the machine with what a project wrote: a
/// machine's journal and the project ledger.
#[derive(Debug, Subcommand)]
pub enum Journals {
    /// Say whether the project ledger or a machine's journal was changed
    ///
    /// The project ledger is verified whole: every entry where it stands,
    /// against the admission register beside the project's file, and the
    /// replica against the trust the project's vault keeps of it -- the key
    /// that signs its checkpoints and the highest checkpoint held. The vault
    /// is opened with your administrator key where the project keeps one,
    /// its passphrase typed once or read from the file `--passphrase-file`
    /// names; with no terminal to type it on, or under `--yes`, and no file
    /// named, nothing is waited for: what can be verified without it is,
    /// and said to be not held to the vault's trust. An entry signed
    /// by someone the register here does not know, or naming a register
    /// head it does not hold yet, is set aside and named, and the entries
    /// after it are verified on. A machine's journal, asked only where one
    /// machine is named, nothing can tell yet: journald seals nothing, and
    /// atomos's own sealer is not built (roadmap M4.123), so this says so of
    /// it. Exits with 0 where everything verified holds; with 3 where
    /// something has no verdict -- a journal, a project that never began a
    /// ledger, an entry set aside, or a ledger not held to the vault's trust
    /// (decisions 0075, 0379); and with 4 where the ledger does not hold, a
    /// tile of it gone among that, the highest winning.
    Verify(JournalVerifyArguments),
}

/// What `atomos journal verify` is told.
#[derive(Debug, clap::Args)]
pub struct JournalVerifyArguments {
    /// The project, its directory, or one of its machines, as `atomos
    /// build` takes it; the project in the working directory where none is
    /// named.
    pub config: Option<PathBuf>,
    /// The passphrase of your administrator key, from a file.
    #[command(flatten)]
    pub unlocking: Unlocking,
}

/// A shell that can complete atomos's commands: every one `clap_complete`
/// writes for. Nushell's generator was a crate of its own, dropped (Q-205).
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum ShellName {
    /// GNU Bash.
    Bash,
    /// The Z shell.
    Zsh,
    /// The friendly interactive shell.
    Fish,
    /// Elvish.
    Elvish,
    /// PowerShell.
    Powershell,
}

/// The acts the admission register takes of a project's machines (decision
/// 0379), each signed by the administrator's key.
#[derive(Debug, Subcommand)]
pub enum Devices {
    /// Admit a machine to the register by its public identity
    ///
    /// Its identity is its TPM's endorsement key's public area, or a
    /// foreign device's `WireGuard` key; the act names it by that identity
    /// and gives it the machine's name, its site and what it serves.
    Admit {
        /// The project, the machine and the rehearsal.
        #[command(flatten)]
        act: DeviceArguments,
        /// The file of its public identity: the endorsement key's public
        /// area as the TPM writes it (`tpm2_readpublic -c 0x81010001 -o
        /// <file>`), or, for a foreign device, its `WireGuard` key in base64.
        #[arg(long, value_name = "FILE")]
        identity: PathBuf,
        /// What it is: an atomos device, an atomos virtual machine, or a
        /// device atomos does not build.
        #[arg(long, value_enum, default_value = "device")]
        subject: Admitted,
        /// What it serves: others -- a router, a server -- or a person.
        #[arg(long, value_enum, default_value = "endpoint")]
        role: Serving,
        /// Its site, where the project's file places it at none.
        #[arg(long, value_name = "NAME")]
        site: Option<String>,
        /// The SHA-256 of a key bound to it, in hexadecimal -- its TPM's
        /// usage keys, its `WireGuard` key; given again for each.
        #[arg(long = "key-sha256", value_name = "SHA256")]
        keys: Vec<String>,
    },
    /// Lock a machine, until it is unlocked
    ///
    /// Nothing is pushed to a locked machine. An infrastructure machine's
    /// lock first says what stands at its site, and is confirmed by the
    /// machine's name, typed or given as `--yes=<MACHINE>`.
    Lock {
        /// The project, the machine and the rehearsal.
        #[command(flatten)]
        act: DeviceArguments,
    },
    /// End a machine's lock
    Unlock {
        /// The project, the machine and the rehearsal.
        #[command(flatten)]
        act: DeviceArguments,
    },
    /// Revoke a machine's admission, until it is lifted
    Revoke {
        /// The project, the machine and the rehearsal.
        #[command(flatten)]
        act: DeviceArguments,
    },
    /// End a machine's revocation
    Lift {
        /// The project, the machine and the rehearsal.
        #[command(flatten)]
        act: DeviceArguments,
    },
    /// Log the order to wipe a locked machine
    ///
    /// The order is signed by your key and logged in the admission
    /// register, and `atomos publish` pushes nothing to the machine after
    /// it.
    Wipe {
        /// The project, the machine and the rehearsal.
        #[command(flatten)]
        act: DeviceArguments,
    },
}

/// What every act of `atomos device` is told: the project, the machine it
/// is of, whether it is rehearsed, and where the passphrase of the key that
/// signs it comes from.
#[derive(Debug, clap::Args)]
pub struct DeviceArguments {
    /// The project: its file, or its directory. Defaults to the project in
    /// the working directory.
    #[arg(short, long, value_name = "PATH")]
    pub project: Option<PathBuf>,

    /// Whether the act is rehearsed: made and judged by the register's rule
    /// as your key would sign it, and nothing asked, signed or written.
    #[command(flatten)]
    pub rehearsal: Rehearsal,

    /// The machine, by its name.
    #[arg(value_name = "MACHINE")]
    pub machine: String,

    /// The passphrase of your administrator key, from a file.
    #[command(flatten)]
    pub unlocking: Unlocking,
}

/// What a machine `atomos device admit` admits is.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Admitted {
    /// An atomos device, known by its TPM.
    Device,
    /// An atomos virtual machine, known by its virtual TPM.
    Guest,
    /// A device atomos does not build, known by its `WireGuard` key.
    Foreign,
}

/// What a machine serves.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Serving {
    /// Others: a router, a server. Locked only after what stands at its site
    /// is said, and confirmed by its name.
    Infrastructure,
    /// A person.
    Endpoint,
}

/// The things that can be done to the devices a project's networks let in
/// over `WireGuard`.
#[derive(Debug, Subcommand)]
pub enum Vpns {
    /// Let a device into a network of the project over WireGuard
    ///
    /// Its public key is written into the project's file, its preshared key
    /// kept in the project's vault, and its configuration shown once -- as
    /// a QR code and as text -- and written nowhere. Name the key the
    /// device made with --key, its private key never leaving it; without
    /// one, its pair is made here, in memory, and shown in the
    /// configuration alone. A device let in already, named by its key
    /// again, keeps a preshared key anew. Say what is to be done before
    /// the device joins: a router without a public IPv4 address of its own
    /// -- behind DS-Lite -- is reached by no device from outside (Q-570).
    Add {
        /// The device, by its name.
        #[arg(value_name = "NAME")]
        name: String,
        /// The network the device joins, by its name in the project.
        #[arg(long, value_name = "NETWORK")]
        network: String,
        /// The one address it sends from on the network: for a device not
        /// let in yet.
        #[arg(long, value_name = "ADDRESS")]
        address: Option<String>,
        /// What it sends through the tunnel: the network alone (split,
        /// recommended and written where left out), or everything.
        #[arg(long, value_enum)]
        tunnel: Option<Tunnelling>,
        /// The public key the device made, as `wg pubkey` prints it: its
        /// private key stays on it. Without one, the pair is made here.
        #[arg(long, value_name = "KEY")]
        key: Option<String>,
        /// A file holding the preshared key the device's side made, as `wg
        /// genpsk` prints it, or - for standard input: piped in, or typed
        /// unseen after your passphrase where it is a terminal. Without
        /// one, it is made here.
        #[arg(long, value_name = "FILE")]
        preshared_key: Option<PathBuf>,
        /// The project.
        #[command(flatten)]
        project: Project,
        /// A rehearsal.
        #[command(flatten)]
        rehearsal: Rehearsal,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Take a device out of the project's networks
    ///
    /// Its entry leaves the project's file and its preshared key the
    /// project's vault, in one act. The routers refuse it once they run the
    /// project's next version, which the next `atomos publish` hands out;
    /// until then they let it in.
    Remove {
        /// The device, by its name.
        #[arg(value_name = "NAME")]
        name: String,
        /// The network the device joins, by its name in the project.
        #[arg(long, value_name = "NETWORK")]
        network: String,
        /// The project.
        #[command(flatten)]
        project: Project,
        /// A rehearsal.
        #[command(flatten)]
        rehearsal: Rehearsal,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
}

/// What a device sends through its tunnel (Q-158, Q-197).
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Tunnelling {
    /// The network it joins, and what the machine routes it to.
    Split,
    /// Everything, out through the machine's uplink.
    Full,
}

/// The things that can be done with the project's SSH host keys.
#[derive(Debug, Subcommand)]
pub enum SshHosts {
    /// Record a machine's host key, which the project's authority certifies
    /// at every build of it from then on, in place of one recorded before,
    /// which it revokes: vouched for by its fingerprint, read on the
    /// machine's own console.
    #[command(override_usage = "atomos ssh admit [OPTIONS] [CONFIG] <MACHINE>")]
    Admit {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and the machine.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "MACHINE"], hide = true)]
        words: Vec<String>,
        /// Its public key, `ssh-ed25519 <base64>`, or a file holding it: as
        /// the machine's `/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub`
        /// says it -- the two words after the host on the line
        /// `ssh-keyscan -t ed25519` prints.
        #[arg(long)]
        key: String,
        /// The key's fingerprint, `SHA256:...`, as the machine's console says
        /// it (`ssh-keygen -lf
        /// /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub`): what
        /// vouches for the key.
        #[arg(long)]
        fingerprint: String,
    },
    /// Revoke a machine's recorded host key: every machine built after and
    /// every client `atomos ssh trust` wrote refuses it, certified or not.
    #[command(override_usage = "atomos ssh revoke [CONFIG] <MACHINE>")]
    Revoke {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and the machine.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "MACHINE"], hide = true)]
        words: Vec<String>,
    },
    /// Trust the project's machines from this computer, by their
    /// certificates alone: its `known_hosts` given the project's
    /// `@cert-authority` lines and a `@revoked` line for each key revoked,
    /// and its `config` a file of the project's, included first, that
    /// refuses an uncertified key of the project's names rather than asking
    /// -- each in place of what was written before.
    Trust {
        /// The project -- by its file, its directory or one of its
        /// machines' -- the one in the working directory where none is named.
        config: Option<PathBuf>,
        /// The OpenSSH client's directory to write in: `~/.ssh` unless named.
        #[arg(long)]
        ssh_directory: Option<PathBuf>,
    },
    /// Hand your SSH login key to your SSH agent, never to a file.
    ///
    /// The key your seed makes goes to the agent `SSH_AUTH_SOCK` names: it
    /// asks you before each signature, signs only to log in to the
    /// project's machines by the host keys the project recorded, and
    /// forgets the key after eight hours.
    Add {
        /// The project.
        #[command(flatten)]
        project: Project,
        /// Check everything and say what would be done.
        #[command(flatten)]
        rehearsal: Rehearsal,
        /// The passphrase that opens your seed, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
}

/// The things that can be done to a project's administrators.
#[derive(Debug, Subcommand)]
pub enum Administrators {
    /// List yourself as an administrator: your key, made under a passphrase
    /// where you have none (`ATOMOS_ADMIN_KEY`, or `~/.ssh/id_atomos`), and
    /// your entry in the project -- admitted by yourself where it has no
    /// administrator yet, and asking to be otherwise.
    #[command(override_usage = "atomos admin init [OPTIONS] [CONFIG] <NAME>")]
    Init {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and your name in it.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "NAME"], hide = true)]
        words: Vec<String>,
        /// Your mail address, as the list names you with it: required.
        #[arg(long)]
        mail: Option<String>,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Add one who asked with `atomos admin init`, or whose public key is
    /// given, to the rights of atomos's catalogue each `--right` names: your
    /// key -- an owner's, which holds `full` -- signs their entry and its
    /// rights, and the vault is encrypted to theirs as well where they are
    /// granted `full`.
    #[command(
        override_usage = "atomos admin add [OPTIONS] [CONFIG] <NAME>",
        mut_arg("passphrase_file", |arg| arg.conflicts_with("recovery"))
    )]
    Add {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and their name.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "NAME"], hide = true)]
        words: Vec<String>,
        /// What they are appointed to.
        #[command(flatten)]
        appointing: AppointingArguments,
        /// Their public key, `ssh-ed25519 <base64>`, where they are not listed
        /// yet.
        #[arg(long)]
        key: Option<String>,
        /// The fingerprint of their key -- the one the file lists for them,
        /// or the one `--key` gives -- `SHA256:…`, as they read it to you:
        /// what a run nobody watches, or one under `--yes`, vouches for the
        /// key with.
        #[arg(long)]
        fingerprint: Vec<String>,
        /// Admitted with the project's recovery key, where no administrator
        /// is left to admit them.
        #[command(flatten)]
        recovering: Recovering,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Confirm a use of the project's recovery key.
    ///
    /// The oldest use that admitted the administrator named and waits for
    /// it: your signature over the use and `--because`, which ends what
    /// `validate`, `build` and `test` say of it. Not your own.
    Confirm {
        /// The administrator the recovery key admitted.
        #[arg(value_name = "NAME")]
        name: String,
        /// The project.
        #[command(flatten)]
        project: Project,
        /// Why the use was right, on one line.
        #[arg(long, required = true)]
        because: String,
        /// Check everything and say what would be done.
        #[command(flatten)]
        rehearsal: Rehearsal,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Appoint an administrator anew, signed by your key, an owner's.
    ///
    /// The rights each `--right` names in place of theirs, and whether they
    /// are external where `--external` says. The vault follows `full`:
    /// encrypted to their key as well where they gain it, and anew without
    /// it where they lose it.
    Set {
        /// The administrator, by their name in the project.
        #[arg(value_name = "NAME")]
        name: String,
        /// The project.
        #[command(flatten)]
        project: Project,
        /// A right they hold, as `atomos admin add` names it. Once for each
        /// right, once at least; the rights not named they hold no more.
        #[arg(long, value_name = "RIGHT")]
        right: Vec<String>,
        /// Whether they are external, as before where it is not given.
        #[command(flatten)]
        standing: Standing,
        /// Check everything and say what would be done.
        #[command(flatten)]
        rehearsal: Rehearsal,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Remove an administrator -- an owner removing another, or anyone
    /// themselves: where they held the vault, it is encrypted anew to those
    /// who stay, and every secret they could read said, to be changed.
    #[command(
        override_usage = "atomos admin remove [CONFIG] <NAME>",
        mut_arg("recovery_key_output", |arg| arg.requires("rotate_recovery")),
        mut_arg("blank_sheet_output", |arg| arg.requires("rotate_recovery")),
        mut_arg("recovery_key_file", |arg| arg.requires("rotate_recovery"))
    )]
    Remove {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and their name.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "NAME"], hide = true)]
        words: Vec<String>,
        /// Replace the recovery key as they leave: required where they
        /// vouched for it, for they may hold its paper.
        #[arg(long)]
        rotate_recovery: bool,
        /// Where the new recovery key's words and its emergency sheet go,
        /// and whence they are typed back: with `--rotate-recovery` only.
        #[command(flatten)]
        writing: RecoveryWriting,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Show every administrator the project lists, and when each key
    /// expires. No passphrase: the list is in the clear.
    List {
        /// The project -- by its file, its directory or one of its
        /// machines' -- the one in the working directory where none is named.
        config: Option<PathBuf>,
    },
}

/// The things that can be done to a project's vault.
#[derive(Debug, Subcommand)]
pub enum Secrets {
    /// Make a vault that does not exist yet.
    Init {
        /// The project whose secrets these are -- by its file, its directory or
        /// one of its machines' -- the one in the working directory where none
        /// is named.
        config: Option<PathBuf>,
        /// The fingerprint of each administrator the vault is encrypted to,
        /// `SHA256:…`: what a run nobody watches, or one under `--yes`,
        /// vouches for the list with.
        #[arg(long)]
        fingerprint: Vec<String>,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Put a secret in, or replace the one that is there: typed on the
    /// terminal, read from a file or standard input, or drawn from the
    /// machine's randomness.
    ///
    /// Typed where standard input is a terminal, `--yes` is not given and
    /// nothing else is. A secret nobody chose, `--generate`, is letters and
    /// digits, never shown: what needs it takes it from the vault.
    ///
    /// The project may be left out where the working directory is one's: a
    /// configuration is always a machine of a project (Q-271).
    #[command(override_usage = "atomos vault set [OPTIONS] [CONFIG] <ENTRY>")]
    Set {
        /// The project whose secrets these are, or one of its machines' --
        /// left out where the working directory is a project's -- and the entry's
        /// name, as `vault:<entry>` writes it.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "ENTRY"], hide = true)]
        words: Vec<String>,
        /// A file whose content is the secret, as it is: a key, a
        /// certificate, a token somebody handed over in one. `-` is
        /// standard input, read to its end -- never a terminal, which would
        /// show the secret as it is typed.
        #[arg(long, value_name = "PATH", conflicts_with = "generate")]
        file: Option<PathBuf>,
        /// Draw the secret from the machine's randomness: letters and
        /// digits, `--length` of them. Never shown.
        #[arg(long)]
        generate: bool,
        /// How many characters a secret drawn is, 16 to 4096.
        #[arg(long, default_value_t = 32, requires = "generate")]
        length: usize,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Give an entry another name. What references the old one has to say
    /// the new one, which the command says where it finds one.
    ///
    /// The project may be left out where the working directory is one's: a
    /// configuration is always a machine of a project (Q-271).
    #[command(override_usage = "atomos vault rename [OPTIONS] [CONFIG] <FROM> <TO>")]
    Rename {
        /// The project whose secrets these are, or one of its machines' --
        /// left out where the working directory is a project's -- the entry's name now
        /// and the name it is to have.
        #[arg(num_args = 2..=3, required = true, value_names = ["CONFIG", "FROM", "TO"], hide = true)]
        words: Vec<String>,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Open the vault and every entry in it, and say whether each opens.
    ///
    /// Every compartment too: a machine's keeps its passphrase and its vault
    /// together, and the vault opens with the passphrase.
    Verify {
        /// The project whose secrets these are -- by its file, its directory or
        /// one of its machines' -- the one in the working directory where none
        /// is named.
        config: Option<PathBuf>,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Print one secret on this terminal -- with `--reveal`, which says that
    /// is what is wanted: a terminal's scrollback keeps it.
    ///
    /// The project may be left out where the working directory is one's: a
    /// configuration is always a machine of a project (Q-271).
    #[command(override_usage = "atomos vault show [OPTIONS] [CONFIG] <ENTRY>")]
    Show {
        /// The project whose secrets these are, or one of its machines' --
        /// left out where the working directory is a project's -- and the entry's
        /// name, as `vault:<entry>` writes it, or an entry of a compartment
        /// after the compartment's name: `machines/<machine>/passphrase`.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "ENTRY"], hide = true)]
        words: Vec<String>,
        /// Print it.
        #[arg(long)]
        reveal: bool,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Destroy an entry and the secret it holds, or a machine's compartment.
    ///
    /// `machines/<machine>` destroys the machine's own vault and its
    /// passphrase, and its witness beside the project: the next build makes
    /// them anew, for the machine to be installed anew, whose pools and
    /// backups made before open with the old vault alone. Confirmed by typing
    /// the machine's name, or with `--yes=<machine>`.
    ///
    /// The project may be left out where the working directory is one's: a
    /// configuration is always a machine of a project (Q-271).
    #[command(override_usage = "atomos vault delete [OPTIONS] [CONFIG] <ENTRY>")]
    Delete {
        /// The project whose secrets these are, or one of its machines' --
        /// left out where the working directory is a project's -- and the entry's
        /// name, as `vault:<entry>` writes it, or a compartment's,
        /// `machines/<machine>`.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "ENTRY"], hide = true)]
        words: Vec<String>,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Put back the vault this computer wrote last, where it is older.
    ///
    /// Every command that writes the project's vault keeps the vault as it
    /// wrote it, sealed as it is, beside the machines' witnesses in the
    /// project's keys directory -- the last three, `<vault>.1` the newest.
    /// Where the project's vault is one written before the newest, or is
    /// not there, the newest takes its place whole. Where it lacks an entry
    /// or a compartment the newest holds, and holds what that one lacks --
    /// written apart on another computer -- what it lacks is put into it,
    /// and what it holds is kept. Where it is sealed to a key a command on
    /// this computer took out of it -- an administrator removed, the
    /// recovery key replaced -- the newest takes its place whole, and where
    /// none is kept nothing is put back. A copy that is not this project's
    /// vault, as its file says it now, is refused and put back nowhere.
    ///
    /// The copies are no backup: they lie in the project's folder.
    Restore {
        /// The project.
        #[command(flatten)]
        project: Project,
        /// Say what would come back, by the names in the clear, and change
        /// nothing.
        #[command(flatten)]
        rehearsal: Rehearsal,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Keep the vault as it is as the one this computer wrote last.
    ///
    /// Where the project's vault was put back, or what it lacks deleted, on
    /// purpose -- or it was taken away to start anew -- it is kept as it
    /// is, or that there is none, as the vault this computer wrote last,
    /// and the one written last before is kept as an older copy: the other
    /// way a vault `atomos vault restore` would put back is settled. Where
    /// it is sealed to a key a command on this computer took out of it,
    /// admitted again on another computer on purpose, that key is given the
    /// vault back, and named. Opens nothing and asks nothing: no vault is
    /// written, and no copy is sealed to a key it was not sealed to.
    Accept {
        /// The project.
        #[command(flatten)]
        project: Project,
        /// Say what would be kept and let go, and change nothing.
        #[command(flatten)]
        rehearsal: Rehearsal,
    },
    /// Show what is in a vault. No passphrase: the names are in the clear.
    ///
    /// Each entry's name and each compartment's, `machines/<machine>`,
    /// without what it holds.
    List {
        /// The project whose secrets these are -- by its file, its directory or
        /// one of its machines' -- the one in the working directory where none
        /// is named.
        config: Option<PathBuf>,
    },
}

/// What the signer beside a build is told: where the keys it opens are,
/// or that it makes a test run's own.
#[derive(Debug, clap::Args)]
pub struct SignerArguments {
    /// The project's keys directory, where its Secure Boot db key is.
    #[arg(long)]
    pub project_keys: Option<PathBuf>,
    /// Where the machine's own keys are kept: its PCR policy key.
    #[arg(long)]
    pub machine_keys: Option<PathBuf>,
    /// Keys of a test run's own, made for it and held in memory alone.
    #[arg(long)]
    pub test_run: bool,
    /// What makes the project's db key, said where there is none.
    pub made_by: Option<String>,
}

/// The passphrase of your administrator key, read from a file rather than
/// typed (CLI-030): one definition for every command that opens the key
/// (CLI-035).
#[derive(Debug, Clone, Default, clap::Args)]
pub struct Unlocking {
    /// Read the passphrase of your administrator key from this file, or
    /// from standard input where it is `-`, rather than ask for it on the
    /// terminal: its one line, a line's end after it not part of it.
    #[arg(long, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
}

/// The project's recovery key's words, read from a file rather than typed
/// (CLI-025, CLI-030): one definition for every command that reads them --
/// to act with the key, or typed back as a new key is made (CLI-035).
#[derive(Debug, Clone, Default, clap::Args)]
pub struct RecoveryKeyReading {
    /// Read the recovery key's words from this file, or from standard
    /// input where it is `-`, rather than ask for them on the terminal: as
    /// the paper holds them.
    #[arg(long, value_name = "PATH")]
    pub recovery_key_file: Option<PathBuf>,
}

/// What `atomos init` is told.
#[derive(Debug, clap::Args)]
pub struct InitArguments {
    /// Where: the working directory where none is named.
    pub directory: Option<PathBuf>,
    /// Your name as the project's first administrator: letters, digits and
    /// hyphens. The login's name where none is given.
    #[arg(long)]
    pub administrator: Option<String>,
    /// Your mail address as the project's first administrator, where you are
    /// told what needs you.
    #[arg(long)]
    pub mail: Option<String>,
    /// Where the project's recovery key's words go, and its emergency
    /// sheet.
    #[command(flatten)]
    pub writing: RecoveryWriting,
    /// The passphrase of your administrator key, from a file.
    #[command(flatten)]
    pub unlocking: Unlocking,
    /// How many people work from the project's site: a fact only you know,
    /// which the project's file states (decision 0084). Where it is not
    /// given, the site is written without it, and `atomos validate` asks
    /// for the line.
    #[arg(long, value_name = "COUNT")]
    pub people: Option<u32>,
    /// The organisation the project is of, as it names itself: a fact only
    /// you know, which the document of every release says first (Q-504).
    /// Where it is not given, the project's file holds its line as a
    /// comment, and `atomos validate` asks for it.
    #[arg(long, value_name = "NAME")]
    pub organisation: Option<String>,
    /// The project's title, what it is for a reader: a fact only you know,
    /// which the document of every release says first (Q-504). Where it is
    /// not given, the project's file holds its line as a comment, and
    /// `atomos validate` asks for it.
    #[arg(long, value_name = "TITLE")]
    pub title: Option<String>,
}

/// What `atomos admin add` appoints the one it admits to (decision 0096).
#[derive(Debug, clap::Args)]
pub struct AppointingArguments {
    /// A right they hold: `full`, `rollout`, `enrol`, `diagnostics` or
    /// `lock`, on every machine -- or, but `full`, on machines or sites
    /// named after a colon: `lock:sites=berlin,hamburg`,
    /// `rollout:machines=gw`. Once for each right, once at least.
    #[arg(long, value_name = "RIGHT")]
    pub right: Vec<String>,
    /// Their mail address, where their public key is given with `--key`.
    #[arg(long, requires = "key")]
    pub mail: Option<String>,
    /// Whether they are external, of the staff where it is not given.
    #[command(flatten)]
    pub standing: Standing,
}

/// Whether an administrator is of the organisation's staff (decision 0096):
/// one definition for `admin add` and `admin set` (CLI-035), a flag taking
/// `true` or `false`, since "as it was" is a third state (CLI-027).
#[derive(Debug, clap::Args)]
pub struct Standing {
    /// Whether they are none of the organisation's staff -- a contractor, a
    /// service provider, which the project acknowledges -- `true` or
    /// `false`: of the staff for one admitted without it, and as they were
    /// for one appointed anew.
    #[arg(long, value_name = "TRUE_OR_FALSE")]
    pub external: Option<bool>,
}

/// An act done with the project's recovery key in place of an
/// administrator's (Q-384): one definition for `admin add` and `approve`
/// (CLI-035). Its words are read by the one definition of every command
/// that reads them, [`RecoveryKeyReading`], given here with `--recovery`
/// alone: a usage error without it (CLI-012).
#[derive(Debug, clap::Args)]
#[command(mut_arg("recovery_key_file", |arg| arg.requires("recovery")))]
pub struct Recovering {
    /// Act with the project's recovery key rather than an administrator's
    /// key: its words typed in as the paper shows them, or read from
    /// `--recovery-key-file`. Its use is recorded, and said until another
    /// administrator confirms it.
    #[arg(long)]
    pub recovery: bool,

    /// The recovery key's words, from a file: with `--recovery`.
    #[command(flatten)]
    pub recovery_key: RecoveryKeyReading,
}

/// The project a command acts on, by `-p/--project` (CLI-022): one
/// definition for every command that takes it (CLI-035).
#[derive(Debug, clap::Args)]
pub struct Project {
    /// The project: its file, or its directory. Defaults to the project in
    /// the working directory.
    #[arg(short, long, value_name = "PATH")]
    pub project: Option<PathBuf>,
}

/// A rehearsal, `-n/--dry-run` (CLI-060): one definition for every command
/// that takes it (CLI-035).
#[derive(Debug, Clone, Copy, clap::Args)]
pub struct Rehearsal {
    /// Check everything and change nothing: what would be done is said,
    /// nothing is written, and nothing is asked.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// The things that can be done to the key material of a project and of its
/// administrators (CLI-003's `key`; roadmap M3.43): each verb takes the
/// kinds it applies to, and no other, so that `--help` lists them and a
/// kind it has no act for is refused as usage (CLI-027).
#[derive(Debug, Subcommand)]
pub enum Keys {
    /// Make a key where there is none.
    ///
    /// The project's recovery key: its words shown once, written down on
    /// paper and typed back from it, then vouched for by you, and the vault
    /// encrypted to it as well. A machine's two PCR policy keys, each that
    /// is not there: for a machine never installed, or one whose sealed
    /// secrets are to be opened by its recovery path once and sealed again.
    /// The project's Secure Boot db key and its certificate, which the
    /// images of all its machines are signed with: for a project that has
    /// none, in its keys directory `atomos.project.keys/`, as `atomos init`
    /// makes them. Never over one that is there.
    Create {
        /// The key, by its kind.
        #[arg(value_name = "KEY")]
        key: Created,
        /// The project.
        #[command(flatten)]
        project: Project,
        /// The machine whose key it is, by its name: for `pcr-policy`.
        #[arg(short, long = "machine", value_name = "NAME")]
        machine: Option<String>,
        /// The machine's keys directory, where it is not the project's
        /// `atomos.project.keys/<machine>/`: for `pcr-policy`.
        #[arg(long)]
        keys: Option<PathBuf>,
        /// The recovery key's words and where they go.
        #[command(flatten)]
        writing: RecoveryWriting,
        /// Check everything and say what would be done.
        #[command(flatten)]
        rehearsal: Rehearsal,
        /// The passphrase of your administrator key, from a file: for
        /// `recovery`.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Replace a key by a new one, the old recorded as replaced.
    ///
    /// The project's recovery key: the vault encrypted anew, and the old key
    /// kept as replaced, linked to the new by your signature. Your
    /// administrator key, before it expires or within a month after:
    /// a new key under your passphrase, signed by the old one, the vault
    /// encrypted to it in place of the old. What the project derives: made
    /// anew in place of the one the vault holds, its public part beside the
    /// project's keys with it, and the machines to be built again said.
    Rotate {
        /// The key, by its kind.
        #[arg(value_name = "KEY")]
        key: Rotated,
        /// The project.
        #[command(flatten)]
        project: Project,
        /// Which key of its kind, where the project has more than one: the
        /// network or the link of a `WireGuard` key, the router pair of a
        /// pair's authority, the machine of a receiver's key, or a key's
        /// entry in the vault.
        #[arg(long, value_name = "NAME")]
        of: Option<String>,
        /// For the SSH host authority: trust the one it replaces no longer,
        /// from the next build and `atomos ssh trust` on -- where its key
        /// left with somebody -- rather than through a transition until
        /// `atomos key retire ssh-host-authority`.
        #[arg(long)]
        at_once: bool,
        /// The recovery key's words and where they go.
        #[command(flatten)]
        writing: RecoveryWriting,
        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
    /// Take away a replaced key once nothing needs it.
    ///
    /// Your administrator key before its last renewal, kept for the other
    /// projects you administer: once each of them is renewed. The SSH host
    /// authority the last rotation replaced: trusted no longer, by the next
    /// build of each machine and by `atomos ssh trust`, once no machine
    /// carries a certificate of it.
    Retire {
        /// The key, by its kind.
        #[arg(value_name = "KEY")]
        key: Retired,
        /// The project.
        #[command(flatten)]
        project: Project,
        /// The passphrase of your administrator key, from a file: for
        /// `administrator`.
        #[command(flatten)]
        unlocking: Unlocking,
    },
}

/// Where a new recovery key's words go, its emergency sheet, and whence
/// its words are typed back: one definition for every command that makes
/// one (CLI-025, CLI-035) -- `init`, `key create recovery`, `key rotate
/// recovery` and `admin remove --rotate-recovery`.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct RecoveryWriting {
    /// Write the new recovery key's words to this file, which must not be
    /// there, rather than show them on the terminal: they are kept nowhere
    /// else. Required where standard output is no terminal, and under
    /// `--yes`.
    #[arg(long, value_name = "PATH")]
    pub recovery_key_output: Option<PathBuf>,
    /// Write the recovery key's emergency sheet to this file, which must not
    /// be there, before its words are shown: a PDF for any printer of the
    /// project, the key's 27 numbered boxes, empty, and where the paper is
    /// kept, the cold-start card after it -- the words then written in by
    /// hand, never printed.
    #[arg(long, value_name = "FILE")]
    pub blank_sheet_output: Option<PathBuf>,
    /// The new key's words typed back from the paper, from a file.
    #[command(flatten)]
    pub typed_back: RecoveryKeyReading,
}

/// A key `atomos key create` makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Created {
    /// The project's recovery key.
    Recovery,
    /// A machine's two PCR policy keys, named with `--machine`.
    PcrPolicy,
    /// The project's Secure Boot db key and its certificate.
    SecureBootDb,
}

/// A key `atomos key rotate` replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Rotated {
    /// The project's recovery key.
    Recovery,
    /// Your own administrator key.
    Administrator,
    /// The project's CA root, and the certificates issued under it: each
    /// machine's issuing intermediate among them.
    CaRoot,
    /// A `WireGuard` key: an access's server key, or a link's ends.
    Wireguard,
    /// A router pair's authority for its DHCP failover.
    PairAuthority,
    /// The key a machine's receiver of pushed versions answers with.
    Receiver,
    /// An SSH key of the backup's: an endpoint's host key, or a key that
    /// logs in at one.
    Backup,
    /// The project's SSH host authority.
    SshHostAuthority,
    /// An entry a workload's `generated` names: its rotation by
    /// overlapping generations moved one phase.
    WorkloadSecret,
}

/// A key `atomos key retire` takes away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Retired {
    /// Your administrator key before its last renewal.
    Administrator,
    /// The SSH host authority the last rotation replaced.
    SshHostAuthority,
}

/// What `atomos publish` is told.
#[derive(Debug, clap::Args)]
pub struct PublishArguments {
    /// The machine, as `atomos build` takes it.
    pub config: Option<PathBuf>,

    /// Where the machine is reached: its name or its address, on a network
    /// its receiver answers on.
    #[arg(long)]
    pub at: String,

    /// The port the machine's receiver is reached on there: its own, or
    /// one a forwarding between answers on.
    #[arg(long, default_value_t = atomos_config::schema::update::RECEIVE_PORT)]
    pub port: u16,

    /// A finished build to publish, rather than building one: the UKI
    /// `atomos build --settings` wrote, with the system and the record it
    /// wrote beside it.
    #[arg(long)]
    pub image: Option<PathBuf>,

    /// The settings of the machine, as it was installed with: its name,
    /// its wiring and its disks, its `hostname` the machine's. Needed to
    /// build here, and refused with `--image`, which was built already.
    #[arg(
        long,
        value_name = "FILE",
        required_unless_present = "image",
        conflicts_with = "image"
    )]
    pub settings: Option<PathBuf>,

    /// Where atomos's own programs for the image are (`--programs`).
    #[command(flatten)]
    pub programs: Programs,

    /// Where results are kept between builds. Defaults to the user cache.
    #[arg(long)]
    pub cache: Option<PathBuf>,

    /// The machine's keys directory, where it is not the project's
    /// `atomos.project.keys/<machine>/`: the versions published. The db
    /// certificate a version is held to is the project's, in
    /// `atomos.project.keys/`.
    #[arg(long)]
    pub keys: Option<PathBuf>,

    /// Hold the manifest back, as `manifest.planned` in the versions kept,
    /// until `atomos approve` approves it: bulk work, approved before any
    /// machine counts it (decision 0097). A publication that wants four eyes
    /// or the recovery key -- every one where several administrators are
    /// trusted -- is held back without it.
    #[arg(long)]
    pub planned: bool,

    /// Restart a server of a site's cluster into the version even where the
    /// other voters of the cluster's etcd do not keep the quorum without it:
    /// while it starts, the cluster may lose its quorum -- no change to any
    /// object of Kubernetes, no new workload placed, every lease and leader
    /// election stopped -- and a second server away at once loses it for
    /// certain, until enough are back. Without it the machine waits for its
    /// turn, then holds the restart and says why (roadmap M5.244).
    #[arg(long)]
    pub risk_quorum: bool,

    /// The passphrase of your administrator key, from a file.
    #[command(flatten)]
    pub unlocking: Unlocking,

    /// Replace the publication the machine took last, named by the SHA-256
    /// a refusal gave, where the project's record does not hold it: one
    /// published from a clone whose record was never shared, or a record
    /// lost. Compare what was published with the project first; whose
    /// publication is replaced, and when it was made, is said. Refused
    /// where the machine took another since (decision 0097).
    #[arg(long, value_name = "SHA256")]
    pub following: Option<String>,
}

/// What `atomos brake` can be asked.
#[derive(Debug, Subcommand)]
pub enum Brakes {
    /// Every machine's count, as the project's record of what was
    /// published from here forecasts it: what is blocked and what alerts
    /// first, then each class's counts against its limits.
    ///
    /// The record is kept beside the project's file, in
    /// `atomos.project.brake/`, a ledger a machine, by `atomos publish` and
    /// `atomos approve`. It is advice: each machine counts on its own, by
    /// its own clocks, and its journal and metrics say what it decided.
    /// What each machine's versions kept hold back, and the approvals
    /// beside them, are shown too.
    Show {
        /// The project, its directory, or one of its machines; the project
        /// in the working directory where none is named.
        config: Option<PathBuf>,
    },
}

/// What `atomos ledger` can be asked.
#[derive(Debug, Subcommand)]
pub enum Ledgers {
    /// List every act of the project ledger, in order
    ///
    /// Each by its position, the day it was signed on, its kind and its
    /// digest, the admission register's head it was judged against, then
    /// its actor, who alone signed it.
    ///
    /// The ledger is the project's replica, `atomos.project.store/` beside
    /// its file. It shows and does not judge the replica's trust: it opens
    /// no vault and never asks for a passphrase, so what it reads is not
    /// held to the trust the project's vault keeps of it -- whose its head
    /// is, and that it was not put back -- and it says so; `atomos journal
    /// verify` holds it. What it can check without the key it checks before
    /// anything is said: the log, every entry where it stands, and the
    /// admission register. An entry signed by someone the register here
    /// does not know, or naming a register head it does not hold yet, is
    /// set aside and named, and the entries after it are listed on. Exits
    /// with 0 where every entry was judged; with 3 where an entry is set
    /// aside, or where it cannot tell a ledger never begun from a name taken
    /// out of the vault, which `atomos journal verify` tells.
    List {
        /// The project: its file, or its directory. Defaults to the project in
        /// the working directory.
        #[arg(short = 'p', long = "project", value_name = "PATH")]
        project: Option<PathBuf>,
    },
}

/// What `atomos approve` is told: the passphrase of an administrator's key
/// or the recovery key, whichever signs, never both.
#[derive(Debug, clap::Args)]
#[command(mut_arg("passphrase_file", |arg| arg.conflicts_with("recovery")))]
pub struct ApproveArguments {
    /// A statement to approve: the SHA-256 of a manifest, as a machine that
    /// blocked it says it. Given again for each.
    #[arg(value_name = "STATEMENT")]
    pub statements: Vec<String>,

    /// The project, its directory, or one of its machines; the project in
    /// the working directory where none is named.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// The machine's keys directory, where it is not the project's
    /// `atomos.project.keys/<machine>/`, as `atomos publish --keys` names
    /// it: where its versions are kept. For one machine alone, named with
    /// --machine.
    #[arg(long, requires = "machines")]
    pub keys: Option<PathBuf>,

    /// A machine whose publication is approved, by its name: the one held
    /// back where there is one, the one published otherwise. Given again
    /// for each.
    #[arg(long = "machine", value_name = "NAME")]
    pub machines: Vec<String>,

    /// The manifest a machine runs, where it is not the one published
    /// before: the acts are counted against it, as that machine counts
    /// them. For one machine alone.
    #[arg(long, value_name = "MANIFEST")]
    pub against: Option<PathBuf>,

    /// Why, in a sentence: what every administrator reads with it. The
    /// first administrator gives it; a second signs the one given.
    #[arg(long)]
    pub because: Option<String>,

    /// Signed with the project's recovery key: the one signature that
    /// releases on its own, and that admits a second administrator.
    #[command(flatten)]
    pub recovering: Recovering,

    /// The passphrase of your administrator key, from a file.
    #[command(flatten)]
    pub unlocking: Unlocking,
}

/// What `atomos doctor` is told.
#[derive(Debug, clap::Args)]
pub struct DoctorArguments {
    /// A finished build, as `atomos install --image` takes it: the record
    /// beside it says what its image needs, and the machine is held to it
    /// as a target alone. Without one, as a target, what every image needs
    /// at the least.
    #[arg(long, conflicts_with = "role")]
    pub image: Option<PathBuf>,

    /// Answer as JSON on standard output, in place of the tables: each
    /// role's rows by their ids, and as a target what the machine has,
    /// what the image needs and every shortfall.
    #[arg(long)]
    pub json: bool,

    /// Hold the machine to what one role needs alone: building images,
    /// testing them, or being a target an image is installed on. Every
    /// role where neither this nor `--image` is named.
    #[arg(long = "for", value_enum)]
    pub role: Option<DoctorRole>,

    /// Where results are kept between builds, whose file system the build
    /// role judges. Defaults to the user cache.
    #[arg(long)]
    pub cache: Option<PathBuf>,
}

/// A role `atomos doctor` holds a machine to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DoctorRole {
    /// A machine atomos builds images on: the build sandbox, its ids, room,
    /// memory, the clock, the trust store, the archive, the processor.
    Build,
    /// A machine `atomos test` starts machines on, with KVM, QEMU, its
    /// firmware and swtpm.
    Test,
    /// A machine an image is installed on: its hardware against the
    /// image's requirements, and Secure Boot.
    Target,
}

/// What `atomos restore` is told.
#[derive(Debug, clap::Args)]
pub struct RestoreArguments {
    /// The machine, as `atomos build` takes it.
    pub config: Option<PathBuf>,

    /// A pool to restore; every pool of the machine a restore puts
    /// something back of -- one with a dataset of its own key -- where none
    /// is named.
    #[arg(long)]
    pub pool: Vec<String>,

    /// The moment to restore, `YYYYMMDDTHHMMSSZ` in UTC, as the hub's
    /// snapshots name it; where none is named, the machine's own newest
    /// at which the hub holds every dataset of the pool, by the order the
    /// machine took them in.
    #[arg(long)]
    pub at: Option<String>,

    /// Confirm the restore ordered last: what it replaced is destroyed as
    /// the machine starts with the next image.
    #[arg(long)]
    pub confirm: bool,

    /// The machine's keys directory, where it is not the project's
    /// `atomos.project.keys/<machine>/`.
    #[arg(long)]
    pub keys: Option<PathBuf>,
}

/// What `atomos test` is told.
#[derive(Debug, clap::Args)]
pub struct TestArguments {
    /// The image, or a configuration: told apart by what the file is,
    /// never by its name. The one `*.atomos.yaml` in the working directory
    /// where none is named.
    pub file: Option<PathBuf>,

    /// The image's memory, a size, `4GiB`, in whole mebibytes; its help,
    /// with the default it takes without it, is `memory_help`'s.
    #[arg(long, help = memory_help(), value_parser = a_memory_size)]
    pub memory: Option<NonZeroU64>,

    /// For a project: at most this many of its machines tested at once.
    /// Defaults to as many as fit, each test with every machine it boots,
    /// in the memory free and the processors idle when the tests start --
    /// one at a time where how busy the processors are cannot be read.
    /// Lowers the number, never raises it.
    #[arg(long, value_name = "COUNT")]
    pub parallel: Option<NonZeroUsize>,

    /// Where the prober is built and kept, with every other build's
    /// results. Defaults to the user cache.
    #[arg(long)]
    pub cache: Option<PathBuf>,

    /// The build host's cap: how much the whole cache may keep, a
    /// size, `80GiB`. Defaults to `ATOMOS_CACHE_SIZE`, and without it to
    /// no cap (Q-213). A project's `cache.size` bounds what its own
    /// builds alone use, beside it.
    #[arg(long, value_parser = a_cache_size)]
    pub cache_size: Option<u64>,

    /// Where atomos's own programs for the image are (`--programs`).
    #[command(flatten)]
    pub programs: Programs,

    /// A report of the test for a CI or an agent to read, written whether
    /// every claim held or not, all from one record of the run:
    /// `ctrf=<file>` (CTRF 0.4's JSON), `junit=<file>` (JUnit's XML),
    /// `tap=<file>` (TAP 14), `events=<file>` (CTRF Stream's JSON lines,
    /// each event as it happens) or `coverage=<file>` (what the run saw of
    /// the machine's surface -- each port of its that took a connection
    /// while a test of the project's was asked -- and, with `--coverage`,
    /// how much of each service's code ran, for `atomos coverage show
    /// --record`); `sarif=<file>` (the findings of what the test built,
    /// SARIF 2.1.0, each at the line that raised it); and with
    /// `--coverage`, `lcov=<file>` (the code that ran, an LCOV tracefile)
    /// and `cobertura=<file>` (the same as Cobertura's XML, which forges
    /// read). Given again for each.
    #[arg(long, value_name = "FORMAT=FILE")]
    pub report: Vec<Report>,

    /// A coverage run: the machine's own services measured as they answer
    /// the tests -- each service's runtime told where to write what of its
    /// code ran, each stopped once every claim was asked, and how much of
    /// the project's own files ran said for each, or why no coverage was
    /// recorded. Only for a machine the test builds from its configuration;
    /// Node.js is measured, other runtimes not yet. It changes no verdict.
    #[arg(long)]
    pub coverage: bool,

    /// Leave out what the test does to the machine once every claim held
    /// (Q-187) -- `breaking`, the image booted again to break each claim and
    /// ask it, mend it and ask it again (Q-239); `disturbing`, all of it, or
    /// one of `time`, `delay`, `loss`, `cables`, `provider`, `air`, `uplink`,
    /// `dhcp`, `dns`, `disk`, `member`, `alone`, `reset` and `reboot` -- or
    /// claims, which neither machine asks: one by its id (`tests:nightly-check`), or every claim
    /// whose id begins so where it ends in `:` or `/` (`time:nts_audited/`).
    /// Given again for each.
    #[arg(long = "leave-out", value_name = "WHAT")]
    pub leave_out: Vec<LeftOut>,

    /// Claims the breaking run answers and does not break -- one by its id,
    /// or every claim whose id begins so where it ends in `:` or `/`
    /// (`firewall:answers/`) -- for a run that leaves to another the proof
    /// that they can fail. Given again for each; refused with `--leave-out
    /// breaking`.
    #[arg(long = "unbroken", value_name = "CLAIMS")]
    pub unbroken: Vec<Unbroken>,

    /// For an image whose vault opens at boot: the vault it was built
    /// with, which the test opens a copy of under a passphrase of its own.
    /// The project's vault, `atomos.project.vault`: the machine's vault
    /// and its passphrase as the project's vault keeps them, opened with
    /// your administrator key -- the machine is the one whose keys
    /// directory `--keys` names. Or a machine's vault in a file of its
    /// own, as `atomos vault show <project> machines/<machine>/vault
    /// --reveal` prints it, whose passphrase is asked for, or read from
    /// `--vault-passphrase-file`. Refused for a configuration, whose build
    /// makes the machine's own vault from the project's.
    #[arg(long)]
    pub vault: Option<PathBuf>,

    /// Read the passphrase of the vault `--vault` names from this file, or
    /// from standard input where it is `-`, rather than ask for it: its one
    /// line, a line's end after it not part of it.
    #[arg(long, value_name = "PATH", requires = "vault")]
    pub vault_passphrase_file: Option<PathBuf>,

    /// The keys directory: for a machine of a project, where its
    /// cryptographic material is kept, as for `atomos build`,
    /// `atomos.project.keys/<machine>/` by default; for an image, the one it
    /// was built with, whose parent, the project's keys directory, holds the
    /// db certificate the test enrols, `secure-boot-db.crt`. Its
    /// `ca-root.crt` is what the sites of the internal CA's are asked by.
    #[arg(long)]
    pub keys: Option<PathBuf>,

    /// For a configuration: each machine tested alone at the version it
    /// runs in the field, as `atomos publish` from here last read it -- the
    /// finished build its store of versions keeps, under the machine's
    /// keys -- with nothing built (roadmap M16.3). Refused for an image,
    /// which is its own version, and where no version of a machine in the
    /// field is asked, saying why.
    #[arg(long)]
    pub field_version: bool,

    /// For a configuration: a machine's settings, as for `atomos build` --
    /// given again for each machine, each file to the machine its `hostname`
    /// names, the machines a test boots beside the one tested among them.
    #[arg(long, value_name = "FILE")]
    pub settings: Vec<PathBuf>,

    /// For a configuration: the atomos Network Manager in place of
    /// NetworkManager, in the image tested -- its links, addresses and
    /// routes made from the network plan (decision 0338). A preview, which
    /// only a test asks for, until the switch makes it every image's
    /// (roadmap M21.27).
    #[arg(long)]
    pub network_manager_preview: bool,

    /// A device's own file, as wg-quick reads it, for the prober to stand on
    /// its network as that device: `vpn/camera=camera.conf`. Its key has to
    /// be the one the image lets in for it. Given again for each device.
    #[arg(long, value_name = "NETWORK/NAME=FILE")]
    pub peer: Vec<Borrowed>,

    /// A line the machine under test's own test daemon says at `warning`
    /// as it begins, handed it as the system credential `atomos.warned`
    /// (docs/boot/testd.md, "A line made to warn"): for atomos's own test
    /// that a start says at `warning` exactly the lines of its list, the
    /// one line no list names, which breaks that claim on the machine.
    #[arg(
        long,
        value_name = "LINE",
        help_heading = DEVELOPMENT,
        hide_short_help = true
    )]
    pub warn: Option<String>,

    /// The passphrase of your administrator key, from a file.
    #[command(flatten)]
    pub unlocking: Unlocking,
}

/// What `atomos scan` is told.
#[derive(Debug, clap::Args)]
pub struct ScanArguments {
    /// An image's bill of materials, `<image>.cdx.json`, as `atomos build`
    /// writes it beside the image. Given again for each image.
    #[arg(long = "bill-of-materials", value_name = "FILE", required = true)]
    pub bills: Vec<PathBuf>,

    /// The project: its file, or its directory. Defaults to the project in
    /// the working directory.
    #[arg(short, long, value_name = "PATH")]
    pub project: Option<PathBuf>,

    /// The machine of the project the image is of, by its name: the
    /// software-advisory step weighs each finding by the machine's risk, and
    /// its file acknowledges its warnings -- then only this step runs again,
    /// never the build. Without it, every finding is weighed as on the most
    /// exposed machine, and none is acknowledged. One machine, of one
    /// image: one `--bill-of-materials` beside it.
    #[arg(short, long, value_name = "NAME")]
    pub machine: Option<String>,

    /// Answer with the report as JSON on standard output, in place of the
    /// tables.
    #[arg(long)]
    pub json: bool,

    /// Reproduce an earlier `atomos scan --json` report: take exactly the
    /// feeds it names, by their digests, as they are kept here, and fetch
    /// nothing. The same images and the same feeds make the same report;
    /// feeds older than a day leave it no verdict on today (exit 3).
    #[arg(long, value_name = "REPORT")]
    pub feeds: Option<PathBuf>,

    /// Where the feeds are kept, with every build's results. Defaults to
    /// the user cache.
    #[arg(long)]
    pub cache: Option<PathBuf>,

    /// The build host's cap: how much the whole cache may keep, a
    /// size, `80GiB`. Defaults to `ATOMOS_CACHE_SIZE`, and without it to
    /// no cap (Q-213).
    #[arg(long, value_parser = a_cache_size)]
    pub cache_size: Option<u64>,
}

/// What `atomos test --memory` says of itself: the image's memory, and the
/// default it takes without it, said out of the constants that default is
/// computed from ([`atomos_config::requirements::memory`]), so that the help
/// and the memory a test boots in cannot part.
fn memory_help() -> String {
    use atomos_hardware::asked::{BOOT_COPIES, MEMORY_STEP};
    format!(
        "The image's memory, a size with its unit as a configuration writes one, in whole \
         mebibytes. Defaults to what its system boots and runs in: \
         {BOOT_COPIES} times its UKI's size beside the rest of the machine as measured, \
         which grows with the memory, rounded up to a multiple of {} MiB, or the memory its \
         version holds the machine to, where that is more",
        MEMORY_STEP >> 20
    )
}

/// A size `--cache-size` or `ATOMOS_CACHE_SIZE` gives, in bytes, as a
/// configuration writes one: `80GiB`, never nothing.
///
/// # Errors
///
/// What the configuration's reader of a size says of one it refuses, which
/// clap shows beside the option.
pub fn a_cache_size(text: &str) -> Result<u64, String> {
    use atomos_config::schema::units::Size;
    text.parse::<Size>()
        .map(|size| size.bytes())
        .map_err(|error| atomos_error::said(&error))
}

/// The memory `--memory` gives a machine under test, in mebibytes, as a
/// configuration writes a size: `4GiB` is 4096, and a bare number or a size
/// of no whole mebibytes is refused.
///
/// # Errors
///
/// What the configuration's reader of a size says of one it refuses, or
/// that the size is no whole number of mebibytes, which clap shows beside
/// the option.
pub fn a_memory_size(text: &str) -> Result<NonZeroU64, String> {
    const MEBIBYTE: u64 = 1 << 20;
    let bytes = a_cache_size(text)?;
    if !bytes.is_multiple_of(MEBIBYTE) {
        return Err(format!(
            "{text} is no whole number of mebibytes, which a machine's memory is given in"
        ));
    }
    // A size is never nought, so a whole number of mebibytes is one at the
    // least: said so by the type rather than by a branch no size takes.
    Ok(NonZeroU64::MIN.saturating_add((bytes / MEBIBYTE).saturating_sub(1)))
}

/// A logical sector size, in bytes, as `--sector-size` takes it: 512 or
/// 4096.
///
/// # Errors
///
/// What the disk layout says of a size no disk it lays out has, which clap
/// shows beside the option.
pub fn a_sector_size(text: &str) -> Result<atomos_boot_disk::sector::Size, String> {
    let bytes: u64 = text
        .parse()
        .map_err(|_| format!("{text:?} is no number of bytes: 512 or 4096"))?;
    atomos_boot_disk::sector::Size::try_from(bytes).map_err(|error| atomos_error::said(&error))
}

/// What can be done with an installation medium.
#[derive(Debug, Subcommand)]
pub enum Medium {
    #[doc = concat!(write_about!(), ".")]
    #[command(about = write_about!())]
    Write {
        /// The disk to write it onto, by the name the kernel gives it --
        /// `/dev/sdb`, never a partition of it nor a link to it -- or a file,
        /// which is made or written over: a file is laid out for a disk of
        /// exactly its size, so a stick is written by naming its disk. A
        /// virtual machine's disk goes into a file alone, named `.img` or
        /// `.raw`.
        destination: PathBuf,

        /// The project, its directory, or one of its machines, whose project
        /// is meant -- by its file, or in the project's directory by its
        /// name; the project in the working directory where none is named.
        /// A virtual machine named is its own disk, not a medium.
        config: Option<PathBuf>,

        /// Where the machines' finished builds are: each machine's UKI
        /// `atomos build` wrote, `<machine>.efi`, with the system and the
        /// record it wrote beside it, each held to the record -- and the UKI
        /// to the project's db certificate -- before anything is written.
        /// Defaults to the working directory, where `atomos build` writes
        /// them.
        #[arg(long, value_name = "DIRECTORY")]
        images: Option<PathBuf>,

        /// A machine's settings, `<machine>=<file>`: its name, its wiring and
        /// which disk is each pool's, by its serial -- what atomos Setup,
        /// started from the medium for that machine, installs it onto. Held
        /// to the machine's configuration before anything is written. Given
        /// again for each machine the medium carries, and for every one.
        #[arg(long = "settings", value_name = "MACHINE=FILE")]
        settings: Vec<String>,

        /// Where the image written onto a disk is laid out first. Defaults
        /// to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// The logical sector size, in bytes, of a file it is written into:
        /// 512 -- where it is not given -- or 4096 for a disk of native
        /// 4096-byte sectors (4Kn) the file is written onto later, or a
        /// virtual machine's disk its hypervisor is to present in them. A
        /// block device answers for itself, as the kernel says it, and is refused
        /// this.
        #[arg(long, value_name = "BYTES", value_parser = a_sector_size)]
        sector_size: Option<atomos_boot_disk::sector::Size>,

        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
}

/// The things that can be done with the build host's cache.
#[derive(Debug, Subcommand)]
pub enum Kept {
    /// Say where the cache stands: what each of its places holds that a
    /// root reaches or a running build holds, what nothing reaches and was
    /// used within the last hour, and what the next pruning takes; every
    /// root, and whether what it is anchored at is still there.
    Show {
        /// The cache. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// Prune the cache now, as every command that builds does once it ends.
    ///
    /// What no root reaches and was not used within the last hour goes, and
    /// past the build host's cap what has gone longest unused goes after
    /// it.
    Prune {
        /// The cache. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// The build host's cap: how much the whole cache may keep, a
        /// size, `80GiB`. Defaults to `ATOMOS_CACHE_SIZE`, and without it
        /// to no cap (Q-213).
        #[arg(long, value_parser = a_cache_size)]
        cache_size: Option<u64>,

        /// Check everything and say what would be done.
        #[command(flatten)]
        rehearsal: Rehearsal,
    },

    /// Empty the cache (Q-307): every entry goes but what a running build
    /// holds, and the next build fetches and builds what it needs again.
    Clean {
        /// The cache. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// Keep what a record moved or archived elsewhere was built from, or
    /// the feeds a scan's report names: register the file as a root, for
    /// as long as it holds what it holds.
    ///
    /// A record is known by its bytes: the root of a record of the same
    /// bytes -- where it was written -- is found, and what it reaches is
    /// kept for the file named too. Keep it before the next build prunes
    /// the cache, or while the record where it was is still there.
    Keep {
        /// The record, `<name>.manifest.json`, or a report `atomos scan
        /// --json` wrote.
        file: PathBuf,

        /// The cache. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,
    },
}

/// The things that can be done with the lock list.
#[derive(Debug, Subcommand)]
pub enum Pins {
    /// Raise the project's lock list to the archive as it is now, within the
    /// one Debian release this atomos builds on: every machine of the
    /// project built against it -- the images into the cache, not beside
    /// the project -- the file written again, and what changed said.
    ///
    /// Exits with 0 when the lock list changed and was written, and with 3
    /// when nothing changed: a daily job builds and rolls out on 0 alone.
    Update {
        /// The project -- by its file, its directory or one of its
        /// machines' -- the one in the working directory where none is
        /// named. Every machine of it is built: the lock list is the
        /// project's.
        config: Option<PathBuf>,

        /// Where atomos's own programs for the image are (`--programs`).
        #[command(flatten)]
        programs: Programs,

        /// Where results are kept between builds. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// The build host's cap: how much the whole cache may keep, a
        /// size, `80GiB`. Defaults to `ATOMOS_CACHE_SIZE`, and without it
        /// to no cap (Q-213).
        #[arg(long, value_parser = a_cache_size)]
        cache_size: Option<u64>,

        /// An earlier build's record, `<name>.manifest.json`, the command
        /// takes what it takes of a build from: `build` builds from exactly
        /// its inputs -- the archive's state and every package, the root's
        /// among them, from the cache, from the archive where it is still in
        /// that state, or from `snapshot.debian.org` as they were, never
        /// another state of the archive -- refused where one cannot be had
        /// as recorded (Q-328); `lock update` takes each variable's
        /// command's value from it and runs none, and without it takes the
        /// project's newest finished record the cache keeps.
        #[arg(long, value_name = "RECORD")]
        from_record: Option<PathBuf>,

        /// The passphrase of your administrator key, from a file.
        #[command(flatten)]
        unlocking: Unlocking,
    },
}

/// A report for something else to read, in a format, and the file it is
/// written to (`--report <format>=<file>`): a test's, each written from the
/// one record of the run (decision 0277 §6), or the findings the command
/// said ([`ReportFormat::of_findings`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Its format.
    pub format: ReportFormat,
    /// The file it is written to.
    pub file: PathBuf,
}

/// The formats a report is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReportFormat {
    /// The Common Test Report Format 0.4, JSON with a stable id, a place
    /// and attachments for each test: `ctrf`.
    Ctrf,
    /// JUnit's XML in the flat form forges read: `junit`.
    Junit,
    /// The Test Anything Protocol, version 14: `tap`.
    Tap,
    /// CTRF Stream 0.4, CTRF's companion of JSON lines, an event each as it
    /// happens -- what a run stopped midway leaves: `events`.
    Events,
    /// What the run saw of each machine's surface -- each port of its that
    /// took a connection while a test of the project's was asked -- as
    /// JSON, which `atomos coverage show --record` reads beside the
    /// configuration (decision 0277 §9): `coverage`.
    Coverage,
    /// A coverage run's code that ran, of the project's own files, as an
    /// LCOV tracefile (decision 0277 §9): `lcov`.
    Lcov,
    /// The same as Cobertura's XML, which the forges' coverage views read:
    /// `cobertura`.
    Cobertura,
    /// The findings the command said, as SARIF 2.1.0, which the forges'
    /// code scanning reads (decision 0281, R9): `sarif`.
    Sarif,
}

impl ReportFormat {
    /// Every format, in the order `--help` lists them.
    pub const ALL: [Self; 8] = [
        Self::Ctrf,
        Self::Junit,
        Self::Tap,
        Self::Events,
        Self::Coverage,
        Self::Lcov,
        Self::Cobertura,
        Self::Sarif,
    ];

    /// Whether only a coverage run writes it: the code that ran.
    #[must_use]
    pub const fn of_code(self) -> bool {
        matches!(self, Self::Lcov | Self::Cobertura)
    }

    /// Whether it is the findings the command said, which every command
    /// that reads a configuration writes -- `validate`, `build`, `test` --
    /// rather than the record of a test's run.
    #[must_use]
    pub const fn of_findings(self) -> bool {
        matches!(self, Self::Sarif)
    }

    /// The word `--report` names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ctrf => "ctrf",
            Self::Junit => "junit",
            Self::Tap => "tap",
            Self::Events => "events",
            Self::Coverage => "coverage",
            Self::Lcov => "lcov",
            Self::Cobertura => "cobertura",
            Self::Sarif => "sarif",
        }
    }
}

impl std::str::FromStr for Report {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, String> {
        let named = text.split_once('=').and_then(|(word, file)| {
            let format = ReportFormat::ALL
                .into_iter()
                .find(|format| format.word() == word)?;
            (!file.is_empty()).then(|| Self {
                format,
                file: PathBuf::from(file),
            })
        });
        named.ok_or_else(|| {
            format!(
                "{text:?} is no report: a report is <format>=<file>, its format one of {}",
                ReportFormat::ALL
                    .iter()
                    .map(|format| format.word())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
    }
}

/// A device's own file, borrowed for the prober to stand on its network as
/// that device (Q-251): `<network>/<name>=<file>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Borrowed {
    /// The network the device is on.
    pub network: String,
    /// The device's name on it.
    pub name: String,
    /// Its file, as wg-quick reads it.
    pub file: PathBuf,
}

impl std::str::FromStr for Borrowed {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, String> {
        text.split_once('=')
            .and_then(|(device, file)| {
                let (network, name) = device.split_once('/')?;
                (!network.is_empty() && !name.is_empty() && !file.is_empty()).then(|| Self {
                    network: network.to_owned(),
                    name: name.to_owned(),
                    file: PathBuf::from(file),
                })
            })
            .ok_or_else(|| {
                format!(
                    "{text:?} is no device's file: <network>/<name>=<file>, the file as wg-quick \
                     reads it -- vpn/camera=camera.conf"
                )
            })
    }
}

/// One `--leave-out`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeftOut {
    /// The breaking run (Q-239): the image not booted again to break what
    /// it claims.
    Breaking,
    /// Every disturbance.
    Disturbing,
    /// Some eight hours of its own passing, on the virtual clock (Q-266).
    Time,
    /// Every segment it is on delayed, every claim asked meanwhile
    /// (M3.175).
    Delay,
    /// Every segment it is on losing frames, every claim asked meanwhile
    /// (M3.175).
    Loss,
    /// Its cables pulled out and plugged back.
    Cables,
    /// Its provider hanging up, its line dead.
    Provider,
    /// Its access points off the air.
    Air,
    /// The first of its several ways out gone and back (Q-272).
    Uplink,
    /// DHCP gone.
    Dhcp,
    /// A DHCP server's routes aimed at what its tunnels carry
    /// (attack-r7-1).
    Routes,
    /// The world's resolvers gone.
    Dns,
    /// Its writable layer and each pool full (Q-265).
    Disk,
    /// Its reset button.
    Reset,
    /// A clean reboot.
    Reboot,
    /// Another member of its cluster gone a while (decision 0148).
    Member,
    /// Started again with every other member of its cluster gone, and
    /// each back again (decision 0148, amended 2026-12-27).
    Alone,
    /// Claims: the one of this id, or -- ending in `:` or `/` -- every one
    /// whose id begins so, a kind (`time:`) or a family (`time:nts_audited/`).
    Claims(String),
}

/// The words that leave out the breaking run or a disturbance, and what
/// each leaves out.
const DISTURBANCES: [(&str, LeftOut); 17] = [
    ("breaking", LeftOut::Breaking),
    ("disturbing", LeftOut::Disturbing),
    ("time", LeftOut::Time),
    ("delay", LeftOut::Delay),
    ("loss", LeftOut::Loss),
    ("cables", LeftOut::Cables),
    ("provider", LeftOut::Provider),
    ("air", LeftOut::Air),
    ("uplink", LeftOut::Uplink),
    ("dhcp", LeftOut::Dhcp),
    ("routes", LeftOut::Routes),
    ("dns", LeftOut::Dns),
    ("disk", LeftOut::Disk),
    ("reset", LeftOut::Reset),
    ("reboot", LeftOut::Reboot),
    ("member", LeftOut::Member),
    ("alone", LeftOut::Alone),
];

impl LeftOut {
    /// The word `--leave-out` names it by, where it is the breaking run or a
    /// disturbance rather than claims.
    #[must_use]
    pub fn word(&self) -> Option<&'static str> {
        DISTURBANCES
            .iter()
            .find(|(_, left_out)| left_out == self)
            .map(|(word, _)| *word)
    }
}

impl std::str::FromStr for LeftOut {
    type Err = String;

    /// A disturbance's word, or -- with a colon, as every claim's id has
    /// one -- claims.
    fn from_str(word: &str) -> Result<Self, String> {
        if let Some((_, left_out)) = DISTURBANCES.iter().find(|(known, _)| *known == word) {
            return Ok(left_out.clone());
        }
        if word.contains(':') && !word.contains(char::is_whitespace) {
            return Ok(Self::Claims(word.to_owned()));
        }
        Err(format!(
            "{word:?} is neither the breaking run nor a disturbance -- {} -- nor claims, which \
             have a colon: an id as \
             `tests:<name>`, or every claim of a kind or a family as `time:` or \
             `time:nts_audited/`",
            DISTURBANCES
                .iter()
                .map(|(known, _)| *known)
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

/// Claims answered, and not broken again (measurement 0073): an id, or --
/// ending in `:` or `/` -- every claim whose id begins so, as `--leave-out`
/// names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unbroken(pub String);

impl std::str::FromStr for Unbroken {
    type Err = String;

    fn from_str(word: &str) -> Result<Self, String> {
        if word.contains(':') && !word.contains(char::is_whitespace) {
            return Ok(Self(word.to_owned()));
        }
        Err(format!(
            "{word:?} is no claims: an id as `firewall:answers/office`, or every claim of a kind \
             or a family as `time:` or `firewall:answers/`"
        ))
    }
}
