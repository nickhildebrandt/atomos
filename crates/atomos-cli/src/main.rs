// SPDX-License-Identifier: Apache-2.0

//! The atomos command line.
//!
//! The only crate where `anyhow` may appear: it is the boundary where a typed
//! error becomes a message a person reads (§6).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use atomos_modulekit::sources::Sources;
use atomos_output::{Output, say};
use clap::{Parser, Subcommand};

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
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Show everything: every line every part of atomos logs, laid out
    /// between the steps. Without it, the steps, the warnings and the summary.
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Nobody is there to ask: every confirmation counts as given, and every
    /// answer comes from an argument, a file or standard input. What a run
    /// without a person would lack is said before the first step.
    #[arg(short, long, global = true)]
    yes: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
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
    },

    /// Write a raw disk image onto a device, with the progress on the screen:
    /// a boot stick from `outputs: [raw]` (Q-085).
    ///
    /// Everything that would stop it is asked first: whether the image is a
    /// disk image, whether the device is a whole disk, large enough and in use
    /// by nothing, and whether this is root, which writing to a device needs.
    /// Then the disk is named -- vendor, model, size -- and writing over it
    /// has to be confirmed, by typing `yes` or with `--yes` (Q-111).
    WriteImage {
        /// The image: a `raw` one, which ends in `.img`.
        source: PathBuf,

        /// The disk to write it onto -- `/dev/sdb`, never a partition of it --
        /// or a file.
        destination: PathBuf,
    },

    /// Install a machine whose wiring is known in advance onto its disks
    /// (Q-139): built bound to the one machine its settings describe, its
    /// disks found by their serials, each said by name and held to what it
    /// must hold, written -- the partition table, an ESP with the UKI, the
    /// machine's ID and its settings, the pool's partition -- and read back.
    ///
    /// Writing over a disk is confirmed by typing the machine's name, or with
    /// `--yes`. A pool of several disks is not installed yet (Q-290).
    ///
    /// With `--beside`, onto one disk that holds another system (decision
    /// 0061): its ESP shared, the slots made in its free space, and nothing
    /// else on it touched -- said in full before it is confirmed.
    Install {
        /// The project, its directory, or one of its machines, as `atomos
        /// build` takes it.
        config: Option<PathBuf>,

        /// The settings of the machine: its name, its wiring and which disk
        /// is each pool's, by its serial.
        #[arg(long)]
        settings: PathBuf,

        /// A disk by its serial and where it is, `<serial>=<path>`, where it
        /// is not attached to be found: a device, or a file of the disk's
        /// size, made that size first. Given again for each.
        #[arg(long = "disk", value_name = "SERIAL=PATH")]
        disks: Vec<String>,

        /// The init that becomes PID 1 inside the image. Defaults to
        /// `atomos-init` beside this program.
        #[arg(long)]
        init: Option<PathBuf>,

        /// The keyring that opens the vault at boot. Defaults to
        /// `atomos-keyring` beside this program.
        #[arg(long)]
        keyring: Option<PathBuf>,

        /// The program that keeps the instance's domain. Defaults to
        /// `atomos-dyndns` beside this program.
        #[arg(long)]
        dyndns: Option<PathBuf>,

        /// The program that looks at a pool's disks before the machine creates
        /// it, for a configuration with a pool. Defaults to `atomos-pools` beside
        /// this program.
        #[arg(long)]
        pools: Option<PathBuf>,

        /// Where results are kept between builds. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Where the machine's cryptographic material is kept, as `atomos
        /// build` keeps it.
        #[arg(long)]
        keys: Option<PathBuf>,

        /// A disk that holds another system, to install beside it: a device,
        /// or a file standing for one. Its ESP of 1 GiB or more is shared,
        /// the slots go into its free space, and no other partition is
        /// touched; a machine with a pool is installed on disks of its own.
        #[arg(long, value_name = "DISK", conflicts_with = "disks")]
        beside: Option<PathBuf>,

        /// A finished build to install, rather than building one: the UKI
        /// `atomos build --settings` wrote, with the system and the record it
        /// wrote beside it, each held to the record -- and the UKI to the
        /// project's db certificate -- before anything is written. Run as
        /// root, an installation takes one: root never builds.
        #[arg(long, value_name = "UKI")]
        image: Option<PathBuf>,
    },

    /// Make a project's first configuration (Q-223): named after the
    /// directory, every block but the name commented out, its first
    /// administrator -- you, with your key, made where you have none -- its
    /// recovery key, printed once, its vault encrypted to both, its keys
    /// directory, and the lines `.gitignore` needs for the keys and the
    /// project's cache.
    Init(InitArguments),

    /// Print a configuration as it reads once its variables are resolved.
    ///
    /// The rendered text is what is checked, planned and built (§14b), and a
    /// configuration with a loop in it has lines its source does not: an error
    /// about line 40 of the rendered text is found here.
    Render {
        /// The project, its directory, or one of its machines -- by its file,
        /// or in the project's directory by its name; the project in the
        /// working directory where none is named.
        config: Option<PathBuf>,
    },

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

    /// Write the manual pages, one a command, into a directory. Not for
    /// people: the Debian package's, made when it is (decision 0069).
    #[command(name = "__manual", hide = true)]
    Manual {
        /// The directory the pages go into; it has to be there.
        directory: PathBuf,
    },

    /// Build the bootable image a configuration describes.
    Build {
        /// The project, its directory, or one of its machines -- by its file,
        /// or in the project's directory by its name; the project in the
        /// working directory where none is named.
        config: Option<PathBuf>,

        /// What to name the files, before their endings: one per format the
        /// configuration names (`gw.efi`, `gw.qcow2`, `gw.img`), the record
        /// and the bill of materials. Defaults to the configuration's `name`
        /// here; an ending of one of its formats is taken off.
        #[arg(long, short)]
        output: Option<PathBuf>,

        /// The init that becomes PID 1 inside the image. Defaults to
        /// `atomos-init` beside this program.
        #[arg(long)]
        init: Option<PathBuf>,

        /// Where results are kept between builds. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// How much the cache may keep, all of it together: a size, `80GiB`.
        /// Defaults to `ATOMOS_CACHE_SIZE`, and without it to 50GiB (Q-213).
        #[arg(long, value_parser = a_cache_size)]
        cache_size: Option<u64>,

        /// Where the cryptographic material this build produces is kept, and
        /// read from again so that an update keeps the machine's identity.
        /// Defaults to the machine's own directory in the project's keys,
        /// `atomos.project.keys/<machine>/`.
        #[arg(long)]
        keys: Option<PathBuf>,

        /// The settings of the one machine this image is for, when its wiring
        /// is known when it is built -- a virtual machine's, a test's: its
        /// networks are bound to its sockets as the installer would bind them
        /// (Q-052).
        #[arg(long)]
        settings: Option<PathBuf>,

        /// Do every step again, and keep what they produce.
        #[arg(long)]
        fresh: bool,

        /// Then test it, as `atomos test` does: boot it as the image made from
        /// it for a test, beside the prober, and ask every claim it carries.
        /// The image the build placed is what ships either way; the one made
        /// for the test stays in the cache. Without QEMU, its firmware and
        /// KVM, it is built and not tested, and the build says so.
        #[arg(long = "test")]
        for_a_test: bool,

        /// The daemon that answers the image's own claims in its test, and
        /// the prober's. Defaults to `atomos-testd` beside this program.
        /// Refused without `--test`, rather than ignored: a daemon nothing
        /// tests with is not what somebody who named one asked for.
        #[arg(long, requires = "for_a_test")]
        testd: Option<PathBuf>,

        /// A report of the test for a CI to read, as `atomos test` writes
        /// one. Refused without `--test`.
        #[arg(long, value_name = "FORMAT=FILE", requires = "for_a_test")]
        report: Option<testing::Report>,

        /// What the test leaves out -- the breaking run, a disturbance, or
        /// claims -- as `atomos test` is told it. Refused without `--test`.
        #[arg(long = "leave-out", value_name = "WHAT", requires = "for_a_test")]
        leave_out: Vec<testing::LeftOut>,

        /// The program that opens this machine's vault at boot and holds it,
        /// for a configuration whose vault opens by its passphrase or by the
        /// hypervisor. Defaults to `atomos-keyring` beside this program.
        #[arg(long)]
        keyring: Option<PathBuf>,

        /// The program that keeps the instance's domain pointing at the
        /// machine, for a configuration with a `dyndns` block. Defaults to
        /// `atomos-dyndns` beside this program.
        #[arg(long)]
        dyndns: Option<PathBuf>,

        /// The program that looks at a pool's disks before the machine creates
        /// it, for a configuration with a pool. Defaults to `atomos-pools` beside
        /// this program.
        #[arg(long)]
        pools: Option<PathBuf>,

        /// Build from an earlier build's record, `<name>.manifest.json`:
        /// exactly its inputs -- the archive's state and every package,
        /// the root's among them, from the cache or from
        /// snapshot.debian.org as they were, never the archive as it is now
        /// -- refused where one cannot be had as recorded (Q-328).
        #[arg(long, value_name = "RECORD")]
        from_record: Option<PathBuf>,

        /// Build from the project's lock list, `atomos.project.lock`, and
        /// nothing beyond it: a package step that asks for a package it does
        /// not pin is refused, and so is an image that holds one -- for CI,
        /// and for what is published. Without it a build takes the lock list
        /// too, and adds to it what it installs beyond it, and says so.
        #[arg(long, conflicts_with = "from_record")]
        locked: bool,

        /// Make the machine a PCR policy key, `pcr-policy.key`, where its
        /// keys hold none: a machine never installed, or one whose sealed
        /// secrets are to be opened by its recovery path once and sealed
        /// again. Refused where a key is there, which is never replaced.
        /// Without it a build without the key is refused (decision 0065).
        #[arg(long)]
        new_pcr_policy_key: bool,
    },

    /// Test an image: boot it beside a machine on every one of its networks,
    /// and ask every claim it carries.
    ///
    /// Any file a build wrote -- the UKI, or a disk in any of its formats --
    /// built here or elsewhere: what is asked travels in the image. Or a
    /// configuration, whose image is built first, as `atomos build` builds
    /// it, into the cache rather than beside it. The image is booted as the
    /// image made from it for a test: its root, its kernel, everything it
    /// carries, with the daemon that answers from inside laid over it, kept in
    /// the cache under the image's digest; a disk is beside it, with its pools.
    /// Nothing is written to the image. Needs QEMU, its firmware and KVM; the
    /// machine on the other end of the wires, the prober, is built the first
    /// time.
    Test(TestArguments),

    /// Keep the project's lock list: every package its images install,
    /// pinned, and the state of Debian's archive they were resolved against.
    Lock {
        /// What to do.
        #[command(subcommand)]
        what: lock::Pins,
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

    /// Print what a shell needs to complete atomos's commands and options.
    ///
    /// For bash, `atomos completions bash > ~/.local/share/bash-completion/completions/atomos`;
    /// the documentation says where every other shell looks.
    Completions {
        /// The shell.
        shell: ShellName,
    },

    /// Read the file that says which machine an image runs on.
    ///
    /// The image describes a system; this describes the machine -- its name, the
    /// socket each network is on, the disks each pool is made of. It is written
    /// when a machine is installed and survives every update.
    Settings {
        /// What to do.
        #[command(subcommand)]
        what: Machine,
    },
}

/// A shell that can complete atomos's commands: every one `clap_complete`
/// writes for. Nushell's generator was a crate of its own, dropped (Q-205).
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ShellName {
    Bash,
    Zsh,
    Fish,
    Elvish,
    Powershell,
}

/// The things that can be done with a settings file.
#[derive(Debug, Subcommand)]
enum Machine {
    /// Read one, refuse one that contradicts itself, and say what it binds.
    ///
    /// The one verb that exists before the installer does, because a file
    /// written by hand -- which is how a machine built for its wiring gets its
    /// bindings -- is a file somebody needs to be able to check.
    Check {
        /// The settings file.
        settings: PathBuf,
    },
}

/// The things that can be done to a vault.
/// The things that can be done to a project's administrators.
#[derive(Debug, Subcommand)]
enum Administrators {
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
        /// Tell the project's Git repository to sign every commit and tag
        /// with the key.
        #[arg(long)]
        sign_commits: bool,
    },
    /// Admit one who asked with `atomos admin init`, or whose public key is
    /// given: your key signs their entry, and the vault is encrypted to
    /// theirs as well.
    #[command(override_usage = "atomos admin add [OPTIONS] [CONFIG] <NAME>")]
    Add {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and their name.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "NAME"], hide = true)]
        words: Vec<String>,
        /// Their public key, `ssh-ed25519 <base64>`, where they are not listed
        /// yet.
        #[arg(long)]
        key: Option<String>,
        /// The fingerprint of the key the file lists for them, `SHA256:…`, as
        /// they read it to you: what a run nobody watches, or one under
        /// `--yes`, vouches for the key with.
        #[arg(long)]
        fingerprint: Vec<String>,
        /// Admit them with the project's recovery key, typed in as it was
        /// printed, where no administrator is left to: the use is recorded,
        /// and said until an administrator acknowledges it.
        #[arg(long)]
        recovery: bool,
        /// Read the recovery key from this file rather than ask for it.
        #[arg(long, requires = "recovery")]
        recovery_key_file: Option<PathBuf>,
    },
    /// Make the project's recovery key, where it was made before it had one:
    /// vouched for by you, the vault encrypted to it as well, and printed
    /// once. With `--rotate`, replace it; with `--acknowledge`, acknowledge
    /// a use of it.
    RecoveryKey {
        /// The project -- by its file, its directory or one of its
        /// machines' -- the one in the working directory where none is named.
        config: Option<PathBuf>,
        /// Replace the recovery key the project has: the vault encrypted
        /// anew, and the old key kept as replaced, linked to the new by your
        /// signature.
        #[arg(long, conflicts_with = "acknowledge")]
        rotate: bool,
        /// Write the new key to this file, which must not be there, rather
        /// than print it.
        #[arg(long, conflicts_with = "acknowledge")]
        recovery_key_file: Option<PathBuf>,
        /// Acknowledge the oldest use of the recovery key that admitted this
        /// administrator and waits: your signature over the use and
        /// `--because`. Not your own.
        #[arg(long, requires = "because", value_name = "NAME")]
        acknowledge: Option<String>,
        /// Why the use was right, on one line.
        #[arg(long, requires = "acknowledge")]
        because: Option<String>,
    },
    /// Remove an administrator: the vault encrypted anew to those who stay,
    /// and every secret they could read said, to be changed.
    #[command(override_usage = "atomos admin remove [CONFIG] <NAME>")]
    Remove {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and their name.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "NAME"], hide = true)]
        words: Vec<String>,
        /// Replace the recovery key as they leave: required where they
        /// vouched for it, for they may hold its paper.
        #[arg(long)]
        rotate_recovery: bool,
        /// Write the new recovery key to this file rather than print it.
        #[arg(long, requires = "rotate_recovery")]
        recovery_key_file: Option<PathBuf>,
    },
    /// Renew your key before it expires, or within a month after (Q-389): a
    /// new key under your passphrase, signed by the old one, and the vault
    /// encrypted to it in place of the old.
    Renew {
        /// The project -- by its file, its directory or one of its
        /// machines' -- the one in the working directory where none is named.
        config: Option<PathBuf>,
        /// Renew nothing, and take away the key before, kept for the other
        /// projects you administer: once each of them is renewed.
        #[arg(long)]
        forget_previous: bool,
    },
    /// Show every administrator the project lists, and when each key
    /// expires. No passphrase: the list is in the clear.
    List {
        /// The project -- by its file, its directory or one of its
        /// machines' -- the one in the working directory where none is named.
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum Secrets {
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
    },
    /// Encrypt a vault sealed under a passphrase, as a project's vault was
    /// before, to every administrator the project admits -- each said by name
    /// and fingerprint, and vouched for, first.
    Move {
        /// The project whose secrets these are -- by its file, its directory or
        /// one of its machines' -- the one in the working directory where none
        /// is named.
        config: Option<PathBuf>,
        /// The fingerprint of each administrator, `SHA256:…`: what a run
        /// nobody watches, or one under `--yes`, vouches for the list with.
        #[arg(long)]
        fingerprint: Vec<String>,
    },
    /// Put a secret in, or replace the one that is there: typed, read from
    /// standard input under `--yes`, or read from a file.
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
        /// certificate, a token somebody handed over in one.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Put a secret nobody chose in: letters and digits, drawn from the
    /// machine's randomness. Never shown: what needs it takes it from the
    /// vault.
    ///
    /// The project may be left out where the working directory is one's: a
    /// configuration is always a machine of a project (Q-271).
    #[command(override_usage = "atomos vault generate [OPTIONS] [CONFIG] <ENTRY>")]
    Generate {
        /// The project whose secrets these are, or one of its machines' --
        /// left out where the working directory is a project's -- and the entry's
        /// name, as `vault:<entry>` writes it.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "ENTRY"], hide = true)]
        words: Vec<String>,
        /// How many characters, 16 to 4096.
        #[arg(long, default_value_t = 32)]
        length: usize,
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
    },
    /// Open the vault and every entry in it, and say whether each opens.
    Check {
        /// The project whose secrets these are -- by its file, its directory or
        /// one of its machines' -- the one in the working directory where none
        /// is named.
        config: Option<PathBuf>,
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
        /// name, as `vault:<entry>` writes it.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "ENTRY"], hide = true)]
        words: Vec<String>,
        /// Print it.
        #[arg(long)]
        reveal: bool,
    },
    /// Take an entry out.
    ///
    /// The project may be left out where the working directory is one's: a
    /// configuration is always a machine of a project (Q-271).
    #[command(override_usage = "atomos vault remove [OPTIONS] [CONFIG] <ENTRY>")]
    Remove {
        /// The project whose secrets these are, or one of its machines' --
        /// left out where the working directory is a project's -- and the entry's
        /// name, as `vault:<entry>` writes it.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "ENTRY"], hide = true)]
        words: Vec<String>,
    },
    /// Show what is in a vault. No passphrase: the names are in the clear.
    List {
        /// The project whose secrets these are -- by its file, its directory or
        /// one of its machines' -- the one in the working directory where none
        /// is named.
        config: Option<PathBuf>,
    },
    /// Make anew what the project derives -- the internal CA's root,
    /// `ca_root`, or a `WireGuard` key, named by its entry or by the network
    /// or the link it is of -- in place of the one the vault holds, its
    /// public part beside the project's keys with it, and say which machines
    /// are to be built again. The build makes what is missing; an entry a
    /// person put in is replaced with `set`.
    ///
    /// The project may be left out where the working directory is one's: a
    /// configuration is always a machine of a project (Q-271).
    #[command(override_usage = "atomos vault rotate [OPTIONS] [CONFIG] <ENTRY>")]
    Rotate {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and the entry: `ca_root`, a network
        /// reached by `WireGuard`, or a link, or the entry of its key.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "ENTRY"], hide = true)]
        words: Vec<String>,
    },
    /// Issue a client of a machine's PostgreSQL its certificate (Q-264): by
    /// the authority the server trusts its clients' certificates of, derived
    /// from the internal CA's root in the vault, and written with its key and
    /// the instance's root under the names libpq looks for. The vault is read,
    /// not written.
    ///
    /// The project may be left out where the working directory is one's: a
    /// configuration is always a machine of a project (Q-271).
    #[command(override_usage = "atomos vault postgres [OPTIONS] [CONFIG] <CLIENT>")]
    Postgres {
        /// The project, or one of its machines -- left out where the working
        /// directory is a project's -- and the client, as `postgres.clients`
        /// names it.
        #[arg(num_args = 1..=2, required = true, value_names = ["CONFIG", "CLIENT"], hide = true)]
        words: Vec<String>,
        /// How many days it is good for: 1 to 3650, and never past the
        /// internal CA's root.
        #[arg(long, default_value_t = vault::POSTGRES_DAYS)]
        days: i64,
        /// The directory its files are written to, made where it is not
        /// there: one named as the client, in the working directory, where
        /// none is said.
        #[arg(long, value_name = "DIRECTORY")]
        into: Option<PathBuf>,
    },
}

mod admin;
mod build;
mod derived;
mod git_signing;
mod init;
mod install;
mod lock;
mod machine;
mod material;
mod peers;
mod placing;
mod reading;
mod slot;
mod testing;
mod validate;
mod vault;
mod write_image;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let output = Output::new(cli.verbose);
    // The inside of a sandbox is this program too, and logs nothing: its
    // standard error is how it speaks to the build that started it -- a
    // notice, or why it failed -- and that build logs it.
    if !matches!(cli.command, Command::Sandbox { .. }) {
        output.listen();
    }
    match run(&cli, &output) {
        Ok(code) => code,
        Err(error) => {
            // The chain is the message. Each layer added the context it had,
            // and saying only the outermost would throw away the line number
            // the parser worked to keep. Each cause is said once, by the layer
            // that returns it (§6).
            output.error(&format!("{error:#}"));
            ExitCode::FAILURE
        }
    }
}

/// What names one machine's -- `--output`, its files, `--from-record`, its
/// record, and `--new-pcr-policy-key`, its key -- refused where `machines`
/// are built.
fn one_machine_where_asked(
    machines: usize,
    named: bool,
    (recorded, new_policy_key): (bool, bool),
) -> Result<()> {
    if machines > 1 && named {
        anyhow::bail!(
            "--output names one machine's files, and this builds {machines} of them: name the \
             machine, or leave --output out and each is named after itself"
        );
    }
    if machines > 1 && recorded {
        anyhow::bail!(
            "--from-record names one machine's record, and this builds {machines} of them: name \
             the machine the record is of"
        );
    }
    if machines > 1 && new_policy_key {
        anyhow::bail!(
            "--new-pcr-policy-key makes one machine's PCR policy key, and this builds {machines} \
             of them: name the machine that is to have a new one"
        );
    }
    Ok(())
}

/// The command `cli` names, run: what the program exits with -- a success
/// but for `atomos lock update`, whose exit says whether anything changed.
fn run(cli: &Cli, output: &Output) -> Result<ExitCode> {
    let ran = match &cli.command {
        Command::Validate {
            config,
            expectations,
            plan,
        } => validate::every(config.as_deref(), *expectations, *plan, output),
        Command::Render { config } => render(&reading::found(config.as_deref())?),
        Command::WriteImage {
            source,
            destination,
        } => write_image::write_image(source, destination, cli.yes, output),
        asked @ Command::Install { .. } => install::command(asked, cli.yes, output),
        Command::Build {
            config,
            output: named,
            init,
            cache,
            cache_size,
            keys,
            settings,
            fresh,
            for_a_test,
            testd,
            report,
            leave_out,
            keyring,
            dyndns,
            pools,
            from_record,
            locked,
            new_pcr_policy_key,
        } => {
            let reading::Located {
                places, reminders, ..
            } = reading::located(config.as_deref())?;
            one_machine_where_asked(
                places.len(),
                named.is_some(),
                (from_record.is_some(), *new_pcr_policy_key),
            )?;
            // One asker for the command: the project's vault's passphrase,
            // asked once for every machine it builds.
            let asking = vault::Asking::new(cli.yes);
            // What the project derives, made before the first machine is
            // built: none is built before the root it trusts is there.
            if places.len() > 1 {
                derived::for_the_project(&places, &asking, output)?;
            }
            // Said whether the builds went through or not: a key near its day
            // is the operator's to know either way.
            let built = places.iter().try_for_each(|place| {
                build_and_test(
                    place,
                    &Where {
                        output: named.as_ref(),
                        init: init.as_ref(),
                        keyring: keyring.as_ref(),
                        dyndns: dyndns.as_ref(),
                        pools: pools.as_ref(),
                        cache: cache.as_ref(),
                        cache_size: *cache_size,
                        keys: keys.as_ref(),
                        settings: settings.as_ref(),
                        new_policy_key: *new_pcr_policy_key,
                    },
                    Inputs {
                        fresh: *fresh,
                        record: from_record.as_ref(),
                        lock: lock::Taken::of(*locked),
                    },
                    if *for_a_test {
                        Wanted::ATest(testd.as_ref())
                    } else {
                        Wanted::WhatShips
                    },
                    (report.as_ref(), leave_out),
                    &asking,
                    output,
                )
            });
            reading::remind(output, &reminders);
            built
        }
        Command::Test(arguments) => test(arguments, cli.yes, output),
        Command::Completions { shell } => {
            completions(*shell);
            Ok(())
        }
        Command::Manual { directory } => manual(directory),
        Command::Vault { what } => secrets(what, cli.yes, output),
        Command::Admin { what } => administrators(what, cli.yes, output),
        Command::Init(arguments) => founded(arguments, cli.yes, output),
        Command::Settings { what } => match what {
            Machine::Check { settings } => machine::check(settings, output),
        },
        Command::Sandbox { work, command } => {
            atomos_engine::sandbox::inside(work, command).context("inside the build sandbox")
        }
        Command::Lock { what } => return lock::command(what, cli.yes, output),
    };
    ran.map(|()| ExitCode::SUCCESS)
}

/// `atomos admin <verb>`: each verb, with the project it names or the one in
/// the working directory.
fn administrators(what: &Administrators, yes: bool, output: &Output) -> Result<()> {
    let asking = vault::Asking::new(yes);
    match what {
        Administrators::Init {
            words,
            sign_commits,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            admin::init(&config, &words[0], *sign_commits, &asking, output)
        }
        Administrators::Add {
            words,
            key,
            fingerprint,
            recovery,
            recovery_key_file,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            if *recovery {
                return admin::recovery::admitted(
                    &config,
                    &words[0],
                    (key.as_deref(), fingerprint),
                    recovery_key_file.as_deref(),
                    &asking,
                    output,
                );
            }
            admin::add(
                &config,
                &words[0],
                (key.as_deref(), fingerprint),
                &asking,
                output,
            )
        }
        Administrators::RecoveryKey {
            config,
            rotate,
            recovery_key_file,
            acknowledge,
            because,
        } => {
            let config = reading::found(config.as_deref())?;
            match (acknowledge, because) {
                (Some(name), Some(because)) => {
                    admin::recovery::acknowledged(&config, (name, because), &asking, output)
                }
                _ if *rotate => {
                    admin::recovery::rotated(&config, recovery_key_file.as_deref(), &asking, output)
                }
                _ => admin::recovery::made(&config, recovery_key_file.as_deref(), &asking, output),
            }
        }
        Administrators::Remove {
            words,
            rotate_recovery,
            recovery_key_file,
        } => {
            let (config, words) = reading::with_words(words, 1)?;
            admin::remove(
                &config,
                &words[0],
                (*rotate_recovery, recovery_key_file.as_deref()),
                &asking,
                output,
            )
        }
        Administrators::Renew {
            config,
            forget_previous,
        } => admin::renew::renew(
            &reading::found(config.as_deref())?,
            *forget_previous,
            &asking,
            output,
        ),
        Administrators::List { config } => admin::list(&reading::found(config.as_deref())?, output),
    }
}

/// `atomos vault <verb>`: each verb, with the project it names -- by its
/// file, its directory or one of its machines' -- or the one in the working
/// directory.
fn secrets(what: &Secrets, yes: bool, output: &Output) -> Result<()> {
    let asking = vault::Asking::new(yes);
    let found = |config: &Option<PathBuf>| reading::found(config.as_deref());
    match what {
        Secrets::Init {
            config,
            fingerprint,
        } => vault::create(&found(config)?, fingerprint, &asking, output),
        Secrets::Move {
            config,
            fingerprint,
        } => vault::move_to_administrators(&found(config)?, fingerprint, &asking, output),
        Secrets::Set { words, file } => {
            let (config, words) = reading::with_words(words, 1)?;
            vault::set(&config, &words[0], file.as_deref(), &asking, output)
        }
        Secrets::Generate { words, length } => {
            let (config, words) = reading::with_words(words, 1)?;
            vault::generate(&config, &words[0], *length, &asking, output)
        }
        Secrets::Rename { words } => {
            let (config, words) = reading::with_words(words, 2)?;
            vault::rename(&config, (&words[0], &words[1]), &asking, output)
        }
        Secrets::Check { config } => vault::check(&found(config)?, &asking, output),
        Secrets::Show { words, reveal } => {
            let (config, words) = reading::with_words(words, 1)?;
            vault::show(&config, &words[0], *reveal, &asking, output)
        }
        Secrets::Remove { words } => {
            let (config, words) = reading::with_words(words, 1)?;
            vault::remove(&config, &words[0], &asking, output)
        }
        Secrets::List { config } => vault::list(&found(config)?, output),
        Secrets::Rotate { words } => {
            let (config, words) = reading::with_words(words, 1)?;
            vault::rotate(&config, &words[0], &asking, output)
        }
        Secrets::Postgres { words, days, into } => {
            let (named, client) = match words.as_slice() {
                [named, client] => (Some(Path::new(named.as_str())), client),
                [client] => (None, client),
                _ => anyhow::bail!("name the client, after the project or a machine of it"),
            };
            vault::postgres(
                &reading::places(named)?,
                client,
                *days,
                into.as_deref(),
                &asking,
                output,
            )
        }
    }
}

/// `atomos build`: the image -- and, for `--test`, its test (Q-185). Every
/// warning of the build at the end of everything the command says, after the
/// test, whether it passed or not.
fn build_and_test(
    place: &reading::Place,
    asked: &Where<'_>,
    inputs: Inputs<'_>,
    wanted: Wanted<'_>,
    (report, left_out): (Option<&testing::Report>, &[testing::LeftOut]),
    asking: &vault::Asking,
    output: &Output,
) -> Result<()> {
    let made = build::build(
        place,
        asked,
        inputs,
        wanted,
        (output, asking),
        build::Afterwards::Told,
    )?;
    // The keys directory the build kept its material in, beside the
    // configuration where nothing names another: the instance's root there is
    // what the test asks the sites of the internal CA's by (Q-198).
    let keys = asked.keys.cloned().unwrap_or_else(|| place.keys());
    let root = place.root_in(asked.keys);
    // The vault the build carried: beside the configuration, or the
    // machine's own of a project, opened by the passphrase the build had.
    let beside = vault::beside(place.home());
    let (carried, opened) = match &made.vault {
        Some((own, passphrase)) => (own.as_path(), Some(passphrase)),
        None => (beside.as_path(), None),
    };
    let tested = match wanted {
        Wanted::ATest(testd) => testing::after_a_build(
            made.first.as_deref(),
            &made.written,
            &testing::Asked {
                memory: None,
                testd,
                report,
                vault: Some(carried),
                opened,
                root: Some(&root),
                asking,
                breaking: !left_out.contains(&testing::LeftOut::Breaking),
                left_out,
                unbroken: &[],
                // `build --test` borrows no device: its devices are the
                // build's own and the test's.
                borrowed: &[],
                building: Where {
                    keys: Some(&keys),
                    ..*asked
                },
                neighbours: &[],
                found: testing::Found::default(),
            },
            output,
        ),
        Wanted::WhatShips => Ok(()),
    };
    reading::warned(output, &made.warnings);
    tested
}

/// `atomos test <file>`: an image, or a configuration whose image is built
/// first, booted beside the prober and asked every claim it carries.
fn test(arguments: &TestArguments, yes: bool, output: &Output) -> Result<()> {
    let TestArguments {
        file,
        leave_out,
        unbroken,
        ..
    } = arguments;
    // One asker for the command: the project's vault's passphrase, asked
    // once for every machine it builds.
    let asking = vault::Asking::new(yes);
    let breaking = !leave_out.contains(&testing::LeftOut::Breaking);
    if !breaking && !unbroken.is_empty() {
        anyhow::bail!(
            "--unbroken names claims the breaking run does not break, and --leave-out breaking \
             leaves the run out: give one or the other"
        );
    }
    let reading::Located {
        places, reminders, ..
    } = reading::located(file.as_deref())?;
    let tested = tested(&places, arguments, &asking, output);
    reading::remind(output, &reminders);
    tested
}

/// [`test()`] of the machines `places` are, as `arguments` ask.
fn tested(
    places: &[reading::Place],
    arguments: &TestArguments,
    asking: &vault::Asking,
    output: &Output,
) -> Result<()> {
    let TestArguments {
        memory,
        cache,
        cache_size,
        init,
        testd,
        report,
        leave_out,
        unbroken,
        vault,
        keyring,
        dyndns,
        pools,
        keys,
        settings,
        peer,
        ..
    } = arguments;
    let breaking = !leave_out.contains(&testing::LeftOut::Breaking);
    let asked = testing::Asked {
        memory: *memory,
        testd: testd.as_ref(),
        report: report.as_ref(),
        vault: vault.as_deref(),
        opened: None,
        root: keys.as_deref(),
        asking,
        breaking,
        left_out: leave_out,
        unbroken,
        borrowed: peer,
        building: Where {
            output: None,
            init: init.as_ref(),
            keyring: keyring.as_ref(),
            dyndns: dyndns.as_ref(),
            pools: pools.as_ref(),
            cache: cache.as_ref(),
            cache_size: *cache_size,
            keys: keys.as_ref(),
            settings: settings.as_ref(),
            new_policy_key: false,
        },
        neighbours: &[],
        found: testing::Found::default(),
    };
    // Several machines of a project: booted together, each beside the
    // others -- what the project derives made before the first is built,
    // so that none is built before the root it trusts is there.
    if places.len() > 1
        && places
            .iter()
            .all(|place| matches!(place, reading::Place::Machine { .. }))
    {
        derived::for_the_project(places, asking, output)?;
        return testing::project(places, None, &asked, output);
    }
    // One machine of a project of several: tested as the project's test
    // tests it, with the others booted beside it -- what it is to reach of
    // them is there to be reached.
    if let [reading::Place::Machine { project, name, .. }] = places {
        let every = reading::places(Some(project))?;
        if every.len() > 1 {
            derived::for_the_project(&every, asking, output)?;
            return testing::project(&every, Some(name), &asked, output);
        }
    }
    for place in places {
        let named = match place {
            reading::Place::Machine { name, .. } => Some(name.as_str()),
            reading::Place::File(_) => None,
        };
        let found = testing::Found {
            named,
            class: false,
        };
        testing::test(place, &testing::Asked { found, ..asked }, output)?;
    }
    Ok(())
}

/// Print the rendered configuration, and nothing else, so it can be piped.
fn render(path: &Path) -> Result<()> {
    let display = path.display().to_string();
    let source = reading::hand_written(path)?;
    let (_, rendered) = reading::resolved(path, &display, &source)?;
    atomos_output::answer(&rendered);
    Ok(())
}

/// The completion script for a shell, on standard output -- made from the
/// parser itself, so that it can never offer what the parser does not take.
fn completions(shell: ShellName) {
    use clap::CommandFactory as _;
    // clap's description of a command line, which starts no process.
    use clap::Command as Parser;
    use clap_complete::{Shell, generate};

    // Without the commands that are not for people: a generator offers a
    // hidden command like any other, and `__sandbox` at a prompt is an
    // invitation nobody should get.
    let full = Cli::command();
    let mut command = Parser::new("atomos")
        .version(atomos_version::STATED)
        .args(full.get_arguments().cloned())
        .subcommands(
            full.get_subcommands()
                .filter(|subcommand| !subcommand.is_hide_set())
                .cloned(),
        );
    let mut script = Vec::new();
    let name = "atomos";
    match shell {
        ShellName::Bash => generate(Shell::Bash, &mut command, name, &mut script),
        ShellName::Zsh => generate(Shell::Zsh, &mut command, name, &mut script),
        ShellName::Fish => generate(Shell::Fish, &mut command, name, &mut script),
        ShellName::Elvish => generate(Shell::Elvish, &mut command, name, &mut script),
        ShellName::Powershell => generate(Shell::PowerShell, &mut command, name, &mut script),
    }
    say!("{}", String::from_utf8_lossy(&script).trim_end());
}

/// The manual pages, `atomos.1` and `atomos-<command>.1` for every command
/// and every command of a command, written into `directory` -- made from the
/// parser itself, as the completion scripts are, so that a page never
/// describes what the parser does not take. The commands that are not for
/// people have none.
fn manual(directory: &Path) -> Result<()> {
    use clap::CommandFactory as _;
    clap_mangen::generate_to(with_operands_shown(Cli::command()), directory)
        .with_context(|| format!("writing the manual pages into {}", directory.display()))
}

/// The command, its operands shown in every command for people. `--help`
/// leaves out the operands of a command whose usage line names them already
/// (`atomos vault set [OPTIONS] [CONFIG] <ENTRY>`); a manual page lists each
/// with what it is, as a page's OPTIONS section does.
fn with_operands_shown(command: clap::Command) -> clap::Command {
    let hidden: Vec<clap::Id> = command
        .get_positionals()
        .filter(|operand| operand.is_hide_set())
        .map(|operand| operand.get_id().clone())
        .collect();
    let command = hidden.into_iter().fold(command, |command, id| {
        command.mut_arg(id, |operand| operand.hide(false))
    });
    let names: Vec<String> = command
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set())
        .map(|sub| sub.get_name().to_owned())
        .collect();
    names.into_iter().fold(command, |command, name| {
        command.mut_subcommand(name, with_operands_shown)
    })
}

/// Where results are kept between builds when nothing says otherwise.
///
/// The user's cache directory, by the convention every other tool on the
/// machine follows: a cache is something the operating system may clear, and
/// putting it where the operating system expects is what makes that true. A
/// variable that is empty or not an absolute path says nothing, which is what
/// that convention says too.
///
/// # Errors
///
/// When neither says where the user's cache is. Not the temporary directory
/// instead: a name there that every user can predict is one another user can
/// make first, and fill with results this build would then serve.
pub(crate) fn default_cache() -> Result<PathBuf> {
    cache_under(std::env::var_os("XDG_CACHE_HOME"), std::env::var_os("HOME"))
}

/// A size `--cache-size` or `ATOMOS_CACHE_SIZE` gives, in bytes, as a
/// configuration writes one: `80GiB`, never nothing.
fn a_cache_size(text: &str) -> Result<u64, String> {
    use atomos_config::schema::units::Size;
    text.parse::<Size>()
        .map(|size| size.bytes())
        .map_err(|error| error.to_string())
}

/// How much the cache may keep: what `--cache-size` said, or
/// `ATOMOS_CACHE_SIZE` where it said nothing, or the tool's own (Q-213).
fn cache_ceiling(said: Option<u64>) -> Result<u64> {
    ceiling_from(said, std::env::var_os("ATOMOS_CACHE_SIZE"))
}

/// [`cache_ceiling`], from what the flag and the variable say.
fn ceiling_from(said: Option<u64>, variable: Option<std::ffi::OsString>) -> Result<u64> {
    match (said, variable) {
        (Some(bytes), _) => Ok(bytes),
        (None, Some(variable)) => {
            let text = variable.to_string_lossy();
            a_cache_size(&text).map_err(|why| anyhow::anyhow!("ATOMOS_CACHE_SIZE={text}: {why}"))
        }
        (None, None) => Ok(atomos_cache::CEILING),
    }
}

/// Where results are kept: where `--cache` says, or [`default_cache`].
///
/// As an absolute path: the sandbox binds the package cache in from inside a
/// tree it has moved into, where a relative path names nothing.
fn cache_root(named: Option<&PathBuf>) -> Result<PathBuf> {
    match named {
        Some(named) => std::path::absolute(named)
            .with_context(|| format!("finding where the cache {} is", named.display())),
        None => default_cache(),
    }
}

/// [`default_cache`], from what the two variables say.
fn cache_under(
    cache_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Result<PathBuf> {
    let absolute = |value: Option<std::ffi::OsString>| {
        value.map(PathBuf::from).filter(|path| path.is_absolute())
    };
    let base = absolute(cache_home)
        .or_else(|| absolute(home).map(|home| home.join(".cache")))
        .context(
            "neither XDG_CACHE_HOME nor HOME says where this user's cache is; --cache names a \
             directory for it",
        )?;
    // The root of all four -- `steps`, `blobs`, `packages`, `sandbox` -- which
    // the cache and the sandbox name for themselves.
    Ok(base.join("atomos"))
}

/// The directory the configuration lives in, which is where the files it
/// refers to are.
///
/// A configuration and the files it ships travel together, so this is a
/// property of the path the command was given rather than anything
/// configurable.
fn sources_beside(config: &Path) -> Sources {
    Sources::new(directory_of(config))
}

/// The directory a configuration is in: `.` for one named without a
/// directory, whose parent is the empty path rather than none -- and a command
/// asked to run in the empty path does not run at all.
fn directory_of(config: &Path) -> &Path {
    match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// What a configuration keeps beside itself, by its own name with another
/// ending: `atomos.project.yaml` keeps `atomos.project.vault` and
/// `atomos.project.keys` -- and the configuration the prober is built from,
/// its own.
fn beside(configuration: &Path, ending: &str) -> PathBuf {
    configuration.with_extension(ending)
}

/// What `atomos init` is told.
#[derive(Debug, clap::Args)]
struct InitArguments {
    /// Where: the working directory where none is named.
    directory: Option<PathBuf>,
    /// Your name as the project's first administrator: letters, digits and
    /// hyphens. The login's name where none is given.
    #[arg(long)]
    administrator: Option<String>,
    /// Write the project's recovery key to this file, which must not be
    /// there, rather than print it: it is kept nowhere else.
    #[arg(long)]
    recovery_key_file: Option<PathBuf>,
}

/// `atomos init`, with what it is told.
fn founded(arguments: &InitArguments, yes: bool, output: &Output) -> Result<()> {
    init::init(
        arguments.directory.as_deref(),
        (
            arguments.administrator.as_deref(),
            arguments.recovery_key_file.as_deref(),
        ),
        yes,
        output,
    )
}

/// What `atomos test` is told.
#[derive(Debug, clap::Args)]
struct TestArguments {
    /// The image, or a configuration: told apart by what the file is,
    /// never by its name. The one `*.atomos.yaml` in the working directory
    /// where none is named.
    file: Option<PathBuf>,

    /// The image's memory, in mebibytes. Defaults to 3.5 GiB and twice its
    /// UKI's size.
    #[arg(long)]
    memory: Option<u64>,

    /// Where the prober is built and kept, with every other build's
    /// results. Defaults to the user cache.
    #[arg(long)]
    cache: Option<PathBuf>,

    /// How much the cache may keep, all of it together: a size, `80GiB`.
    /// Defaults to `ATOMOS_CACHE_SIZE`, and without it to 50GiB (Q-213).
    #[arg(long, value_parser = a_cache_size)]
    cache_size: Option<u64>,

    /// The init the prober is built with. Defaults to `atomos-init`
    /// beside this program.
    #[arg(long)]
    init: Option<PathBuf>,

    /// The daemon laid over the image and over the prober. Defaults to
    /// `atomos-testd` beside this program.
    #[arg(long)]
    testd: Option<PathBuf>,

    /// A report of the test for a CI to read: `junit=<file>` writes
    /// JUnit's XML to that file, whether every claim held or not.
    #[arg(long, value_name = "FORMAT=FILE")]
    report: Option<testing::Report>,

    /// Leave out what the test does to the machine once every claim held
    /// (Q-187) -- `breaking`, the image booted again to break each claim and
    /// ask it, mend it and ask it again (Q-239); `disturbing`, all of it, or
    /// one of `time`, `cables`, `provider`, `air`, `dhcp`, `dns`, `disk`,
    /// `reset` and `reboot` -- or claims, which neither
    /// machine asks: one by its id (`tests:nightly-check`), or every claim
    /// whose id begins so where it ends in `:` or `/` (`time:nts_audited/`).
    /// Given again for each.
    #[arg(long = "leave-out", value_name = "WHAT")]
    leave_out: Vec<testing::LeftOut>,

    /// Claims the breaking run answers and does not break -- one by its id,
    /// or every claim whose id begins so where it ends in `:` or `/`
    /// (`firewall:answers/`) -- for a run that leaves to another the proof
    /// that they can fail. Given again for each; refused with `--leave-out
    /// breaking`.
    #[arg(long = "unbroken", value_name = "CLAIMS")]
    unbroken: Vec<testing::Unbroken>,

    /// For an image whose vault opens at boot: the vault it was built
    /// with, which the test opens a copy of under a passphrase of its own
    /// -- the vault's own is asked for. A configuration's is the one
    /// beside it.
    #[arg(long)]
    vault: Option<PathBuf>,

    /// For a configuration: the program that opens its vault at boot.
    /// Defaults to `atomos-keyring` beside this program.
    #[arg(long)]
    keyring: Option<PathBuf>,

    /// For a configuration: the program that keeps its domain pointing at
    /// the machine. Defaults to `atomos-dyndns` beside this program.
    #[arg(long)]
    dyndns: Option<PathBuf>,

    /// The program that looks at a pool's disks before the machine creates
    /// it, for a configuration with a pool. Defaults to `atomos-pools` beside
    /// this program.
    #[arg(long)]
    pools: Option<PathBuf>,

    /// The keys directory: for a machine of a project, where its
    /// cryptographic material is kept, as for `atomos build`,
    /// `atomos.project.keys/<machine>/` by default; for an image, the one it
    /// was built with. Its
    /// `ca-root.crt` is what the sites of the internal CA's are asked by.
    #[arg(long)]
    keys: Option<PathBuf>,

    /// For a configuration: the settings of the one machine its image is
    /// built for, as for `atomos build`.
    #[arg(long)]
    settings: Option<PathBuf>,

    /// A device's own file, as wg-quick reads it, for the prober to stand on
    /// its network as that device: `vpn/camera=camera.conf`. Its key has to
    /// be the one the image lets in for it. Given again for each device.
    #[arg(long, value_name = "NETWORK/NAME=FILE")]
    peer: Vec<testing::Borrowed>,
}

/// Where a build reads from and writes to, where the command line said so:
/// each one absent is the default the build works out.
#[derive(Clone, Copy, Default)]
struct Where<'a> {
    /// The image.
    output: Option<&'a PathBuf>,
    /// The init that becomes PID 1.
    init: Option<&'a PathBuf>,
    /// The keyring that opens the vault at boot.
    keyring: Option<&'a PathBuf>,
    /// The program that keeps the domain.
    dyndns: Option<&'a PathBuf>,
    /// The program that looks at a pool's disks.
    pools: Option<&'a PathBuf>,
    /// The cache.
    cache: Option<&'a PathBuf>,
    /// How much it may keep, where `--cache-size` said.
    cache_size: Option<u64>,
    /// The cryptographic material kept between builds.
    keys: Option<&'a PathBuf>,
    /// The settings of the one machine the image is for.
    settings: Option<&'a PathBuf>,
    /// A PCR policy key made where the keys hold none
    /// (`--new-pcr-policy-key`): never otherwise, since a machine sealed to
    /// the one that was there opens nothing under another (decision 0065).
    new_policy_key: bool,
}

/// How a build takes its inputs: from the cache where it keeps them or
/// fetched again, and as they are now or as an earlier build's record names
/// them (Q-328).
#[derive(Debug, Clone, Copy)]
struct Inputs<'a> {
    /// Every step done again and everything fetched again (`--fresh`).
    fresh: bool,
    /// The record of an earlier build whose inputs this build takes.
    record: Option<&'a PathBuf>,
    /// How it takes the project's lock list.
    lock: lock::Taken<'a>,
}

impl Inputs<'_> {
    /// As they are now, from the cache where it keeps them -- and from the
    /// project's lock list, which the build adds to.
    const NOW: Inputs<'static> = Inputs {
        fresh: false,
        record: None,
        lock: lock::Taken::Kept,
    };
}

/// What a build is asked for: always the image that ships, and no other
/// (Q-185) -- and, for `--test`, its test once it is built.
#[derive(Debug, Clone, Copy)]
enum Wanted<'a> {
    /// The image.
    WhatShips,
    /// The image, then its test -- with the daemon a test lays over it, when
    /// it is not beside this program.
    ATest(Option<&'a PathBuf>),
}

/// What becomes PID 1 inside the image.
fn init_binary(named: Option<&PathBuf>) -> Result<Vec<u8>> {
    shipped_program(named, INIT)
}

/// One of the programs this tool ships for the target, by name.
///
/// They are this project's own, so they cannot come out of the image the way
/// the kernel and the stub do. They are looked for **beside this program**,
/// which is where a release puts them, and a flag says otherwise.
///
/// Each is checked before it is used, because the failure it would otherwise
/// cause happens on somebody else's machine, at boot, with no shell: a program
/// for another machine, or not a program at all, is refused here. What it
/// needs to start -- the loader and the libraries it is linked against,
/// Debian's (decision 0039) -- the build finds in the image.
pub(crate) fn shipped_program(named: Option<&PathBuf>, program: &str) -> Result<Vec<u8>> {
    let path = match named {
        Some(named) => named.clone(),
        None => std::env::current_exe()
            .with_context(|| format!("finding this program, to look for {program} beside it"))?
            .parent()
            .map(|beside| beside.join(program))
            .ok_or_else(|| anyhow::anyhow!("this program is not in a directory"))?,
    };

    let binary = std::fs::read(&path).with_context(|| {
        format!(
            "cannot read {program} at {}: a release puts it beside this program; a working copy \
             builds it with `cargo build -p {program} --release`, or --{} says where it is",
            path.display(),
            program.trim_start_matches("atomos-")
        )
    })?;

    if let Err(error) = atomos_image::elf::read(&binary) {
        anyhow::bail!(
            "{} is not usable: {error}. It runs on the machine the image is for -- build it with \
             `cargo build -p {program} --release`",
            path.display()
        );
    }
    Ok(binary)
}

/// What a release calls the program that becomes PID 1.
const INIT: &str = "atomos-init";

/// And the one that answers a test image's claims.
const TESTD: &str = "atomos-testd";

/// And the one that opens a machine's vault at boot and holds it.
const KEYRING: &str = "atomos-keyring";

/// And the one that keeps the instance's domain pointing at the machine.
const DYNDNS: &str = "atomos-dyndns";

/// What a release calls the program that looks at a pool's disks before the
/// machine creates it (Q-370).
const POOLS: &str = "atomos-pools";

#[cfg(test)]
mod tests {
    //! The one thing this program reads that is neither a configuration nor
    //! part of the image: the init it puts inside one.

    use super::{a_cache_size, cache_ceiling, cache_root, cache_under, ceiling_from};

    #[test]
    fn a_cache_named_from_here_is_named_from_anywhere() {
        let named = std::path::PathBuf::from("target/cache");
        let root = cache_root(Some(&named)).expect("found");
        assert!(root.is_absolute(), "{}", root.display());
        assert!(root.ends_with("target/cache"));
        let absolute = std::path::PathBuf::from("/var/cache/atomos");
        assert_eq!(cache_root(Some(&absolute)).expect("found"), absolute);
    }

    #[test]
    fn the_cache_goes_where_the_user_s_cache_is_and_nowhere_anybody_could_guess() {
        let given = |value: &str| Some(std::ffi::OsString::from(value));
        assert_eq!(
            cache_under(given("/var/cache/me"), given("/home/me")).expect("said"),
            std::path::Path::new("/var/cache/me/atomos")
        );
        // Empty, or not an absolute path, says nothing: not the directory
        // the command was run in.
        for unsaid in ["", "relative/cache"] {
            assert_eq!(
                cache_under(given(unsaid), given("/home/me")).expect("from HOME"),
                std::path::Path::new("/home/me/.cache/atomos")
            );
        }
        // And with neither, a refusal: a name in the temporary directory is
        // one another user can make first.
        let said = format!("{:#}", cache_under(None, given("")).expect_err("refused"));
        assert!(said.contains("--cache"), "{said}");
    }

    #[test]
    fn the_cache_keeps_what_its_flag_or_its_variable_says_or_fifty_gibibytes() {
        // Q-213: settable, the flag before the variable, the tool's own
        // without either -- a size as a configuration writes one.
        let given = |value: &str| Some(std::ffi::OsString::from(value));
        assert_eq!(a_cache_size("80GiB"), Ok(80 << 30));
        for refused in ["80GB", "80", "lots"] {
            let why = a_cache_size(refused).expect_err("not a size");
            assert!(why.contains("binary unit"), "{refused}: {why}");
        }
        assert!(a_cache_size("0GiB").is_err(), "nothing is no size");
        assert_eq!(
            ceiling_from(Some(1 << 30), given("80GiB")).expect("said"),
            1 << 30
        );
        assert_eq!(ceiling_from(None, given("80GiB")).expect("said"), 80 << 30);
        assert_eq!(ceiling_from(None, None).expect("the tool's"), 50 << 30);
        let said = format!(
            "{:#}",
            ceiling_from(None, given("80GB")).expect_err("refused")
        );
        assert!(said.starts_with("ATOMOS_CACHE_SIZE=80GB: "), "{said}");
        // What the build is given, read from where it reads it.
        assert_eq!(cache_ceiling(Some(7)).expect("said"), 7);
    }
}
