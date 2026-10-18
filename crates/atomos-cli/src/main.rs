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
use atomos_modulekit::Sources;
use atomos_output::{Output, say};
use clap::{Parser, Subcommand};

/// Build a bootable system image from one declarative file.
#[derive(Debug, Parser)]
// The crate's description is written for a reader of the workspace; the line
// under `atomos --help` is for whoever runs it.
#[command(
    name = "atomos",
    version,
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
        /// The configuration file to read.
        config: PathBuf,

        /// Also list the expectations the configuration implies.
        #[arg(long)]
        expectations: bool,

        /// Also list the steps a build would take, in order.
        #[arg(long)]
        plan: bool,
    },

    /// Write a raw disk image onto a device, with the progress on the screen:
    /// a boot stick from `output: [raw]` (Q-085).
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

    /// Print a configuration as it reads once its variables are resolved.
    ///
    /// The rendered text is what is checked, planned and built (§14b), and a
    /// configuration with a loop in it has lines its source does not: an error
    /// about line 40 of the rendered text is found here.
    Render {
        /// The configuration file to read.
        config: PathBuf,
    },

    /// Be the inside of a build sandbox. Not for people.
    ///
    /// The build starts a copy of this binary under this name, because only
    /// our own code may run between `unshare` and `pivot_root` (§15.4, §15.5).
    #[command(name = "__sandbox", hide = true)]
    Sandbox {
        /// The directory the build and the sandbox share.
        work: PathBuf,

        /// The program to run inside, and its arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Build the bootable image a configuration describes.
    Build {
        /// The configuration file to read.
        config: PathBuf,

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

        /// Where the cryptographic material this build produces is kept, and
        /// read from again so that an update keeps the machine's identity.
        /// Defaults to `<configuration>.keys` beside the configuration.
        #[arg(long)]
        keys: Option<PathBuf>,

        /// The settings of the one machine this image is for, when its wiring
        /// is known when it is built -- a machine that boots over the network,
        /// a virtual machine: its networks are bound to its sockets as the
        /// installer would bind them (Q-052).
        #[arg(long)]
        settings: Option<PathBuf>,

        /// Do every step again, and keep what they produce.
        #[arg(long)]
        fresh: bool,

        /// The same image with a serial console and the assertion daemon in
        /// it, for a harness that has to read what it says.
        #[arg(long = "test")]
        for_a_test: bool,

        /// The daemon that answers this image's own claims, for `--test`.
        /// Defaults to `atomos-testd` beside this program. Refused without
        /// `--test`, rather than ignored: an image without a daemon is not
        /// what somebody who named one asked for.
        #[arg(long, requires = "for_a_test")]
        testd: Option<PathBuf>,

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
    },

    /// Test an image: boot it beside a machine on every one of its networks,
    /// and ask every claim it carries.
    ///
    /// Any file a build wrote -- the UKI, or a disk in any of its formats --
    /// built here or elsewhere: what is asked travels in the image. One built
    /// with `--test` answers what is asked from inside it as well; one built
    /// without, only what is asked from its networks. Nothing is written to
    /// the image. Needs QEMU, its firmware and KVM; the machine on the other
    /// end of the wires, the prober, is built the first time.
    Test {
        /// The image.
        image: PathBuf,

        /// The image's memory, in mebibytes. Defaults to twice its UKI's size
        /// and a gibibyte.
        #[arg(long)]
        memory: Option<u64>,

        /// Where the prober is built and kept, with every other build's
        /// results. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// The init the prober is built with. Defaults to `atomos-init`
        /// beside this program.
        #[arg(long)]
        init: Option<PathBuf>,

        /// The daemon the prober is built with. Defaults to `atomos-testd`
        /// beside this program.
        #[arg(long)]
        testd: Option<PathBuf>,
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

/// A shell that can complete atomos's commands: every common one.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ShellName {
    Bash,
    Zsh,
    Fish,
    Elvish,
    Powershell,
    Nushell,
}

/// The things that can be done with a settings file.
#[derive(Debug, Subcommand)]
enum Machine {
    /// Read one, refuse one that contradicts itself, and say what it binds.
    ///
    /// The one verb that exists before the installer does, because a file
    /// written by hand -- which is how a PXE-booted machine gets its bindings --
    /// is a file somebody needs to be able to check.
    Check {
        /// The settings file.
        settings: PathBuf,
    },
}

/// The things that can be done to a vault.
#[derive(Debug, Subcommand)]
enum Secrets {
    /// Make a vault that does not exist yet.
    Init {
        /// The configuration whose secrets these are.
        config: PathBuf,
    },
    /// Put a secret in, or replace the one that is there.
    Set {
        /// The configuration whose secrets these are.
        config: PathBuf,
        /// The entry name, as `vault:<entry>` writes it.
        entry: String,
    },
    /// Take an entry out.
    Remove {
        /// The configuration whose secrets these are.
        config: PathBuf,
        /// The entry name.
        entry: String,
    },
    /// Show what is in a vault. No passphrase: the names are in the clear.
    List {
        /// The configuration whose secrets these are.
        config: PathBuf,
    },
    /// Make the internal CA: a root and two intermediates, the servers'
    /// intermediate's key into the vault, the rest beside the configuration's
    /// other keys -- the root's key never anywhere else.
    Ca {
        /// The configuration whose CA this is.
        config: PathBuf,
    },
    /// Make the server key of a `WireGuard` access: the private half into the
    /// vault, the public half beside the configuration's other keys.
    Wireguard {
        /// The configuration whose access this is.
        config: PathBuf,
        /// The network the access joins.
        network: String,
    },
}

mod build;
mod machine;
mod material;
mod placing;
mod reading;
mod testing;
mod validate;
mod vault;
mod write_image;

/// jemalloc rather than glibc's allocator, which kept about half of a build's
/// peak in memory the build had already freed: a package step frees a whole
/// tree at once ([decision 0020](../../../docs/decisions/0020-jemalloc.md),
/// measurement 0025).
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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
        Ok(()) => ExitCode::SUCCESS,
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

fn run(cli: &Cli, output: &Output) -> Result<()> {
    match &cli.command {
        Command::Validate {
            config,
            expectations,
            plan,
        } => validate::validate(config, *expectations, *plan, output),
        Command::Render { config } => render(config),
        Command::WriteImage {
            source,
            destination,
        } => write_image::write_image(source, destination, cli.yes, output),
        Command::Build {
            config,
            output: named,
            init,
            cache,
            keys,
            settings,
            fresh,
            for_a_test,
            testd,
            keyring,
            dyndns,
        } => build::build(
            config,
            &Where {
                output: named.as_ref(),
                init: init.as_ref(),
                keyring: keyring.as_ref(),
                dyndns: dyndns.as_ref(),
                cache: cache.as_ref(),
                keys: keys.as_ref(),
                settings: settings.as_ref(),
            },
            *fresh,
            if *for_a_test {
                Wanted::ATest(testd.as_ref())
            } else {
                Wanted::WhatShips
            },
            output,
            build::Afterwards::Told,
        ),
        Command::Test {
            image,
            memory,
            cache,
            init,
            testd,
        } => testing::test(
            image,
            &testing::Asked {
                memory: *memory,
                cache: cache.as_ref(),
                init: init.as_ref(),
                testd: testd.as_ref(),
            },
            output,
        ),
        Command::Completions { shell } => {
            completions(*shell);
            Ok(())
        }
        Command::Vault { what } => {
            let asking = vault::Asking::new(cli.yes);
            match what {
                Secrets::Init { config } => vault::create(config, &asking, output),
                Secrets::Set { config, entry } => vault::set(config, entry, &asking, output),
                Secrets::Remove { config, entry } => vault::remove(config, entry, &asking, output),
                Secrets::List { config } => vault::list(config, output),
                Secrets::Wireguard { config, network } => {
                    vault::wireguard(config, network, &asking, output)
                }
                Secrets::Ca { config } => vault::ca(config, &asking, output),
            }
        }
        Command::Settings { what } => match what {
            Machine::Check { settings } => machine::check(settings, output),
        },
        Command::Sandbox { work, command } => {
            atomos_engine::sandbox::inside(work, command).context("inside the build sandbox")
        }
    }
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
        .version(env!("CARGO_PKG_VERSION"))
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
        ShellName::Nushell => generate(
            clap_complete_nushell::Nushell,
            &mut command,
            name,
            &mut script,
        ),
    }
    say!("{}", String::from_utf8_lossy(&script).trim_end());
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
fn default_cache() -> Result<PathBuf> {
    cache_under(std::env::var_os("XDG_CACHE_HOME"), std::env::var_os("HOME"))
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
/// ending: `office-gateway.atomos.yaml` keeps `office-gateway.atomos.vault`
/// and `office-gateway.atomos.keys`.
fn beside(configuration: &Path, ending: &str) -> PathBuf {
    configuration.with_extension(ending)
}

/// Where a build reads from and writes to, where the command line said so:
/// each one absent is the default the build works out.
#[derive(Clone, Copy)]
struct Where<'a> {
    /// The image.
    output: Option<&'a PathBuf>,
    /// The init that becomes PID 1.
    init: Option<&'a PathBuf>,
    /// The keyring that opens the vault at boot.
    keyring: Option<&'a PathBuf>,
    /// The program that keeps the domain.
    dyndns: Option<&'a PathBuf>,
    /// The cache.
    cache: Option<&'a PathBuf>,
    /// The cryptographic material kept between builds.
    keys: Option<&'a PathBuf>,
    /// The settings of the one machine the image is for.
    settings: Option<&'a PathBuf>,
}

/// Which of the two images this run produces (Q-021).
#[derive(Debug, Clone, Copy)]
enum Wanted<'a> {
    /// What an operator gets.
    WhatShips,
    /// The same, with a serial console and the assertion daemon in it — which
    /// is where to find that daemon, when it is not beside this program.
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
/// cause happens on somebody else's machine, at boot, with no shell: there is
/// no loader and no library where these run, so a dynamically linked one
/// cannot start at all and the kernel says only that it could not run it.
fn shipped_program(named: Option<&PathBuf>, program: &str) -> Result<Vec<u8>> {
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
             builds it with `cargo build -p {program} --release --target {MUSL}`, or --{} says \
             where it is",
            path.display(),
            program.trim_start_matches("atomos-")
        )
    })?;

    if let Some(why) = not_an_init(&binary) {
        anyhow::bail!(
            "{} is not usable: {why}. It runs where there is no loader and no library, so it \
             has to be a static binary -- build it with `cargo build -p {program} --release \
             --target {MUSL}`",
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

/// The target `atomos-init` ships for: static, and against musl (§5).
const MUSL: &str = "x86_64-unknown-linux-musl";

/// Why a file cannot be the init, or `None` if nothing is wrong with it.
///
/// Two questions only, and both are about the file rather than about what it
/// does: is it an ELF executable for x86-64 -- 64-bit, little-endian, a program
/// rather than a library or an object, for that machine -- and does it ask for
/// an interpreter. A program that asks for one asks for a file the initramfs
/// does not have.
fn not_an_init(binary: &[u8]) -> Option<&'static str> {
    // Nothing here may read past the end of a file somebody handed us, and
    // nothing may read a file it could not understand as usable: every way of
    // running out of bytes is a refusal rather than a shrug.
    let Some(magic) = binary.get(..4) else {
        return Some("it is too short to be a binary");
    };
    if magic != b"\x7fELF" {
        return Some("it is not an ELF binary");
    }
    if binary.get(4) != Some(&2) {
        return Some("it is not a 64-bit binary");
    }
    if binary.get(5) != Some(&1) {
        return Some("it is not a little-endian binary");
    }

    let at = |offset: usize, width: usize| -> Option<u64> {
        let bytes = binary.get(offset..offset.checked_add(width)?)?;
        let mut value = 0u64;
        for (index, byte) in bytes.iter().enumerate() {
            value |= u64::from(*byte) << (index * 8);
        }
        Some(value)
    };

    // A position-independent program is a shared object by type, which is
    // what a static-pie build for musl is; an object file or a core is not
    // something to run.
    match at(0x10, 2) {
        Some(2 | 3) => {}
        Some(_) => return Some("it is not a program: an object file, or a core dump"),
        None => return Some("its header stops in the middle"),
    }
    // EM_X86_64. A binary for another machine is the failure this check is
    // here for: it would be found only by a machine that does not boot.
    if at(0x12, 2) != Some(62) {
        return Some("it is not a binary for x86-64");
    }

    // Where the program headers are, how large each one is, and how many.
    let Some(((offset, size), count)) = at(0x20, 8).zip(at(0x36, 2)).zip(at(0x38, 2)) else {
        return Some("its header stops in the middle");
    };

    let outside = "its program headers are outside the file";
    for index in 0..count {
        let Some(header) = index
            .checked_mul(size)
            .and_then(|from_start| offset.checked_add(from_start))
            .and_then(|at| usize::try_from(at).ok())
        else {
            return Some(outside);
        };
        // PT_INTERP: the program is asking for a loader by name.
        match at(header, 4) {
            Some(3) => {
                return Some("it asks for a dynamic loader, which an initramfs has none of");
            }
            Some(_) => {}
            None => return Some(outside),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    //! The one thing this program reads that is neither a configuration nor
    //! part of the image: the init it puts inside one.

    use super::{cache_root, cache_under, not_an_init};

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

    /// The first bytes of a 64-bit ELF, with room for one program header.
    fn elf(program_headers: &[u32]) -> Vec<u8> {
        let mut binary = vec![0u8; 0x40 + program_headers.len() * 56];
        binary[..4].copy_from_slice(b"\x7fELF");
        binary[4] = 2;
        binary[5] = 1;
        // ET_DYN, as a static-pie build is, for x86-64.
        binary[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        binary[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        binary[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        binary[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        let count = u16::try_from(program_headers.len()).expect("a few");
        binary[0x38..0x3a].copy_from_slice(&count.to_le_bytes());
        for (index, kind) in program_headers.iter().enumerate() {
            let at = 0x40 + index * 56;
            binary[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        }
        binary
    }

    #[test]
    fn a_static_binary_is_usable() {
        // PT_LOAD, PT_LOAD, PT_GNU_STACK: what a musl static binary looks like.
        assert_eq!(not_an_init(&elf(&[1, 1, 0x6474_e551])), None);
    }

    #[test]
    fn a_binary_that_asks_for_a_loader_is_not() {
        // PT_INTERP. An initramfs has no loader and no library in it, so this
        // fails at boot, on somebody else's machine, with no shell.
        let why = not_an_init(&elf(&[1, 3, 1])).expect("refused");
        assert!(why.contains("dynamic loader"), "{why}");
    }

    #[test]
    fn something_that_is_not_a_binary_at_all_says_so_first() {
        assert!(
            not_an_init(b"#!/bin/sh\n")
                .expect("refused")
                .contains("ELF")
        );
        assert!(
            not_an_init(b"").expect("refused").contains("too short"),
            "running out of bytes is a refusal rather than a shrug"
        );

        let mut thirty_two = elf(&[1]);
        thirty_two[4] = 1;
        assert!(
            not_an_init(&thirty_two)
                .expect("refused")
                .contains("64-bit"),
            "the stub this goes with is linuxx64"
        );
    }

    #[test]
    fn a_binary_for_another_machine_or_not_a_program_is_refused() {
        // A static aarch64 build of the init passes every other question and
        // fails only when a machine does not boot.
        for (offset, value, said) in [
            (0x12, 183u16, "x86-64"),
            (0x10, 1, "not a program"),
            (0x10, 4, "not a program"),
        ] {
            let mut other = elf(&[1]);
            other[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
            let why = not_an_init(&other).expect("refused");
            assert!(why.contains(said), "{why}");
        }
        let mut big = elf(&[1]);
        big[5] = 2;
        assert!(
            not_an_init(&big)
                .expect("refused")
                .contains("little-endian")
        );
        // An ET_EXEC program, as a static build without PIE is, is one.
        let mut executable = elf(&[1]);
        executable[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(not_an_init(&executable), None);
        // And the header cut off before the type.
        assert!(
            not_an_init(&elf(&[1])[..0x11])
                .expect("refused")
                .contains("middle")
        );
    }

    #[test]
    fn a_truncated_binary_is_refused_rather_than_read_past() {
        // A file that claims more program headers than it has. Nothing here
        // may panic on a file somebody handed it.
        let mut lying = elf(&[1]);
        lying[0x38..0x3a].copy_from_slice(&40u16.to_le_bytes());
        assert!(
            not_an_init(&lying)
                .expect("refused")
                .contains("outside the file")
        );
    }
}
