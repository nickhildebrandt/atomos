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
use atomos_config::{advisories, expectations, inputs};
use atomos_engine::store::Cache;
use atomos_engine::upstream::Asked;
use atomos_modulekit::Sources;
use clap::{Parser, Subcommand};

/// A line of what a command says, on standard output.
///
/// A reader that stopped listening -- `atomos validate --expectations | head`
/// -- ends the command the way it ends every other tool, with the status a
/// shell reports for a pipe that closed, rather than a panic over the rest of
/// the report. Everything a command has to leave behind is in place before it
/// says anything, so nothing is lost by stopping there.
macro_rules! say {
    ($($line:tt)*) => {{
        use std::io::Write as _;
        if writeln!(std::io::stdout(), $($line)*).is_err() {
            std::process::exit(crate::THE_READER_IS_GONE);
        }
    }};
}

/// What a shell reports for a command a closed pipe stopped: 128 and the
/// signal's number, 13.
const THE_READER_IS_GONE: i32 = 141;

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

    /// Say more: once for what each part of a build took, twice for every
    /// key, command and request as well, three times for everything.
    /// `ATOMOS_LOG` takes a filter of its own, `atomos_oci=trace`.
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Say nothing but errors, and draw no progress.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check a configuration without building anything.
    Validate {
        /// The configuration file to read.
        config: PathBuf,

        /// Also print the expectations the configuration implies.
        #[arg(long)]
        expectations: bool,

        /// Also print the steps a build would take, in order.
        #[arg(long)]
        plan: bool,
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

        /// Where to write the image. Defaults to `<name>.efi` here, and to
        /// `<name>.qcow2` for `target: vm`.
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
}

mod material;
mod vault;
mod watch;

/// jemalloc rather than glibc's allocator, which kept about half of a build's
/// peak in memory the build had already freed: a package step frees a whole
/// tree at once ([decision 0020](../../../docs/decisions/0020-jemalloc.md),
/// measurement 0025).
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let verbosity = watch::Verbosity::of(cli.quiet, cli.verbose);
    let terminal = watch::on_a_terminal();
    let watching = watch::Watching::new(verbosity, terminal);
    // The inside of a sandbox is this program too, and logs nothing: its
    // standard error is how it speaks to the build that started it -- a
    // notice, or why it failed -- and that build logs it.
    let listening = match cli.command {
        Command::Sandbox { .. } => Ok(()),
        _ => watch::listen(verbosity, watching.above(), terminal),
    };
    let result = listening.and_then(|()| run(&cli, &watching));
    // Gone before anything is said, so that what is said is not drawn over.
    watching.done();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The chain is the message. Each layer added the context it had,
            // and printing only the outermost would throw away the line number
            // the parser worked to keep. Each cause is said once, by the layer
            // that returns it (§6).
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli, watching: &watch::Watching) -> Result<()> {
    match &cli.command {
        Command::Validate {
            config,
            expectations: show,
            plan,
        } => validate(config, *show, *plan),
        Command::Render { config } => render(config),
        Command::Build {
            config,
            output,
            init,
            cache,
            keys,
            fresh,
            for_a_test,
            testd,
        } => build(
            config,
            &Where {
                output: output.as_ref(),
                init: init.as_ref(),
                cache: cache.as_ref(),
                keys: keys.as_ref(),
            },
            *fresh,
            if *for_a_test {
                Wanted::ATest(testd.as_ref())
            } else {
                Wanted::WhatShips
            },
            watching,
        ),
        Command::Completions { shell } => {
            completions(*shell);
            Ok(())
        }
        Command::Vault { what } => match what {
            Secrets::Init { config } => vault::create(config),
            Secrets::Set { config, entry } => vault::set(config, entry),
            Secrets::Remove { config, entry } => vault::remove(config, entry),
            Secrets::List { config } => vault::list(config),
        },
        Command::Settings { what } => match what {
            Machine::Check { settings } => settings_check(settings),
        },
        Command::Sandbox { work, command } => {
            atomos_engine::sandbox::inside(work, command).context("inside the build sandbox")
        }
    }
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

/// Resolve every `vault:` reference against the vault beside the
/// configuration.
///
/// The names in a vault are stored in the clear precisely so that this can be
/// done without anybody typing a passphrase (master prompt section 20).
///
/// A vault that is **not there** is a note rather than an error: a
/// configuration is often read on a machine that is not the one holding its
/// secrets, and refusing would make `validate` useless there. What needs the
/// secret is the machine, through the vault's runtime half, which is not built
/// yet — and which is said as such.
///
/// A vault that **is** there and does not hold a name is an error: that is a
/// reference to something that does not exist, which is the same kind of
/// mistake as a network nobody declared.
///
/// Answers what to say about it, which the command says after its own first
/// line rather than before it.
fn secrets(display: &str, config: &atomos_config::Config, path: &Path) -> Result<Vec<String>> {
    let references = config.references();
    if references.is_empty() {
        return Ok(Vec::new());
    }
    // Names, not the places they are named: one secret two fields refer to is
    // one secret.
    let names = references
        .iter()
        .map(|reference| reference.entry)
        .collect::<std::collections::BTreeSet<_>>()
        .len();

    let beside = vault::beside(path);
    if !beside.exists() {
        return Ok(vec![
            format!(
                "  note: the configuration names {names} secret(s), and there is no vault at {}",
                beside.display()
            ),
            format!(
                "        the names would be checked against it without a passphrase; \
                 `atomos vault init {}` makes one",
                path.display()
            ),
        ]);
    }

    let held = vault::names(&beside)?;
    for reference in &references {
        if held.iter().any(|name| name == reference.entry) {
            continue;
        }
        anyhow::bail!(
            "{display}:{}: {}: the vault holds no entry called {:?}\n  \
             expected: one of the {} entr(ies) in {}\n  \
             found:    nothing of that name\n  \
             put it in with `atomos vault set {} {}`, or refer to one that is there",
            reference.at,
            reference.field,
            reference.entry,
            held.len(),
            beside.display(),
            display,
            reference.entry
        );
    }
    Ok(vec![format!(
        "  secrets:      {names} name(s), all in the vault"
    )])
}

/// Read a configuration, resolve it, and check it, the way `validate` does.
///
/// Both commands do this and neither may do it differently: a build that
/// checked less than `validate` would be a build that succeeds on a
/// configuration the check refuses (master prompt section 24).
///
/// **Resolution comes first** (§14b): the `variables` block is read out of the
/// file before anything else, every variable is resolved once — a literal, a
/// file, a command on the build machine — and the configuration is rendered with
/// the values. What is parsed, checked, planned and built is that rendered text,
/// so there is nothing left to look up anywhere behind this function.
fn checked(path: &Path) -> Result<(String, Read)> {
    let display = path.display().to_string();
    let source = hand_written(path)?;

    let (resolved, rendered) = resolved(path, &display, &source)?;
    let lines = Lines {
        display: display.clone(),
        rendered: rendered != source,
    };

    let config = atomos_config::parse(&display, &rendered).map_err(|error| lines.of(error))?;
    inputs::check(&config, path).map_err(|error| lines.of(error))?;
    let secrets = secrets(&display, &config, path).map_err(|error| lines.of(error))?;
    Ok((
        display,
        Read {
            config,
            variables: resolved,
            secrets,
            lines,
        },
    ))
}

/// A file a person writes, read as the text it has to be.
///
/// Where it is not UTF-8, the line and column of the first byte that is not:
/// the standard library says only that there is one somewhere, and a file
/// saved in another encoding is usually right but for one accented letter.
fn hand_written(path: &Path) -> Result<String> {
    let display = path.display();
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {display}"))?;
    String::from_utf8(bytes).map_err(|error| {
        let before = error
            .as_bytes()
            .get(..error.utf8_error().valid_up_to())
            .and_then(|valid| std::str::from_utf8(valid).ok())
            .unwrap_or_default();
        let line = before.matches('\n').count() + 1;
        let column = before
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .chars()
            .count()
            + 1;
        anyhow::anyhow!(
            "{display}:{line}:{column}: not UTF-8 from here -- saved in another encoding, or \
             not text at all; save it as UTF-8"
        )
    })
}

/// Whose lines the line numbers in an error are.
///
/// They are lines of the text that was parsed. When rendering changed the text
/// -- a loop wrote lines the source does not have -- that is not the file on
/// disk, and every error that can carry one says so: the parser's, and as much
/// the inputs', the vault's, the plan's and a step's, which all point into the
/// same text.
struct Lines {
    /// The configuration, as the commands name it.
    display: String,
    /// Whether rendering changed anything.
    rendered: bool,
}

impl Lines {
    /// The error, with the note when its lines are not the file's.
    fn of(&self, error: impl Into<anyhow::Error>) -> anyhow::Error {
        let error = error.into();
        if !self.rendered {
            return error;
        }
        let display = &self.display;
        error.context(format!(
            "{display} after its variables were resolved; `atomos render {display}` prints \
             the text the line numbers refer to"
        ))
    }
}

/// Resolve a configuration's variables and render it (§14b).
fn resolved(
    path: &Path,
    display: &str,
    source: &str,
) -> Result<(atomos_engine::variables::Resolved, String)> {
    let declared = atomos_config::schema::variables::block_of(display, source)?;
    // No context of its own: the error starts with the file, line and column
    // of the variable, and says which variable and what it was doing.
    let resolved = atomos_engine::variables::resolve(display, &declared, directory_of(path))?;
    let rendered = atomos_engine::variables::rendered(display, source, &resolved)?;
    Ok((resolved, rendered))
}

/// Print the rendered configuration, and nothing else, so it can be piped.
fn render(path: &Path) -> Result<()> {
    let display = path.display().to_string();
    let source = hand_written(path)?;
    let (_, rendered) = resolved(path, &display, &source)?;
    {
        use std::io::Write as _;
        if std::io::stdout().write_all(rendered.as_bytes()).is_err() {
            std::process::exit(THE_READER_IS_GONE);
        }
    }
    Ok(())
}

/// A configuration as a command has it: the model, and what filling it in took.
///
/// The second half is not decoration. A value that came from a command is an
/// input like a package version (§13), so it is printed, and a person who asks
/// why a machine says `v2.1.3` gets the command that said so.
struct Read {
    /// The configuration itself, rendered and checked.
    config: atomos_config::Config,
    /// Every variable, and where its value came from.
    variables: atomos_engine::variables::Resolved,
    /// What there is to say about the secrets it names.
    secrets: Vec<String>,
    /// Whose lines an error's line numbers are.
    lines: Lines,
}

/// Print every decision the configuration implies without saying so (§6a).
///
/// Always printed, never behind a flag: a derived decision that is only visible
/// to somebody who asked for it is a silent one for everybody else.
fn say_what_was_decided(config: &atomos_config::Config) {
    let decided = atomos_config::decisions::derive(config);
    say!("  decided:");
    for decision in &decided {
        say!(
            "    {:<20} {:<32} because {}",
            decision.about,
            decision.decided,
            decision.because
        );
    }
}

/// Print what the configuration says and nothing builds yet, when there is
/// anything: a field accepted and not acted on is a decision made silently
/// unless it is said (§6a). The build says the same as a warning.
fn say_what_is_not_built(config: &atomos_config::Config) {
    let unbuilt = atomos_config::unbuilt::derive(config);
    if unbuilt.is_empty() {
        return;
    }
    say!("  not built yet:");
    for part in &unbuilt {
        say!("    {:<20} {}", part.about, part.instead);
    }
}

/// Print what the resolution phase did, when it did anything.
fn say_what_was_resolved(resolved: &atomos_engine::variables::Resolved) {
    if resolved.how.is_empty() {
        return;
    }
    say!("  variables:    {}", resolved.how.len());
    for filled in &resolved.how {
        say!(
            "    {:<20} {:<28} from {}",
            filled.name,
            filled.value,
            filled.from
        );
    }
}

fn validate(path: &Path, show_expectations: bool, show_plan: bool) -> Result<()> {
    // Three parts, in order: syntax, coherence, then inputs. The third is the
    // only one that looks at the machine, and it is why `validate` answers
    // "would this build run through here and now" rather than "is this text
    // well formed".
    let (display, read) = checked(path)?;
    let config = &read.config;
    let claims = expectations::derive(config);

    // Everything that can still fail comes before the first line printed: a
    // source the build cannot read is found by reading it, the way the build
    // will, and a "valid" above that error would be the one line a script
    // looks for.
    let registry = atomos_modules::registry().context("building the module registry")?;
    let sources = sources_beside(path);
    // Against no material: validating makes no key, because a command that
    // reads a configuration should not leave a private key on the disk. A
    // generated key is therefore absent from this plan and present in the
    // build's, which is why the modules are told which of the two they are
    // planning for (`Generated::unknown`).
    let nothing_generated = atomos_modulekit::Generated::unknown();
    let aux = atomos_engine::plan::gather(config, &registry, &sources, &nothing_generated)
        .with_context(|| format!("{display}: reading what the build would read"))
        .map_err(|error| read.lines.of(error))?;
    let plan = atomos_engine::plan::derive(config, &registry, &aux)
        .with_context(|| format!("{display}: working out what a build would do"))
        .map_err(|error| read.lines.of(error))?;

    say!("{display}: valid");
    say!("  name:         {}", config.name.value);
    if let Some(description) = config.description.as_ref().map(|d| &d.value) {
        say!("  description:  {description}");
    }
    say!("  packages:     {}", config.packages.len());
    say!("  users:        {}", config.users.len());
    say!("  expectations: {}", claims.len());
    for line in &read.secrets {
        say!("{line}");
    }
    say_what_was_resolved(&read.variables);
    say_what_was_decided(config);
    say_what_is_not_built(config);

    // Printed always rather than only on request, because the count belongs
    // beside the others: a configuration that plans no steps builds nothing,
    // and that is worth seeing without asking for it.
    say!("  steps:        {}", plan.len());

    if show_plan {
        say!();
        for (index, planned) in plan.steps.iter().enumerate() {
            // The key is what the cache stores the result under, shortened to
            // its beginning: the whole thing is sixty-four characters and
            // nobody reads past the first few, while the full one is in the
            // manifest -- where the beginning is what finds it.
            let key = planned.key.to_string();
            say!(
                "  {:>3}. {:<14} {:<44} {}",
                index + 1,
                planned.module,
                planned.step.summary,
                &key[..12]
            );
        }
    }

    // Never an error, and never silent: whether a resolver answers depends on
    // the network the target will be on, and the build machine is somewhere
    // else. The same question is asked again on the machine itself, where the
    // answer means something.
    for advisory in advisories::gather(config) {
        let where_it_is = advisory.line.map_or_else(
            || advisory.field.clone(),
            |line| format!("{}:{line}", advisory.field),
        );
        say!();
        say!("  note: {}", advisory.noticed);
        say!("        from {where_it_is}; {}", advisory.because);
    }

    if show_expectations {
        say!();
        for claim in &claims {
            let origin = match claim.origin.line {
                Some(line) => format!("{}:{line}", claim.origin.field),
                None => format!("{} (default)", claim.origin.field),
            };
            say!(
                "  {:<34} level {:<5} from {origin}",
                claim.id,
                format!("{:?}", claim.level)
            );
        }
    }

    Ok(())
}

/// What a machine boots is named for what it is: a UKI, or a virtual machine's
/// disk.
fn default_output(config: &atomos_config::Config) -> PathBuf {
    PathBuf::from(format!(
        "{}.{}",
        config.name.value,
        if config.target_or_default() == atomos_config::schema::Target::Vm {
            "qcow2"
        } else {
            "efi"
        }
    ))
}

/// A sandbox of its own per build, in a directory beside the cache that every
/// build's sandbox shares (Q-077): what it materialises is a whole root
/// filesystem, and that belongs where the operating system may clear it rather
/// than in whatever directory somebody ran the build from.
///
/// With Debian's packages kept between builds and shared by all of them (§13) —
/// but not for a build told to be fresh: that is a build that distrusts what is
/// stored, and it fetches the base image again too.
fn sandbox_for(root: &Path, fresh: bool) -> Result<atomos_engine::sandbox::Sandbox> {
    let sandbox = atomos_engine::sandbox::Sandbox::new(root.join("sandbox"))
        .context("preparing the build sandbox")?;
    Ok(if fresh {
        sandbox
    } else {
        sandbox.with_packages(root.join("packages"))
    })
}

fn build(
    path: &Path,
    asked: &Where<'_>,
    fresh: bool,
    wanted: Wanted<'_>,
    progress: &dyn atomos_engine::progress::Progress,
) -> Result<()> {
    let Where {
        output,
        init,
        cache,
        keys,
    } = *asked;
    let (display, read) = checked(path)?;
    let config = &read.config;
    let init = init_binary(init)?;
    let testd = match wanted {
        Wanted::ATest(named) => Some(shipped_program(named, TESTD)?),
        Wanted::WhatShips => None,
    };

    let default = default_output(config);
    let target = output.unwrap_or(&default);
    a_file_can_go(target)?;
    let registry = atomos_modules::registry().context("building the module registry")?;

    // A build that is told to be fresh still keeps what it produces: the point
    // of it is to distrust what is stored, not to stop storing.
    let root = match cache {
        Some(cache) => cache.clone(),
        None => default_cache()?,
    };
    let store = if fresh {
        Cache::fresh(root.clone())
    } else {
        Cache::at(root.clone())
    }
    .context("opening the cache")?;

    // What the operator already has, before anything is built: a second image
    // of one machine is an update, and an update that rotates the identity
    // every client trusts is an update that breaks them all (§13).
    let kept_in = keys.cloned().unwrap_or_else(|| material::beside(path));
    let wanted = atomos_engine::material::Material::wanted(config);
    let given = material::given(&kept_in, &wanted)
        .with_context(|| format!("reading the material in {}", kept_in.display()))?;
    material::ready(&kept_in, &wanted)
        .with_context(|| format!("keeping the material in {}", kept_in.display()))?;

    let sandbox = sandbox_for(&root, fresh)?;
    // The material is kept before the image takes the place of the last one:
    // an image that trusts a key whose private half was never written is a
    // machine nobody can reach, and whatever is said or written about the
    // build afterwards -- a report into a closed pipe, a full disk for the
    // manifest -- must not be able to come between the two (§13).
    let records = Records::beside(target);
    let placed = into_place(target, |file| {
        let built = atomos_engine::build::build(
            config,
            &registry,
            &sources_beside(path),
            &sandbox,
            &store,
            atomos_engine::build::Delivery {
                init: &init,
                fitting: match &testd {
                    Some(testd) => atomos_engine::deliver::Fitting::Test { testd },
                    None => atomos_engine::deliver::Fitting::Shipped,
                },
                given: &given,
                variables: &read.variables.how,
                progress,
            },
            file,
        )
        // The file, so that where a step says it was declared -- a line and
        // a column -- is somewhere a person can go (§6).
        .with_context(|| format!("{display}: building the image"))
        .map_err(|error| read.lines.of(error))?;
        let written = material::keep(&kept_in, &built.material)
            .with_context(|| format!("keeping the material in {}", kept_in.display()))?;
        records.write(&built.manifest)?;
        Ok((built, written))
    });
    let (built, written) = match placed {
        Ok(done) => done,
        Err(error) => {
            records.abandon();
            return Err(error);
        }
    };
    records.place()?;

    say_what_was_built(&display, target, &read, &built, &records.record);

    // The second half of what this build delivers, said last and said plainly:
    // this is the only moment the private half exists anywhere the operator can
    // reach, and a build that wrote it silently is a build after which somebody
    // deletes a directory they needed (§6a, §13).
    if !built.material.is_empty() {
        say!("  keys:         {}", kept_in.display());
        for (name, _) in built.material.pairs() {
            let how = if built.material.fresh().iter().any(|made| made == name) {
                "made now -- this is the only copy of the private half"
            } else {
                "kept from an earlier build"
            };
            say!("    - {name}: {how}");
        }
        for path in &written {
            say!("    + {}", path.display());
        }
    }

    // Last, so that it is the line a person sees: an image whose packages are
    // older than the archive is an image somebody has to know about (Q-082).
    for warning in &built.warnings {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

/// What is written about an image, beside it and named after it, so that two
/// images built into one directory each keep their own (§13): the record of
/// the build, and the bill of materials made from it (Q-084, §12).
///
/// Both are written whole before the image takes its place and put beside it
/// right after, so that nothing said afterwards -- into a closed pipe, onto a
/// full disk -- can leave a new image beside the last one's record.
struct Records {
    record: PathBuf,
    sbom: PathBuf,
}

impl Records {
    fn beside(image: &Path) -> Self {
        Self {
            record: manifest_beside(image),
            sbom: about(image, ".spdx.json"),
        }
    }

    fn write(&self, manifest: &atomos_engine::manifest::Manifest) -> Result<()> {
        use std::io::Write as _;
        for (path, text) in [
            (&self.record, manifest.json()),
            (&self.sbom, atomos_engine::sbom::spdx(manifest)),
        ] {
            let partial = partial(path);
            made_new(&partial)?
                .write_all(text.as_bytes())
                .with_context(|| format!("cannot write {}", partial.display()))?;
        }
        Ok(())
    }

    fn abandon(&self) {
        let _ = std::fs::remove_file(partial(&self.record));
        let _ = std::fs::remove_file(partial(&self.sbom));
    }

    fn place(&self) -> Result<()> {
        std::fs::rename(partial(&self.record), &self.record).with_context(|| {
            format!(
                "the image is in place, and its record could not be put beside it at {}",
                self.record.display()
            )
        })?;
        std::fs::rename(partial(&self.sbom), &self.sbom).with_context(|| {
            format!(
                "the image and its record are in place, and its bill of materials could not \
                 be put beside them at {}",
                self.sbom.display()
            )
        })
    }
}

/// What a build says when it is done: what it stood on, what it did, what it
/// made, and the record of it beside the image.
fn say_what_was_built(
    display: &str,
    target: &Path,
    read: &Read,
    built: &atomos_engine::Built,
    record: &Path,
) {
    say!("{display}: built {}", target.display());
    say!("  base:         {}", built.base);
    if !built.release.is_empty() {
        say!(
            "  debian:       stable, which is {} for this build",
            built.release
        );
    }
    match &built.upstream {
        Asked::Nothing => {}
        Asked::Answered { source, .. } => say!("  archive:      {source}, asked now"),
        Asked::Remembered { source, .. } | Asked::Unknown { source, .. } => {
            say!("  archive:      {source}, NOT ANSWERED -- see the warning below");
        }
    }
    for line in &read.secrets {
        say!("{line}");
    }
    say_what_was_resolved(&read.variables);
    say_what_was_decided(&read.config);
    say!("  from base:    {} paths", built.from_base);
    say!(
        "  steps:        {} ran, {} from the cache",
        built.report.ran.len(),
        built.report.reused.len()
    );
    for summary in &built.report.ran {
        say!("    - {summary}");
    }
    for summary in &built.report.reused {
        say!("    = {summary}");
    }
    // Not a failure -- the image is there -- but not silence either: a build
    // that caches nothing looks exactly like one that is slow for a reason
    // nobody can see.
    for unstored in &built.report.unstored {
        eprintln!(
            "warning: {:?} was built but not kept: {}",
            unstored.summary, unstored.why
        );
    }
    say!(
        "  root:         {} paths, {} bytes",
        built.entries,
        built.root
    );
    say!("  bootable:     {} bytes", built.bytes);
    say!("  manifest:     {}", record.display());
    say!("  sbom:         {}", about(target, ".spdx.json").display());
}

/// Write an image beside where it goes, and put it there only once it is whole.
///
/// The image a build replaces is somebody's last working one: truncating it
/// before the build has succeeded would leave nothing at all when the build
/// fails. So it is written as `<image>.partial` in the same directory — the
/// same filesystem, so the rename is atomic — and renamed over the old one at
/// the end, or removed if the build did not finish.
fn into_place<T>(target: &Path, write: impl FnOnce(&mut std::fs::File) -> Result<T>) -> Result<T> {
    let partial = partial(target);
    let mut file = made_new(&partial)?;
    // On the disk before it has the name: a crash after the rename would
    // otherwise leave an image of the right name and no content where the last
    // working one was.
    let written = write(&mut file).and_then(|done| {
        file.sync_all()
            .with_context(|| format!("writing {} to the disk", partial.display()))?;
        Ok(done)
    });
    match written {
        Ok(done) => match std::fs::rename(&partial, target) {
            Ok(()) => Ok(done),
            Err(error) => {
                // Hundreds of megabytes nobody asked for, beside an image that
                // was not replaced.
                let _ = std::fs::remove_file(&partial);
                Err(error).with_context(|| format!("putting {} in place", target.display()))
            }
        },
        Err(error) => {
            let _ = std::fs::remove_file(&partial);
            Err(error)
        }
    }
}

/// Whether one file can take the place of what is at `target`.
///
/// Asked before anything is built, made or opened: a directory of that name
/// would otherwise refuse the image only at the rename that puts it in place,
/// after the whole build. A link to a directory is not one -- the rename
/// replaces the link.
fn a_file_can_go(target: &Path) -> Result<()> {
    if std::fs::symlink_metadata(target).is_ok_and(|found| found.is_dir()) {
        anyhow::bail!(
            "{} is a directory, and what goes there is one file: name the file, inside the \
             directory if that is where it belongs",
            target.display()
        );
    }
    Ok(())
}

/// Where a file is written until it is whole: beside it, under its name with
/// `.partial` after it -- the same filesystem, so that putting it in place is a
/// rename.
fn partial(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".partial");
    path.with_file_name(name)
}

/// A file made new at `path`.
///
/// Whatever has that name is the leftover of a build that did not finish --
/// or a link put there to have this written through it, which is why the name
/// is cleared and then made new rather than opened.
fn made_new(path: &Path) -> Result<std::fs::File> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("cannot remove {}", path.display()));
        }
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))
}

/// Where the record of an image goes: beside it, under its whole file name, so
/// that `gw.efi` and `gw.qcow2` in one directory do not share one.
fn manifest_beside(image: &Path) -> PathBuf {
    about(image, ".manifest.json")
}

/// A file about an image, beside it and named after its whole file name.
fn about(image: &Path, ending: &str) -> PathBuf {
    let mut name = image.file_name().unwrap_or_default().to_os_string();
    name.push(ending);
    image.with_file_name(name)
}

/// Read a settings file and say what it binds.
///
/// What it prints is the shape of the machine rather than the file's own text:
/// somebody checking a file they wrote by hand wants to know what it *means*,
/// and the file is right there to read.
fn settings_check(path: &Path) -> Result<()> {
    let written = hand_written(path)?;
    // Where the refusal is, the way every other error says it: file, line and
    // column (§6).
    let settings =
        atomos_settings::Settings::read(&written).map_err(|refused| match refused.position {
            Some((line, column)) => {
                anyhow::anyhow!("{}:{line}:{column}: {}", path.display(), refused.error)
            }
            None => anyhow::anyhow!("{}: {}", path.display(), refused.error),
        })?;

    say!("{}: usable settings", path.display());
    say!("  hostname:     {}", settings.hostname);
    say!(
        "  vault:        opened by {}",
        match settings.vault.by {
            atomos_settings::Key::Passphrase => "a passphrase on the console",
            atomos_settings::Key::Tpm => "the TPM, sealed to the boot measurements",
        }
    );

    if settings.networks.is_empty() {
        say!("  networks:     none bound yet");
    } else {
        say!("  networks:     {}", settings.networks.len());
        for wiring in &settings.networks {
            // The port's own name as well, because that is what a VLAN sits on
            // and the thing somebody is usually checking.
            let how = if wiring.tagged {
                match settings.port_is_called(&wiring.port) {
                    Some(native) => format!("tagged, on top of {native}"),
                    None => "tagged".to_owned(),
                }
            } else {
                "untagged, and the socket answers to this name".to_owned()
            };
            say!("    - {:<12} {} ({how})", wiring.name, wiring.port);
        }
    }

    if settings.storage.is_empty() {
        say!("  storage:      no pool bound yet");
    } else {
        say!("  storage:      {}", settings.storage.len());
        for pool in &settings.storage {
            let how = if pool.adopt {
                "adopted, not created"
            } else {
                "created here"
            };
            say!(
                "    - {:<12} {} disk(s), {how}: {}",
                pool.pool,
                pool.disks.len(),
                pool.disks.join(", ")
            );
        }
    }

    if let Some(layout) = &settings.layout {
        say!("  layout:       {layout}");
    } else {
        say!("  layout:       none recorded, so no storage was installed against it");
    }
    Ok(())
}

/// Where a build reads from and writes to, where the command line said so:
/// each one absent is the default the build works out.
#[derive(Clone, Copy)]
struct Where<'a> {
    /// The image.
    output: Option<&'a PathBuf>,
    /// The init that becomes PID 1.
    init: Option<&'a PathBuf>,
    /// The cache.
    cache: Option<&'a PathBuf>,
    /// The cryptographic material kept between builds.
    keys: Option<&'a PathBuf>,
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

    use super::{
        a_file_can_go, cache_under, hand_written, into_place, manifest_beside, not_an_init,
    };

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
    fn a_link_where_the_image_is_written_is_not_written_through() {
        // `<image>.partial` as a link to somebody's file: opened, the file would
        // have been overwritten with the image and the image renamed into a link.
        let directory =
            std::env::temp_dir().join(format!("atomos-place-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("made");
        let precious = directory.join("precious");
        std::fs::write(&precious, b"somebody's").expect("written");
        let target = directory.join("gw.efi");
        std::os::unix::fs::symlink(&precious, directory.join("gw.efi.partial")).expect("a link");

        into_place(&target, |file| {
            use std::io::Write as _;
            file.write_all(b"the image").map_err(Into::into)
        })
        .expect("placed");
        let image = std::fs::symlink_metadata(&target).expect("there");
        let kept = std::fs::read(&precious).expect("still there");
        let _ = std::fs::remove_dir_all(&directory);
        assert!(image.is_file(), "the image is a file, not a link");
        assert_eq!(kept, b"somebody's");
    }

    #[test]
    fn a_file_in_another_encoding_is_refused_where_it_stops_being_text() {
        let path = std::env::temp_dir().join(format!("atomos-latin1-{}.yaml", std::process::id()));
        std::fs::write(&path, b"schema: 2\nname: x\ndescription: caf\xe9\n").expect("written");
        let said = hand_written(&path).map_err(|error| format!("{error:#}"));
        let _ = std::fs::remove_file(&path);
        let said = said.expect_err("Latin-1 is not UTF-8");
        assert!(
            said.starts_with(&format!("{}:3:17: not UTF-8", path.display())),
            "{said}"
        );
    }

    #[test]
    fn only_a_directory_is_no_place_for_an_image() {
        let directory =
            std::env::temp_dir().join(format!("atomos-place-early-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(directory.join("out")).expect("made");
        std::fs::write(directory.join("last.efi"), b"the last image").expect("written");
        std::os::unix::fs::symlink(directory.join("out"), directory.join("link")).expect("a link");

        let said = a_file_can_go(&directory.join("out")).map_err(|error| format!("{error:#}"));
        let others =
            ["last.efi", "link", "new.efi"].map(|name| a_file_can_go(&directory.join(name)));
        let _ = std::fs::remove_dir_all(&directory);
        assert!(said.expect_err("refused").contains("is a directory"));
        for (name, other) in ["an image", "a link", "nothing"].iter().zip(others) {
            assert!(other.is_ok(), "{name} is replaced");
        }
    }

    #[test]
    fn an_image_that_cannot_be_put_in_place_leaves_nothing_behind() {
        // A directory made where the image goes while it was being built: the
        // rename fails, and the partial file goes with it.
        let directory =
            std::env::temp_dir().join(format!("atomos-place-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("made");
        let target = directory.join("gw.efi");

        let placed = into_place(&target, |file| {
            use std::io::Write as _;
            std::fs::create_dir_all(target.join("inside")).expect("made meanwhile");
            file.write_all(b"the image").map_err(Into::into)
        });
        let left = directory.join("gw.efi.partial").exists();
        let _ = std::fs::remove_dir_all(&directory);
        assert!(placed.is_err(), "a directory is not replaced by an image");
        assert!(!left, "and the partial image is gone");
    }

    #[test]
    fn a_build_that_fails_leaves_the_last_image_where_it_was() {
        let directory =
            std::env::temp_dir().join(format!("atomos-into-place-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("made");
        let image = directory.join("gw.efi");
        std::fs::write(&image, b"the last image that worked").expect("written");

        let failed: anyhow::Result<()> = into_place(&image, |file| {
            use std::io::Write as _;
            file.write_all(b"half of a new one")?;
            anyhow::bail!("the build stopped")
        });
        assert!(failed.is_err());
        assert_eq!(
            std::fs::read(&image).expect("there"),
            b"the last image that worked"
        );
        assert!(
            !directory.join("gw.efi.partial").exists(),
            "nothing half-written left"
        );

        into_place(&image, |file| {
            use std::io::Write as _;
            Ok(file.write_all(b"a new one")?)
        })
        .expect("built");
        assert_eq!(std::fs::read(&image).expect("there"), b"a new one");
        assert!(!directory.join("gw.efi.partial").exists());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_record_of_an_image_is_named_after_the_whole_image() {
        // gw.efi and gw.qcow2 in one directory are two images, and two records.
        assert_eq!(
            manifest_beside(std::path::Path::new("out/gw.efi")),
            std::path::Path::new("out/gw.efi.manifest.json")
        );
        assert_eq!(
            manifest_beside(std::path::Path::new("gw.qcow2")),
            std::path::Path::new("gw.qcow2.manifest.json")
        );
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
