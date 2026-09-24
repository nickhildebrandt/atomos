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
use atomos_modulekit::Sources;
use clap::{Parser, Subcommand};

/// Build a bootable system image from one declarative file.
#[derive(Debug, Parser)]
#[command(name = "atomos", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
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

    /// Be the inside of a build sandbox. Not for people.
    ///
    /// The build starts a copy of this binary under this name, because only
    /// our own code may run between `unshare` and `chroot` (§15.4, §15.5).
    #[command(name = "__sandbox", hide = true)]
    Sandbox {
        /// The directory the build and the sandbox share.
        work: PathBuf,

        /// The program to run inside, and its arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Build the root filesystem a configuration describes.
    Build {
        /// The configuration file to read.
        config: PathBuf,

        /// Where to write the image. Defaults to `<name>.squashfs` here.
        #[arg(long, short)]
        output: Option<PathBuf>,

        /// Where results are kept between builds. Defaults to the user cache.
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Do every step again, and keep what they produce.
        #[arg(long)]
        fresh: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The chain is the message. Each layer added the context it had,
            // and printing only the outermost would throw away the line number
            // the parser worked to keep.
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<()> {
    match &cli.command {
        Command::Validate {
            config,
            expectations: show,
            plan,
        } => validate(config, *show, *plan),
        Command::Build {
            config,
            output,
            cache,
            fresh,
        } => build(config, output.as_ref(), cache.as_ref(), *fresh),
        Command::Sandbox { work, command } => {
            atomos_engine::sandbox::inside(work, command).context("inside the build sandbox")
        }
    }
}

/// Where results are kept between builds when nothing says otherwise.
///
/// The user's cache directory, by the convention every other tool on the
/// machine follows: a cache is something the operating system may clear, and
/// putting it where the operating system expects is what makes that true.
fn default_cache() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("atomos").join("steps")
}

/// The directory the configuration lives in, which is where the files it
/// refers to are.
///
/// A configuration and the files it ships travel together, so this is a
/// property of the path the command was given rather than anything
/// configurable.
fn sources_beside(config: &Path) -> Sources {
    Sources::new(config.parent().unwrap_or(Path::new(".")))
}

/// Read a configuration and check it, the way `validate` does.
///
/// Both commands do this and neither may do it differently: a build that
/// checked less than `validate` would be a build that succeeds on a
/// configuration the check refuses (master prompt section 24).
fn checked(path: &PathBuf) -> Result<(String, atomos_config::Config)> {
    let display = path.display().to_string();
    let source = std::fs::read_to_string(path).with_context(|| format!("cannot read {display}"))?;
    let config = atomos_config::parse(&display, &source)?;
    inputs::check(&config, path)?;
    Ok((display, config))
}

fn validate(path: &PathBuf, show_expectations: bool, show_plan: bool) -> Result<()> {
    // Three parts, in order: syntax, coherence, then inputs. The third is the
    // only one that looks at the machine, and it is why `validate` answers
    // "would this build run through here and now" rather than "is this text
    // well formed".
    let (display, config) = checked(path)?;
    let claims = expectations::derive(&config);

    println!("{display}: valid");
    println!("  name:         {}", config.name.value);
    if let Some(description) = &config.description {
        println!("  description:  {description}");
    }
    println!("  packages:     {}", config.packages.len());
    println!("  users:        {}", config.users.len());
    println!("  expectations: {}", claims.len());

    // Derived here rather than only on request, because the count belongs
    // beside the others: a configuration that plans no steps builds nothing,
    // and that is worth seeing without asking for it.
    let registry = atomos_modules::registry().context("building the module registry")?;
    let sources = sources_beside(path);
    let aux = atomos_engine::plan::gather(&config, &registry, &sources)
        .context("reading what the build would read")?;
    let plan = atomos_engine::plan::derive(&config, &registry, &aux)
        .context("working out what a build would do")?;
    println!("  steps:        {}", plan.len());

    if show_plan {
        println!();
        for (index, planned) in plan.steps.iter().enumerate() {
            // The key is what the cache stores the result under, shortened:
            // the whole thing is sixty-four characters and nobody reads past
            // the first few, while the full one is in the manifest.
            println!(
                "  {:>3}. {:<14} {:<44} {}",
                index + 1,
                planned.module,
                planned.step.summary,
                &planned.key.to_string()[7..19]
            );
        }
    }

    // Never an error, and never silent: whether a resolver answers depends on
    // the network the target will be on, and the build machine is somewhere
    // else. The same question is asked again on the machine itself, where the
    // answer means something.
    for advisory in advisories::gather(&config) {
        let where_it_is = advisory.line.map_or_else(
            || advisory.field.clone(),
            |line| format!("{}:{line}", advisory.field),
        );
        println!();
        println!("  note: {}", advisory.noticed);
        println!("        from {where_it_is}; {}", advisory.because);
    }

    if show_expectations {
        println!();
        for claim in &claims {
            let origin = match claim.origin.line {
                Some(line) => format!("{}:{line}", claim.origin.field),
                None => format!("{} (default)", claim.origin.field),
            };
            println!(
                "  {:<34} level {:<5} from {origin}",
                claim.id,
                format!("{:?}", claim.level)
            );
        }
    }

    Ok(())
}

fn build(
    path: &PathBuf,
    output: Option<&PathBuf>,
    cache: Option<&PathBuf>,
    fresh: bool,
) -> Result<()> {
    let (display, config) = checked(path)?;

    let default = PathBuf::from(format!("{}.squashfs", config.name.value));
    let target = output.unwrap_or(&default);
    let registry = atomos_modules::registry().context("building the module registry")?;

    // A build that is told to be fresh still keeps what it produces: the point
    // of it is to distrust what is stored, not to stop storing.
    let store = if fresh {
        Cache::none()
    } else {
        Cache::at(cache.cloned().unwrap_or_else(default_cache)).context("opening the cache")?
    };

    // Written to a file rather than through memory: the image is the output,
    // and a build that held it twice would hold it for no reason.
    let mut file = std::fs::File::create(target)
        .with_context(|| format!("cannot write {}", target.display()))?;
    // A sandbox of its own per build, beside the cache: what it materialises is
    // a whole root filesystem, and that belongs where the operating system may
    // clear it rather than in whatever directory somebody ran the build from.
    let sandbox = atomos_engine::sandbox::Sandbox::new(
        cache.cloned().unwrap_or_else(default_cache).join("sandbox"),
    )
    .context("preparing the build sandbox")?;

    let built = atomos_engine::build::build(
        &config,
        &registry,
        &sources_beside(path),
        &sandbox,
        &store,
        &mut file,
    )
    .context("building the image")?;

    println!("{display}: built {}", target.display());
    println!("  base:         {}", built.base);
    println!("  from base:    {} paths", built.from_base);
    println!(
        "  steps:        {} ran, {} from the cache",
        built.report.ran.len(),
        built.report.reused.len()
    );
    for summary in &built.report.ran {
        println!("    - {summary}");
    }
    for summary in &built.report.reused {
        println!("    = {summary}");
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
    println!(
        "  image:        {} paths, {} bytes",
        built.entries, built.bytes
    );
    Ok(())
}
