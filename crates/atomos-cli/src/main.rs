// SPDX-License-Identifier: Apache-2.0

//! The atomos command line.
//!
//! The only crate where `anyhow` may appear: it is the boundary where a typed
//! error becomes a message a person reads (§6).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use atomos_config::{expectations, inputs};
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
        } => validate(config, *show),
    }
}

fn validate(path: &PathBuf, show_expectations: bool) -> Result<()> {
    let display = path.display().to_string();
    let source = std::fs::read_to_string(path).with_context(|| format!("cannot read {display}"))?;

    // Three parts, in order: syntax, coherence, then inputs. The third is the
    // only one that looks at the machine, and it is why `validate` answers
    // "would this build run through here and now" rather than "is this text
    // well formed".
    let config = atomos_config::parse(&display, &source)?;
    inputs::check(&config, path)?;
    let claims = expectations::derive(&config);

    println!("{display}: valid");
    println!("  name:         {}", config.name.value);
    if let Some(description) = &config.description {
        println!("  description:  {description}");
    }
    println!("  packages:     {}", config.packages.len());
    println!("  users:        {}", config.users.len());
    println!("  expectations: {}", claims.len());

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
