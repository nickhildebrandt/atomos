// SPDX-License-Identifier: Apache-2.0

//! `atomos doc show [-p <path>] [--bill <bill>]...`: the project's release
//! document, as its model -- `atomos.doc/1`, canonical JSON (RFC 8785) --
//! on standard output ([decision
//! 0314](../../../../docs/decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md),
//! roadmap M14.1).
//!
//! `doc` is the noun the owner kept for the project's document (Q-318,
//! reconciliation R-69), and `show` the standard's verb for one thing in
//! full that changes nothing (CLI-001, CLI-010): the answer is a rendered
//! file, `model.json`'s bytes as they are, with no line end after them, so
//! that what a person stores is what its digest is taken of. The project is
//! scope, `-p` (CLI-022); each image's bill of materials is an input named
//! by `--bill` (CLI-024), read as the one reader of CycloneDX reads it
//! (decision 0281).
//!
//! The document is collected by [`collect`]'s collectors, each a function
//! from its source to its part; a part whose source is absent -- no bill
//! named -- is not in the model, and nothing in it names the absence.
//!
//! Each machine is bound before anything is said of it, by the one binding
//! `atomos validate`, `atomos protection show` and a build given no
//! `--keys` or settings file make ([`crate::claiming::bound`]), making
//! nothing: so its claims (chapter 30) and its protection matrix (chapter
//! 10) are what its image carries, never what it would carry unbound. The
//! machines are read together, once, as the project assembles them; a
//! finding held until acknowledged is reported (chapter 25), not refused.

mod collect;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_output::Output;

use crate::command_line::arguments::{DocShowArguments, Docs};

/// `atomos doc <verb>`.
pub(crate) fn command(what: &Docs, output: &Output) -> Result<(), Error> {
    match what {
        Docs::Show(arguments) => show(arguments, output),
    }
}

/// `atomos doc show`: the project read, every machine of it assembled,
/// each bill named read, the document collected and answered as its
/// canonical JSON.
fn show(arguments: &DocShowArguments, output: &Output) -> Result<(), Error> {
    let DocShowArguments { project, bills } = arguments;
    let file = crate::reading::found(project.as_deref())?;
    let route = output.route(format!(
        "Collect the release document of {}",
        file.display()
    ));
    let read = route.add("Read the project and every machine of it");
    let assembled = route.add("Assemble each machine");
    let binding = route.add("Bind each machine as a build given no --keys binds it");
    let billed = route.add("Read each bill of materials");
    let collected = route.add("Collect each part of the document");
    route.plan();
    let resolution = route.run(read, || crate::reading::resolution(&file))?;
    let machines = route.run(assembled, || resolution.assembled())?;
    let machines = route.run(binding, || bound(&file, resolution.project(), machines))?;
    let bills = route.run(billed, || read_bills(bills))?;
    let document = route.run(collected, || {
        collect::document(&collect::Sources {
            project: resolution.project(),
            machines: &machines,
            bills: &bills,
        })
    })?;
    atomos_output::answer(&document.canonical().context("writing the model")?);
    Ok(())
}

/// Each of `machines` of the project whose file is `file` bound by
/// [`crate::claiming::bound`] from the keys beside the project, with
/// nothing made, and what it claims.
fn bound(
    file: &Path,
    project: &atomos_config::project::Project,
    machines: Vec<crate::reading::Machine>,
) -> Result<Vec<(collect::Assembled, crate::claiming::Claimed)>, Error> {
    let directory = crate::program::directory_of(file);
    let mut out = Vec::new();
    for (entry, machine) in project.machines.iter().zip(machines) {
        let place = crate::reading::Place::Machine {
            project: file.to_owned(),
            name: machine.name.clone(),
            file: directory.join(entry.file()),
        };
        let display = place.file().display().to_string();
        let mut read = collect::Assembled {
            name: machine.name,
            config: machine.config,
            lagging: Vec::new(),
        };
        let (claimed, ()) = crate::claiming::bound(
            &display,
            &mut read,
            &crate::claiming::Binding::beside(&place, None),
            |_| Ok(()),
        )?;
        out.push((read, claimed));
    }
    Ok(out)
}

/// Every bill named, each read whole with the file it came from.
fn read_bills(named: &[PathBuf]) -> Result<Vec<collect::Bill>, Error> {
    named.iter().map(|path| read_bill(path)).collect()
}

/// The bill at `path`, read as atomos's own CycloneDX document.
fn read_bill(path: &Path) -> Result<collect::Bill, Error> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let document = atomos_security_documents::cyclonedx::read(&bytes)
        .and_then(|read| read.attributed(atomos_security_documents::evidence::Writer::Atomos))
        .with_context(|| format!("{}: no bill of materials", path.display()))?;
    Ok(collect::Bill {
        file: path.display().to_string(),
        sha512: hex::encode(atomos_cryptography::digest::content_sha512(&bytes)),
        document,
    })
}
