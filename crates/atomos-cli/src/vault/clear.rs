// SPDX-License-Identifier: Apache-2.0

//! What a project's vault says in the clear, read without opening it: the
//! names of its entries, their generations and the compartments it keeps
//! (decision 0060). No passphrase is asked for any of it.

use std::path::Path;

use atomos_error::{Context as _, Error};
use atomos_output::{Output, Summary};
use atomos_vault::compartment::Compartment;
use atomos_vault::project;

use super::{existing, read_vault};

/// Every name in a vault, without opening it.
///
/// No passphrase: the names are stored in the clear on purpose, so that this
/// and the check step can both answer "is that entry there" without anybody
/// typing anything.
///
/// # Errors
///
/// If the file cannot be read or is not a vault.
pub(crate) fn list(config: &Path, output: &Output) -> Result<(), Error> {
    let path = &existing(config)?;
    let route = output.route(format!("List {}", path.display()));
    let reading = route.add("Read the entry and compartment names, which are in the clear");
    route.plan();
    let (names, compartments) = route.run(reading, || {
        let written = read_vault(path)?;
        let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
        Ok::<_, Error>((
            sealed.names().map(str::to_owned).collect::<Vec<_>>(),
            sealed
                .compartments()
                .map(Compartment::name)
                .collect::<Vec<_>>(),
        ))
    })?;

    let mut summary = Summary::new(format!("Vault {}", path.display()));
    summary.row(["Entries", &names.len().to_string()]);
    if !names.is_empty() {
        summary.section("Names");
        for name in names {
            summary.line(name);
        }
    }
    // What atomos keeps of its own (Q-489): each compartment by its name,
    // which is in the clear, and nothing of what it holds.
    if !compartments.is_empty() {
        summary.section("Compartments");
        for compartment in compartments {
            summary.line(compartment);
        }
    }
    output.summary(&summary);
    Ok(())
}

/// Every name in a vault, for a caller that wants them rather than a report.
///
/// # Errors
///
/// If the file cannot be read or is not a vault.
pub(crate) fn names(path: &Path) -> Result<Vec<String>, Error> {
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    Ok(sealed.names().map(str::to_owned).collect())
}

/// The generations of each entry of the project's vault at `path`,
/// read in the clear as its names are (decision 0060 as amended
/// 2026-12-30): none where there is no vault.
///
/// # Errors
///
/// If the file is there and cannot be read or is not a project's vault.
pub(crate) fn generations(
    path: &Path,
) -> Result<atomos_config::workload::projection::Generations, Error> {
    if !path.exists() {
        return Ok(atomos_config::workload::projection::Generations::new());
    }
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    Ok(sealed
        .names()
        .filter_map(|name| sealed.generations(name).map(|kept| (name.to_owned(), kept)))
        .collect())
}

/// Every name in the vault at `path` and every compartment it keeps,
/// without opening it: both are in the clear.
///
/// # Errors
///
/// As [`names`].
pub(crate) fn names_and_compartments(
    path: &Path,
) -> Result<(Vec<String>, Vec<Compartment>), Error> {
    let written = read_vault(path)?;
    let sealed = project::read(&written).context(format!("reading {}", path.display()))?;
    Ok((
        sealed.names().map(str::to_owned).collect(),
        sealed.compartments().cloned().collect(),
    ))
}
