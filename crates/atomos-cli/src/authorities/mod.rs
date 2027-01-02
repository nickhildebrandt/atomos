// SPDX-License-Identifier: Apache-2.0

//! The anchor and the cross-certificate that hold each organisation's
//! authority a project names to the project's domain
//! (D-20261224-1413-11; [`atomos_pki::organisation::Constrained`]): made
//! once by the first build that needs them and kept beside the project's
//! other keys, in [`DIRECTORY`], a file for each authority and domain --
//! as the internal CA's root's certificate is kept there -- so that every
//! later build of every machine binds the same two certificates and its
//! image is the same, byte for byte. The anchor's key is dropped once it
//! has signed: what is kept is public, and nothing can sign under the
//! anchor again. Another domain, or another authority, is another file.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow};
use atomos_config::project::authorities::Authority;
use atomos_config::project::authorities::now;
use atomos_config::schema::Config;
use atomos_pki::domain::ProjectDomain;
use atomos_pki::organisation::{self, Constrained};

/// The directory, beside the project's keys, the pairs are kept in.
pub(crate) const DIRECTORY: &str = "authorities";

/// The file `authority`'s pair for its domain is kept in, under
/// [`DIRECTORY`]: its fingerprint and the domain.
fn file(keys: &Path, authority: &Authority) -> PathBuf {
    keys.join(DIRECTORY).join(format!(
        "{}.{}.pem",
        authority.file_stem(),
        authority.domain
    ))
}

/// The organisation's authority and the domain of `authority`, read again
/// as the configuration read them.
fn read(authority: &Authority) -> Result<(organisation::Authority, ProjectDomain), Error> {
    let at = now();
    let read = organisation::Authority::read(&authority.certificate, at)
        .with_context(|| format!("reading the authority {}", authority.name))?;
    let domain = ProjectDomain::read(&authority.domain)
        .with_context(|| format!("reading the project's domain {}", authority.domain))?;
    Ok((read, domain))
}

/// Whether `config`, the machine's at `place`, names no organisation's
/// authority: one it names is refused, as `validate` and a build read it,
/// at its line of the project's file
/// ([`atomos_config::project::authorities::held_back`]).
///
/// # Errors
///
/// The refusal of the first authority the project names.
pub(crate) fn held_back(place: &crate::reading::Place, config: &Config) -> Result<(), Error> {
    let project = place.project().map_or_else(
        || place.file().display().to_string(),
        |file| file.display().to_string(),
    );
    atomos_config::project::authorities::held_back(config, &project)?;
    Ok(())
}

/// Each authority of `config` its pair, kept in `keys`: read where a build
/// made it before, and made and kept where none did -- the first build's
/// file stays where two make one at once, and both bind it. The files
/// made, for the build's summary.
///
/// # Errors
///
/// A kept file that is not the pair of its authority and domain -- which
/// is taken away by hand, and made anew by the next build -- or one that
/// cannot be read or written.
pub(crate) fn kept(config: &mut Config, keys: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut made = Vec::new();
    for authority in &mut config.authorities {
        let path = file(keys, authority);
        let (read, domain) = read(authority)?;
        if !path.exists() {
            let holding = format!("holding {} to {domain}", authority.name);
            let pair = read.constrained(&domain, now()).context(holding)?;
            made.extend(made_first(&keys.join(DIRECTORY), &path, &pair)?.then(|| path.clone()));
        }
        let reading = format!("reading {}", path.display());
        let text = std::fs::read_to_string(&path).context(reading)?;
        Constrained::read(&text, &read, &domain, now()).map_err(|why| {
            anyhow!(
                "{} is not the pair that holds {} to {domain}: {why}; take it away, and the next \
                 build makes it anew",
                path.display(),
                authority.name
            )
        })?;
        authority.constrained = Some(text);
    }
    Ok(made)
}

/// Each authority of `config` a pair made for the run and dropped with it:
/// a build of the recipes alone, which ships nothing
/// ([`crate::recipes::NothingShipped`]).
///
/// # Errors
///
/// What [`organisation::Authority::constrained`] refuses.
pub(crate) fn for_the_run(
    config: &mut Config,
    _: crate::recipes::NothingShipped,
) -> Result<(), Error> {
    for authority in &mut config.authorities {
        let (read, domain) = read(authority)?;
        let pair = read.constrained(&domain, now())?;
        authority.constrained = Some(pair.pem()?);
    }
    Ok(())
}

/// `pair` written at `path`, in `directory`, unless a file is there by
/// then: written whole and durable, never over another
/// ([`atomos_syscall_process::replacement::replace`],
/// [`Existing::Refused`](atomos_syscall_process::replacement::Existing::Refused)),
/// so that where two builds make one at once the first one's stands and
/// both bind it. Whether this one's stands.
fn made_first(directory: &Path, path: &Path, pair: &Constrained) -> Result<bool, Error> {
    use atomos_syscall_process::replacement::{self, Attributes, Existing};

    let making = format!("making {}", directory.display());
    std::fs::create_dir_all(directory).context(making)?;
    let pem = pair.pem()?;
    let kept = replacement::replace(
        path,
        Attributes::masked(0o644),
        Existing::Refused,
        |mut file| file.write_all(pem.as_bytes()),
    );
    match kept {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error).with_context(|| format!("keeping {}", path.display())),
    }
}

/// What a build's summary says of the anchors it made: a row each, naming
/// the file -- nothing appears unsaid -- in the section of what the build
/// made, begun here where `begun` says no key the project derives began it
/// ([`crate::derived::told`]). Nothing where it made none.
pub(crate) fn told(held: &[PathBuf], begun: bool, summary: &mut atomos_output::Summary) {
    if held.is_empty() {
        return;
    }
    if !begun {
        summary.section("Made by this build");
    }
    for file in held {
        summary.row([
            "authority anchor".to_owned(),
            format!(
                "an anchor holding an organisation's authority to the project's domain and its \
                 cross-certificate, made now and kept in {}",
                file.display()
            ),
        ]);
    }
}

#[cfg(test)]
mod tests;
