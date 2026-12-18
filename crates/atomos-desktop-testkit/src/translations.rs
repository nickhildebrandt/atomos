// SPDX-License-Identifier: Apache-2.0

//! An app's translations, compiled for a test that shows it in a language.
//!
//! The harness's process has its messages in a locale of its own,
//! [`display::LOCALE`] (the C library translates nothing in `C.UTF-8`). A
//! test shows an app in a language by compiling that language's PO file
//! into the MO file of a directory of its own, as that locale's catalogue
//! of the app's domain, and binding the domain to the directory; the
//! language's plural rule comes with the catalogue. Binding a domain again
//! makes the C library read its catalogue again, so one process shows an
//! app in one language after another.

use std::io;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use crate::display;

/// What went wrong compiling a translation.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The PO file could not be read.
    #[error("{path} could not be read")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The PO file is not one.
    #[error("{path} is no PO file the catalogue reader takes")]
    Catalogue {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_gettext::Error,
    },
    /// The directory or the MO file could not be written.
    #[error("the compiled catalogue could not be written")]
    Unwritten(#[source] io::Error),
}

/// A PO file's catalogue, read.
///
/// # Errors
///
/// When the file cannot be read or is no PO file.
pub fn read(path: &Path) -> Result<atomos_gettext::Catalogue, Error> {
    let written = std::fs::read(path).map_err(|source| Error::Unreadable {
        path: path.to_owned(),
        source,
    })?;
    atomos_gettext::read(&written).map_err(|source| Error::Catalogue {
        path: path.to_owned(),
        source,
    })
}

/// A directory to bind a domain to, made under `under` -- an integration
/// test's `CARGO_TARGET_TMPDIR` (§5d rule 31) -- holding a PO file compiled
/// as the catalogue of the domain in [`display::LOCALE`].
///
/// # Errors
///
/// When the PO file cannot be read, or the directory cannot be written.
pub fn compiled(po: &Path, domain: &str, under: &Path) -> Result<TempDir, Error> {
    let catalogue = read(po)?;
    let directory = tempfile::Builder::new()
        .prefix("locale-")
        .tempdir_in(under)
        .map_err(Error::Unwritten)?;
    let messages = directory.path().join(display::LOCALE).join("LC_MESSAGES");
    std::fs::create_dir_all(&messages).map_err(Error::Unwritten)?;
    std::fs::write(messages.join(format!("{domain}.mo")), catalogue.mo())
        .map_err(Error::Unwritten)?;
    Ok(directory)
}
