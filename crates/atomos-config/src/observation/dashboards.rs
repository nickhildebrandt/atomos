// SPDX-License-Identifier: Apache-2.0

//! People's dashboards, read from the project's repository and checked
//! (decision 0278 section 7): level three of the check step, which looks
//! at what the configuration names on the disk ([`crate::inputs`]).
//!
//! Each file a workload's `dashboards` names is read beside the file that
//! names it, through the one bounded read
//! (`atomos_syscall_process::bounded`) to
//! [`atomos_grafana::checked::LARGEST`] bytes -- a larger file refused,
//! read no further than a byte more --, and checked by
//! `atomos_grafana::checked` against the workload's own data sources and
//! the project's domain; a refusal is said at the
//! line of the YAML that names the file and at the JSON path inside it.
//! Two dashboards of one workload with one title, the generated one's
//! among them, are refused at the second: Grafana keeps one title once in
//! a folder.

use std::path::Path;

use atomos_grafana::checked::{self, Admission, Checked};
use atomos_syscall_process::bounded;

use super::Observed;
use crate::error::{Error, Invalid};
use crate::schema::at;

/// One person's dashboard, checked: its path as written, and the file.
#[derive(Debug, Clone)]
pub struct Read {
    /// Its path, as the configuration writes it.
    pub path: String,
    /// The file, checked.
    pub checked: Checked,
}

/// A refusal of `field`'s entry `written`, in `observed`'s file.
fn refused(
    observed: &Observed<'_>,
    written: &atomos_yaml::Spanned<String>,
    field: &str,
    (problem, found): (&str, String),
    remedy: &str,
) -> Error {
    Invalid {
        path: observed.file.to_owned(),
        location: at(written),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: "a dashboard of Grafana's classic model or of schema v2 that names the \
                   workload's own data sources alone"
            .to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// Every dashboard `observed` names, read from beside `base`, the file
/// that names it, and checked against its own data sources and the
/// project's `domain`.
///
/// # Errors
///
/// The first file that cannot be read, that a check refuses, or whose
/// title another dashboard of the workload has.
pub fn read(
    observed: &Observed<'_>,
    block: &str,
    base: &Path,
    domain: Option<&str>,
) -> Result<Vec<Read>, Error> {
    let field = format!("{block}.dashboards");
    let sources = observed.data_sources(domain.unwrap_or_default());
    let admission = Admission {
        sources: &sources,
        domain,
    };
    let mut titles = vec![(observed.name.to_owned(), None)];
    let mut out = Vec::new();
    for written in observed.dashboards {
        let resolved = base.join(&written.value);
        let bytes = contents(base, &resolved).map_err(|error| {
            refused(
                observed,
                written,
                &field,
                (
                    "the dashboard file cannot be read",
                    format!("{}: {}", resolved.display(), atomos_error::said(&error)),
                ),
                "a dashboard is a file of the project's, by its path from the file that names \
                 it; this is checked before anything is built",
            )
        })?;
        let checked = checked::read(&bytes, &admission).map_err(|error| {
            refused(
                observed,
                written,
                &field,
                (
                    "a dashboard file the check refuses",
                    format!("{}, {}", written.value, atomos_error::said(&error)),
                ),
                "a dashboard is input from a person and is held to what it may name and do \
                 (decision 0278 section 7): change the file where the check says, in Grafana \
                 or by hand, and take the JSON in again",
            )
        })?;
        if let Some((_, earlier)) = titles.iter().find(|(title, _)| title == checked.title()) {
            let with = earlier.as_ref().map_or_else(
                || "the workload's generated dashboard".to_owned(),
                |path: &String| path.clone(),
            );
            return Err(refused(
                observed,
                written,
                &field,
                (
                    "two dashboards of one title in one folder",
                    format!(
                        "{}: {:?}, the title of {with} too",
                        written.value,
                        checked.title()
                    ),
                ),
                "Grafana keeps one title once in a folder: give the dashboard a title of its own",
            ));
        }
        titles.push((checked.title().to_owned(), Some(written.value.clone())));
        out.push(Read {
            path: written.value.clone(),
            checked,
        });
    }
    Ok(out)
}

/// The bytes of the file at `path` under `base`, read through the one
/// bounded read (`atomos_syscall_process::bounded`) to what a dashboard may
/// take, so that a larger file is refused by its size and never read
/// whole: a regular file, where it leads to, within `base` -- a link out
/// of the repository, a pipe that never ends and a device are refused
/// before they are opened.
fn contents(base: &Path, path: &Path) -> Result<Vec<u8>, std::io::Error> {
    let resolved = path.canonicalize()?;
    if !resolved.starts_with(base.canonicalize()?) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "it leads to {}, outside the directory of the file that names it",
                resolved.display()
            ),
        ));
    }
    if !std::fs::metadata(&resolved)?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "it is no regular file",
        ));
    }
    let file = std::fs::File::open(&resolved)?;
    let most = u64::try_from(checked::LARGEST).unwrap_or(u64::MAX);
    bounded::read(file, most).map_err(std::io::Error::from)
}
