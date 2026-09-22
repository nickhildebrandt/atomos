// SPDX-License-Identifier: Apache-2.0

//! Level three of the check step: the inputs the configuration refers to.
//!
//! Levels one and two ask whether the file is well formed and whether it
//! contradicts itself. Both are questions about the text. This one is not: it
//! resolves every path the configuration names and looks at it, so that a typo
//! in a source path fails in seconds rather than after `apt-get` has run.
//!
//! `atomos validate` is therefore deliberately not a pure text check. It
//! answers the question **"would this build run through, here and now"**.
//!
//! There is no switch to skip it, not even a loud one. A skip that reports
//! itself is still a skip, and the whole value of this level is that it
//! answers a question about the machine rather than about the text.
//!
//! The boundary that stays: [`crate::parse`] and
//! [`crate::expectations::derive`] remain pure and touch no filesystem. §13
//! requires a byte-identical expectation set from the same configuration, so
//! nothing here may reach the derivation.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::error::{ConfigError, Invalid, Location};
use crate::schema::Config;

/// Check every input the configuration names against the filesystem.
///
/// `config_path` is the configuration file itself; relative sources resolve
/// against its directory, because a configuration and the files it ships
/// travel together.
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub fn check(config: &Config, config_path: &Path) -> Result<(), ConfigError> {
    let base = config_path.parent().unwrap_or(Path::new("."));
    let display = config_path.display().to_string();

    for file in &config.files {
        let resolved = resolve(base, &file.from.value);
        let location = Location {
            line: file.from.defined.line(),
            column: file.from.defined.column(),
        };

        let metadata = match std::fs::metadata(&resolved) {
            Ok(metadata) => metadata,
            Err(error) => {
                return Err(Invalid {
                    path: display,
                    location,
                    field: "files.from".to_owned(),
                    problem: "the source is not there".to_owned(),
                    expected: "a readable file on the build machine".to_owned(),
                    found: format!("{}: {error}", resolved.display()),
                    remedy: "paths are relative to the configuration file. This is checked \
                             before anything is built, so the build has not started"
                        .to_owned(),
                }
                .at());
            }
        };

        if metadata.is_dir() {
            return Err(Invalid {
                path: display,
                location,
                field: "files.from".to_owned(),
                problem: "the source is a directory".to_owned(),
                expected: "a file".to_owned(),
                found: format!("{}", resolved.display()),
                remedy: "`files` copies one file to one path; a directory would need a rule \
                         for what happens to what is already there"
                    .to_owned(),
            }
            .at());
        }

        // The one case where an inherited default is genuinely dangerous. An
        // explicit setuid mode is visible in the configuration and reviewable;
        // an inherited one reaches the image without appearing anywhere.
        if file.mode.is_none() && metadata.mode() & 0o6000 != 0 {
            let bits = metadata.mode() & 0o7777;
            return Err(Invalid {
                path: display,
                location,
                field: "files.from".to_owned(),
                problem: "the source carries setuid or setgid and no mode is declared".to_owned(),
                expected: "an explicit `mode`, or a source without those bits".to_owned(),
                found: format!("{} is mode {bits:04o}", resolved.display()),
                remedy: "a privilege bit must not reach the image by inheritance. Write the \
                         mode you mean -- including the bit, if you mean it"
                    .to_owned(),
            }
            .at());
        }
    }

    Ok(())
}

/// Resolve a declared source against the configuration's directory.
///
/// An absolute path is taken as written. Level one already rejected anything
/// containing `..`, so nothing here can climb out.
///
/// A leading `./` is dropped, because the resolved path goes into an error
/// message and `config/./motd` reads like a mistake in the tool rather than
/// in the file.
fn resolve(base: &Path, declared: &str) -> PathBuf {
    let trimmed = declared.strip_prefix("./").unwrap_or(declared);
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return path.to_path_buf();
    }
    base.join(path)
}
