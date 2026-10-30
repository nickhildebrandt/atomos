// SPDX-License-Identifier: Apache-2.0

//! The runtimes a build is pinned to (Q-168): read from the project's lock
//! file, `atomos.project.lock` beside its file, and where a runtime the
//! configuration's apps are built on is not pinned yet, its newest release
//! asked for -- its checksums verified against its project's key -- and
//! written there, for every build after this one to build on the same.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_engine::lock::{self, Lock};
use atomos_engine::runtimes::{self, Pinned};

/// Where a project's lock file is: beside the file it is the project of.
pub(crate) fn lock_beside(home: &Path) -> PathBuf {
    home.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(lock::FILE)
}

/// `material`, with the runtimes the apps of `config` are built on pinned in
/// the lock file beside `home` -- the newest asked for where one is not
/// pinned yet (Q-168) -- as a step of `route`. As it is where no app is
/// built.
///
/// # Errors
///
/// As [`pinned`].
pub(crate) fn pinning(
    config: &atomos_config::Config,
    home: &Path,
    material: atomos_engine::material::Material,
    route: &atomos_output::Route,
) -> Result<atomos_engine::material::Material> {
    if runtimes::wanted(config).is_empty() {
        return Ok(material);
    }
    let lock = lock_beside(home);
    let (pins, _) = route.step(
        format!("Pin the apps' runtimes in {}", lock.display()),
        || pinned(config, &lock),
    )?;
    Ok(material.pinning(pins))
}

/// The release each runtime `config` is built on is pinned to, from the lock
/// file at `at` -- asked of its project where it is not pinned yet, and
/// written there -- and whether the file was written.
///
/// # Errors
///
/// The lock file cannot be read or written, says what is no pin, or a
/// runtime's newest release cannot be asked for or does not hold up.
pub(crate) fn pinned(
    config: &atomos_config::Config,
    at: &Path,
) -> Result<(Vec<(String, Pinned)>, bool)> {
    let wanted = runtimes::wanted(config);
    if wanted.is_empty() {
        return Ok((Vec::new(), false));
    }
    let mut lock = match std::fs::read_to_string(at) {
        Ok(text) => Lock::read(&text).with_context(|| format!("reading {}", at.display()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Lock::default(),
        Err(error) => return Err(error).with_context(|| format!("reading {}", at.display())),
    };
    let fetch = runtimes::fetched;
    let mut written = false;
    let mut out = Vec::new();
    for runtime in wanted {
        let pin = if let Some(pin) = lock.runtime(runtime) {
            pin.clone()
        } else {
            let version = runtimes::newest(runtime, &fetch)
                .with_context(|| format!("asking which release of {runtime} is the newest"))?;
            let pin = runtimes::pin(runtime, &version, &fetch, std::time::SystemTime::now())
                .with_context(|| format!("pinning {runtime} {version}"))?;
            lock.pin(runtime, pin.clone());
            written = true;
            pin
        };
        out.push((runtime.to_owned(), pin));
    }
    if written {
        std::fs::write(at, lock.written()).with_context(|| format!("writing {}", at.display()))?;
    }
    Ok((out, written))
}
