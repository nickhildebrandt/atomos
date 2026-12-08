// SPDX-License-Identifier: Apache-2.0

//! The runtimes a build is pinned to (Q-168): read from the project's lock
//! file, `atomos.project.lock` beside its file, and where a runtime the
//! configuration's apps are built on is not pinned yet, its newest release
//! asked for -- its checksums verified against its project's key -- and
//! written there, for every build after this one to build on the same. A
//! Rust app whose source has a toolchain file naming a release is pinned to
//! that one (Q-212), as `rust@<release>`, and handed it as its own.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_engine::lock::{self, Lock};
use atomos_engine::runtimes::{self, Pinned};

/// The release each Rust app's toolchain file names (Q-212), by the app's
/// name: `rust-toolchain.toml`, or an old `rust-toolchain`, in its source
/// beside the lock file at `at`. An app with none, or one saying `stable`,
/// is built on the newest.
///
/// # Errors
///
/// A toolchain file that cannot be read, or names a channel atomos does not
/// fetch.
fn named_toolchains(config: &atomos_config::Config, at: &Path) -> Result<Vec<(String, String)>> {
    let beside = at.parent().unwrap_or_else(|| Path::new("."));
    let mut out = Vec::new();
    for app in &config.apps {
        let rust = app
            .preset
            .as_ref()
            .is_some_and(|preset| preset.value == atomos_config::schema::Preset::Rust);
        let Some(source) = app.source.as_ref().filter(|_| rust) else {
            continue;
        };
        let folder = beside.join(&source.value.path.value);
        for file in ["rust-toolchain.toml", "rust-toolchain"] {
            let path = folder.join(file);
            let text = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| format!("reading {}", path.display()));
                }
            };
            if let Some(release) = runtimes::named_toolchain(&text)
                .map_err(|why| anyhow::anyhow!("{}: {why}", path.display()))?
            {
                out.push((app.name.value.clone(), release));
            }
            break;
        }
    }
    Ok(out)
}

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
    let mut wanted = runtimes::wanted(config);
    if wanted.is_empty() {
        return Ok((Vec::new(), false));
    }
    let named = named_toolchains(config, at)?;
    // The newest stable only where a Rust app wants it: one that names its
    // own release does not.
    let rust_apps = config
        .apps
        .iter()
        .filter(|app| {
            app.preset
                .as_ref()
                .is_some_and(|preset| preset.value == atomos_config::schema::Preset::Rust)
        })
        .count();
    if rust_apps > 0 && named.len() == rust_apps {
        wanted.remove("rust");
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
    for (app, release) in named {
        let key = format!("rust@{release}");
        let pin = if let Some(pin) = lock.runtime(&key) {
            pin.clone()
        } else {
            let pin = runtimes::pin("rust", &release, &fetch, std::time::SystemTime::now())
                .with_context(|| {
                    format!("pinning Rust {release}, which {app}'s toolchain names")
                })?;
            lock.pin(&key, pin.clone());
            written = true;
            pin
        };
        out.push((format!("rust:{app}"), pin));
    }
    if written {
        std::fs::write(at, lock.written()).with_context(|| format!("writing {}", at.display()))?;
    }
    Ok((out, written))
}

#[cfg(test)]
mod tests {
    use super::{lock_beside, pinned, pinning};

    /// A project with one Rust app, `tool`, built from `tool/` beside it --
    /// with `toolchain` as its toolchain file, where it has one -- and a
    /// lock file holding `locked`.
    fn project(case: &str, toolchain: Option<&str>, locked: &str) -> std::path::PathBuf {
        let at = std::env::temp_dir().join(format!("atomos-pins-{case}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(at.join("tool/src")).expect("a folder");
        if let Some(toolchain) = toolchain {
            std::fs::write(at.join("tool/rust-toolchain.toml"), toolchain).expect("written");
        }
        std::fs::write(at.join(atomos_engine::lock::FILE), locked).expect("written");
        at
    }

    fn config() -> atomos_config::Config {
        atomos_config::parse(
            "gw.yaml",
            "name: gw\napps:\n  - name: tool\n    description: d\n    source: { path: tool }\n    \
             preset: rust\n    build: cargo build\n    artifact: target/release/tool\n    \
             isolated: true\n",
        )
        .expect("it parses")
    }

    #[test]
    fn a_rust_app_is_pinned_to_the_release_its_toolchain_names() {
        let digest = "c".repeat(64);
        let at = project(
            "named",
            Some("[toolchain]\nchannel = \"1.80.0\"\n"),
            &format!("runtime\trust@1.80.0\t1.80.0\tsha256:{digest}\n"),
        );
        // Held already, and nothing else wanted: nothing fetched, nothing
        // written.
        let (pins, written) =
            pinned(&config(), &at.join(atomos_engine::lock::FILE)).expect("pinned");
        assert!(!written);
        assert_eq!(
            pins.iter()
                .map(|(key, pin)| (key.as_str(), pin.version.as_str()))
                .collect::<Vec<_>>(),
            [("rust:tool", "1.80.0")]
        );
        // `stable` is the newest, as the lock file holds it.
        let stable = project(
            "stable",
            Some("[toolchain]\nchannel = \"stable\"\n"),
            &format!("runtime\trust\t1.99.1\tsha256:{digest}\n"),
        );
        let (pins, _) = pinned(&config(), &stable.join(atomos_engine::lock::FILE)).expect("pinned");
        assert_eq!(
            pins.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(),
            ["rust"]
        );
        // A channel atomos does not fetch, said with the file.
        let nightly = project("nightly", Some("[toolchain]\nchannel = \"nightly\"\n"), "");
        let said = format!(
            "{:#}",
            pinned(&config(), &nightly.join(atomos_engine::lock::FILE)).expect_err("refused")
        );
        assert!(
            said.contains("tool/rust-toolchain.toml") && said.contains("stable releases"),
            "{said}"
        );
        for done in [at, stable, nightly] {
            let _ = std::fs::remove_dir_all(done);
        }
    }

    #[test]
    fn a_build_with_no_app_to_pin_asks_nothing_and_is_handed_on_as_it_was() {
        let plain = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
        let home = std::env::temp_dir().join("atomos-pins-nowhere/gw.yaml");
        assert_eq!(
            lock_beside(&home),
            std::env::temp_dir()
                .join("atomos-pins-nowhere")
                .join(atomos_engine::lock::FILE)
        );
        // No lock file is read where there is none to be had.
        assert_eq!(
            pinned(&plain, &lock_beside(&home)).expect("nothing to pin"),
            (Vec::new(), false)
        );
        let route = atomos_output::Output::new(false).route("Build gw");
        let material = pinning(
            &plain,
            &home,
            atomos_engine::material::Material::default(),
            &route,
        )
        .expect("handed on");
        assert_eq!(
            material.generated(),
            atomos_engine::material::Material::default().generated()
        );
    }

    #[test]
    fn the_runtimes_held_are_handed_to_the_build_beside_the_apps_that_name_none() {
        let digest = "c".repeat(64);
        let at = project(
            "handed",
            Some("[toolchain]\nchannel = \"1.80.0\"\n"),
            &format!(
                "runtime\trust@1.80.0\t1.80.0\tsha256:{digest}\nruntime\tbun\t1.3.0\tsha256:{digest}\n"
            ),
        );
        // A web app on Bun beside the Rust one: no toolchain file is looked for
        // in it.
        let both = atomos_config::parse(
            "gw.yaml",
            "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: \
             provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: wan\n    role: \
             consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             apps:\n  - name: tool\n    description: d\n    source: { path: tool }\n    \
             preset: rust\n    build: cargo build\n    artifact: target/release/tool\n    \
             isolated: true\n  - name: shop\n    description: d\n    source: { path: shop }\n    \
             preset: web\n    runtime: bun\n    build: bun build index.ts\n    artifact: dist\n    \
             start: index.js\n    isolated: false\n    port: 3000\n    reachable_from: [lan]\n\
             vault:\n  unlock: passphrase\n",
        )
        .expect("it parses");
        let route = atomos_output::Output::new(false).route("Build gw");
        let material = pinning(
            &both,
            &at.join("gw.yaml"),
            atomos_engine::material::Material::default(),
            &route,
        )
        .expect("pinned");
        let generated = material.generated();
        let version = |runtime: &str| generated.pinned(runtime).map(|pin| pin.version.clone());
        assert_eq!(version("rust:tool"), Some("1.80.0".to_owned()));
        assert_eq!(version("bun"), Some("1.3.0".to_owned()));
        let _ = std::fs::remove_dir_all(&at);
    }

    #[test]
    fn a_toolchain_file_or_a_lock_file_that_cannot_be_read_says_which() {
        // A folder where the toolchain file goes.
        let folder = project("folder", None, "");
        std::fs::create_dir(folder.join("tool/rust-toolchain.toml")).expect("a folder");
        let said = format!(
            "{:#}",
            pinned(&config(), &folder.join(atomos_engine::lock::FILE)).expect_err("unread")
        );
        assert!(
            said.starts_with(&format!(
                "reading {}",
                folder.join("tool/rust-toolchain.toml").display()
            )),
            "{said}"
        );
        // And one where the lock file goes.
        let locked = project("locked", Some("[toolchain]\nchannel = \"1.80.0\"\n"), "");
        let lock = locked.join(atomos_engine::lock::FILE);
        std::fs::remove_file(&lock).expect("removed");
        std::fs::create_dir(&lock).expect("a folder");
        let said = format!("{:#}", pinned(&config(), &lock).expect_err("unread"));
        assert!(
            said.starts_with(&format!("reading {}", lock.display())),
            "{said}"
        );
        for done in [folder, locked] {
            let _ = std::fs::remove_dir_all(done);
        }
    }
}
