// SPDX-License-Identifier: Apache-2.0

//! Apps atomos builds (Q-253, Q-166): what runs is written, or a preset says
//! it; a preset has everything it builds from; and what only a build has --
//! a source, a build command, an artifact, a file to start -- means nothing
//! without one.

use super::Anchor;
use crate::error::{ConfigError, Contradiction};
use crate::schema::{App, Config, Preset, at as location};

/// Every check about apps atomos builds.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    for app in &config.apps {
        something_says_what_runs(path, app)?;
        only_a_preset_is_built(path, app)?;
        a_web_app_has_what_it_is_built_from(path, app)?;
        a_rust_app_has_what_it_is_built_from(path, app)?;
    }
    Ok(())
}

/// An app runs what `command` says, or what its preset sets.
fn something_says_what_runs(path: &str, app: &App) -> Result<(), ConfigError> {
    if app.command.is_some() || app.preset.is_some() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!("{:?} says nothing of what it runs", app.name.value),
        primary: Anchor {
            location: location(&app.name),
            field: "apps.name".to_owned(),
            note: "an app with no command and no preset".to_owned(),
        },
        related: Vec::new(),
        remedy: "write `command`, the program and its arguments; `preset: web` for an app \
                 atomos builds and its runtime runs; or `preset: rust` for one cargo builds"
            .to_owned(),
    }
    .at())
}

/// A source, a build command, an artifact and a file to start are what a
/// preset builds and runs; without one, nothing reads them.
fn only_a_preset_is_built(path: &str, app: &App) -> Result<(), ConfigError> {
    if app.preset.is_some() {
        return Ok(());
    }
    let written = [
        ("apps.source", app.source.as_ref().map(location)),
        ("apps.build", app.build.as_ref().map(location)),
        ("apps.test", app.test.as_ref().map(location)),
        ("apps.artifact", app.artifact.as_ref().map(location)),
        ("apps.start", app.start.as_ref().map(location)),
    ];
    let Some((field, Some(at))) = written.into_iter().find(|(_, at)| at.is_some()) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} says how it is built, and no preset builds it",
            app.name.value
        ),
        primary: Anchor {
            location: at,
            field: field.to_owned(),
            note: "read by a preset alone".to_owned(),
        },
        related: Vec::new(),
        remedy: "write `preset: web` beside it -- a web app built on its runtime and run by it \
                 -- or `preset: rust`, an app cargo builds; or take what only a build has out: \
                 an app atomos does not build runs `command` as it is in the image"
            .to_owned(),
    }
    .at())
}

/// A Rust app is built from its source by its build command, on the Rust
/// project's toolchain, and leaves the program it runs: no runtime runs it.
fn a_rust_app_has_what_it_is_built_from(path: &str, app: &App) -> Result<(), ConfigError> {
    let Some(preset) = app
        .preset
        .as_ref()
        .filter(|preset| preset.value == Preset::Rust)
    else {
        return Ok(());
    };
    let missing = [
        (
            "source",
            app.source.is_none(),
            "where it is built from: `source: { path: . }`",
        ),
        (
            "build",
            app.build.is_none(),
            "how cargo builds it: `cargo build --release --locked --offline`",
        ),
        (
            "artifact",
            app.artifact.is_none(),
            "the program it leaves: `target/release/<name>`",
        ),
    ];
    let contradiction = |problem: String, remedy: String| {
        Contradiction {
            path: path.to_owned(),
            problem,
            primary: Anchor {
                location: location(preset),
                field: "apps.preset".to_owned(),
                note: "built by cargo and run as its program".to_owned(),
            },
            related: Vec::new(),
            remedy,
        }
        .at()
    };
    if let Some((field, _, what)) = missing.into_iter().find(|(_, absent, _)| *absent) {
        return Err(contradiction(
            format!("the Rust app {:?} has no `{field}`", app.name.value),
            format!("write `{field}`: {what}"),
        ));
    }
    if let Some(runtime) = &app.runtime {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the Rust app {:?} names a runtime, {}, and runs on none",
                app.name.value,
                runtime.value.word()
            ),
            primary: Anchor {
                location: location(runtime),
                field: "apps.runtime".to_owned(),
                note: "a compiled program runs on its own".to_owned(),
            },
            related: Vec::new(),
            remedy: "take `runtime` out: cargo builds it on the Rust project's toolchain, \
                     and the program it leaves is what runs"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A web app is built from its source on a runtime atomos fetches -- Bun or
/// Node -- by its build command, leaves an artifact with a file to start, and
/// is a site, behind Caddy.
fn a_web_app_has_what_it_is_built_from(path: &str, app: &App) -> Result<(), ConfigError> {
    let Some(preset) = app
        .preset
        .as_ref()
        .filter(|preset| preset.value == Preset::Web)
    else {
        return Ok(());
    };
    let missing = [
        (
            "source",
            app.source.is_none(),
            "where it is built from: `source: { path: . }`",
        ),
        (
            "runtime",
            app.runtime.is_none(),
            "the runtime it is built and run on: `bun`",
        ),
        (
            "build",
            app.build.is_none(),
            "how it is built, as a shell runs it",
        ),
        (
            "artifact",
            app.artifact.is_none(),
            "what the build leaves that the image takes",
        ),
        (
            "start",
            app.start.is_none(),
            "the file under the artifact its runtime starts",
        ),
        (
            "port",
            app.port.is_none(),
            "where it listens, which Caddy serves it from",
        ),
    ];
    if let Some((field, _, what)) = missing.into_iter().find(|(_, absent, _)| *absent) {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!("the web app {:?} has no `{field}`", app.name.value),
            primary: Anchor {
                location: location(preset),
                field: "apps.preset".to_owned(),
                note: "built and run as a web app".to_owned(),
            },
            related: Vec::new(),
            remedy: format!("write `{field}`: {what}"),
        }
        .at());
    }
    if let Some(runtime) = app
        .runtime
        .as_ref()
        .filter(|runtime| !runtime.value.fetched())
    {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the web app {:?} is to run on {}, which atomos does not fetch",
                app.name.value,
                runtime.value.word()
            ),
            primary: Anchor {
                location: location(runtime),
                field: "apps.runtime".to_owned(),
                note: "the runtime a web app is built and run on".to_owned(),
            },
            related: Vec::new(),
            remedy: "write `runtime: bun` or `runtime: node`: the runtimes atomos fetches, \
                     each held to its project's keys (Q-206)"
                .to_owned(),
        }
        .at());
    }
    if let Some(proxied) = app.proxied.as_ref().filter(|proxied| !proxied.value) {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the web app {:?} says its port is opened as it is",
                app.name.value
            ),
            primary: Anchor {
                location: location(proxied),
                field: "apps.proxied".to_owned(),
                note: "a web app is always behind Caddy (Q-166)".to_owned(),
            },
            related: Vec::new(),
            remedy: "take `proxied: false` out: a web app is a site".to_owned(),
        }
        .at());
    }
    Ok(())
}
