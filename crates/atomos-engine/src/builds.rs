// SPDX-License-Identifier: Apache-2.0

//! What a step builds (Q-252, Q-253): an app's source, built by its build
//! command in an environment of its own, and its artifact handed back.
//!
//! **An environment** is a tree made from the build's own base image -- the
//! Debian every image of this build starts as, and nothing a step did to it
//! -- with the runtime the app is built on at `/usr/local/bin`, fetched and
//! verified against its project's key (Q-168) or as the cache kept it, and
//! the source copied to `/src`. The build command runs there through a
//! shell (Q-252), in a sandbox of its own beside the build's -- a sandbox
//! knows which tree it last ran on -- with no network until Q-280 says how
//! it reaches one. **Only the artifact leaves**: the file or the folder the
//! app names, under `/src`. The environment is thrown away.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::SystemTime;

use atomos_modulekit::builds::{Builds, Request};
use atomos_modulekit::material::Pinned;
use atomos_modulekit::rootfs::{Content, Entry};
use atomos_modulekit::sources::Source;
use atomos_modulekit::{Rootfs, Sandbox};

use crate::runtimes;
use crate::store::Cache;

/// Where an environment has its runtime, and its copy of the source.
const RUNTIMES: &str = "/usr/local/bin";
const SOURCE: &str = "/src";

/// What a build command finds in its environment: the runtime first on its
/// path, a home, a language, and that nobody is there to answer a question.
const ENVIRONMENT: [(&str, &str); 4] = [
    ("PATH", "/usr/local/bin:/usr/bin:/bin"),
    ("HOME", "/root"),
    ("LANG", "C.UTF-8"),
    ("CI", "1"),
];

/// Fetching a file given where it is and how large it is at most.
pub type Fetch<'a> = dyn Fn(&str, u64) -> Result<Vec<u8>, String> + Sync + 'a;

/// What builds a step's app: the base image's tree, the cache the runtimes
/// are kept in, what fetches them, and the sandbox the builds run in, made
/// beside the build's own the first time one is needed.
pub struct Building<'a> {
    base: BTreeMap<String, Entry>,
    cache: &'a Cache,
    fetch: &'a Fetch<'a>,
    beside: &'a dyn Sandbox,
    sandbox: Mutex<Option<Box<dyn Sandbox + Send>>>,
    unkept: Mutex<Vec<crate::store::Unstored>>,
}

impl std::fmt::Debug for Building<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Building")
            .field("base", &self.base.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Building<'a> {
    /// Builds on `base`, the build's base image as a tree, its runtimes kept
    /// in `cache` and fetched by `fetch`, in a sandbox `beside` makes.
    #[must_use]
    pub fn new(
        base: &Rootfs,
        cache: &'a Cache,
        fetch: &'a Fetch<'a>,
        beside: &'a dyn Sandbox,
    ) -> Self {
        Self {
            base: base.entries().clone(),
            cache,
            fetch,
            beside,
            sandbox: Mutex::new(None),
            unkept: Mutex::new(Vec::new()),
        }
    }

    /// What it could not keep in the cache: a runtime fetched again next
    /// time, said with everything else a build could not keep.
    #[must_use]
    pub fn unkept(&self) -> Vec<crate::store::Unstored> {
        std::mem::take(
            &mut self
                .unkept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl Building<'_> {
    /// This, as a step's module is handed it.
    #[must_use]
    pub fn builds(&self) -> &dyn Builds {
        self
    }
}

impl Builds for Building<'_> {
    fn runtime(&self, runtime: &str, pin: &Pinned) -> Result<Vec<u8>, String> {
        if runtime != "bun" {
            return Err(format!("{runtime}: no runtime atomos fetches"));
        }
        if let Some(program) = self.cache.runtime(runtime, &pin.digest) {
            return Ok(program);
        }
        let fetched = runtimes::bun(
            &pin.version,
            Some(&pin.digest),
            self.fetch,
            SystemTime::now(),
        )
        .map_err(|error| error.to_string())?;
        // Never fatal: a cache that cannot keep it fetches it again.
        if let Err(why) = self
            .cache
            .keep_runtime(runtime, &pin.digest, &fetched.program)
        {
            self.unkept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(crate::store::Unstored {
                    summary: format!("{runtime} {}", pin.version),
                    why,
                });
        }
        Ok(fetched.program)
    }

    fn built(&self, request: &Request<'_>) -> Result<Vec<(String, Entry)>, String> {
        let (runtime, pin) = request.runtime;
        let program = self.runtime(runtime, pin)?;
        let mut tree = Rootfs::seeded(self.base.clone()).map_err(|error| error.to_string())?;
        let placed = |error: atomos_modulekit::rootfs::PathError| error.to_string();
        tree.put(
            &format!("{RUNTIMES}/{runtime}"),
            Entry::file(program, 0o755),
        )
        .map_err(placed)?;
        tree.put(SOURCE, Entry::directory(0o755)).map_err(placed)?;
        for (path, source) in request.source {
            let at = format!("{SOURCE}/{path}");
            match source {
                Source::File { contents, mode } => {
                    tree.put(&at, Entry::file(contents.clone(), mode & 0o7777))
                }
                Source::Directory { mode } => tree.put(&at, Entry::directory(mode & 0o7777)),
                Source::Symlink { target } => tree.link(&at, target),
            }
            .map_err(placed)?;
        }
        let environment: BTreeMap<String, String> = ENVIRONMENT
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        // The command, said under the step; what it says, in the log as it
        // says it, and its last lines again where it fails (Q-252).
        tracing::info!("building on {runtime} {}: {}", pin.version, request.command);
        let command = vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            format!("cd {SOURCE} || exit 1\n{}", request.command),
        ];
        {
            let mut sandbox = self
                .sandbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if sandbox.is_none() {
                *sandbox = Some(self.beside.sibling().map_err(|refusal| refusal.0)?);
            }
            let sandbox = sandbox.as_ref().ok_or("no sandbox to build in")?;
            sandbox
                .run(&mut tree, &[command], &environment)
                .map_err(|refusal| format!("the build: {}", refusal.0))?;
        }
        artifact(&tree, request.artifact)
    }
}

/// What the build left at `artifact`, under the source: a file by its own
/// name, or everything under a folder by its path below it.
fn artifact(tree: &Rootfs, artifact: &str) -> Result<Vec<(String, Entry)>, String> {
    let at = format!("{}/{artifact}", SOURCE.trim_start_matches('/'));
    let Some(entry) = tree.entries().get(&at) else {
        return Err(format!("the build left no {artifact} under its source"));
    };
    if !matches!(entry.content, Content::Directory) {
        let name = artifact.rsplit('/').next().unwrap_or(artifact);
        return Ok(vec![(name.to_owned(), entry.clone())]);
    }
    let prefix = format!("{at}/");
    Ok(tree
        .entries()
        .range(prefix.clone()..)
        .take_while(|(path, _)| path.starts_with(&prefix))
        .map(|(path, entry)| (path[prefix.len()..].to_owned(), entry.clone()))
        .collect())
}
