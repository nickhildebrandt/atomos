// SPDX-License-Identifier: Apache-2.0

//! The runtimes, fetched from their projects as a build fetches them
//! (Q-168), and an app built on one as a build builds it (Q-252): Bun's and
//! Node's newest release, and Rust's newest stable toolchain, asked of their
//! projects, their checksums or manifest held to the keys atomos carries, the
//! archives to the checksums they sign, and the files in them read out -- the
//! same release refused where a pin names another -- Rust's compiler run, and
//! a small app built by Bun, in the sandbox, in an
//! environment of the base image a build stands on, with no network. (One
//! built by Node, whose program needs a Debian package beside the base image,
//! is the modules' apt test's: a step installs that.)
//!
//! Like the sandbox's own test, this binary is **both halves** -- run with
//! the sentinel it is the inside of a sandbox -- so it has a `main` rather
//! than the usual harness.
//!
//! Behind the `network` feature, because the releases are the projects' and
//! the base image is a registry's. An ordinary test run needs no network.

use std::path::PathBuf;
use std::process::ExitCode;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_modulekit::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    tests()
}

/// Without the `network` feature there is nothing to run, and nothing to
/// say: every other run of the crate's test binaries -- its oracles' --
/// starts this one too.
#[cfg(not(feature = "network"))]
fn tests() -> ExitCode {
    ExitCode::SUCCESS
}

#[cfg(feature = "network")]
fn tests() -> ExitCode {
    let at = std::env::temp_dir().join(format!("atomos-runtimes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a directory of the test's own");
    let built = std::panic::catch_unwind(|| network::fetched_held_to_their_keys_and_build(&at));
    let _ = std::fs::remove_dir_all(&at);
    if built.is_ok() {
        println!("test result: ok. 1 passed; 0 failed");
        ExitCode::SUCCESS
    } else {
        println!("test result: FAILED. 0 passed; 1 failed");
        ExitCode::FAILURE
    }
}

#[cfg(feature = "network")]
mod network {
    use std::path::Path;
    use std::time::SystemTime;

    use atomos_engine::builds::Building;
    use atomos_engine::runtimes::{self, Pinned};
    use atomos_modulekit::builds::{Builds as _, Request};
    use atomos_modulekit::rootfs::{Content, Entry};
    use atomos_modulekit::sources::Source;

    use super::SENTINEL;

    pub(super) fn fetched_held_to_their_keys_and_build(at: &Path) {
        let fetch = runtimes::fetched;
        let pins: Vec<Pinned> = runtimes::FETCHED
            .iter()
            .map(|runtime| pinned(runtime, &fetch))
            .collect();

        // The base image a build stands on, and a sandbox beside the build's.
        let cache = atomos_engine::store::Cache::at(at.join("cache")).expect("a cache");
        let base = atomos_engine::bootstrap::fetch(atomos_engine::bootstrap::BASE_IMAGE, &cache)
            .expect("the base image");
        let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
            at.join("sandboxes"),
            std::env::current_exe().expect("this binary"),
            SENTINEL,
        )
        .expect("a sandbox");
        let building = Building::new(&base.rootfs, &cache, &fetch, &sandbox);
        for (runtime, pin) in runtimes::FETCHED.iter().zip(&pins) {
            // Fetched once, verified, and kept: the program is the project's.
            let files = building.runtime(runtime, pin).expect("fetched");
            let program = if *runtime == "rust" {
                "bin/rustc".to_owned()
            } else {
                format!("bin/{runtime}")
            };
            let Some((
                _,
                Entry {
                    content: Content::File(program),
                    ..
                },
            )) = files.iter().find(|(path, _)| *path == program)
            else {
                panic!("no {program}");
            };
            assert!(program.starts_with(b"\x7fELF"), "a program");
            // Compared, not printed: a release is a few hundred megabytes.
            let kept = cache.runtime(runtime, &pin.digest);
            assert!(
                kept.as_ref() == Some(&files),
                "{runtime}: kept {:?} files of {}",
                kept.map(|kept| kept.len()),
                files.len()
            );
        }
        // Node's program needs a package of Debian's beside the base image,
        // which only a step installs: a build on it is the apt test's.
        bun_bundles(&building, &pins[0]);
        rust_runs(&building, &pins[2]);
    }

    /// `runtime`'s newest release, pinned -- and the same release, pinned to
    /// another archive, refused before it is fetched.
    fn pinned(runtime: &str, fetch: &runtimes::Fetch<'_>) -> Pinned {
        let version = runtimes::newest(runtime, fetch).expect("its project names the newest");
        let pin =
            runtimes::pin(runtime, &version, fetch, SystemTime::now()).expect("its checksums hold");
        let replaced = runtimes::release(
            runtime,
            &version,
            Some(&"0".repeat(64)),
            fetch,
            SystemTime::now(),
        )
        .expect_err("another archive");
        assert!(
            replaced
                .to_string()
                .contains("replaced since it was pinned"),
            "{replaced}"
        );
        pin
    }

    /// What a build left at `path`, as text.
    fn read(made: &[(String, Entry)], path: &str) -> String {
        let Some((
            _,
            Entry {
                content: Content::File(contents),
                ..
            },
        )) = made.iter().find(|(at, _)| at == path)
        else {
            panic!(
                "no {path}: {:?}",
                made.iter().map(|(p, _)| p).collect::<Vec<_>>()
            );
        };
        String::from_utf8_lossy(contents).into_owned()
    }

    /// Rust's toolchain, as a build is given it: its compiler and cargo say
    /// what they are, in the environment, from its `bin/` and `lib/`. Building
    /// anything needs a linker the base image does not have, which a step
    /// installs.
    fn rust_runs(building: &Building<'_>, pin: &Pinned) {
        let made = building
            .built(&Request {
                runtime: ("rust", pin),
                source: &[],
                command: "mkdir out && rustc --version > out/said && cargo --version >> out/said",
                test: None,
                artifact: "out",
                given: &[],
                prepare: None,
            })
            .expect("run");
        let said = read(&made, "said");
        assert!(
            said.starts_with(&format!("rustc {} ", pin.version)),
            "{said}"
        );
        assert!(said.contains("\ncargo "), "{said}");
    }

    /// A server of a few lines, bundled by Bun with nothing to fetch.
    fn bun_bundles(building: &Building<'_>, pin: &Pinned) {
        let source = [
            (
                "index.ts".to_owned(),
                Source::File {
                    contents: b"import { greeting } from \"./greeting\";\n\
                                Bun.serve({ port: Number(process.env.PORT), fetch: () => \
                                new Response(greeting) });\n"
                        .to_vec(),
                    mode: 0o644,
                },
            ),
            (
                "greeting.ts".to_owned(),
                Source::File {
                    contents: b"export const greeting = \"hello from the shop\";\n".to_vec(),
                    mode: 0o644,
                },
            ),
        ];
        let made = building
            .built(&Request {
                runtime: ("bun", pin),
                source: &source,
                command: "bun build index.ts --outdir dist --target bun",
                test: None,
                artifact: "dist",
                given: &[],
                prepare: None,
            })
            .expect("built by Bun");
        let bundle = read(&made, "index.js");
        assert!(bundle.contains("hello from the shop"), "{bundle}");
        assert!(bundle.contains("Bun.serve"), "{bundle}");
    }
}
