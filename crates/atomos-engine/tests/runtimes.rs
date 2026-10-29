// SPDX-License-Identifier: Apache-2.0

//! The runtimes, fetched from their projects as a build fetches them
//! (Q-168), and an app built on one as a build builds it (Q-252): Bun's
//! newest release asked of GitHub, its checksums held to the key atomos
//! carries, its archive to the checksum they sign, and the program in it read
//! out -- the same release refused where a pin names another archive -- and
//! a small app built by it, in the sandbox, in an environment of the base
//! image a build stands on, with no network.
//!
//! Like the sandbox's own test, this binary is **both halves** -- run with
//! the sentinel it is the inside of a sandbox -- so it has a `main` rather
//! than the usual harness.
//!
//! Behind the `network` feature, because the releases are the projects' and
//! the base image is a registry's. An ordinary test run needs no network.

use std::path::{Path, PathBuf};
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
    let built = std::panic::catch_unwind(|| bun_is_fetched_held_to_its_key_and_builds_an_app(&at));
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
fn bun_is_fetched_held_to_its_key_and_builds_an_app(at: &Path) {
    use std::time::SystemTime;

    use atomos_engine::builds::Building;
    use atomos_engine::runtimes;
    use atomos_modulekit::builds::{Builds as _, Request};
    use atomos_modulekit::rootfs::Content;
    use atomos_modulekit::sources::Source;

    let fetch = runtimes::fetched;
    let version = runtimes::newest_bun(&fetch).expect("GitHub names the newest release");
    let pin = runtimes::bun_pin(&version, &fetch, SystemTime::now()).expect("its checksums hold");
    // Pinned to another archive: refused before it is fetched.
    let replaced = runtimes::bun(&version, Some(&"0".repeat(64)), &fetch, SystemTime::now())
        .expect_err("another archive");
    assert!(
        replaced
            .to_string()
            .contains("replaced since it was pinned"),
        "{replaced}"
    );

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
    // Fetched once, verified, and kept: the program is Bun's.
    let program = building.runtime("bun", &pin).expect("fetched");
    assert!(program.starts_with(b"\x7fELF"), "a program");
    assert_eq!(cache.runtime("bun", &pin.digest), Some(program));

    // A server of a few lines, bundled by Bun with nothing to fetch.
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
            runtime: ("bun", &pin),
            source: &source,
            command: "bun build index.ts --outdir dist --target bun",
            artifact: "dist",
        })
        .expect("built by Bun");
    let (_, bundle) = made
        .iter()
        .find(|(path, _)| path == "index.js")
        .unwrap_or_else(|| {
            panic!(
                "a bundle: {:?}",
                made.iter().map(|(p, _)| p).collect::<Vec<_>>()
            )
        });
    let Content::File(bundle) = &bundle.content else {
        panic!("a file");
    };
    let bundle = String::from_utf8_lossy(bundle);
    assert!(bundle.contains("hello from the shop"), "{bundle}");
    assert!(bundle.contains("Bun.serve"), "{bundle}");
}
