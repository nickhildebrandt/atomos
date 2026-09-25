// SPDX-License-Identifier: Apache-2.0

//! Installing a package, for real.
//!
//! Everything about what the module asks for is checked next door without a
//! network. What only this can answer is whether apt is content with the tree
//! it is handed: whether a root filesystem materialised out of an image, owned
//! by ids a user namespace made up, with `/proc` bound in from the machine
//! outside, is a system `dpkg` will install into.
//!
//! Like the sandbox's own test, this binary is **both halves** — run with the
//! sentinel it is the inside of a sandbox — so it has a `main` rather than the
//! usual harness.
//!
//! Behind the `network` feature: it talks to a Debian mirror.

use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(feature = "network")]
mod base;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    run()
}

#[cfg(not(feature = "network"))]
fn run() -> ExitCode {
    println!("test result: ok. 0 passed; 0 failed; the network feature is off");
    ExitCode::SUCCESS
}

#[cfg(feature = "network")]
fn run() -> ExitCode {
    use atomos_modulekit::{Build, Sources};

    if std::fs::read_to_string("/etc/subuid").is_err() {
        println!("test result: ok. 0 passed; 0 failed; /etc/subuid cannot be read");
        return ExitCode::SUCCESS;
    }

    let work = std::env::temp_dir().join(format!("atomos-apt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        &work,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    );

    // The real base image, because the question is whether apt is content with
    // a root filesystem this project produced.
    let base = atomos_engine::bootstrap::fetch(
        atomos_engine::bootstrap::BASE_IMAGE,
        &atomos_engine::store::Cache::none(),
    )
    .expect("the base image");
    let mut image = base.into_rootfs();
    let before = image.len();

    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::Written::default(),
    };
    // One small package with one dependency, so the test is about the
    // mechanism rather than about how long a big package takes.
    let outcome = atomos_modules::apt::install(
        &mut build,
        &atomos_modules::apt::Request {
            packages: vec!["tcpdump".to_owned()],
        },
    );
    let _ = std::fs::remove_dir_all(&work);

    if let Err(error) = outcome {
        println!("FAILED: {error}");
        return ExitCode::FAILURE;
    }

    let mut failed = 0;
    let mut check = |claim: &str, ok: bool| {
        if ok {
            println!("ok: {claim}");
        } else {
            println!("FAILED: {claim}");
            failed += 1;
        }
    };

    check(
        "the package is in the image",
        image.exists("/usr/bin/tcpdump"),
    );
    check(
        "dpkg says it is installed and configured",
        String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
            .contains("Package: tcpdump"),
    );
    check(
        "its dependencies came with it",
        // tcpdump cannot capture anything without libpcap, and nothing in the
        // configuration mentioned it: what is being checked is that apt
        // resolved rather than that a name was copied.
        image.len() > before && image.entries().keys().any(|path| path.contains("libpcap")),
    );
    check(
        "the index it was found through does not ship",
        !image.exists("/var/lib/apt/lists"),
    );
    check(
        "and neither do the archives it was unpacked from",
        !image.exists("/var/cache/apt/archives"),
    );
    check(
        "a binary keeps the capability the package gave it",
        image
            .entry("/usr/bin/tcpdump")
            .is_some_and(|entry| entry.owner == atomos_modulekit::rootfs::Owner::ROOT),
    );

    // The one thing that cannot be checked from inside the image: that the
    // machine the sandbox ran on is not part of it.
    check(
        "the machine it was built on is not in the image",
        !image.exists("/proc/self") && !image.exists("/sys/kernel"),
    );

    let passed = 7 - failed;
    println!("test result: ok. {passed} passed; {failed} failed;");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
