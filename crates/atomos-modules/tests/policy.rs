// SPDX-License-Identifier: Apache-2.0

//! No service starts while dpkg installs, and no image forbids one to
//! (M15.30): the package module's own `policy-rc.d`, for every run of dpkg,
//! taken away after it.
//!
//! For real, and reaching no network: a root and a package of the test's own
//! -- made here by the package writer atomos builds its own packages with
//! ([`atomos_modules::deb`]) -- chosen by the extractor from an index of
//! them, laid and installed by the package module through dpkg in the build
//! sandbox. The root is busybox, static -- this machine's own, as the
//! sandbox's tests run it -- whose `dpkg` stands in for Debian's and whose
//! shell runs the scripts, beside an `invoke-rc.d` that does what
//! `init-system-helpers`' does as far as this asks: the policy first, and a
//! service started, written down where the tree keeps it, only where the
//! policy allows. The package's script asks it to start its service.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_engine::index::Catalogue;
use atomos_engine::upstream::Unfetched;
use atomos_modulekit::build::Build;
use atomos_modulekit::packages::Variant;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::written::Written;
use atomos_modules::deb::{self, Control, Scripts};
use atomos_test_harness::{Threads, Trial};

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// The static busybox the root is made of.
const BUSYBOX: &str = "/usr/bin/busybox";

/// The archive the test's packages are of, by its name below the root of
/// Debian's archives, as its index names it.
const ARCHIVE: &str = "debian";

/// `invoke-rc.d`, as far as a maintainer script here asks it: the policy
/// first, as Debian's does, and a service it allows written down as
/// started.
const INVOKE: &str = "#!/bin/sh
service=\"$1\" action=\"$2\"
if [ -x /usr/sbin/policy-rc.d ]; then
    /usr/sbin/policy-rc.d \"$service\" \"$action\"
    if [ \"$?\" = 101 ]; then
        echo \"invoke-rc.d: policy-rc.d denied execution of $action.\"
        exit 0
    fi
fi
mkdir -p /var/lib/invoke-rc.d
echo \"$action\" > \"/var/lib/invoke-rc.d/$service\"
";

/// The package's script: it says it ran, and starts its service.
const POSTINST: &str = "#!/bin/sh
set -e
mkdir -p /var/lib/daemon
echo configured > /var/lib/daemon/state
invoke-rc.d daemon start
";

#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // The program started again inside the sandbox, by its sentinel: a
    // child mode, no run of tests, its words the sandbox's own; every
    // other start is the harness's, which reads libtest's words.
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    // The root is made of it: without it no claim can be asked, which is a
    // failure, never a skip -- ci/host-setup.sh installs it (CONTRIBUTING
    // §10, the review of 2026-12-21).
    if !Path::new(BUSYBOX).exists() {
        eprintln!("{BUSYBOX} is not installed, and the root is made of it: run ci/host-setup.sh");
        return ExitCode::FAILURE;
    }
    atomos_test_harness::main(Threads::Main, |_| {
        vec![Trial::test(
            "no_service_starts_while_dpkg_installs_and_no_image_forbids_one",
            || {
                let temporary = tempfile::Builder::new()
                    .prefix("atomos-policy-")
                    .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                    .expect("a directory of the test's own");
                let (passed, failed) = every_claim(temporary.path());
                if failed == 0 {
                    Ok(())
                } else {
                    Err(format!("{failed} of {} claims above failed", passed + failed).into())
                }
            },
        )]
    })
}

/// A package of `name`, holding `tree`, with `postinst` if any.
fn package(name: &str, tree: &Rootfs, postinst: Option<&str>) -> Vec<u8> {
    deb::written(
        &Control {
            package: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            maintainer: "atomos tests <tests@atomos.invalid>".to_owned(),
            section: "admin".to_owned(),
            depends: Vec::new(),
            conflicts: Vec::new(),
            summary: format!("{name}, for a test that reaches no network"),
            description: "Made by tests/policy.rs.".to_owned(),
        },
        &Scripts {
            postinst: postinst.map(str::to_owned),
            ..Scripts::default()
        },
        tree,
        1_790_812_800,
    )
    .expect("a package")
}

/// The test's archive: each package's file by its address, and the table
/// of them the build keeps of an index.
fn archive() -> (BTreeMap<String, Vec<u8>>, String) {
    let mut busybox = Rootfs::new();
    busybox
        .write(
            "/usr/bin/busybox",
            &std::fs::read(BUSYBOX).expect("busybox"),
            0o755,
        )
        .expect("written");
    for applet in ["sh", "dpkg"] {
        busybox
            .link(&format!("/usr/bin/{applet}"), "busybox")
            .expect("linked");
    }
    busybox.link("/bin", "usr/bin").expect("linked");
    for directory in ["/var/lib/dpkg/info", "/var/lib/dpkg/updates", "/tmp"] {
        busybox
            .directory(directory, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("made");
    }
    let mut helpers = Rootfs::new();
    helpers
        .write("/usr/sbin/invoke-rc.d", INVOKE.as_bytes(), 0o755)
        .expect("written");
    let mut daemon = Rootfs::new();
    daemon
        .write("/usr/share/daemon/README", b"a service\n", 0o644)
        .expect("written");

    let mut files = BTreeMap::new();
    let mut table = String::new();
    for (name, tree, postinst, depends, essential, priority) in [
        ("busybox", &busybox, None, "", "yes", "required"),
        ("helpers", &helpers, None, "busybox", "yes", "required"),
        (
            "daemon",
            &daemon,
            Some(POSTINST),
            "helpers",
            "no",
            "optional",
        ),
    ] {
        let deb = package(name, tree, postinst);
        let file = format!("pool/main/{name}_1_amd64.deb");
        let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&deb));
        let _ = writeln!(
            table,
            "{name}\t1\tamd64\t{sha256}\t{file}\t{}\t1\t\t{depends}\t\t{essential}\t{priority}\t\t\t",
            deb.len()
        );
        files.insert(format!("{ARCHIVE}/{file}"), deb);
    }
    (files, table)
}

/// Every claim, run in `work`: what passed and what failed.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn every_claim(work: &Path) -> (usize, usize) {
    let (files, table) = archive();
    let catalogue = Catalogue::of(&table, ARCHIVE, Some(atomos_engine::index::Component::Main))
        .expect("a table");
    let universe = atomos_engine::resolve::Universe::of(&catalogue);
    let fetch = |path: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        Ok(files.get(path).cloned().unwrap_or_default())
    };
    // What the packages handed over are noted in: a build's, with no cache.
    let noted = atomos_engine::store::Cache::none();
    let supplies = atomos_engine::run::Supplies {
        catalogue: &catalogue,
        universe: &universe,
        fetch: &fetch,
        epoch: Some(1_790_812_800),
        admitted: None,
        recipes: None,
        downloads: None,
        usage: noted.usage(),
    };
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        work.join("sandbox"),
        work.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let given = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: Some(&supplies),
        room: Some(atomos_modules::rooms::INSTALLS),
    };

    let mut image = Rootfs::new();
    let written = Written::default();
    let sources = Sources::new("/nonexistent");
    let mut build = Build {
        image: &mut image,
        sources: &sources,
        sandbox: &given,
        written: &written,
    };
    let installed = atomos_modules::apt::lay(&mut build, Variant::Required).and_then(|()| {
        atomos_modules::apt::install(
            &mut build,
            &atomos_modules::apt::Request::of(["daemon"]).expect("packages by name"),
        )
    });
    if let Err(error) = installed {
        println!(
            "FAILED: the root and the package: {}",
            atomos_error::said(&error)
        );
        return (0, 1);
    }

    let status = String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
        .into_owned();
    let mut claims = vec![
        (
            "dpkg installed the package, and its script ran",
            status.contains("Package: daemon\n")
                && image.read("/var/lib/daemon/state") == Some(&b"configured\n"[..]),
        ),
        (
            "the service its script asked invoke-rc.d to start did not start",
            !image.exists("/var/lib/invoke-rc.d/daemon"),
        ),
        (
            "no policy that forbids a service to start is left in the image",
            !image.exists("/usr/sbin/policy-rc.d"),
        ),
    ];
    // And the same script, run in the image as it is now -- the machine,
    // where nothing forbids it -- starts the service: the claim above could
    // have failed.
    let started = sandbox
        .run(
            &mut image,
            &[vec![
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                "invoke-rc.d daemon start".to_owned(),
            ]],
            (
                &BTreeMap::from([("PATH".to_owned(), "/usr/sbin:/usr/bin".to_owned())]),
                atomos_modules::rooms::INSTALLS,
            ),
        )
        .is_ok()
        && image.read("/var/lib/invoke-rc.d/daemon") == Some(&b"start\n"[..]);
    claims.push((
        "where nothing forbids it, the same invoke-rc.d starts the service",
        started,
    ));

    let (mut passed, mut failed) = (0, 0);
    for (claim, holds) in claims {
        if holds {
            println!("ok: {claim}");
            passed += 1;
        } else {
            println!("FAILED: {claim}");
            failed += 1;
        }
    }
    (passed, failed)
}
