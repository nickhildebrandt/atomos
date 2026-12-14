// SPDX-License-Identifier: Apache-2.0

//! The memory module: zRAM, and every login bounded (Q-229).
//!
//! What it writes is the golden cases'; what is held here is what they cannot
//! show -- that the profile is in the image before the package whose script
//! reads it is installed, which is the only way it reaches every login's
//! session, and that the kiosk, whose session needs the same package, comes
//! after.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::read;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::sources::Sources;

use common::files::text;

/// Where `pam-auth-update` reads the profile from.
const PROFILE: &str = "/usr/share/pam-configs/atomos-logins";

/// A sandbox that says, of every run that installs logind's PAM module,
/// whether the profile was already in the image.
#[derive(Default)]
struct Watching {
    profile_there: Mutex<Vec<bool>>,
}

impl Sandbox for Watching {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        if common::sandboxes::handed(commands)
            .iter()
            .any(|name| name == "libpam-systemd")
        {
            self.profile_there
                .lock()
                .expect("nothing else holds it")
                .push(image.exists(PROFILE));
        }
        Ok(())
    }
}

/// `source` built with `sandbox`: the tree, and the modules of the plan's
/// steps in their order.
fn build_in_order(source: &str, sandbox: &Watching) -> (Rootfs, Vec<&'static str>) {
    let config = read("memory.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let order = plan.steps.iter().map(|planned| planned.module).collect();
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    (image, order)
}

#[test]
fn every_login_s_profile_is_there_before_the_package_whose_script_reads_it() {
    // libpam-systemd's script runs pam-auth-update, which writes Debian's
    // sessions from the profiles there are: one written after it would be in
    // no login's session at all.
    let sandbox = Watching::default();
    let (image, _) = build_in_order("name: gw\n", &sandbox);
    assert_eq!(
        *sandbox.profile_there.lock().expect("ours"),
        [true],
        "installed once, with the profile there"
    );
    // A profile has no comments: its first line is its first field.
    let profile = text(&image, PROFILE);
    assert!(profile.starts_with("Name: "), "{profile}");
    assert!(
        profile.ends_with("Session:\n\trequired\tpam_namespace.so\n"),
        "{profile}"
    );
}

#[test]
fn each_login_has_its_own_temporary_directories_a_fifth_and_all_of_them_a_quarter() {
    let sandbox = Watching::default();
    let (image, _) = build_in_order("name: gw\n", &sandbox);
    // A tmpfs of its own on each, a tenth of the memory; root sees the
    // machine's, to clean up after the rest.
    let namespaces = text(&image, "/etc/security/namespace.conf");
    let lines: Vec<&str> = namespaces
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        lines,
        [
            "/tmp\t/tmp/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot",
            "/var/tmp\t/var/tmp/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot",
            "/dev/shm\t/dev/shm/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot",
        ]
    );
    let slice = text(
        &image,
        "/etc/systemd/system/user.slice.d/20-atomos-logins.conf",
    );
    assert!(
        slice.ends_with("[Slice]\nMemoryMax=25%\nMemorySwapMax=0\n"),
        "{slice}"
    );
    // And each login a fifth, in the scope logind makes it: less than the
    // quarter, so one that fills what it may hold meets its own bound first.
    let each = text(
        &image,
        "/etc/systemd/system/session-.scope.d/20-atomos-login.conf",
    );
    assert!(
        each.ends_with("[Scope]\nMemoryMax=20%\nMemorySwapMax=0\n"),
        "{each}"
    );
}

#[test]
fn the_kiosk_whose_session_needs_the_same_package_comes_after() {
    // The kiosk's session is logind's too. Were the kiosk first to install
    // the package, the memory module's install would do nothing, and the
    // profile would be read by no script.
    let sandbox = Watching::default();
    let (_, order) = build_in_order(
        "name: lobby\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
         url: https://intranet.example.com/lobby\n",
        &sandbox,
    );
    let at = |module: &str| {
        order
            .iter()
            .position(|planned| *planned == module)
            .unwrap_or_else(|| panic!("{module} is planned: {order:?}"))
    };
    assert!(at("memory") < at("kiosk"), "{order:?}");
    assert_eq!(
        *sandbox.profile_there.lock().expect("ours"),
        [true],
        "{order:?}"
    );
}
