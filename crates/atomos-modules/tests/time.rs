// SPDX-License-Identifier: Apache-2.0

//! The clock, which nobody configures.
//!
//! A network of machines that disagree about the time is a network where every
//! certificate is arguable and every log is unorderable, and it produces a
//! dozen symptoms with no obvious cause. So every machine keeps time, and a
//! machine that tells a network "the clock is here" has one.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that installs nothing and remembers what it was asked for.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Recording {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        for command in commands {
            asked.extend(command.iter().cloned());
        }
        Ok(())
    }
}

fn build(source: &str, sandbox: &Recording) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"))
            .to_vec(),
    )
    .expect("a text file")
}

const GATEWAY: &str = "\
name: gw
networks:
  - name: private
    role: provider
    vlan: 10
    address: 192.168.10.1/24
  - name: guest
    role: provider
    vlan: 20
    address: 10.20.30.1/20
  - name: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
";

const LAPTOP: &str = "name: laptop\nnetworks:\n  - name: office\n    \
                      role: consumer\n    address: dhcp\n";

// --- every machine -----------------------------------------------------

#[test]
fn every_machine_keeps_time_without_being_asked() {
    // There is no field for this, and the master prompt says there will not be
    // one: time is configured without the user having to do anything for it.
    let sandbox = Recording::default();
    build(LAPTOP, &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"chrony".to_owned()), "{asked:?}");
}

#[test]
fn what_keeps_the_clock_is_started() {
    let sandbox = Recording::default();
    let image = build(LAPTOP, &sandbox);

    assert_eq!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/chrony.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/chrony.service".to_owned())
    );
}

#[test]
fn nothing_is_said_about_where_the_time_comes_from() {
    // chrony ships with the distribution's pool, and picking somebody else's
    // servers for every atomos machine is not this project's decision to make.
    let sandbox = Recording::default();
    let written = text(&build(LAPTOP, &sandbox), "/etc/chrony/conf.d/atomos.conf");

    assert!(!written.contains("server "), "{written}");
    assert!(!written.contains("pool "), "{written}");
}

// --- a machine that serves ---------------------------------------------

#[test]
fn a_machine_serves_time_exactly_where_it_serves_addresses() {
    // The DHCP option says "the clock is here", so here is where it has to be.
    let sandbox = Recording::default();
    let written = text(&build(GATEWAY, &sandbox), "/etc/chrony/conf.d/atomos.conf");

    assert!(written.contains("allow 192.168.10.0/24"), "{written}");
    assert!(
        written.contains("allow 10.20.16.0/20"),
        "the network around the address, not the address: {written}"
    );
    assert!(
        !written.contains("192.168.10.1/24"),
        "the host part is cleared rather than trusted to be zero: {written}"
    );
    assert!(
        written.contains("\nratelimit\n"),
        "each client answered at chrony's rate limit: {written}"
    );
}

#[test]
fn no_account_but_root_drives_the_clock() {
    // The UDP command port on the loopback is every account's; the Unix
    // socket root's and _chrony's (cut to atomos, the module's page).
    for source in [GATEWAY, LAPTOP] {
        let written = text(
            &build(source, &Recording::default()),
            "/etc/chrony/conf.d/atomos.conf",
        );
        assert!(written.contains("\ncmdport 0\n"), "{written}");
    }
}

#[test]
fn a_network_this_machine_only_uses_is_not_served_even_at_a_fixed_address() {
    // Serving follows the role, not whether there is a subnet to name: an
    // uplink with an address of its own is the provider's network, and a
    // time server open to it is open to whoever else is on it.
    let sandbox = Recording::default();
    let written = text(
        &build(
            "name: gw\nnetworks:\n  - name: private\n    role: provider\n    \
             vlan: 10\n    address: 192.168.10.1/24\n  - name: external\n    role: consumer\n    \
             address: 203.0.113.5/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
            &sandbox,
        ),
        "/etc/chrony/conf.d/atomos.conf",
    );
    assert!(written.contains("allow 192.168.10.0/24"), "{written}");
    assert!(!written.contains("203.0.113"), "{written}");
}

#[test]
fn a_machine_that_serves_nothing_answers_nobody() {
    let sandbox = Recording::default();
    let written = text(&build(LAPTOP, &sandbox), "/etc/chrony/conf.d/atomos.conf");

    assert!(!written.contains("allow"), "{written}");
    assert!(!written.contains("ratelimit"), "nobody to limit: {written}");
    assert!(
        written.contains("answers nobody"),
        "and says so, rather than being an empty file somebody has to interpret: {written}"
    );
}

#[test]
fn the_step_says_which_of_the_two_it_is() {
    for (source, expected) in [
        (LAPTOP, "Configure time synchronisation (chrony)"),
        (
            GATEWAY,
            "Configure time synchronisation (chrony), serving 192.168.10.0/24, 10.20.16.0/20",
        ),
    ] {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

        let steps = plan::steps_of(&plan, "time");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].step.summary, expected);
    }
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Build, Module as _, Step};

    let sandbox = Recording::default();
    let mut image = base::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::Written::default(),
    };

    let Err(error) =
        atomos_modules::time::Time.run(&Step::new("time", "keep the clock"), &mut build)
    else {
        panic!("a step that does not even say \"no networks\" should be refused");
    };
    assert!(error.to_string().contains("not even none"), "{error}");
}

#[test]
fn a_clock_that_cannot_be_installed_is_not_a_clock() {
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::Written::default(),
    };

    let Err(error) = atomos_modules::time::Time.run(
        &Step::new("time", "keep the clock").with("served", ""),
        &mut build,
    ) else {
        panic!("a machine whose clock could not be installed is not a machine");
    };
    assert!(
        atomos_modulekit::said(&error).contains("no sandbox"),
        "{error}"
    );
}

// --- what chronyd itself says (§7) ---------------------------------------

/// chronyd's own reading of the file this build writes for it, for a machine
/// that serves two networks and one that serves none.
///
/// `-p` parses the configuration, prints it and exits. A copy of the program
/// is what is asked, not the installed one: Debian confines `/usr/sbin/chronyd`
/// with an `AppArmor` profile to reading its own directories, which would turn
/// every answer into "permission denied". The program is the same either way.
#[test]
#[ignore = "an oracle: needs chronyd, and the mechanism stage runs it"]
fn chronyd_reads_the_file_this_build_writes_for_it() {
    let directory = std::env::temp_dir().join(format!("atomos-chrony-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a directory for the files");
    let chronyd = directory.join("chronyd");
    std::fs::copy("/usr/sbin/chronyd", &chronyd)
        .expect("chronyd is installed; the mechanism stage checks for it");

    for (what, source, expected) in [
        ("two served networks", GATEWAY, "allow 10.20.16.0/20"),
        ("two served networks", GATEWAY, "ratelimit"),
        ("none", LAPTOP, "cmdport 0"),
    ] {
        let image = build(source, &Recording::default());
        let file = directory.join("atomos.conf");
        std::fs::write(&file, text(&image, "/etc/chrony/conf.d/atomos.conf")).expect("written");

        let asked = std::process::Command::new(&chronyd)
            .arg("-p")
            .arg("-f")
            .arg(&file)
            .output()
            .expect("the copy runs");
        let said = String::from_utf8_lossy(&asked.stdout);
        assert!(
            asked.status.success(),
            "chronyd refused the file for {what}:\n{}",
            String::from_utf8_lossy(&asked.stderr)
        );
        assert!(said.contains(expected), "for {what}, chronyd read:\n{said}");
    }
    let _ = std::fs::remove_dir_all(&directory);
}
