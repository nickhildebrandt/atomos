// SPDX-License-Identifier: Apache-2.0

//! The backend that owns the interfaces.
//!
//! Two of the three things here are negatives, which is where the value is: a
//! `NetworkManager` that invents a connection, or that reads a second source of
//! interface configuration, is a machine whose addressing was not declared
//! after all.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that remembers what it was asked to install.
#[derive(Default)]
struct Installing {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Installing {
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

const MACHINE: &str = "name: gw\nnetworks:\n  - name: private\n    role: provider\n    vlan: 10\n    \
     address: 192.168.10.1/24\n";

fn build(source: &str, sandbox: &Installing) -> Rootfs {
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

fn settings(image: &Rootfs) -> String {
    String::from_utf8(
        image
            .read("/etc/NetworkManager/conf.d/90-atomos.conf")
            .expect("the backend's settings are in the image")
            .to_vec(),
    )
    .expect("a text file")
}

#[test]
fn a_machine_with_a_network_gets_the_backend_and_starts_it() {
    let sandbox = Installing::default();
    let image = build(MACHINE, &sandbox);

    assert!(
        sandbox
            .asked
            .lock()
            .expect("nothing else holds it")
            .iter()
            .any(|word| word == "network-manager"),
        "the package is installed by the module that needs it, not by the operator"
    );
    assert!(
        image.exists("/etc/systemd/system/multi-user.target.wants/NetworkManager.service"),
        "and the service is on: a backend that is installed and not running owns nothing"
    );
}

#[test]
fn a_machine_that_dials_gets_pppd_and_what_it_opens_and_no_other_does() {
    // Q-112: pppd, /dev/ppp and the PPPoE socket family come with a session's
    // profile, and a machine without one has none of the three.
    let hardening = |image: &Rootfs| {
        String::from_utf8_lossy(
            image
                .read("/etc/systemd/system/NetworkManager.service.d/90-atomos-hardening.conf")
                .expect("NetworkManager is confined"),
        )
        .into_owned()
    };
    let dialling = format!(
        "{MACHINE}  - name: external\n    role: consumer\n    address: pppoe\n    pppoe:\n      \
         username: isp\n      password: vault:isp\n    public: true\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\nvault:\n  unlock: passphrase\n"
    );
    let sandbox = Installing::default();
    let image = build(&dialling, &sandbox);
    assert!(
        sandbox
            .asked
            .lock()
            .expect("nothing else holds it")
            .iter()
            .any(|word| word == "ppp"),
        "pppd is installed with NetworkManager"
    );
    let confined = hardening(&image);
    assert!(confined.contains("DeviceAllow=/dev/ppp rw\n"), "{confined}");
    assert!(confined.contains(" AF_PPPOX"), "{confined}");

    let sandbox = Installing::default();
    let image = build(MACHINE, &sandbox);
    assert!(
        !sandbox
            .asked
            .lock()
            .expect("nothing else holds it")
            .iter()
            .any(|word| word == "ppp")
    );
    let confined = hardening(&image);
    assert!(!confined.contains("/dev/ppp"), "{confined}");
    assert!(!confined.contains("AF_PPPOX"), "{confined}");
}

#[test]
fn a_machine_with_a_resolver_gets_something_to_ask_it_with() {
    // The derived claims ask with `dig` -- whether a resolver answers is a
    // question only a query can settle -- and a machine where nobody can ask by
    // hand is a machine nobody can diagnose at three in the morning.
    let sandbox = Installing::default();
    let _ = build(MACHINE, &sandbox);
    let asked = sandbox.asked.lock().expect("nothing else holds it");
    assert!(asked.iter().any(|word| word == "dnsmasq"), "{asked:?}");
    assert!(
        asked.iter().any(|word| word == "bind9-dnsutils"),
        "{asked:?}"
    );
}

#[test]
fn nothing_invents_a_connection_for_a_socket_nobody_assigned() {
    // The negative that matters. Out of the box NetworkManager makes a profile
    // for any unclaimed ethernet device and asks DHCP for an address on it --
    // on a machine whose whole premise is that addressing is declared.
    let image = build(MACHINE, &Installing::default());
    assert!(
        settings(&image).contains("no-auto-default=*"),
        "{}",
        settings(&image)
    );
}

#[test]
fn there_is_one_place_interfaces_come_from() {
    // Debian's own configuration also lists `ifupdown`, which reads
    // /etc/network/interfaces. A second source is a second place to look when
    // an interface is wrong.
    let image = build(MACHINE, &Installing::default());
    let written = settings(&image);
    let plugins: Vec<&str> = written
        .lines()
        .filter(|line| line.starts_with("plugins="))
        .collect();
    assert_eq!(
        plugins,
        ["plugins=keyfile"],
        "one plugin, and not as one of several: {written}"
    );
}

#[test]
fn the_machine_does_not_ask_somebody_else_whether_it_is_online() {
    let image = build(MACHINE, &Installing::default());
    assert!(
        settings(&image).contains("enabled=false"),
        "{}",
        settings(&image)
    );
}

#[test]
fn only_root_drives_it_and_nothing_renames_the_machine() {
    // Cut to atomos (§12e, the module's page): no request but root's is
    // granted, whatever polkit might say, and the machine keeps the name its
    // configuration gives it -- no DHCP name, no reverse lookup for one.
    let written = settings(&build(MACHINE, &Installing::default()));
    assert!(written.contains("\nauth-polkit=root-only\n"), "{written}");
    assert!(written.contains("\nhostname-mode=none\n"), "{written}");
}

#[test]
fn no_radio_is_its_own_where_no_network_is_a_wlan() {
    // CIS 3.1.2: a machine with no WLAN declared leaves every radio alone.
    let written = settings(&build(MACHINE, &Installing::default()));
    let keyfile = written.find("\n[keyfile]\n").expect("a [keyfile] section");
    assert!(
        written[keyfile..].contains("\nunmanaged-devices=type:wifi\n"),
        "{written}"
    );
    // One with a WLAN manages its radio, or it could not join the network.
    let wireless = settings(&build(
        "name: laptop\ndrivers: [wifi]\nnetworks:\n  - name: home\n    role: consumer\n    \
         address: dhcp\n    wlan:\n      ssid: home\n      passphrase: vault:home\n\
         vault:\n  unlock: passphrase\n",
        &Installing::default(),
    ));
    assert!(!wireless.contains("unmanaged-devices"), "{wireless}");
}

#[test]
fn a_written_address_stays_while_the_cable_is_out_and_an_asked_one_is_asked_again() {
    // The disturbed world (Q-187) pulled the cables: NetworkManager took the
    // address away, and dnsmasq did not bind to it again once it was back --
    // the network's resolver was gone until something else woke it. A wired
    // network whose address is written keeps it; one that asks for it asks
    // again, as the cable may be in another network now, and a WLAN's carrier
    // is its radio's.
    let written = settings(&build(
        &format!(
            "{MACHINE}  - name: lab\n    role: consumer\n    address: 10.1.2.3/24\n  \
             - name: wan\n    role: consumer\n    address: dhcp\n    public: true\n  \
             - name: away\n    role: consumer\n    address: 172.16.5.2/24\n    wlan:\n      \
             ssid: away\n      passphrase: vault:away\ndrivers: [wifi]\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n"
        ),
        &Installing::default(),
    ));
    let section = written
        .find("\n[device-atomos-written]\n")
        .map(|at| &written[at..])
        .expect("a section for the networks with written addresses");
    let section = section[1..]
        .find("\n[")
        .map_or(section, |end| &section[..=end]);
    assert!(
        section.contains("\nmatch-device=interface-name:private,interface-name:lab\n"),
        "{written}"
    );
    assert!(section.contains("\nignore-carrier=yes\n"), "{written}");

    let asked = settings(&build(
        "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: dhcp\n",
        &Installing::default(),
    ));
    assert!(!asked.contains("ignore-carrier"), "{asked}");
}

#[test]
fn a_machine_with_no_networks_at_all_does_not_get_a_backend() {
    // There is nothing for it to own, and an image carries what it needs.
    let image = build("name: gw\n", &Installing::default());
    assert!(!image.exists("/etc/NetworkManager/conf.d/90-atomos.conf"));
    assert!(!image.exists("/etc/systemd/system/multi-user.target.wants/NetworkManager.service"));
}

#[test]
fn the_settings_win_over_what_the_distribution_shipped() {
    // NetworkManager reads conf.d in alphabetical order with later files
    // overriding earlier ones, so the number is part of the decision: a file
    // called 00- is one a distribution snippet outranks.
    let image = build(MACHINE, &Installing::default());
    let names: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/NetworkManager/conf.d/"))
        .cloned()
        .collect();
    assert_eq!(names, ["etc/NetworkManager/conf.d/90-atomos.conf"]);
}

#[test]
fn a_step_that_is_not_ours_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let Err(error) = atomos_modules::networkmanager::NetworkManager.run(
        &Step::new(
            "networkmanager",
            "bring up something",
            atomos_modulekit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    ) else {
        panic!("this module contributes no steps, so a step arriving is a defect");
    };
    assert!(error.to_string().contains("own_the_interfaces"), "{error}");
}

// --- what NetworkManager itself says (§7) --------------------------------

/// `NetworkManager`'s own reading of the settings this build writes for it.
///
/// `--print-config` reads the configuration, says what it understood and
/// exits; pointed at this file and at empty directories, it reads nothing of
/// the build machine's own. A line it cannot read is reported, and a value it
/// read differently shows in what it prints.
#[test]
#[ignore = "an oracle: needs NetworkManager, and the mechanism stage runs it"]
fn networkmanager_reads_the_settings_this_build_writes_for_it() {
    let directory = std::env::temp_dir().join(format!("atomos-nm-{}", std::process::id()));
    let empty = directory.join("empty");
    std::fs::create_dir_all(&empty).expect("a directory for the files");
    let file = directory.join("90-atomos.conf");
    std::fs::write(&file, settings(&build(MACHINE, &Installing::default()))).expect("written");

    let asked = std::process::Command::new("/usr/sbin/NetworkManager")
        .arg("--print-config")
        .arg(format!("--config={}", file.display()))
        .arg(format!("--config-dir={}", empty.display()))
        .arg(format!("--system-config-dir={}", empty.display()))
        .arg(format!(
            "--intern-config={}",
            empty.join("intern").display()
        ))
        .output()
        .expect("NetworkManager is installed; the mechanism stage checks for it");
    let _ = std::fs::remove_dir_all(&directory);
    let (said, complained) = (
        String::from_utf8_lossy(&asked.stdout),
        String::from_utf8_lossy(&asked.stderr),
    );
    assert!(
        asked.status.success() && complained.trim().is_empty(),
        "NetworkManager could not read what this build wrote for it:\n{complained}"
    );
    assert!(said.contains("\nplugins=keyfile\n"), "it read:\n{said}");
    // Each line the cut to atomos added, as NetworkManager reads it.
    for line in [
        "\nauth-polkit=root-only\n",
        "\nhostname-mode=none\n",
        "\nunmanaged-devices=type:wifi\n",
        "\n[device-atomos-written]\nmatch-device=interface-name:private\nignore-carrier=yes\n",
    ] {
        assert!(said.contains(line), "{line:?}; it read:\n{said}");
    }
}
