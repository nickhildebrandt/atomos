// SPDX-License-Identifier: Apache-2.0

//! The backend that owns the interfaces.
//!
//! Two of the three things here are negatives, which is where the value is: a
//! `NetworkManager` that invents a connection, or that reads a second source of
//! interface configuration, is a machine whose addressing was not declared
//! after all.

mod common;

use atomos_modulekit::rootfs::Rootfs;

use common::sandboxes::Recording;

/// The project of a machine that runs one network, `private`; a case adds
/// networks of its own after it.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    range: \
     192.168.10.0/24\n    vlan: 10\n";

/// The machine's own file: it provides `private`; a case adds networks it is
/// on after it.
const MACHINE: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
     provider\n";

/// The settings this build writes for `NetworkManager`, as text.
fn backend_settings(image: &Rootfs) -> String {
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
    let sandbox = Recording::default();
    let image = common::build_on(PROJECT, MACHINE, &sandbox);

    assert!(
        sandbox
            .installed()
            .iter()
            .any(|word| word == "network-manager"),
        "the package is installed by the module that needs it, not by the operator"
    );
    // And `ip`, which the claims about each network ask, named by the
    // module itself: no other package is relied on to bring it along.
    assert!(
        sandbox.installed().iter().any(|word| word == "iproute2"),
        "ip is installed where the machine is on a network"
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
        "{MACHINE}  - network: external\n    pppoe:\n      username: isp\n      password: \
         vault:isp\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
    );
    let sandbox = Recording::default();
    let image = common::build_on(
        &format!("{PROJECT}  - name: external\n    internet: exposed\n"),
        &dialling,
        &sandbox,
    );
    assert!(
        sandbox.installed().iter().any(|word| word == "ppp"),
        "pppd is installed with NetworkManager"
    );
    let confined = hardening(&image);
    assert!(confined.contains("DeviceAllow=/dev/ppp rw\n"), "{confined}");
    assert!(confined.contains(" AF_PPPOX"), "{confined}");

    let sandbox = Recording::default();
    let image = common::build_on(PROJECT, MACHINE, &sandbox);
    assert!(!sandbox.installed().iter().any(|word| word == "ppp"));
    let confined = hardening(&image);
    assert!(!confined.contains("/dev/ppp"), "{confined}");
    assert!(!confined.contains("AF_PPPOX"), "{confined}");
}

#[test]
fn a_machine_with_a_resolver_gets_something_to_ask_it_with() {
    // The derived claims ask with `dig` -- whether a resolver answers is a
    // question only a query can settle -- and a machine where nobody can ask by
    // hand is a machine nobody can diagnose at three in the morning.
    let sandbox = Recording::default();
    let _ = common::build_on(PROJECT, MACHINE, &sandbox);
    let asked = sandbox.installed();
    assert!(asked.iter().any(|word| word == "unbound"), "{asked:?}");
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
    let image = common::build_on(PROJECT, MACHINE, &Recording::default());
    assert!(
        backend_settings(&image).contains("no-auto-default=*"),
        "{}",
        backend_settings(&image)
    );
}

#[test]
fn there_is_one_place_interfaces_come_from() {
    // Debian's own configuration also lists `ifupdown`, which reads
    // /etc/network/interfaces. A second source is a second place to look when
    // an interface is wrong.
    let image = common::build_on(PROJECT, MACHINE, &Recording::default());
    let written = backend_settings(&image);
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
    let image = common::build_on(PROJECT, MACHINE, &Recording::default());
    assert!(
        backend_settings(&image).contains("enabled=false"),
        "{}",
        backend_settings(&image)
    );
}

#[test]
fn only_root_drives_it_and_nothing_renames_the_machine() {
    // Cut to atomos (§12e, the module's page): no request but root's is
    // granted, whatever polkit might say, and the machine keeps the name its
    // configuration gives it -- no DHCP name, no reverse lookup for one.
    let written = backend_settings(&common::build_on(PROJECT, MACHINE, &Recording::default()));
    assert!(written.contains("\nauth-polkit=root-only\n"), "{written}");
    assert!(written.contains("\nhostname-mode=none\n"), "{written}");
}

#[test]
fn no_radio_is_its_own_where_no_network_is_a_wlan() {
    // CIS 3.1.2: a machine with no WLAN declared leaves every radio alone.
    let written = backend_settings(&common::build_on(PROJECT, MACHINE, &Recording::default()));
    let keyfile = written.find("\n[keyfile]\n").expect("a [keyfile] section");
    assert!(
        written[keyfile..].contains("\nunmanaged-devices=type:wifi\n"),
        "{written}"
    );
    // One with a WLAN manages its radio, or it could not join the network.
    let wireless = backend_settings(&common::build_on(
        "networks:\n  - name: home\n    internet: none\n    wifi:\n      ssid: home\n      \
         passphrase: vault:home\nsites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi]\nnetworks:\n  - network: home\nvault:\n  unlock: passphrase\n",
        &Recording::default(),
    ));
    assert!(!wireless.contains("unmanaged-devices"), "{wireless}");
}

#[test]
fn a_written_address_stays_while_the_cable_is_out_and_an_asked_one_is_asked_again() {
    // The disturbed world (Q-187) pulled the cables: NetworkManager took the
    // address away, and dnsmasq, the resolver then, did not bind to it again
    // once it was back --
    // the network's resolver was gone until something else woke it. A wired
    // network whose address is written keeps it; one that asks for it asks
    // again, as the cable may be in another network now, and a WLAN's carrier
    // is its radio's.
    let written = backend_settings(&common::build_on(
        &format!(
            "{PROJECT}  - name: lab\n    internet: none\n  - name: wan\n    internet: exposed\n  \
             - name: away\n    internet: none\n    wifi:\n      ssid: away\n      passphrase: \
             vault:away\nsites:\n  - name: here\n    timezone: Europe/Vienna\n"
        ),
        &format!(
            "{MACHINE}  - network: lab\n    address: 10.1.2.3/24\n  - network: wan\n  - network: \
             away\n    address: 172.16.5.2/24\nhardware: [wifi]\n\
             dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        ),
        &Recording::default(),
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

    let asked = backend_settings(&common::build_on(
        "networks:\n  - name: wan\n    internet: none\n",
        "networks:\n  - network: wan\n",
        &Recording::default(),
    ));
    assert!(!asked.contains("ignore-carrier"), "{asked}");
}

#[test]
fn the_bonding_driver_makes_no_bond_of_its_own() {
    // The driver makes `max_bonds` bonds as it loads, one by default, and it
    // loads with the first bond made over netlink: a `bond0` no network
    // declared, or one in the way of a network called `bond0`.
    let image = common::build_on(PROJECT, MACHINE, &Recording::default());
    let path = "/etc/modprobe.d/90-atomos-bonding.conf";
    let written = String::from_utf8(
        image
            .read(path)
            .expect("the bonding driver's option is in the image")
            .to_vec(),
    )
    .expect("a text file");
    let said: Vec<&str> = written
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(said, ["options bonding max_bonds=0"], "{written}");
    assert_eq!(
        image.entry(path).expect("there").mode & 0o777,
        0o644,
        "{path}"
    );
}

/// Verifies: REQ-RESOURCE-51. Technique: fault-injection -- a directory
/// where the bonding option goes. Oracle: §11c (a write that cannot be made
/// stops the build, said): the file and the networks module named, and the
/// backend's settings, after it, not written.
#[test]
fn a_tree_that_will_not_take_the_bonding_option_says_which_file() {
    // A directory where the option goes: the build stops there, naming the
    // file and the module that asked, rather than a backend whose first bond
    // is the driver's own -- and the backend's settings, after it, are not
    // written.
    let path = "/etc/modprobe.d/90-atomos-bonding.conf";
    let mut image = common::image();
    image
        .put(path, atomos_modulekit::rootfs::Entry::directory(0o755))
        .expect("a directory");
    let why = common::try_build_into(
        &mut image,
        &common::on(PROJECT, MACHINE),
        &Recording::default(),
    )
    .expect_err("no file is written over a directory");
    assert!(why.contains(path) && why.contains("networks"), "{why}");
    assert!(
        !image.exists("/etc/NetworkManager/conf.d/90-atomos.conf"),
        "{why}"
    );
}

#[test]
fn a_machine_with_no_networks_at_all_does_not_get_a_backend() {
    // There is nothing for it to own, and an image carries what it needs.
    let image = common::build("", &Recording::default());
    assert!(!image.exists("/etc/NetworkManager/conf.d/90-atomos.conf"));
    assert!(!image.exists("/etc/modprobe.d/90-atomos-bonding.conf"));
    assert!(!image.exists("/etc/systemd/system/multi-user.target.wants/NetworkManager.service"));
}

#[test]
fn the_settings_win_over_what_the_distribution_shipped() {
    // NetworkManager reads conf.d in alphabetical order with later files
    // overriding earlier ones, so the number is part of the decision: a file
    // called 00- is one a distribution snippet outranks.
    let image = common::build_on(PROJECT, MACHINE, &Recording::default());
    let names: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/NetworkManager/conf.d/"))
        .cloned()
        .collect();
    assert_eq!(names, ["etc/NetworkManager/conf.d/90-atomos.conf"]);
}

/// Requirement: the package's polkit rules file, dead where root alone
/// drives `NetworkManager` (`auth-polkit=root-only`), leaves the image, and a
/// tree that cannot give it up fails the build naming it (the coordinator,
/// 2026-12-27: a package file no machine runs is left out). Technique: one
/// image with the file, one where the rules' directory is a file. Oracle:
/// the file's absence, and the build's refusal.
#[test]
fn the_package_s_polkit_rules_leave_the_image() {
    let rules = "/usr/share/polkit-1/rules.d/org.freedesktop.NetworkManager.rules";
    let config = common::on(PROJECT, MACHINE);
    let mut image = common::image();
    image
        .write(
            rules,
            b"polkit.addRule(function(action, subject) {});\n",
            0o644,
        )
        .expect("written");
    common::build_into(&mut image, &config, &Recording::default());
    assert!(!image.exists(rules));

    let mut image = common::image();
    image
        .write("/usr/share/polkit-1/rules.d", b"no directory", 0o644)
        .expect("written");
    let why =
        common::try_build_into(&mut image, &config, &Recording::default()).expect_err("refused");
    assert!(why.contains(&format!("leaving out {rules}")), "{why}");
}

#[test]
fn the_base_module_has_no_legacy_part() {
    // Nothing produces a step of its own: the backend is asked for through
    // `networkmanager::own_the_interfaces`. It has no legacy part, so a step
    // naming it reaches no module: the build refuses it rather than guess at
    // it.
    use atomos_modulekit::module::Module as _;

    assert!(
        atomos_modules::networkmanager::NetworkManager
            .legacy()
            .is_none()
    );
}

// --- what NetworkManager itself says (§7) --------------------------------

/// `NetworkManager`'s own reading of the settings this build writes for it.
///
/// `--print-config` reads the configuration, says what it understood and
/// exits; pointed at this file and at empty directories, it reads nothing of
/// the build machine's own. A line it cannot read is reported, and a value it
/// read differently shows in what it prints.
///
/// The program is Debian's, as an image installs it, laid over the machine's
/// in namespaces of the test's own (decision 0077): nothing of
/// NetworkManager is installed where the tests run. Its run directory is a
/// tmpfs of the namespace's, so that a NetworkManager the machine runs, and
/// the configuration it keeps there, is not read; and its network namespace
/// is the test's, so that nothing it did could reach the machine's.
#[test]
#[ignore = "an oracle: needs the pinned NetworkManager and unshare, and the mechanism stage runs it"]
fn networkmanager_reads_the_settings_this_build_writes_for_it() {
    let temporary = common::oracle::scratch("atomos-nm-");
    let directory = temporary.path();
    let empty = directory.join("empty");
    std::fs::create_dir_all(&empty).expect("a directory for the files");
    let file = directory.join("90-atomos.conf");
    std::fs::write(
        &file,
        backend_settings(&common::build_on(PROJECT, MACHINE, &Recording::default())),
    )
    .expect("written");
    let complaints = directory.join("complained");

    let (read, said) = common::oracle::contained(
        &[],
        &format!(
            "mount -t tmpfs tmpfs /run && NetworkManager --print-config --config={file} \
             --config-dir={empty} --system-config-dir={empty} --intern-config={empty}/intern \
             2>{complaints}",
            file = file.display(),
            empty = empty.display(),
            complaints = complaints.display(),
        ),
    );
    let complained = std::fs::read_to_string(&complaints).unwrap_or_default();
    assert!(
        read && complained.trim().is_empty(),
        "NetworkManager could not read what this build wrote for it:\n{complained}{said}"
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

/// Requirement: decision 0152 §§2, 7 -- NetworkManager stands in the
/// network's layer on a machine whose vault opens at boot, and asks the
/// keyring for a network's secrets as its secret agent (Q-120), a layer
/// above it. Technique: equivalence partitioning -- a machine whose vault
/// opens at boot, built through every module. Oracle: systemd.resource-
/// control(5) -- `Slice=` in a drop-in places a package's service -- and
/// decision 0152's table of layers; none of its drop-ins names the keyring
/// (Q-499).
#[test]
fn networkmanager_stands_in_the_network_s_layer_on_a_vaulted_machine() {
    let sandbox = Recording::default();
    let image = common::build_on(PROJECT, MACHINE, &sandbox);
    let drop_in = String::from_utf8(
        image
            .read("/etc/systemd/system/NetworkManager.service.d/90-atomos-hardening.conf")
            .expect("NetworkManager is hardened")
            .to_vec(),
    )
    .expect("a text file");
    let placed: Vec<&str> = drop_in
        .lines()
        .filter(|line| line.starts_with("Slice="))
        .collect();
    assert_eq!(placed, ["Slice=base-network.slice"], "{drop_in}");
    assert!(
        image
            .read("/etc/systemd/system/atomos-keyring.service")
            .is_some(),
        "the machine's vault opens at boot"
    );
    // And after nothing of the keyring's: a passphrase nobody types keeps no
    // network down (Q-499; decision 0152 §7).
    let directory = "/etc/systemd/system/NetworkManager.service.d/";
    let drop_ins: Vec<String> = image
        .entries()
        .keys()
        .map(|path| format!("/{}", path.trim_start_matches('/')))
        .filter(|path| path.starts_with(directory))
        .collect();
    for path in &drop_ins {
        if let Some(bytes) = image.read(path) {
            let said = String::from_utf8_lossy(bytes);
            assert!(!said.contains("atomos-keyring"), "{path}: {said}");
        }
    }
}
