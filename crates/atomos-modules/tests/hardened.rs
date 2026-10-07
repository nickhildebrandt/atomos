// SPDX-License-Identifier: Apache-2.0

//! Debian's own daemons, run under the baseline every unit of atomos's
//! carries (Q-091): a drop-in over the package's unit, and systemd's own
//! measure of what the unit may then do held under a ceiling.

mod base;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::{Rootfs, Sources};

/// A machine that runs a network, and so a resolver.
const GATEWAY: &str = "\
schema: 2
name: gw
dns:
  upstream: [9.9.9.9, 149.112.112.112]
networks:
  - name: private
    role: provider
    vlan: 10
    address: 192.168.10.1/24
    dhcp:
      range: 192.168.10.100-192.168.10.200
";

const DROP_IN: &str = "/etc/systemd/system/dnsmasq.service.d/90-atomos-hardening.conf";

fn built() -> Rootfs {
    let config = parse("gw.yaml", GATEWAY).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn drop_in(image: &Rootfs) -> String {
    String::from_utf8(image.read(DROP_IN).expect("the drop-in").to_vec()).expect("text")
}

#[test]
fn the_resolver_runs_under_the_baseline_and_keeps_only_what_answering_needs() {
    let written = drop_in(&built());
    for line in [
        "[Service]\n",
        "NoNewPrivileges=yes\n",
        "ProtectSystem=strict\n",
        "MemoryDenyWriteExecute=yes\n",
        "SystemCallFilter=@system-service\n",
        "PrivateDevices=yes\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN \
         CAP_SETUID CAP_SETGID\n",
        "ReadWritePaths=/var/lib/misc\n",
        "RuntimeDirectory=dnsmasq\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(
        written.contains("# dnsmasq answers DNS and DHCP"),
        "why, in the drop-in:\n{written}"
    );
}

#[test]
fn a_machine_that_runs_no_resolver_hardens_none() {
    let config = parse("gw.yaml", "schema: 2\nname: gw\n").expect("parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert!(image.read(DROP_IN).is_none());
}

/// Debian's unit and the drop-in, in a tree of their own, the way systemd
/// finds them on the machine.
fn tree(with_the_drop_in: bool) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "atomos-hardened-{}-{with_the_drop_in}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let units = root.join("usr/lib/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dnsmasq.service"),
        units.join("dnsmasq.service"),
    )
    .expect("Debian's unit");
    if with_the_drop_in {
        let drop_in = root.join(DROP_IN.trim_start_matches('/'));
        std::fs::create_dir_all(drop_in.parent().expect("a directory")).expect("made");
        std::fs::write(&drop_in, drop_in_of_the_build()).expect("written");
    }
    root
}

fn drop_in_of_the_build() -> String {
    drop_in(&built())
}

/// What `systemd-analyze security` says of the unit in this tree: whether it
/// is under the ceiling, and the line with the score.
fn analysed(root: &std::path::Path) -> (bool, String) {
    let out = std::process::Command::new("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!(
            "--threshold={}",
            atomos_config::expectations::RESOLVER_EXPOSURE
        ))
        .arg("dnsmasq.service")
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_default()
        .to_owned();
    (out.status.success(), score)
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_hardened_resolver_under_its_ceiling() {
    let (bare, hardened) = (tree(false), tree(true));
    let (bare_passes, bare_score) = analysed(&bare);
    let (passes, score) = analysed(&hardened);
    let _ = std::fs::remove_dir_all(&bare);
    let _ = std::fs::remove_dir_all(&hardened);
    assert!(
        !bare_passes,
        "Debian's unit alone is over the ceiling, or the ceiling proves nothing: {bare_score}"
    );
    assert!(passes, "the hardened resolver is over its ceiling: {score}");
}

#[test]
fn a_daemon_is_hardened_as_it_is_described_and_refused_where_it_cannot_be_said() {
    use atomos_modules::systemd::{Capability, Daemon, Network, harden};
    let quiet = Daemon {
        unit: "quiet.service",
        because: &["it answers nobody."],
        network: Network::Unix,
        watches_interfaces: false,
        capabilities: &[],
        writes: &[],
        runtime: None,
    };
    let mut image = base::image();
    harden(&mut image, &quiet).expect("hardened");
    let written = String::from_utf8(
        image
            .read("/etc/systemd/system/quiet.service.d/90-atomos-hardening.conf")
            .expect("the drop-in")
            .to_vec(),
    )
    .expect("text");
    assert!(
        written.contains("RestrictAddressFamilies=AF_UNIX\n"),
        "{written}"
    );
    assert!(
        written.contains("CapabilityBoundingSet=\n"),
        "nothing kept: {written}"
    );
    assert!(!written.contains("ReadWritePaths"), "{written}");
    assert!(!written.contains("RuntimeDirectory"), "{written}");

    for (refused, why) in [
        (
            Daemon {
                unit: "../escape",
                ..quiet
            },
            "not a service's name",
        ),
        (
            Daemon {
                because: &["two\nlines"],
                ..quiet
            },
            "is not one line",
        ),
        (
            Daemon {
                writes: &["/var/lib/with space"],
                ..quiet
            },
            "is not a path a unit can list",
        ),
        (
            Daemon {
                writes: &["relative"],
                capabilities: &[Capability::SwitchUser],
                ..quiet
            },
            "is not a path a unit can list",
        ),
    ] {
        let said = atomos_modulekit::said(&harden(&mut base::image(), &refused).expect_err(why));
        assert!(said.contains(why), "{said}");
    }
}
