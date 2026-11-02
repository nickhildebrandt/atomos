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
use atomos_modules::systemd::{Capability, Daemon, harden};

/// A machine that runs a network, and so a resolver -- and a site on it, and
/// so Caddy -- with a radio, and so a supplicant.
const GATEWAY: &str = "\
name: gw
domain: office.example.com
networks:
  - name: private
    role: provider
    vlan: 10
    address: 192.168.10.1/24
    dhcp:
      range: 192.168.10.100-192.168.10.200
apps:
  - name: intranet
    description: The office's pages
    command: [/usr/bin/busybox, httpd, -f, -p, \"8080\", -h, /srv]
    isolated: false
    port: 8080
    reachable_from: [private]
vault:
  unlock: passphrase
drivers: [wifi]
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
        "ReadWritePaths=/var/lib/misc /run/dnsmasq-dnssec\n",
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
    let config = parse("gw.yaml", "name: gw\n").expect("parses");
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

/// Debian's unit and the drop-in the build wrote, in a tree of their own, the
/// way systemd finds them on the machine.
fn tree(unit: &str, drop_in: Option<&str>) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "atomos-hardened-{}-{unit}-{}",
        std::process::id(),
        drop_in.is_some()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let units = root.join("usr/lib/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/{unit}")),
        units.join(unit),
    )
    .expect("Debian's unit");
    if let Some(drop_in) = drop_in {
        let path = root.join(format!(
            "etc/systemd/system/{unit}.d/90-atomos-hardening.conf"
        ));
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(&path, drop_in).expect("written");
    }
    root
}

/// What `systemd-analyze security` says of a unit in this tree: whether it is
/// under the ceiling, the line with the score, and everything it said.
fn analysed(root: &std::path::Path, unit: &str, ceiling: u32) -> (bool, String, String) {
    let out = std::process::Command::new("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={ceiling}"))
        .arg(unit)
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_default()
        .to_owned();
    (out.status.success(), score, said)
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_every_hardened_daemon_under_its_ceiling() {
    use atomos_config::expectations::{
        BACKEND_EXPOSURE, CLOCK_EXPOSURE, RESOLVER_EXPOSURE, SITES_EXPOSURE, SMART_EXPOSURE,
        SUPPLICANT_EXPOSURE,
    };
    let image = built();
    let written = |unit: &str| {
        String::from_utf8(
            image
                .read(&format!(
                    "/etc/systemd/system/{unit}.d/90-atomos-hardening.conf"
                ))
                .unwrap_or_else(|| panic!("no drop-in for {unit}"))
                .to_vec(),
        )
        .expect("text")
    };
    for (unit, ceiling) in [
        ("dnsmasq.service", RESOLVER_EXPOSURE),
        ("NetworkManager.service", BACKEND_EXPOSURE),
        ("chrony.service", CLOCK_EXPOSURE),
        ("caddy.service", SITES_EXPOSURE),
        ("wpa_supplicant.service", SUPPLICANT_EXPOSURE),
        ("smartmontools.service", SMART_EXPOSURE),
    ] {
        let (bare, hardened) = (tree(unit, None), tree(unit, Some(&written(unit))));
        let (bare_passes, bare_score, _) = analysed(&bare, unit, ceiling);
        let (passes, score, said) = analysed(&hardened, unit, ceiling);
        // An allow list, whatever the package's unit said first: a deny list
        // left in force lets through everything it does not name.
        assert!(
            !said.contains("System call deny list defined"),
            "{unit} runs on a deny list:\n{said}"
        );
        let _ = std::fs::remove_dir_all(&bare);
        let _ = std::fs::remove_dir_all(&hardened);
        assert!(
            !bare_passes,
            "Debian's {unit} alone is under {ceiling}, or the ceiling proves nothing: {bare_score}"
        );
        assert!(passes, "{unit} is over its ceiling of {ceiling}: {score}");
        eprintln!("{unit}: {bare_score} / {score}");
    }
}

/// A daemon that needs nothing, for the writer's own tests.
const QUIET: Daemon = Daemon {
    unit: "quiet.service",
    because: &["it answers nobody."],
    families: &["AF_UNIX"],
    capabilities: &[],
    writes: &[],
    runtime: None,
    state: None,
    devices: &[],
    system_calls: &[],
    lifted: &[],
};

/// The drop-in written for [`QUIET`].
fn quiet_drop_in(image: &Rootfs) -> String {
    String::from_utf8(
        image
            .read("/etc/systemd/system/quiet.service.d/90-atomos-hardening.conf")
            .expect("the drop-in")
            .to_vec(),
    )
    .expect("text")
}

#[test]
fn a_daemon_is_hardened_as_it_is_described() {
    let mut image = base::image();
    harden(&mut image, &QUIET).expect("hardened");
    let written = quiet_drop_in(&image);
    // Every list reset before it is said: a package's wider grant merged with
    // this one would survive under it.
    for line in [
        "RestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\n",
        // The first filter systemd reads decides allow or deny: a package's
        // deny list must not be what this one is merged into.
        "SystemCallFilter=\nSystemCallFilter=@system-service\n",
        "SystemCallArchitectures=\nSystemCallArchitectures=native\n",
        "CapabilityBoundingSet=\nCapabilityBoundingSet=\n",
        "ReadWritePaths=\n",
        "DeviceAllow=\nPrivateDevices=yes\n",
        "ProtectClock=yes\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(!written.contains("RuntimeDirectory"), "{written}");

    let mut image = base::image();
    harden(
        &mut image,
        &Daemon {
            devices: &["char-rtc rw"],
            system_calls: &["@clock"],
            lifted: &[("ProtectClock", "it keeps the clock")],
            capabilities: &[Capability::SetClock],
            runtime: Some("quiet"),
            state: Some("quiet"),
            ..QUIET
        },
    )
    .expect("hardened");
    let written = quiet_drop_in(&image);
    for line in [
        "DeviceAllow=\nDeviceAllow=char-rtc rw\n",
        "DevicePolicy=closed\n",
        "SystemCallFilter=@clock\n",
        "CapabilityBoundingSet=CAP_SYS_TIME\n",
        "# Lifted from the baseline: ProtectClock, because it keeps the clock.\n",
        // Kept when it stops, as the directory it made itself would be.
        "RuntimeDirectory=quiet\nRuntimeDirectoryPreserve=yes\n",
        // And one that outlives it, its account's.
        "StateDirectory=quiet\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(!written.contains("ProtectClock=yes"), "{written}");
    assert!(!written.contains("PrivateDevices"), "{written}");
}

#[test]
fn a_daemon_is_refused_where_its_description_cannot_be_said() {
    for (refused, why) in [
        (
            Daemon {
                unit: "../escape",
                ..QUIET
            },
            "not a service's name",
        ),
        // A name of a service's characters that is no service, and a
        // service's that a unit's name cannot hold.
        (
            Daemon {
                unit: "quiet.socket",
                ..QUIET
            },
            "not a service's name",
        ),
        (
            Daemon {
                unit: "qui et.service",
                ..QUIET
            },
            "not a service's name",
        ),
        (
            Daemon {
                because: &["two\nlines"],
                ..QUIET
            },
            "is not one line",
        ),
        (
            Daemon {
                writes: &["/var/lib/with space"],
                ..QUIET
            },
            "is not a path a unit can list",
        ),
        (
            Daemon {
                writes: &["relative"],
                ..QUIET
            },
            "is not a path a unit can list",
        ),
        (
            Daemon {
                devices: &["/dev/sda"],
                ..QUIET
            },
            "is not a device and its access",
        ),
        (
            Daemon {
                state: Some("../elsewhere"),
                ..QUIET
            },
            "is not a directory's name",
        ),
        (
            Daemon {
                runtime: Some(""),
                ..QUIET
            },
            "is not a directory's name",
        ),
        (
            Daemon {
                lifted: &[("PrivateNetwork", "it wants to")],
                ..QUIET
            },
            "is not the baseline's to lift",
        ),
    ] {
        let said = atomos_modulekit::said(&harden(&mut base::image(), &refused).expect_err(why));
        assert!(said.contains(why), "{said}");
    }
}
