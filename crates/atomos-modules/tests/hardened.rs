// SPDX-License-Identifier: Apache-2.0

//! Debian's own daemons, run under the baseline every unit of atomos's
//! carries (Q-091): a drop-in over the package's unit, or a unit of
//! atomos's own in its place, and systemd's own measure of what the unit
//! may then do held under a ceiling.

mod common;

use atomos_config::expectations::resolver_unit_file;
use atomos_config::layers::Layer;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sources::Sources;
use atomos_modules::systemd::{Daemon, harden, run_as};
use atomos_program_manifest::{AddressFamily, Capability};

use common::files::text;
use common::sandboxes::Nothing;

/// A machine that runs a network, and so a resolver and a DHCP server --
/// with a radio, and so a supplicant.
const GATEWAY: &str = "\
vault:
  unlock: passphrase
networks:
  - network: private
    role: provider
hardware: [wifi]
";

/// The project [`GATEWAY`] is of: its domain, the network it runs, and its
/// site, whose zone one country keeps -- the radio's.
const PROJECT: &str = "\
domain: home.arpa
sites:
  - name: here
    timezone: Europe/Vienna
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
";

/// The unit of the network's Kea, atomos's own.
const DHCP_UNIT: &str = "/etc/systemd/system/atomos-kea@private.service";

/// Requirement: the resolver runs as its own account from its first
/// instruction, under the baseline, with binding port 53 and nothing more,
/// and is reloaded through its own control program (Q-091, the owner,
/// 2026-12-23 07:20). Technique: equivalence partitioning over what a unit
/// grants -- its account, its capabilities, its families, its devices and
/// its commands. Oracle: the unit as systemd reads it, the last value of
/// each directive winning, against the record the module declares.
#[test]
fn the_resolver_runs_as_its_own_account_and_keeps_only_what_answering_needs() {
    let written = text(
        &common::build_on(PROJECT, GATEWAY, &Nothing),
        &resolver_unit_file(),
    );
    let said = common::units::directives(&written);
    for (directive, value) in [
        ("Type", "notify"),
        ("User", "unbound"),
        ("Group", "unbound"),
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("MemoryDenyWriteExecute", "yes"),
        ("SystemCallFilter", "@system-service memfd_secret"),
        ("PrivateDevices", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_NETLINK"),
        ("CapabilityBoundingSet", "CAP_NET_BIND_SERVICE"),
        ("AmbientCapabilities", "CAP_NET_BIND_SERVICE"),
        ("RuntimeDirectory", "unbound"),
        ("RuntimeDirectoryMode", "0750"),
        ("UMask", "0077"),
        // Started again after every failure, for as long as it fails, a
        // second and then up to a minute apart, never given up: a passing
        // fault must not leave the machine's names unanswered for good.
        ("Restart", "on-failure"),
        ("RestartSec", "1s"),
        ("RestartSteps", "6"),
        ("RestartMaxDelaySec", "1min"),
        ("StartLimitIntervalSec", "0"),
        ("WantedBy", "multi-user.target"),
    ] {
        assert_eq!(
            said.get(directive).map(String::as_str),
            Some(value),
            "{directive} in:\n{written}"
        );
    }
    // Its commands, exactly: the resolver in the foreground with no file of
    // its process's, and a reload by atomos's own program (decision 0313).
    let commands: Vec<&str> = written
        .lines()
        .filter(|line| line.starts_with("Exec"))
        .collect();
    assert_eq!(
        commands,
        [
            "ExecStart=/usr/sbin/unbound -d -p",
            "ExecReload=/usr/lib/atomos/atomos-unbound-reload",
        ],
        "{written}"
    );
}

/// The programs that read the resolver's files under `/etc/unbound`, and
/// with them the sockets those files name.
const RESOLVER_READERS: [&str; 4] = [
    "/usr/sbin/unbound",
    "/usr/sbin/unbound-control",
    "/usr/sbin/unbound-checkconf",
    "/usr/sbin/unbound-anchor",
];

/// The places of the image's units, the package's first: a unit or drop-in
/// of `/etc` takes the place of one of the same name there.
const UNIT_PLACES: [&str; 2] = ["usr/lib/systemd/system/", "etc/systemd/system/"];

/// The regular file at `path` of `image`, its symbolic links followed --
/// eight at most, as a path the kernel resolves would not go on for ever --
/// or none: nothing there, a directory, or a link to `/dev/null`, which is
/// how a unit is masked.
fn followed<'i>(image: &'i Rootfs, path: &str) -> Option<&'i [u8]> {
    let mut path = path.trim_start_matches('/').to_owned();
    for _ in 0..8 {
        match &image.entry(&format!("/{path}"))?.content {
            Content::File(bytes) => return Some(bytes),
            Content::Symlink(target) => {
                let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
                let joined = target
                    .strip_prefix('/')
                    .map_or_else(|| format!("{parent}/{target}"), str::to_owned);
                let mut parts: Vec<&str> = Vec::new();
                for part in joined.split('/') {
                    match part {
                        "" | "." => {}
                        ".." => {
                            parts.pop();
                        }
                        part => parts.push(part),
                    }
                }
                path = parts.join("/");
            }
            Content::Directory | Content::HardLink(_) => return None,
        }
    }
    None
}

/// The units of `image` that run a reader of the resolver's files, each by
/// its name with its text as systemd reads it (systemd.unit(5)): its file,
/// one of `/etc` in place of the package's of the same name, then its
/// drop-ins -- its own `<name>.d/` and every service's `service.d/` -- in
/// the order of their file names, whichever directory holds them, one of
/// `/etc` in place of the package's of the same file name. A unit reads
/// the files where a word of an `Exec*=` command is one of
/// [`RESOLVER_READERS`] by its name, or a program of the image whose text
/// names one by its path -- through a shell's `-c`, `env` or a script of
/// atomos's. A masked unit runs nothing.
fn units_reading_the_resolver_s_files(
    image: &Rootfs,
) -> std::collections::BTreeMap<String, String> {
    let mut units = std::collections::BTreeMap::new();
    for place in UNIT_PLACES {
        for path in image.entries().keys() {
            if let Some(name) = path.strip_prefix(place)
                && name.ends_with(".service")
                && !name.contains('/')
            {
                units.insert(name.to_owned(), path.clone());
            }
        }
    }
    let readers: Vec<&str> = RESOLVER_READERS
        .iter()
        .filter_map(|reader| reader.rsplit('/').next())
        .collect();
    units
        .into_iter()
        .filter_map(|(name, path)| {
            let mut read = String::from_utf8_lossy(followed(image, &path)?).into_owned();
            let mut drop_ins = std::collections::BTreeMap::new();
            for place in UNIT_PLACES {
                for directory in [format!("{name}.d/"), "service.d/".to_owned()] {
                    for path in image.entries().keys() {
                        if let Some(file) = path
                            .strip_prefix(place)
                            .and_then(|rest| rest.strip_prefix(directory.as_str()))
                            && std::path::Path::new(file)
                                .extension()
                                .is_some_and(|extension| extension == "conf")
                            && !file.contains('/')
                        {
                            drop_ins.insert(file.to_owned(), path.clone());
                        }
                    }
                }
            }
            for path in drop_ins.values() {
                if let Some(drop_in) = followed(image, path) {
                    read.push('\n');
                    read.push_str(&String::from_utf8_lossy(drop_in));
                }
            }
            let reads = read
                .lines()
                .filter(|line| line.trim_start().starts_with("Exec"))
                .filter_map(|line| line.split_once('='))
                .flat_map(|(_, command)| command.split_whitespace())
                .map(|word| {
                    word.trim_start_matches(['-', '@', ':', '+', '!'])
                        .trim_matches(['"', '\'', ';'])
                })
                .any(|word| {
                    word.rsplit('/')
                        .next()
                        .is_some_and(|program| readers.contains(&program))
                        || (word.starts_with('/')
                            && followed(image, word).is_some_and(|text| {
                                let text = String::from_utf8_lossy(text);
                                RESOLVER_READERS.iter().any(|reader| text.contains(reader))
                            }))
                });
            reads.then_some((name, read))
        })
        .collect()
}

/// Whether a unit whose text is `unit` -- its file, then its drop-ins --
/// may open a socket of `family`, as systemd.exec(5) reads
/// `RestrictAddressFamilies=`: no assignment restricts nothing; the first
/// is a list of the families allowed, or with `~` of those denied, `none`
/// allowing none; a later list of the same kind adds to it and one of the
/// other kind takes its families away; an empty assignment undoes all
/// before it.
fn permits(unit: &str, family: &str) -> bool {
    // The list, where one is: whether it allows, and its families.
    let mut restricted: Option<(bool, std::collections::BTreeSet<&str>)> = None;
    for value in unit
        .lines()
        .filter_map(|line| line.trim().strip_prefix("RestrictAddressFamilies="))
        .map(str::trim)
    {
        if value.is_empty() {
            restricted = None;
            continue;
        }
        if value == "none" {
            restricted = Some((true, std::collections::BTreeSet::new()));
            continue;
        }
        let (denies, listed) = value
            .strip_prefix('~')
            .map_or((false, value), |listed| (true, listed));
        if let Some((allows, families)) = &mut restricted {
            if *allows == denies {
                for listed in listed.split_whitespace() {
                    families.remove(listed);
                }
            } else {
                families.extend(listed.split_whitespace());
            }
        } else {
            restricted = Some((!denies, listed.split_whitespace().collect()));
        }
    }
    restricted.is_none_or(|(allows, families)| families.contains(family) == allows)
}

/// Verifies: REQ-SEC-225. Technique: decision-table. Oracle: specification
/// (systemd.exec(5) on `RestrictAddressFamilies=`).
///
/// The table: no assignment; an allow list with the family and without; a
/// deny list with it and without; `none`; an allow list a later one adds
/// the family to, and one a later deny list takes it from; a deny list a
/// later one adds it to, and one a later allow list takes it from; an
/// empty assignment undoing a list.
#[test]
fn restricted_families_are_read_as_systemd_reads_them() {
    for (unit, permitted) in [
        ("[Service]\n", true),
        ("RestrictAddressFamilies=AF_UNIX AF_NETLINK\n", true),
        ("RestrictAddressFamilies=AF_UNIX AF_INET\n", false),
        ("RestrictAddressFamilies=~AF_PACKET AF_NETLINK\n", false),
        ("RestrictAddressFamilies=~AF_PACKET\n", true),
        ("RestrictAddressFamilies=none\n", false),
        (
            "RestrictAddressFamilies=AF_UNIX\nRestrictAddressFamilies=AF_NETLINK\n",
            true,
        ),
        (
            "RestrictAddressFamilies=AF_UNIX AF_NETLINK\nRestrictAddressFamilies=~AF_NETLINK\n",
            false,
        ),
        (
            "RestrictAddressFamilies=~AF_PACKET\nRestrictAddressFamilies=~AF_NETLINK\n",
            false,
        ),
        (
            "RestrictAddressFamilies=~AF_NETLINK\nRestrictAddressFamilies=AF_NETLINK\n",
            true,
        ),
        (
            "RestrictAddressFamilies=AF_UNIX\nRestrictAddressFamilies=\n",
            true,
        ),
        (
            "RestrictAddressFamilies=none\nRestrictAddressFamilies=AF_NETLINK\n",
            true,
        ),
    ] {
        assert_eq!(permits(unit, "AF_NETLINK"), permitted, "{unit:?}");
    }
}

/// Verifies: REQ-SEC-225. Technique: partition. Oracle: specification (the
/// families each unit may open, its drop-ins read after it, as systemd
/// reads them). Escape: ESC-8.
///
/// Unbound resolves the `interface:` lines of its configuration through
/// getifaddrs(3) -- netlink -- and refuses to start where it cannot (stage
/// 3 at 0637d332: "getifaddrs: Address family not supported by protocol").
/// Wherever a file of the resolver's names a socket so, every unit that
/// runs a reader of those files -- the resolver, its control program, its
/// checker, its anchor's keeper, directly or from a program of the image --
/// may open netlink. The lease names reach the control socket by its path
/// and read no file of Unbound's: theirs is `AF_UNIX` alone (networks'
/// tests).
#[test]
fn every_unit_that_reads_the_resolver_s_files_may_list_the_machine_s_addresses() {
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let said: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/unbound/"))
        .filter_map(|path| image.read(&format!("/{path}")))
        .flat_map(|content| {
            String::from_utf8_lossy(content)
                .lines()
                .map(|line| line.trim().to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    let directive = "interface:";
    assert!(
        said.iter().any(|line| line.starts_with(directive)),
        "a served network's resolver names its sockets by {directive}"
    );
    let units = units_reading_the_resolver_s_files(&image);
    // The resolver is among them: the search finds what it is for.
    let name = atomos_config::schema::dns::RESOLVER_UNIT;
    assert!(units.contains_key(name), "{name} among {:?}", units.keys());
    for (name, unit) in &units {
        assert!(
            permits(unit, "AF_NETLINK"),
            "{name} reads the resolver's files but may not open netlink:\n{unit}"
        );
    }
}

#[test]
fn the_dhcp_server_runs_under_the_baseline_and_keeps_only_what_handing_out_needs() {
    let written = text(&common::build_on(PROJECT, GATEWAY, &Nothing), DHCP_UNIT);
    for line in [
        "NoNewPrivileges=yes\n",
        "ProtectSystem=strict\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_PACKET AF_NETLINK\n",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    // Its leases, in Kea's state directory, and nothing else: what they are
    // named is another service's to read (decision 0076).
    assert!(!written.contains("ReadWritePaths=/"), "{written}");
    // And written so that its group reads them: the reader of their names
    // is a member of it (stage 3 found the baseline's 0077 refusing it).
    // Its group, and nobody else, whatever the state directory's mode.
    assert!(written.contains("\nUMask=0027\n"), "{written}");
    assert_eq!(written.matches("UMask=").count(), 1, "{written}");
    assert!(!written.contains("Excepted from the baseline"), "{written}");
    // Its configuration directory as its package makes it: no unit of
    // atomos's makes it again.
    assert!(!written.contains("ConfigurationDirectory"), "{written}");
    assert!(
        written.contains("\nReadOnlyPaths=/etc/kea/kea-dhcp4-private.conf\n"),
        "{written}"
    );
}

#[test]
fn a_machine_that_runs_no_resolver_hardens_none() {
    let config = common::alone("");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(image.read(&resolver_unit_file()).is_none());
    assert!(image.read(DHCP_UNIT).is_none());
}

/// Debian's unit and the drop-in the build wrote, in a tree of their own, the
/// way systemd finds them on the machine.
fn tree(unit: &str, drop_in: Option<&str>) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-hardened-{unit}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("usr/lib/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    atomos_testkit::mode::copied(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/fixtures/units/{unit}")),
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
    temporary
}

/// What the image's `systemd-analyze security` -- Debian's, pinned
/// (decision 0077) -- says of a unit in this tree: whether it is under the
/// ceiling, the line with the score, and everything it said.
fn analysed(root: &std::path::Path, unit: &str, ceiling: u32) -> (bool, String, String) {
    let out = atomos_testkit::run::pinned("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={ceiling}"))
        .arg(unit)
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_default()
        .to_owned();
    (out.status.success(), score, said)
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_every_hardened_daemon_under_its_ceiling() {
    use atomos_config::expectations::{
        BACKEND_EXPOSURE, BLUETOOTH_EXPOSURE, DHCP_EXPOSURE, RESOLVER_EXPOSURE, SMART_EXPOSURE,
        SUPPLICANT_EXPOSURE, ZED_EXPOSURE,
    };
    // And a pool, for ZFS's event daemon, and Bluetooth, for BlueZ.
    let image = common::build_on(
        PROJECT,
        &format!(
            "{}pools:\n  - name: data\n    disks: 1\n    \
             datasets:\n      - name: srv\n        path: /srv\n",
            GATEWAY.replace("hardware: [wifi]", "hardware: [wifi, bluetooth]")
        ),
        &Nothing,
    );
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
        ("NetworkManager.service", BACKEND_EXPOSURE),
        ("wpa_supplicant.service", SUPPLICANT_EXPOSURE),
        ("bluetooth.service", BLUETOOTH_EXPOSURE),
        ("smartmontools.service", SMART_EXPOSURE),
        ("zfs-zed.service", ZED_EXPOSURE),
    ] {
        let (bare, hardened) = (tree(unit, None), tree(unit, Some(&written(unit))));
        let (bare_passes, bare_score, _) = analysed(bare.path(), unit, ceiling);
        let (passes, score, said) = analysed(hardened.path(), unit, ceiling);
        // An allow list, whatever the package's unit said first: a deny list
        // left in force lets through everything it does not name.
        assert!(
            !said.contains("System call deny list defined"),
            "{unit} runs on a deny list:\n{said}"
        );
        assert!(
            !bare_passes,
            "Debian's {unit} alone is under {ceiling}, or the ceiling proves nothing: {bare_score}"
        );
        assert!(passes, "{unit} is over its ceiling of {ceiling}: {score}");
        eprintln!("{unit}: {bare_score} / {score}");
    }
    // Each network's Kea, and the resolver, in a unit of atomos's own in
    // place of Debian's, which is far over the ceiling.
    for (debian, unit, ceiling) in [
        (
            "kea-dhcp4-server.service",
            "atomos-kea@private.service",
            DHCP_EXPOSURE,
        ),
        ("unbound.service", "unbound.service", RESOLVER_EXPOSURE),
    ] {
        let shipped = tree(debian, None);
        let (bare_passes, bare_score, _) = analysed(shipped.path(), debian, ceiling);
        assert!(
            !bare_passes,
            "Debian's {debian} alone is under the ceiling: {bare_score}"
        );
        let own = tempfile::Builder::new()
            .prefix("atomos-hardened-own-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let path = own.path().join(format!("etc/systemd/system/{unit}"));
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(&path, text(&image, &format!("/etc/systemd/system/{unit}")))
            .expect("written");
        let (passes, score, said) = analysed(own.path(), unit, ceiling);
        assert!(
            !said.contains("System call deny list defined"),
            "{unit} runs on a deny list:\n{said}"
        );
        assert!(passes, "{unit} is over its ceiling of {ceiling}: {score}");
        eprintln!("{unit}: {bare_score} / {score}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_sound_stack_s_services_under_their_ceilings() {
    // Decision 0220, measurement 0157: PipeWire's three user units under
    // their drop-ins -- each over its ceiling as Debian ships it, so that a
    // drop-in that did not apply fails. A user unit is scored as its file
    // merged with the drop-in, which is how systemd reads the two: `--root`
    // reads no user units.
    use atomos_config::media::{SOUND_EXPOSURE, SOUND_UNITS};

    let image = common::build("hardware: [audio]\n", &Nothing);
    for unit in SOUND_UNITS {
        let shipped = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/units/{unit}")),
        )
        .expect("Debian's unit");
        let drop_in = text(
            &image,
            &format!("/usr/lib/systemd/user/{unit}.d/90-atomos-hardening.conf"),
        );
        let scored = |text: &str| {
            let directory = tempfile::Builder::new()
                .prefix(&format!("atomos-hardened-{unit}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own");
            let file = directory.path().join(unit);
            std::fs::write(&file, text).expect("written");
            let out = atomos_testkit::run::pinned("systemd-analyze")
                .args(["security", "--offline=true"])
                .arg(format!("--threshold={SOUND_EXPOSURE}"))
                .arg(&file)
                .output()
                .expect("unshare runs");
            let said = String::from_utf8_lossy(&out.stdout).into_owned();
            let score = said
                .lines()
                .find(|line| line.contains("Overall exposure level"))
                .unwrap_or_default()
                .to_owned();
            (out.status.success(), score, said)
        };
        let (bare_passes, bare_score, _) = scored(&shipped);
        let (passes, score, said) = scored(&format!("{shipped}\n{drop_in}"));
        assert!(
            !said.contains("System call deny list defined"),
            "{unit} runs on a deny list:\n{said}"
        );
        assert!(
            !bare_passes,
            "Debian's {unit} alone is under the ceiling: {bare_score}"
        );
        assert!(
            passes,
            "{unit} is over its ceiling of {SOUND_EXPOSURE}: {score}"
        );
        eprintln!("{unit}: {bare_score} / {score}");
    }
}

/// A daemon that needs nothing, for the writer's own tests.
const QUIET: Daemon = Daemon {
    unit: "quiet.service",
    layer: Layer::Workload,
    tasks: None,
    because: &["it answers nobody."],
    families: &[AddressFamily::Unix],
    capabilities: &[],
    writes: &[],
    runtime: None,
    state: None,
    configuration_mode: None,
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
    let mut image = common::image();
    harden(&mut image, &QUIET).expect("hardened");
    let written = quiet_drop_in(&image);
    // Every list reset before it is said: a package's wider grant merged with
    // this one would survive under it.
    for line in [
        "RestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\n",
        // The first filter systemd reads decides allow or deny: a package's
        // deny list must not be what this one is merged into.
        "SystemCallFilter=\nSystemCallFilter=@system-service memfd_secret\n",
        "SystemCallArchitectures=\nSystemCallArchitectures=native\n",
        "CapabilityBoundingSet=\nCapabilityBoundingSet=\n",
        "ReadWritePaths=\n",
        "DeviceAllow=\nPrivateDevices=yes\n",
        "ProtectClock=yes\n",
        // In the slice of the layer it is described in (decision 0152).
        "\nSlice=workload.slice\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(!written.contains("RuntimeDirectory"), "{written}");
    assert!(!written.contains("ConfigurationDirectoryMode"), "{written}");
    // A daemon that declares no ceiling of tasks is given none of its own.
    assert!(!written.contains("TasksMax"), "{written}");

    let mut image = common::image();
    harden(
        &mut image,
        &Daemon {
            devices: &["char-rtc rw"],
            system_calls: &["@clock"],
            lifted: &[("ProtectClock", "it keeps the clock")],
            capabilities: &[Capability::SetClock],
            runtime: Some("quiet"),
            state: Some("quiet"),
            configuration_mode: Some(0o2750),
            tasks: Some(1),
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
        // Its configuration directory's mode as its package has it, in the
        // four digits systemd reads.
        "ConfigurationDirectoryMode=2750\n",
        // The ceiling of tasks it declares -- bluetoothd's one -- with room
        // for the helper systemd's executor forks beside itself while it
        // sets up the state directory (measured 2026-12-27: at one, every
        // start failed with EAGAIN before bluetoothd ran); the build sums
        // it over the workload's units against its bound.
        "TasksMax=2\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert!(!written.contains("ProtectClock=yes"), "{written}");
    assert!(!written.contains("PrivateDevices"), "{written}");
}

/// Verifies: REQ-BOOT-215. Technique: decision-table. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_daemon_s_ceiling_of_tasks_holds_what_its_start_holds() {
    // Its program's tasks where its start holds no more; the executor and
    // its helper for a state directory the drop-in gives it; and with PAM's
    // process beside them, as its package's unit says `PAMName=` -- the
    // drop-in's settings read over the package's.
    let ceiling = |packaged: Option<&str>, state: Option<&'static str>, tasks: u32| {
        let mut image = common::image();
        if let Some(unit) = packaged {
            image
                .undergo(
                    &[],
                    vec![(
                        "usr/lib/systemd/system/quiet.service".to_owned(),
                        atomos_modulekit::rootfs::Entry::file(unit, 0o644),
                    )],
                )
                .expect("the package's unit");
        }
        harden(
            &mut image,
            &Daemon {
                state,
                tasks: Some(tasks),
                ..QUIET
            },
        )
        .expect("hardened");
        let written = quiet_drop_in(&image);
        written
            .lines()
            .find_map(|line| line.strip_prefix("TasksMax="))
            .map_or_else(|| panic!("no TasksMax= in:\n{written}"), str::to_owned)
    };
    assert_eq!(ceiling(None, None, 1), "1");
    assert_eq!(ceiling(None, Some("quiet"), 1), "2");
    assert_eq!(ceiling(None, Some("quiet"), 5), "5");
    let session = "[Service]\nExecStart=/usr/bin/quiet\nPAMName=login\n";
    assert_eq!(ceiling(Some(session), Some("quiet"), 1), "3");
    let emptied = "[Service]\nExecStart=/usr/bin/quiet\nStateDirectory=quiet\n";
    assert_eq!(ceiling(Some(emptied), None, 1), "2");
    // The package's unit read as systemd and the build's check read it
    // (atomos_modulekit::unit_file): spaces about the equals sign, a line
    // continued, and a setting of another section, which is none of the
    // service's.
    let spaced = "[Service]\nExecStart=/usr/bin/quiet\nStateDirectory = quiet\n";
    assert_eq!(ceiling(Some(spaced), None, 1), "2");
    let continued = "[Service]\nExecStart=/usr/bin/quiet \\\n  --quiet\nRuntimeDirectory=quiet\n";
    assert_eq!(ceiling(Some(continued), None, 1), "2");
    let elsewhere = "[Unit]\nStateDirectory=quiet\n[Service]\nExecStart=/usr/bin/quiet\n";
    assert_eq!(ceiling(Some(elsewhere), None, 1), "1");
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
                configuration_mode: Some(0o10_000),
                ..QUIET
            },
            "10000 is not a directory's mode",
        ),
        (
            Daemon {
                lifted: &[("PrivateNetwork", "it wants to")],
                ..QUIET
            },
            "is not the baseline's to lift",
        ),
    ] {
        let said = atomos_error::said(&harden(&mut common::image(), &refused).expect_err(why));
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn a_daemon_runs_as_its_user_with_the_capabilities_its_hardening_keeps() {
    let mut image = common::image();
    let networked = Daemon {
        capabilities: &[
            Capability::RawSocket,
            Capability::ManageNetwork,
            Capability::RawSocket,
        ],
        ..QUIET
    };
    run_as(&mut image, &networked, "quiet-daemon").expect("its user");
    let written = String::from_utf8(
        image
            .read("/etc/systemd/system/quiet.service.d/91-atomos-user.conf")
            .expect("the drop-in")
            .to_vec(),
    )
    .expect("text");
    assert!(
        written.ends_with(
            "[Service]\nUser=quiet-daemon\nAmbientCapabilities=\n\
             AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n"
        ),
        "{written}"
    );
    // A name no account takes, and a unit that is none.
    for (user, daemon, why) in [
        ("", QUIET, "is not an account's name"),
        ("Quiet Daemon", QUIET, "is not an account's name"),
        (
            "quiet",
            Daemon {
                unit: "quiet",
                ..QUIET
            },
            "not a service's name",
        ),
    ] {
        let said = atomos_error::said(&run_as(&mut common::image(), &daemon, user).expect_err(why));
        assert!(said.contains(why), "{said}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_service_that_names_the_leases_under_its_ceiling() {
    // A unit of atomos's own, written through the unit module and so under
    // its baseline from the start: the ceiling the booted machine is held to
    // (`hardening:confined/atomos-lease-names.service`).
    use atomos_config::expectations::NAMING_EXPOSURE;
    use atomos_modules::kea::NAMING;
    let program = atomos_programs::LEASE_NAMES.path;
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let unit = format!("{NAMING}.service");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hardened-naming-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(
        units.join(&unit),
        text(&image, &format!("/etc/systemd/system/{unit}")),
    )
    .expect("the unit");
    let program = root.join(&program[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("the program");
    let (passes, score, said) = analysed(root, &unit, NAMING_EXPOSURE);
    assert!(
        !said.contains("System call deny list defined"),
        "{unit} runs on a deny list:\n{said}"
    );
    assert!(
        passes,
        "{unit} is over its ceiling of {NAMING_EXPOSURE}: {score}"
    );
    eprintln!("{unit}: {score}");
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_service_that_fills_the_firewall_s_sets_under_its_ceiling() {
    // The loader of the firewall's sets (decision 0092), a unit of atomos's
    // own under the baseline: the ceiling the booted machine is held to
    // (`hardening:confined/atomos-feeds-sets.service`).
    use atomos_config::expectations::THREATS_SETS_EXPOSURE;
    use atomos_config::threats::{PROGRAM, SETS};
    let image = common::build_on(
        &format!("{PROJECT}  - name: uplink\n    internet: exposed\n"),
        &format!(
            "{GATEWAY}  - network: uplink\n    address: dhcp\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      to: uplink\n"
        )
        .replace("hardware: [wifi]\n", ""),
        &Nothing,
    );
    let unit = format!("{SETS}.service");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hardened-sets-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("made");
    std::fs::write(
        units.join(&unit),
        text(&image, &format!("/etc/systemd/system/{unit}")),
    )
    .expect("the unit");
    for program in [PROGRAM, "/usr/sbin/nft"] {
        let at = root.join(&program[1..]);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(&at, b"").expect("the program");
    }
    let (passes, score, said) = analysed(root, &unit, THREATS_SETS_EXPOSURE);
    assert!(
        passes,
        "{unit} is over its ceiling of {THREATS_SETS_EXPOSURE}: {score}\n{said}"
    );
    eprintln!("{unit}: {score}");
}

/// The units of `image` whose supplementary groups name `group`, by their
/// paths: the services that reach what its members may.
fn members_of(image: &Rootfs, group: &str) -> Vec<String> {
    use atomos_modulekit::rootfs::Content;
    image
        .entries()
        .iter()
        .filter(|(path, _)| path.starts_with("etc/systemd/system/") && path.ends_with(".service"))
        // The units' files, not the links that enable them.
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(unit) => Some((path, String::from_utf8_lossy(unit))),
            _ => None,
        })
        .filter(|(_, unit)| {
            unit.lines()
                .filter_map(|line| line.strip_prefix("SupplementaryGroups="))
                .any(|groups| groups.split(' ').any(|named| named == group))
        })
        .map(|(path, _)| path.clone())
        .collect()
}

/// The accounts of an oracle's namespace laid in `at`'s `etc`: `account`,
/// as Debian's package makes it, a member of its group and a stranger,
/// each beside the machine's own -- an entry of the machine's of the same
/// name or number left out, so that none shadows them; and `at` open to
/// each of them.
fn accounts_beside_the_machine_s(at: &std::path::Path, account: &str) {
    let ours = [account, "member", "stranger", "4101", "4102", "4103"];
    for (file, added) in [
        (
            "passwd",
            format!(
                "{account}:x:4101:4101::/nonexistent:/usr/sbin/nologin\n\
                 member:x:4102:4102::/nonexistent:/usr/sbin/nologin\n\
                 stranger:x:4103:4103::/nonexistent:/usr/sbin/nologin\n"
            ),
        ),
        (
            "group",
            format!("{account}:x:4101:\nmember:x:4102:\nstranger:x:4103:\n"),
        ),
    ] {
        let machine = std::fs::read_to_string(format!("/etc/{file}"))
            .expect("the machine's")
            .lines()
            .filter(|entry| {
                let mut fields = entry.split(':');
                let (name, number) = (fields.next(), fields.nth(1));
                ![name, number]
                    .into_iter()
                    .flatten()
                    .any(|field| ours.contains(&field))
            })
            .fold(String::new(), |mut kept, entry| {
                kept.push_str(entry);
                kept.push('\n');
                kept
            });
        std::fs::write(at.join("etc").join(file), format!("{machine}{added}")).expect("written");
    }
    atomos_testkit::mode::set(at, 0o755).expect("its mode");
}

/// The resolver's reload, built from this checkout, laid at `laid` --
/// written by a process of its own: the script starts it, and a fork on
/// another thread must not hold it open for writing then (§5d rule 36).
fn reload_laid(laid: &std::path::Path) {
    let built_reload = atomos_testkit::workspace::program(
        atomos_programs::UNBOUND_RELOAD.package,
        atomos_programs::UNBOUND_RELOAD.name,
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
    std::fs::create_dir_all(laid.parent().expect("beneath the root")).expect("a directory");
    atomos_testkit::executable::write(
        laid,
        std::fs::read(&built_reload).expect("the program cargo built, read"),
        0o755,
    );
}

/// Requirement: the units that drive the resolver reach its control socket
/// as members of its group, and nobody else does, however often it is
/// reloaded -- with Unbound run as its unit says: its own account from its
/// first instruction, its capabilities, no new privileges, its address
/// families, its mask and its runtime directory (Q-091, the owner,
/// 2026-12-23 07:20). Technique: state transition -- started, asked, reloaded as its unit reloads it,
/// asked again -- with a stranger beside each member. Oracle: Unbound's
/// own control protocol answering, and the socket's owner and mode as
/// the kernel says them (measurement 0225).
#[test]
#[ignore = "an oracle: needs the pinned unbound and unbound-control, bwrap, setpriv and unshare with subordinate IDs, and the mechanism stage runs it"]
fn a_member_of_the_resolver_s_group_reaches_its_socket_as_its_unit_starts_and_reloads_it() {
    use common::oracle::{contained_with_accounts, laid_out, scratch};
    let built = common::built_assembled(common::router_of(false));
    let unit = text(&built.image, &resolver_unit_file());
    let said = common::units::directives(&unit);
    let directive = |name: &str| {
        said.get(name)
            .unwrap_or_else(|| panic!("{name} in:\n{unit}"))
            .clone()
    };
    // The members, as the units that drive it say them: each one's
    // supplementary groups name the resolver's account.
    let account = directive("User");
    assert_eq!(
        members_of(&built.image, &account),
        [format!(
            "etc/systemd/system/{}.service",
            atomos_modules::kea::NAMING
        )],
        "the units in the resolver's group"
    );
    let capabilities = |name: &str| {
        directive(name)
            .split(' ')
            .map(|capability| format!("+{}", capability.trim_start_matches("CAP_").to_lowercase()))
            .collect::<Vec<_>>()
            .join(",")
    };
    let (ambient, bounding) = (
        capabilities("AmbientCapabilities"),
        capabilities("CapabilityBoundingSet"),
    );
    assert_eq!(
        [ambient.as_str(), bounding.as_str()],
        ["+net_bind_service"; 2],
        "binding port 53, and nothing more"
    );
    assert_eq!(directive("NoNewPrivileges"), "yes", "{unit}");

    let temporary = scratch("atomos-resolver-group-");
    let at = temporary.path();
    laid_out(&built.image, &["etc/"], at);
    accounts_beside_the_machine_s(at, &account);
    // Its reload, atomos's own program, where the image carries it: built
    // from this checkout as the oracle starts.
    let reload = directive("ExecReload");
    assert_eq!(reload, atomos_programs::UNBOUND_RELOAD.path, "{unit}");
    reload_laid(&at.join(reload.trim_start_matches('/')));
    let confined =
        common::units::confined(&built.image, &resolver_unit_file(), &at.join("unbound.bpf"));
    // As its unit says: its account, its capabilities ambient and its
    // bounding set, no new privileges, its address families, its mask, and
    // its runtime directory made as systemd makes it. The rest of its
    // sandbox -- the file system read-only, its own /dev, no namespaces --
    // is the running machine's to show (stage 3).
    let as_its_unit = format!(
        "{confined} setpriv --reuid={account} --regid={account} --init-groups \
         --inh-caps={ambient} --ambient-caps={ambient} \
         --bounding-set=-all,{bounding} --no-new-privs"
    );
    let script = format!(
        "mount -t tmpfs tmpfs /run && ip link set lo up\n\
         install -d -o {account} -g {account} -m {mode} /run/{runtime}\n\
         umask {umask}\n\
         {as_its_unit} {start} > /run/resolver.log 2>&1 & resolver=$!\n\
         i=0; until [ -S /run/unbound/control ]; do i=$((i + 1)); [ $i -lt 100 ] || \
         {{ cat /run/resolver.log; exit 1; }}; sleep 0.1; done\n\
         asked() {{ for who in 'member --groups={account}' 'stranger --clear-groups'; do set -- $who; \
         if setpriv --reuid=$1 --regid=$1 $2 unbound-control status > /dev/null 2>&1; then echo \
         \"$state $1=answered\"; else echo \"$state $1=refused\"; fi; done; echo \"$state \
         socket=$(stat -c '%a %U:%G' /run/unbound/control)\"; }}\n\
         state=started; asked\n\
         r=0; {as_its_unit} {reload} 2> /run/reload.log || r=$?; echo \"reload=$r\"\n\
         cat /run/reload.log\n\
         state=reloaded; asked\n\
         kill $resolver; wait $resolver || :\n\
         cat /run/resolver.log",
        mode = directive("RuntimeDirectoryMode"),
        runtime = directive("RuntimeDirectory"),
        umask = directive("UMask"),
        start = directive("ExecStart"),
    );
    let (ran, out) = contained_with_accounts(&[at], &script);
    assert!(ran, "{out}");
    let states: Vec<&str> = out
        .lines()
        .filter(|line| {
            line.starts_with("started ")
                || line.starts_with("reloaded ")
                || line.starts_with("reload=")
        })
        .collect();
    assert_eq!(
        states,
        [
            "started member=answered",
            "started stranger=refused",
            "started socket=660 unbound:unbound",
            // Done once Unbound answered again with the configuration read
            // anew, as its own account, reaching the socket as a member.
            "reload=0",
            "reloaded member=answered",
            "reloaded stranger=refused",
            "reloaded socket=660 unbound:unbound",
        ],
        "{out}"
    );
}

/// Requirement: the resolver's unit is one systemd reads whole -- every
/// directive known, every value read, its programs there (§7). Technique:
/// one representative per shape, the resolver over TLS, whose unit says the
/// most. Oracle: `systemd-analyze verify`, the programs the build machine's
/// `env`, as Unbound is not on it and verify asks that they are there.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_the_resolver_s_unit() {
    let image = common::build_on(
        &format!("{PROJECT}  - name: uplink\n    internet: exposed\n"),
        &format!(
            "{GATEWAY}  - network: uplink\n    address: dhcp\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      to: uplink\n"
        )
        .replace("hardware: [wifi]\n", ""),
        &Nothing,
    );
    let unit = text(&image, &resolver_unit_file());
    assert!(
        unit.contains("\nEnvironment=OPENSSL_CONF="),
        "over TLS:\n{unit}"
    );
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hardened-verify-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let file = temporary.path().join("unbound.service");
    std::fs::write(
        &file,
        unit.replace("=/usr/sbin/unbound -d", "=/usr/bin/env -d")
            .replace("=/usr/lib/atomos/atomos-unbound-reload", "=/usr/bin/env"),
    )
    .expect("the unit");
    let argv = atomos_testkit::systemd::verify(&[&file]);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && said.trim().is_empty(),
        "systemd-analyze verify:\n{said}"
    );
}
