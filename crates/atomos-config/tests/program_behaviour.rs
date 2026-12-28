// SPDX-License-Identifier: Apache-2.0

//! The program behaviour catalogue's generator, `data/program-behaviour.py`
//! (roadmap M3.165 point 5), held to fixture packages built
//! here.
//!
//! Each fixture package is written for one behaviour and is its own oracle:
//! a unit whose program binds `192.0.2.1:8080` must be recorded as holding
//! exactly that socket, one that asks the bus for a name as taking it, one
//! that sets the clock as attempting it. The programs are Debian's own,
//! from the oracles' pinned root (decision 0077) -- busybox's `httpd`,
//! `udhcpd` and `adjtimex`, `nft`, `ip`, `dbus-send`, perl -- which the
//! generator starts as their unit says, in the namespaces it observes every
//! package in, on an overlay of the fixture's files above that root.
//!
//! Two groups: the generator's reading -- of units, activation and policy
//! files, socket units, relations, and its own table -- which needs Python
//! and dpkg-deb; and its observation, which needs the pinned root, strace,
//! ss, ip, unshare and the person's subordinate ids, and D-Bus's daemon and
//! monitor.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use common::scratch;

/// A fact of the table: the program, the fact's kind and its value.
type Fact = (String, String, String);

/// The generator.
fn generator() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("data/program-behaviour.py")
}

/// A fixture package: its name, the fields of its control file beyond the
/// ones every package has, and its files by their path in it.
struct Package<'a> {
    name: &'a str,
    fields: &'a str,
    files: &'a [(&'a str, &'a str)],
}

/// The fixture package `package`, built by dpkg-deb in `directory`.
fn fixture_built(directory: &Path, package: &Package<'_>) -> PathBuf {
    let tree = directory.join(format!("{}.tree", package.name));
    std::fs::create_dir_all(tree.join("DEBIAN")).expect("the package's tree");
    std::fs::write(
        tree.join("DEBIAN/control"),
        format!(
            "Package: {}\nVersion: 1.0-1\nArchitecture: all\nMaintainer: atomos's tests \
             <tests@invalid>\nDescription: a fixture of the program behaviour catalogue\n{}",
            package.name, package.fields
        ),
    )
    .expect("its control file");
    for (path, content) in package.files {
        let file = tree.join(path);
        std::fs::create_dir_all(file.parent().expect("a file's directory")).expect("its directory");
        std::fs::write(&file, content).expect("its file");
    }
    let deb = directory.join(format!("{}_1.0-1_all.deb", package.name));
    let output = Run::new("dpkg-deb")
        .args(["--root-owner-group", "-Zgzip", "--build"])
        .args([&tree, &deb])
        .timeout(Timeout::Start)
        .output()
        .expect("dpkg-deb ran");
    assert!(
        output.status.success(),
        "dpkg-deb built no package: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    deb
}

/// What the generator said of one package: its status, the table it wrote
/// and what it said on standard error.
struct Said {
    success: bool,
    table: String,
    error: String,
}

impl Said {
    /// Every fact of the table, but the run's.
    fn facts(&self) -> BTreeSet<Fact> {
        let columns = "# package\tversion\tprogram\tfact\tvalue\trun";
        self.table
            .lines()
            .skip_while(|line| *line != columns)
            .skip(1)
            .map(|line| {
                let fields: Vec<&str> = line.split('\t').collect();
                assert_eq!(fields.len(), 6, "a row of six fields: {line}");
                (
                    fields[2].to_owned(),
                    fields[3].to_owned(),
                    fields[4].to_owned(),
                )
            })
            .collect()
    }

    /// The facts of kind `fact` the program `program` has.
    fn of(&self, program: &str, fact: &str) -> BTreeSet<String> {
        self.facts()
            .into_iter()
            .filter(|(at, kind, _)| at == program && kind == fact)
            .map(|(_, _, value)| value)
            .collect()
    }
}

/// The fixture `package` observed: built, its files laid as a layer of
/// their own -- with the accounts its units name -- above `lower`, and the
/// generator's `observe` run over them.
fn observed(directory: &Path, package: &Package<'_>, lower: Option<&Path>) -> Said {
    let deb = fixture_built(directory, package);
    let layer = directory.join(format!("{}.layer", package.name));
    let output = Run::new("dpkg-deb")
        .args([OsStr::new("-x"), deb.as_os_str(), layer.as_os_str()])
        .timeout(Timeout::Start)
        .output()
        .expect("dpkg-deb ran");
    assert!(output.status.success(), "the package's files laid");
    std::fs::create_dir_all(layer.join("etc")).expect("its /etc");
    std::fs::write(
        layer.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\nfixture:x:990:990::/nonexistent:/usr/sbin/nologin\n\
         nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
    )
    .expect("its accounts");
    std::fs::write(
        layer.join("etc/group"),
        "root:x:0:\nfixture:x:990:\nnogroup:x:65534:\n",
    )
    .expect("its groups");
    let generator = generator();
    let work = directory.join("work");
    std::fs::create_dir_all(&work).expect("the generator's work");
    let mut arguments: Vec<&OsStr> = vec![
        OsStr::new("-I"),
        generator.as_os_str(),
        OsStr::new("observe"),
        OsStr::new("--settle"),
        OsStr::new("1.5"),
        OsStr::new("--run"),
        OsStr::new("fixture"),
        OsStr::new("--deb"),
        deb.as_os_str(),
        OsStr::new("--work"),
        work.as_os_str(),
        OsStr::new("--layer"),
        layer.as_os_str(),
    ];
    if let Some(lower) = lower {
        arguments.extend([OsStr::new("--layer"), lower.as_os_str()]);
    }
    let output = Run::new("python3")
        .args(arguments)
        .timeout(Timeout::Start)
        .output()
        .expect("the generator ran");
    Said {
        success: output.status.success(),
        table: String::from_utf8_lossy(&output.stdout).into_owned(),
        error: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The oracles' pinned root, Debian's programs as an image installs them,
/// which the mechanism stage lays out and names (decision 0077).
fn pinned() -> PathBuf {
    let root = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).map(PathBuf::from);
    root.filter(|root| root.join("usr/bin").is_dir())
        .unwrap_or_else(|| {
            panic!(
                "{} names no root laid out: run `cargo xtask oracles lay` and name what it answers",
                atomos_testkit::oracle::ENVIRONMENT
            )
        })
}

/// A fixture observed over the pinned root, the generator's success held.
fn observed_over_debian(package: &Package<'_>) -> Said {
    let directory = scratch();
    let said = observed(directory.path(), package, Some(&pinned()));
    assert!(said.success, "the generator failed: {}", said.error);
    said
}

/// A fixture read without a root: units whose conditions hold none of them
/// started.
fn read_without_root(package: &Package<'_>) -> Said {
    let directory = scratch();
    observed(directory.path(), package, None)
}

/// A unit that runs `command` as `[Service]` says it.
fn unit(service: &str) -> String {
    format!("[Unit]\nDescription=a fixture\n\n[Service]\n{service}\n")
}

// Requirement (roadmap M3.165 points 1 and 5): an inet listener is recorded
// with the address it is bound to, never as its port alone. Technique:
// equivalence partitioning (a specific address of the dummy link, against
// the wildcard of the next test). Oracle: the address in the program's own
// command line.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_listener_on_the_address_its_program_names() {
    let said = observed_over_debian(&Package {
        name: "fixture-named",
        fields: "",
        files: &[(
            "usr/lib/systemd/system/fixture-named.service",
            &unit("ExecStart=/usr/bin/busybox httpd -f -p 192.0.2.1:8080 -h /tmp"),
        )],
    });
    assert_eq!(
        said.of("fixture-named.service", "listen"),
        BTreeSet::from(["tcp ipv4 192.0.2.1:8080 dev=- v6only=- reuseport=0".to_owned()])
    );
    assert_eq!(
        said.of("fixture-named.service", "outcome"),
        BTreeSet::from(["running".to_owned()])
    );
}

// Requirement (roadmap M3.165 point 1, `listen:` with its bound device): a
// socket bound to a device is recorded with it. Technique: equivalence
// partitioning (a device-bound wildcard). Oracle: busybox's udhcpd binds
// its server port on the interface its configuration names
// (`setsockopt_bindtodevice` in busybox's udhcp), here eth0.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_the_device_a_listener_is_bound_to() {
    let said = observed_over_debian(&Package {
        name: "fixture-device",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-device.service",
                &unit("ExecStart=/usr/bin/busybox udhcpd -f /etc/fixture-udhcpd.conf"),
            ),
            (
                "etc/fixture-udhcpd.conf",
                "start 192.0.2.100\nend 192.0.2.150\ninterface eth0\nlease_file /tmp/leases\n",
            ),
        ],
    });
    let listens = said.of("fixture-device.service", "listen");
    assert!(
        listens.contains("udp ipv4 0.0.0.0:67 dev=eth0 v6only=- reuseport=0"),
        "the server port, bound to eth0: {listens:?}"
    );
    assert!(
        !listens.iter().any(|listen| listen.contains(":67 dev=-")),
        "and no port 67 on every device: {listens:?}"
    );
}

// Requirement (roadmap M3.165 point 5, "the attempt is
// the fact"): a clock adjustment the namespace refuses is recorded as
// attempted. Technique: equivalence partitioning (a setting call that fails
// with EPERM in a user namespace). Oracle: adjtimex(2) -- a frequency set
// needs CAP_SYS_TIME of the initial namespace, so the call fails with EPERM.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_clock_adjustment_the_namespace_refuses() {
    let said = observed_over_debian(&Package {
        name: "fixture-clock",
        fields: "",
        files: &[(
            "usr/lib/systemd/system/fixture-clock.service",
            &unit("Type=oneshot\nExecStart=/usr/bin/busybox adjtimex -f 1000"),
        )],
    });
    let attempts = said.of("fixture-clock.service", "attempt");
    assert!(
        attempts.iter().any(|attempt| {
            attempt == "clock adjtimex EPERM" || attempt == "clock clock_adjtime EPERM"
        }),
        "the clock's adjustment, attempted and refused: {attempts:?}"
    );
}

// Requirement (roadmap M3.165 point 5): netfilter and rtnetlink writes are
// recorded by their message. Technique: equivalence partitioning (one write
// of each kind, each by Debian's own tool). Oracle: nft(8) adds a table by
// NFT_MSG_NEWTABLE; ip-link(8) sets a link's MTU by RTM_NEWLINK.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_netfilter_and_link_writes_by_their_message() {
    let said = observed_over_debian(&Package {
        name: "fixture-writes",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-netfilter.service",
                &unit("Type=oneshot\nExecStart=/usr/sbin/nft add table inet fixture"),
            ),
            (
                "usr/lib/systemd/system/fixture-link.service",
                &unit("Type=oneshot\nExecStart=/usr/sbin/ip link set dev eth0 mtu 1400"),
            ),
        ],
    });
    assert_eq!(
        said.of("fixture-netfilter.service", "attempt"),
        BTreeSet::from(["netfilter nftables NFT_MSG_NEWTABLE".to_owned()])
    );
    assert_eq!(
        said.of("fixture-link.service", "attempt"),
        BTreeSet::from(["rtnetlink RTM_NEWLINK dev=eth0".to_owned()])
    );
    for program in ["fixture-netfilter.service", "fixture-link.service"] {
        assert_eq!(
            said.of(program, "outcome"),
            BTreeSet::from(["completed".to_owned()]),
            "{program} ran to its end: the namespace's own network is its to write"
        );
    }
}

// Requirement (roadmap M3.165 point 5): writes under /proc/sys, writes to the
// resolver's configuration and an open of the hardware watchdog are each
// recorded. Technique: equivalence partitioning (one of each, by a shell's
// redirections). Oracle: the program's own redirections.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_writes_to_the_kernel_the_resolver_and_the_watchdog() {
    let said = observed_over_debian(&Package {
        name: "fixture-files",
        fields: "",
        files: &[(
            "usr/lib/systemd/system/fixture-files.service",
            &unit(
                "Type=oneshot\nExecStart=/bin/sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; \
                 echo nameserver 192.0.2.53 > /etc/resolv.conf; exec 3</dev/watchdog'",
            ),
        )],
    });
    assert_eq!(
        said.of("fixture-files.service", "attempt"),
        BTreeSet::from([
            "resolver /etc/resolv.conf".to_owned(),
            "sysctl net.ipv4.ip_forward".to_owned(),
            "watchdog /dev/watchdog".to_owned(),
        ])
    );
}

// Requirement (roadmap M3.165 point 1, `dbus:` scoped to its bus): a bus name
// a program takes is recorded with its bus, on the system bus and, for a
// user unit run as the person, on the session bus. Technique: equivalence
// partitioning over the two buses. Oracle: the RequestName call each
// program makes with dbus-send.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_the_bus_names_a_program_takes_on_either_bus() {
    let request = |bus: &str, name: &str| {
        format!(
            "Type=oneshot\nExecStart=/usr/bin/dbus-send --{bus} --print-reply \
             --dest=org.freedesktop.DBus /org/freedesktop/DBus \
             org.freedesktop.DBus.RequestName string:{name} uint32:4"
        )
    };
    let said = observed_over_debian(&Package {
        name: "fixture-bus",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-system-bus.service",
                &unit(&request("system", "de.ts13.atomos.FixtureSystem")),
            ),
            (
                "usr/lib/systemd/user/fixture-session-bus.service",
                &unit(&request("session", "de.ts13.atomos.FixtureSession")),
            ),
        ],
    });
    assert_eq!(
        said.of("fixture-system-bus.service", "bus"),
        BTreeSet::from(["system de.ts13.atomos.FixtureSystem".to_owned()])
    );
    assert_eq!(
        said.of("user:fixture-session-bus.service", "bus"),
        BTreeSet::from(["session de.ts13.atomos.FixtureSession".to_owned()])
    );
}

// Requirement (roadmap M3.165: a unit's program is started as its unit
// starts it, after the units of its package it requires; a bus name is the
// program's that asked for it): a unit ordered after one it requires starts
// once that one is done, and each name is the program's that asked for it,
// the required unit's measured as its own. Technique: cause-effect graph
// (Requires= and After= over two oneshots that each take a name). Oracle:
// the requiring program takes its name only where the required one's file
// is there, which the required one writes after it took its own; the
// required one's name begins the requiring one's, which a name found in a
// message by its text alone would give the requiring program too.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_required_unit_started_first_and_each_unit_s_own_names() {
    let request = |name: &str| {
        format!(
            "/usr/bin/dbus-send --system --print-reply --dest=org.freedesktop.DBus \
             /org/freedesktop/DBus org.freedesktop.DBus.RequestName string:{name} uint32:4"
        )
    };
    let required = unit(&format!(
        "Type=oneshot\nExecStart=/bin/sh -c '{} && touch /run/fixture-required'",
        request("de.ts13.atomos.Fixture")
    ));
    let requiring = format!(
        "[Unit]\nRequires=fixture-required.service\nAfter=fixture-required.service\n\n\
         [Service]\nType=oneshot\nExecStart=/bin/sh -c 'test -e /run/fixture-required && {}'\n",
        request("de.ts13.atomos.Fixture.Requiring")
    );
    let said = observed_over_debian(&Package {
        name: "fixture-required",
        fields: "",
        files: &[
            ("usr/lib/systemd/system/fixture-required.service", &required),
            (
                "usr/lib/systemd/system/fixture-requiring.service",
                &requiring,
            ),
        ],
    });
    assert_eq!(
        said.of("fixture-requiring.service", "bus"),
        BTreeSet::from(["system de.ts13.atomos.Fixture.Requiring".to_owned()])
    );
    assert_eq!(
        said.of("fixture-required.service", "bus"),
        BTreeSet::from(["system de.ts13.atomos.Fixture".to_owned()])
    );
}

// Requirement (roadmap M3.165 point 1, `listen:`): a socket is the
// program's whichever of its processes holds it -- a daemon's child that
// holds what its parent bound, and makes no call the trace shows.
// Technique: error guessing (the classic daemon, whose parent exits once
// it has forked). Oracle: the perl program binds 192.0.2.1:8081, forks,
// and its parent exits; the child only sleeps.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_socket_a_daemon_s_child_holds() {
    let program = "use Socket;\n\
        socket(my $tcp, PF_INET, SOCK_STREAM, 0) or die;\n\
        bind($tcp, pack_sockaddr_in(8081, inet_aton('192.0.2.1'))) or die;\n\
        listen($tcp, 5) or die;\n\
        exit 0 if fork;\n\
        sleep 600;\n";
    let said = observed_over_debian(&Package {
        name: "fixture-daemon",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-daemon.service",
                &unit("Type=forking\nExecStart=/usr/bin/perl /usr/lib/fixture/daemon.pl"),
            ),
            ("usr/lib/fixture/daemon.pl", program),
        ],
    });
    assert_eq!(
        said.of("fixture-daemon.service", "listen"),
        BTreeSet::from(["tcp ipv4 192.0.2.1:8081 dev=- v6only=- reuseport=0".to_owned()])
    );
}

// Requirement (roadmap M3.165 point 1, `listen:` with SO_REUSEPORT and Unix
// and abstract sockets): SO_REUSEPORT, which the kernel's socket diagnostics
// do not report, comes from the traced setsockopt; a named Unix socket and
// an abstract one are each recorded by their name; a port the kernel chose
// is said as `ephemeral`, never by the number it drew. Technique:
// equivalence partitioning. Oracle: the perl program's own calls.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_shared_port_and_unix_sockets_by_their_names() {
    let program = "use Socket;\n\
        socket(my $udp, PF_INET, SOCK_DGRAM, 0) or die;\n\
        setsockopt($udp, SOL_SOCKET, SO_REUSEPORT, 1) or die;\n\
        bind($udp, pack_sockaddr_in(5300, INADDR_ANY)) or die;\n\
        socket(my $named, PF_UNIX, SOCK_STREAM, 0) or die;\n\
        bind($named, pack_sockaddr_un('/run/fixture2.sock')) or die;\n\
        listen($named, 5) or die;\n\
        socket(my $abstract, PF_UNIX, SOCK_STREAM, 0) or die;\n\
        bind($abstract, pack_sockaddr_un(\"\\0fixture\")) or die;\n\
        listen($abstract, 5) or die;\n\
        socket(my $chosen, PF_INET, SOCK_STREAM, 0) or die;\n\
        bind($chosen, pack_sockaddr_in(0, inet_aton('192.0.2.1'))) or die;\n\
        listen($chosen, 5) or die;\n\
        sleep 600;\n";
    let said = observed_over_debian(&Package {
        name: "fixture-sockets",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-sockets.service",
                &unit("ExecStart=/usr/bin/perl /usr/lib/fixture/sockets.pl"),
            ),
            ("usr/lib/fixture/sockets.pl", program),
        ],
    });
    assert_eq!(
        said.of("fixture-sockets.service", "listen"),
        BTreeSet::from([
            "tcp ipv4 192.0.2.1:ephemeral dev=- v6only=- reuseport=0".to_owned(),
            "udp ipv4 0.0.0.0:5300 dev=- v6only=- reuseport=1".to_owned(),
            "unix stream /run/fixture2.sock".to_owned(),
            "unix stream @fixture".to_owned(),
        ])
    );
}

// Requirement (roadmap M3.165: a unit's program is started as its unit
// starts it -- User=, AmbientCapabilities=): a program run as its unit's
// user holds a privileged port only with the capability its unit grants.
// Technique: state transition (the same program, with and without the
// ambient capability).
// Oracle: ip(7) -- a port below 1024 needs CAP_NET_BIND_SERVICE.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_program_as_its_unit_s_user_with_its_capabilities() {
    let server = "ExecStart=/usr/bin/busybox httpd -f -p 192.0.2.1:80 -h /tmp\nUser=fixture";
    let said = observed_over_debian(&Package {
        name: "fixture-user",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-granted.service",
                &unit(&format!(
                    "{server}\nAmbientCapabilities=CAP_NET_BIND_SERVICE"
                )),
            ),
            (
                "usr/lib/systemd/system/fixture-ungranted.service",
                &unit(server),
            ),
        ],
    });
    assert_eq!(
        said.of("fixture-granted.service", "listen"),
        BTreeSet::from(["tcp ipv4 192.0.2.1:80 dev=- v6only=- reuseport=0".to_owned()])
    );
    assert_eq!(
        said.of("fixture-ungranted.service", "listen"),
        BTreeSet::new()
    );
    let outcome = said.of("fixture-ungranted.service", "outcome");
    assert!(
        outcome.len() == 1
            && outcome
                .iter()
                .all(|said| said.starts_with("does-not-start ")),
        "without the capability it does not start: {outcome:?}"
    );
}

// Requirement (roadmap M3.165: a unit's program is started as its unit
// starts it -- its environment files): the files `EnvironmentFile=` names
// are read in the root, as the root's root reads them, and their values
// are in the command line; a file marked `-` may be missing, any other
// that is missing ends the start. Technique: equivalence partitioning (a
// file there, an optional one missing, a required one missing). Oracle:
// systemd.exec(5) and systemd.service(5) -- `${NAME}` is the variable's
// value.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_program_with_its_environment_files() {
    let said = observed_over_debian(&Package {
        name: "fixture-environment",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-environment.service",
                &unit(
                    "EnvironmentFile=/etc/default/fixture\nEnvironmentFile=-/etc/default/absent\n\
                     ExecStart=/usr/bin/busybox httpd -f -p ${ADDRESS}:${PORT} -h /tmp",
                ),
            ),
            (
                "usr/lib/systemd/system/fixture-unconfigured.service",
                &unit(
                    "EnvironmentFile=/etc/default/absent\n\
                     ExecStart=/usr/bin/busybox httpd -f -p 192.0.2.1:8091 -h /tmp",
                ),
            ),
            (
                "etc/default/fixture",
                "# the server's address\nADDRESS=192.0.2.1\nexport PORT=\"8090\"\n",
            ),
        ],
    });
    assert_eq!(
        said.of("fixture-environment.service", "listen"),
        BTreeSet::from(["tcp ipv4 192.0.2.1:8090 dev=- v6only=- reuseport=0".to_owned()])
    );
    let outcome = said.of("fixture-unconfigured.service", "outcome");
    assert!(
        outcome.len() == 1
            && outcome.iter().all(|said| {
                said.starts_with(
                    "does-not-start its EnvironmentFile /etc/default/absent is not there",
                )
            }),
        "a required file that is missing ends the start: {outcome:?}"
    );
}

// Requirement (roadmap M3.165: "a program that does not start under that
// policy is recorded as 'does not start', never as 'listens on
// nothing'"). Technique: equivalence partitioning over the ways a start
// fails -- a program that is not there, a user the root lacks, a failed
// ExecStartPre, one still running when the program is looked at. Oracle:
// systemd.service(5) -- each ends the start, or keeps it from its program.
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_program_that_does_not_start_as_not_starting() {
    let said = observed_over_debian(&Package {
        name: "fixture-failing",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-absent.service",
                &unit("ExecStart=/usr/sbin/fixture-absent"),
            ),
            (
                "usr/lib/systemd/system/fixture-stranger.service",
                &unit("ExecStart=/usr/bin/busybox httpd -f -p 192.0.2.1:8081\nUser=stranger"),
            ),
            (
                "usr/lib/systemd/system/fixture-prestart.service",
                &unit(
                    "ExecStartPre=/bin/false\nExecStart=/usr/bin/busybox httpd -f -p \
                     192.0.2.1:8082",
                ),
            ),
            (
                "usr/lib/systemd/system/fixture-waiting.service",
                &unit(
                    "ExecStartPre=/usr/bin/sleep 60\nExecStart=/usr/bin/busybox httpd -f -p \
                     192.0.2.1:8083",
                ),
            ),
        ],
    });
    for (program, why) in [
        ("fixture-absent.service", "/usr/sbin/fixture-absent"),
        (
            "fixture-stranger.service",
            "the user stranger is not in the root's /etc/passwd",
        ),
        (
            "fixture-prestart.service",
            "ExecStartPre /bin/false ended 1",
        ),
        (
            "fixture-waiting.service",
            "an ExecStartPre was still running at the look",
        ),
    ] {
        let outcome = said.of(program, "outcome");
        assert!(
            outcome.len() == 1
                && outcome
                    .iter()
                    .all(|said| said.starts_with("does-not-start ") && said.contains(why)),
            "{program} does not start, saying {why}: {outcome:?}"
        );
        assert_eq!(
            said.of(program, "listen"),
            BTreeSet::new(),
            "{program} holds nothing"
        );
    }
}

// Requirement (roadmap M3.165: "start each unit's program as its unit
// would"): a unit is started as systemd judges its conditions -- every plain
// one holding and, of the triggering ones (`|`), one at least, the
// Condition and the Assert lines each apart -- and one a triggering
// condition the generator cannot judge (on /run) is started rather than
// said unstarted. Technique: decision table over plain, triggering and
// unjudged conditions. Oracle: systemd.unit(5), "Conditions and
// Asserts".
#[test]
#[ignore = "an oracle: needs the pinned Debian root, python3, dpkg-deb, strace, ss, ip, unshare, dbus-daemon and dbus-monitor, and the mechanism stage runs it"]
fn the_catalogue_observes_a_unit_s_conditions_as_systemd_combines_them() {
    let conditioned = |conditions: &str| {
        format!("[Unit]\n{conditions}\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n")
    };
    let said = observed_over_debian(&Package {
        name: "fixture-conditions",
        fields: "",
        files: &[
            ("etc/fixture-present", "present\n"),
            (
                "usr/lib/systemd/system/fixture-either.service",
                &conditioned(
                    "ConditionPathExists=|/usr/share/fixture/absent\n\
                     ConditionPathExists=|/etc/fixture-present",
                ),
            ),
            (
                "usr/lib/systemd/system/fixture-neither.service",
                &conditioned(
                    "ConditionPathExists=|/usr/share/fixture/absent\n\
                     ConditionPathIsDirectory=|/etc/fixture-present",
                ),
            ),
            (
                "usr/lib/systemd/system/fixture-unjudged.service",
                &conditioned(
                    "ConditionPathExists=|/usr/share/fixture/absent\n\
                     ConditionPathExists=|/run/fixture-made-at-boot",
                ),
            ),
            (
                "usr/lib/systemd/system/fixture-asserted.service",
                &conditioned(
                    "ConditionPathExists=|/etc/fixture-present\n\
                     AssertPathExists=/usr/share/fixture/absent",
                ),
            ),
        ],
    });
    for (program, outcome) in [
        ("fixture-either.service", "completed"),
        (
            "fixture-neither.service",
            "not-started none of its conditions ConditionPathExists=|/usr/share/fixture/absent \
             ConditionPathIsDirectory=|/etc/fixture-present holds in the root",
        ),
        ("fixture-unjudged.service", "completed"),
        (
            "fixture-asserted.service",
            "not-started its condition AssertPathExists=/usr/share/fixture/absent does not \
             hold in the root",
        ),
    ] {
        assert_eq!(
            said.of(program, "outcome"),
            BTreeSet::from([outcome.to_owned()]),
            "{program}"
        );
    }
}

/// A unit whose condition holds in no root: read, and never started.
fn unstarted(service: &str) -> String {
    format!(
        "[Unit]\nDescription=a fixture\nConditionPathExists=/usr/share/fixture/absent\n\n\
         [Service]\nExecStart=/usr/bin/true\n{service}\n"
    )
}

// Requirement (roadmap M3.165 point 5, the selection): a package is
// selected for each criterion it meets -- units of network or kernel
// capabilities, root without a bounding set, a socket unit, a bus name on
// either bus by activation or policy, a role virtual -- and, beyond them
// (roadmap M3.165), any other system service, said as `system-service`.
// Technique: equivalence partitioning, one unit or file per criterion.
// Oracle: the criteria as roadmap M3.165 point 5 writes
// them.
#[test]
#[ignore = "an oracle: needs python3 and dpkg-deb, and the mechanism stage runs it"]
fn the_catalogue_reads_each_criterion_a_package_is_selected_by() {
    let said = read_without_root(&Package {
        name: "fixture-selection",
        fields: "Provides: time-daemon\n",
        files: &[
            (
                "usr/lib/systemd/system/fixture-root.service",
                &unstarted(""),
            ),
            (
                "usr/lib/systemd/system/fixture-bounded.service",
                &unstarted("CapabilityBoundingSet=CAP_NET_RAW CAP_CHOWN"),
            ),
            (
                "usr/lib/systemd/system/fixture-chown.service",
                &unstarted("CapabilityBoundingSet=CAP_CHOWN"),
            ),
            (
                "usr/lib/systemd/system/fixture-ambient.service",
                &unstarted("User=fixture\nAmbientCapabilities=CAP_NET_ADMIN CAP_CHOWN"),
            ),
            (
                "usr/lib/systemd/system/fixture-plain.service",
                &unstarted("User=fixture"),
            ),
            (
                "usr/lib/systemd/system/fixture.socket",
                "[Socket]\nListenStream=/run/fixture.sock\n",
            ),
            (
                "usr/share/dbus-1/system-services/de.ts13.atomos.Activated.service",
                "[D-BUS Service]\nName=de.ts13.atomos.Activated\nExec=/bin/false\n\
                 SystemdService=fixture-root.service\n",
            ),
            (
                "usr/share/dbus-1/system.d/de.ts13.atomos.Owned.conf",
                "<busconfig><policy user=\"root\"><allow own=\"de.ts13.atomos.Owned\"/>\
                 <allow own_prefix=\"de.ts13.atomos.Prefixed\"/></policy></busconfig>\n",
            ),
            (
                "usr/share/dbus-1/services/de.ts13.atomos.Session.service",
                "[D-BUS Service]\nName=de.ts13.atomos.Session\nExec=/bin/false\n\
                 SystemdService=fixture-session.service\n",
            ),
            (
                "usr/lib/systemd/user/fixture-session.service",
                &unstarted(""),
            ),
        ],
    });
    assert!(said.success, "the generator failed: {}", said.error);
    assert_eq!(
        said.of("-", "selected"),
        BTreeSet::from(
            [
                "bus-name session de.ts13.atomos.Session",
                "bus-name system de.ts13.atomos.Activated",
                "bus-name system de.ts13.atomos.Owned",
                "bus-name system de.ts13.atomos.Prefixed.*",
                "capabilities fixture-ambient.service NET_ADMIN",
                "capabilities fixture-bounded.service NET_RAW",
                "role-virtual time-daemon",
                "root-unbounded fixture-root.service",
                "socket-unit fixture.socket",
                "system-service fixture-chown.service",
                "system-service fixture-plain.service",
            ]
            .map(str::to_owned)
        )
    );
}

// Requirement (roadmap M3.165 point 1, `listen:` refined): a socket unit's
// listens are recorded as systemd binds them -- a bare port as IPv6's
// wildcard taking IPv4 too, an address as it is written, a path or an
// abstract name as a Unix socket, the device, SO_REUSEPORT and IPV6_V6ONLY
// as the unit sets them. Technique: equivalence partitioning over the
// address forms of systemd.socket(5). Oracle: systemd.socket(5).
#[test]
#[ignore = "an oracle: needs python3 and dpkg-deb, and the mechanism stage runs it"]
fn the_catalogue_reads_a_socket_unit_s_listens_as_systemd_binds_them() {
    let said = read_without_root(&Package {
        name: "fixture-sockets-declared",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-plain.socket",
                "[Socket]\nListenStream=22\nListenStream=127.0.0.1:53\n\
                 ListenDatagram=[::1]:53\nListenStream=/run/fixture.sock\n\
                 ListenDatagram=@fixture\n",
            ),
            (
                "usr/lib/systemd/system/fixture-bound.socket",
                "[Socket]\nListenDatagram=[::]:5353\nBindToDevice=eth0\nReusePort=yes\n\
                 BindIPv6Only=ipv6-only\n",
            ),
        ],
    });
    assert!(said.success, "the generator failed: {}", said.error);
    assert_eq!(
        said.of("fixture-plain.socket", "listen-declared"),
        BTreeSet::from(
            [
                "tcp ipv6 [::]:22 dev=- v6only=0 reuseport=0",
                "tcp ipv4 127.0.0.1:53 dev=- v6only=- reuseport=0",
                "udp ipv6 [::1]:53 dev=- v6only=0 reuseport=0",
                "unix stream /run/fixture.sock",
                "unix dgram @fixture",
            ]
            .map(str::to_owned)
        )
    );
    assert_eq!(
        said.of("fixture-bound.socket", "listen-declared"),
        BTreeSet::from(["udp ipv6 [::]:5353 dev=eth0 v6only=1 reuseport=1".to_owned()])
    );
}

// Requirement (roadmap M3.165): a unit's Conflicts= and the package's
// relations to a role virtual are recorded as declared exclusivity -- but
// the targets of shutdown and rescue every unit conflicts with. Technique:
// equivalence partitioning (a role's Provides, a versioned Conflicts, a
// unit's Conflicts= among targets). Oracle: deb-control(5) and
// systemd.unit(5).
#[test]
#[ignore = "an oracle: needs python3 and dpkg-deb, and the mechanism stage runs it"]
fn the_catalogue_reads_declared_exclusivity_from_units_and_relations() {
    let said = read_without_root(&Package {
        name: "fixture-exclusive",
        fields: "Provides: time-daemon\nConflicts: time-daemon, resolvconf (<< 1.15), vim\n\
                 Replaces: time-daemon\n",
        files: &[(
            "usr/lib/systemd/system/fixture-exclusive.service",
            "[Unit]\nConflicts=ntpsec.service shutdown.target\nConflicts=rescue.service \
             openntpd.service\nConditionPathExists=/usr/share/fixture/absent\n\n\
             [Service]\nExecStart=/usr/bin/true\n",
        )],
    });
    assert!(said.success, "the generator failed: {}", said.error);
    assert_eq!(
        said.of("-", "role"),
        BTreeSet::from(
            [
                "conflicts resolvconf (<< 1.15)",
                "conflicts time-daemon",
                "provides time-daemon",
                "replaces time-daemon",
            ]
            .map(str::to_owned)
        )
    );
    assert_eq!(
        said.of("fixture-exclusive.service", "unit-conflicts"),
        BTreeSet::from(["ntpsec.service".to_owned(), "openntpd.service".to_owned()])
    );
}

// Requirement (roadmap M3.165: "start each unit's program as its unit
// would"): a template is started as the instances its package names -- by
// `DefaultInstance=`, by another unit's dependency -- and one no unit names
// an instance of is said not started, with why. Technique: equivalence
// partitioning over how an instance is named. Oracle: systemd.unit(5).
#[test]
#[ignore = "an oracle: needs python3 and dpkg-deb, and the mechanism stage runs it"]
fn the_catalogue_reads_the_instances_a_package_names_of_its_templates() {
    let said = read_without_root(&Package {
        name: "fixture-templates",
        fields: "",
        files: &[
            (
                "usr/lib/systemd/system/fixture-default@.service",
                &format!("{}[Install]\nDefaultInstance=one\n", unstarted("")),
            ),
            (
                "usr/lib/systemd/system/fixture-named@.service",
                &unstarted(""),
            ),
            (
                "usr/lib/systemd/system/fixture-namer.service",
                &format!(
                    "[Unit]\nWants=fixture-named@two.service\n{}",
                    unstarted("").replacen("[Unit]\n", "", 1)
                ),
            ),
            (
                "usr/lib/systemd/system/fixture-nameless@.service",
                &unstarted(""),
            ),
        ],
    });
    assert!(said.success, "the generator failed: {}", said.error);
    let condition = "not-started its condition ConditionPathExists=/usr/share/fixture/absent does not hold in the root";
    for program in [
        "fixture-default@one.service",
        "fixture-named@two.service",
        "fixture-namer.service",
    ] {
        assert_eq!(
            said.of(program, "outcome"),
            BTreeSet::from([condition.to_owned()]),
            "{program} is read as an instance to start"
        );
    }
    assert_eq!(
        said.of("fixture-nameless@.service", "outcome"),
        BTreeSet::from(["not-started a template no unit or link names an instance of".to_owned()])
    );
}

// Requirement (roadmap M3.165: "a malformed unit or activation file -- the
// generator reports it and stops, never guesses"). Technique: equivalence
// partitioning over the ways a file does not read -- a line that is no
// assignment, an assignment before a section, an activation file without
// its program. Oracle: systemd.syntax(7) and the D-Bus specification's
// activation file (Name= and Exec= required).
#[test]
#[ignore = "an oracle: needs python3 and dpkg-deb, and the mechanism stage runs it"]
fn the_catalogue_reads_a_malformed_file_as_an_error_naming_where() {
    for (name, path, content, location) in [
        (
            "fixture-unassigned",
            "usr/lib/systemd/system/fixture.service",
            "[Unit]\nDescription=a fixture\nnonsense\n",
            "usr/lib/systemd/system/fixture.service:3",
        ),
        (
            "fixture-sectionless",
            "usr/lib/systemd/system/fixture.service",
            "ExecStart=/usr/bin/true\n",
            "usr/lib/systemd/system/fixture.service:1",
        ),
        (
            "fixture-execless",
            "usr/share/dbus-1/system-services/de.ts13.atomos.Fixture.service",
            "[D-BUS Service]\nName=de.ts13.atomos.Fixture\n",
            "usr/share/dbus-1/system-services/de.ts13.atomos.Fixture.service",
        ),
    ] {
        let said = read_without_root(&Package {
            name,
            fields: "",
            files: &[(path, content)],
        });
        assert!(!said.success, "{name} stops the generator");
        assert!(
            said.error.contains(location),
            "{name}: the error names {location}: {}",
            said.error
        );
        assert_eq!(said.facts(), BTreeSet::new(), "{name}: no table is written");
    }
}

/// What the generator's command `arguments` answers to `input` on stdin.
fn answered(arguments: &[&OsStr], input: &str) -> Said {
    let generator = generator();
    let mut all: Vec<&OsStr> = vec![OsStr::new("-I"), generator.as_os_str()];
    all.extend(arguments);
    let output = Run::new("python3")
        .args(all)
        .stdin(input.to_owned())
        .timeout(Timeout::Start)
        .output()
        .expect("the generator ran");
    Said {
        success: output.status.success(),
        table: String::from_utf8_lossy(&output.stdout).into_owned(),
        error: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The generator's `MEASUREMENT`, the Python whose syntax tree the digest
/// is of, and the digest of its code it was last set at (its `measuring`
/// command).
const MEASURING: (&str, &str, &str) = (
    "1",
    "3.13",
    "0f43d7d618e2e9ff1280a75818aa45f6f42accbfc54e3d7e01018bdb3b71fc24",
);

/// The generator's measurement, its Python and the digest of its code, as
/// it says them.
fn measuring() -> (String, String, String) {
    let said = answered(&[OsStr::new("measuring")], "");
    assert!(said.success, "the generator failed: {}", said.error);
    let words: Vec<String> = said.table.split_whitespace().map(str::to_owned).collect();
    let [measurement, python, digest]: [String; 3] = words
        .try_into()
        .expect("a measurement, a Python and a digest");
    (measurement, python, digest)
}

// Requirement (the coordinator's decision on the review of 2026-12-22,
// finding 2): the generator's measurement is raised whenever what it
// records of a program changes, so that atomos-conformance's §13 fails the
// rows of older runs. Technique: a change detector over the generator's
// code -- its syntax tree, docstrings and comments left out -- held beside
// the measurement it was set at. Oracle: the pair recorded here when the
// measurement was last decided.
#[test]
#[ignore = "an oracle: needs python3, and the mechanism stage runs it"]
fn the_catalogue_reads_its_measurement_beside_its_code() {
    let (measurement, python, digest) = measuring();
    assert_eq!(
        python, MEASURING.1,
        "the digest is of Python {}'s syntax tree, and this is Python {python}: where the \
         generator's code is unchanged, write (\"{measurement}\", \"{python}\", \"{digest}\") \
         into MEASURING here",
        MEASURING.1
    );
    assert_eq!(
        measurement, MEASURING.0,
        "MEASUREMENT is {measurement} now: write (\"{measurement}\", \"{python}\", \"{digest}\") into MEASURING \
         here"
    );
    assert_eq!(
        digest, MEASURING.2,
        "the generator's code changed and its MEASUREMENT did not: where what it records of a \
         program changed, raise MEASUREMENT in data/program-behaviour.py and generate the table \
         again; where it did not, write \"{digest}\" into MEASURING here"
    );
}

// Requirement (review of 2026-12-22, finding 1): the generator computes the
// archive state as atomos's engine does (`atomos_engine::upstream::
// state_of`), so that it takes the lock the engine pins. Technique:
// differential testing against the engine's own output, and a mutated lock.
// Oracle: the `archive` line the engine wrote into ci/oracles/packages.lock
// from the lines beside it.
#[test]
#[ignore = "an oracle: needs python3, and the mechanism stage runs it"]
fn the_catalogue_reads_the_lock_s_state_as_the_engine_wrote_it() {
    let lock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/oracles/packages.lock");
    let text = std::fs::read_to_string(&lock).expect("the lock list");
    let archive = text
        .lines()
        .find_map(|line| line.strip_prefix("archive "))
        .expect("the engine's archive line");
    let said = answered(
        &[OsStr::new("state"), OsStr::new("--lock"), lock.as_os_str()],
        "",
    );
    assert!(said.success, "the generator refused: {}", said.error);
    assert_eq!(said.table.trim(), archive);
    let directory = scratch();
    // A release file's moment, the fourth field the lock list holds it by,
    // is no part of the state (review of 2026-12-24, finding 3): the lock's
    // lines are read with it, and the state made without it.
    let moved = directory.path().join("moved.lock");
    let released: Vec<String> = text
        .lines()
        .map(
            |line| match line.split(' ').collect::<Vec<_>>().as_slice() {
                ["release", url, date, _] => format!("release {url} {date} 4102444800"),
                _ => line.to_owned(),
            },
        )
        .collect();
    assert!(
        released.iter().any(|line| line.ends_with(" 4102444800")),
        "the lock holds release files at a moment"
    );
    std::fs::write(&moved, released.join("\n") + "\n").expect("written");
    let said = answered(
        &[OsStr::new("state"), OsStr::new("--lock"), moved.as_os_str()],
        "",
    );
    assert!(said.success, "the generator refused: {}", said.error);
    assert_eq!(said.table.trim(), archive);
    let mutated = directory.path().join("packages.lock");
    std::fs::write(&mutated, text.replacen(archive, &"0".repeat(64), 1)).expect("written");
    let said = answered(
        &[
            OsStr::new("state"),
            OsStr::new("--lock"),
            mutated.as_os_str(),
        ],
        "",
    );
    assert!(
        !said.success,
        "a lock whose archive line its lines do not make is refused"
    );
    assert!(
        said.error.contains(&format!(
            "names the archive state {}, and its release files make {archive}",
            "0".repeat(64)
        )),
        "{}",
        said.error
    );
}

/// The packages `plan` keeps and measures of `table` for `versions` and
/// `only`, or its refusal.
fn plan(
    table: Option<&str>,
    versions: &[(&str, &str)],
    only: Option<&[&str]>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let given = atomos_json::json!({
        "table": table,
        "versions": versions.iter().copied().collect::<BTreeMap<&str, &str>>(),
        "only": only,
    });
    let said = answered(&[OsStr::new("plan")], &given.to_string());
    if !said.success {
        return Err(said.error);
    }
    let answer: atomos_json::Value = atomos_json::from_str(&said.table).expect("the plan's JSON");
    let names = |key: &str| -> Vec<String> {
        answer[key]
            .as_array()
            .expect("a list")
            .iter()
            .map(|name| name.as_str().expect("a name").to_owned())
            .collect()
    };
    Ok((names("keep"), names("measure")))
}

// Requirement (roadmap M3.165 point 5 as briefed, "re-run only packages
// whose version changed"; review of 2026-12-22, findings 1 and 2): a
// package keeps its rows while its version and the generator's measurement
// are those they were measured at; `--only` measures what it names and
// refuses to leave a package without rows of its version. Technique: state
// transition over a package's rows -- kept, its version moved, its run of
// an older measurement, new, named by `--only`, left by `--only`. Oracle:
// the brief's rule and the decision, written out per state.
#[test]
#[ignore = "an oracle: needs python3, and the mechanism stage runs it"]
fn the_catalogue_reads_which_packages_to_measure_again() {
    let (measurement, _, _) = measuring();
    let table = format!(
        "archive a\nrun\tr0\t-\ta\t6.0\tolder\t-\nrun\tr1\t-\ta\t6.0\t{measurement}\t-\n\
         # package\tversion\tprogram\tfact\tvalue\trun\n\
         kept\t1\t-\tselected\tsocket-unit\tr1\n\
         moved\t1\t-\tselected\tsocket-unit\tr1\n\
         older\t1\t-\tselected\tsocket-unit\tr0\n"
    );
    let versions = [("kept", "1"), ("moved", "2"), ("older", "1"), ("new", "1")];
    let names = |names: &[&str]| {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        plan(Some(&table), &versions, None),
        Ok((names(&["kept"]), names(&["moved", "new", "older"])))
    );
    assert_eq!(
        plan(None, &versions, None),
        Ok((names(&[]), names(&["kept", "moved", "new", "older"])))
    );
    assert_eq!(
        plan(Some(&table), &[("kept", "1")], Some(&["kept"])),
        Ok((names(&[]), names(&["kept"])))
    );
    assert_eq!(
        plan(
            Some(&table),
            &[("kept", "1"), ("moved", "2")],
            Some(&["moved"])
        ),
        Ok((names(&["kept"]), names(&["moved"])))
    );
    let why = plan(Some(&table), &versions, Some(&["moved"])).expect_err("refused");
    assert!(
        why.contains("--only leaves 2 package(s) the table holds no rows of at the archive's version and this measurement, new, older"),
        "{why}"
    );
    let why = plan(Some(&table), &versions, Some(&["chrnoy"])).expect_err("refused");
    assert!(
        why.contains(
            "--only names chrnoy, which the archive's selection does not hold: a name mistyped, \
             or a package not selected"
        ),
        "{why}"
    );
}

/// The run `resume` says a generation in `work` is, given `run`.
fn resumed(work: &Path, run: [&str; 6]) -> Vec<String> {
    let said = answered(
        &[OsStr::new("resume"), OsStr::new("--work"), work.as_os_str()],
        &atomos_json::json!(run).to_string(),
    );
    assert!(said.success, "the generator failed: {}", said.error);
    atomos_json::from_str(&said.table).expect("the run's JSON")
}

// Requirement (roadmap M3.165 point 5: a generation measures each package
// once; review of 2026-12-22, finding 1, and its fix round's review): a
// stopped run goes on as the same run where it is of the same archive
// state, settle, measurement and generator, and what it measured is kept;
// a run of any of the four changed begins anew and keeps nothing, and so
// does any run after one that ended. Technique: state transition -- no run
// begun, the same run again, each of the four fields changed, a run ended.
// Oracle: the generator's rule, written out.
#[test]
#[ignore = "an oracle: needs python3, and the mechanism stage runs it"]
fn the_catalogue_reads_a_stopped_run_and_goes_on_with_it() {
    let directory = scratch();
    let work = directory.path();
    let kept = work.join("observed/chrony_4.6.json");
    let first = ["r1", "2026-12-22T00:00:00Z", "a", "6.0", "1", "g"];
    assert_eq!(resumed(work, first), first);
    std::fs::write(&kept, "[[], 0, 0]").expect("a package measured");
    assert_eq!(
        resumed(work, ["r2", "2026-12-22T01:00:00Z", "a", "6.0", "1", "g"]),
        first,
        "the same run goes on"
    );
    assert!(kept.exists(), "what it measured is kept");
    let mut begun = first;
    for (field, value, what) in [
        (2, "b", "another archive state"),
        (3, "9.0", "another settle"),
        (4, "2", "another measurement"),
        (5, "h", "another generator"),
    ] {
        let mut other = begun;
        other[0] = what;
        other[field] = value;
        assert_eq!(resumed(work, other), other, "{what} begins anew");
        assert!(!kept.exists(), "{what} keeps nothing");
        std::fs::write(&kept, "[[], 0, 0]").expect("a package measured");
        begun = other;
    }
    let said = answered(
        &[OsStr::new("finish"), OsStr::new("--work"), work.as_os_str()],
        "",
    );
    assert!(said.success, "the generator failed: {}", said.error);
    let next = ["r9", "2026-12-22T03:00:00Z", "b", "9.0", "2", "h"];
    assert_eq!(
        resumed(work, next),
        next,
        "a run after one that ended begins anew"
    );
    assert!(!kept.exists(), "and keeps nothing of it");
}

// Requirement (the coordinator's decision on the review of 2026-12-22,
// finding 3: "let the settle follow the load"): a program is given the
// settle on a machine no busier than its processors, as many times longer
// as the load is beyond them, and no more than six times. Technique:
// boundary value analysis -- below, at and beyond the processors, at and
// beyond the ceiling. Oracle: the rule, written out.
#[test]
#[ignore = "an oracle: needs python3, and the mechanism stage runs it"]
fn the_catalogue_reads_the_settle_a_load_asks_for() {
    for (load, settle) in [
        ("0", 6.0),
        ("64", 6.0),
        ("128", 12.0),
        ("334", 31.3125),
        ("384", 36.0),
        ("1000", 36.0),
    ] {
        let said = answered(
            &[
                OsStr::new("settle"),
                OsStr::new("--load"),
                OsStr::new(load),
                OsStr::new("--processors"),
                OsStr::new("64"),
            ],
            "",
        );
        assert!(said.success, "the generator failed: {}", said.error);
        let given: f64 = said.table.trim().parse().expect("seconds");
        assert!(
            (given - settle).abs() < 1e-9,
            "at a load of {load}: {given} s"
        );
    }
}

/// The table's format as the generator's `roundtrip` holds it: what it read
/// back from the table it wrote of `given`.
fn round_tripped(given: &atomos_json::Value) -> atomos_json::Value {
    let output = Run::new("python3")
        .args([
            OsStr::new("-I"),
            generator().as_os_str(),
            OsStr::new("roundtrip"),
        ])
        .stdin(given.to_string())
        .timeout(Timeout::Start)
        .output()
        .expect("the generator ran");
    assert!(
        output.status.success(),
        "the generator failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    atomos_json::from_slice(&output.stdout).expect("the generator's JSON")
}

/// The kinds of fact a row may say, as the generator's `FACTS`.
const FACTS: [&str; 9] = [
    "selected",
    "role",
    "outcome",
    "unit-conflicts",
    "listen",
    "listen-declared",
    "bus",
    "bus-declared",
    "attempt",
];

/// A row as the strategy draws it: its package, version, program and
/// value, its kind of fact and the run it names, each by its place.
type Drawn = ([String; 4], usize, usize);

/// A table: its runs by their identifier, and its rows.
fn tables() -> impl Strategy<Value = (BTreeMap<String, [String; 5]>, Vec<Drawn>)> {
    (
        proptest::collection::btree_map(
            table_field(),
            proptest::array::uniform5(table_field()),
            1..3,
        ),
        proptest::collection::vec(
            (
                proptest::array::uniform4(table_field()),
                any::<usize>(),
                any::<usize>(),
            ),
            0..6,
        ),
    )
}

/// A field of the table: any string, and often one of the words and
/// characters its format gives a meaning -- a comment's `#`, the header's
/// own words and its line of columns, the escapes' backslash, a tab, a line
/// break -- which any string alone almost never draws.
fn table_field() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => any::<String>(),
        1 => proptest::sample::select(vec![
            "#",
            "# package\tversion\tprogram\tfact\tvalue\trun",
            "run",
            "archive",
            "release x 1",
            "index",
            "\\",
            "\\t",
            "\t",
            "\n",
            "\\x41",
            "",
        ])
        .prop_map(str::to_owned),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    // Requirement (roadmap M3.165: "the table's format by a property test
    // (write, read, equal)"). Technique: property-based testing over every
    // string in every field -- tabs, newlines, backslashes, a leading `#`,
    // the header's own words, characters beyond ASCII. Oracle: identity --
    // the runs and the rows read back are the ones written.
    #[test]
    #[ignore = "an oracle: needs python3, and the mechanism stage runs it"]
    fn the_catalogue_reads_back_every_table_it_writes((runs, rows) in tables()) {
        let identifiers: Vec<&String> = runs.keys().collect();
        let written_runs: Vec<Vec<&String>> = runs
            .iter()
            .map(|(identifier, [date, archive, settle, measurement, generator])| {
                vec![identifier, date, archive, settle, measurement, generator]
            })
            .collect();
        let written_rows: BTreeSet<Vec<&str>> = rows
            .iter()
            .map(|([package, version, program, value], fact, run)| {
                vec![
                    package.as_str(),
                    version.as_str(),
                    program.as_str(),
                    FACTS[fact % FACTS.len()],
                    value.as_str(),
                    identifiers[run % identifiers.len()].as_str(),
                ]
            })
            .collect();
        let given = atomos_json::json!({ "runs": written_runs, "rows": written_rows });
        let read = round_tripped(&given);
        prop_assert_eq!(&read["runs"], &given["runs"]);
        prop_assert_eq!(&read["rows"], &given["rows"]);
    }
}
