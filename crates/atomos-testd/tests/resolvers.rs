// SPDX-License-Identifier: Apache-2.0

//! The world's resolvers over TLS (RFC 7858), as a machine under test asks
//! them: the daemon's `serve-dns` at Quad9's two addresses with the
//! certificate `atomos test` signs for the run, Unbound on the
//! configuration the unbound module writes for them and the machine's
//! OpenSSL configuration the openssl module writes -- `forward-addr:
//! 9.9.9.9@853#dns.quad9.net` -- told what a test image's layer tells it,
//! and `dns:reaches/9.9.9.9` asked with the claim's own `dig`, in the
//! environment the daemon's unit gives it, broken and mended by its own
//! breaker.
//!
//! §7: what stands for the world is held to what the machine's own
//! resolver and the claim's own client make of it -- a world that answered
//! anything, or a trust that was never needed, would pass every claim.
//!
//! Marked `#[ignore]`, and run by the `mechanism` stage, which lays the
//! pinned Unbound, `dig`, `ip`, `ss` and `nft` out.

use std::path::Path;

use atomos_config::expectations::{Breaker, Check};

/// The daemon, as cargo built it for this test.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// The machine's resolvers, Quad9's, and the name they prove.
const RESOLVERS: [&str; 2] = ["9.9.9.9", "149.112.112.112"];
const PROVEN: &str = "dns.quad9.net";

/// `word` as the shell reads it back: in single quotes.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// The daemon's resolver at `address` -- a word as the shell reads it,
/// `$resolver` too -- answering from the zone under `at`, over TLS as well
/// with the certificate and key there where `certified`: the line a script
/// of these tests starts it by.
fn serving_dns(address: &str, at: &Path, certified: bool) -> String {
    let at = at.display();
    let flags = if certified {
        format!(" --certificate={at}/certificate.pem --key={at}/key.pem")
    } else {
        String::new()
    };
    format!("{} serve-dns{flags} {address} {at}/zone", quoted(DAEMON))
}

/// `contents` written at `path` under `root`, its directories made.
fn laid(root: &Path, path: &str, contents: &str) {
    let at = root.join(path.trim_start_matches('/'));
    std::fs::create_dir_all(at.parent().expect("a file in a directory"))
        .expect("a writable directory of the test's own");
    std::fs::write(&at, contents).expect("a writable directory of the test's own");
}

/// What the script said after `== <label>`, up to the next label.
fn under<'a>(printed: &'a str, label: &str) -> &'a str {
    let marker = format!("== {label}\n");
    let Some(from) = printed.find(&marker) else {
        panic!("nothing said of {label}:\n{printed}");
    };
    let rest = &printed[from + marker.len()..];
    &rest[..rest.find("\n== ").map_or(rest.len(), |end| end + 1)]
}

/// The claim `dns:reaches/9.9.9.9`, as the build derives it: its command,
/// quoted for the shell, what its output holds where it holds, and the
/// commands that break and mend it.
struct Reaches {
    asked: String,
    needle: String,
    breaks: String,
    mends: String,
}

/// The machine -- Quad9 upstream, over TLS by default since atomos knows
/// its name -- as the build derives it: its world, and its claim that it
/// reaches 9.9.9.9.
fn the_machine() -> (String, Reaches) {
    let config = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
         private\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "target: vm\nnetworks:\n  - network: uplink\n  - network: \
         private\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
         unlock: hypervisor\n",
    )
    .unwrap_or_else(|error| panic!("the machine: {}", atomos_error::said(&error)));
    let world = atomos_config::expectations::wire::world(&config);
    assert!(
        world.starts_with(
            "resolver\t9.9.9.9\tdns.quad9.net\nresolver\t149.112.112.112\tdns.quad9.net\n"
        ),
        "{world}"
    );
    let reaches = atomos_config::expectations::derive(&config)
        .into_iter()
        .find(|claim| claim.id == "dns:reaches/9.9.9.9")
        .expect("the claim that the machine reaches Quad9");
    let Check::CommandOutputContains { argv, needle } = reaches.check else {
        panic!("a command: {:?}", reaches.check);
    };
    let Breaker::Commands { breaks, mends } = reaches.breaker else {
        panic!("broken by commands: {:?}", reaches.breaker);
    };
    let asked = argv
        .iter()
        .map(|word| quoted(word))
        .collect::<Vec<_>>()
        .join(" ");
    (
        world,
        Reaches {
            asked,
            needle,
            breaks,
            mends,
        },
    )
}

/// The world signed for the run, certified for the name the resolvers
/// prove, as `atomos test` hands it to the prober: its zone, its
/// certificate and its key, each a file in `at`.
fn handed(at: &Path) {
    let signed = atomos_engine::world::signed_naming(
        std::time::SystemTime::now(),
        &[],
        &[],
        &[PROVEN.to_owned()],
    )
    .expect("the world, signed");
    let key_at = signed
        .clock
        .find("-----BEGIN PRIVATE KEY-----")
        .expect("the key after the certificate");
    std::fs::write(at.join("zone"), &signed.zone).expect("written");
    std::fs::write(at.join("certificate.pem"), &signed.clock[..key_at]).expect("written");
    std::fs::write(at.join("key.pem"), &signed.clock[key_at..]).expect("written");
}

/// The image's layer, in `layer`: Unbound's configuration as its module
/// writes it, the machine's OpenSSL configuration as the openssl module
/// writes it, where Debian's libssl reads it, what a test image is told of
/// `world`, and what this namespace needs besides -- root already, and no
/// pidfile. The environment the test's drop-ins give Unbound and the
/// daemon.
fn layered(layer: &Path, world: &str) -> (String, String) {
    layered_asking(
        layer,
        world,
        &atomos_modules::unbound::Upstream {
            resolvers: atomos_modules::unbound::Resolvers {
                addresses: RESOLVERS.map(str::to_owned).to_vec(),
                tls: Some(atomos_modules::unbound::Tls {
                    name: PROVEN.to_owned(),
                    store: "/etc/ssl/certs/ca-certificates.crt".to_owned(),
                }),
            },
            refuse_rebinding: true,
            validate: true,
            protected: true,
            project: Vec::new(),
        },
    )
}

/// [`layered`], Unbound told `upstream`.
fn layered_asking(
    layer: &Path,
    world: &str,
    upstream: &atomos_modules::unbound::Upstream,
) -> (String, String) {
    laid(
        layer,
        "/etc/unbound/unbound.conf",
        &atomos_modules::unbound::configuration(upstream),
    );
    laid(
        layer,
        atomos_modules::openssl::CONFIGURATION,
        &atomos_cryptography::tls::system::configuration(),
    );
    let link = layer.join(atomos_modules::openssl::DEBIAN_S_LINK.trim_start_matches('/'));
    std::fs::create_dir_all(link.parent().expect("a link in a directory"))
        .expect("a writable directory of the test's own");
    std::os::unix::fs::symlink(atomos_modules::openssl::CONFIGURATION, &link)
        .expect("Debian's link to the machine's configuration");
    laid(
        layer,
        "/etc/unbound/atomos.d/99-contained.conf",
        "server:\n    pidfile: \"\"\n    use-syslog: no\n",
    );
    let told = atomos_test_image::layer::trusting_the_world(world).expect("the world's authority");
    let environment = |unit: &str| -> String {
        told.iter()
            .find(|(path, _)| path.contains(&format!("/{unit}.service.d/")))
            .and_then(|(_, contents)| {
                contents
                    .lines()
                    .find_map(|line| line.strip_prefix("Environment="))
            })
            .unwrap_or_else(|| panic!("{unit} is told the world's authority"))
            .to_owned()
    };
    for (path, contents) in &told {
        laid(layer, path, contents);
    }
    (environment("unbound"), environment("atomos-testd"))
}

#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, dig, ip, ss and nft, and unshare, and the mechanism stage runs it"]
fn the_world_s_resolvers_over_tls_answer_the_machine_as_a_test_image_trusts_them() {
    let (world, reaches) = the_machine();
    let temporary = tempfile::Builder::new()
        .prefix("atomos-resolvers-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    handed(at);
    let layer = at.join("layer");
    let (resolver_s, daemon_s) = layered(&layer, &world);
    let script = format!(
        "{laid}\n\
         export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n\
         ip link set lo up && ip address add 9.9.9.9/32 dev lo && ip address add \
         149.112.112.112/32 dev lo || exit 1\n\
         mount -t tmpfs tmpfs /run && mkdir /run/unbound || exit 1\n\
         for resolver in 9.9.9.9 149.112.112.112; do {world} >> {at}/world.log 2>&1 & done\n\
         i=0; until [ \"$(ss -Hltn 'sport = :853' | wc -l)\" -eq 2 ]; do i=$((i + 1)); \
         [ $i -lt 100 ] || {{ echo '== the world never listened'; exit 1; }}; sleep 0.1; done\n\
         asked() {{ echo \"== $1\"; shift; \"$@\" 2>&1; }}\n\
         resolving() {{ label=$1; shift; env \"$@\" unbound -d > {at}/unbound-$label.log 2>&1 & \
         unbound=$!; i=0; until unbound-control status > /dev/null 2>&1; do i=$((i + 1)); \
         [ $i -lt 100 ] || {{ echo \"== $label never started\"; cat {at}/unbound-$label.log; \
         exit 1; }}; sleep 0.1; done; }}\n\
         stopped() {{ kill $unbound; wait $unbound 2> /dev/null; }}\n\
         resolving trusted {resolver_s}\n\
         asked trusted-address dig @127.0.0.1 +dnssec +tries=1 +time=5 a.root-servers.net A\n\
         asked trusted-absent dig @127.0.0.1 +dnssec +tries=1 +time=5 nowhere.example A\n\
         asked trusted-bogus dig @127.0.0.1 +dnssec +tries=1 +time=5 bogus.example A\n\
         stopped\n\
         resolving untrusted\n\
         asked untrusted-address dig @127.0.0.1 +dnssec +tries=1 +time=5 a.root-servers.net A\n\
         stopped\n\
         asked untrusted-why cat {at}/unbound-untrusted.log\n\
         asked reaches env {daemon_s} {asked}\n\
         asked reaches-untrusted {asked}\n\
         sh -c {breaks} || exit 1\n\
         asked reaches-broken env {daemon_s} {asked}\n\
         sh -c {mends} || exit 1\n\
         asked reaches-mended env {daemon_s} {asked}\n\
         echo '== end'\n",
        laid = atomos_testkit::oracle::laid_over_with(&[&layer]),
        world = serving_dns("$resolver", at, true),
        at = at.display(),
        asked = reaches.asked,
        breaks = quoted(&reaches.breaks),
        mends = quoted(&reaches.mends),
    );
    // A PID namespace of the script's own, the script its first process:
    // when it ends, by `exit` or by a signal, the kernel ends the world's
    // daemons with it, and `--kill-child` ends it with `unshare`. A trap
    // cannot do this -- dash's `$(jobs -p)` is a subshell's, which has no
    // jobs -- and orphaned daemons kept a gate's lock (2026-12-18).
    let out = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "sh",
            "-c",
        ])
        .arg(&script)
        .output()
        .expect("unshare runs; the mechanism stage checks that it is installed");
    let printed = format!(
        "{}{}\n-- the world's daemons said:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        std::fs::read_to_string(at.join("world.log")).unwrap_or_default()
    );
    assert!(
        out.status.success() && printed.contains("== end"),
        "{printed}"
    );
    held(&printed, &reaches.needle);
}

/// What the script said, held to what the world and the claim are: each
/// answer as it is to be.
fn held(printed: &str, needle: &str) {
    // Trusting the world's authority beside its bundle, as a test image's
    // Unbound does: forwarded over TLS, validated -- an address, a name
    // proven absent -- and the forgery refused.
    let address = under(printed, "trusted-address");
    assert!(
        address.contains("status: NOERROR")
            && address.contains(" ad")
            && address.contains("198.41.0.4"),
        "{address}"
    );
    let absent = under(printed, "trusted-absent");
    assert!(
        absent.contains("status: NXDOMAIN") && absent.contains(" ad"),
        "{absent}"
    );
    assert!(
        under(printed, "trusted-bogus").contains("status: SERVFAIL"),
        "{printed}"
    );
    // Not told the authority -- an image that ships, or a layer that forgot
    // it -- it reaches nothing it believes: the trust is what holds.
    let untrusted = under(printed, "untrusted-address");
    assert!(
        untrusted.contains("status: SERVFAIL") && !untrusted.contains("198.41.0.4"),
        "{untrusted}"
    );
    let why = under(printed, "untrusted-why");
    assert!(why.contains("certificate verify failed"), "{why}");
    // The claim, asked as the daemon asks it: holds where the daemon's unit
    // names the authority, fails where it does not; its breaker breaks it,
    // and mended it holds again.
    for (label, holds) in [
        ("reaches", true),
        ("reaches-untrusted", false),
        ("reaches-broken", false),
        ("reaches-mended", true),
    ] {
        assert_eq!(
            under(printed, label).contains(needle),
            holds,
            "{label}: {printed}"
        );
    }
}

/// The project's resolver, as the lab's router answers on `lan`.
const PROJECT_S: &str = "192.168.10.1";

/// A project name its resolver answers, there.
const PROJECT_NAME: &str = "gw.lab.example.com";

/// What the lab's `name` asks the project's resolvers for, as the build
/// derives it: a server whose way out is somebody else's router and whose
/// `dns` block names Quad9, or a router with no way out (Q-268) that joins
/// `lan` -- each on `lan`, which the lab's router runs.
fn of_the_lab(name: &str) -> (Vec<atomos_modules::unbound::Zone>, String) {
    let machines = atomos_config::recommended::by_name(
        "name: lab\ndomain: lab.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n  \
         - name: bench\n    range: 192.168.30.0/24\n    vlan: 30\n  - name: isp\n    internet: outbound\n    \
         range: 203.0.113.0/24\nmachines:\n  - name: gw\n    instances: one\n  - name: \
         gw2\n    instances: one\n  - name: files\n    instances: one\n",
        &[
            (
                "gw",
                "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
            ),
            (
                "gw2",
                "networks:\n  - network: bench\n    role: provider\n  - network: lan\n    \
                 role: consumer\n    address: 192.168.10.2\nvault:\n  unlock: passphrase\n",
            ),
            (
                "files",
                "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n  \
                 - network: isp\n    role: consumer\n    address: 203.0.113.5\n    \
                 gateway: 203.0.113.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
            ),
        ],
    )
    .unwrap_or_else(|error| panic!("the lab: {}", atomos_error::said(&error)));
    let named = |name: &str| {
        machines
            .iter()
            .find(|config| config.name.value == name)
            .unwrap_or_else(|| panic!("the lab has {name}"))
    };
    (
        named(name)
            .project_zones()
            .into_iter()
            .map(|zone| atomos_modules::unbound::Zone {
                name: zone.zone,
                resolvers: zone.resolvers,
            })
            .collect(),
        // The world the server's test stands for -- Quad9, proving its name
        // -- which the router's no way out never reaches.
        atomos_config::expectations::wire::world(named("files")),
    )
}

/// What Unbound, told `upstream`, answers of the project's names and of
/// the world's, the world standing at Quad9's addresses over TLS and the
/// project's resolver at [`PROJECT_S`] in the clear, each the daemon's
/// `serve-dns` from one zone that has [`PROJECT_NAME`] at the project's
/// resolver's own address.
fn asked_of(upstream: &atomos_modules::unbound::Upstream, world: &str) -> String {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-resolvers-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let signed = atomos_engine::world::signed_naming(
        std::time::SystemTime::now(),
        &[],
        &[(PROJECT_NAME.to_owned(), PROJECT_S.parse().ok())],
        &[PROVEN.to_owned()],
    )
    .expect("the world, signed");
    let key_at = signed
        .clock
        .find("-----BEGIN PRIVATE KEY-----")
        .expect("the key after the certificate");
    std::fs::write(at.join("zone"), &signed.zone).expect("written");
    std::fs::write(at.join("certificate.pem"), &signed.clock[..key_at]).expect("written");
    std::fs::write(at.join("key.pem"), &signed.clock[key_at..]).expect("written");
    let layer = at.join("layer");
    let (resolver_s, _) = layered_asking(&layer, world, upstream);
    let script = format!(
        "{laid}\n\
         export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n\
         ip link set lo up || exit 1\n\
         for address in 9.9.9.9 149.112.112.112 {project}; do ip address add $address/32 dev lo \
         || exit 1; done\n\
         mount -t tmpfs tmpfs /run && mkdir /run/unbound || exit 1\n\
         for resolver in 9.9.9.9 149.112.112.112; do {world} >> {at}/world.log 2>&1 & done\n\
         {project_s} >> {at}/world.log 2>&1 &\n\
         i=0; until [ \"$(ss -Hltn 'sport = :53' | wc -l)\" -eq 3 ] && [ \"$(ss -Hltn \
         'sport = :853' | wc -l)\" -eq 2 ]; do i=$((i + 1)); [ $i -lt 100 ] || {{ echo '== the \
         world never listened'; exit 1; }}; sleep 0.1; done\n\
         asked() {{ echo \"== $1\"; shift; \"$@\" 2>&1; }}\n\
         env {resolver_s} unbound -d > {at}/unbound.log 2>&1 &\n\
         i=0; until unbound-control status > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || \
         {{ echo '== never started'; cat {at}/unbound.log; exit 1; }}; sleep 0.1; done\n\
         asked project dig @127.0.0.1 +tries=1 +time=5 {name} A\n\
         asked project-asked unbound-control lookup {name}\n\
         asked reverse-held unbound-control list_local_zones\n\
         asked reverse-asked unbound-control lookup 1.10.168.192.in-addr.arpa\n\
         asked world dig @127.0.0.1 +tries=1 +time=5 a.root-servers.net A\n\
         echo '== end'\n",
        laid = atomos_testkit::oracle::laid_over_with(&[&layer]),
        world = serving_dns("$resolver", at, true),
        project_s = serving_dns(PROJECT_S, at, false),
        at = at.display(),
        project = PROJECT_S,
        name = PROJECT_NAME,
    );
    let out = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "sh",
            "-c",
        ])
        .arg(&script)
        .output()
        .expect("unshare runs; the mechanism stage checks that it is installed");
    let printed = format!(
        "{}{}\n-- the world's daemons said:\n{}\n-- unbound said:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        std::fs::read_to_string(at.join("world.log")).unwrap_or_default(),
        std::fs::read_to_string(at.join("unbound.log")).unwrap_or_default()
    );
    assert!(
        out.status.success() && printed.contains("== end"),
        "{printed}"
    );
    printed
}

#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, dig, ip and ss, and unshare, and the mechanism stage runs it"]
fn a_machine_s_own_resolver_asks_the_project_s_for_the_project_s_names() {
    // The owner's answer of 2026-12-22 (item 11.8): a machine that runs a
    // resolver of its own asks it, and it asks the project's names of the
    // project's resolver -- the instance's domain and the reverse zone of
    // the network that one runs -- in the clear on the project's network,
    // unchecked, their private addresses let through. Partitioned by what
    // the machine forwards the rest to: Quad9 over TLS, every private
    // address in an answer refused; or nobody (Q-268), every other name
    // refused at once. Oracle: Unbound's own answers and its own account of
    // whom it asks.
    let (files, world) = of_the_lab("files");
    let (gw2, _) = of_the_lab("gw2");
    let server = atomos_modules::unbound::Upstream {
        resolvers: atomos_modules::unbound::Resolvers {
            addresses: RESOLVERS.map(str::to_owned).to_vec(),
            tls: Some(atomos_modules::unbound::Tls {
                name: PROVEN.to_owned(),
                store: "/etc/ssl/certs/ca-certificates.crt".to_owned(),
            }),
        },
        refuse_rebinding: true,
        validate: true,
        protected: false,
        project: files,
    };
    let router = atomos_modules::unbound::Upstream {
        resolvers: atomos_modules::unbound::Resolvers {
            addresses: Vec::new(),
            tls: None,
        },
        refuse_rebinding: false,
        validate: true,
        protected: false,
        project: gw2,
    };
    for (what, upstream, answered) in [
        ("forwarding", server, "198.41.0.4"),
        ("alone", router, "status: REFUSED"),
    ] {
        let printed = asked_of(&upstream, &world);
        let project = under(&printed, "project");
        assert!(
            project.contains("status: NOERROR") && project.contains(PROJECT_S),
            "{what}: {printed}"
        );
        let asked = under(&printed, "project-asked");
        assert!(
            asked.contains(PROJECT_S) && !asked.contains("9.9.9.9"),
            "{what}: {printed}"
        );
        assert!(
            under(&printed, "reverse-held").contains("10.168.192.in-addr.arpa. transparent"),
            "{what}: {printed}"
        );
        assert!(
            under(&printed, "reverse-asked").contains(PROJECT_S),
            "{what}: {printed}"
        );
        assert!(
            under(&printed, "world").contains(answered),
            "{what}: {printed}"
        );
    }
}

/// Verifies: REQ-ARG-17. Technique: partition -- the world's resolver,
/// over TLS, and the project's, in the clear. Oracle: specification
/// (atomos-testd's tree, `atomos_testd::command_line::COMMAND_LINE`).
#[test]
fn the_resolvers_are_started_as_the_daemon_s_tree_reads_them() {
    for (certified, flags) in [(true, 2), (false, 0)] {
        let line = serving_dns(RESOLVERS[0], Path::new("/at"), certified);
        let words: Vec<&str> = line.split(' ').skip(1).collect();
        let invocation = atomos_testkit::command_line::started(
            &atomos_testd::command_line::COMMAND_LINE,
            &words,
        )
        .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(invocation.command().name, "serve-dns", "{line}");
        assert_eq!(invocation.operands, [RESOLVERS[0], "/at/zone"], "{line}");
        assert_eq!(invocation.given.len(), flags, "{line}");
    }
}
