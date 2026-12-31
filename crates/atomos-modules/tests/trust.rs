// SPDX-License-Identifier: Apache-2.0

//! `trust` against Debian's own `update-ca-certificates` (round 15), the
//! image's, pinned (decision 0077), and the claim's own OpenSSL looking its
//! roots up.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use atomos_config::expectations::{Breaker, Check, derive};
use atomos_config::project::Trust;
use atomos_modules::trust::bundle::{self, Bundle};
use atomos_test_world::answer::Outcome;
use atomos_testkit::timeout::Timeout;

/// A claim's module commands, `breaker`, which break it and mend it, the
/// fault they plant making another answer of the claim (M3.226).
fn otherwise(breaker: &Breaker) -> (&str, &str) {
    let Breaker::Commands {
        breaks,
        mends,
        outcome: Outcome::Otherwise,
    } = breaker
    else {
        panic!("broken by commands that make another answer: {breaker:?}");
    };
    (breaks, mends)
}

/// What a script says and whether it worked, run as root of a user and mount
/// namespace with the pinned environment laid over the machine's (decision
/// 0077) -- the image's `update-ca-certificates` and the programs its claim
/// asks -- in which the authorities' directories are those under `at`: the
/// bundle and its links, the local authorities, the program's hooks --
/// none, so that the build machine's own are not asked -- and a `/run` of
/// its own.
fn inside(at: &Path, script: &str) -> (bool, String) {
    let bound = format!(
        "{laid} && mount --bind {at}/certs /etc/ssl/certs && \
         mount --bind {at}/local /usr/local/share/ca-certificates && \
         mount --bind {at}/hooks /etc/ca-certificates/update.d && \
         mount -t tmpfs tmpfs /run && PATH=/usr/sbin:/usr/bin:/sbin:/bin && {script}",
        laid = atomos_testkit::oracle::laid_over(),
        at = at.display()
    );
    let out = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            &bound,
        ])
        .output()
        .expect("unshare runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Every root Debian's `ca-certificates` lays, as the pinned environment
/// holds it at `laid` (decision 0077) -- the package the image installs
/// and the program the test runs reads: each `.crt` file under
/// `directory`, however deep, by its path as an image has it, under
/// [`bundle::DISTRIBUTED`].
fn distributed(laid: &Path, directory: &Path, roots: &mut BTreeMap<String, Vec<u8>>) {
    for entry in std::fs::read_dir(directory).expect("the package's directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            distributed(laid, &path, roots);
        } else if path.extension().is_some_and(|ending| ending == "crt") && path.is_file() {
            let bytes = std::fs::read(&path).expect("a root");
            let within = path
                .strip_prefix(laid)
                .expect("under the package's directory");
            roots.insert(
                format!("{}/{}", bundle::DISTRIBUTED, within.display()),
                bytes,
            );
        }
    }
}

/// What `update-ca-certificates` left in `certs`: the bundle, and each
/// link by its path in `/etc/ssl/certs` and its target.
fn left(certs: &Path) -> Bundle {
    let mut links = BTreeMap::new();
    for entry in std::fs::read_dir(certs).expect("the directory") {
        let entry = entry.expect("an entry");
        if entry.file_type().expect("its type").is_symlink() {
            let target = std::fs::read_link(entry.path()).expect("a link");
            links.insert(
                format!(
                    "{}/{}",
                    bundle::DIRECTORY,
                    entry.file_name().to_string_lossy()
                ),
                target.display().to_string(),
            );
        }
    }
    Bundle {
        contents: std::fs::read(certs.join("ca-certificates.crt")).expect("the bundle"),
        links,
    }
}

/// Laid in `local`, the machine's own roots' directory, beside the
/// module's: two roots whose subjects share a hash, one of the package's
/// given again, names the program changes for their links, one a directory
/// down -- which `find | sort` puts between the others -- and a link to one
/// of them, which its `find -L` reads as the file. Each by the path the
/// program reads it at, and what it reads.
fn laid_beside(local: &Path) -> Vec<(String, Vec<u8>)> {
    let first = include_str!("fixtures/trust/same-subject-first.pem");
    let beside = [
        ("Same subject (first).crt", first),
        (
            "deeper/Same subject (second).crt",
            include_str!("fixtures/trust/same-subject-second.pem"),
        ),
        (
            "ISRG Root X1, again.crt",
            include_str!("fixtures/trust/isrg-root-x1.pem"),
        ),
    ];
    std::fs::create_dir_all(local.join("deeper")).expect("a directory");
    for (name, pem) in beside {
        std::fs::write(local.join(name), pem).expect("written");
    }
    std::os::unix::fs::symlink(
        "Same subject (first).crt",
        local.join("linked to the first.crt"),
    )
    .expect("linked");
    beside
        .into_iter()
        .chain([("linked to the first.crt", first)])
        .map(|(name, pem)| (format!("{}/{name}", bundle::LOCAL), pem.as_bytes().to_vec()))
        .collect()
}

/// Verifies: a file among the roots that holds no certificate stops the
/// build, which names it, rather than leaving a bundle without it.
/// Technique: error guessing -- what may lie among the machine's own roots
/// in a root's place. Oracle: the program, which says it cannot read the
/// file.
#[test]
fn a_root_s_file_that_holds_no_certificate_stops_the_build_and_is_named() {
    let mut router = common::neighbouring_router();
    router
        .trust
        .as_mut()
        .expect("the router's clock is of the internal CA")
        .root = Some(include_str!("fixtures/trust/office-root.pem").to_owned());
    let mut image = common::image();
    let broken = format!("{}/Broken.crt", bundle::LOCAL);
    image
        .write(&broken, b"no certificate", 0o644)
        .expect("written");
    let why = common::try_build_into(
        &mut image,
        &router,
        &common::sandboxes::Recording::default(),
    )
    .expect_err("a root that is none is no bundle");
    assert!(
        why.contains(&format!("{broken} is no root")) && why.contains("it holds 0 certificates"),
        "{why}"
    );
}

/// Verifies: the trust module's bundle and links are Debian's, byte for
/// byte, and its claim holds of them, fails broken and holds mended.
/// Technique: differential. Oracle: Debian's `update-ca-certificates`, a
/// fresh run over the package the image installs -- the pinned
/// environment's (decision 0077) -- and the root the module wrote; and the
/// claim's own command, `openssl verify`.
#[test]
#[ignore = "an oracle: needs the pinned update-ca-certificates and openssl, and unshare, and the mechanism stage runs it"]
fn update_ca_certificates_puts_the_package_s_roots_and_the_module_s_as_the_module_writes_them() {
    let temporary = common::directory("trust");
    let at = temporary.path();
    for directory in ["certs", "local", "hooks"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    // A root as the build makes one: ECDSA over P-384, self-signed, by the
    // image's OpenSSL, Debian's pinned (decision 0077).
    let made = atomos_testkit::run::pinned("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
        ])
        .args([
            "-nodes",
            "-keyout",
            "/dev/null",
            "-subj",
            "/CN=office root",
            "-days",
            "30",
        ])
        .output()
        .expect("unshare runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let root = String::from_utf8(made.stdout).expect("PEM");

    // The router of a project, which serves its network NTS with a
    // certificate of the internal CA, built with the root bound; the file it
    // wrote, where the program takes it from.
    let mut gw = common::neighbouring_router();
    gw.trust.as_mut().expect("trusted").root = Some(root);
    let built = common::built_assembled(gw);
    let written = built.image.read(Trust::FILE).expect("the root, written");
    let local = Trust::FILE
        .strip_prefix(&format!("{}/", bundle::LOCAL))
        .expect("among the local authorities");
    std::fs::write(at.join("local").join(local), written).expect("written");
    // And beside it, what the package's roots may not hold.
    let beside = laid_beside(&at.join("local"));

    // The program over the package's roots, every one listed as the
    // package lists them -- by their paths, sorted as the C locale sorts --
    // and the module's: a fresh run, into a directory that holds nothing.
    let mut roots = BTreeMap::new();
    let laid = atomos_testkit::oracle::path(bundle::DISTRIBUTED);
    distributed(&laid, &laid, &mut roots);
    assert!(roots.len() > 100, "the package's roots: {}", roots.len());
    let mut listed = String::new();
    for path in roots.keys() {
        listed.push_str(
            path.strip_prefix(&format!("{}/", bundle::DISTRIBUTED))
                .expect("under the package's directory"),
        );
        listed.push('\n');
    }
    std::fs::write(at.join("ca-certificates.conf"), listed).expect("written");
    roots.insert(Trust::FILE.to_owned(), written.to_vec());
    roots.extend(beside);
    let (ran, said) = inside(
        at,
        &format!(
            "LC_ALL=C.UTF-8 update-ca-certificates --fresh --certsconf {}/ca-certificates.conf",
            at.display()
        ),
    );
    assert!(ran, "{said}");
    let debian_s = left(&at.join("certs"));
    let module_s = bundle::written(&roots).expect("a bundle");
    assert_eq!(
        debian_s.links.len(),
        module_s.links.len(),
        "{:?}",
        debian_s
            .links
            .keys()
            .filter(|link| !module_s.links.contains_key(*link))
            .collect::<Vec<_>>()
    );
    assert_eq!(debian_s.links, module_s.links);
    assert!(debian_s.contents == module_s.contents, "the bundles differ");

    // The directory as both write it, which the claim asks, breaks and
    // mends.
    broken_and_mended(at, &built.config, &module_s);
}

/// That `trust:root_trusted` of `config` holds of the directory under `at`
/// as both write it, `written`; fails broken, with the root's file still
/// there; and, mended, holds again, the bundle and the link as they were.
fn broken_and_mended(at: &Path, config: &atomos_config::schema::Config, written: &Bundle) {
    let claims = derive(config);
    let trusted = claims
        .iter()
        .find(|claim| claim.id == "trust:root_trusted")
        .expect("the claim");
    let Check::CommandSucceeds { argv } = &trusted.check else {
        panic!("a command: {:?}", trusted.check);
    };
    let (breaks, mends) = otherwise(&trusted.breaker);
    let asked = argv.join(" ");
    // It holds; broken, it does not, with the root's file still there;
    // mended, it holds again, the bundle and the link as they were.
    let (holds, said) = inside(at, &format!("{asked} 2>&1"));
    assert!(holds, "{said}");
    let (broken, said) = inside(
        at,
        &format!(
            "( {breaks} ) && test -f {} && {asked} 2>&1; status=$?; ( {mends} ) && exit $status",
            Trust::FILE
        ),
    );
    assert!(!broken, "held while broken: {said}");
    assert!(
        said.contains("unable to get local issuer certificate")
            || said.contains("self-signed certificate"),
        "{said}"
    );
    let (mended, said) = inside(at, &asked);
    assert!(mended, "not mended: {said}");
    let mended = left(&at.join("certs"));
    assert_eq!(mended.links, written.links);
    assert!(
        mended.contents == written.contents,
        "the bundle not as it was"
    );
}

/// The router's resolver, as `unbound.conf` in `at`: its own name and its
/// site's, `site`, on the loopback, and nobody else's. Said as the command
/// that starts it in its unit's sandbox, as far as the address families it
/// may open (CONTRIBUTING §7): the router's own unit, built.
fn the_router_s_resolver(at: &std::path::Path, site: &str) -> String {
    std::fs::write(
        at.join("unbound.conf"),
        format!(
            "server:\n    interface: 127.0.0.1\n    do-ip6: no\n    username: \"\"\n    \
             chroot: \"\"\n    use-syslog: no\n    local-zone: \".\" refuse\n    \
             local-data: \"{site}. A 127.0.0.1\"\n    \
             local-data: \"gw.office.example.com. A 127.0.0.1\"\n"
        ),
    )
    .expect("written");
    let router = common::built_assembled(common::neighbouring_router());
    let confined = common::units::confined(
        &router.image,
        &common::units::unbound_unit(),
        &at.join("unbound.bpf"),
    );
    format!("{confined} unbound -d -c {}/unbound.conf", at.display())
}

#[test]
#[ignore = "an oracle: needs the pinned unbound, nft and bwrap, and openssl, getent and unshare, and the mechanism stage runs it"]
fn a_machine_asks_another_of_its_project_as_its_tests_say() {
    use std::fmt::Write as _;

    let temporary = common::directory("asks");
    let at = temporary.path();
    std::fs::create_dir_all(at.join("certs")).expect("a directory");
    let site = "wiki.office.example.com";
    issued(at, site);
    std::fs::copy(at.join("root.crt"), at.join("certs/ca-certificates.crt")).expect("a bundle");
    std::fs::write(at.join("hosts"), "127.0.0.1 localhost\n").expect("written");
    std::fs::write(at.join("resolv.conf"), "nameserver 127.0.0.1\n").expect("written");
    let unbound = the_router_s_resolver(at, site);

    // The desk of the office, asking the router's port by its whole name,
    // the wiki's certificate, and two names -- one the router answers, one
    // nobody does. Its page is asked by the test daemon's own client, not
    // by a script of what every image has (`ask-https`): the daemon's own
    // test asks a page over TLS and holds it both ways, and the QEMU test
    // of the `behind` desk asks one on a machine.
    let desk = common::the_desk_testing(
        "tests:\n  - name: gw-answers\n    on: gw\n    port: tcp/443\n    by: desk\n  - \
         name: wiki-trusted\n    tls: wiki.office.example.com\n    by: desk\n  - name: \
         wiki-named\n    resolves: wiki.office.example.com\n    \
         address: 127.0.0.1\n    by: desk\n  - name: no-board\n    resolves: \
         board.office.example.com\n    holds: false\n    by: desk\n",
    );
    let claims = derive(&desk);
    let mut asked = String::new();
    for name in ["gw-answers", "wiki-trusted", "wiki-named", "no-board"] {
        let id = format!("tests:{name}");
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is the desk's"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a command: {:?}", claim.check);
        };
        let (breaks, mends) = otherwise(&claim.breaker);
        let check = quoted(argv);
        let held = |status: &str| {
            format!(
                "if {check}; then echo {name}:{status}=held; else echo {name}:{status}=failed; fi"
            )
        };
        let _ = writeln!(
            asked,
            "{}; {{ {breaks}; }} >/dev/null 2>&1; {}; {{ {mends}; }} >/dev/null 2>&1; {}",
            held("before"),
            held("broken"),
            held("mended"),
        );
    }
    // The desk on its network, at an address of its own: the C library asks
    // for an IPv4 address only where the machine has one beyond loopback.
    // The router's resolver, answering its own name and its site's, and its
    // site, served with the certificate the instance's root issued: a page
    // OpenSSL's server makes of itself.
    let script = format!(
        "mount --bind {at}/certs /etc/ssl/certs && mount --bind {at}/hosts /etc/hosts && \
         mount --bind {at}/resolv.conf /etc/resolv.conf && \
         mount -t tmpfs tmpfs /run && ip link set lo up && \
         ip link add lan type dummy && ip address add 192.168.10.100/24 dev lan && \
         ip link set lan up && \
         ({unbound} >/dev/null 2>&1 &) && \
         (openssl s_server -accept 443 -cert {at}/site.crt -key {at}/site.key -www -quiet \
         >/dev/null 2>&1 &) && i=0 && until getent ahostsv4 gw.office.example.com >/dev/null; \
         do i=$((i + 1)); [ $i -lt 100 ] || exit 1; sleep 0.1; done && sleep 0.5\n{asked}",
        at = at.display(),
    );
    let out = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
        ])
        // Unbound as an image installs it, laid over the machine's
        // (decision 0077).
        .arg(format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; {script}",
            atomos_testkit::oracle::laid_over()
        ))
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let wrong: Vec<&str> = said
        .lines()
        .filter(|line| {
            let broken = line.contains(":broken=");
            line.ends_with("=held") == broken
        })
        .collect();
    assert!(
        wrong.is_empty() && said.lines().count() == 12,
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: observation.
///
/// A certificate that names the site in its Common Name alone is trusted by no claim (RFC 9525
/// section 2 and Appendix A), asked of the servers below by OpenSSL's client.
#[test]
#[ignore = "an oracle: needs openssl and unshare, and the mechanism stage runs it"]
fn a_machine_asks_another_of_its_project_for_a_certificate_a_handshake_shows() {
    // A machine's `tls` test is a certificate served and trusted for its
    // name -- or, turned round, served and refused -- asked of three
    // servers. One reads the client's hello and closes: no certificate is
    // served, so neither holds, though OpenSSL's client says it connected
    // and verified the nothing it read with code 0. One completes the
    // handshake and drops the connection at once, without close_notify, as
    // a server may that refuses what it was asked once the handshake is
    // made -- an NTS key exchange a client that offers no `ntske/1`: the
    // certificate is trusted however the race of the two ends goes, asked
    // this often. One serves a certificate of a root the bundle does not
    // hold: refused. And one serves a certificate of the bundle's root that
    // names the site in its Common Name alone, no subject alternative name:
    // refused too, as RFC 9525 has a client refuse it (section 2 and
    // Appendix A; REQ-CRYPTO-278): its names are read from the handshake
    // that verified it, one connection each claim.
    const RACED: usize = 20;
    // Each test, how often it is asked, and whether it is to hold.
    const ASKED: [(&str, usize, bool); 8] = [
        ("closed", 1, false),
        ("closed-not", 1, false),
        ("raced", RACED, true),
        ("raced-not", 1, false),
        ("stranger", 1, false),
        ("stranger-not", 1, true),
        ("common", 1, false),
        ("common-not", 1, true),
    ];
    let temporary = common::directory("handshake");
    let at = temporary.path();
    for directory in ["certs", "stranger", "common"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    let site = "wiki.office.example.com";
    issued(at, site);
    issued(&at.join("stranger"), site);
    common_name_only(at, &at.join("common"));
    std::fs::copy(at.join("root.crt"), at.join("certs/ca-certificates.crt")).expect("a bundle");
    std::fs::write(
        at.join("hosts"),
        format!("127.0.0.1 localhost\n127.0.0.1 {site}\n"),
    )
    .expect("written");

    let (served, connections) = std::sync::mpsc::channel();
    let ports = [
        ("closed", closing_before_the_handshake(2, served.clone())),
        (
            "raced",
            closing_after_the_handshake("raced", at, RACED + 1, served.clone()),
        ),
        (
            "stranger",
            closing_after_the_handshake("stranger", &at.join("stranger"), 2, served.clone()),
        ),
        (
            "common",
            closing_after_the_handshake("common", &at.join("common"), 2, served),
        ),
    ];
    let tests: String = ports
        .iter()
        .flat_map(|(server, port)| {
            [("", ""), ("-not", "\n    holds: false")].map(|(suffix, turned)| {
                format!(
                    "  - name: {server}{suffix}\n    tls: {site}:{port}{turned}\n    by: desk\n"
                )
            })
        })
        .collect();
    let claims = derive(&common::the_desk_testing(&format!("tests:\n{tests}")));
    let (said, expected) = asked_with_the_test_s_bundle(at, &claims, &ASKED);
    assert_eq!(said, expected);
    // And each server was asked as often as the claims say: a claim that
    // failed failed of what its server did, not of a name or a bundle.
    let mut seen = std::collections::BTreeMap::new();
    for _ in 0..2 + RACED + 1 + 2 + 2 {
        let by = connections
            .recv_timeout(Timeout::Answer.duration())
            .expect("every connection served");
        *seen.entry(by).or_insert(0_usize) += 1;
    }
    assert_eq!(
        seen,
        std::collections::BTreeMap::from([
            ("closed", 2),
            ("common", 2),
            ("raced", RACED + 1),
            ("stranger", 2),
        ])
    );
}

/// What each of the `asked` tests among `claims` answers, as often as it is
/// asked, and what it is to answer: `name=held` or `name=failed`, a line
/// each. Asked as root of a user and mount namespace whose bundle and hosts
/// file are those under `at`, and whose network is this machine's.
fn asked_with_the_test_s_bundle(
    at: &std::path::Path,
    claims: &[atomos_config::expectations::Expectation],
    asked: &[(&str, usize, bool)],
) -> (String, String) {
    use std::fmt::Write as _;
    let mut script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; mount --bind {at}/certs /etc/ssl/certs && \
         mount --bind {at}/hosts /etc/hosts || exit 1\n",
        at = at.display()
    );
    let mut expected = String::new();
    for &(name, times, held) in asked {
        let check = quoted_check(claims, name);
        for _ in 0..times {
            let _ = writeln!(
                script,
                "if {check}; then echo {name}=held; else echo {name}=failed; fi"
            );
            let _ = writeln!(expected, "{name}={}", if held { "held" } else { "failed" });
        }
    }
    let out = atomos_testkit::run::command("timeout")
        .args(["120", "unshare", "--user", "--map-root-user", "--mount"])
        .args(["sh", "-c", &script])
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (said, expected)
}

/// A server that reads each of `clients`' hello and closes the connection,
/// before any handshake: no certificate, and no alert. Its port; each
/// connection said on `served`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn closing_before_the_handshake(
    clients: usize,
    served: std::sync::mpsc::Sender<&'static str>,
) -> u16 {
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for _ in 0..clients {
            let (mut stream, _) = listener.accept().expect("a client");
            // The hello's whole record, so that the close is an end of file
            // rather than a reset of data unread.
            let mut header = [0_u8; 5];
            stream.read_exact(&mut header).expect("a record's header");
            let mut hello = vec![0_u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            stream.read_exact(&mut hello).expect("the hello");
            drop(stream);
            served.send("closed").expect("said");
        }
    });
    port
}

/// A TLS server that completes the handshake with each of `clients`, with
/// the certificate and key [`issued`] in `at`, as the policy says a server
/// speaks ([`atomos_cryptography::tls::Server`]), and drops the connection at
/// once: no ticket after it and no `close_notify`, as a server may end a
/// connection whose request it refuses once the handshake is made. Its port;
/// each connection said on `served`, as `name`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn closing_after_the_handshake(
    name: &'static str,
    at: &std::path::Path,
    clients: usize,
    served: std::sync::mpsc::Sender<&'static str>,
) -> u16 {
    let read = |file: &str| std::fs::read(at.join(file)).expect("issued");
    let tls = atomos_cryptography::tls::Server::presenting(&read("site.crt"), &read("site.key"))
        .expect("a TLS 1.3 server");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for _ in 0..clients {
            let (stream, _) = listener.accept().expect("a client");
            // Dropped as soon as the client's Finished is read -- or its
            // alert, refusing the certificate: the stream is freed, never
            // shut down.
            drop(tls.accept(stream));
            served.send(name).expect("said");
        }
    });
    port
}

/// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: observation.
///
/// A page whose certificate names the site in its Common Name alone is answered by no claim (RFC
/// 9525 section 2 and Appendix A), each page served by `openssl s_server`.
#[test]
#[ignore = "an oracle: needs openssl and unshare, and the mechanism stage runs it"]
fn a_page_the_world_serves_is_trusted_where_the_test_names_its_authority() {
    // M1.7: the page a claim asks, served with the certificate the world's
    // authority issues for its host in a test -- untrusted by the machine's
    // bundle, which holds the instance's root alone, and trusted once
    // `SSL_CERT_DIR` names the directory a test image keeps that authority
    // in beside the machine's own, as the daemon's drop-in does. And the
    // instance's site, its page served with a certificate the bundle's root
    // issued: answered where it names the site among its subject
    // alternative names, and not answered, either way, where it names it in
    // its Common Name alone (RFC 9525 section 2 and Appendix A;
    // REQ-CRYPTO-278).
    let temporary = common::directory("paged");
    let at = temporary.path();
    for directory in ["certs", "world", "served", "common"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    let site = "wiki.office.example.com";
    issued(at, site);
    common_name_only(at, &at.join("common"));
    std::fs::copy(at.join("root.crt"), at.join("certs/ca-certificates.crt")).expect("a bundle");
    // The machine's roots as `update-ca-certificates` writes them, from one
    // list in one run: the bundle, and each root under its hashed name in
    // the bundle's directory -- where the daemon's client looks a root up,
    // and which it refuses, where a variable names it, holding none.
    let root = std::fs::read(at.join("root.crt")).expect("the root");
    let hashed = atomos_cryptography::tls::trust::Hashed::read(&root).expect("one root");
    std::fs::write(at.join("certs").join(hashed.name(0)), &root).expect("its hashed name");
    let page = "status.example.net";
    let world = atomos_engine::world::signed(std::time::SystemTime::now(), &[page.to_owned()])
        .expect("the world signed");
    let key_at = world
        .clock
        .find("-----BEGIN PRIVATE KEY-----")
        .expect("a key after the certificate");
    std::fs::write(at.join("page.crt"), &world.clock[..key_at]).expect("written");
    std::fs::write(at.join("page.key"), &world.clock[key_at..]).expect("written");
    std::fs::write(
        at.join("world")
            .join(atomos_engine::world::authority_looked_up_as().expect("its hash")),
        atomos_engine::world::authority().expect("the world's authority"),
    )
    .expect("written");
    // The page whole, as `s_server -HTTP` sends a file: an answer in
    // HTTP/1.1, the one version the daemon's client reads (atomos-http),
    // where `-WWW` answers in HTTP/1.0.
    std::fs::write(
        at.join("served/health"),
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nall well\n",
    )
    .expect("the page");
    std::fs::write(
        at.join("hosts"),
        format!("127.0.0.1 localhost\n127.0.0.1 {page}\n127.0.0.1 {site}\n"),
    )
    .expect("written");

    let desk = common::the_desk_testing(&format!(
        "tests:\n  - name: status-answers\n    http: https://{page}/health\n    contains: all \
         well\n    by: desk\n  - name: named-answers\n    http: https://{site}:8444/health\n    \
         contains: all well\n    by: desk\n  - name: common-answers\n    http: \
         https://{site}:8443/health\n    contains: all well\n    by: desk\n  - name: \
         common-otherwise\n    http: https://{site}:8443/health\n    contains: all well\n    \
         holds: false\n    by: desk\n"
    ));
    let claims = derive(&desk);
    let check = |name: &str| quoted_check(&claims, name);
    // The machine's own trust: none of the run's variables that name roots.
    // What each check says goes to its standard error, the verdicts alone
    // to its output.
    let script = format!(
        "unset SSL_CERT_FILE SSL_CERT_DIR && \
         mount --bind {at}/certs /etc/ssl/certs && mount --bind {at}/hosts /etc/hosts && \
         ip link set lo up && cd {at}/served && \
         (openssl s_server -accept 443 -cert {at}/page.crt -key {at}/page.key -HTTP -quiet \
         >/dev/null 2>&1 &) && \
         (openssl s_server -accept 8444 -cert {at}/site.crt -key {at}/site.key -HTTP -quiet \
         >/dev/null 2>&1 &) && \
         (openssl s_server -accept 8443 -cert {at}/common/site.crt -key {at}/common/site.key \
         -HTTP -quiet >/dev/null 2>&1 &) && sleep 1\n\
         if {status} >&2; then echo bundle=held; else echo bundle=failed; fi\n\
         if SSL_CERT_DIR=/etc/ssl/certs:{at}/world {status} >&2; then echo world=held; \
         else echo world=failed; fi\n\
         if {named} >&2; then echo named=held; else echo named=failed; fi\n\
         if {common} >&2; then echo common=held; else echo common=failed; fi\n\
         if {otherwise} >&2; then echo otherwise=held; else echo otherwise=failed; fi\n",
        at = at.display(),
        status = check("status-answers"),
        named = check("named-answers"),
        common = check("common-answers"),
        otherwise = check("common-otherwise"),
    );
    let out = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
        ])
        .arg(format!("PATH=/usr/sbin:/usr/bin:/sbin:/bin; {script}"))
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        said,
        "bundle=failed\nworld=held\nnamed=held\ncommon=failed\notherwise=failed\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The command of the claim `tests:<name>` among `claims`, its words quoted
/// for `sh`.
fn quoted_check(claims: &[atomos_config::expectations::Expectation], name: &str) -> String {
    let id = format!("tests:{name}");
    let claim = claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| panic!("{id} is the desk's"));
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    quoted(argv)
}

/// `argv`, its words quoted for `sh`: the test daemon's path, where a word
/// names it, the daemon built from this checkout as the oracle starts
/// (`atomos_testkit::workspace`) -- the one an image lays there.
fn quoted(argv: &[String]) -> String {
    let testd = atomos_programs::TESTD;
    let built = std::sync::LazyLock::new(|| {
        atomos_testkit::workspace::program(
            testd.package,
            testd.name,
            Path::new(env!("CARGO_TARGET_TMPDIR")),
        )
        .display()
        .to_string()
    });
    argv.iter()
        .map(|word| {
            let word = if word == testd.path { &*built } else { word };
            format!("'{}'", word.replace('\'', "'\\''"))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The instance's root in `at`, and a server's certificate it issued for
/// `site` -- as the keyring issues a server's: `root.crt`, `site.crt` and
/// `site.key`.
fn issued(at: &std::path::Path, site: &str) {
    let openssl = |arguments: &[&str]| {
        let made = atomos_testkit::run::command("openssl")
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
    };
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-384",
        "-nodes",
        "-keyout",
        "root.key",
        "-out",
        "root.crt",
        "-subj",
        "/CN=office root",
        "-days",
        "30",
    ]);
    openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "site.key",
        "-out",
        "site.csr",
        "-subj",
        &format!("/CN={site}"),
    ]);
    std::fs::write(at.join("site.ext"), format!("subjectAltName=DNS:{site}\n")).expect("written");
    openssl(&[
        "x509",
        "-req",
        "-in",
        "site.csr",
        "-CA",
        "root.crt",
        "-CAkey",
        "root.key",
        "-CAcreateserial",
        "-out",
        "site.crt",
        "-days",
        "30",
        "-extfile",
        "site.ext",
    ]);
}

/// In `into`, a server's certificate for the site [`issued`] wrote in
/// `at`, of its key and the root there, that names the site in its subject's
/// Common Name alone, no subject alternative name: `site.crt` and
/// `site.key`, as [`issued`] names them.
fn common_name_only(at: &std::path::Path, into: &std::path::Path) {
    let made = atomos_testkit::run::command("openssl")
        .args([
            "x509", "-req", "-in", "site.csr", "-CA", "root.crt", "-CAkey", "root.key",
        ])
        .args(["-CAcreateserial", "-days", "30", "-out"])
        .arg(into.join("site.crt"))
        .current_dir(at)
        .output()
        .expect("openssl runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    std::fs::copy(at.join("site.key"), into.join("site.key")).expect("the key");
}

/// Verifies: the project's declared cryptographic exceptions are the
/// machine's file of them, which its clients read back as the project
/// declared them -- each by its host, a scheme before it or not -- and a
/// project that declares none over TLS writes no file (decision 0066 as
/// amended, D-20261227-2253-12). Technique: equivalence partitions -- none,
/// a server's and a site's, and one over SSH alone. Oracle: the one reader of
/// the file, `atomos_cryptography::tls::Exceptions::read`.
#[test]
fn the_project_s_exceptions_are_the_machine_s_file_of_them_and_none_is_no_file() {
    use atomos_cryptography::policy::Allowance;
    use atomos_cryptography::tls::{EXCEPTIONS, Exceptions};

    let project = |exceptions: &str| {
        format!(
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nmachines:\n  - name: desk\n    instances: one\n{exceptions}"
        )
    };
    let built = common::built_assembled(common::of_a_project(
        &project(
            "cryptographic_exceptions:\n  - server: s3.storage.example.net\n    protocol: tls\n    \
             allows: classical_key_agreement\n  - server: https://dynupdate.no-ip.com\n    \
             allows: tls_1_2\n  - served: time.office.example.com\n    allows: \
             classical_key_agreement\n",
        ),
        "",
    ));
    assert_eq!(built.writers_of(&EXCEPTIONS[1..]), ["trust"]);
    let read = Exceptions::read(&built.text(EXCEPTIONS)).expect("the clients read it");
    assert_eq!(
        read.allowed("s3.storage.example.net"),
        Some(Allowance::ClassicalKeyAgreement)
    );
    assert_eq!(read.allowed("dynupdate.no-ip.com"), Some(Allowance::Tls12));
    assert_eq!(read.allowed("other.example.net"), None);
    assert_eq!(
        read.served("time.office.example.com"),
        Some(Allowance::ClassicalKeyAgreement)
    );
    let none = common::built_assembled(common::of_a_project(&project(""), ""));
    assert_eq!(none.writers_of(&EXCEPTIONS[1..]), [] as [&str; 0]);
    // An exception over SSH is none of the clients of TLS: no file of them.
    let over_ssh = common::built_assembled(common::of_a_project(
        &project(
            "cryptographic_exceptions:\n  - server: ssh://legacy.example.net\n    allows: \
             classical_key_agreement\n",
        ),
        "",
    ));
    assert_eq!(over_ssh.writers_of(&EXCEPTIONS[1..]), [] as [&str; 0]);
}
