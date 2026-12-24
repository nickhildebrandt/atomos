// SPDX-License-Identifier: Apache-2.0

//! `trust` against Debian's own `update-ca-certificates` (round 15), the
//! image's, pinned (decision 0077).

mod common;

use atomos_config::expectations::{Breaker, Check, derive};
use atomos_config::project::Trust;
use atomos_testkit::timeout::Timeout;

/// What a script says and whether it worked, run as root of a user and mount
/// namespace with the pinned environment laid over the machine's (decision
/// 0077) -- the image's `update-ca-certificates` and the programs its claim
/// asks -- in which the authorities' directories are those under `at`: the
/// bundle the program makes, the local authorities, its hooks -- none, so
/// that the build machine's own are not asked -- and a `/run` of its own.
fn inside(at: &std::path::Path, script: &str) -> (bool, String) {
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

#[test]
#[ignore = "an oracle: needs the pinned update-ca-certificates and openssl, and unshare, and the mechanism stage runs it"]
fn update_ca_certificates_puts_the_root_the_module_writes_in_the_bundle_its_claim_asks() {
    let temporary = common::directory("trust");
    let at = temporary.path();
    for directory in ["certs", "local", "hooks"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    // A root as the build makes one: ECDSA over P-384, self-signed.
    let made = atomos_testkit::run::command("openssl")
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
        .expect("openssl runs");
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
    gw.trust.as_mut().expect("trusted").root = Some(root.clone());
    let built = common::built_assembled(gw);
    let written = built.image.read(Trust::FILE).expect("the root, written");
    let local = Trust::FILE
        .strip_prefix("/usr/local/share/ca-certificates/")
        .expect("among the local authorities");
    std::fs::write(at.join("local").join(local), written).expect("written");

    let claims = derive(&built.config);
    let trusted = claims
        .iter()
        .find(|claim| claim.id == "trust:root_trusted")
        .expect("the claim");
    let Check::CommandSucceeds { argv } = &trusted.check else {
        panic!("a command: {:?}", trusted.check);
    };
    let Breaker::Commands { breaks, mends } = &trusted.breaker else {
        panic!("broken by commands: {:?}", trusted.breaker);
    };
    let asked = argv.join(" ");

    // Before the bundle is made, the root is in none.
    let (before, said) = inside(at, &format!("{asked} 2>&1"));
    assert!(!before, "verified with no bundle: {said}");
    // Made, it holds; broken, it does not; mended, it holds again.
    let (holds, said) = inside(
        at,
        &format!("/usr/sbin/update-ca-certificates >/dev/null && {asked}"),
    );
    assert!(holds, "{said}");
    let (broken, said) = inside(
        at,
        &format!("{breaks} >/dev/null && {asked}; status=$?; {mends} >/dev/null; exit $status"),
    );
    assert!(!broken, "held while broken: {said}");
    let (mended, said) = inside(at, &asked);
    assert!(mended, "not mended: {said}");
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
        common::units::UNBOUND_HARDENING,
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
    // the wiki's certificate and page, and two names -- one the router
    // answers, one nobody does.
    let desk = common::the_desk_testing(
        "tests:\n  - name: gw-answers\n    on: gw\n    port: tcp/443\n    by: desk\n  - \
         name: wiki-trusted\n    tls: wiki.office.example.com\n    by: desk\n  - name: \
         wiki-answers\n    http: https://wiki.office.example.com/\n    contains: s_server\n    \
         by: desk\n  - name: wiki-named\n    resolves: wiki.office.example.com\n    \
         address: 127.0.0.1\n    by: desk\n  - name: no-board\n    resolves: \
         board.office.example.com\n    holds: false\n    by: desk\n",
    );
    let claims = derive(&desk);
    let mut asked = String::new();
    for name in [
        "gw-answers",
        "wiki-trusted",
        "wiki-answers",
        "wiki-named",
        "no-board",
    ] {
        let id = format!("tests:{name}");
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is the desk's"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a command: {:?}", claim.check);
        };
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("broken by commands: {:?}", claim.breaker);
        };
        let check = argv
            .iter()
            .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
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
        wrong.is_empty() && said.lines().count() == 15,
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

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
    // hold: refused.
    const RACED: usize = 20;
    // Each test, how often it is asked, and whether it is to hold.
    const ASKED: [(&str, usize, bool); 6] = [
        ("closed", 1, false),
        ("closed-not", 1, false),
        ("raced", RACED, true),
        ("raced-not", 1, false),
        ("stranger", 1, false),
        ("stranger-not", 1, true),
    ];
    let temporary = common::directory("handshake");
    let at = temporary.path();
    for directory in ["certs", "stranger"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    let site = "wiki.office.example.com";
    issued(at, site);
    issued(&at.join("stranger"), site);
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
            closing_after_the_handshake("stranger", &at.join("stranger"), 2, served),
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
    for _ in 0..2 + RACED + 1 + 2 {
        let by = connections
            .recv_timeout(Timeout::Answer.duration())
            .expect("every connection served");
        *seen.entry(by).or_insert(0_usize) += 1;
    }
    assert_eq!(
        seen,
        std::collections::BTreeMap::from([("closed", 2), ("raced", RACED + 1), ("stranger", 2)])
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
        let id = format!("tests:{name}");
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is the desk's"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a command: {:?}", claim.check);
        };
        let check = argv
            .iter()
            .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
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

#[test]
#[ignore = "an oracle: needs openssl and unshare, and the mechanism stage runs it"]
fn a_page_the_world_serves_is_trusted_where_the_test_names_its_authority() {
    // M1.7: the page a claim asks, served with the certificate the world's
    // authority issues for its host in a test -- untrusted by the machine's
    // bundle, which holds the instance's root alone, and trusted once
    // `SSL_CERT_DIR` names the directory a test image keeps that authority
    // in beside the machine's own, as the daemon's drop-in does.
    let temporary = common::directory("paged");
    let at = temporary.path();
    for directory in ["certs", "world", "served"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    issued(at, "wiki.office.example.com");
    std::fs::copy(at.join("root.crt"), at.join("certs/ca-certificates.crt")).expect("a bundle");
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
    std::fs::write(at.join("served/health"), "all well\n").expect("the page");
    std::fs::write(
        at.join("hosts"),
        format!("127.0.0.1 localhost\n127.0.0.1 {page}\n"),
    )
    .expect("written");

    let desk = common::the_desk_testing(&format!(
        "tests:\n  - name: status-answers\n    http: https://{page}/health\n    contains: all \
         well\n    by: desk\n"
    ));
    let claim = derive(&desk)
        .into_iter()
        .find(|claim| claim.id == "tests:status-answers")
        .expect("the desk's");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    let check = argv
        .iter()
        .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    let script = format!(
        "mount --bind {at}/certs /etc/ssl/certs && mount --bind {at}/hosts /etc/hosts && \
         ip link set lo up && cd {at}/served && \
         (openssl s_server -accept 443 -cert {at}/page.crt -key {at}/page.key -WWW -quiet \
         >/dev/null 2>&1 &) && sleep 1\n\
         if {check}; then echo bundle=held; else echo bundle=failed; fi\n\
         if SSL_CERT_DIR=/etc/ssl/certs:{at}/world {check}; then echo world=held; \
         else echo world=failed; fi\n",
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
        .arg(format!("PATH=/usr/sbin:/usr/bin:/sbin:/bin; {script}"))
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        said,
        "bundle=failed\nworld=held\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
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
