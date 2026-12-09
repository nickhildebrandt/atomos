// SPDX-License-Identifier: Apache-2.0

//! `trust` against Debian's own `update-ca-certificates` (round 15).

mod base;

use atomos_config::expectations::{Breaker, Check, derive};
use atomos_config::project::Trust;

/// What a script says and whether it worked, run as root of a user and mount
/// namespace in which the authorities' directories are those under `at`:
/// the bundle the program makes, the local authorities, its hooks -- none,
/// so that the build machine's own are not asked -- and a `/run` of its own.
fn inside(at: &std::path::Path, script: &str) -> (bool, String) {
    let bound = format!(
        "mount --bind {at}/certs /etc/ssl/certs && \
         mount --bind {at}/local /usr/local/share/ca-certificates && \
         mount --bind {at}/hooks /etc/ca-certificates/update.d && \
         mount -t tmpfs tmpfs /run && PATH=/usr/sbin:/usr/bin:/sbin:/bin && {script}",
        at = at.display()
    );
    let out = std::process::Command::new("unshare")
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
#[ignore = "an oracle: needs update-ca-certificates, openssl and unshare, and the mechanism stage runs it"]
fn update_ca_certificates_puts_the_root_the_module_writes_in_the_bundle_its_claim_asks() {
    let at = std::env::temp_dir().join(format!("atomos-trust-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    for directory in ["certs", "local", "hooks"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    // A root as `atomos vault ca` makes one: ECDSA over P-384, self-signed.
    let made = std::process::Command::new("openssl")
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
    let mut gw = base::neighbouring_router();
    gw.trust.as_mut().expect("trusted").root = Some(root.clone());
    let built = base::built_assembled(gw);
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
    let (before, said) = inside(&at, &format!("{asked} 2>&1"));
    assert!(!before, "verified with no bundle: {said}");
    // Made, it holds; broken, it does not; mended, it holds again.
    let (holds, said) = inside(
        &at,
        &format!("/usr/sbin/update-ca-certificates >/dev/null && {asked}"),
    );
    assert!(holds, "{said}");
    let (broken, said) = inside(
        &at,
        &format!("{breaks} >/dev/null && {asked}; status=$?; {mends} >/dev/null; exit $status"),
    );
    assert!(!broken, "held while broken: {said}");
    let (mended, said) = inside(&at, &asked);
    assert!(mended, "not mended: {said}");
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
#[ignore = "an oracle: needs openssl, dnsmasq, nft, getent and unshare, and the mechanism stage runs it"]
fn a_machine_asks_another_of_its_project_as_its_tests_say() {
    use std::fmt::Write as _;

    let at = std::env::temp_dir().join(format!("atomos-asks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(at.join("certs")).expect("a directory");
    let site = "wiki.office.example.com";
    issued(&at, site);
    std::fs::copy(at.join("root.crt"), at.join("certs/ca-certificates.crt")).expect("a bundle");
    std::fs::write(at.join("hosts"), "127.0.0.1 localhost\n").expect("written");
    std::fs::write(at.join("resolv.conf"), "nameserver 127.0.0.1\n").expect("written");

    // The desk of the office, asking the router's port by its whole name,
    // the wiki's certificate and page, and two names -- one the router
    // answers, one nobody does.
    let desk = base::the_desk_testing(
        "tests:\n  - name: gw-answers\n    on: gw\n    port: tcp/443\n    machine: desk\n  - \
         name: wiki-trusted\n    tls: wiki.office.example.com\n    machine: desk\n  - name: \
         wiki-answers\n    http: https://wiki.office.example.com/\n    contains: s_server\n    \
         machine: desk\n  - name: wiki-named\n    resolves: wiki.office.example.com\n    \
         address: 127.0.0.1\n    machine: desk\n  - name: no-board\n    resolves: \
         board.office.example.com\n    not: true\n    machine: desk\n",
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
         (/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --no-resolv --no-hosts \
         --listen-address=127.0.0.1 --bind-interfaces --pid-file= --user= --group= \
         --address=/{site}/127.0.0.1 --address=/gw.office.example.com/127.0.0.1 \
         >/dev/null 2>&1 &) && \
         (openssl s_server -accept 443 -cert {at}/site.crt -key {at}/site.key -www -quiet \
         >/dev/null 2>&1 &) && sleep 1\n{asked}",
        at = at.display(),
    );
    let out = std::process::Command::new("unshare")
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
    let _ = std::fs::remove_dir_all(&at);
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
fn a_page_the_world_serves_is_trusted_where_the_test_names_its_authority() {
    // M1.7: the page a claim asks, served with the certificate the world's
    // authority issues for its host in a test -- untrusted by the machine's
    // bundle, which holds the instance's root alone, and trusted once
    // `SSL_CERT_DIR` names the directory a test image keeps that authority
    // in beside the machine's own, as the daemon's drop-in does.
    let at = std::env::temp_dir().join(format!("atomos-paged-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    for directory in ["certs", "world", "served"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    issued(&at, "wiki.office.example.com");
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

    let desk = base::the_desk_testing(&format!(
        "tests:\n  - name: status-answers\n    http: https://{page}/health\n    contains: all \
         well\n    machine: desk\n"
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
    let out = std::process::Command::new("unshare")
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
    let _ = std::fs::remove_dir_all(&at);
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
        let made = std::process::Command::new("openssl")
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
