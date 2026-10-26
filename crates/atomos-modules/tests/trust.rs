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

    // The router of a project whose server serves a site of the internal
    // CA, built with the root bound; the file it wrote, where the program
    // takes it from.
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
