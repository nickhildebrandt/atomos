// SPDX-License-Identifier: Apache-2.0

//! The organisation's own authority a project names (D-20261223-0652-4),
//! held to the project's domain (D-20261224-1413-11), on a booted desktop
//! machine. The authority carries name constraints of its own, wider than
//! the domain: it permits `example.com`, the domain `office.example.com`.
//! A site of the domain whose certificate the authority signed opens in the
//! person's browser, by the person's curl and by `GnuTLS`'s client, and a
//! name its own constraints permit but the domain does not, with a
//! certificate of the same authority, is refused by all three -- `GnuTLS`
//! among them, which takes the cross-certificate for the anchor, so that the
//! cross-certificate is seen to hold the domain itself; atomos's own store
//! refuses the authority whatever the name (Q-568). Broken -- the
//! authority itself laid over the bundle and where its anchor and
//! cross-certificate were, and the browser told it without its domain --
//! the name outside opens too; mended, it is refused again.
//!
//! Until atomos holds every program's check to the domain, the build
//! refuses the authority and writes no image (the coordinator's ruling of
//! 2027-01-02 07:51, open row d7e2dca92a; decision 0391): the test holds
//! that refusal and ends there. 00-organisationname, which closes the gap,
//! takes the refusal out, and the booted part below runs again.

#![expect(
    clippy::print_stderr,
    clippy::disallowed_macros,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_pki::domain::ProjectDomain;
use atomos_pki::profile::{self, DAY, Profile};
use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::every_claim_it_makes_about_itself;
use crate::acceptance::building::{
    atomos_build_answered, build_from, its_raw_disk, output, signing_keys,
};
use crate::acceptance::desktop::{
    DesktopMachine, PROCESSORS, a_desktop_project, a_desktop_started, until_logged_in,
};
use crate::acceptance::login::logged_in_as;

/// The project's domain, which the authority counts for.
const DOMAIN: &str = "office.example.com";

/// A site of the domain.
const INSIDE: &str = "intranet.office.example.com";

/// A name outside the domain that the authority's own constraints permit,
/// which it signs a certificate for all the same: what the domain's
/// constraint is for.
const OUTSIDE: &str = "shop.example.com";

/// What the authority's own name constraints permit: more than the domain.
const ITS_OWN: &str = "example.com";

/// The ports the person's servers of the two names listen on.
const INSIDE_PORT: u16 = 8443;
const OUTSIDE_PORT: u16 = 8444;

/// What OpenSSL's server answers every page with, under `-www`: the page
/// that was opened.
const SERVED: &str = "Ciphers supported in s_server binary";

/// Seconds since 1970, now.
fn seconds_since_1970() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_secs()).expect("in range"))
        .expect("after 1970")
}

/// The organisation's authority: its key and its certificate, whose own
/// name constraints permit [`ITS_OWN`], wider than the project's domain.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20270101-2238"
)]
fn the_organisation_s_authority() -> (PrivateKey, Certificate) {
    let key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let its_own = ProjectDomain::read(ITS_OWN).expect("a domain");
    let root = profile::issue(
        &Profile::Root {
            domain: &its_own,
            name: "Example Office Root",
        },
        &key.public().expect("its public half"),
        Issuer::Itself(&key),
        seconds_since_1970() - DAY,
        seconds_since_1970() + 365 * DAY,
    )
    .expect("the authority");
    (key, root)
}

/// A server's certificate for `name`, signed by the authority, and its key:
/// PEM, the certificate and then the key.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20270101-2238"
)]
fn served_as(name: &str, authority: &(PrivateKey, Certificate)) -> (String, String) {
    let key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let certificate = profile::issue(
        &Profile::WorldServer {
            name,
            names: &[name],
        },
        &key.public().expect("its public half"),
        Issuer::Authority(&authority.1, &authority.0),
        seconds_since_1970() - 3600,
        seconds_since_1970() + 30 * DAY,
    )
    .expect("the server's certificate");
    (
        certificate.pem().expect("PEM"),
        key.pem().expect("PEM").expose_secret().to_owned(),
    )
}

/// What `ada` sees of the two sites, served by OpenSSL's server on the
/// machine as she starts it -- an organisation's server, not atomos's, so
/// it takes the classical groups beside the hybrid one atomos's own
/// offer, which `GnuTLS`'s client may not -- each certificate the
/// authority's: for each of
/// `curl`, `chromium`, `gnutls` (`GnuTLS`'s client, reading the machine's
/// store as `GnuTLS` does by default) and `atomos` (OpenSSL's client held to
/// atomos's own store), `<who> <name> opened` or `<who> <name> refused`,
/// and below, what each said.
fn what_ada_sees(
    port: u16,
    key: &Path,
    inside: &(String, String),
    outside: &(String, String),
) -> String {
    let script = format!(
        "set -u; d=$(mktemp -d); cd \"$d\"
printf '%s' '{inside_certificate}' > inside.pem; printf '%s' '{inside_key}' > inside.key
printf '%s' '{outside_certificate}' > outside.pem; printf '%s' '{outside_key}' > outside.key
openssl s_server -www -groups X25519MLKEM768:X25519:P-384 -accept 127.0.0.1:{INSIDE_PORT} \
 -cert inside.pem -key inside.key \
 </dev/null >inside.log 2>&1 & inside=$!
openssl s_server -www -groups X25519MLKEM768:X25519:P-384 -accept 127.0.0.1:{OUTSIDE_PORT} \
 -cert outside.pem -key outside.key \
 </dev/null >outside.log 2>&1 & outside=$!
trap 'kill \"$inside\" \"$outside\"; rm -rf \"$d\"' EXIT
for log in inside.log outside.log; do
  grep -q -m1 '^ACCEPT' <(timeout 30 tail -n +1 -f \"$log\" 2>/dev/null) || \
   {{ echo \"no server listens: $(cat \"$log\")\"; exit 1; }}
done
seen() {{ if \"$@\" > said 2>&1 && grep -q '{SERVED}' said; then echo opened; \
 else echo refused; fi; }}
for site in {INSIDE}:{INSIDE_PORT} {OUTSIDE}:{OUTSIDE_PORT}; do
  name=${{site%:*}}
  echo \"curl $name $(seen curl -sS --max-time 20 --resolve \"$site:127.0.0.1\" \
   \"https://$site/\")\"; sed 's/^/  /' said
  echo \"chromium $name $(seen systemd-run --user --quiet --wait --pipe -p RuntimeMaxSec=90 \
   /usr/lib/chromium/chromium --headless=new --no-first-run --user-data-dir=\"$d/chromium\" \
   --host-resolver-rules=\"MAP $name 127.0.0.1\" --dump-dom \"https://$site/\")\"
  grep -o 'ERR_[A-Z_]*' said | sort -u | sed 's/^/  /'
  echo \"gnutls $name $(printf 'GET / HTTP/1.0\\r\\n\\r\\n' | seen timeout 20 gnutls-cli \
   --sni-hostname=\"$name\" --verify-hostname=\"$name\" --port=\"${{site#*:}}\" 127.0.0.1)\"
  grep -E '^(- Status|\\*\\*\\*)' said | sed 's/^/  /'
  echo \"atomos $name $(printf 'GET / HTTP/1.0\\r\\n\\r\\n' | seen openssl s_client \
   -verify_return_error -no-CApath -no-CAstore -CAfile /etc/atomos/roots.pem -verify_hostname \"$name\" \
   -servername \"$name\" -connect \"127.0.0.1:${{site#*:}}\" -quiet)\"; sed 's/^/  /' said
done
",
        inside_certificate = inside.0,
        inside_key = inside.1,
        outside_certificate = outside.0,
        outside_key = outside.1,
    );
    let (ran, said) = logged_in_as("ada", port, key, &script);
    assert!(ran, "ada's look at the two sites did not run:\n{said}");
    eprintln!("What ada sees of the two sites:\n{said}");
    said
}

/// Whether `said` says `who` `verdict` `name`.
fn ada_saw(said: &str, who: &str, name: &str, verdict: &str) -> bool {
    said.lines()
        .any(|line| line == format!("{who} {name} {verdict}"))
}

/// What root runs to take the constraint away, and to put it back: the
/// authority itself laid wherever its anchor and cross-certificate are
/// read from, the bundle among them, and the browser told it with no
/// domain, by `CACertificates` -- each bound over the file, and unbound.
fn taken_away(authority: &Certificate) -> (String, String) {
    let pem = authority.pem().expect("the authority's PEM");
    let der = authority.der().expect("its DER");
    let policy = format!(
        "{{\"CACertificates\": [\"{}\"]}}\n",
        atomos_cryptography::base64::encode(&der)
    );
    let policy_file = atomos_config::project::authorities::BROWSER_POLICY;
    let laid = "/usr/local/share/ca-certificates/atomos-authority-*.crt";
    let broken = format!(
        "set -e; printf '%s' '{pem}' > /run/unconstrained.pem
printf '%s' '{policy}' > /run/unconstrained.json
for file in /etc/ssl/certs/ca-certificates.crt {laid}; do
  mount --bind /run/unconstrained.pem \"$file\"; done
mount --bind /run/unconstrained.json {policy_file}"
    );
    let mended = format!(
        "set -e; for file in {policy_file} /etc/ssl/certs/ca-certificates.crt {laid}; do \
         umount \"$file\"; done; rm /run/unconstrained.pem /run/unconstrained.json"
    );
    (broken, mended)
}

#[test]
fn an_organisation_s_authority_opens_its_domain_s_sites_and_no_other_in_browser_and_curl() {
    let at = workspace();
    let authority = the_organisation_s_authority();
    let pem = authority.1.pem().expect("the authority's PEM");
    // ada's key, and the desktop machine of the bounded fixture, with the
    // person's curl and GnuTLS's client, in a project under the domain that
    // names the authority, its PEM written in the file itself: the
    // acceptance kit reads the project file beside the machine's without
    // its variables' values.
    let ada = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "desktop@test", "-f"])
        .arg(&ada)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = a_desktop_project(&at, &public, "");
    let machine = std::fs::read_to_string(&configuration).expect("the machine's file");
    std::fs::write(
        &configuration,
        machine.replace("packages: [socat]", "packages: [socat, curl, gnutls-bin]"),
    )
    .expect("the machine's file, with curl and GnuTLS's client");
    let project = at.join(atomos_config::project::FILE);
    let mut written = std::fs::read_to_string(&project).expect("the project");
    let _ = write!(written, "domain: {DOMAIN}\nauthorities:\n  - |\n");
    for line in pem.lines() {
        let _ = writeln!(written, "    {line}");
    }
    std::fs::write(&project, written).expect("the project, naming the authority");
    signing_keys(&at.join("keys"));
    // Refused for now, saying why, and no image written: the booted part
    // below waits for the gap to be closed (the module's words).
    let configuration = configuration.display().to_string();
    let build = atomos_build_answered(&at, &configuration)
        .output()
        .unwrap_or_else(|why| panic!("the build runs: {}", atomos_error::said(&why)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let refused = !build.status.success();
    assert!(
        refused && words(&said).contains(&words(atomos_config::project::authorities::NOT_YET)),
        "the build took the organisation's authority, or refused it otherwise:\n{said}"
    );
    assert!(
        !output(&at, "img").exists() && !output(&at, "efi").exists(),
        "an image was written:\n{said}"
    );
    if refused {
        return;
    }
    build_from(&at, &configuration);
    its_raw_disk(&at);
    let DesktopMachine {
        mut machine,
        port,
        told,
        ..
    } = a_desktop_started(&at, &at, &ada, PROCESSORS).session();
    // Every claim the machine makes of itself holds -- the authority's
    // among them: trusted by the people's bundle, refused by atomos's own
    // store, lasting, and the browser told -- and ada can log in.
    let said = told.said().plain();
    every_claim_it_makes_about_itself(&said, &[], 20);
    until_logged_in(&machine, port, &ada);
    let root = at.join("keys/ssh-root");

    let inside = served_as(INSIDE, &authority);
    let outside = served_as(OUTSIDE, &authority);
    let seen = what_ada_sees(port, &ada, &inside, &outside);
    for who in ["curl", "chromium", "gnutls"] {
        assert!(
            ada_saw(&seen, who, INSIDE, "opened"),
            "{who}, {INSIDE}:\n{seen}"
        );
        assert!(
            ada_saw(&seen, who, OUTSIDE, "refused"),
            "{who}, {OUTSIDE}:\n{seen}"
        );
    }
    // Chromium says why: the certificate is not one it takes for that name;
    // and so does GnuTLS's client.
    assert!(seen.contains("  ERR_CERT_"), "{seen}");
    assert!(
        seen.contains("  - Status: The certificate is NOT trusted."),
        "{seen}"
    );
    // atomos's own store holds no authority of the organisation's: refused
    // for the domain's own site as well.
    assert!(ada_saw(&seen, "atomos", INSIDE, "refused"), "{seen}");
    // OpenSSL's verifier says why: the chain the server sends ends at the
    // anchor, which atomos's store does not hold.
    assert!(
        seen.contains("verify error:num=19:self-signed certificate in certificate chain"),
        "{seen}"
    );

    // Broken: the domain's constraint taken away -- the authority itself,
    // with no more than its own constraints, laid over the bundle and
    // wherever its anchor and cross-certificate are read from, and the
    // browser told it with no domain.
    let (broken, mended) = taken_away(&authority.1);
    let (ran, said) = logged_in_as("root", port, &root, &broken);
    assert!(ran, "the constraint was not taken away:\n{said}");
    let seen = what_ada_sees(port, &ada, &inside, &outside);
    for who in ["curl", "chromium", "gnutls"] {
        assert!(
            ada_saw(&seen, who, OUTSIDE, "opened"),
            "broken, {who}:\n{seen}"
        );
    }
    let (ran, said) = logged_in_as("root", port, &root, &mended);
    assert!(ran, "the constraint was not put back:\n{said}");
    let seen = what_ada_sees(port, &ada, &inside, &outside);
    for who in ["curl", "chromium", "gnutls"] {
        assert!(
            ada_saw(&seen, who, INSIDE, "opened"),
            "mended, {who}:\n{seen}"
        );
        assert!(
            ada_saw(&seen, who, OUTSIDE, "refused"),
            "mended, {who}:\n{seen}"
        );
    }
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
