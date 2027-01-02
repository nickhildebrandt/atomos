// SPDX-License-Identifier: Apache-2.0

//! The organisation's own authorities a project names (D-20261223-0652-4),
//! held to the project's domain (D-20261224-1413-11): read and refused at
//! their lines, carried into every machine of the project, said in the
//! plan, and claimed on the running machine.

use std::fmt::Write as _;

use atomos_config::error::Location;
use atomos_config::expectations::{Argv, Check, Level};
use atomos_config::schema::Config;
use atomos_cryptography::certificate::Issuer;
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_pki::profile::{self, DAY, Profile};

use crate::common::projects::on;
use crate::common::refusals::expect_invalid_on;

/// Now, in seconds since 1970: what the project is read at.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_secs()).expect("in range"))
        .expect("after 1970")
}

/// An organisation's root named `name`, of a key of `kind`, until `until`:
/// its certificate in PEM.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn root_of(kind: Kind, name: &str, until: i64) -> String {
    let key =
        PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(kind)).expect("a key");
    profile::issue(
        &Profile::WorldAuthority { name },
        &key.public().expect("public"),
        Issuer::Itself(&key),
        now() - DAY,
        until,
    )
    .and_then(|root| Ok(root.pem()?))
    .expect("a root")
}

/// The project's lines that name `authorities`, each a block of PEM, under
/// `domain` where one is given.
fn naming(domain: Option<&str>, authorities: &[&str]) -> String {
    let mut lines = domain.map_or_else(String::new, |domain| format!("domain: {domain}\n"));
    lines.push_str("authorities:\n");
    for pem in authorities {
        let indented = pem.trim_end().replace('\n', "\n    ");
        let _ = write!(lines, "  - |\n    {indented}\n");
    }
    lines
}

/// The machine `gw` of a project that names `authorities` under
/// `office.example.com`.
fn trusting(authorities: &[&str], source: &str) -> Config {
    on(&naming(Some("office.example.com"), authorities), source)
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)))
}

#[test]
fn an_authority_is_carried_into_the_machine_with_its_name_fingerprint_end_and_domain() {
    let until = now() + 365 * DAY;
    let pem = root_of(Kind::EcdsaP384, "Example Office Root", until);
    let config = trusting(&[&pem], "");
    let [authority] = config.authorities.as_slice() else {
        panic!("one authority: {:?}", config.authorities);
    };
    assert_eq!(authority.name, "Example Office Root");
    assert_eq!(authority.ends, until);
    assert_eq!(authority.domain, "office.example.com");
    assert_eq!(authority.names, ["office.example.com"]);
    assert_eq!(authority.fingerprint.len(), 95);
    assert_eq!(authority.certificate, format!("{}\n", pem.trim_end()));
    assert_eq!(authority.entered, Location { line: 3, column: 5 });
    assert_eq!(authority.constrained, None);
    assert_eq!(
        authority.file_stem(),
        authority.fingerprint.replace(':', "").to_ascii_lowercase()
    );
}

/// Verifies: decision 0391's amendment of 2027-01-02 -- an organisation's
/// authority, read as ever, is refused as
/// `validate` and a build judge the project, at the first one's line, with
/// the one sentence that says why -- OpenSSL, curl among its programs,
/// would take a name outside the domain below it -- and a project that
/// names none passes (the coordinator's ruling of 2027-01-02 07:51, open
/// row d7e2dca92a). Technique: equivalence classes -- none, one, two.
/// Oracle: the ruling's sentence.
#[test]
fn an_authority_is_refused_as_the_commands_judge_it_until_its_domain_holds_every_check() {
    let none = on("domain: office.example.com\n", "")
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    assert!(
        atomos_config::project::authorities::held_back(&none, "atomos.project.yaml").is_ok(),
        "a project that names no authority is judged as before"
    );
    let one = root_of(Kind::EcdsaP384, "Example Office Root", now() + 365 * DAY);
    let two = root_of(Kind::EcdsaP384, "Example Lab Root", now() + 365 * DAY);
    for (named, found) in [
        (vec![one.as_str()], "one authority"),
        (vec![one.as_str(), two.as_str()], "2 authorities"),
    ] {
        let config = trusting(&named, "");
        assert_eq!(config.authorities.len(), named.len(), "each is read");
        let refused =
            atomos_config::project::authorities::held_back(&config, "atomos.project.yaml")
                .expect_err("an organisation's authority is refused");
        let atomos_config::error::Error::Invalid(invalid) = &refused else {
            panic!("refused otherwise: {}", atomos_error::said(&refused));
        };
        assert_eq!(invalid.field, "authorities");
        assert_eq!(invalid.location, Location { line: 3, column: 5 });
        assert_eq!(invalid.found, found);
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("Example Office Root")
                && said.contains(atomos_config::project::authorities::NOT_YET),
            "{said}"
        );
    }
}

/// An organisation's root named `name` whose own name constraints permit
/// `subtree` alone: its certificate in PEM.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155): a test's own, granted to this file by D-20261231-1857-2"
)]
fn constrained_to(subtree: &str, name: &str) -> String {
    let key = PrivateKey::made(atomos_cryptography::policy::keys::KeyKind::probe(
        Kind::EcdsaP384,
    ))
    .expect("a key");
    let domain = atomos_pki::domain::ProjectDomain::read(subtree).expect("a domain");
    profile::issue(
        &Profile::Root {
            domain: &domain,
            name,
        },
        &key.public().expect("public"),
        Issuer::Itself(&key),
        now() - DAY,
        now() + 365 * DAY,
    )
    .and_then(|root| Ok(root.pem()?))
    .expect("a root")
}

/// Verifies: an authority whose own name constraints are narrower than the
/// domain counts for what they permit within it, and the plan says those
/// names; one whose own permit nothing of the domain is refused at its
/// line, saying so. Technique: equivalence classes of an authority's own
/// subtree against the domain. Oracle: RFC 5280, 4.2.1.10.
#[test]
fn an_authority_counts_for_what_its_own_constraints_and_the_domain_hold_in_common() {
    let narrow = constrained_to("dev.office.example.com", "Dev Root");
    let config = trusting(&[&narrow], "");
    assert_eq!(config.authorities[0].names, ["dev.office.example.com"]);
    let decided: Vec<_> = atomos_config::decisions::derive(&config)
        .into_iter()
        .filter(|decision| decision.about == "authority")
        .collect();
    let [decision] = decided.as_slice() else {
        panic!("one decision: {decided:?}");
    };
    assert!(
        decision
            .decided
            .contains("for dev.office.example.com and every name below it, and never"),
        "{}",
        decision.decided
    );
    // One whose own constraint is the names below a name, and not the name
    // itself (RFC 5280, 4.2.1.10), made by the `openssl` command, as no
    // profile makes one.
    let directory = tempfile::tempdir().expect("a directory");
    let made = atomos_testkit::run::command("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "root.pem",
            "-subj",
            "/CN=Below Root",
            "-days",
            "365",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "nameConstraints=critical,permitted;DNS:.dev.office.example.com",
        ])
        .current_dir(directory.path())
        .output()
        .expect("openssl runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let below = std::fs::read_to_string(directory.path().join("root.pem")).expect("the authority");
    let config = trusting(&[&below], "");
    assert_eq!(config.authorities[0].names, [".dev.office.example.com"]);
    let decided = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "authority")
        .expect("the authority's decision");
    assert!(
        decided
            .decided
            .contains("for every name below dev.office.example.com, and never"),
        "{}",
        decided.decided
    );

    let wide = constrained_to("example.com", "Wide Root");
    assert_eq!(
        trusting(&[&wide], "").authorities[0].names,
        ["office.example.com"]
    );

    let elsewhere = constrained_to("example.net", "Elsewhere Root");
    let refused = expect_invalid_on(&naming(Some("office.example.com"), &[&elsewhere]), "");
    assert_eq!(refused.field, "authorities");
    assert_eq!(refused.location, Location { line: 3, column: 5 });
    assert!(
        refused.problem.starts_with(
            "Elsewhere Root cannot be held to the project's domain office.example.com: its own \
             name constraints permit no name within office.example.com"
        ),
        "{}",
        refused.problem
    );
}

#[test]
fn an_authority_in_a_project_without_a_domain_is_refused_for_the_names_it_counts_for() {
    let pem = root_of(Kind::EcdsaP384, "Example Office Root", now() + DAY);
    let refused = expect_invalid_on(&naming(None, &[&pem]), "");
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(refused.field, "authorities");
    assert_eq!(refused.location, Location { line: 2, column: 5 });
    assert_eq!(
        refused.problem,
        "an organisation's authority in a project with no domain"
    );
    assert_eq!(refused.expected, "a `domain:` beside it");
}

#[test]
fn what_is_no_authority_to_trust_is_refused_at_its_line_saying_why() {
    let good = root_of(Kind::EcdsaP384, "Example Office Root", now() + DAY);
    for (pem, why) in [
        (
            root_of(Kind::Rsa(RsaBits::B2048), "Weak Root", now() + DAY),
            "Weak Root's key has 112 bits of security",
        ),
        (
            root_of(Kind::EcdsaP384, "Ended Root", now() - 60),
            "Ended Root expired on",
        ),
        (
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned(),
            "it holds a private key (PRIVATE KEY)",
        ),
    ] {
        let refused = expect_invalid_on(&naming(Some("office.example.com"), &[&good, &pem]), "");
        assert_eq!(refused.field, "authorities");
        assert!(refused.location.line > 3, "{refused:?}");
        assert!(
            refused
                .problem
                .starts_with("not an authority the machines can trust: "),
            "{}",
            refused.problem
        );
        assert!(refused.problem.contains(why), "{}", refused.problem);
    }
    let refused = expect_invalid_on(&naming(Some("office.example.com"), &[&good, &good]), "");
    assert!(
        refused
            .problem
            .starts_with("Example Office Root is named a second time, by its fingerprint "),
        "{}",
        refused.problem
    );
}

#[test]
fn the_plan_says_each_authority_its_end_and_the_names_it_counts_for() {
    let pem = root_of(Kind::EcdsaP384, "Example Office Root", now() + DAY);
    let config = trusting(&[&pem], "");
    let fingerprint = config.authorities[0].fingerprint.clone();
    let decided: Vec<_> = atomos_config::decisions::derive(&config)
        .into_iter()
        .filter(|decision| decision.about == "authority")
        .collect();
    let [decision] = decided.as_slice() else {
        panic!("one decision: {decided:?}");
    };
    assert!(
        decision.decided.starts_with(&format!(
            "Example Office Root, SHA-256 {fingerprint}, until "
        )),
        "{}",
        decision.decided
    );
    assert!(
        decision.decided.ends_with(
            ": trusted by the people's programs here for office.example.com and every name \
             below it, and never by atomos's own nor by Java's keystore, which would trust it for \
             every name"
        ),
        "{}",
        decision.decided
    );
    assert!(decision.because.contains("can read the encrypted traffic"));
    // What no constraint holds is said with it (decision 0391's amendment
    // of 2027-01-01).
    assert!(
        decision.because.contains(
            "not by a common name without a dot in OpenSSL's programs, the subject's own name, \
             an SRV-ID or another `otherName`, a URI or an `SmtpUTF8Mailbox` in GnuTLS's"
        ),
        "{}",
        decision.because
    );

    // An end beyond what a certificate's time can write is said as the
    // seconds it is, never left out.
    let mut beyond = config;
    beyond.authorities[0].ends = i64::MAX;
    let decided: Vec<_> = atomos_config::decisions::derive(&beyond)
        .into_iter()
        .filter(|decision| decision.about == "authority")
        .collect();
    let [decision] = decided.as_slice() else {
        panic!("one decision: {decided:?}");
    };
    assert!(
        decision
            .decided
            .contains(&format!("until {} seconds after 1970:", i64::MAX)),
        "{}",
        decision.decided
    );
}

#[test]
fn each_authority_is_claimed_trusted_by_the_people_and_apart_from_atomos_and_lasting() {
    let pem = root_of(Kind::EcdsaP384, "Example Office Root", now() + DAY);
    let config = trusting(&[&pem], "");
    let stem = config.authorities[0].file_stem();
    let cross = format!("/usr/local/share/ca-certificates/atomos-authority-{stem}.crt");
    let claims = atomos_config::expectations::derive(&config);
    let of = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"))
    };
    let trusted = of(&format!("trust:authority_trusted/{stem}"));
    assert_eq!(trusted.level, Level::Three);
    assert_eq!(
        trusted.check,
        Check::CommandSucceeds {
            argv: Argv::new([
                "/usr/bin/openssl",
                "verify",
                "-no-CApath",
                "-no-CAstore",
                "-CAfile",
                "/etc/ssl/certs/ca-certificates.crt",
                &cross
            ]),
        }
    );
    let apart = of(&format!("trust:authority_not_atomos_s/{stem}"));
    assert_eq!(
        apart.check,
        Check::CommandRefused {
            argv: Argv::new([
                "/usr/bin/openssl",
                "verify",
                "-no-CApath",
                "-no-CAstore",
                "-CAfile",
                "/etc/atomos/roots.pem",
                &cross
            ]),
            needle: "unable to get local issuer certificate".to_owned(),
        }
    );
    let lasts = of(&format!("trust:authority_lasts/{stem}"));
    assert!(
        matches!(&lasts.check, Check::CommandSucceeds { argv } if argv.contains(&cross)),
        "{:?}",
        lasts.check
    );
    // No browser on a router: nothing told one.
    assert!(claims.iter().all(|claim| claim.id != "trust:browser_told"));
}

#[test]
fn a_desktop_s_browser_is_told_every_authority_for_the_domain_alone() {
    let first = root_of(Kind::EcdsaP384, "First Root", now() + DAY);
    let second = root_of(Kind::EcdsaP384, "Second Root", now() + DAY);
    let config = trusting(
        &[&first, &second],
        "desktop:\n  users: [anna]\nusers:\n  - name: anna\n    service: false\n    shell: /bin/bash\n",
    );
    let claims = atomos_config::expectations::derive(&config);
    let told = claims
        .iter()
        .find(|claim| claim.id == "trust:browser_told")
        .expect("the browser is told");
    let Check::FileEquals { path, content } = &told.check else {
        panic!("{:?}", told.check);
    };
    assert_eq!(
        path,
        "/etc/chromium/policies/managed/atomos-authorities.json"
    );
    let policy: atomos_json::Value = atomos_json::from_str(content).expect("JSON");
    let entries = policy["CACertificatesWithConstraints"]
        .as_array()
        .expect("a list");
    assert_eq!(entries.len(), 2);
    for (entry, pem) in entries.iter().zip([&first, &second]) {
        let der = atomos_cryptography::certificate::Certificate::read_pem(pem.as_bytes())
            .and_then(|certificate| certificate.der())
            .expect("DER");
        assert_eq!(
            entry["certificate"],
            atomos_cryptography::base64::encode(&der)
        );
        assert_eq!(
            entry["constraints"],
            atomos_json::json!({
                "permitted_dns_names": ["office.example.com"],
                "permitted_cidrs": ["0.0.0.0/32", "::/128"],
            })
        );
    }
}
