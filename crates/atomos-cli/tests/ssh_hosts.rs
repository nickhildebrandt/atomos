// SPDX-License-Identifier: Apache-2.0

//! The project's SSH host certificates from the outside (decision 0268):
//! a machine's host key admitted by its fingerprint, certified by the build
//! from the authority it makes in the vault -- once, and again only where
//! the certificate is due -- or shipped as it is by a build no owner's key
//! opens the vault for, saying so; trusted on an administrator's computer,
//! which refuses an uncertified key of the project's names; revoked; and
//! the authority rotated through a transition, or at once.

#[expect(
    dead_code,
    reason = "a frame's text read whole: no summary of this target's is asked for a path"
)]
mod common;

use std::path::Path;

use atomos_vault::ssh::HostCertificate;

use common::{PHRASE, Workspace, built_until_it_stops, commanded, run, run_as};

/// The project of one machine, `gw`, which SSH answers on, with a domain.
const PROJECT: &str = "name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
machines:
  - name: gw
    instances: one
";

/// `gw`: the network's provider, SSH answering there; no way out, and so
/// no resolver upstream.
const GW: &str = "networks:\n  - network: lan\n    role: provider\nusers:\n  - name: nick\n    \
                  service: false\nssh:\n  \
                  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - \
                  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF2UfL2IffZcbVWK7xZA38MLGBPs+MlG9L7kB8Hsu/So \
                  nick@laptop\nvault:\n  unlock: passphrase\n";

/// `atomos validate` of `gw`, with the settings [`project`] writes beside
/// it: its network is theirs, as its build is given them (Q-119).
const VALIDATE: &[&str] = &[
    "validate",
    "gw.atomos.yaml",
    "--settings",
    "gw.settings.yaml",
];

/// The host key `gw` made, and another the next board's TPM makes.
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp";
const NEXT_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILE4dtw96ltaO7nn+jhuuqRrzOYjYN6Ubyt7acsDA+l0";

/// A directory of this test's own, with the project and its vault, and its
/// administrator ada.
fn project(name: &str) -> Workspace {
    let at = Workspace::new(&format!("ssh-hosts-{name}"));
    std::fs::write(at.join("atomos.project.yaml"), PROJECT).expect("a project");
    std::fs::write(at.join("gw.atomos.yaml"), GW).expect("a machine");
    // Its network is the settings', as its build is given them (Q-119):
    // what it is validated with ([`VALIDATE`]).
    common::fixtures::settings_binding_slots(&at, "gw", &["lan"]);
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "init",
            "gw.atomos.yaml",
            "ada",
            "--mail=ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    common::administrator::held_acknowledged(
        &at,
        "a test of the SSH host certificates, on a bench that boots nothing",
    );
    at
}

/// The fingerprint of `key`, as `ssh-keygen -l` and the console say it.
fn fingerprint(key: &str) -> String {
    atomos_vault::ssh::host_key(key)
        .expect("a key")
        .fingerprint()
}

/// `atomos ssh admit gw --key <key> --fingerprint <fingerprint>` in `at`.
fn admit(at: &Path, key: &str, fingerprint: &str) -> (bool, String) {
    run(
        at,
        &[
            "ssh",
            "admit",
            "gw",
            "--key",
            key,
            "--fingerprint",
            fingerprint,
        ],
        &[],
    )
}

/// `atomos ssh trust --ssh-directory ssh` in `at`.
fn trust(at: &Path) -> (bool, String) {
    run(at, &["ssh", "trust", "--ssh-directory", "ssh"], &[])
}

/// The file `name` of the SSH directory `atomos ssh trust` wrote in `at`.
fn client_file(at: &Path, name: &str) -> String {
    std::fs::read_to_string(at.join("ssh").join(name)).expect("written")
}

/// The authority's public half beside the project's keys in `at`, a line.
fn authority(at: &Path) -> String {
    std::fs::read_to_string(at.join("atomos.project.keys/ssh-host-authority.pub"))
        .expect("the authority's public half")
        .trim_end()
        .to_owned()
}

/// The certificate the build kept for `gw` in `at`.
fn certificate(at: &Path) -> HostCertificate {
    let line = std::fs::read_to_string(at.join("atomos.project.keys/gw/ssh-host-certificate.pub"))
        .expect("the certificate");
    HostCertificate::read(&line).expect("a certificate")
}

/// `atomos ssh trust` in `at`, whose authority's public half is
/// `authority`, on a client with lines and settings of its own: the project
/// trusted by one line beside what it had, and an uncertified key of its
/// names refused -- a file of the project's settings, included before the
/// client's own.
fn trusted_beside_its_own(at: &Path, authority: &str) {
    std::fs::create_dir(at.join("ssh")).expect("the client's directory");
    std::fs::write(at.join("ssh/known_hosts"), "github.com ssh-ed25519 AAAA\n")
        .expect("a line of its own");
    std::fs::write(
        at.join("ssh/config"),
        "Host *\n    StrictHostKeyChecking no\n",
    )
    .expect("settings of its own");
    let (ok, said) = trust(at);
    assert!(ok && said.contains("refused, never asked about"), "{said}");
    assert_eq!(
        client_file(at, "known_hosts"),
        format!(
            "github.com ssh-ed25519 AAAA\n@cert-authority *.office.example.com {authority} \
             atomos:office\n"
        )
    );
    let directory = at.join("ssh");
    assert_eq!(
        client_file(at, "config"),
        format!(
            "# atomos:office\nInclude \"{}/atomos-office.conf\"\nHost *\n    \
             StrictHostKeyChecking no\n",
            directory.display()
        )
    );
    assert_eq!(
        client_file(at, "atomos-office.conf"),
        format!(
            "# atomos:office: written by `atomos ssh trust`, and written again by it\nHost \
             *.office.example.com\n    StrictHostKeyChecking yes\n    \
             HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519\n    \
             CASignatureAlgorithms ssh-ed25519\n    \
             PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,\
             sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com\n    \
             RevokedHostKeys \"{}/atomos-office.revoked\"\n",
            directory.display()
        )
    );
    assert_eq!(client_file(at, "atomos-office.revoked"), "");
}

#[test]
fn a_host_key_admitted_is_certified_by_the_build_once_and_trusted_by_one_line() {
    let at = project("certified");

    // Vouched for by another fingerprint than the key's: refused, nothing
    // written.
    let before = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(NEXT_KEY));
    assert!(!ok, "{said}");
    assert!(
        said.contains(&format!(
            "the key's fingerprint is {}",
            fingerprint(HOST_KEY)
        )),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
        before
    );

    // Vouched for by its own, from the file the machine wrote: recorded.
    std::fs::write(at.join("gw.pub"), format!("{HOST_KEY} root@gw\n")).expect("its key");
    let (ok, said) = admit(&at, "gw.pub", &fingerprint(HOST_KEY));
    assert!(ok, "{said}");
    let recorded = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        recorded.ends_with(&format!(
            "host_keys:\n  - machine: gw\n    key: {HOST_KEY}\n"
        )),
        "{recorded}"
    );
    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(HOST_KEY));
    assert!(ok && said.contains("records it already"), "{said}");

    // Trusting before any build made the authority: said, nothing written.
    let (ok, said) = trust(&at);
    assert!(!ok && said.contains("ssh-host-authority.pub"), "{said}");
    assert!(!at.join("ssh").exists());

    // The build makes the authority and certifies the key, for the
    // machine's names.
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(said.contains("ssh_host_authority"), "{said}");
    assert!(
        said.contains(&format!(
            "Certify gw's SSH host key {}",
            fingerprint(HOST_KEY)
        )),
        "{said}"
    );
    let authority = authority(&at);
    let issued = certificate(&at);
    assert_eq!(issued.key().to_string(), HOST_KEY);
    assert_eq!(
        issued.principals(),
        ["gw.office.example.com", "gw.lan.office.example.com"],
        "below the project's domain alone: a bare name is any project's"
    );
    assert_eq!(issued.authority().to_string(), authority);
    assert_eq!(issued.id(), "gw.lan.office.example.com");

    // Once: a certificate that holds is used again.
    let again = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(!again.contains("Certify gw's"), "{again}");
    assert_eq!(certificate(&at), issued);
    let (ok, said) = run(&at, &[VALIDATE, &["--expectations"][..]].concat(), &[]);
    assert!(ok && said.contains("ssh:host_certified"), "{said}");

    trusted_beside_its_own(&at, &authority);

    // Re-keyed: the next key admitted in its place, certified anew -- and
    // the key it replaces revoked, its certificate with it.
    let (ok, said) = admit(&at, NEXT_KEY, &fingerprint(NEXT_KEY));
    assert!(ok && said.contains("Revokes"), "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.ends_with(&format!(
            "host_keys:\n  - machine: gw\n    key: {NEXT_KEY}\n\nrevoked_host_keys:\n  - \
             {HOST_KEY}\n"
        )),
        "{project}"
    );
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(said.contains("Certify gw's"), "{said}");
    assert_eq!(certificate(&at).key().to_string(), NEXT_KEY);
    let (ok, said) = run(&at, &[VALIDATE, &["--expectations"][..]].concat(), &[]);
    assert!(
        ok && said.contains("ssh:host_certified") && said.contains("ssh:hosts_revoked"),
        "{said}"
    );
}

#[test]
fn a_revoked_key_is_refused_everywhere_and_never_admitted_again() {
    let at = project("revoked");
    let (ok, said) = run(&at, &["ssh", "revoke", "gw"], &[]);
    assert!(
        !ok && said.contains("records no host key of \"gw\""),
        "{said}"
    );

    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(HOST_KEY));
    assert!(ok, "{said}");
    built_until_it_stops(&at, "gw.atomos.yaml");
    let (ok, said) = run(&at, &["ssh", "revoke", "gw"], &[]);
    assert!(ok, "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(!project.contains("\nhost_keys:"), "{project}");
    assert!(
        project.ends_with(&format!("revoked_host_keys:\n  - {HOST_KEY}\n")),
        "{project}"
    );

    // Never a machine's again.
    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(HOST_KEY));
    assert!(!ok && said.contains("is revoked in"), "{said}");

    // The administrator's computer refuses it, and the machine is certified
    // as nobody: its build issues nothing, and the certificate kept from
    // before is not bound.
    let (ok, said) = trust(&at);
    assert!(ok, "{said}");
    let known = client_file(&at, "known_hosts");
    assert!(
        known.ends_with(&format!("@revoked * {HOST_KEY} atomos:office\n")),
        "{known}"
    );
    assert_eq!(
        client_file(&at, "atomos-office.revoked"),
        format!("{HOST_KEY}\n")
    );
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(!said.contains("Certify gw's"), "{said}");
    let (ok, said) = run(&at, &[VALIDATE, &["--expectations"][..]].concat(), &[]);
    assert!(
        ok && !said.contains("ssh:host_certified")
            && said.contains("ssh:host_uncertified_refused")
            && said.contains("ssh:hosts_revoked"),
        "{said}"
    );
}

#[test]
fn an_authority_or_a_file_that_is_not_the_one_the_vault_holds_is_refused_saying_which() {
    let at = project("refused");
    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(HOST_KEY));
    assert!(ok, "{said}");
    built_until_it_stops(&at, "gw.atomos.yaml");
    let public = at.join("atomos.project.keys/ssh-host-authority.pub");
    let authority = std::fs::read_to_string(&public).expect("the authority's public half");

    // Another key in its place: the image would trust one authority and
    // carry another's certificate. Refused, nothing issued.
    std::fs::write(&public, format!("{NEXT_KEY}\n")).expect("another key");
    let programs = common::stand_ins_but(&at, &["atomos-init"]);
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "build",
            "gw.atomos.yaml",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("ssh-host-authority.pub is not the public half of the authority"),
        "{said}"
    );
    assert_eq!(
        certificate(&at).authority().to_string(),
        authority.trim_end()
    );

    // No key at all, or no file: said, with what reads it.
    std::fs::write(&public, "not a key\n").expect("written");
    let (ok, said) = trust(&at);
    assert!(
        !ok && said.contains("is not an SSH host authority's public half as the build writes it"),
        "{said}"
    );
    std::fs::remove_file(&public).expect("removed");
    std::fs::create_dir(&public).expect("a directory in its place");
    let (ok, said) = trust(&at);
    assert!(!ok && said.contains("reading"), "{said}");
    std::fs::remove_dir(&public).expect("removed");
    std::fs::write(&public, &authority).expect("put back");

    // A known_hosts, the client's settings, or a kept certificate, that
    // cannot be read.
    std::fs::create_dir_all(at.join("ssh/known_hosts")).expect("a directory in its place");
    let (ok, said) = trust(&at);
    assert!(!ok && said.contains("reading"), "{said}");
    std::fs::remove_dir(at.join("ssh/known_hosts")).expect("taken out");
    std::fs::create_dir(at.join("ssh/config")).expect("a directory in its place");
    let (ok, said) = trust(&at);
    assert!(!ok && said.contains("reading"), "{said}");
    let kept = at.join("atomos.project.keys/gw/ssh-host-certificate.pub");
    std::fs::remove_file(&kept).expect("removed");
    std::fs::create_dir(&kept).expect("a directory in its place");
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(!ok && said.contains("reading"), "{said}");
}

#[test]
fn a_project_of_classes_alone_without_a_domain_trusts_no_authority() {
    let at = Workspace::new("ssh-hosts-classes");
    let classes = PROJECT
        .replace("domain: office.example.com\n", "")
        .replace("    subdomain: lan\n", "")
        .replace("instances: one", "instances: many");
    std::fs::write(at.join("atomos.project.yaml"), classes).expect("a project");
    std::fs::create_dir(at.join("atomos.project.keys")).expect("its keys");
    std::fs::write(
        at.join("atomos.project.keys/ssh-host-authority.pub"),
        format!("{NEXT_KEY}\n"),
    )
    .expect("an authority");
    let (ok, said) = trust(&at);
    assert!(
        !ok && said.contains("names no machine a certificate is for"),
        "{said}"
    );
    assert!(!at.join("ssh").exists());
}

#[test]
fn trust_writes_in_the_home_s_ssh_directory_and_says_what_it_cannot_write() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = project("home");
    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(HOST_KEY));
    assert!(ok, "{said}");
    built_until_it_stops(&at, "gw.atomos.yaml");

    // No file named: the home's, its `.ssh` made.
    let home = at.join("home");
    std::fs::create_dir(&home).expect("a home");
    let produced = common::atomos()
        .args(["ssh", "trust"])
        .current_dir(&*at)
        .env("HOME", &home)
        .stdin("")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&produced.stderr).into_owned();
    assert!(produced.status.success(), "{said}");
    let known = std::fs::read_to_string(home.join(".ssh/known_hosts")).expect("written");
    assert!(
        known.starts_with("@cert-authority *.office.example.com "),
        "{known}"
    );
    let config = std::fs::read_to_string(home.join(".ssh/config")).expect("written");
    assert!(
        config.starts_with(&format!(
            "# atomos:office\nInclude \"{}/.ssh/atomos-office.conf\"\n",
            home.display()
        )),
        "{config}"
    );

    // A directory that takes no file: said, with the directory.
    let closed = at.join("closed");
    std::fs::create_dir(&closed).expect("a directory");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the directory it just made to provoke a refusal"
    )]
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500)).expect("closed");
    let (ok, said) = run(&at, &["ssh", "trust", "--ssh-directory", "closed"], &[]);
    assert!(
        !ok && said.contains(&format!("writing in {}", closed.display())),
        "{said}"
    );
    // One a client's settings cannot name: said, nothing written.
    let (ok, said) = run(&at, &["ssh", "trust", "--ssh-directory", "100%"], &[]);
    assert!(
        !ok && said.contains("cannot be named in an OpenSSH client's settings"),
        "{said}"
    );
    assert!(!at.join("100%/known_hosts").exists());

    // A project whose directory takes no file: the key is not admitted.
    let project = at.join("atomos.project.yaml");
    let before = std::fs::read_to_string(&project).expect("the project");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes its own project directory to provoke a refusal"
    )]
    std::fs::set_permissions(&*at, std::fs::Permissions::from_mode(0o500)).expect("closed");
    let (ok, said) = admit(&at, NEXT_KEY, &fingerprint(NEXT_KEY));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own project directory again for cleanup"
    )]
    std::fs::set_permissions(&*at, std::fs::Permissions::from_mode(0o700)).expect("opened");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own directory again for cleanup"
    )]
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).expect("opened");
    assert!(!ok && said.contains("writing "), "{said}");
    assert_eq!(
        std::fs::read_to_string(&project).expect("the project"),
        before
    );
}

/// `atomos --yes build gw.atomos.yaml` in `at` with the administrator's key
/// at `key`: what it said -- stopped, at the latest, by the init that is not
/// there.
fn built_with_the_key(at: &Path, key: &Path) -> String {
    let programs = common::stand_ins_but(at, &["atomos-init"]);
    let (ok, said) = run_as(
        at,
        key,
        &[
            "--yes",
            "build",
            "gw.atomos.yaml",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
        &[PHRASE],
    );
    assert!(!ok, "{said}");
    said
}

#[test]
fn a_build_no_owner_s_key_opens_the_vault_for_ships_what_is_kept_and_says_so() {
    let at = project("unopened");
    // The authority made by an owner's build, before a key is recorded.
    built_until_it_stops(&at, "gw.atomos.yaml");
    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(HOST_KEY));
    assert!(ok, "{said}");

    // An automatic update: no administrator's key here, so no certificate
    // -- said plainly, before the build goes on, and the vault never opened
    // for it.
    let nobody = at.join("no-administrator-key");
    let said = built_with_the_key(&at, &nobody);
    assert!(
        said.contains("warning[ssh-host-certificate-ending]")
            && said.contains("gw is built without its SSH host certificate"),
        "{said}"
    );
    assert!(!said.contains("Certify gw's"), "{said}");
    assert!(
        !at.join("atomos.project.keys/gw/ssh-host-certificate.pub")
            .exists()
    );

    // An owner's build certifies it; the next update ships that certificate,
    // with a year left: nothing to say of it.
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(said.contains("Certify gw's"), "{said}");
    let issued = certificate(&at);
    let said = built_with_the_key(&at, &nobody);
    assert!(
        !said.contains("ssh-host-certificate-ending") && !said.contains("Certify gw's"),
        "{said}"
    );
    assert_eq!(certificate(&at), issued);
    let (ok, said) = run(&at, VALIDATE, &[]);
    assert!(
        ok && !said.contains("ssh-host-certificate-ending"),
        "{said}"
    );
}

#[test]
fn a_rotation_trusts_the_authority_it_replaced_until_retired_or_at_once_not_at_all() {
    let at = project("rotated");
    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(HOST_KEY));
    assert!(ok, "{said}");
    built_until_it_stops(&at, "gw.atomos.yaml");
    let first = authority(&at);
    let (ok, said) = run(&at, &["key", "retire", "ssh-host-authority"], &[]);
    assert!(
        !ok && said
            .contains("no rotation of the project's SSH host authority is in its transition"),
        "{said}"
    );

    // Rotated: the authority it replaced kept beside the new one, and the
    // administrators told to trust the new one.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "ssh-host-authority"],
        &[PHRASE],
    );
    // Each command a block of its own, a step in under the line that says
    // what it does: whole, to be copied (decision 0028, 2026-12-28).
    assert!(
        ok && commanded(&said, "atomos ssh trust")
            && commanded(&said, "atomos key retire ssh-host-authority"),
        "{said}"
    );
    let second = authority(&at);
    assert_ne!(second, first);
    let previous = at.join("atomos.project.keys/ssh-host-authority.previous.pub");
    assert_eq!(
        std::fs::read_to_string(&previous).expect("kept").trim_end(),
        first
    );
    let (ok, said) = trust(&at);
    assert!(ok, "{said}");
    assert_eq!(
        client_file(&at, "known_hosts"),
        format!(
            "@cert-authority *.office.example.com {second} atomos:office\n@cert-authority \
             *.office.example.com {first} atomos:office\n"
        ),
        "both, through the transition"
    );

    // Not retired while a machine carries a certificate of the one it
    // replaced; the next build issues one of the new.
    let (ok, said) = run(&at, &["key", "retire", "ssh-host-authority"], &[]);
    assert!(
        !ok && said.contains("gw still carry a certificate of the authority the rotation replaced"),
        "{said}"
    );
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(said.contains("Certify gw's"), "{said}");
    assert_eq!(certificate(&at).authority().to_string(), second);
    let (ok, said) = run(&at, &["key", "retire", "ssh-host-authority"], &[]);
    assert!(ok && said.contains("SSH host authority retired"), "{said}");
    assert!(!previous.exists());
    let (ok, said) = trust(&at);
    assert!(ok, "{said}");
    assert_eq!(
        client_file(&at, "known_hosts"),
        format!("@cert-authority *.office.example.com {second} atomos:office\n")
    );

    // At once, where its key left with somebody: the one replaced is
    // trusted no longer.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "ssh-host-authority", "--at-once"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("atomos ssh trust") && said.contains("Trusted no longer"),
        "{said}"
    );
    assert!(!previous.exists());
    let third = authority(&at);
    let (ok, said) = trust(&at);
    assert!(ok, "{said}");
    assert_eq!(
        client_file(&at, "known_hosts"),
        format!("@cert-authority *.office.example.com {third} atomos:office\n")
    );
}

#[test]
fn a_project_whose_names_another_trusted_project_takes_is_refused() {
    // A project without a domain, its authority's public half where a
    // build writes it.
    let at = Workspace::new("ssh-hosts-overlap");
    let bare = PROJECT
        .replace("domain: office.example.com\n", "")
        .replace("    subdomain: lan\n", "");
    std::fs::write(at.join("atomos.project.yaml"), bare).expect("a project");
    std::fs::create_dir(at.join("atomos.project.keys")).expect("its keys");
    std::fs::write(
        at.join("atomos.project.keys/ssh-host-authority.pub"),
        format!("{HOST_KEY}\n"),
    )
    .expect("an authority");
    std::fs::create_dir(at.join("ssh")).expect("the client's directory");

    // Another project's authority, trusted for a pattern that takes `gw`
    // -- not its text, but what OpenSSH matches: refused, both named,
    // nothing written.
    let theirs = format!("@cert-authority nas,g? {NEXT_KEY} atomos:studio\n");
    std::fs::write(at.join("ssh/known_hosts"), &theirs).expect("another project's line");
    let (ok, said) = trust(&at);
    assert!(
        !ok && said.contains("the SSH host authority of the project studio for nas,g?")
            && said.contains("office's names, gw, take a name that does too -- \"gw\""),
        "{said}"
    );
    assert_eq!(client_file(&at, "known_hosts"), theirs);
    assert!(!at.join("ssh/config").exists());

    // Disjoint: trusted beside it.
    std::fs::write(
        at.join("ssh/known_hosts"),
        format!("@cert-authority nas,files {NEXT_KEY} atomos:studio\n"),
    )
    .expect("another project's line");
    let (ok, said) = trust(&at);
    assert!(ok, "{said}");
    assert!(
        client_file(&at, "known_hosts").ends_with(&format!(
            "@cert-authority gw {} atomos:office\n",
            authority(&at)
        )),
        "the bare name, beside the other's"
    );
}

#[test]
fn a_domain_below_another_trusted_project_s_is_refused_and_one_beside_it_is_not() {
    let at = project("nested");
    built_until_it_stops(&at, "gw.atomos.yaml");
    std::fs::create_dir(at.join("ssh")).expect("the client's directory");
    for (theirs, refused) in [
        ("*.example.com", true),
        ("*.lan.office.example.com", true),
        ("gw.office.example.com", true),
        ("*.example.org", false),
    ] {
        std::fs::write(
            at.join("ssh/known_hosts"),
            format!("@cert-authority {theirs} {NEXT_KEY} atomos:lab\n"),
        )
        .expect("another project's line");
        let (ok, said) = trust(&at);
        assert_eq!(!ok, refused, "{theirs}: {said}");
        if refused {
            assert!(
                said.contains(&format!("the project lab for {theirs}")),
                "{said}"
            );
        }
    }
}

#[test]
fn a_holder_removed_makes_the_authority_anew_at_once_and_a_routine_rotation_keeps_its_transition() {
    let at = project("holder");
    built_until_it_stops(&at, "gw.atomos.yaml");
    // Made anew in the act, at once: no transition keeps the one they
    // could read trusted beside it.
    let authority = at.join("atomos.project.keys/ssh-host-authority.pub");
    let previous = at.join("atomos.project.keys/ssh-host-authority.previous.pub");
    let made_anew = |said: &str, before: &str| {
        common::says_whole(
            said,
            "ssh_host_authority the project's SSH host authority, which certifies its machines' \
             host keys",
        ) && common::says_whole(
            said,
            "`atomos ssh trust` on every administrator's computer who stays",
        ) && std::fs::read_to_string(&authority).expect("the authority") != before
            && !previous.exists()
    };

    // An owner removed: what they could read, the authority at once.
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let fingerprint = common::opened(&anna)
        .public()
        .expect("her public half")
        .fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let before = std::fs::read_to_string(&authority).expect("the authority");
    let (ok, said) = run(&at, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(ok && made_anew(&said, &before), "{said}");

    // The recovery key replaced: whoever saw its paper, likewise.
    let (first, second) = (at.join("first.txt"), at.join("second.txt"));
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &first.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let before = std::fs::read_to_string(&authority).expect("the authority");
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &second.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(ok && made_anew(&said, &before), "{said}");

    // A routine rotation keeps the transition.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "ssh-host-authority"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("atomos key retire ssh-host-authority"),
        "{said}"
    );
    assert!(
        at.join("atomos.project.keys/ssh-host-authority.previous.pub")
            .exists()
    );
}

#[test]
#[ignore = "an oracle: needs the pinned ssh, and the mechanism stage runs it"]
fn openssh_reads_the_settings_trust_writes_for_the_project_s_names_alone() {
    let at = project("oracle");
    let (ok, said) = admit(&at, HOST_KEY, &fingerprint(HOST_KEY));
    assert!(ok, "{said}");
    built_until_it_stops(&at, "gw.atomos.yaml");
    std::fs::create_dir(at.join("ssh")).expect("the client's directory");
    std::fs::write(
        at.join("ssh/config"),
        "Host *\n    StrictHostKeyChecking no\n",
    )
    .expect("a person's own settings, weaker");
    let (ok, said) = trust(&at);
    assert!(ok, "{said}");

    // What OpenSSH's own client makes of the settings for a host: `ssh -G`
    // reads them as a connection would, and connects nowhere -- the client an
    // image installs, Debian's, pinned and laid over the machine's own in a
    // namespace of the test's own (decision 0077).
    let settled = |host: &str| -> String {
        let produced = atomos_testkit::run::pinned("ssh")
            .arg("-G")
            .arg("-F")
            .arg(at.join("ssh/config"))
            .arg(host)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("unshare runs");
        assert!(
            produced.status.success(),
            "{}",
            String::from_utf8_lossy(&produced.stderr)
        );
        String::from_utf8_lossy(&produced.stdout).into_owned()
    };
    // A machine of the project: its uncertified key refused, never asked
    // about, whatever the person's own settings say after the project's.
    let machine = settled("gw.lan.office.example.com");
    assert!(
        machine.contains("\nstricthostkeychecking true\n"),
        "{machine}"
    );
    assert!(
        machine.contains(&format!(
            "\nrevokedhostkeys {}\n",
            at.join("ssh/atomos-office.revoked").display()
        )),
        "{machine}"
    );
    // And Ed25519 alone, for its host key, its authority and the person's
    // own key (the owner, 2026-12-24 01:20).
    for (keyword, value) in atomos_config::expectations::SSH_CLIENT_POLICY
        .iter()
        .filter(|(keyword, _)| keyword.ends_with("Algorithms"))
    {
        let line = format!("\n{} {value}\n", keyword.to_ascii_lowercase());
        assert!(machine.contains(&line), "{line:?} in {machine}");
    }
    // Any other host: as the person's settings say.
    let other = settled("github.com");
    assert!(other.contains("\nstricthostkeychecking false\n"), "{other}");
    assert!(!other.contains("revokedhostkeys"), "{other}");
}
