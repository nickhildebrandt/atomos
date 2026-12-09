// SPDX-License-Identifier: Apache-2.0

//! The vault from the outside, as somebody actually uses it.
//!
//! Through the binary rather than through the library, because what is being
//! tested is the part with a person in front of it: what it asks for, what it
//! refuses, and what it leaves on the disk.

mod common;

use common::Workspace;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// The project of one machine, `gw`, every test's: its provider's line and
/// the internet behind it.
const PROJECT: &str = "name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: wan
    internet: exposed
machines:
  - name: gw
    instances: one
";

/// A network devices reach through a tunnel, whose end is the machine that
/// provides it: only for a test whose `gw` provides it, as a tunnel no
/// machine ends is refused.
const TUNNEL: &str = "  - name: vpn
    range: 10.99.0.0/24
    wireguard:
      peers:
        - name: sensor-hall
          address: 10.99.0.2
          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
";

/// A directory of this test's own, with a project of one machine in it.
fn workspace(name: &str) -> Workspace {
    let at = Workspace::new(&format!("vault-{name}"));
    std::fs::write(at.join("atomos.project.yaml"), PROJECT).expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    role: consumer\n    \
         address: pppoe\n    pppoe:\n      username: ISP-user\n      \
         password: vault:pppoe-isp\nvault:\n  unlock: passphrase\n",
    )
    .expect("a machine");
    at
}

/// The project given a domain: what an internal CA vouches for, and what a
/// machine keeps pointing at itself.
fn with_domain(at: &Path) {
    std::fs::write(
        at.join("atomos.project.yaml"),
        PROJECT.replacen(
            "name: office\n",
            "name: office\ndomain: office.example.com\n",
            1,
        ),
    )
    .expect("a project with a domain");
}

/// The project given [`TUNNEL`], its last network, for a `gw` that provides
/// `vpn`.
fn with_a_tunnel(at: &Path) {
    let path = at.join("atomos.project.yaml");
    let project = std::fs::read_to_string(&path).expect("its project");
    std::fs::write(
        &path,
        project.replacen("machines:\n", &format!("{TUNNEL}machines:\n"), 1),
    )
    .expect("a project with a tunnel");
}

/// Run `atomos <arguments>` with these lines on standard input.
fn run(at: &Path, arguments: &[&str], typed: &[&str]) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(arguments)
        .current_dir(at)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary this test was built beside");

    let mut input = child.stdin.take().expect("a pipe");
    for line in typed {
        // A command that refuses before it reads ends with its input unread:
        // what it says and how it ends are what is asked, not that it read.
        match writeln!(input, "{line}") {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => break,
            written => written.expect("it is still listening"),
        }
    }
    drop(input);

    let produced = child.wait_with_output().expect("it finishes");
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    (produced.status.success(), said)
}

const PHRASE: &str = "a passphrase for a test";

#[test]
fn a_vault_is_made_filled_and_listed() {
    let at = workspace("round-trip");

    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    assert!(
        said.contains("Vault created") && said.contains("none yet"),
        "{said}"
    );

    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        &[PHRASE, "hunter2"],
    );
    assert!(ok, "{said}");

    // No passphrase: the names are in the clear on purpose.
    let (ok, said) = run(&at, &["vault", "list", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    assert!(said.contains("pppoe-isp"), "{said}");

    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("it is there");
    assert!(written.starts_with("atomos vault\n"), "{written}");
    assert!(
        !written.contains("hunter2"),
        "and the secret is not in it:\n{written}"
    );
}

#[test]
fn a_vault_file_is_readable_by_nobody_else() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = workspace("permissions");
    run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);

    let mode = std::fs::metadata(at.join("atomos.project.vault"))
        .expect("it is there")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "a file full of secrets");
}

#[test]
fn two_passphrases_that_differ_make_no_vault() {
    let at = workspace("mistyped");
    let (ok, said) = run(
        &at,
        &["vault", "init", "gw.atomos.yaml"],
        &[PHRASE, "something else"],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("not the same"), "{said}");
    assert!(
        !at.join("atomos.project.vault").exists(),
        "and nothing was left behind"
    );
}

#[test]
fn a_second_vault_where_one_exists_is_refused() {
    // It would take every secret in the old one with no way back.
    let at = workspace("twice");
    run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    let before = std::fs::read_to_string(at.join("atomos.project.vault")).expect("it is there");

    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(!ok, "{said}");
    assert!(said.contains("already a vault"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("still there"),
        before,
        "and the one that was there is untouched"
    );
}

#[test]
fn another_passphrase_does_not_open_it() {
    let at = workspace("wrong-passphrase");
    run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);

    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        &["not the passphrase", "hunter2"],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("does not open the vault"), "{said}");
}

#[test]
fn the_check_step_resolves_a_reference_against_the_vault() {
    let at = workspace("resolution");

    // With no vault at all: a note, because a configuration is often read on a
    // machine that is not the one holding its secrets.
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("no vault at ./atomos.project.vault"),
        "{said}"
    );
    assert!(
        said.contains("`atomos vault init ./atomos.project.yaml` makes one"),
        "{said}"
    );

    // With a vault that does not hold it: an error, with the line.
    run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("no entry called \"pppoe-isp\""), "{said}");
    assert!(
        said.contains("gw.atomos.yaml:7:17:"),
        "and where it is written: {said}"
    );

    // And with it: nothing to say beyond the count.
    run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        &[PHRASE, "hunter2"],
    );
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    assert!(said.contains("all in the vault"), "{said}");
}

#[test]
fn a_vault_that_is_not_there_is_named_with_what_makes_one() {
    // Before a passphrase is asked for, and with the command that answers it.
    let at = workspace("absent");
    for arguments in [
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"][..],
        &["vault", "remove", "gw.atomos.yaml", "pppoe-isp"][..],
        &["vault", "list", "gw.atomos.yaml"][..],
    ] {
        let (ok, said) = run(&at, arguments, &[]);
        assert!(!ok, "{arguments:?}: {said}");
        assert!(
            said.contains("atomos vault init ./atomos.project.yaml"),
            "{arguments:?}: {said}"
        );
        assert!(!said.contains("passphrase"), "asked for nothing: {said}");
    }
}

#[test]
fn an_empty_passphrase_makes_no_vault() {
    // A script with nothing on its standard input, or Enter pressed twice.
    let at = workspace("empty");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("empty passphrase"), "{said}");
    assert!(!at.join("atomos.project.vault").exists());
}

#[test]
fn a_vault_for_a_configuration_that_is_not_there_is_refused() {
    let at = workspace("typo");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yml"], &[PHRASE, PHRASE]);
    assert!(!ok, "{said}");
    assert!(said.contains("no configuration at gw.atomos.yml"), "{said}");
    assert!(!at.join("atomos.project.vault").exists());
}

#[test]
fn an_entry_that_is_not_there_says_where_to_look() {
    let at = workspace("unknown-entry");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "remove", "gw.atomos.yaml", "nothing"],
        &[PHRASE],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("atomos vault list ./atomos.project.yaml"),
        "{said}"
    );
}

#[test]
fn a_file_left_where_the_vault_is_written_is_neither_reused_nor_followed() {
    // A crash, or somebody else, can leave the file the vault is written to
    // before it is moved into place. Reused, it would keep its own mode; a
    // link there would take the secrets to wherever it points.
    use std::os::unix::fs::PermissionsExt as _;

    let at = workspace("leftover");
    run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);

    let readable = at.join("atomos.project.vault.new");
    std::fs::write(&readable, "left over").expect("written");
    std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o644)).expect("set");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        &[PHRASE, "hunter2"],
    );
    assert!(ok, "{said}");
    let mode = std::fs::metadata(at.join("atomos.project.vault"))
        .expect("the vault")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the vault is the owner's alone");

    let elsewhere = at.join("elsewhere");
    std::fs::write(&elsewhere, "not the vault").expect("written");
    std::os::unix::fs::symlink(&elsewhere, &readable).expect("a link");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "wlan-office"],
        &[PHRASE, "hunter3"],
    );
    assert!(ok, "{said}");
    assert_eq!(
        std::fs::read_to_string(&elsewhere).expect("still there"),
        "not the vault",
        "the link was not followed"
    );
}

#[test]
fn an_empty_secret_is_refused_and_changes_nothing() {
    // Standard input that ends where the secret should be: an empty entry
    // would reach the machine as its secret, and fail there.
    let at = workspace("empty-secret");
    run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    let before = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");

    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        &[PHRASE],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("not one"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        before
    );
}

#[test]
fn a_name_the_vault_cannot_hold_is_refused_before_anything_is_asked() {
    // Nothing on standard input: had it asked for the passphrase first, the
    // refusal would have been about an empty passphrase.
    let at = workspace("bad-name");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "set", "gw.atomos.yaml", "not a name"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("not a name"), "{said}");
    assert!(!said.contains("passphrase"), "{said}");
}

#[test]
fn a_passphrase_from_a_script_with_windows_line_endings_is_the_same_one() {
    // The carriage return is how the line ended, not part of the passphrase:
    // kept, the vault would open only for a script that ended its lines the
    // same way.
    let at = workspace("crlf");
    let crlf = format!("{PHRASE}\r");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[&crlf, &crlf]);
    assert!(ok, "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        &[PHRASE, "hunter2"],
    );
    assert!(ok, "the same passphrase without it opens it: {said}");
}

/// The smallest file the build takes for one of the programs it ships: a
/// static x86-64 executable's header, with nothing after it.
fn a_static_program() -> Vec<u8> {
    let mut header = vec![0u8; 64];
    header[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    header[0x10] = 2; // an executable
    header[0x12] = 62; // for x86-64
    header[0x36] = 56; // program headers of the usual size, and none of them
    header
}

#[test]
fn an_image_whose_vault_opens_at_boot_is_not_built_without_the_vault() {
    // The machine opens the vault the image carries (Q-115): built without
    // one, it would stop at its first boot, asking for a passphrase nothing
    // opens. Refused before anything is fetched, saying how to make one.
    let at = workspace("carried");
    std::fs::write(
        at.join("vaulted.atomos.yaml"),
        include_str!("fixtures/vaulted/vaulted.atomos.yaml"),
    )
    .expect("a configuration");
    std::fs::write(
        at.join("atomos.project.yaml"),
        include_str!("fixtures/vaulted/atomos.project.yaml"),
    )
    .expect("its project");
    std::fs::write(at.join("program"), a_static_program()).expect("a program");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "build",
            "vaulted.atomos.yaml",
            "--init",
            "program",
            "--keyring",
            "program",
            "--dyndns",
            "program",
            "--cache",
            "cache",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("there is no vault to make it from at ./atomos.project.vault"),
        "{said}"
    );
    assert!(said.contains("atomos vault init"), "{said}");
    assert!(!said.contains("passphrase:"), "nobody was asked: {said}");
    assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
}

#[test]
fn an_image_that_keeps_its_domain_is_not_built_without_the_program_that_keeps_it() {
    // The program comes with the vault, as the keyring does; one that is not
    // there is named, with the flag that says where it is, before anything
    // is fetched.
    let at = workspace("dyndns");
    with_domain(&at);
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    \
         role: consumer\n    address: dhcp\n    \
         port: pci-0000:00:10.0\n    tagged: false\nvault:\n  unlock: passphrase\n\
         dyndns:\n  protocol: rfc2136\n  server: ns1.example.net\n  \
         key_name: office-update.example.net\n  key: vault:tsig\n",
    )
    .expect("a configuration");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "tsig"],
        &[PHRASE, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="],
    );
    assert!(ok, "{said}");
    std::fs::write(at.join("program"), a_static_program()).expect("a program");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "build",
            "gw.atomos.yaml",
            "--init",
            "program",
            "--keyring",
            "program",
            "--dyndns",
            "not-there",
            "--cache",
            "cache",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("cannot read atomos-dyndns at not-there"),
        "{said}"
    );
    assert!(said.contains("--dyndns says where it is"), "{said}");
    assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
}

#[test]
fn a_wireguard_server_key_is_made_once_into_the_vault_and_beside_the_keys() {
    let at = workspace("wireguard");
    with_a_tunnel(&at);
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    role: consumer\n    address: dhcp\n  \
         - network: vpn\n    role: provider\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n\
         vault:\n  unlock: passphrase\n",
    )
    .expect("a configuration");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");

    // A vault without it: the access's line, and the command that makes it,
    // since a key is made rather than typed.
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("no entry called \"wireguard_vpn\""), "{said}");
    // Said where the access is written: the project's network, not the
    // machine's file, which has no tunnel to point at.
    assert!(
        said.contains("./atomos.project.yaml:8:11: networks.name:"),
        "{said}"
    );
    assert!(
        said.contains("make it with `atomos vault wireguard ./gw.atomos.yaml vpn`"),
        "{said}"
    );

    let (ok, said) = run(
        &at,
        &["--yes", "vault", "wireguard", "gw.atomos.yaml", "vpn"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, validated) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(ok && validated.contains("all in the vault"), "{validated}");
    // The public half beside the other keys, readable, and the one shown.
    let public = std::fs::read_to_string(at.join("atomos.project.keys/wireguard-vpn.pub"))
        .expect("the public half");
    let public = public.trim_end();
    assert_eq!(public.len(), 44, "a key as wg writes one: {public}");
    assert!(said.contains(public), "{said}");
    // The private half in the vault, by its name, and nowhere on the disk.
    let (ok, listed) = run(&at, &["vault", "list", "gw.atomos.yaml"], &[]);
    assert!(ok && listed.contains("wireguard_vpn"), "{listed}");
    let files: Vec<String> = std::fs::read_dir(at.join("atomos.project.keys"))
        .expect("the keys")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(files, ["wireguard-vpn.pub"]);

    // Once: every peer trusts it.
    let (ok, again) = run(
        &at,
        &["--yes", "vault", "wireguard", "gw.atomos.yaml", "vpn"],
        &[PHRASE],
    );
    assert!(!ok, "{again}");
    assert!(again.contains("has a key already"), "{again}");
    assert!(
        again.contains("vault remove"),
        "and says how to start again: {again}"
    );
    let unchanged = std::fs::read_to_string(at.join("atomos.project.keys/wireguard-vpn.pub"))
        .expect("still there");
    assert_eq!(unchanged.trim_end(), public);

    // A network no entry can be named after is refused before anything is asked.
    let (ok, refused) = run(
        &at,
        &["--yes", "vault", "wireguard", "gw.atomos.yaml", "Wide Area"],
        &[],
    );
    assert!(
        !ok && refused.contains("not a usable entry name"),
        "{refused}"
    );
}

#[test]
fn an_internal_ca_is_a_root_in_the_vault_made_once_and_renewed_on_purpose() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = workspace("ca");
    with_domain(&at);
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    // Renewing what is not there is not making it.
    let (ok, said) = run(
        &at,
        &["--yes", "vault", "ca", "gw.atomos.yaml", "--renew"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("has no internal CA to renew"),
        "{said}"
    );

    let (ok, said) = run(&at, &["--yes", "vault", "ca", "gw.atomos.yaml"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(said.contains("office.example.com and below"), "{said}");
    // The root in the vault, its key with it: the keyring issues the
    // intermediates from it at every boot (Q-201).
    let (ok, listed) = run(&at, &["vault", "list", "gw.atomos.yaml"], &[]);
    assert!(ok && listed.contains("ca_root"), "{listed}");
    // Beside the other keys its certificate alone, for the devices that are
    // to trust it -- no key.
    let kept = at.join("atomos.project.keys");
    let metadata = std::fs::metadata(kept.join("ca-root.crt")).expect("the root's certificate");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
    let names: Vec<String> = std::fs::read_dir(&kept)
        .expect("the keys")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["ca-root.crt"], "nothing else, and no key");
    let root = std::fs::read_to_string(kept.join("ca-root.crt")).expect("the root");
    assert!(root.starts_with("-----BEGIN CERTIFICATE-----\n"), "{root}");

    // Once: every device trusts the root.
    let (ok, again) = run(&at, &["--yes", "vault", "ca", "gw.atomos.yaml"], &[PHRASE]);
    assert!(
        !ok && again.contains("has an internal CA already") && again.contains("--renew"),
        "{again}"
    );
    assert_eq!(
        std::fs::read_to_string(kept.join("ca-root.crt")).expect("still there"),
        root
    );
    // Renewed on purpose: another root, in the vault and beside the keys.
    let (ok, said) = run(
        &at,
        &["--yes", "vault", "ca", "gw.atomos.yaml", "--renew"],
        &[PHRASE],
    );
    assert!(ok && said.contains("Internal CA renewed"), "{said}");
    let renewed = std::fs::read_to_string(kept.join("ca-root.crt")).expect("the new root");
    assert_ne!(renewed, root);
    assert!(!kept.join("ca-root.crt.partial").exists());
}

#[test]
fn a_project_s_vault_and_root_are_the_project_s_whichever_of_its_files_is_named() {
    // One vault and one root for every machine: beside the project's file,
    // named by its directory, by a machine's file or by nothing at all.
    let at = workspace("project");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: \
         Europe/Berlin
machines:
  - name: gw
    instances: one
",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "packages: [vim]
",
    )
    .expect("a machine");
    let (ok, said) = run(&at, &["vault", "init", "."], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    assert!(at.join("atomos.project.vault").is_file(), "{said}");
    let (ok, said) = run(&at, &["--yes", "vault", "ca", "gw.atomos.yaml"], &[PHRASE]);
    assert!(
        ok && said.contains("office.example.com and below"),
        "{said}"
    );
    assert!(
        at.join("atomos.project.keys/ca-root.crt").is_file(),
        "{said}"
    );
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(ok && listed.contains("ca_root"), "{listed}");
    let (ok, said) = run(
        &at,
        &["--yes", "vault", "generate", "gw.atomos.yaml", "token"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, listed) = run(&at, &["vault", "list", "."], &[]);
    assert!(ok && listed.contains("token"), "{listed}");
    assert!(!at.join("gw.atomos.vault").exists());
}

#[test]
fn an_internal_ca_needs_the_domain_it_vouches_for() {
    let at = workspace("ca-nowhere");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["--yes", "vault", "ca", "gw.atomos.yaml"], &[]);
    assert!(!ok && said.contains("write `domain:` first"), "{said}");
    assert!(
        !at.join("atomos.project.keys").exists(),
        "nothing was made: {said}"
    );
}

/// The project's machine given a PostgreSQL whose client `reporting`
/// reaches it over the tunnel (Q-264), and its internal CA made.
fn with_a_postgresql_client(name: &str) -> Workspace {
    let at = workspace(name);
    with_domain(&at);
    with_a_tunnel(&at);
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    role: consumer\n    address: pppoe\n    pppoe:\n      \
         username: ISP-user\n      password: vault:pppoe-isp\n  - network: vpn\n    role: \
         provider\npostgres:\n  databases:\n    - name: notes\n  clients:\n    - name: \
         reporting\n      reachable_from: [vpn]\n      databases:\n        - database: notes\n          \
         access: read\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
         passphrase\n",
    )
    .expect("a machine");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["--yes", "vault", "ca", "gw.atomos.yaml"], &[PHRASE]);
    assert!(ok, "{said}");
    at
}

#[test]
fn a_postgresql_client_is_issued_its_files_once_where_a_machine_declares_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = with_a_postgresql_client("postgres");
    // Only a client a machine declares, before anything is asked.
    let (ok, said) = run(&at, &["--yes", "vault", "postgres", "reports"], &[]);
    assert!(
        !ok && said.contains("no machine of") && said.contains("reporting on gw"),
        "{said}"
    );
    let (ok, said) = run(
        &at,
        &["--yes", "vault", "postgres", "reporting", "--days", "0"],
        &[],
    );
    assert!(!ok && said.contains("1 to 3650 days"), "{said}");

    let (ok, said) = run(&at, &["--yes", "vault", "postgres", "reporting"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(
        said.contains("PostgreSQL client issued")
            && said.contains("host=gw.office.example.com user=reporting sslmode=verify-full"),
        "{said}"
    );
    // libpq's own names, the key the client's alone, and the instance's
    // root to check the server against.
    let into = at.join("reporting");
    for (file, mode, begins) in [
        ("postgresql.crt", 0o644, "-----BEGIN CERTIFICATE-----\n"),
        ("postgresql.key", 0o600, "-----BEGIN PRIVATE KEY-----\n"),
        ("root.crt", 0o644, "-----BEGIN CERTIFICATE-----\n"),
    ] {
        let path = into.join(file);
        let metadata = std::fs::metadata(&path).expect("written");
        assert_eq!(metadata.permissions().mode() & 0o777, mode, "{file}");
        let text = std::fs::read_to_string(&path).expect("text");
        assert!(text.starts_with(begins), "{file}: {text}");
    }
    assert_eq!(
        std::fs::read_to_string(into.join("root.crt")).expect("the root"),
        std::fs::read_to_string(at.join("atomos.project.keys/ca-root.crt")).expect("the root")
    );
    // Never over a client's files, and the vault only read.
    let vault = std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    let key = std::fs::read(into.join("postgresql.key")).expect("the key");
    let (ok, said) = run(&at, &["--yes", "vault", "postgres", "reporting"], &[PHRASE]);
    assert!(!ok && said.contains("is there already"), "{said}");
    assert_eq!(
        std::fs::read(into.join("postgresql.key")).expect("kept"),
        key
    );
    assert_eq!(
        std::fs::read(at.join("atomos.project.vault")).expect("the vault"),
        vault
    );
    // Elsewhere, where it is said.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "vault",
            "postgres",
            "gw.atomos.yaml",
            "reporting",
            "--into",
            "laptop",
            "--days",
            "30",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert!(at.join("laptop/postgresql.crt").is_file(), "{said}");
}

#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_verifies_an_issued_postgresql_client_against_the_server_s_authority() {
    // What the server is given at a boot, derived from the same root: the
    // client's certificate verifies against it, for its name, as a client.
    let at = with_a_postgresql_client("postgres-oracle");
    let (ok, said) = run(&at, &["--yes", "vault", "postgres", "reporting"], &[PHRASE]);
    assert!(ok, "{said}");
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let passphrase: secrecy::SecretBox<str> = PHRASE.into();
    let vault = atomos_vault::Vault::open(&written, &passphrase).expect("it opens");
    let root = atomos_vault::authority::Root::read(secrecy::ExposeSecret::expose_secret(
        &vault.get("ca_root").expect("the root"),
    ))
    .expect("a root");
    let authority = root
        .postgres_clients(std::time::SystemTime::now())
        .expect("issued");
    std::fs::write(at.join("authority.pem"), authority.certificate()).expect("written");
    let openssl = |arguments: &[&str]| {
        let ran = Command::new("openssl")
            .args(arguments)
            .current_dir(&*at)
            .output()
            .expect("openssl runs");
        (
            ran.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&ran.stdout),
                String::from_utf8_lossy(&ran.stderr)
            ),
        )
    };
    let (ok, said) = openssl(&[
        "verify",
        "-x509_strict",
        "-purpose",
        "sslclient",
        "-CAfile",
        "authority.pem",
        "reporting/postgresql.crt",
    ]);
    assert!(ok, "{said}");
    let (ok, said) = openssl(&[
        "x509",
        "-noout",
        "-subject",
        "-in",
        "reporting/postgresql.crt",
    ]);
    assert!(ok && said.contains("CN=reporting"), "{said}");
}

/// A vault with the configuration's one entry in it, `pppoe-isp`.
fn filled(name: &str) -> Workspace {
    let at = workspace(name);
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        &[PHRASE, "hunter2"],
    );
    assert!(ok, "{said}");
    at
}

/// What `vault show --reveal` prints of `entry`, opened with `phrase`.
fn revealed(at: &Path, entry: &str, phrase: &str) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(["vault", "show", "gw.atomos.yaml", entry, "--reveal"])
        .current_dir(at)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            writeln!(child.stdin.take().expect("a pipe"), "{phrase}")?;
            child.wait_with_output()
        })
        .expect("it runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[test]
fn a_secret_is_shown_only_when_it_is_asked_for_by_name() {
    // Q-224: printed with --reveal, as it was put in and nothing added -- what
    // a script takes from it is the secret; refused without, before anything
    // is asked.
    let at = filled("show");
    let (ok, said) = run(&at, &["vault", "show", "gw.atomos.yaml", "pppoe-isp"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("--reveal"), "{said}");
    assert_eq!(
        revealed(&at, "pppoe-isp", PHRASE),
        (true, "hunter2".to_owned())
    );
    let (ok, _) = revealed(&at, "nothing_here", PHRASE);
    assert!(!ok);
    let (ok, _) = revealed(&at, "pppoe-isp", "not the passphrase at all");
    assert!(!ok);
}

#[test]
fn a_secret_from_a_file_is_kept_as_it_is_and_one_that_is_no_text_shown_as_base64() {
    let at = filled("from-a-file");
    std::fs::write(at.join("token"), "first line\nsecond line\n").expect("written");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "token", "--file", "token"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    // Every byte, the last line break among them, and nothing added.
    assert_eq!(
        revealed(&at, "token", PHRASE),
        (true, "first line\nsecond line\n".to_owned())
    );
    std::fs::write(at.join("key"), [0u8, 159, 146, 150]).expect("written");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "binary", "--file", "key"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert_eq!(
        revealed(&at, "binary", PHRASE),
        (true, "AJ+Slg==".to_owned())
    );
    // An empty file, and one that is not there: nothing changed, and the
    // second before anything is asked.
    std::fs::write(at.join("empty"), "").expect("written");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "empty", "--file", "empty"],
        &[PHRASE],
    );
    assert!(!ok && said.contains("an empty file"), "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "x", "--file", "nowhere"],
        &[],
    );
    assert!(!ok && said.contains("nowhere"), "{said}");
}

#[test]
fn a_generated_secret_is_letters_and_digits_nobody_typed() {
    let at = filled("generate");
    let (ok, said) = run(
        &at,
        &[
            "vault",
            "generate",
            "gw.atomos.yaml",
            "db-password",
            "--length",
            "40",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert!(said.contains("40 letters and digits"), "{said}");
    let (ok, shown) = revealed(&at, "db-password", PHRASE);
    assert!(ok);
    let shown = shown.trim_end();
    assert_eq!(shown.len(), 40);
    assert!(
        shown.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "{shown}"
    );
    assert!(!said.contains(shown), "never said");
    let (ok, said) = run(
        &at,
        &[
            "vault",
            "generate",
            "gw.atomos.yaml",
            "short",
            "--length",
            "8",
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("between 16 and 4096"), "{said}");
}

#[test]
fn an_entry_renamed_keeps_its_secret_and_its_references_are_named() {
    let at = filled("rename");
    let (ok, said) = run(
        &at,
        &["vault", "rename", "gw.atomos.yaml", "pppoe-isp", "isp"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    // The machine's file still says the old name, on its seventh line.
    assert!(
        said.contains("vault:pppoe-isp on line(s) 7 of ./gw.atomos.yaml"),
        "{said}"
    );
    assert_eq!(revealed(&at, "isp", PHRASE), (true, "hunter2".to_owned()));
    assert!(!revealed(&at, "pppoe-isp", PHRASE).0);
    // A name taken already, and one that is not there: refused before
    // anything is asked.
    let (ok, said) = run(
        &at,
        &["vault", "generate", "gw.atomos.yaml", "other"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    for (from, to, said_it) in [
        ("isp", "other", "already"),
        ("nothing", "isp2", "no entry called"),
        ("isp", "ca_root", "internal CA"),
    ] {
        let (ok, said) = run(&at, &["vault", "rename", "gw.atomos.yaml", from, to], &[]);
        assert!(!ok && said.contains(said_it), "{from} {to}: {said}");
    }
}

#[test]
fn a_new_passphrase_opens_every_entry_and_the_old_one_nothing() {
    const NEW: &str = "another passphrase, as long";
    let at = filled("passphrase");
    let (ok, said) = run(
        &at,
        &["vault", "passphrase", "gw.atomos.yaml"],
        &[PHRASE, NEW, NEW],
    );
    assert!(ok, "{said}");
    assert_eq!(
        revealed(&at, "pppoe-isp", NEW),
        (true, "hunter2".to_owned())
    );
    assert!(
        !revealed(&at, "pppoe-isp", PHRASE).0,
        "the old one opens nothing"
    );
    // Too weak, or not the same twice: nothing changed.
    for (new, again, said_it) in [
        ("short", "short", "too weak"),
        ("aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa", "too weak"),
        (
            "one long passphrase",
            "another long passphrase",
            "not the same",
        ),
    ] {
        let (ok, said) = run(
            &at,
            &["vault", "passphrase", "gw.atomos.yaml"],
            &[NEW, new, again],
        );
        assert!(!ok && said.contains(said_it), "{new}: {said}");
    }
    assert!(revealed(&at, "pppoe-isp", NEW).0);
}

#[test]
fn a_vault_is_checked_entry_by_entry_and_made_only_under_a_strong_passphrase() {
    let at = filled("check");
    let (ok, said) = run(&at, &["vault", "check", "gw.atomos.yaml"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(said.contains("1, each opened"), "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "check", "gw.atomos.yaml"],
        &["not the one either"],
    );
    assert!(!ok, "{said}");
    // Q-223: the vault is committed, and anybody with the repository can try
    // passphrases against it.
    let weak = workspace("weak");
    let (ok, said) = run(
        &weak,
        &["vault", "init", "gw.atomos.yaml"],
        &["abc123", "abc123"],
    );
    assert!(!ok && said.contains("too weak"), "{said}");
}

#[test]
fn a_vault_verb_takes_the_project_in_the_working_directory_where_none_is_named() {
    // The entry alone, in the project's directory.
    let at = filled("found");
    let (ok, said) = run(&at, &["vault", "generate", "token"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "list"], &[]);
    assert!(ok && said.contains("token"), "{said}");
    let (ok, said) = run(&at, &["vault", "rename", "token", "api-token"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(revealed(&at, "api-token", PHRASE).0);
}

#[test]
fn an_entry_no_machine_of_the_project_refers_to_is_said() {
    // Every entry has a reason: one no machine refers to is a secret kept
    // for nothing, said by name -- and a machine's own passphrase, which its
    // build keeps there, is not one of them.
    let at = workspace("unused");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
         name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    role: consumer\n    address: pppoe\n    pppoe:\n      \
         username: ISP-user\n      password: vault:isp\nvault:\n  unlock: passphrase\n",
    )
    .expect("a machine");
    let (ok, said) = run(&at, &["vault", "init"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    for entry in ["isp", "stale"] {
        let (ok, said) = run(
            &at,
            &["--yes", "vault", "set", entry],
            &[PHRASE, "a secret"],
        );
        assert!(ok, "{said}");
    }
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok, "{said}");
    let warned: Vec<&str> = said
        .lines()
        .filter(|line| line.starts_with("warning[vault-entry-unused]"))
        .collect();
    assert_eq!(warned.len(), 1, "{said}");
    assert!(
        warned[0].contains("holds stale that") && !warned[0].contains("isp"),
        "{said}"
    );
}

/// What `script` says, and whether it worked, run by `sh` with the vault an
/// image carries and the place a breaker keeps it aside both under `at`.
fn asked_of(at: &Path, script: &str) -> bool {
    let script = script
        .replace(
            "/usr/lib/atomos/vault",
            &at.join("vault").display().to_string(),
        )
        .replace(
            "/run/atomos-vault.kept",
            &at.join("kept").display().to_string(),
        );
    Command::new("sh")
        .args(["-c", &script])
        .status()
        .expect("sh runs")
        .success()
}

#[test]
#[ignore = "an oracle: needs sh, grep, sed, cut and tr, and the mechanism stage runs it"]
fn the_claims_of_what_a_machine_s_vault_holds_hold_broken_and_mended() {
    use atomos_config::expectations::{Breaker, Check, derive};
    use atomos_config::project;
    use secrecy::SecretBox;

    // A machine of a project whose vault is its own: what it refers to, as
    // its build makes it.
    let source = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
                  - name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n";
    let machine = "networks:\n  - network: wan\n    role: consumer\n    address: pppoe\n    pppoe:\n      \
                   username: ISP-user\n      password: vault:isp\nvault:\n  unlock: passphrase\n";
    let office = project::read("atomos.project.yaml", source).expect("the project");
    let entry = &office.machines[0];
    let read = project::machine("gw.atomos.yaml", machine, entry).expect("read");
    let gw = project::assemble(
        &office,
        "atomos.project.yaml",
        entry,
        read,
        "gw.atomos.yaml",
    )
    .expect("assembled");
    let claims: Vec<_> = derive(&gw)
        .into_iter()
        .filter(|claim| claim.id.starts_with("vault:holds"))
        .collect();
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(ids, ["vault:holds/isp", "vault:holds_only"]);

    let at = workspace("holds");
    let passphrase: SecretBox<str> = SecretBox::new(Box::from(PHRASE));
    let mut vault =
        atomos_vault::Vault::create(&passphrase, atomos_vault::Cost::DEFAULT).expect("a vault");
    vault
        .put("isp", &SecretBox::new(Box::new(b"line".to_vec())))
        .expect("put");
    std::fs::write(at.join("vault"), vault.written().expect("written")).expect("written");

    for claim in &claims {
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{}: {:?}", claim.id, claim.check);
        };
        // As the machine's daemon runs it: the program and its arguments,
        // no shell between unless the claim asks for one.
        let asked = argv
            .iter()
            .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("{}: {:?}", claim.id, claim.breaker);
        };
        assert!(asked_of(&at, &asked), "{} does not hold", claim.id);
        assert!(asked_of(&at, breaks), "{}: the breaker failed", claim.id);
        assert!(!asked_of(&at, &asked), "{} held while broken", claim.id);
        assert!(asked_of(&at, mends), "{}: the mender failed", claim.id);
        assert!(asked_of(&at, &asked), "{} does not hold mended", claim.id);
    }
    // And a vault that holds another machine's secret is not this one's.
    vault
        .put("tsig", &SecretBox::new(Box::new(b"zone".to_vec())))
        .expect("put");
    std::fs::write(at.join("vault"), vault.written().expect("written")).expect("written");
    let Check::CommandSucceeds { argv } = &claims[1].check else {
        panic!("a command");
    };
    let asked = argv
        .iter()
        .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !asked_of(&at, &asked),
        "another machine's entry went unseen"
    );
}

#[test]
fn a_link_s_two_keys_are_made_into_the_project_s_vault_one_for_each_end() {
    // Q-274: each end's private half in the project's vault, under the link's
    // name and the end's, and its public half beside the project, where the
    // other end's build reads it.
    let at = workspace("project-link");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
         name: uplink-ber\n    internet: exposed\n  - name: uplink-ham\n    internet: exposed\n  - name: \
         lan-ber\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: lan-ham\n    range: \
         192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw-berlin\n    instances: one\n  - \
         name: gw-hamburg\n    instances: one\nlinks:\n  - name: ber-ham\n    between: \
         [gw-berlin, gw-hamburg]\n",
    )
    .expect("a project");
    for (machine, lan, uplink, address) in [
        ("gw-berlin", "lan-ber", "uplink-ber", "dhcp"),
        (
            "gw-hamburg",
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    ] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            format!(
                "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
                 consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\nvault:\n  unlock: passphrase\n"
            ),
        )
        .expect("a machine");
    }
    let (ok, said) = run(&at, &["vault", "init"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    // Before the keys are made, each end names its own, and the command.
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("wireguard_ber-ham_gw-berlin")
            && said.contains("atomos vault wireguard")
            && said.contains("ber-ham`"),
        "{said}"
    );
    let (ok, said) = run(&at, &["--yes", "vault", "wireguard", "ber-ham"], &[PHRASE]);
    assert!(ok, "{said}");
    for end in ["gw-berlin", "gw-hamburg"] {
        let public = std::fs::read_to_string(
            at.join(format!("atomos.project.keys/wireguard-ber-ham-{end}.pub")),
        )
        .expect("the public half");
        assert_eq!(public.trim_end().len(), 44, "{end}: {public}");
        assert!(said.contains(public.trim_end()), "{said}");
    }
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(
        ok && listed.contains("wireguard_ber-ham_gw-berlin")
            && listed.contains("wireguard_ber-ham_gw-hamburg"),
        "{listed}"
    );
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok && said.contains("all in the vault"), "{said}");
    // Once: each end's peer trusts its key.
    let (ok, again) = run(&at, &["--yes", "vault", "wireguard", "ber-ham"], &[PHRASE]);
    assert!(!ok && again.contains("has a key already"), "{again}");
}

#[test]
fn a_database_served_by_tls_asks_for_the_internal_ca_s_root_and_says_why() {
    // A machine that joins the office and serves it a database: no clock of
    // its own to serve, so its clients are why the root is wanted (Q-264).
    let at = workspace("database-root");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: office\n    range: 192.168.40.0/24\nmachines:\n  \
         - name: db\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("db.atomos.yaml"),
        "networks:\n  - network: office\n    role: consumer\n    address: 192.168.40.5\n\
         vault:\n  unlock: passphrase\npostgres:\n  databases:\n    - name: notes\n  \
         clients:\n    - name: reporting\n      reachable_from: [office]\n      databases:\n        \
         - database: notes\n          access: read\nacknowledge:\n  - warning: databases-in-memory\n    \
         because: a test whose notes need not last\n",
    )
    .expect("a machine");
    let (ok, said) = run(&at, &["vault", "init"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("\"ca_root\"")
            && said.contains("the database this machine serves its clients is served by TLS")
            && said.contains("atomos vault ca"),
        "{said}"
    );
}

#[test]
fn a_project_s_tunnel_takes_its_server_key_from_the_project_s_vault() {
    // The access is the network's, declared in the project; its end is the
    // network's provider, whose server key `atomos vault wireguard` makes
    // into the project's vault and whose public half it writes beside it.
    let at = workspace("project-tunnel");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: vpn\n    \
         range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - name: sensor-hall\n          \
         address: 10.99.0.2\n          key: AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI=\n\
         machines:\n  - name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: vpn\n    role: provider\n  - network: uplink\n    role: consumer\n    \
         address: dhcp\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
         passphrase\n",
    )
    .expect("a machine");
    let (ok, said) = run(&at, &["vault", "init"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    // Before its key is made, the router names a secret the vault lacks.
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("wireguard_vpn") && said.contains("atomos vault wireguard"),
        "{said}"
    );
    let (ok, said) = run(&at, &["--yes", "vault", "wireguard", "vpn"], &[PHRASE]);
    assert!(ok, "{said}");
    // And the root its clock's NTS is served with (Q-263).
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("\"ca_root\"") && said.contains("served over NTS"),
        "{said}"
    );
    let (ok, said) = run(&at, &["--yes", "vault", "ca", "gw.atomos.yaml"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(at.join("atomos.project.keys/wireguard-vpn.pub").is_file());
    let (ok, said) = run(&at, &["validate", "--expectations"], &[]);
    assert!(ok, "{said}");
    // The tunnel's key and the CA's root.
    assert!(said.contains("2 named, all in the vault"), "{said}");
    assert!(said.contains("vault:holds/wireguard_vpn"), "{said}");
    assert!(
        said.contains("networks.wireguard.peers.address:14") && said.contains("networks.name:9"),
        "{said}"
    );
    assert!(!said.contains("vault-entry-unused"), "{said}");
}

#[test]
fn a_vault_sealed_before_q236_is_converted_by_check_and_only_by_it() {
    // A vault of then (written 2026-10-19, XChaCha20-Poly1305): every other
    // verb says what converts it, and `check` converts it -- every entry as
    // it was, under the passphrase it had.
    let at = workspace("before-q236");
    let phrase = "the passphrase of a vault written with RustCrypto";
    std::fs::write(
        at.join("atomos.project.vault"),
        include_str!("../../atomos-vault/tests/fixtures/before-openssl.vault"),
    )
    .expect("the old vault");
    let (ok, said) = run(&at, &["vault", "set", "token"], &[phrase, "a secret"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("before 2026-10-28") && said.contains("`atomos vault check`"),
        "{said}"
    );
    let (ok, said) = run(&at, &["vault", "check"], &[phrase]);
    assert!(ok, "{said}");
    assert!(said.contains("AES-256-GCM-SIV"), "{said}");
    assert_eq!(
        revealed(&at, "pppoe-isp", phrase),
        (true, "hunter2".to_owned())
    );
    // Once: converted, it is checked as any vault is.
    let (ok, said) = run(&at, &["vault", "check"], &[phrase]);
    assert!(ok && !said.contains("Converted"), "{said}");
}
