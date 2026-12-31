// SPDX-License-Identifier: Apache-2.0

//! The administrator's seed (decision 0452): kept by `atomos admin init`
//! beside the key, its keys named in the entry, and its SSH login key handed
//! to an agent alone, with its constraints -- never to a file.

use std::io::BufRead as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use atomos_cryptography::identity::{Identity, Public};
use atomos_secret::SecretBox;
use atomos_vault::administrator::seed::{Sealed, Seed};
use atomos_vault::administrator::{PrivateKey, PublicKey};

use crate::common::{administrator_key, exited_in, run_as, says_whole};
use crate::{PHRASE, beside, kept, project_with, run};

/// The project's file in `at`.
const PROJECT: &str = "atomos.project.yaml";

/// The seed beside the administrator key in `at`, opened with [`PHRASE`],
/// and its file's permissions.
fn seed_in(at: &Path) -> (Identity, u32) {
    seed_beside(&administrator_key(at))
}

/// The seed beside the administrator key `key`, opened with [`PHRASE`],
/// and its file's permissions.
fn seed_beside(key: &Path) -> (Identity, u32) {
    let file = beside(key, ".seed");
    let text = std::fs::read_to_string(&file).expect("the seed file");
    let mode = std::fs::metadata(&file)
        .expect("its metadata")
        .permissions()
        .mode();
    let seed = Sealed::read(&text)
        .expect("it reads")
        .open(&SecretBox::new(Box::from(PHRASE)))
        .expect("it opens with the key's passphrase");
    (seed.identity().expect("its keys"), mode & 0o777)
}

/// The keys the first entry of the project's file in `at` names.
fn named_in(at: &Path) -> Option<Public> {
    let text = std::fs::read_to_string(at.join(PROJECT)).expect("the project");
    let read = atomos_config::project::read(PROJECT, &text).expect("it reads");
    atomos_config::schema::administrators::seeded(PROJECT, &read.administrators[0])
        .expect("its keys read")
}

/// `ada` listed in `at` by `atomos admin init`, and the machine `gw`'s host
/// key recorded: what `atomos ssh add` restricts the login key to.
fn founded_with_a_host(at: &Path) {
    founded_with(
        at,
        &PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a host key"),
    );
}

/// [`founded_with_a_host`], `gw`'s host key `host`.
fn founded_with(at: &Path, host: &PublicKey) {
    let (ok, said) = run(
        at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run(
        at,
        &[
            "ssh",
            "admit",
            "gw",
            "--key",
            &host.to_string(),
            "--fingerprint",
            &host.fingerprint(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
}

/// Every file beneath `directory`.
fn files_beneath(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).expect("a directory").flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(files_beneath(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// The files beneath `at` that hold the login key of `identity` -- as its
/// bytes, in hexadecimal or in base64.
fn holding_the_login_key(at: &Path, identity: &Identity) -> Vec<PathBuf> {
    let login = identity.login().ed25519_seed().expect("its seed");
    let secret = login.expose_secret().as_slice();
    let secrets = [
        secret.to_vec(),
        atomos_hexadecimal::encode(secret).into_bytes(),
        atomos_cryptography::base64::encode(secret).into_bytes(),
    ];
    files_beneath(at)
        .into_iter()
        .filter(|file| {
            let bytes = std::fs::read(file).expect("a file");
            secrets.iter().any(|secret| {
                bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_slice())
            })
        })
        .collect()
}

/// Verifies: REQ-VAULT-207, REQ-CRYPTO-152, REQ-IDENTITY-142. Technique:
/// scenario. Oracle: specification and invariant -- `atomos admin init`
/// keeps a seed beside the key, for its owner alone, that opens with the
/// key's passphrase to the keys the entry names; `atomos ssh add` refuses
/// without a recorded host key and without an agent, saying which; and no
/// file of the project, the key's directory or the run holds the login key
/// (security: the SSH key never in a file).
#[test]
fn the_seed_lies_beside_the_key_its_keys_in_the_entry_and_no_file_holds_its_login_key() {
    let at = project_with("seeded", "");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (identity, mode) = seed_in(&at);
    assert_eq!(mode, 0o600);
    assert_eq!(named_in(&at), Some(identity.public().expect("public")));

    let unrestricted = exited_in(
        &at,
        &administrator_key(&at),
        &["ssh", "add"],
        &[PHRASE],
        &[("SSH_AUTH_SOCK", None)],
    );
    assert_ne!(unrestricted.0, Some(0));
    // The refusal's whole sentence, its next step a command a person runs:
    // a sentence cut short fails here (clarity-r72, N72-1).
    assert!(
        unrestricted.1.lines().any(|line| line.ends_with(
            "records no machine's SSH host key, and the key is handed to an agent only \
             restricted to the project's machines: `atomos ssh admit <machine> --key <key> \
             --fingerprint <fingerprint>` records a machine's SSH host key first"
        )),
        "{}",
        unrestricted.1
    );

    let host = PrivateKey::generate()
        .and_then(|key| key.public())
        .expect("a host key");
    let (ok, said) = run(
        &at,
        &[
            "ssh",
            "admit",
            "gw",
            "--key",
            &host.to_string(),
            "--fingerprint",
            &host.fingerprint(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    // Rehearsed: said, nothing asked, no agent reached.
    let rehearsed = exited_in(
        &at,
        &administrator_key(&at),
        &["ssh", "add", "--dry-run"],
        &[],
        &[("SSH_AUTH_SOCK", Some(at.join("no.socket").as_path()))],
    );
    assert_eq!(rehearsed.0, Some(0), "{}", rehearsed.1);
    assert!(
        rehearsed
            .1
            .contains("SSH login key would be added to the agent"),
        "{}",
        rehearsed.1
    );
    let agentless = exited_in(
        &at,
        &administrator_key(&at),
        &["ssh", "add"],
        &[PHRASE],
        &[("SSH_AUTH_SOCK", None)],
    );
    assert_ne!(agentless.0, Some(0));
    assert!(
        agentless.1.contains("SSH_AUTH_SOCK names no SSH agent"),
        "{}",
        agentless.1
    );
    assert_eq!(holding_the_login_key(&at, &identity), Vec::<PathBuf>::new());
}

/// Verifies: REQ-IDENTITY-142. Technique: scenario. Oracle: OpenSSH's
/// `ssh-agent`, `ssh-add` and `ssh-keygen` (Debian's, pinned) -- the agent
/// takes the login key with its three constraints and lists it as the
/// entry names it; asked to sign with it outside a login to a recorded
/// host, and with nobody to confirm, it signs nothing.
#[test]
#[ignore = "an oracle: needs the pinned ssh-agent, ssh-add and ssh-keygen, and the mechanism stage runs it"]
fn openssh_s_agent_holds_the_login_key_restricted_and_signs_nothing_unasked() {
    let at = project_with("seeded-openssh", "");
    founded_with_a_host(&at);
    let socket = at.join("agent.socket");
    let mut agent = atomos_testkit::run::Kept::of(
        atomos_testkit_oracles::oracle::pinned_orphanless("ssh-agent"),
        ["-D".as_ref(), "-a".as_ref(), socket.as_os_str()],
    )
    .expect("unshare starts: util-linux is installed");
    // `ssh-agent -D` says its socket once it listens, or ends.
    let mut said = String::new();
    std::io::BufReader::new(agent.said().expect("its output"))
        .read_line(&mut said)
        .expect("ssh-agent says where it listens");
    assert!(said.starts_with("SSH_AUTH_SOCK="), "{said}");
    let (code, said) = exited_in(
        &at,
        &administrator_key(&at),
        &["ssh", "add"],
        &[PHRASE],
        &[("SSH_AUTH_SOCK", Some(socket.as_path()))],
    );
    assert_eq!(code, Some(0), "{said}");

    let login = named_in(&at).expect("the entry's keys").written()[2].clone();
    let listed = atomos_testkit_oracles::oracle::pinned("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &socket)
        .output()
        .expect("unshare runs");
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    assert_eq!(listed, format!("{login} atomos office\n"));

    std::fs::write(at.join("login.pub"), format!("{login}\n")).expect("written");
    std::fs::write(at.join("message"), "a message\n").expect("written");
    let signed = atomos_testkit_oracles::oracle::pinned("ssh-keygen")
        .args(["-Y", "sign", "-n", "file", "-f", "login.pub", "message"])
        .current_dir(&*at)
        .env("SSH_AUTH_SOCK", &socket)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("unshare runs");
    assert!(!signed.status.success());
    assert!(!at.join("message.sig").exists());
    agent.stop();
}

/// Verifies: decision 0452. Technique: scenario. Oracle: specification --
/// a person who asks to be admitted names the keys of their seed, and
/// their key vouches for them: the login key swapped in the file between
/// their `atomos admin init` and the `atomos admin add` that admits them
/// is refused where the file is read, and nothing is admitted; the entry
/// as they wrote it is admitted, its three fingerprints said by both
/// commands, as two people compare them.
#[test]
fn a_login_key_swapped_between_init_and_add_is_refused_and_the_fingerprints_are_said() {
    let at = project_with("seed-swapped", "");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let dora = at.join("dora/id_atomos");
    let (ok, asked) = run_as(
        &at,
        &dora,
        &["admin", "init", "dora", "--mail", "dora@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{asked}");
    let public = seed_beside(&dora).0.public().expect("public");
    let fingerprints = public.fingerprints();
    for fingerprint in &fingerprints {
        assert!(says_whole(&asked, fingerprint), "{fingerprint}: {asked}");
    }

    let project = at.join(PROJECT);
    let written = std::fs::read_to_string(&project).expect("the project");
    let [_, _, login] = public.written();
    let [_, _, other] = Seed::generate()
        .expect("a seed")
        .identity()
        .and_then(|identity| identity.public())
        .expect("its keys")
        .written();
    let swapped = written.replace(&login, &other);
    assert_ne!(swapped, written);
    std::fs::write(&project, &swapped).expect("written by hand");
    let key = std::fs::read_to_string(beside(&dora, ".pub")).expect("dora's public key");
    let fingerprint = PublicKey::read(key.trim()).expect("a key").fingerprint();
    let admitted = || {
        run(
            &at,
            &[
                "admin",
                "add",
                "dora",
                "--right=full",
                "--fingerprint",
                &fingerprint,
            ],
            &[PHRASE],
        )
    };
    let (ok, said) = admitted();
    assert!(
        !ok && said.contains("administrators.proof")
            && said.contains("not the entry's key vouching for the keys beside it"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&project).expect("the project"),
        swapped
    );

    std::fs::write(&project, &written).expect("put back");
    let (ok, said) = admitted();
    assert!(ok, "{said}");
    for fingerprint in &fingerprints {
        assert!(says_whole(&said, fingerprint), "{fingerprint}: {said}");
    }
}

/// Verifies: decision 0452, decision 0082. Technique: boundary. Oracle:
/// specification -- a key made before its seed, under a passphrase of
/// fourteen characters, a new key is not made under: `atomos admin init`
/// makes no seed under it and says to make a key anew; the same key under
/// a passphrase a new key is made under is given its seed. A seed file
/// with no key beside it, one of a key taken away, is never made a key
/// over.
#[test]
fn a_key_of_before_under_a_weak_passphrase_is_given_no_seed_nor_a_stray_seed_a_key() {
    const WEAK: &str = "tulips harbour";
    let at = project_with("seed-weak", "");
    let key = administrator_key(&at);
    let private = PrivateKey::generate().expect("a key");
    kept(&key, &private);
    let written = private
        .written(&SecretBox::new(Box::from(WEAK)))
        .expect("encrypted");
    std::fs::write(&key, written.expose_secret()).expect("written");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[WEAK, WEAK],
    );
    assert!(!ok && said.contains("make a key anew"), "{said}");
    assert!(!beside(&key, ".seed").exists());

    kept(&key, &private);
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (identity, _) = seed_in(&at);
    assert_eq!(named_in(&at), Some(identity.public().expect("public")));

    let stray = project_with("seed-stray", "");
    let seed = beside(&administrator_key(&stray), ".seed");
    std::fs::create_dir_all(seed.parent().expect("a directory")).expect("made");
    std::fs::write(&seed, "a seed of a key taken away\n").expect("written");
    let (ok, said) = run(
        &stray,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("the seed of a key taken away"),
        "{said}"
    );
    assert!(!administrator_key(&stray).exists());
}

/// A host key the pinned `ssh-keygen` made at `at/name`, unencrypted as
/// sshd reads one, and its public half as atomos reads it.
fn host_key_made(at: &Path, name: &str) -> PublicKey {
    let made = atomos_testkit_oracles::oracle::pinned("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
        .arg(at.join(name))
        .stdin(Stdio::null())
        .output()
        .expect("unshare runs");
    assert!(made.status.success(), "{made:?}");
    let line = std::fs::read_to_string(at.join(format!("{name}.pub"))).expect("its public half");
    atomos_vault::ssh::host_key(&line).expect("an Ed25519 key")
}

/// What the pinned `ssh -v` said logging in, by the agent at `socket`
/// alone, to the pinned `sshd` whose host key is `at/host`, known to the
/// client as `alias` -- its person, by the keys `at/authorized_keys`
/// names.
fn login_through_the_agent(at: &Path, (host, alias): (&str, &str), socket: &Path) -> String {
    use atomos_testkit_network::listening::{self, Transport};
    let file = at.join(format!("sshd-{host}.config"));
    let log = at.join(format!("sshd-{host}.log"));
    let sshd = listening::started(
        Transport::Tcp,
        |port| {
            std::fs::write(
                &file,
                format!(
                    "Port {port}\nListenAddress 127.0.0.1\nPidFile {}\nPerSourcePenalties no\n\
                     AuthenticationMethods publickey\nAuthorizedKeysFile {}\nStrictModes no\n\
                     HostKey {}\n",
                    at.join(format!("sshd-{host}.pid")).display(),
                    at.join("authorized_keys").display(),
                    at.join(host).display(),
                ),
            )?;
            atomos_testkit_oracles::oracle::pinned_orphanless("/usr/sbin/sshd")
                .args(["-D", "-e", "-f"])
                .arg(&file)
                .stderr(std::fs::File::create(&log)?)
                .spawn()
        },
        std::process::Child::id,
    );
    let (mut sshd, port) = sshd.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let output = atomos_testkit_oracles::oracle::pinned("ssh")
        .args(["-v", "-F", "none", "-o", "BatchMode=yes"])
        .args([
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentityFile=/dev/null",
        ])
        .arg("-o")
        .arg(format!("IdentityAgent={}", socket.display()))
        .args(["-o", "PreferredAuthentications=publickey"])
        .args([
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=10",
        ])
        .arg("-o")
        .arg(format!("HostKeyAlias={alias}"))
        .arg("-o")
        .arg(format!(
            "UserKnownHostsFile={}",
            at.join("known_hosts").display()
        ))
        .args(["-p", &port.to_string(), "127.0.0.1", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("unshare runs");
    let _ = sshd.kill();
    let _ = sshd.wait();
    let mut said = String::from_utf8_lossy(&output.stderr).into_owned();
    said.push_str(&std::fs::read_to_string(&log).unwrap_or_default());
    said
}

/// `at/askpass`, the program OpenSSH's agent asks its person with, made
/// to answer as `allowing` says: an empty answer allows, an exit other
/// than nought refuses.
fn askpass_answering(at: &Path, allowing: bool) {
    atomos_testkit_programs::executable::write(
        at.join("askpass"),
        format!("#!/bin/sh\nexit {}\n", u8::from(!allowing)),
        0o755,
    );
}

/// What `ssh -v` says once a login is in.
const IN: &str = "Authenticated to 127.0.0.1";

/// What `ssh -v` says where the agent refused to sign.
const REFUSED: &str = "agent refused operation";

/// What `ssh -v` says where the agent offers no key to the host it is
/// bound to: a key restricted to other hosts is not even shown.
const WITHHELD: &str = "agent contains no identities";

/// Verifies: REQ-IDENTITY-142, decision 0452 item 6. Technique: scenario.
/// Oracle: OpenSSH's `ssh-agent`, `ssh` and `sshd` (Debian's, pinned) --
/// the agent `atomos ssh add` handed the login key to signs a login to the
/// recorded host once its person allows it, none to a host outside the
/// list -- to which it does not even show the key -- and none its person
/// declines: the destination and confirm, each at work.
#[test]
#[ignore = "an oracle: needs the pinned ssh-agent, ssh, sshd and ssh-keygen, and the mechanism stage runs it"]
fn openssh_s_agent_signs_a_login_to_a_listed_host_its_person_allows_and_no_other() {
    let at = project_with("seeded-logins", "");
    let listed = host_key_made(&at, "listed");
    let elsewhere = host_key_made(&at, "elsewhere");
    founded_with(&at, &listed);
    std::fs::write(
        at.join("known_hosts"),
        format!("gw {listed}\nelsewhere {elsewhere}\n"),
    )
    .expect("written");
    let login = named_in(&at).expect("the entry's keys").written()[2].clone();
    std::fs::write(at.join("authorized_keys"), format!("{login}\n")).expect("written");

    askpass_answering(&at, true);
    let socket = at.join("agent.socket");
    let mut agent = atomos_testkit_oracles::oracle::pinned_orphanless("ssh-agent")
        .args(["-D", "-a"])
        .arg(&socket)
        .env("SSH_ASKPASS", at.join("askpass"))
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("unshare starts");
    // `ssh-agent -D` says its socket once it listens, or ends.
    let mut said = String::new();
    std::io::BufReader::new(agent.stdout.take().expect("its output"))
        .read_line(&mut said)
        .expect("ssh-agent says where it listens");
    assert!(said.starts_with("SSH_AUTH_SOCK="), "{said}");
    let (code, said) = exited_in(
        &at,
        &administrator_key(&at),
        &["ssh", "add"],
        &[PHRASE],
        &[("SSH_AUTH_SOCK", Some(socket.as_path()))],
    );
    assert_eq!(code, Some(0), "{said}");

    // Allowed: in to the recorded host; never to another.
    let said = login_through_the_agent(&at, ("listed", "gw"), &socket);
    assert!(said.contains(IN), "{said}");
    let said = login_through_the_agent(&at, ("elsewhere", "elsewhere"), &socket);
    assert!(!said.contains(IN) && said.contains(WITHHELD), "{said}");
    // Declined: not even to the recorded host.
    askpass_answering(&at, false);
    let said = login_through_the_agent(&at, ("listed", "gw"), &socket);
    assert!(!said.contains(IN) && said.contains(REFUSED), "{said}");
    let _ = agent.kill();
    let _ = agent.wait();
}

/// Verifies: REQ-IDENTITY-142, decision 0452. Technique: fault injection.
/// Oracle: specification -- `atomos ssh add` hands nothing over where no
/// agent listens at `SSH_AUTH_SOCK`, where the seed file opens under
/// another passphrase or is damaged, where the seed is not the one the
/// entry names, or where there is no seed file, and says which.
#[test]
fn ssh_add_refuses_an_agent_it_cannot_reach_and_a_seed_it_cannot_open_or_the_entry_does_not_name() {
    let at = project_with("seeded-refusals", "");
    founded_with_a_host(&at);
    let key = administrator_key(&at);
    let seed = beside(&key, ".seed");
    let socket = at.join("no-agent.socket");
    let added = |typed: &str| {
        exited_in(
            &at,
            &key,
            &["ssh", "add"],
            &[typed],
            &[("SSH_AUTH_SOCK", Some(socket.as_path()))],
        )
    };
    let (code, said) = added(PHRASE);
    assert!(
        code != Some(0) && said.contains("asking the SSH agent at"),
        "{said}"
    );
    let (code, said) = added("a passphrase of another key");
    assert!(
        code != Some(0) && said.contains("this passphrase does not open the seed file"),
        "{said}"
    );
    std::fs::write(&seed, "atomos administrator seed\n").expect("damaged");
    let (code, said) = added(PHRASE);
    assert!(code != Some(0) && said.contains("reading"), "{said}");
    let another = Seed::generate()
        .expect("a seed")
        .written(
            &SecretBox::new(Box::from(PHRASE)),
            atomos_cryptography::password::Cost::FLOOR,
        )
        .expect("written");
    std::fs::write(&seed, another).expect("another seed");
    let (code, said) = added(PHRASE);
    assert!(
        code != Some(0) && said.contains("names the keys of this seed for nobody"),
        "{said}"
    );
    std::fs::remove_file(&seed).expect("removed");
    let (code, said) = added(PHRASE);
    assert!(
        code != Some(0) && said.contains("there is no seed file at"),
        "{said}"
    );
}
