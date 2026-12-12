// SPDX-License-Identifier: Apache-2.0

//! `atomos admin` from the outside: the key it makes signs a project's Git
//! commits once `--sign-commits` told the repository to, and the commit is
//! verified against the administrators the project lists; a key expires,
//! is said to before it does, and is renewed -- signed by the key before,
//! the vault following it, and every file as it was where the renewal
//! fails or is cut short.

#[expect(
    dead_code,
    reason = "a program's stand-in and another's key: this target runs as one administrator"
)]
mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_vault::administrator::{Administrator, Commit, Day, PrivateKey, PublicKey};
use atomos_vault::project::Vault;
use secrecy::{ExposeSecret as _, SecretBox};

use common::{Workspace, run, run_as};

const PHRASE: &str = "a passphrase for a test";

/// A project of one machine, `gw`, with nothing in it to build.
const PROJECT: &str = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n\
                       machines:\n  - name: gw\n    instances: one\n";

/// Today, as the administrators' days are counted.
fn today() -> Day {
    Day::of(std::time::SystemTime::now())
}

/// A directory of this test's own, with [`PROJECT`] in it -- and its
/// administrators, where `administrators` lists any.
fn project_with(name: &str, administrators: &str) -> Workspace {
    let at = Workspace::new(&format!("admin-{name}"));
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!("{PROJECT}{administrators}"),
    )
    .expect("a project");
    std::fs::write(at.join("gw.atomos.yaml"), "# gw, with nothing to build\n").expect("gw");
    at
}

/// `text`, each line indented by `spaces`.
fn indented(text: &str, spaces: usize) -> String {
    let indent = " ".repeat(spaces);
    text.lines()
        .flat_map(|line| [indent.as_str(), line, "\n"])
        .collect()
}

/// The entry of `name`, whose key is `key`, from `created` to `expires`,
/// admitted by `by` -- their name and key.
fn listed(
    name: &str,
    key: &PrivateKey,
    (created, expires): (Day, Day),
    by: (&str, &PrivateKey),
) -> String {
    let record = Administrator {
        name: name.to_owned(),
        key: key.public().expect("public"),
        created,
        expires,
    };
    let signature = record.admitted_by(by.1).expect("signed").to_string();
    format!(
        "  - name: {name}\n    key: {}\n    created: {created}\n    expires: {expires}\n    \
         admitted:\n      by: {}\n      signature: |\n{}",
        record.key,
        by.0,
        indented(&signature, 8)
    )
}

/// `key`, kept at `file` under [`PHRASE`], its public half beside it.
fn kept(file: &Path, key: &PrivateKey) {
    std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
    let written = key
        .written(&SecretBox::new(Box::from(PHRASE)))
        .expect("encrypted");
    std::fs::write(file, written.expose_secret()).expect("written");
    std::fs::write(
        public_of(file),
        format!("{}\n", key.public().expect("public")),
    )
    .expect("written");
}

/// Where the public half of the key at `file` is.
fn public_of(file: &Path) -> PathBuf {
    beside(file, ".pub")
}

/// `file`, with `suffix` after its name.
fn beside(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// The project's vault in `at`, encrypted to `keys`, holding `isp`.
fn vault_for(at: &Path, keys: &[&PrivateKey]) {
    let public: Vec<PublicKey> = keys
        .iter()
        .map(|key| key.public().expect("public"))
        .collect();
    let mut vault = Vault::create(&public).expect("made");
    vault
        .put("isp", &SecretBox::new(Box::new(b"hunter2".to_vec())))
        .expect("put");
    std::fs::write(
        at.join("atomos.project.vault"),
        vault.written().expect("sealed"),
    )
    .expect("written");
}

/// The key at `file`, opened with [`PHRASE`].
fn opened(file: &Path) -> PrivateKey {
    PrivateKey::read(
        &std::fs::read_to_string(file).expect("the key"),
        &SecretBox::new(Box::from(PHRASE)),
    )
    .expect("it opens")
}

/// Whether `key` opens the project's vault in `at`.
fn opens(at: &Path, key: &PrivateKey) -> bool {
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    Vault::open(&written, key).is_ok()
}

/// What the project in `at` lists, read as atomos reads it: every
/// administrator it admits.
fn admitted_in(at: &Path) -> Vec<Administrator> {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    atomos_config::schema::administrators::admitted("atomos.project.yaml", &read.administrators)
}

/// Every file a renewal changes in `at`, as it is: the project, its vault,
/// and the key with what is kept beside it.
fn files_of(at: &Path) -> Vec<Option<String>> {
    let key = common::administrator_key(at);
    [
        at.join("atomos.project.yaml"),
        at.join("atomos.project.vault"),
        key.clone(),
        public_of(&key),
        beside(&key, ".previous"),
        beside(&key, ".renewing"),
    ]
    .iter()
    .map(|file| std::fs::read_to_string(file).ok())
    .collect()
}

/// A project in `at` whose first administrator is ada, by `atomos admin
/// init`, with `isp` in its vault: answers ada's key's file.
fn founded(at: &Path) -> PathBuf {
    let (ok, said) = run(at, &["admin", "init", "ada"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(at, &["vault", "set", "isp"], &[PHRASE, "hunter2"]);
    assert!(ok, "{said}");
    common::administrator_key(at)
}

/// `git <arguments>` in `at`: whether it succeeded, and what it said.
fn git(at: &Path, arguments: &[&str]) -> (bool, String) {
    let out = Command::new("git")
        .args(arguments)
        .current_dir(at)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("SSH_ASKPASS", at.join("askpass"))
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("git is installed");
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
#[ignore = "an oracle: needs git and ssh-keygen, and the mechanism stage runs it"]
fn git_signs_with_the_administrator_s_key_and_the_project_s_list_verifies_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = Workspace::new("admin-git");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n",
    )
    .expect("a project");
    for arguments in [
        &["init", "-q"][..],
        &["config", "user.name", "Ada"],
        &["config", "user.email", "ada@example.com"],
    ] {
        let (ok, said) = git(&at, arguments);
        assert!(ok, "git {arguments:?}: {said}");
    }
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--sign-commits"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    std::fs::write(at.join("askpass"), format!("#!/bin/sh\necho '{PHRASE}'\n")).expect("written");
    std::fs::set_permissions(at.join("askpass"), std::fs::Permissions::from_mode(0o700))
        .expect("mode");
    let (ok, said) = git(&at, &["config", "--get", "gpg.format"]);
    assert_eq!((ok, said.trim()), (true, "ssh"));

    let (ok, said) = git(&at, &["add", "atomos.project.yaml", "atomos.project.vault"]);
    assert!(ok, "{said}");
    let (ok, said) = git(&at, &["commit", "-q", "-m", "the first administrator"]);
    assert!(ok, "{said}");
    let (ok, object) = git(&at, &["cat-file", "commit", "HEAD"]);
    assert!(ok, "{object}");
    let commit = Commit::read(object.as_bytes()).expect("a commit");

    // The list the project says, read as atomos reads it.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    let listed: Vec<Administrator> = atomos_config::schema::administrators::admitted(
        "atomos.project.yaml",
        &read.administrators,
    );
    let public = std::fs::read_to_string(common::administrator_key(&at).with_extension("pub"))
        .expect("the public key");
    assert_eq!(listed[0].key, PublicKey::read(&public).expect("a key"));
    assert_eq!(
        commit
            .signer(&listed, Day::at(commit.committed()))
            .expect("an administrator's")
            .name,
        "ada"
    );
}

#[test]
fn an_administrator_s_key_past_its_day_is_refused_by_validate_at_its_field() {
    let at = Workspace::new("admin-expired");
    let key = PrivateKey::generate().expect("a key");
    let entry = Administrator {
        name: "ada".to_owned(),
        key: key.public().expect("public"),
        created: "2020-01-01".parse().expect("a day"),
        expires: "2021-01-01".parse().expect("a day"),
    };
    let signature: String = entry
        .admitted_by(&key)
        .expect("signed")
        .to_string()
        .lines()
        .flat_map(|line| ["        ", line, "\n"])
        .collect();
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\nadministrators:\n  - name: ada\n    key: {}\n    \
             created: 2020-01-01\n    expires: 2021-01-01\n    admitted:\n      by: ada\n      \
             signature: |\n{signature}",
            entry.key
        ),
    )
    .expect("a project");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("administrators.expires") && said.contains("2021-01-01 for ada"),
        "{said}"
    );
}

#[test]
fn a_renewed_key_is_signed_by_the_one_before_and_the_vault_follows_it() {
    let at = project_with("renew", "");
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("Nobody"), "{said}");
    // A repository of the test's own, told to sign with ada's key: Git is
    // not asked, its configuration is a file.
    std::fs::create_dir(at.join(".git")).expect("a repository");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--sign-commits"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "set", "isp"], &[PHRASE, "hunter2"]);
    assert!(ok, "{said}");
    let ada = common::administrator_key(&at);
    let anna = at.join("anna/id_atomos");
    let (ok, said) = run_as(&at, &anna, &["admin", "init", "anna"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    // Asking, she renews nothing, and is listed as asking.
    let (ok, said) = run_as(&at, &anna, &["admin", "renew"], &[PHRASE]);
    assert!(!ok && said.contains("is no administrator's"), "{said}");
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("asks to be admitted"), "{said}");
    let fingerprint = opened(&anna).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &["admin", "add", "anna", "--fingerprint", &fingerprint],
        &[PHRASE],
    );
    assert!(ok, "{said}");

    let before = opened(&ada);
    let old_text = std::fs::read_to_string(&ada).expect("the key");
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(
        ok && said.contains("Key renewed") && said.contains("Git signs with it"),
        "{said}"
    );
    let git = std::fs::read_to_string(at.join(".git/config")).expect("the configuration");
    assert_eq!(git.matches("signingKey = ").count(), 1, "{git}");
    let after = opened(&ada);
    assert_ne!(
        after.public().expect("public"),
        before.public().expect("public")
    );
    assert!(
        said.contains(&after.public().expect("public").fingerprint())
            && said.contains(&format!(
                "{}, good to",
                before.public().expect("public").fingerprint()
            )),
        "{said}"
    );

    // The project names the new key, keeps the old one under `renewed`, and
    // reads: anna's admission signed again by ada's new key.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.contains(&format!("    key: {}\n", after.public().expect("public")))
            && project.contains(&format!(
                "    renewed:\n      - key: {}\n",
                before.public().expect("public")
            )),
        "{project}"
    );
    let listed = admitted_in(&at);
    assert_eq!(listed[0].key, after.public().expect("public"));
    assert_eq!(listed[0].created, today());
    assert_eq!(listed[0].expires, today().years_later(1));

    // The vault opens with the new key and anna's, and not with the old.
    assert!(opens(&at, &after) && opens(&at, &opened(&anna)));
    assert!(!opens(&at, &before));
    let (ok, said) = run(&at, &["vault", "show", "isp", "--reveal"], &[PHRASE]);
    assert!(ok && said.contains("hunter2"), "{said}");

    // The key before is kept for the other projects; nothing is left over.
    assert_eq!(
        std::fs::read_to_string(beside(&ada, ".previous")).expect("kept"),
        old_text
    );
    assert!(!beside(&ada, ".renewing").exists());
    assert_eq!(
        std::fs::read_to_string(public_of(&ada)).expect("the public key"),
        format!("{}\n", after.public().expect("public"))
    );

    // Anna renews hers, admitted by ada's new key over her entry as it is.
    let (ok, said) = run_as(&at, &anna, &["admin", "renew"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(opens(&at, &opened(&anna)) && opens(&at, &after));
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(
        ok && said.contains("ada (you)")
            && said.contains("the first, admitted by themselves, renewed once")
            && said.contains("admitted by ada, renewed once")
            && said.contains(&format!("expires {}, in ", today().years_later(1))),
        "{said}"
    );
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok && !said.contains("warning[administrator-key"), "{said}");

    // Ada renews again the same day: the key before her first is gone, and
    // the chain is two long.
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(ok, "{said}");
    assert_eq!(
        opened(&beside(&ada, ".previous")).public().expect("public"),
        after.public().expect("public")
    );
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("renewed 2 times"), "{said}");
}

#[test]
fn a_renewal_that_fails_leaves_every_file_as_it_was() {
    let at = project_with("renew-fails", "");
    let ada = founded(&at);
    let before = files_of(&at);
    // What the vault is written beside before it is renamed into place is
    // a directory: the vault cannot be written, after the project's file
    // was.
    let aside = at.join("atomos.project.vault.new");
    std::fs::create_dir(&aside).expect("in the way");
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(
        !ok && said.contains("nothing was renewed") && said.contains("to write the vault"),
        "{said}"
    );
    assert_eq!(files_of(&at), before);
    assert!(opens(&at, &opened(&ada)));

    std::fs::remove_dir(&aside).expect("out of the way");
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(opens(&at, &opened(&ada)));
}

#[test]
fn a_renewal_cut_short_is_finished_by_the_next_or_begun_anew() {
    let at = project_with("renew-cut", "");
    let ada = founded(&at);
    // Another administrator beside her, whose key the renewal leaves alone.
    let anna = at.join("anna/id_atomos");
    let (ok, said) = run_as(&at, &anna, &["admin", "init", "anna"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let fingerprint = opened(&anna).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &["admin", "add", "anna", "--fingerprint", &fingerprint],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let before = files_of(&at);
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(ok, "{said}");
    let after = files_of(&at);
    let new = opened(&ada);
    let [project, vault, key, public] =
        [0, 1, 2, 3].map(|index| (before[index].clone(), after[index].clone()));

    // The files as a run cut short leaves them: `which` says, of the project,
    // its vault and the key, whether each was written.
    let cut = |which: [bool; 3]| {
        for (file, (was, is), written) in [
            (at.join("atomos.project.yaml"), &project, which[0]),
            (at.join("atomos.project.vault"), &vault, which[1]),
            (ada.clone(), &key, which[2]),
        ] {
            let text = if written { is } else { was };
            std::fs::write(file, text.as_deref().expect("there")).expect("written");
        }
        let public_text = if which[2] { &public.1 } else { &public.0 };
        std::fs::write(public_of(&ada), public_text.as_deref().expect("there")).expect("written");
        std::fs::write(beside(&ada, ".renewing"), key.1.as_deref().expect("there"))
            .expect("written");
    };
    for which in [
        [true, false, false],
        [true, true, false],
        [true, true, true],
    ] {
        cut(which);
        let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
        assert!(
            ok && said.contains("Renewal finished, which a run cut short began"),
            "{which:?}: {said}"
        );
        assert_eq!(
            opened(&ada).public().expect("public"),
            new.public().expect("public"),
            "{which:?}"
        );
        assert!(opens(&at, &new) && opens(&at, &opened(&anna)), "{which:?}");
        assert!(!beside(&ada, ".renewing").exists(), "{which:?}");
        assert_eq!(
            std::fs::read_to_string(beside(&ada, ".previous")).ok(),
            key.0.clone(),
            "{which:?}"
        );
    }

    // Cut short before the project named the new key: begun anew, with
    // another.
    cut([false, false, false]);
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
    let again = opened(&ada).public().expect("public");
    assert!(again != new.public().expect("public") && opens(&at, &opened(&ada)));
    assert!(!beside(&ada, ".renewing").exists());
}

#[test]
fn a_key_near_its_day_is_said_and_one_past_its_renewal_refused() {
    let ada = PrivateKey::generate().expect("a key");
    let bert = PrivateKey::generate().expect("a key");
    let expired = today().days_later(-5);
    let lapsed = today().days_later(-31);
    let soon = today().days_later(10);
    let entries = |ada_expires: Day| {
        format!(
            "administrators:\n{}{}",
            listed(
                "ada",
                &ada,
                (ada_expires.days_later(-365), ada_expires),
                ("ada", &ada)
            ),
            listed("bert", &bert, (soon.days_later(-365), soon), ("ada", &ada))
        )
    };

    // Within the month after ada's key expired: said, hers to her more
    // strongly, and bert's coming day too; her key admits nobody.
    let at = project_with("expiry", &entries(expired));
    kept(&common::administrator_key(&at), &ada);
    vault_for(&at, &[&ada, &bert]);
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains(&format!(
            "warning[own-administrator-key-expiring]: YOUR administrator key, ada's here, expired \
             on {expired}"
        )) && said.contains(&format!(
            "warning[administrator-key-expiring]: bert's key expires on {soon} -- in 10 days"
        )),
        "{said}"
    );
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "carl",
            "--key",
            &PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public")
                .to_string(),
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("signs nothing new"), "{said}");
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(
        ok && said.contains(&format!(
            "expired {expired}; renews itself until the day before {}",
            expired.days_later(30)
        )) && said.contains(&format!("expires {soon}, in 10 days")),
        "{said}"
    );
    // Renewed, it is said no more.
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        ok && !said.contains("own-administrator-key-expiring")
            && said.contains("warning[administrator-key-expiring]: bert's"),
        "{said}"
    );
    assert!(opens(&at, &opened(&common::administrator_key(&at))));

    // Past that month, refused by every command that reads the project, and
    // renewing too.
    let at = project_with("lapsed", &entries(lapsed));
    kept(&common::administrator_key(&at), &ada);
    vault_for(&at, &[&ada, &bert]);
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("administrators.expires")
            && said.contains(&format!("{lapsed} for ada, your own key"))
            && said.contains("atomos admin remove ada"),
        "{said}"
    );
    let before = files_of(&at);
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(
        !ok && said.contains(&format!(
            "renewed itself until the day before {}",
            lapsed.days_later(30)
        )),
        "{said}"
    );
    assert_eq!(files_of(&at), before);
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("renews itself no more"), "{said}");
}

#[test]
fn a_renewal_is_carried_to_another_project_signed_by_the_key_before() {
    let first = project_with("carry-first", "");
    let ada = founded(&first);
    let second = project_with("carry-second", "");
    let (ok, said) = run_as(&second, &ada, &["admin", "init", "ada"], &[PHRASE]);
    assert!(ok, "{said}");
    let third = project_with("carry-third", "");
    let (ok, said) = run_as(&third, &ada, &["admin", "init", "ada"], &[PHRASE]);
    assert!(ok, "{said}");
    let old = opened(&ada);
    let (ok, said) = run(&first, &["admin", "renew"], &[PHRASE]);
    assert!(
        ok && said.contains("atomos admin renew` in each other project"),
        "{said}"
    );
    let new = opened(&ada);

    // The second still lists the old key, which opens its vault, and the new
    // one does not -- until the renewal is carried there.
    assert!(opens(&second, &old) && !opens(&second, &new));
    let (ok, said) = run_as(&second, &ada, &["admin", "renew"], &[PHRASE]);
    assert!(
        ok && said.contains("Key renewed here, as it was in another project"),
        "{said}"
    );
    assert_eq!(admitted_in(&second)[0].key, new.public().expect("public"));
    assert_eq!(
        opened(&ada).public().expect("public"),
        new.public().expect("public")
    );
    assert!(opens(&second, &new) && !opens(&second, &old));
    // Every project renewed, the key before is forgotten -- not while a
    // project still lists it.
    let (ok, said) = run_as(
        &third,
        &ada,
        &["admin", "renew", "--forget-previous"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("`atomos admin renew` there first"),
        "{said}"
    );
    assert!(beside(&ada, ".previous").exists());
    let (ok, said) = run_as(
        &second,
        &ada,
        &["admin", "renew", "--forget-previous"],
        &[PHRASE],
    );
    assert!(ok && said.contains("Key before forgotten"), "{said}");
    assert!(!beside(&ada, ".previous").exists());
    // Run again, it renews the key the second project lists now: a new one.
    let (ok, said) = run_as(&second, &ada, &["admin", "renew"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
}

#[test]
fn a_renewal_changed_after_it_was_signed_is_refused_where_the_project_is_read() {
    let at = project_with("renew-forged", "");
    founded(&at);
    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(ok, "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    // The new key's year stretched to ten.
    let expires = today().years_later(1);
    let stretched = project.replacen(
        &format!("    expires: {expires}\n"),
        &format!("    expires: {}\n", today().years_later(10)),
        1,
    );
    assert_ne!(stretched, project);
    std::fs::write(at.join("atomos.project.yaml"), stretched).expect("written");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("administrators.expires") && said.contains("a year at most"),
        "{said}"
    );
    // Eve's key put in as ada's next, with a renewal eve signed herself.
    let eve = PrivateKey::generate().expect("a key");
    let ada = admitted_in_text(&project);
    let forged_entry = Administrator {
        key: eve.public().expect("public"),
        ..ada.clone()
    };
    let forged = project.replace(
        &ada.key.to_string(),
        &eve.public().expect("public").to_string(),
    );
    let renewal_by_eve = forged_entry.renewed_with(&eve).expect("signed").to_string();
    let start = forged.find("    renewed:").expect("renewed");
    let signature_at = forged[start..].find("signature: |\n").expect("a signature")
        + start
        + "signature: |\n".len();
    let forged = format!(
        "{}{}",
        &forged[..signature_at],
        indented(&renewal_by_eve, 10)
    );
    std::fs::write(at.join("atomos.project.yaml"), forged).expect("written");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("administrators.renewed.signature"),
        "{said}"
    );
}

/// The first administrator the project's text `project` admits.
fn admitted_in_text(project: &str) -> Administrator {
    let read = atomos_config::project::read("atomos.project.yaml", project).expect("it reads");
    atomos_config::schema::administrators::admitted("atomos.project.yaml", &read.administrators)
        .remove(0)
}

#[test]
#[ignore = "an oracle: needs git and ssh-keygen, and the mechanism stage runs it"]
fn git_signs_with_the_renewed_key_and_ssh_keygen_verifies_the_renewal() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = project_with("renew-git", "");
    for arguments in [
        &["init", "-q"][..],
        &["config", "user.name", "Ada"],
        &["config", "user.email", "ada@example.com"],
    ] {
        let (ok, said) = git(&at, arguments);
        assert!(ok, "git {arguments:?}: {said}");
    }
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--sign-commits"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    std::fs::write(at.join("askpass"), format!("#!/bin/sh\necho '{PHRASE}'\n")).expect("written");
    std::fs::set_permissions(at.join("askpass"), std::fs::Permissions::from_mode(0o700))
        .expect("mode");
    let commit = |message: &str| {
        let (ok, said) = git(&at, &["add", "atomos.project.yaml", "atomos.project.vault"]);
        assert!(ok, "{said}");
        let (ok, said) = git(&at, &["commit", "-q", "-m", message]);
        assert!(ok, "{said}");
        let (ok, object) = git(&at, &["cat-file", "commit", "HEAD"]);
        assert!(ok, "{object}");
        Commit::read(object.as_bytes()).expect("a commit")
    };
    let first = commit("the first administrator");
    let before = admitted_in(&at);

    let (ok, said) = run(&at, &["admin", "renew"], &[PHRASE]);
    assert!(ok && said.contains("Git signs with it"), "{said}");
    let second = commit("ada's key renewed");
    let after = admitted_in(&at);
    assert_ne!(before[0].key, after[0].key);

    // Each commit signed by the key the list of its day names, and the first
    // no administrator's of the list after: what it signed before stays
    // valid where it is judged by its own list.
    assert_eq!(second.signer(&after, today()).expect("ada's").name, "ada");
    assert_eq!(
        first
            .signer(&before, Day::at(first.committed()))
            .expect("ada's")
            .name,
        "ada"
    );
    assert!(first.signer(&after, today()).is_err());

    // The renewal in the file, verified by ssh-keygen for its own namespace
    // and for no other.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let start = project.find("    renewed:").expect("renewed");
    let mut armoured = String::new();
    for line in project[start..]
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("-----BEGIN"))
    {
        armoured.push_str(line);
        armoured.push('\n');
        if line.starts_with("-----END") {
            break;
        }
    }
    std::fs::write(at.join("renewal.sig"), armoured).expect("written");
    std::fs::write(at.join("statement"), after[0].statement()).expect("written");
    let check = |namespace: &str| {
        let out = Command::new("ssh-keygen")
            .args([
                "-Y",
                "check-novalidate",
                "-n",
                namespace,
                "-s",
                "renewal.sig",
            ])
            .current_dir(&*at)
            .stdin(std::fs::File::open(at.join("statement")).expect("the statement"))
            .output()
            .expect("ssh-keygen is installed");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (ok, said) = check("atomos-administrator-renewal");
    assert!(ok, "{said}");
    let (ok, said) = check("atomos-administrator");
    assert!(!ok, "an admission's namespace: {said}");
}
