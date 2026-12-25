// SPDX-License-Identifier: Apache-2.0

//! `atomos init`: a project (Q-223, round 15) -- its file, named after the
//! directory, with one site and one machine, and that machine's file, every
//! block commented out; its first administrator, the person running it,
//! with their key (decision 0057); the project's one recovery key (Q-384),
//! printed once -- or written to the file named -- and kept nowhere else; the
//! project's vault beside it, encrypted to both; the keys directory, with the
//! machine's Secure Boot db key and certificate in it (Q-405) and its PCR
//! policy key (decision 0065), and the line `.gitignore` needs so that the
//! keys are not.
//! A single machine is a project of one: a second joins without anything of
//! the first rewritten.
//!
//! The vault is committed, not ignored: it is sealed, and whoever builds the
//! project needs it. The keys directory holds private halves in the clear.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::edit::{self, Replacement};
use atomos_output::{Output, Summary};

/// Make a project in `directory`.
///
/// # Errors
///
/// A directory that holds a configuration already, a name that cannot be
/// made of it or of the administrator, a passphrase too weak, or a file that
/// cannot be written.
pub(crate) fn init(
    directory: Option<&Path>,
    (administrator, mail, recovery_key_file): (Option<&str>, Option<&str>, Option<&Path>),
    (proprietary, people): (Option<bool>, Option<u32>),
    yes: bool,
    output: &Output,
) -> Result<(), Error> {
    let directory = directory.unwrap_or(Path::new("."));
    let asking = &crate::vault::Asking::new(yes);
    let absolute = std::path::absolute(directory)
        .with_context(|| format!("finding {}", directory.display()))?;
    // A configuration, or a project's vault without one: init makes the
    // first of each and takes back out only what it made, so it never starts
    // where a vault is. A keys directory made beforehand is kept and used.
    let project = directory.join(atomos_config::project::FILE);
    let vault = file_name(&crate::vault::beside(&project));
    let held = held(
        std::fs::read_dir(directory)
            .with_context(|| format!("reading {}", directory.display()))?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok()),
        &vault,
    );
    if !held.is_empty() {
        anyhow::bail!(
            "{} holds a configuration already -- {} -- and init makes the first one",
            directory.display(),
            held.join(", ")
        );
    }
    let name = named(&absolute)?;
    let administrator = administrator_named(administrator, std::env::var("USER").ok())?;
    let mail = crate::admin::mail_of(mail)?;
    crate::admin::recovery::free(recovery_key_file)?;
    let machine = directory.join(format!("{name}.atomos.yaml"));
    // The project's consent, asked before anything is written: no answer, no
    // project (Q-521).
    let proprietary = consented(proprietary, yes, output)?;
    // Both, or neither -- each only where nothing is there (decision 0101).
    let made = |path: &Path, text: String| Replacement {
        path: path.to_owned(),
        before: None,
        after: Some(text),
        mode: 0o644,
    };
    edit::replaced(&[
        made(&project, project_file(&name, proprietary, people)),
        made(&machine, machine_file(&name)),
    ])
    .with_context(|| format!("writing {} and {}", project.display(), machine.display()))?;
    // The first administrator, and the vault encrypted to their key; then
    // the project's recovery key (Q-384), which they vouch for and the vault
    // is encrypted to as well -- under the vault's lock, held throughout.
    // The files taken back out where either cannot be made, the vault by its
    // guard, so that init can be run again.
    let founded = crate::vault::Guard::taken(&project).and_then(|mut guard| {
        match founding(
            &mut guard,
            (&administrator, mail, recovery_key_file),
            asking,
            output,
        ) {
            Ok(()) => Ok(()),
            Err(error) => Err(taken_back(guard, error)),
        }
    });
    if let Err(error) = founded {
        let _ = std::fs::remove_file(&project);
        let _ = std::fs::remove_file(&machine);
        return Err(error);
    }
    let keys = crate::material::beside(&project);
    keys_directory(&keys)?;
    let secure_boot = secure_boot_keys(&keys.join(&name), &name)?;
    let policy = policy_key(&keys.join(&name))?;
    let ignored = ignored(directory, &[format!("/{}/", file_name(&keys))])?;

    let mut summary = Summary::new("Project made");
    summary.row(["Project", &project.display().to_string()]);
    summary.row(["Machine", &machine.display().to_string()]);
    summary.row([
        "Vault",
        &crate::vault::beside(&project).display().to_string(),
    ]);
    summary.row(["Keys", &keys.display().to_string()]);
    summary.row(["Secure Boot", &secure_boot]);
    summary.row(["PCR policy", &policy]);
    summary.row([
        ".gitignore",
        &if ignored.is_empty() {
            "said it already".to_owned()
        } else {
            ignored.join(", ")
        },
    ]);
    summary.section("Next");
    if people.is_none() {
        summary.row([
            "people",
            "how many work from the site: write it in the project's file",
        ]);
    }
    summary.row(["atomos validate", "what it describes"]);
    summary.row([
        "atomos vault set <entry>".to_owned(),
        "a secret a block names as vault:<entry>".to_owned(),
    ]);
    output.summary(&summary);
    Ok(())
}

/// The project beside `guard` founded under it: its first administrator,
/// `administrator` with their `mail`, the vault made encrypted to their key,
/// and the project's recovery key, written to `recovery_key_file` where one
/// is named.
///
/// # Errors
///
/// As `atomos admin init` and `atomos admin recovery-key`.
fn founding(
    guard: &mut crate::vault::Guard,
    (administrator, mail, recovery_key_file): (&str, &str, Option<&Path>),
    asking: &crate::vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    let project = guard.project().to_owned();
    crate::admin::init(
        &project,
        (administrator, Some(mail)),
        false,
        Some(&mut *guard),
        asking,
        output,
    )?;
    let own = crate::vault::administrator_key(asking)?;
    crate::admin::recovery::made_with(guard, &own, recovery_key_file, output)
}

/// `error`, a founding's, with the vault it made taken back by `guard`, or
/// said kept where it changed meanwhile.
fn taken_back(guard: crate::vault::Guard, error: Error) -> Error {
    let path = guard.path().to_owned();
    match guard.taken_back() {
        Ok(()) => error,
        Err(kept) => error.context(format!(
            "and {} was kept -- {}: take it away by hand before init runs again",
            path.display(),
            atomos_error::said(kept.as_ref())
        )),
    }
}

/// What `atomos init` says of the project's one consent for everything
/// proprietary before it asks it (the owner, 2026-12-18; Q-521): what each
/// answer takes and costs.
const CONSENT: &str = "\
The project states one consent for everything proprietary its images may take:
  - processor microcode -- its vendor's security fixes, nearly every one a
    published flaw of the processor;
  - non-free firmware -- without which most wireless cards, current graphics
    cards' acceleration and Intel's audio processors do not start;
  - codecs under patent pools -- H.264, HEVC, VC-1, AAC -- whose licences for
    commercial use are the project's to hold.
true takes them where a machine's hardware needs them, and is recommended.
false keeps them out: no microcode security fixes, most Wi-Fi and GPU
acceleration missing, no video decoded through VA-API, and no
package of Debian's non-free components or of the codecs' sources atomos
names (FFmpeg, x264, x265 and Chromium among them) in any image. It cannot
keep out what Debian builds into Mesa: a graphics card's Vulkan drivers
still decode H.264 and H.265. false is a weakening the project then
acknowledges (docs/warnings/proprietary-left-out.md). NVIDIA's own driver
is none of it either way: atomos drives NVIDIA cards with nouveau alone.
Does the project take what is proprietary?";

/// The project's consent: as `given` with `--proprietary`, or asked --
/// never under `--yes`, where nobody is, and where nothing answers for the
/// person.
fn consented(given: Option<bool>, yes: bool, output: &Output) -> Result<bool, Error> {
    if let Some(given) = given {
        return Ok(given);
    }
    anyhow::ensure!(
        !yes,
        "--yes says nobody is there to ask, and whether the project takes what is proprietary \
         -- microcode, non-free firmware, codecs under patent pools -- is a consent nobody gives \
         for anybody: say --proprietary true or --proprietary false"
    );
    let answered = output
        .suspended(|| {
            atomos_tui::answer(
                "whether the project takes what is proprietary",
                CONSENT,
                &["true", "false"],
            )
        })
        .context("asking whether the project takes what is proprietary")?;
    Ok(answered == "true")
}

/// The project's name, and its machine's, from the directory's: its letters,
/// digits and hyphens, in lower case -- a name by the rules', which a host
/// name takes.
fn named(directory: &Path) -> Result<String, Error> {
    let name: String = directory
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || *character == '-')
        .map(|character| character.to_ascii_lowercase())
        .take(63)
        .collect();
    let name = name.trim_end_matches('-').to_owned();
    if !atomos_config::schema::units::is_name(&name, atomos_config::schema::units::NAME) {
        anyhow::bail!(
            "{} gives no name a project can have -- letters, digits and hyphens, a letter \
             first: run init in a directory named for the project",
            directory.display()
        );
    }
    Ok(name)
}

/// The first administrator's name: `given`, or the login's, `login`, in
/// lower case and of a name's characters -- a name by the rules'.
fn administrator_named(given: Option<&str>, login: Option<String>) -> Result<String, Error> {
    let name = match given {
        Some(given) => given.to_owned(),
        None => login
            .unwrap_or_default()
            .chars()
            .filter(|character| character.is_ascii_alphanumeric() || *character == '-')
            .map(|character| character.to_ascii_lowercase())
            .collect(),
    };
    anyhow::ensure!(
        atomos_config::schema::units::is_name(&name, atomos_config::schema::units::NAME),
        "{name:?} is no name an administrator can have -- letters, digits and hyphens, a letter \
         first: say yours with --administrator"
    );
    Ok(name)
}

/// The keys directory, made for the operator alone.
fn keys_directory(keys: &Path) -> Result<(), Error> {
    use std::os::unix::fs::DirBuilderExt as _;

    if keys.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(keys)
        .with_context(|| format!("making {}", keys.display()))
}

/// The machine's Secure Boot db key and its certificate in `keys`, its own
/// keys directory, made for the project `project` (Q-405): every build signs
/// with them, and none is built without them. The key the builder's alone,
/// beside its certificate, each written whole or not at all; a pair there
/// already is kept. What was done, as the summary says it.
///
/// # Errors
///
/// A directory or a file that cannot be made or written, or a key OpenSSL
/// could not make.
fn secure_boot_keys(keys: &Path, project: &str) -> Result<String, Error> {
    keys_directory(keys)?;
    Ok(if crate::material::secure_boot_made(keys, project)? {
        format!("db key and certificate made in {}", keys.display())
    } else {
        format!("kept in {}", keys.display())
    })
}

/// The machine's PCR policy key in `keys`, its own keys directory (decision
/// 0065): the key its images sign the PCR policy with, which the machine
/// seals its secrets to -- never the db key, which the project's machines
/// share. One there already is kept. What was done, as the summary says it.
///
/// # Errors
///
/// A directory that cannot be trusted, or a key that cannot be made or
/// kept.
fn policy_key(keys: &Path) -> Result<String, Error> {
    Ok(if crate::material::pcr_policy_key_made(keys)? {
        format!(
            "{} made in {}",
            crate::material::PCR_POLICY_KEY,
            keys.display()
        )
    } else {
        format!("kept in {}", keys.display())
    })
}

/// What among `names`, a directory's, is a configuration or a project's
/// vault, `vault` -- in order, the same whatever order the names came in
/// (CONTRIBUTING.md §5d rule 41).
fn held(names: impl IntoIterator<Item = String>, vault: &str) -> Vec<String> {
    let mut held: Vec<String> = names
        .into_iter()
        .filter(|name| {
            name.ends_with(".atomos.yaml") || name == atomos_config::project::FILE || name == vault
        })
        .collect();
    held.sort_unstable();
    held
}

/// A path's last part, as text.
fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned())
}

/// `lines` in the `.gitignore` of `directory`, each once: those it did not
/// say yet added at its end, and said.
fn ignored(directory: &Path, lines: &[String]) -> Result<Vec<String>, Error> {
    let file: PathBuf = directory.join(".gitignore");
    let before = match std::fs::read_to_string(&file) {
        Ok(said) => Some(said),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", file.display()));
        }
    };
    let mut said = before.clone().unwrap_or_default();
    let added: Vec<String> = lines
        .iter()
        .filter(|line| !said.lines().any(|there| there.trim() == line.as_str()))
        .cloned()
        .collect();
    if added.is_empty() {
        return Ok(added);
    }
    if !said.is_empty() && !said.ends_with('\n') {
        said.push('\n');
    }
    said.push_str("# The private halves of the keys atomos makes.\n");
    for line in &added {
        said.push_str(line);
        said.push('\n');
    }
    edit::replaced(&[Replacement {
        path: file.clone(),
        before,
        after: Some(said),
        mode: 0o644,
    }])
    .with_context(|| format!("writing {}", file.display()))?;
    Ok(added)
}

/// The project file `atomos init` writes for `name`: one site, of the
/// `people` it was told work from it -- a fact, written only where it was
/// given, which `atomos validate` asks for otherwise (decision 0084) -- one
/// machine, the project's consent for everything proprietary as it was
/// answered (Q-521), and the project's other choices that apply, as atomos
/// recommends them (decision 0100) -- until the assistant asks them (M3.61).
fn project_file(name: &str, proprietary: bool, people: Option<u32>) -> String {
    let people = people.map_or_else(
        || "\x20   # people: how many work from the site -- a fact only you know\n".to_owned(),
        |count| format!("\x20   people: {count}\n"),
    );
    format!(
        "# {name} -- made by `atomos init`: what the project's machines share. The\n\
         # rules every block follows are in docs/schema/rules.md, the project in\n\
         # docs/planning/projects.md.\n\
         \n\
         name: {name}\n\
         \n\
         # The one name the machines answer to, inside and out.\n\
         # domain: example.com\n\
         \n\
         # Where the machines are, each its clock: the zone they stand in, and\n\
         # how many people work from it.\n\
         sites:\n\
         \x20 - name: {name}\n\
         \x20   timezone: UTC\n\
         {people}\
         \n\
         # Whether the images take what is proprietary: processor microcode, the\n\
         # firmware most wireless, graphics and audio hardware needs, and codecs\n\
         # under patent pools (H.264, HEVC, AAC). false keeps them out, but for\n\
         # the decoders Mesa carries: a weakening, proprietary-left-out.\n\
         proprietary: {proprietary}\n\
         \n\
         # How long each class of data is kept (decision 0160): the journal,\n\
         # incidents and the audit are security evidence. Yours to set: a works\n\
         # council may agree another period. The sources are in the manual.\n\
         retention:\n\
         \x20 security_evidence: 90d  # the journal, incidents, the audit: attacks surface late (BSI)\n\
         \n\
         # Whom a desktop's applications have the machine's position looked up\n\
         # with, as a person grants it: beacondb, free and keyless; google, with\n\
         # the project's key; none asks nobody. A project with a desktop chooses.\n\
         # location:\n\
         #   lookup: beacondb\n\
         \n\
         # Every network, once: a machine says only that it is on one.\n\
         # networks:\n\
         #   - name: uplink\n\
         #     internet: exposed\n\
         #   - name: office\n\
         #     range: 192.168.10.0/24\n\
         #     vlan: 10\n\
         \n\
         # Every machine: one of its own, or `instances: many` for a class of\n\
         # devices alike. Its file is <name>.atomos.yaml beside this one.\n\
         machines:\n\
         \x20 - name: {name}\n\
         \x20   instances: one\n\
         \n\
         # The secrets the blocks name as vault:<entry> are in atomos.project.vault\n\
         # beside this file -- `atomos vault set <entry>` puts one in.\n"
    )
}

/// The machine's file `atomos init` writes: its choices as atomos
/// recommends them (decision 0100) -- until the assistant asks them (M3.61)
/// -- and every other block commented out, as the schema's page writes it.
fn machine_file(name: &str) -> String {
    format!(
        "# {name} -- one machine of the project. Its choices are written as atomos\n\
         # recommends them, and every other block is commented out: take the `#` off\n\
         # one to say what this machine is. `atomos validate` checks what is written;\n\
         # the blocks are in docs/schema/README.md.\n\
         \n\
         # How the image reaches its machine: installed on its own disks, or vm for a\n\
         # virtual machine, whose disk the installer writes as one raw image.\n\
         target: installation\n\
         \n\
         # The console's keyboard, and the language of messages and formats.\n\
         keyboard: us\n\
         locale: C.UTF-8\n\
         \n\
         # Whether a lid, a sleep key or idle time may suspend it; never for one\n\
         # that must stay up.\n\
         sleep: allowed\n\
         \n\
         # The project's networks this machine is on, and what it is on each.\n\
         # networks:\n\
         #   - network: uplink\n\
         #   - network: office\n\
         #     role: provider\n\
         \n\
         # dns:\n\
         #   upstream: [9.9.9.9, 149.112.112.112]\n\
         \n\
         # users:\n\
         #   - name: ada\n\
         #     service: false\n\
         #     shell: /bin/bash\n\
         \n\
         # ssh:\n\
         #   reachable_from: [office]\n\
         #   users:\n\
         #     - user: ada\n\
         #       keys:\n\
         #         - ssh-ed25519 AAAA... ada@laptop\n\
         \n\
         # packages:\n\
         #   - htop\n\
         \n\
         # How the machine opens the project's secrets it is given, at boot: by\n\
         # its TPM where nothing says otherwise.\n\
         # vault:\n\
         #   unlock: passphrase\n"
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::{Just, Strategy as _, prop_assert_eq, proptest};

    use super::{
        administrator_named, held, ignored, keys_directory, machine_file, named, policy_key,
        project_file, secure_boot_keys, taken_back,
    };
    use crate::vault::{Guard, beside};

    /// Verifies: REQ-VAULT-287. Technique: decision table. Oracle:
    /// specification. A founding that cannot finish takes back what its
    /// guard made, and says the error alone; a vault changed meanwhile is
    /// kept, and said beside the error.
    #[test]
    fn a_founding_cut_short_takes_back_its_vault_or_says_it_kept_another_s() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let project = at.path().join(atomos_config::project::FILE);
        let guard = Guard::taken(&project).expect("taken");
        let said = format!("{:#}", taken_back(guard, anyhow::anyhow!("cannot finish")));
        assert_eq!(said, "cannot finish");
        assert!(
            std::fs::read_dir(at.path())
                .expect("readable")
                .next()
                .is_none(),
            "nothing left"
        );

        let guard = Guard::taken(&project).expect("taken");
        std::fs::write(beside(&project), "another's\n").expect("made meanwhile");
        let said = atomos_error::said(taken_back(guard, anyhow::anyhow!("cannot finish")).as_ref());
        assert!(
            said.contains(&format!("and {} was kept", beside(&project).display()))
                && said.contains("cannot finish"),
            "{said}"
        );
        assert_eq!(
            std::fs::read_to_string(beside(&project)).expect("kept"),
            "another's\n"
        );
    }

    proptest! {
        #[test]
        fn what_a_directory_holds_already_is_named_the_same_in_every_order_listed(
            (names, listed) in proptest::collection::btree_set(
                "[a-z]{1,4}(\\.atomos\\.yaml|\\.yaml)?|atomos\\.project\\.(yaml|vault|keys)",
                0..10,
            )
            .prop_flat_map(|names| {
                let names: Vec<String> = names.into_iter().collect();
                (Just(names.clone()), Just(names).prop_shuffle())
            })
        ) {
            let named = held(listed, "atomos.project.vault");
            // In the order of their names: each configuration and the
            // vault, nothing else.
            let expected: Vec<String> = names
                .into_iter()
                .filter(|name| {
                    name.ends_with(".atomos.yaml")
                        || name == "atomos.project.yaml"
                        || name == "atomos.project.vault"
                })
                .collect();
            prop_assert_eq!(named, expected);
        }
    }

    #[test]
    fn a_gitignore_that_cannot_be_read_or_keys_that_cannot_be_made_say_where() {
        use std::os::unix::fs::PermissionsExt as _;

        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-unmade-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        std::fs::create_dir_all(root.join(".gitignore")).unwrap();
        // A directory where the file goes is no file to read, nor to add to.
        let error = ignored(root, &["keys/".to_owned()]).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("reading {}", root.join(".gitignore").display())
        );
        // Keys under a directory that is not there are not made.
        let keys = root.join("missing").join("keys");
        let error = keys_directory(&keys).unwrap_err();
        assert_eq!(error.to_string(), format!("making {}", keys.display()));
        // Where they are already, nothing is made.
        keys_directory(root).unwrap();
        // A db key where its directory cannot be made is not made either.
        let said = secure_boot_keys(&keys, "office").unwrap_err().to_string();
        assert_eq!(said, format!("making {}", keys.display()));
        // A pair there already is kept.
        let held = root.join("held");
        for half in ["secure-boot-db.key", "secure-boot-db.crt"] {
            std::fs::create_dir_all(held.join(half)).unwrap();
        }
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            secure_boot_keys(&held, "office").unwrap(),
            format!("kept in {}", held.display()),
            "a pair there already is kept, whatever it is"
        );
        // Half of one is neither kept nor made whole: no build signs with
        // it, and the half there may be the one a machine trusts.
        std::fs::remove_dir(held.join("secure-boot-db.crt")).unwrap();
        let said = secure_boot_keys(&held, "office").unwrap_err().to_string();
        assert_eq!(
            said,
            format!(
                "{} is there and {} is not: half of a Secure Boot db key pair, which no build \
                 signs with. Put the other half back, or remove this one and a new pair is made",
                held.join("secure-boot-db.key").display(),
                held.join("secure-boot-db.crt").display()
            )
        );
        std::fs::remove_dir(held.join("secure-boot-db.key")).unwrap();
        std::fs::create_dir(held.join("secure-boot-db.crt")).unwrap();
        let said = secure_boot_keys(&held, "office").unwrap_err().to_string();
        assert!(
            said.starts_with(&format!(
                "{} is there and {} is not: ",
                held.join("secure-boot-db.crt").display(),
                held.join("secure-boot-db.key").display()
            )),
            "{said}"
        );
        assert!(!held.join("secure-boot-db.key").exists(), "nothing made");
        // Nor where its file cannot be written.
        let unwritable = root.join("unwritable");
        std::fs::create_dir_all(&unwritable).unwrap();
        std::fs::set_permissions(&unwritable, std::fs::Permissions::from_mode(0o500)).unwrap();
        let said = format!("{:#}", secure_boot_keys(&unwritable, "office").unwrap_err());
        std::fs::set_permissions(&unwritable, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            said.starts_with(&format!(
                "writing {}",
                unwritable.join("secure-boot-db.key").display()
            )),
            "{said}"
        );
    }

    #[test]
    fn the_pcr_policy_key_is_made_once_and_kept_after() {
        // Decision 0065: init makes the first machine's, so that no build
        // has to; one there already is kept as it is.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-policy-")
            .tempdir()
            .expect("a directory of the test's own");
        let keys = temporary.path().join("office");
        keys_directory(&keys).unwrap();
        assert_eq!(
            policy_key(&keys).unwrap(),
            format!("pcr-policy.key made in {}", keys.display())
        );
        let made = std::fs::read_to_string(keys.join("pcr-policy.key")).unwrap();
        assert!(made.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert_eq!(
            policy_key(&keys).unwrap(),
            format!("kept in {}", keys.display())
        );
        assert_eq!(
            std::fs::read_to_string(keys.join("pcr-policy.key")).unwrap(),
            made
        );
    }

    #[test]
    fn the_first_administrator_is_named_as_given_or_after_the_login() {
        assert_eq!(
            administrator_named(Some("ada"), Some("root".to_owned())).ok(),
            Some("ada".to_owned())
        );
        assert_eq!(
            administrator_named(None, Some("Ada.Lovelace".to_owned())).ok(),
            Some("adalovelace".to_owned())
        );
        let error = administrator_named(None, None).expect_err("no name");
        assert!(
            error.to_string().contains("--administrator"),
            "{}",
            atomos_error::said(error.as_ref())
        );
    }

    #[test]
    fn a_name_is_made_of_the_directory_s_letters_digits_and_hyphens() {
        assert_eq!(
            named(Path::new("/home/ada/Office-Gateway_2")).ok(),
            Some("office-gateway2".to_owned())
        );
        assert_eq!(
            named(Path::new("/home/ada/gateway-")).ok(),
            Some("gateway".to_owned())
        );
        assert!(
            named(Path::new("/home/ada/2fast")).is_err(),
            "a letter first"
        );
        assert!(named(Path::new("/home/ada/---")).is_err());
        assert!(named(Path::new("/")).is_err());
    }

    #[test]
    fn what_init_writes_is_a_project_that_builds() {
        // One site, one machine, every block of the machine a comment: a
        // minimal, hardened Debian that boots to a console.
        let project = atomos_config::project::read(
            "atomos.project.yaml",
            &project_file("office", true, Some(12)),
        )
        .expect("the project reads");
        let entry = &project.machines[0];
        assert_eq!(entry.file(), "office.atomos.yaml");
        let machine =
            atomos_config::project::machine("office.atomos.yaml", &machine_file("office"))
                .expect("the machine reads");
        let (_, _, config) = atomos_config::project::assemble_every(
            &project,
            "atomos.project.yaml",
            vec![(entry, "office.atomos.yaml".to_owned(), machine)],
        )
        .expect("it assembles")
        .remove(0);
        assert_eq!(config.name.value, "office");
        assert!(config.users.is_empty() && config.networks.is_empty());
        assert!(config.proprietary.value, "as it was answered");
        // And as it was answered the other way: a project that takes
        // nothing proprietary, whose machine an installation, says so.
        let project = atomos_config::project::read(
            "atomos.project.yaml",
            &project_file("office", false, Some(3)),
        )
        .expect("the project reads");
        let machine =
            atomos_config::project::machine("office.atomos.yaml", &machine_file("office"))
                .expect("the machine reads");
        let (_, _, config) = atomos_config::project::assemble_every(
            &project,
            "atomos.project.yaml",
            vec![(
                &project.machines[0],
                "office.atomos.yaml".to_owned(),
                machine,
            )],
        )
        .expect("it assembles")
        .remove(0);
        assert!(!config.proprietary.value);
        let warned: Vec<&str> = atomos_config::caveats::derive(&config)
            .iter()
            .map(atomos_config::warnings::Warning::id)
            .collect();
        assert_eq!(warned, ["proprietary-left-out"]);
    }

    #[test]
    fn a_site_init_was_told_no_headcount_of_is_written_without_one_and_asked_for() {
        // A fact only the person knows (decision 0084): written where it was
        // given, and otherwise left for `atomos validate` to ask.
        assert!(project_file("office", true, Some(12)).contains("\n    people: 12\n"));
        let unwritten = project_file("office", true, None);
        assert!(
            unwritten.contains("\n    # people: how many work from the site"),
            "{unwritten}"
        );
        let project = atomos_config::project::read("atomos.project.yaml", &unwritten)
            .expect("the project reads");
        let machine =
            atomos_config::project::machine("office.atomos.yaml", &machine_file("office"))
                .expect("the machine reads");
        let refused = atomos_config::project::assemble_every(
            &project,
            "atomos.project.yaml",
            vec![(
                &project.machines[0],
                "office.atomos.yaml".to_owned(),
                machine,
            )],
        )
        .expect_err("refused without its people");
        let said = refused.to_string();
        assert!(
            said.contains(
                "atomos.project.yaml: `sites.people` is not \
                           written"
            ) && said.contains("nothing is recommended here"),
            "{said}"
        );
    }
}
