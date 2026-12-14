// SPDX-License-Identifier: Apache-2.0

//! What a project derives rather than a person types (round 16, M3.5): the
//! internal CA's root (Q-134, as Q-201 changed it), the `WireGuard` keys --
//! each access's server key (Q-132 3a) and each end's of a link (Q-274) --
//! and a machine's backup keys where its file names none: the key it is let
//! in at its target with, and its repository's.
//!
//! Each is an entry of the project's vault, and most a public file beside
//! the project's keys: the root's certificate, which a device is given to
//! trust, or a key's public half, which its peers -- or the backup target --
//! are configured with. A repository's key has no public part. A build makes
//! what the machine it builds needs and the vault lacks, once, and says so in
//! its summary; `atomos vault rotate` makes one anew in place of the one the
//! vault holds. Nobody puts one in by hand -- `vault set` refuses their names
//! -- since a root or a key typed in is one nothing checked.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_config::project::LinkEnd;
use atomos_config::schema::Config;
use atomos_config::schema::backup;
use atomos_config::schema::vault::CA_ROOT;
use atomos_output::{Route, Summary};
use secrecy::SecretBox;

use crate::reading::Place;

/// Where the root's certificate goes beside the project's other keys: what a
/// device is given to trust.
pub(crate) const CA_ROOT_FILE: &str = "ca-root.crt";

/// What a key the project derives is, and so how it is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    /// The internal CA's root: a certificate and its key.
    Root,
    /// A `WireGuard` pair.
    WireGuard,
    /// An SSH pair a machine is let in at its backup target with.
    Login,
    /// A repository's key: random, with no public part.
    Repository,
}

/// One key the project derives: its entry in the vault, the file its public
/// part is kept in, and the name a person rotates it by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Key {
    /// Its entry in the project's vault.
    pub(crate) entry: String,
    /// The file its public part is kept in, beside the project's keys:
    /// none for a repository's key, which has none.
    pub(crate) file: Option<String>,
    /// The name it is rotated by besides its entry's: the network an access
    /// is to, the link an end is of, or the entry itself for the root.
    pub(crate) by: String,
    /// What it is, as a person reads it.
    pub(crate) what: String,
    /// How it is made.
    form: Form,
}

impl Key {
    /// The internal CA's root.
    fn root() -> Self {
        Self {
            entry: CA_ROOT.to_owned(),
            file: Some(CA_ROOT_FILE.to_owned()),
            by: CA_ROOT.to_owned(),
            what: "the internal CA's root".to_owned(),
            form: Form::Root,
        }
    }

    /// The server key of the `WireGuard` access to `network`.
    fn access(network: &str) -> Self {
        Self {
            entry: format!("wireguard_{network}"),
            file: Some(format!("wireguard-{network}.pub")),
            by: network.to_owned(),
            what: format!("the server key of the access to {network}"),
            form: Form::WireGuard,
        }
    }

    /// The key of `end`'s end of the link `link`.
    fn end(link: &str, end: &str) -> Self {
        Self {
            entry: LinkEnd::entry_of(link, end),
            file: Some(LinkEnd::public_file(link, end)),
            by: link.to_owned(),
            what: format!("{end}'s key of the link {link}"),
            form: Form::WireGuard,
        }
    }

    /// The key `machine` is let in at its backup target with: its public
    /// half is what the target is told to admit.
    fn login(machine: &str) -> Self {
        let entry = backup::login_entry(machine);
        Self {
            file: Some(format!("backup-{machine}.pub")),
            by: entry.clone(),
            entry,
            what: format!("the key {machine} is let in at its backup target with"),
            form: Form::Login,
        }
    }

    /// `machine`'s repository key, which restic encrypts its backups with.
    fn repository(machine: &str) -> Self {
        let entry = backup::repository_entry(machine);
        Self {
            file: None,
            by: entry.clone(),
            entry,
            what: format!("the key {machine}'s backups are encrypted with"),
            form: Form::Repository,
        }
    }

    /// Whether it is the internal CA's root.
    fn is_root(&self) -> bool {
        self.form == Form::Root
    }

    /// Whether making it anew loses what it keeps: a repository's key, which
    /// every backup in the repository is encrypted with.
    pub(crate) fn keeps_data(&self) -> bool {
        self.form == Form::Repository
    }

    /// A new one for the project whose file is `project`: what goes into the
    /// vault, and what goes into its public file.
    fn made(&self, project: &Path) -> Result<(SecretBox<Vec<u8>>, String)> {
        match self.form {
            Form::Root => {
                let (instance, domain) = instance(project)?;
                let root = atomos_vault::authority::Root::made(
                    &instance,
                    &domain,
                    std::time::SystemTime::now(),
                )?;
                Ok((root.entry()?, root.certificate()?))
            }
            Form::WireGuard => {
                let pair =
                    atomos_engine::material::WireGuardPair::made().context("making the key")?;
                Ok((
                    SecretBox::new(Box::new(pair.private().as_bytes().to_vec())),
                    format!("{}\n", pair.public()),
                ))
            }
            Form::Login => {
                let pair = atomos_engine::material::made(&self.entry).context("making the key")?;
                Ok((
                    SecretBox::new(Box::new(pair.private().as_bytes().to_vec())),
                    format!("{}\n", pair.public()),
                ))
            }
            Form::Repository => {
                // 256 bits, written as text: restic reads its password from
                // a file, a line of it.
                let mut random = zeroize::Zeroizing::new([0u8; 32]);
                atomos_cryptography::random::private(random.as_mut_slice())
                    .context("randomness for the key")?;
                let text = atomos_cryptography::base64::encode(random.as_slice());
                Ok((SecretBox::new(Box::new(text.into_bytes())), String::new()))
            }
        }
    }
}

/// Every key the machine `config` describes needs: the root where its clock
/// or its database is certified by the internal CA, or where it trusts the
/// instance's root (Q-263, Q-264); the server key of each access it serves;
/// and both ends' keys of each link it is an end of, the other end's public
/// half being what its own tunnel is configured with.
pub(crate) fn needed(config: &Config) -> Vec<Key> {
    let mut out = Vec::new();
    if config.trust.is_some()
        || config
            .references()
            .iter()
            .any(|reference| reference.entry == CA_ROOT)
    {
        out.push(Key::root());
    }
    out.extend(
        config
            .wireguard
            .iter()
            .map(|access| Key::access(&access.network.value)),
    );
    for link in &config.links {
        out.push(Key::end(&link.name, &config.name.value));
        out.push(Key::end(&link.name, &link.peer.name));
    }
    if let Some(backup) = &config.backup {
        let machine = config.name.value.as_str();
        if backup.login_key.is_none() {
            out.push(Key::login(machine));
        }
        if backup.repository_key.is_none() {
            out.push(Key::repository(machine));
        }
    }
    out
}

/// Of what [`needed`] says, what the build of `config` makes where the vault
/// lacks it: all of it but the root of a machine that only trusts it and
/// whose build does not open the project's vault otherwise -- a machine with
/// no secret of its own is not asked for a passphrase to make what another
/// machine's build makes, and its image trusts the root once it is built
/// after that one (`instance-root-not-made` says so until then).
fn for_the_build(config: &Config) -> Vec<Key> {
    let opens = config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.value.unlock.value.opens_at_boot());
    let refers = config
        .references()
        .iter()
        .any(|reference| reference.entry == CA_ROOT);
    needed(config)
        .into_iter()
        .filter(|key| !key.is_root() || refers || opens)
        .collect()
}

/// Of `needed`, what the vault at `vault` lacks -- nothing where there is no
/// vault, which is said where the machine needs one -- with the public parts
/// kept in `keys`.
///
/// # Errors
///
/// A vault that cannot be read, or a public file there for an entry the vault
/// does not hold: the public half of a key nothing holds any more, which a
/// new one would silently take the place of.
fn missing(vault: &Path, keys: &Path, needed: Vec<Key>) -> Result<Vec<Key>> {
    if !vault.exists() {
        return Ok(Vec::new());
    }
    let held = crate::vault::names(vault)?;
    let mut out: Vec<Key> = Vec::new();
    for key in needed {
        if held.contains(&key.entry) || out.contains(&key) {
            continue;
        }
        let Some(file) = key.file.as_ref().map(|file| keys.join(file)) else {
            out.push(key);
            continue;
        };
        anyhow::ensure!(
            !file.exists(),
            "{} is there, and {} holds no {}: it is the public part of {} the vault no longer \
             holds, which whatever trusts it trusts still. `atomos vault rotate {}` makes both \
             anew, and says what is to be built again",
            file.display(),
            vault.display(),
            key.entry,
            key.what,
            key.by
        );
        out.push(key);
    }
    Ok(out)
}

/// The instance's name and domain, from the project's file `project`: what
/// the internal CA's root is made for.
fn instance(project: &Path) -> Result<(String, String)> {
    let display = project.display().to_string();
    let source = crate::reading::hand_written(project)?;
    let (_, rendered) = crate::reading::resolved(project, &display, &source)?;
    let read = atomos_config::project::read(&display, &rendered)?;
    let domain = read.domain.map(|domain| domain.value).context(
        "the internal CA vouches for names under the instance's domain and no others, and the \
         project has none: write `domain:` first",
    )?;
    Ok((read.name.value, domain))
}

/// Each of `keys` made anew for the project whose file is `project`: into
/// its vault, opened with the administrator's key and written once, and its public part
/// into the project's keys, in place of whatever is there. Answers each
/// public file, in the order of `keys` -- none for a key that has no public
/// part.
///
/// # Errors
///
/// A vault that does not open or cannot be written -- said with the entries
/// it was to keep -- randomness the machine cannot produce, or a public file
/// that cannot be written.
pub(crate) fn renewed(
    project: &Path,
    keys: &[Key],
    asking: &crate::vault::Asking,
) -> Result<Vec<Option<PathBuf>>> {
    let path = crate::vault::beside(project);
    let directory = crate::material::beside(project);
    let entries = keys
        .iter()
        .map(|key| key.entry.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut vault = crate::vault::opened(project, asking)?;
    let mut public = Vec::with_capacity(keys.len());
    for key in keys {
        let (secret, shown) = key.made(project)?;
        vault
            .put_generated(&key.entry, &secret)
            .context("putting it in")?;
        public.push(shown);
    }
    crate::vault::write_project(&path, &vault)
        .with_context(|| format!("keeping {entries} in {}", path.display()))?;
    keys.iter()
        .zip(public)
        .map(|(key, shown)| {
            let Some(file) = &key.file else {
                return Ok(None);
            };
            crate::material::replace_file(&directory, file, &shown, 0o644)?;
            Ok(Some(directory.join(file)))
        })
        .collect()
}

/// One key a build made: what it is, and where its two parts are.
pub(crate) struct Made {
    /// The key.
    key: Key,
    /// The vault its entry is in.
    vault: PathBuf,
    /// Its public file, where it has a public part.
    file: Option<PathBuf>,
}

/// Of `wanted`, what the vault of the project whose file is `project` still
/// lacks, made under the vault's lock ([`crate::vault::locked`]): read again
/// once the lock is held, so that what another build made meanwhile is found
/// rather than made a second time -- two roots would be one machine serving
/// under the one and another trusting the other. Each key made, with its
/// public file; none where nothing is missing any more, the vault untouched.
///
/// # Errors
///
/// What [`missing`] and [`renewed`] refuse, and a lock another holds past
/// [`crate::vault::LOCK_WAIT`].
fn made_under_lock(
    project: &Path,
    keys: &Path,
    wanted: Vec<Key>,
    asking: &crate::vault::Asking,
) -> Result<Vec<(Key, Option<PathBuf>)>> {
    let vault = crate::vault::beside(project);
    let _lock = crate::vault::locked(&vault, crate::vault::LOCK_WAIT)?;
    let still = missing(&vault, keys, wanted)?;
    if still.is_empty() {
        return Ok(Vec::new());
    }
    let files = renewed(project, &still, asking)?;
    Ok(still.into_iter().zip(files).collect())
}

/// Of `wanted`, what the vault of the project whose file is `project` lacks,
/// made: nothing asked where nothing is missing, and otherwise the vault's
/// passphrase, once for the command, and a step of `route`.
///
/// # Errors
///
/// What [`missing`] and [`made_under_lock`] refuse, and a passphrase nobody
/// gives.
fn made(
    project: &Path,
    keys: &Path,
    wanted: Vec<Key>,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<Vec<Made>> {
    let vault = crate::vault::beside(project);
    let lacking = missing(&vault, keys, wanted)?;
    if lacking.is_empty() {
        return Ok(Vec::new());
    }
    crate::vault::asked_for_opening(project, asking)?;
    let entries = lacking
        .iter()
        .map(|key| key.entry.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let made = route.step(format!("Make {entries} in {}", vault.display()), || {
        made_under_lock(project, keys, lacking, asking)
            .with_context(|| format!("making {entries} in {}", vault.display()))
    })?;
    Ok(made
        .into_iter()
        .map(|(key, file)| Made {
            key,
            vault: vault.clone(),
            file,
        })
        .collect())
}

/// What the build of `place`, whose machine `config` describes, makes before
/// anything of it is read from the project's keys: each key the machine needs
/// and the project's vault lacks, the vault's passphrase asked once for the
/// command. A step of `route` where there is anything to make, and nothing
/// where there is not.
///
/// # Errors
///
/// As [`made`].
pub(crate) fn by_the_build(
    place: &Place,
    config: &Config,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<Vec<Made>> {
    made(
        place.home(),
        &place.shared_keys(),
        for_the_build(config),
        (route, asking),
    )
}

/// What a command that builds several machines of one project makes before
/// it builds the first of them: every key any of `places` makes where the
/// project's vault lacks it, once -- so that no machine is built before the
/// root it trusts is there, a machine with no vault of its own among them.
/// Said as a route of its own and a summary, where anything is made; each
/// machine's build then finds it.
///
/// # Errors
///
/// A machine of the project that does not read, and as [`made`].
pub(crate) fn for_the_project(
    places: &[Place],
    asking: &crate::vault::Asking,
    output: &atomos_output::Output,
) -> Result<()> {
    let names: Vec<&str> = places
        .iter()
        .filter_map(|place| match place {
            Place::Machine { name, .. } => Some(name.as_str()),
            Place::File(_) => None,
        })
        .collect();
    // An image is no machine of a project, and derives nothing.
    let Some(Place::Machine { project, .. }) = places.first() else {
        return Ok(());
    };
    let wanted: Vec<Key> = crate::reading::every_machine(project)?
        .iter()
        .filter(|(name, _)| names.contains(&name.as_str()))
        .flat_map(|(_, config)| for_the_build(config))
        .collect();
    let route = output.route(format!(
        "Make what the machines of {} need",
        project.display()
    ));
    let made = made(
        project,
        &crate::material::beside(project),
        wanted,
        (&route, asking),
    )?;
    if !made.is_empty() {
        let mut summary = Summary::new("Derived for the project");
        told(&made, &mut summary);
        output.summary(&summary);
    }
    Ok(())
}

/// What a build's summary says of the keys it made: a row each, naming the
/// entry, what it is, and where its two parts are -- nothing appears
/// unsaid.
pub(crate) fn told(made: &[Made], summary: &mut Summary) {
    if made.is_empty() {
        return;
    }
    summary.section("Made by this build");
    for Made { key, vault, file } in made {
        let public = file.as_ref().map_or_else(
            || ", and nowhere else".to_owned(),
            |file| format!(", its public part in {}", file.display()),
        );
        summary.row([
            key.entry.clone(),
            format!("{}, made now: in {}{public}", key.what, vault.display()),
        ]);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_output::Summary;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;
    use secrecy::ExposeSecret as _;

    use super::{CA_ROOT_FILE, Key, Made, made_under_lock, missing, renewed, told};
    use crate::vault::Asking;

    /// A project of one router with a domain, in a directory of its own, and
    /// its vault, empty, with an asker holding the key it is encrypted to.
    fn a_project() -> (tempfile::TempDir, std::path::PathBuf, Asking, PrivateKey) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-derived-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = temporary.path().join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nmachines:\n  - name: gw\n    instances: one\n",
        )
        .expect("a project");
        let key = PrivateKey::generate().expect("a key");
        let vault = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        crate::vault::write_project(&crate::vault::beside(&project), &vault).expect("written");
        (temporary, project, Asking::holding(key.clone(), None), key)
    }

    /// The vault at `path`, opened with `key`.
    fn opened(path: &Path, key: &PrivateKey) -> project::Vault {
        let written = std::fs::read_to_string(path).expect("the vault");
        project::Vault::open(&written, key).expect("opens")
    }

    #[test]
    fn what_the_vault_lacks_is_made_into_it_and_beside_the_keys_once() {
        let (_at, project, passphrase, key) = a_project();
        let vault = crate::vault::beside(&project);
        let keys = crate::material::beside(&project);
        let wanted = vec![Key::root(), Key::access("vpn"), Key::root()];

        // Each once, though asked twice.
        let lacking = missing(&vault, &keys, wanted.clone()).expect("read");
        assert_eq!(lacking, [Key::root(), Key::access("vpn")]);
        let files = renewed(&project, &lacking, &passphrase).expect("made");
        assert_eq!(
            files,
            [
                Some(keys.join(CA_ROOT_FILE)),
                Some(keys.join("wireguard-vpn.pub"))
            ]
        );
        let root = std::fs::read_to_string(keys.join(CA_ROOT_FILE)).expect("the certificate");
        assert!(root.starts_with("-----BEGIN CERTIFICATE-----\n"), "{root}");
        let public = std::fs::read_to_string(keys.join("wireguard-vpn.pub")).expect("the half");
        assert_eq!(public.trim_end().len(), 44, "{public}");
        let opened = opened(&vault, &key);
        assert!(opened.holds("ca_root") && opened.holds("wireguard_vpn"));
        let private = opened.get("wireguard_vpn").expect("held");
        assert_eq!(private.expose_secret().len(), 44, "a key as wg writes one");

        // Found the second time: nothing more to make.
        assert_eq!(missing(&vault, &keys, wanted).expect("read"), []);
    }

    #[test]
    fn a_backup_s_keys_are_made_where_its_file_names_none_and_the_login_s_public_half_beside() {
        let (_at, project, passphrase, key) = a_project();
        let keys = crate::material::beside(&project);
        let wanted = vec![Key::login("gw"), Key::repository("gw")];
        // Both lacking before: the repository's key has no public half.
        assert_eq!(
            missing(&crate::vault::beside(&project), &keys, wanted.clone()).expect("read"),
            wanted
        );
        let files = renewed(&project, &wanted, &passphrase).expect("made");
        assert_eq!(files, [Some(keys.join("backup-gw.pub")), None]);
        let public = std::fs::read_to_string(keys.join("backup-gw.pub")).expect("the half");
        assert!(
            public.starts_with("ssh-ed25519 ") && public.ends_with(" backup_login_gw\n"),
            "the line the target admits: {public}"
        );
        let opened = opened(&crate::vault::beside(&project), &key);
        let login = opened.get("backup_login_gw").expect("held");
        assert!(
            std::str::from_utf8(login.expose_secret())
                .expect("text")
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            "OpenSSH's private key file, which the SSH client reads"
        );
        let repository = opened.get("backup_repository_gw").expect("held");
        assert_eq!(
            repository.expose_secret().len(),
            44,
            "256 random bits as base64, a line restic reads"
        );
        // Nothing lacking a second time, and the repository's key is never
        // made anew: every backup is encrypted with it.
        assert_eq!(
            missing(&crate::vault::beside(&project), &keys, wanted).expect("read"),
            []
        );
        assert!(Key::repository("gw").keeps_data() && !Key::login("gw").keeps_data());
        let mut summary = Summary::new("Build complete");
        told(
            &[Made {
                key: Key::repository("gw"),
                vault: "atomos.project.vault".into(),
                file: None,
            }],
            &mut summary,
        );
        assert!(
            format!("{summary:?}").contains(
                "the key gw's backups are encrypted with, made now: in atomos.project.vault, \
                 and nowhere else"
            ),
            "{summary:?}"
        );
    }

    #[test]
    fn an_image_tested_alone_derives_nothing() {
        let image = crate::reading::Place::File("gw.img".into());
        super::for_the_project(
            &[image],
            &crate::vault::Asking::new(true),
            &atomos_output::Output::new(false),
        )
        .expect("nothing to make");
    }

    #[test]
    fn two_derivations_at_once_make_one_root_that_both_find() {
        let (_at, project, passphrase, key) = a_project();
        let keys = crate::material::beside(&project);
        let made: Vec<Vec<(Key, Option<std::path::PathBuf>)>> = std::thread::scope(|both| {
            let racing: Vec<_> = (0..2)
                .map(|_| {
                    both.spawn(|| {
                        made_under_lock(&project, &keys, vec![Key::root()], &passphrase)
                            .expect("made, or found made")
                    })
                })
                .collect();
            racing
                .into_iter()
                .map(|one| one.join().expect("it ran"))
                .collect()
        });
        // One of the two made it; the other, waiting on the lock, found it.
        assert_eq!(made.iter().map(Vec::len).sum::<usize>(), 1, "{made:?}");
        // The certificate beside the keys is the root's the vault holds.
        let opened = opened(&crate::vault::beside(&project), &key);
        let root = atomos_vault::authority::Root::read(
            opened.get("ca_root").expect("held").expose_secret(),
        )
        .expect("a root");
        assert_eq!(
            std::fs::read_to_string(keys.join(CA_ROOT_FILE)).expect("its certificate"),
            root.certificate().expect("its certificate")
        );
    }

    #[test]
    fn a_public_file_whose_entry_is_gone_is_said_rather_than_made_over() {
        let (_at, project, ..) = a_project();
        let keys = crate::material::beside(&project);
        std::fs::create_dir_all(&keys).expect("the keys");
        std::fs::write(keys.join("wireguard-ber-ham-gw.pub"), "an old key\n").expect("written");
        let said = missing(
            &crate::vault::beside(&project),
            &keys,
            vec![Key::end("ber-ham", "gw")],
        )
        .expect_err("refused");
        let said = format!("{said:#}");
        assert!(
            said.contains("holds no wireguard_ber-ham_gw")
                && said.contains("`atomos vault rotate ber-ham`")
                && said.contains("gw's key of the link ber-ham"),
            "{said}"
        );
    }

    #[test]
    fn nothing_is_made_where_there_is_no_vault_to_keep_it_in() {
        let at = Path::new("/nonexistent/atomos.project.vault");
        assert_eq!(
            missing(at, Path::new("/nonexistent"), vec![Key::root()]).expect("nothing to read"),
            []
        );
    }

    #[test]
    fn a_vault_that_cannot_be_written_is_said_with_the_entries_it_was_to_keep() {
        use std::os::unix::fs::PermissionsExt as _;

        let (at, project, passphrase, _) = a_project();
        std::fs::set_permissions(at.path(), std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let refused = renewed(&project, &[Key::root()], &passphrase);
        std::fs::set_permissions(at.path(), std::fs::Permissions::from_mode(0o700))
            .expect("writable again");
        let said = format!("{:#}", refused.expect_err("refused"));
        assert!(said.contains("keeping ca_root in"), "{said}");
    }

    #[test]
    fn a_root_needs_the_domain_it_vouches_for() {
        let (_at, project, passphrase, _) = a_project();
        std::fs::write(
            &project,
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: gw\n    instances: one\n",
        )
        .expect("a project without a domain");
        let said = format!(
            "{:#}",
            renewed(&project, &[Key::root()], &passphrase).expect_err("refused")
        );
        assert!(said.contains("write `domain:` first"), "{said}");
    }

    #[test]
    fn each_key_a_build_made_is_a_row_of_its_summary_and_none_is_nothing() {
        let mut summary = Summary::new("Build complete");
        told(&[], &mut summary);
        assert!(!format!("{summary:?}").contains("Made by this build"));
        told(
            &[Made {
                key: Key::access("vpn"),
                vault: "atomos.project.vault".into(),
                file: Some("atomos.project.keys/wireguard-vpn.pub".into()),
            }],
            &mut summary,
        );
        let said = format!("{summary:?}");
        assert!(
            said.contains("Made by this build")
                && said.contains("wireguard_vpn")
                && said.contains(
                    "the server key of the access to vpn, made now: in atomos.project.vault, its \
                     public part in atomos.project.keys/wireguard-vpn.pub"
                ),
            "{said}"
        );
    }

    /// A machine of a project with a backup target, `backup` as written.
    fn backed_up(backup: &str) -> atomos_config::schema::Config {
        let source = "name: office\nmachines:\n  - name: files\n    instances: one\nbackups:\n  \
                      - name: nas\n    url: sftp://restic@nas.example.com/srv/restic\n    \
                      host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll\n";
        let project = atomos_config::project::read("atomos.project.yaml", source).expect("reads");
        let entry = &project.machines[0];
        let file = entry.file();
        let machine = format!(
            "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n{backup}"
        );
        let read = atomos_config::project::machine(&file, &machine).expect("the machine");
        let (_, _, config) = atomos_config::project::assemble_every(
            &project,
            "atomos.project.yaml",
            vec![(entry, file, read)],
        )
        .expect("assembles")
        .remove(0);
        config
    }

    #[test]
    fn a_backup_needs_atomos_s_keys_where_its_file_names_none() {
        let made = super::needed(&backed_up("backup:\n  to: nas\n"));
        assert_eq!(made, [Key::login("files"), Key::repository("files")]);
        let named = super::needed(&backed_up(
            "backup:\n  to: nas\n  login_key: vault:nas-login\n  repository_key: vault:nas-repo\n",
        ));
        assert_eq!(named, []);
    }
}
