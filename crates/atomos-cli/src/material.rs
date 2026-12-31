// SPDX-License-Identifier: Apache-2.0

//! The other half of what a build delivers, on the operator's disk.
//!
//! A build produces an image **and** the cryptographic material its operator
//! has to keep ([§13](../../../CONTRIBUTING.md)). The engine makes that
//! material and never touches a file; this is the part with a filesystem in it:
//! what was already there is read and handed in, what came back is written out.
//!
//! ## One directory, beside the configuration
//!
//! `office-gateway.atomos.yaml` keeps its material in
//! `office-gateway.atomos.keys/`, the way it keeps its secrets in
//! `office-gateway.atomos.vault`. The material belongs to the machine the
//! configuration describes, so it lives beside the configuration rather than
//! beside whichever image happened to be written last — otherwise a build with
//! `--output` somewhere else would silently start a new identity.
//!
//! ## Nothing here is ever overwritten
//!
//! A private key that gets replaced is a machine nobody can log into any more,
//! and the operator is the only one with a copy. So a file that exists is read
//! and used again, and a file that is not a key stops the build instead of
//! being replaced ([`atomos_engine::material::Error::NotAKey`]).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, bail};
use atomos_cryptography::policy::SecureBootSet as Set;
use atomos_engine::material::{Given, Material, Want};
use atomos_secret::SecretString;
use atomos_syscall_process::replacement::{Attributes, Existing, Name, directory_synced, replace};

/// Where a configuration's material is kept when nobody says otherwise.
#[must_use]
pub(crate) fn beside(configuration: &Path) -> PathBuf {
    crate::program::beside(configuration, "keys")
}

/// The private halves already in the directory, for the names this build wants.
///
/// A name with no file is simply absent — that is a first build, or a machine
/// that has just been given a new account — and the engine makes a fresh pair
/// for it. Nothing else in the directory is read: a file this build does not
/// want is the operator's business.
///
/// What is there is trusted only the way `ssh` trusts its own keys: a file of
/// its own, not a link, belonging to whoever is building and readable by
/// nobody else, in a directory nobody else can write to. A key somebody else
/// could have put there is a key the image would let in.
///
/// # Errors
///
/// If a file is there and cannot be read or is not to be trusted, or if the
/// public half of a key is there without its private half. Not being there is
/// not an error.
pub(crate) fn given(directory: &Path, wanted: &[Want]) -> Result<Given, Error> {
    let mut found = Given::new();
    let owner = atomos_syscall::process::geteuid();
    // Followed: `--keys` may name a link to the directory the operator keeps.
    // Writable by its group only where that group is the builder's own, which
    // is how a umask of 002 with a group per user leaves every directory --
    // the same exception Debian makes to `ssh`'s own check.
    if let Ok(kept) = std::fs::metadata(directory) {
        use std::os::unix::fs::MetadataExt as _;
        let forbidden = forbidden_writers(kept.gid(), atomos_syscall::process::getegid().as_raw());
        trusted(directory, &kept, owner, forbidden, "written to")?;
    }
    for want in wanted {
        let path = directory.join(&want.name);
        let Some(mut file) = unlinked(&path)? else {
            let public = directory.join(format!("{}.pub", want.name));
            if std::fs::symlink_metadata(&public).is_ok() {
                bail!(
                    "{} is there and {} is not: the public half of a key whose private half \
                     is gone. A new pair would be made, and its public half could not be \
                     written beside it. Put the private half back, or remove the public one",
                    public.display(),
                    path.display()
                );
            }
            continue;
        };
        let metadata = file
            .metadata()
            .with_context(|| format!("reading the key at {}", path.display()))?;
        if !metadata.is_file() {
            bail!(
                "{} is not a file: a private key is kept as a file of its own",
                path.display()
            );
        }
        trusted(&path, &metadata, owner, 0o077, "read")?;
        found.insert(want.name.clone(), read_whole(&mut file, &metadata, &path)?);
    }
    Ok(found)
}

/// What a machine's own vault was kept as in its keys directory, before its
/// project's vault kept it, in the machine's compartment (Q-489).
const FORMER_MACHINE_VAULT: &str = "vault";

/// Refused where `directory`, a keys directory a build reads, holds a
/// machine's own vault as an atomos before kept it there: its project's
/// vault keeps it now, in the compartment `machines/<machine>` (Q-489), and
/// one left here is a second vault nothing reads -- which an operator would
/// go on keeping and copying as though it were the one the machine opens.
/// No keys directory of an atomos before is read (decision 0082): it is
/// neither taken into the project's vault nor passed over.
///
/// # Errors
///
/// A vault there, named with what to do.
pub(crate) fn no_machine_vault(directory: &Path) -> Result<(), Error> {
    let path = directory.join(FORMER_MACHINE_VAULT);
    if std::fs::symlink_metadata(&path).is_ok() {
        bail!(
            "{} is the machine's own vault as an atomos before kept it, beside its keys; its \
             project's vault keeps it now, in the machine's compartment, and is the only one \
             (Q-489). No keys directory of an atomos before is read, nor its vault taken in \
             (decision 0082): move it away -- the next build makes the machine's vault anew, \
             and a machine installed with the old one is installed anew",
            path.display()
        );
    }
    Ok(())
}

/// What the db key of a Secure Boot key set is kept as, in the set's
/// directory: the project's keys for its first set, a further set's own
/// directory below them for another ([`further_set`]).
pub(crate) const SECURE_BOOT_KEY: &str = "secure-boot-db.key";

/// And its certificate, beside it.
pub(crate) const SECURE_BOOT_CERTIFICATE: &str = "secure-boot-db.crt";

/// The set's platform key's certificate, PK's, beside them: public, its
/// private half in the project's vault (crypto-policy section 3.6).
pub(crate) const SECURE_BOOT_PLATFORM_CERTIFICATE: &str = "secure-boot-pk.crt";

/// The set's key exchange key's certificate, KEK's, beside them: public, its
/// private half in the project's vault.
pub(crate) const SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE: &str = "secure-boot-kek.crt";

/// The files a Secure Boot key set is kept as in its directory, the db key
/// first: the key and the three certificates.
pub(crate) const SECURE_BOOT_FILES: [&str; 4] = [
    SECURE_BOOT_KEY,
    SECURE_BOOT_CERTIFICATE,
    SECURE_BOOT_PLATFORM_CERTIFICATE,
    SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE,
];

/// What the name of a further set's directory begins with, in the project's
/// keys: `secure-boot.rsa-3072`. A dot is in no machine's name, so no
/// machine's directory is ever taken for a set's.
const FURTHER_SET: &str = "secure-boot.";

/// The directory of the further set `set` in the project's keys
/// `project_keys` (crypto-policy section 3.6): a set the project holds
/// beside its first only where a machine's firmware does not take the first
/// one's strength.
pub(crate) fn further_set(project_keys: &Path, set: Set) -> PathBuf {
    project_keys.join(format!("{FURTHER_SET}{}", set.word()))
}

/// Whether `directory` is a further set's ([`further_set`]), and not the
/// project's keys, whose first set may be the one pair an atomos before the
/// sets made.
fn is_further(directory: &Path) -> bool {
    directory
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(FURTHER_SET))
}

/// What is done where a set's files are lost from the project's keys
/// (crypto-policy section 3.6, roadmap M4.26): its db key is in no vault,
/// so the files are copied back from a project's keys directory that still
/// holds them; where none does, the set is replaced -- a new set made by an
/// explicit act, `atomos key rotate secure-boot` of part 2, which is not
/// built yet, and every machine of the set enrolled anew with it.
pub(crate) fn secure_boot_set_lost() -> String {
    format!(
        "Copy the set's files -- {} -- from a project's keys directory that still holds them, \
         another administrator's or a build machine's; where none does, the set is replaced by \
         `atomos key rotate secure-boot` (roadmap M4.26 part 2, not built yet), a new set made \
         by an explicit act, with which every machine of the set is enrolled anew",
        secure_boot_files_said()
    )
}

/// The files of a Secure Boot key set, as a refusal names them.
pub(crate) fn secure_boot_files_said() -> String {
    SECURE_BOOT_FILES.map(|file| format!("`{file}`")).join(", ")
}

/// The Secure Boot db key and its certificate of the set in `directory`
/// (Q-137): `secure-boot-db.key` read as every private key here is,
/// `secure-boot-db.crt` beside it, and the certificates of the set's PK and
/// KEK with them -- or, in the project's keys alone, neither: the one pair
/// an atomos before the key sets made, which is the project's first set,
/// read where it lies. The project's first set is in its keys directory --
/// `atomos.project.keys/`, above its machines' own
/// (`crate::reading::Place::shared_keys`) -- and a further one in its own
/// directory below it ([`further_set`]); no machine's directory holds a
/// copy. `atomos init` makes the first, and nothing is built or started
/// without it: where the key is not there, `made_by` says what makes it --
/// for a build, [`crate::key::secure_boot_made_by`].
///
/// A part of a set found is looked at again once the set's lock is free
/// ([`secure_boot_waited`]).
///
/// # Errors
///
/// If the set is not there whole, or the key cannot be trusted or read.
pub(crate) fn secure_boot(
    directory: &Path,
    made_by: impl FnOnce() -> String,
) -> Result<(SecretString, String), Error> {
    secure_boot_waited(directory, made_by, crate::vault::LOCK_WAIT)
}

/// [`secure_boot`], a lock waited for up to `wait`. A part of a set found
/// may be one a command is laying this moment, between its writes, under
/// [`SECURE_BOOT_LOCK`]: the lock is taken, shared, where it is there, and
/// the set looked at again, so that a part is said -- with its way out --
/// only where no command is laying it. A whole set is read under no lock,
/// and no lock file is made by a read: a keys directory that cannot be
/// written is read as well.
///
/// # Errors
///
/// As [`secure_boot`]; and a lock another command holds past `wait`.
fn secure_boot_waited(
    directory: &Path,
    made_by: impl FnOnce() -> String,
    wait: std::time::Duration,
) -> Result<(SecretString, String), Error> {
    let read = match pair(directory)? {
        Pair::Half { .. } => {
            let _laid = shared_if_there(
                &directory.join(SECURE_BOOT_LOCK),
                &format!("making the Secure Boot key set in {}", directory.display()),
                wait,
            )?;
            pair(directory)?
        }
        read => read,
    };
    whole(directory, read, made_by)
}

/// The certificates of the PK and KEK of the set in `directory`, where it
/// holds them -- none where it is the project's one pair an atomos before
/// the key sets made, whose firmware enrols its db certificate as PK, KEK
/// and db, as it did.
///
/// # Errors
///
/// A part of a set, as [`secure_boot`] says it; a certificate that cannot
/// be read.
pub(crate) fn secure_boot_enrolled(directory: &Path) -> Result<Option<(String, String)>, Error> {
    let (platform, key_exchange) = (
        directory.join(SECURE_BOOT_PLATFORM_CERTIFICATE),
        directory.join(SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE),
    );
    match (there(&platform), there(&key_exchange)) {
        (false, false) if !is_further(directory) => Ok(None),
        (true, true) => {
            let read = |path: &Path| {
                std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
            };
            Ok(Some((read(&platform)?, read(&key_exchange)?)))
        }
        (true, false) => Err(half_a_pair(&platform, &key_exchange)),
        (false, true) => Err(half_a_pair(&key_exchange, &platform)),
        (false, false) => Err(half_a_pair(
            &directory.join(SECURE_BOOT_CERTIFICATE),
            &platform,
        )),
    }
}

/// Whether `path` is there, a link, whatever it names, counted.
fn there(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// What a set's directory `directory` holds of a Secure Boot key set, read
/// as it is, under no lock.
enum Pair {
    /// The db key, read as every private key here is, and its certificate;
    /// the certificates of PK and KEK beside them, or -- in the project's
    /// keys alone -- neither.
    Whole(SecretString, String),
    /// A part of a set there, a file of it not.
    Half {
        /// A file there.
        there: PathBuf,
        /// A file not there.
        missing: PathBuf,
    },
    /// No file of a set.
    Neither,
}

/// The set in `directory`, read ([`Pair`]).
///
/// # Errors
///
/// The key cannot be trusted or read, or its certificate cannot be read.
fn pair(directory: &Path) -> Result<Pair, Error> {
    let (key, certificate) = (
        directory.join(SECURE_BOOT_KEY),
        directory.join(SECURE_BOOT_CERTIFICATE),
    );
    let Some(contents) = private(&key)? else {
        return Ok(SECURE_BOOT_FILES[1..]
            .iter()
            .map(|file| directory.join(file))
            .find(|path| there(path))
            .map_or(Pair::Neither, |found| Pair::Half {
                there: found,
                missing: key,
            }));
    };
    let read = match std::fs::read_to_string(&certificate) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Pair::Half {
                there: key,
                missing: certificate,
            });
        }
        read => read.with_context(|| {
            format!(
                "reading {}, the certificate of the db key beside it",
                certificate.display()
            )
        })?,
    };
    let (platform, key_exchange) = (
        directory.join(SECURE_BOOT_PLATFORM_CERTIFICATE),
        directory.join(SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE),
    );
    Ok(match (there(&platform), there(&key_exchange)) {
        (true, true) => Pair::Whole(contents, read),
        // The one pair an atomos before the sets made: the first set.
        (false, false) if !is_further(directory) => Pair::Whole(contents, read),
        (true, false) => Pair::Half {
            there: platform,
            missing: key_exchange,
        },
        (false, true) => Pair::Half {
            there: key_exchange,
            missing: platform,
        },
        (false, false) => Pair::Half {
            there: certificate,
            missing: platform,
        },
    })
}

/// The set `read` of the directory `directory`, where it is whole.
///
/// # Errors
///
/// A part of a set ([`half_a_pair`]), or no file of one: said with the db
/// key left in a machine's directory, or with what `made_by` says makes it.
fn whole(
    directory: &Path,
    read: Pair,
    made_by: impl FnOnce() -> String,
) -> Result<(SecretString, String), Error> {
    match read {
        Pair::Whole(key, certificate) => Ok((key, certificate)),
        Pair::Half { there, missing } => Err(half_a_pair(&there, &missing)),
        Pair::Neither => Err(no_pair(directory, made_by)),
    }
}

/// No file of a set in the directory `directory`: said with the db key a
/// machine's directory still holds, or with what `made_by` says makes it.
fn no_pair(directory: &Path, made_by: impl FnOnce() -> String) -> Error {
    let left = match left_in_machines(directory) {
        Ok(left) => left,
        Err(error) => return error,
    };
    if !left.is_empty() {
        return anyhow::anyhow!(
            "no Secure Boot db key in {}, the project's keys, and {}",
            directory.display(),
            moved_up(&left, directory)
        );
    }
    anyhow::anyhow!(
        "no Secure Boot db key in {}, the project's keys: every machine starts under Secure \
         Boot, signed by its key set's db key, and nothing is built unsigned (Q-405, decision \
         0063, crypto-policy section 3.6), so `{SECURE_BOOT_KEY}` and \
         `{SECURE_BOOT_CERTIFICATE}` belong there. {}",
        directory.display(),
        made_by()
    )
}

/// A part of a Secure Boot key set, `there` without `missing`, refused with
/// the way out: what a stop between the set's writes leaves, and what a
/// file lost leaves. Which part it is, and whether anything was signed with
/// it, the person knows and atomos does not, so atomos neither makes the set
/// whole nor makes a new one over it, and removes nothing.
fn half_a_pair(there: &Path, missing: &Path) -> Error {
    anyhow::anyhow!(
        "{there} is there and {missing} is not: a part of a Secure Boot key set, which no \
         build signs with, and which atomos neither makes whole nor makes a new set over. If \
         nothing has been signed with it yet -- a first `atomos init` stopped before it ended \
         -- delete the set's files that are there and run the command again; otherwise \
         restore {missing} from your backup",
        there = there.display(),
        missing = missing.display()
    )
}

/// The lock file in a set's directory under which the set is looked for and
/// made: the set is several files, and two commands at once that each found
/// none would otherwise each lay a part of its own.
pub(crate) const SECURE_BOOT_LOCK: &str = "secure-boot-db.lock";

/// The Secure Boot key set `set` of the project `project` made in the
/// directory `directory` -- the project's keys for its first set, a further
/// set's own directory for another ([`further_set`]) -- where no file of a
/// set is there (crypto-policy section 3.6): the db key, the builder's
/// alone, and its three certificates, then PK's and KEK's private halves
/// handed to `vaulted`, the vault's writer of the set's compartments
/// (`secure_boot_laid`, beneath it). Whether it was made.
///
/// # Errors
///
/// As `secure_boot_laid` says, and a key OpenSSL could not make.
pub(crate) fn secure_boot_made(
    directory: &Path,
    (project, set): (&str, Set),
    vaulted: impl FnOnce(atomos_engine::secure_boot::set::Vaulted) -> Result<(), Error>,
) -> Result<bool, Error> {
    secure_boot_laid(
        directory,
        || {
            let made = atomos_engine::secure_boot::set::made(project, set)
                .with_context(|| format!("making the Secure Boot key set {set}"))?;
            Ok((
                Laying {
                    key: made.db,
                    certificate: made.certificates.db,
                    enrolled: Some((made.certificates.platform, made.certificates.key_exchange)),
                },
                made.vaulted,
            ))
        },
        vaulted,
    )
}

/// What a set laid is: its db key and certificate, and the certificates of
/// its PK and KEK -- none for the one pair an atomos before the sets made.
pub(crate) struct Laying {
    /// The db key, PKCS #8 in PEM.
    pub(crate) key: SecretString,
    /// Its certificate, in PEM.
    pub(crate) certificate: String,
    /// PK's and KEK's certificates, in PEM.
    pub(crate) enrolled: Option<(String, String)>,
}

/// The set `made` makes laid in the directory `directory`, where no file of
/// a set is there: looked for and laid under [`SECURE_BOOT_LOCK`], held
/// while it is, so that the set is one: two commands at once -- two `atomos
/// init`s, an `atomos key create secure-boot` beside one -- lay one set,
/// and the one that finds it laid reads it and holds its key to its
/// certificate, never one part of each. Each file is laid by rule 52's one
/// way ([`replace`], [`Existing::Refused`]): never over a file that is
/// there. Then what `made` hands the vault goes to `vaulted`, last of the
/// set's homes, as what the vault keeps is kept for good while the files
/// can be taken back: where a file cannot be laid or the vault refuses,
/// every file this laid is taken away again by its name, and the command
/// can be given again. A stop between the writes leaves a part of a set,
/// which the next command says ([`half_a_pair`]). Whether the set was laid;
/// `made` is called only where it is. The directory is held to what every
/// directory of keys is ([`given`]) before a key is written into it, not
/// after, and made, the builder's alone, where it is not there.
///
/// # Errors
///
/// A directory somebody else could write to, or whose lock cannot be taken;
/// a part of a set there; a set there whose key is not its certificate's; a
/// file that appeared while the lock was held, which something other than
/// atomos wrote and which is not written over; a directory or a file that
/// cannot be made or written; the vault's refusal.
fn secure_boot_laid<V>(
    directory: &Path,
    made: impl FnOnce() -> Result<(Laying, V), Error>,
    vaulted: impl FnOnce(V) -> Result<(), Error>,
) -> Result<bool, Error> {
    given(directory, &[])?;
    make(directory)?;
    let _lock = locked(
        &directory.join(SECURE_BOOT_LOCK),
        &format!("making the Secure Boot key set in {}", directory.display()),
        crate::vault::LOCK_WAIT,
    )?;
    match pair(directory)? {
        Pair::Whole(private, public) => {
            // Read as it is: the lock is this command's own.
            atomos_engine::secure_boot::Signer::new(private.expose_secret(), &public)
                .with_context(|| {
                    format!(
                        "{} and {} are no pair a build signs with",
                        directory.join(SECURE_BOOT_KEY).display(),
                        directory.join(SECURE_BOOT_CERTIFICATE).display()
                    )
                })?;
            return Ok(false);
        }
        Pair::Half { there, missing } => return Err(half_a_pair(&there, &missing)),
        Pair::Neither if is_further(directory) => {}
        Pair::Neither => no_machine_s_copy(directory)?,
    }
    let (laying, handed) = made()?;
    let mut files = vec![
        (SECURE_BOOT_KEY, laying.key.expose_secret(), 0o600),
        (SECURE_BOOT_CERTIFICATE, laying.certificate.as_str(), 0o644),
    ];
    if let Some((platform, key_exchange)) = &laying.enrolled {
        files.push((SECURE_BOOT_PLATFORM_CERTIFICATE, platform.as_str(), 0o644));
        files.push((
            SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE,
            key_exchange.as_str(),
            0o644,
        ));
    }
    let mut written: Vec<&str> = Vec::with_capacity(files.len());
    let mut laid = Ok(());
    for (file, contents, mode) in files {
        match keep_file(directory, file, contents, mode) {
            Ok(true) => written.push(file),
            Ok(false) => {
                laid = Err(anyhow::anyhow!(
                    "{} appeared while this command made the Secure Boot key set, under {}, \
                     which every atomos command that makes one holds: something else wrote \
                     it, and it is not written over. Look at what wrote it, then run the \
                     command again",
                    directory.join(file).display(),
                    directory.join(SECURE_BOOT_LOCK).display()
                ));
                break;
            }
            Err(error) => {
                laid = Err(error);
                break;
            }
        }
    }
    if let Err(refused) = laid.and_then(|()| vaulted(handed)) {
        // Taken back by their exact names: the files this laid, and no
        // other.
        for file in written {
            let _ = std::fs::remove_file(directory.join(file));
        }
        return Err(refused);
    }
    Ok(true)
}

/// Refused where the set's directory `directory` cannot hold a new Secure
/// Boot key set: one that cannot be trusted, or one that holds a file of a
/// set, which is never made over -- a machine whose firmware trusts its
/// certificates starts nothing signed with another (decision 0063).
///
/// # Errors
///
/// As said.
pub(crate) fn no_secure_boot_key(directory: &Path) -> Result<(), Error> {
    given(directory, &[])?;
    if let Some(found) = secure_boot_half(directory) {
        bail!(
            "{} is there: a Secure Boot key set, and a set is never made over one -- a machine \
             whose firmware trusts its certificates starts nothing signed with another \
             (decision 0063). Build with it",
            found.display()
        );
    }
    if is_further(directory) {
        return Ok(());
    }
    no_machine_s_copy(directory)
}

/// The first file of a Secure Boot key set that is in `directory` -- a
/// link, whatever it names, counted -- where one is there.
pub(crate) fn secure_boot_half(directory: &Path) -> Option<PathBuf> {
    SECURE_BOOT_FILES
        .iter()
        .map(|file| directory.join(file))
        .find(|path| there(path))
}

/// Refused where a machine's directory of the project's keys `directory`
/// holds a Secure Boot db key or its certificate ([`left_in_machines`]): a
/// new set is never made while one lies there, as every machine whose
/// firmware trusts its certificate would start nothing signed with the new
/// one.
fn no_machine_s_copy(directory: &Path) -> Result<(), Error> {
    let left = left_in_machines(directory)?;
    if left.is_empty() {
        return Ok(());
    }
    bail!(
        "no Secure Boot key set is made, as {}",
        moved_up(&left, directory)
    )
}

/// The Secure Boot db key files in a machine's directory of the project's
/// keys `directory` -- `secure-boot-db.key` and `secure-boot-db.crt`, found
/// by their names in each directory below it but a further set's, and never
/// read: where a project made before the key's one place (D-20261213-0062,
/// roadmap M8.52) kept a copy in every machine's own. Detected and said,
/// never moved (decision 0082).
///
/// # Errors
///
/// A directory that is there and cannot be listed.
fn left_in_machines(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let listing = || format!("listing {}", directory.display());
    let entries = match std::fs::read_dir(directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        listed => listed.with_context(listing)?,
    };
    let mut left = Vec::new();
    for entry in entries {
        let machine = entry.with_context(listing)?.path();
        if is_further(&machine) {
            continue;
        }
        left.extend(
            [SECURE_BOOT_KEY, SECURE_BOOT_CERTIFICATE]
                .iter()
                .map(|name| machine.join(name))
                .filter(|path| machine.is_dir() && there(path)),
        );
    }
    left.sort();
    Ok(left)
}

/// What is said of the db key files `left` in machines' directories: that
/// no build reads them, and to move them up into the project's keys
/// `directory`.
fn moved_up(left: &[PathBuf], directory: &Path) -> String {
    let named: Vec<String> = left.iter().map(|path| path.display().to_string()).collect();
    format!(
        "{} lies in a machine's directory, where nothing reads it: a project's db key is kept \
         once, in its keys, above its machines' own (D-20261213-0062). Move the pair the \
         machines' firmware trusts up into {}, and remove every other copy -- a new key would \
         start nothing on a machine that trusts the old one",
        named.join(", "),
        directory.display()
    )
}

/// What a machine's first PCR policy key is kept as, in its directory of
/// its project's keys (decision 0065): the key the vault's seal is sealed
/// to, its public half in every image's `.pcrpkey`.
pub(crate) const PCR_POLICY_KEY: &str = "pcr-policy.key";

/// What a machine's `ready` phase's PCR policy key is kept as, beside the
/// first (decision 0065): the key a person's wraps are sealed to, which
/// signs PCR 11 in the `ready` phase alone.
pub(crate) const PCR_POLICY_READY_KEY: &str = "pcr-policy-ready.key";

/// A machine's two PCR policy keys, by the files they are kept as: the
/// first's, then the `ready` phase's.
pub(crate) const PCR_POLICY_KEYS: [&str; 2] = [PCR_POLICY_KEY, PCR_POLICY_READY_KEY];

/// The keys a machine's images sign their PCR policy with (decision 0065):
/// [`PCR_POLICY_KEY`] and [`PCR_POLICY_READY_KEY`] in `directory`, each
/// RSA-2048 as PKCS #8 in PEM, read as every private key here is. Never made
/// here: a key made where the machine's was lost would ship an update no
/// installed machine opens what it sealed under, and nobody would be told
/// until it stopped at its next start, or a person could not sign in.
/// [`pcr_policy_keys_made`] makes them, asked.
///
/// # Errors
///
/// If either is not there, if the directory or a file cannot be trusted or
/// read, if a file is no such key, or if both files hold one key.
pub(crate) fn pcr_policy_keys(
    directory: &Path,
) -> Result<atomos_engine::pcr_policy::PolicyKeys, Error> {
    given(directory, &[])?;
    let moment = pcr_policy_key(directory, PCR_POLICY_KEY)?;
    let ready = pcr_policy_key(directory, PCR_POLICY_READY_KEY)?;
    atomos_engine::pcr_policy::PolicyKeys::new(moment, ready).with_context(|| {
        format!(
            "{} and {} in {}",
            PCR_POLICY_KEY,
            PCR_POLICY_READY_KEY,
            directory.display()
        )
    })
}

/// The PCR policy key kept as `file` in `directory`, one of
/// [`PCR_POLICY_KEYS`].
///
/// # Errors
///
/// As [`pcr_policy_keys`] for one key.
fn pcr_policy_key(
    directory: &Path,
    file: &str,
) -> Result<atomos_engine::pcr_policy::PolicyKey, Error> {
    let path = directory.join(file);
    let Some(contents) = private(&path)? else {
        if file == PCR_POLICY_KEY {
            bail!(
                "no PCR policy key `{file}` in {}: every image of the machine signs its PCR \
                 policy with it, and an installed machine opens its vault only under the key it \
                 sealed it to (decision 0065). Put the machine's key back. `atomos init` makes the \
                 first machine's; for a machine never installed, or one whose sealed secrets are \
                 to be opened by its recovery path once and sealed again, `atomos key create \
                 pcr-policy --machine <name>` makes the keys that are not there",
                directory.display()
            );
        }
        bail!(
            "no PCR policy key `{file}` in {}: every image of the machine signs its `ready` \
             phase's PCR policy with it, the key a person's data is to be sealed to (decision \
             0065). `atomos key create pcr-policy --machine <name>` makes it for a machine that \
             has none; one that was lost is put back, as nothing sealed to it opens under another",
            directory.display()
        );
    };
    atomos_engine::pcr_policy::PolicyKey::new(contents.expose_secret())
        .with_context(|| format!("{} is no PCR policy key", path.display()))
}

/// The PCR policy keys of [`PCR_POLICY_KEYS`] made and kept in `directory`,
/// each where it is not there and never over one that is: the files made,
/// in their order -- none where both were there, or another build kept
/// one meanwhile, which is then the key.
///
/// # Errors
///
/// If the directory is there and cannot be trusted, or a key cannot be
/// made or kept.
pub(crate) fn pcr_policy_keys_made(directory: &Path) -> Result<Vec<&'static str>, Error> {
    given(directory, &[])?;
    let mut made = Vec::new();
    for file in PCR_POLICY_KEYS {
        if unlinked(&directory.join(file))?.is_some() {
            continue;
        }
        let key =
            atomos_engine::pcr_policy::PolicyKey::generate().context("making a PCR policy key")?;
        let kept = keep_file(directory, file, key.private_pem()?.expose_secret(), 0o600)?;
        made.extend(kept.then_some(file));
    }
    Ok(made)
}

/// The PCR policy keys of [`PCR_POLICY_KEYS`] `directory` does not hold, in
/// their order: refused where it cannot be trusted, or where it holds both,
/// which are never replaced (decision 0065).
///
/// # Errors
///
/// As said.
pub(crate) fn missing_pcr_policy_keys(directory: &Path) -> Result<Vec<&'static str>, Error> {
    given(directory, &[])?;
    let mut missing = Vec::new();
    for file in PCR_POLICY_KEYS {
        if unlinked(&directory.join(file))?.is_none() {
            missing.push(file);
        }
    }
    if missing.is_empty() {
        bail!(
            "{} and {} are there, and a machine's PCR policy keys are never replaced: an \
             installed machine opens what it sealed only under the key it sealed it to \
             (decision 0065). Build with them",
            directory.join(PCR_POLICY_KEY).display(),
            directory.join(PCR_POLICY_READY_KEY).display()
        );
    }
    Ok(missing)
}

/// The PCR policy keys `directory` does not hold made in it, for `atomos key
/// create pcr-policy`: refused where it holds both, which are never
/// replaced -- and where another command kept one meanwhile, that is the
/// key. The files made.
///
/// # Errors
///
/// If both are there, or one could not be made or kept.
pub(crate) fn new_pcr_policy_keys(directory: &Path) -> Result<Vec<&'static str>, Error> {
    missing_pcr_policy_keys(directory)?;
    pcr_policy_keys_made(directory)
}

/// The private key at `path`, read as every one here is: a file of its own,
/// not a link, the builder's and readable by nobody else -- or `None` where
/// nothing is there.
///
/// # Errors
///
/// If it is there and cannot be trusted or read.
fn private(path: &Path) -> Result<Option<SecretString>, Error> {
    let Some(mut file) = unlinked(path)? else {
        return Ok(None);
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("reading the key at {}", path.display()))?;
    trusted(
        path,
        &metadata,
        atomos_syscall::process::geteuid(),
        0o077,
        "read",
    )?;
    Ok(Some(read_whole(&mut file, &metadata, path)?))
}

/// The private key `file` at `path`, as long as `metadata` says, read into
/// a buffer that never grows and kept as a secret text: a file longer than
/// it said is refused, never read into a buffer that moves.
///
/// # Errors
///
/// If it cannot be read whole, or is not text.
fn read_whole(
    file: &mut std::fs::File,
    metadata: &std::fs::Metadata,
    path: &Path,
) -> Result<SecretString, Error> {
    let reading = || format!("reading the key at {}", path.display());
    let length = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    let read = atomos_secret::whole(file, length).with_context(reading)?;
    let text = std::str::from_utf8(read.expose_secret())
        .map_err(|_| anyhow::anyhow!("{}: a private key is text, and this is not", reading()))?;
    Ok(SecretString::from(text))
}

/// The file at `path`, opened without following a link, or `None` if nothing
/// is there.
///
/// Opened rather than looked at first, so that what is checked is the file that
/// is read: a link put in its place between the two would otherwise be read
/// through.
fn unlinked(path: &Path) -> Result<Option<std::fs::File>, Error> {
    use atomos_syscall::fs::{Mode, OFlags};

    match atomos_syscall::fs::open(path, OFlags::RDONLY | OFlags::NOFOLLOW, Mode::empty()) {
        Ok(descriptor) => Ok(Some(std::fs::File::from(descriptor))),
        Err(atomos_syscall_process::Errno::NOENT) => Ok(None),
        Err(atomos_syscall_process::Errno::LOOP) => bail!(
            "{} is a link: a private key is kept as a file of its own, and a link would make \
             this build trust whatever it points at",
            path.display()
        ),
        Err(error) => Err(std::io::Error::from(error))
            .with_context(|| format!("reading the key at {}", path.display())),
    }
}

/// Refuse a key or its directory that somebody other than the builder owns,
/// or that the mode in `forbidden` lets others `may` -- read a key, write to
/// the directory.
fn trusted(
    path: &Path,
    metadata: &std::fs::Metadata,
    owner: atomos_syscall::process::Uid,
    forbidden: u32,
    may: &str,
) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt as _;

    if metadata.uid() != owner.as_raw() {
        bail!(
            "{} belongs to user {}, not to the one building ({}): a key somebody else could \
             have put there is a key the image would let in",
            path.display(),
            metadata.uid(),
            owner.as_raw()
        );
    }
    let mode = metadata.mode() & 0o777;
    if mode & forbidden != 0 {
        bail!(
            "{} can be {may} by others (mode {mode:o}), so the key material in it cannot be \
             trusted. `chmod {:o} {}` makes it the builder's alone",
            path.display(),
            mode & !forbidden,
            path.display()
        );
    }
    Ok(())
}

/// Write everything the build produced that is not already there.
///
/// Answers the paths written, in order, so that the one moment the operator has
/// a private key in their hands is a moment the build tells them about (§6a).
///
/// # Errors
///
/// If the directory or a file cannot be made. A file that is already there is
/// left exactly as it is — it is the key that was read and used again — unless
/// this build made that key: then something else put a file there since it
/// looked, and the image, which trusts the key this build made, must not be put
/// in place with nobody holding it.
pub(crate) fn keep(directory: &Path, material: &Material) -> Result<Vec<PathBuf>, Error> {
    if material.is_empty() {
        return Ok(Vec::new());
    }
    make(directory)?;

    let mut written = Vec::new();
    for (name, pair) in material.pairs() {
        let made_now = material.fresh().iter().any(|made| made == name);
        // The private half at 0600, and the public one beside it: a public key
        // is what gets pasted into somebody else's `authorized_keys`, and
        // having to open a private key file to read it out is how private keys
        // end up in places.
        for (file, contents, mode) in [
            (name.to_owned(), pair.private(), 0o600),
            (
                format!("{name}.pub"),
                &*format!("{}\n", pair.public()),
                0o644,
            ),
        ] {
            let path = directory.join(&file);
            if write(directory, &file, contents.as_bytes(), mode)? {
                written.push(path);
            } else if made_now {
                bail!(
                    "{} appeared while this build was making the key it names. The image \
                     trusts the key this build made, and nobody would have it, so the image \
                     is not put in place; another build at the same time is the likely \
                     cause",
                    path.display()
                );
            }
        }
    }
    Ok(written)
}

/// The public half of each server whose network has a peer the build makes a
/// pair for, by network: what the peer's file names (Q-158) -- from the keys
/// directory the build keeps its material in, or else from beside the
/// configuration, where the build that makes the key writes it.
///
/// # Errors
///
/// A server whose public half is in neither, which the peer's file could not
/// name.
pub(crate) fn servers_of_peers(
    directory: &Path,
    configuration: &Path,
    handed: &[crate::peers::Handed],
) -> Result<std::collections::BTreeMap<String, String>, Error> {
    let mut out = std::collections::BTreeMap::new();
    for network in handed.iter().map(|device| &device.network) {
        let file = format!("wireguard-{network}.pub");
        let public = [directory.join(&file), beside(configuration).join(&file)]
            .iter()
            .find_map(|path| std::fs::read_to_string(path).ok())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "{}: the access to {network:?} hands its devices a file that names this \
                     machine's public key, and {file} is neither in {} nor beside the \
                     configuration, though the vault holds the key: `atomos key rotate \
                     wireguard --of {network}` makes it anew and writes it there",
                    configuration.display(),
                    directory.display()
                )
            })?;
        out.insert(network.clone(), public.trim().to_owned());
    }
    Ok(out)
}

/// Make sure the material can be kept, before anything is built.
///
/// A key this build generates exists only in memory until it is written, and it
/// is written once the image is built, before the image is put in place: a
/// directory that turned out not to be writable then would cost the whole
/// build. So the directory is made and written to first — and a build that
/// cannot keep its material stops before it does anything else (§13: both
/// paths).
///
/// # Errors
///
/// If the directory cannot be made or written to.
pub(crate) fn ready(directory: &Path, wanted: &[Want]) -> Result<(), Error> {
    if wanted.is_empty() {
        return Ok(());
    }
    make(directory)?;
    let probe = directory.join(format!(".atomos-probe-{}", std::process::id()));
    std::fs::write(&probe, b"")
        .with_context(|| format!("{} cannot be written to", directory.display()))?;
    std::fs::remove_file(&probe).with_context(|| format!("removing {}", probe.display()))
}

/// One file of `contents` at `mode`, never over one that is there: the
/// internal CA's certificates and the keys that stay with the operator.
/// Answers whether it was written.
///
/// # Errors
///
/// If the directory or the file cannot be made.
pub(crate) fn keep_file(
    directory: &Path,
    file: &str,
    contents: &str,
    mode: u32,
) -> Result<bool, Error> {
    make(directory)?;
    write(directory, file, contents.as_bytes(), mode)
}

/// One file of `contents` at `mode`, in place of the one that is there: the
/// public part of what the project derives, made or made anew (M3.5). Whole
/// or not at all, by the one writer of every file atomos replaces
/// (`atomos_yaml_edit::replaced`) -- written beside it, synced, renamed
/// over it, and the directory synced; a file that is there keeps its mode
/// and owner, and a link in its place is refused.
///
/// # Errors
///
/// If the directory or the file cannot be made, or the rename fails.
pub(crate) fn replace_file(
    directory: &Path,
    file: &str,
    contents: &str,
    mode: u32,
) -> Result<(), Error> {
    make(directory)?;
    let path = directory.join(file);
    let writing = || format!("putting {} in place", path.display());
    let replacement = atomos_yaml_edit::Replacement::of(&path, Some(contents.to_owned()), mode)
        .with_context(writing)?;
    atomos_yaml_edit::replaced(&[replacement]).with_context(writing)
}

/// The directory, at 0700, made if it is not there.
pub(crate) fn make(directory: &Path) -> Result<(), Error> {
    use std::os::unix::fs::DirBuilderExt as _;

    if directory.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .with_context(|| format!("making {}", directory.display()))
}

/// One file `file` in `directory`, at the mode it must have, and only if it
/// is not there -- whole or not at all, and on the disk once it is said
/// written ([`replace`], [`Existing::Refused`]).
///
/// What is there is never replaced, so two builds at once cannot both keep
/// a key -- the second answers that it was not written, and reads the
/// first's -- and nobody reads a key half written, nor does a crash leave
/// an empty one. The directory is synced before this returns: the image
/// that trusts the key is put in place right after, and a crash between
/// the two must not keep the image and lose the key's name. Answers whether
/// it was written.
fn write(directory: &Path, file: &str, contents: &[u8], mode: u32) -> Result<bool, Error> {
    let path = directory.join(file);
    match replace(
        &path,
        Attributes::mode(mode),
        Existing::Refused,
        |mut written| written.write_all(contents),
    ) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error).with_context(|| format!("writing {}", path.display())),
    }
}

/// `directory` synced by the one directory sync (CONTRIBUTING.md §5d rule
/// 52): the names in it on the disk, as the files are.
///
/// # Errors
///
/// It cannot be opened or synced.
pub(crate) fn synced(directory: &Path) -> Result<(), Error> {
    directory_synced(Name::path(directory))
        .with_context(|| format!("syncing {}", directory.display()))
}

/// The lock file at `lock`, made where it is not there, taken: `flock(2)`,
/// exclusive, on the open file -- held while what it guards is read and
/// written, `doing` it, so that two commands at once never write over
/// what the other kept. Let go the moment it is dropped
/// ([`atomos_syscall_process::locked::Locked`]), whatever process carries a copy of its
/// descriptor, or when its command ends however it ends. Waited for by
/// the kernel's own wait in a thread of its own
/// ([`atomos_syscall_process::locked::Locked::exclusive_by`]) for `wait`
/// at most: a lock held past it is said rather than waited on for ever.
/// The command ends soon after: a wait given up leaves its thread blocked
/// until the holder lets go, and the lock let go at once then.
///
/// # Errors
///
/// The lock file cannot be opened or locked, another holds it past
/// `wait`, or no thread could be started to wait for it in -- each
/// naming it and what it guards.
pub(crate) fn locked(
    lock: &Path,
    doing: &str,
    wait: std::time::Duration,
) -> Result<atomos_syscall_process::locked::Locked, Error> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock)
        .with_context(|| format!("opening {}", lock.display()))?;
    waited(
        (file, lock),
        doing,
        wait,
        atomos_syscall_process::locked::Locked::exclusive_by,
    )
}

/// The lock file at `lock` taken shared, where it is there -- none made
/// where it is not, as a command that only reads makes no file: held while
/// what it guards is read, so that it is read as no command holding it
/// exclusive leaves it midway. Waited for as [`locked`] is. None where
/// the file is not there: no command ever took it.
///
/// # Errors
///
/// As [`locked`].
fn shared_if_there(
    lock: &Path,
    doing: &str,
    wait: std::time::Duration,
) -> Result<Option<atomos_syscall_process::locked::Locked>, Error> {
    let file = match std::fs::File::open(lock) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        opened => opened.with_context(|| format!("opening {}", lock.display()))?,
    };
    waited(
        (file, lock),
        doing,
        wait,
        atomos_syscall_process::locked::Locked::shared_by,
    )
    .map(Some)
}

/// How a lock file is taken, shared or exclusive, waited for until a
/// deadline.
type Take =
    fn(
        std::fs::File,
        std::time::Instant,
    )
        -> Result<atomos_syscall_process::locked::Locked, atomos_syscall_process::locked::Unwaited>;

/// The lock file `file`, opened at `lock`, taken by `take`: waited for by
/// the kernel's own wait for `wait` at most ([`locked`]).
///
/// # Errors
///
/// It cannot be locked, another holds it past `wait`, or no thread could
/// be started to wait for it in.
fn waited(
    (file, lock): (std::fs::File, &Path),
    doing: &str,
    wait: std::time::Duration,
    take: Take,
) -> Result<atomos_syscall_process::locked::Locked, Error> {
    match take(file, std::time::Instant::now() + wait) {
        Err(atomos_syscall_process::locked::Unwaited::Held(_)) => Err(anyhow::anyhow!(
            "{} is held by another command {doing}, and was not let go within {} seconds: a \
             lock is let go when its command ends, so one is still running -- let it finish, \
             or stop it, and run this again",
            lock.display(),
            wait.as_secs()
        )),
        // Taken, or not waited for: a thread refused said as such, not as a
        // lock held.
        waited => waited.with_context(|| format!("locking {}", lock.display())),
    }
}

/// The write bits of a directory of keys that mean somebody other than the
/// builder could write to it: others', and its group's where the group is
/// another than the builder's own -- `group`, the directory's, against
/// `own`, the builder's effective group.
fn forbidden_writers(group: u32, own: u32) -> u32 {
    if group == own { 0o002 } else { 0o022 }
}

#[cfg(test)]
pub(crate) mod tests {
    //! The directory, and the one thing that must never happen to it.

    use std::time::Duration;

    use atomos_engine::material::{Material, Want};
    use atomos_image::pcr::Phase;

    use super::{
        Error, SECURE_BOOT_CERTIFICATE, SECURE_BOOT_KEY, Set, beside, forbidden_writers, given,
        keep, left_in_machines, no_secure_boot_key, ready, secure_boot, secure_boot_made,
    };

    /// What `waiting` answers -- a lock's wait, run on a thread of its own
    /// -- with `held`, what holds the lock, let go while it runs: whether
    /// it asked before the lock was let go or after, it is answered by the
    /// kernel's own wait ([`atomos_syscall_process::locked::Locked::exclusive_by`])
    /// well before its deadline.
    pub(crate) fn let_go_while_waited<T: Send>(
        held: impl Sized,
        waiting: impl FnOnce() -> T + Send,
    ) -> T {
        std::thread::scope(|scope| {
            let waiter = scope.spawn(waiting);
            drop(held);
            waiter.join().expect("the waiter")
        })
    }

    #[test]
    fn a_lock_held_past_its_wait_is_said_and_one_let_go_while_waited_for_is_taken() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let lock = temporary.path().join("lock");
        let held = super::locked(&lock, "doing it", Duration::ZERO).expect("taken");
        // Held past the wait: said once it is over.
        let said = atomos_error::said(
            super::locked(&lock, "doing it", Duration::ZERO)
                .expect_err("held")
                .as_ref(),
        );
        assert!(
            said.starts_with(&format!(
                "{} is held by another command doing it, and was not let go within 0 seconds",
                lock.display()
            )),
            "{said}"
        );
        // Let go while the second waits for it: taken as it is let go.
        let_go_while_waited(held, || {
            super::locked(
                &lock,
                "doing it",
                atomos_testkit::timeout::Timeout::Answer.duration(),
            )
        })
        .expect("taken once let go");
    }

    /// A directory of its own per test, not made yet: `keys` in a temporary
    /// directory, which is gone again afterwards.
    struct Directory {
        path: std::path::PathBuf,
        _temporary: tempfile::TempDir,
    }

    impl Directory {
        fn new(name: &str) -> Self {
            let temporary = tempfile::Builder::new()
                .prefix(&format!("atomos-keys-{name}-"))
                .tempdir()
                .expect("a directory of the test's own");
            Self {
                path: temporary.path().join("keys"),
                _temporary: temporary,
            }
        }
    }

    fn wanted() -> Vec<Want> {
        vec![Want {
            name: "ssh-nick".to_owned(),
            comment: "nick@gw".to_owned(),
            kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
        }]
    }

    fn mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path)
            .expect("it is there")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn a_directory_that_cannot_keep_a_key_stops_the_build_before_it_starts() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = Directory::new("unwritable");
        std::fs::create_dir_all(&directory.path).expect("made");
        std::fs::set_permissions(&directory.path, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let refused = ready(&directory.path, &wanted());
        std::fs::set_permissions(&directory.path, std::fs::Permissions::from_mode(0o700))
            .expect("writable again, so it can be removed");
        let said = format!("{:#}", refused.expect_err("refused"));
        assert!(said.contains("cannot be written to"), "{said}");
    }

    #[test]
    fn a_directory_is_made_ready_only_for_material_and_left_as_it_was() {
        let none = Directory::new("not-needed");
        ready(&none.path, &[]).expect("nothing wanted");
        assert!(!none.path.exists(), "no material, no directory");

        let some = Directory::new("needed");
        ready(&some.path, &wanted()).expect("ready");
        assert_eq!(mode(&some.path), 0o700);
        assert_eq!(
            std::fs::read_dir(&some.path).expect("readable").count(),
            0,
            "and nothing left in it by the check"
        );
    }

    #[test]
    fn a_machine_s_vault_left_beside_its_keys_is_refused_and_not_read() {
        // Q-489 with decision 0082: the project's vault is the only one; a
        // machine's vault an atomos before kept in the keys directory is
        // named, with what to do, and the directory otherwise taken as it is.
        let directory = Directory::new("left");
        private_dir(&directory);
        super::no_machine_vault(&directory.path).expect("none there");
        std::fs::write(directory.path.join("vault"), "atomos vault\n").expect("left");
        let said = format!(
            "{:#}",
            super::no_machine_vault(&directory.path).expect_err("refused")
        );
        assert!(
            said.contains("the machine's own vault as an atomos before kept it")
                && said.contains("(Q-489)")
                && said.contains("(decision 0082)")
                && said.contains("move it away"),
            "{said}"
        );
    }

    /// Verifies: REQ-SIGN-81. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_pcr_policy_keys_are_made_only_where_asked_and_never_over_one() {
        // Decision 0065: a machine's own two RSA-2048 keys, the first and the
        // `ready` phase's, each the builder's alone, and the same keys at
        // every build after. A build never makes one where it is missing --
        // an update signed with another key strands every installed machine
        // at its next start, or every person at the next sign-in -- but says
        // how one is made, naming the file; asked for them where both are,
        // it is refused.
        let directory = Directory::new("pcr-policy");
        let said = format!(
            "{:#}",
            super::pcr_policy_keys(&directory.path).expect_err("none there")
        );
        assert!(
            said.starts_with("no PCR policy key `pcr-policy.key` in "),
            "{said}"
        );
        assert!(
            said.contains("opens its vault only under the key"),
            "{said}"
        );
        assert!(said.contains("Put the machine's key back"), "{said}");
        assert!(
            said.contains("`atomos key create pcr-policy --machine <name>` makes the keys"),
            "{said}"
        );
        assert!(said.contains("`atomos init`"), "{said}");
        for file in super::PCR_POLICY_KEYS {
            assert!(!directory.path.join(file).exists(), "{file} made");
        }

        assert_eq!(
            super::new_pcr_policy_keys(&directory.path).expect("made"),
            super::PCR_POLICY_KEYS
        );
        assert_eq!(
            super::PCR_POLICY_KEYS,
            ["pcr-policy.key", "pcr-policy-ready.key"]
        );
        assert_eq!(mode(&directory.path), 0o700);
        let kept = super::PCR_POLICY_KEYS.map(|file| {
            let path = directory.path.join(file);
            assert_eq!(mode(&path), 0o600, "{file}");
            let kept = std::fs::read_to_string(&path).expect("kept");
            assert!(kept.starts_with("-----BEGIN PRIVATE KEY-----"), "{file}");
            kept
        });
        let made = prints(&directory.path);
        assert_eq!(prints(&directory.path), made);
        assert_ne!(made[0], made[1], "two keys");
        // Made again where both are: refused naming both, the keys as they
        // were.
        let said = format!(
            "{:#}",
            super::new_pcr_policy_keys(&directory.path).expect_err("both are there")
        );
        assert!(
            said.contains("pcr-policy.key and ")
                && said.contains("pcr-policy-ready.key are there")
                && said.contains("are never replaced"),
            "{said}"
        );
        assert_eq!(
            super::pcr_policy_keys_made(&directory.path).expect("kept"),
            Vec::<&str>::new()
        );
        for (file, kept) in super::PCR_POLICY_KEYS.iter().zip(&kept) {
            assert_eq!(
                &std::fs::read_to_string(directory.path.join(file)).expect("kept"),
                kept
            );
        }
    }

    /// The fingerprints of the two PCR policy keys in `directory`, the
    /// first's and the `ready` phase's.
    fn prints(directory: &std::path::Path) -> [[u8; 32]; 2] {
        let keys = super::pcr_policy_keys(directory).expect("read");
        [Phase::Moment, Phase::Ready].map(|phase| keys.key(phase).fingerprint().expect("a print"))
    }

    /// Verifies: REQ-SIGN-81. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_lost_pcr_policy_key_is_made_alone_and_one_unfit_is_refused() {
        // Decision 0065: of a machine's two PCR policy keys, one lost is made
        // again alone, beside the other as it was; one key kept as both, one
        // others may read, one that is no key and a link are each refused.
        use std::os::unix::fs::PermissionsExt as _;
        let directory = Directory::new("pcr-policy-lost");
        super::new_pcr_policy_keys(&directory.path).expect("made");
        let made = prints(&directory.path);
        let first =
            std::fs::read_to_string(directory.path.join(super::PCR_POLICY_KEY)).expect("kept");
        // The `ready` phase's key lost: a build is refused naming it, and the
        // one made is that one alone, beside the first as it was.
        let ready = directory.path.join(super::PCR_POLICY_READY_KEY);
        std::fs::remove_file(&ready).expect("lost");
        let said = format!(
            "{:#}",
            super::pcr_policy_keys(&directory.path).expect_err("no ready key")
        );
        assert!(
            said.starts_with("no PCR policy key `pcr-policy-ready.key` in ")
                && said.contains("the key a person's data is to be sealed to")
                && said.contains(
                    "`atomos key create pcr-policy --machine <name>` makes it for a machine that \
                     has none"
                ),
            "{said}"
        );
        assert_eq!(
            super::missing_pcr_policy_keys(&directory.path).expect("one missing"),
            [super::PCR_POLICY_READY_KEY]
        );
        assert_eq!(
            super::new_pcr_policy_keys(&directory.path).expect("made"),
            [super::PCR_POLICY_READY_KEY]
        );
        let again = prints(&directory.path);
        assert_eq!(again[0], made[0], "the first key as it was");
        assert_ne!(again[1], made[1], "a new `ready` key");
        // One key kept as both: refused, naming both files.
        std::fs::remove_file(&ready).expect("removed");
        super::keep_file(&directory.path, super::PCR_POLICY_READY_KEY, &first, 0o600)
            .expect("kept");
        let said = format!(
            "{:#}",
            super::pcr_policy_keys(&directory.path).expect_err("one key twice")
        );
        assert!(
            said.starts_with("pcr-policy.key and pcr-policy-ready.key in ")
                && said.contains("a key of its own signs the `ready` phase"),
            "{said}"
        );
        // Another machine's are other keys.
        let other = Directory::new("pcr-policy-other");
        assert_eq!(
            super::pcr_policy_keys_made(&other.path).expect("made"),
            super::PCR_POLICY_KEYS
        );
        let others = prints(&other.path);
        assert!(others.iter().all(|print| !made.contains(print)));
        // One others may read is not trusted; one that is no key is said.
        let path = directory.path.join(super::PCR_POLICY_KEY);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let said = format!(
            "{:#}",
            super::pcr_policy_keys(&directory.path).expect_err("read by others")
        );
        assert!(said.contains("can be read by others"), "{said}");
        std::fs::remove_file(&path).expect("removed");
        super::keep_file(&directory.path, super::PCR_POLICY_KEY, "not a key\n", 0o600)
            .expect("kept");
        let said = format!(
            "{:#}",
            super::pcr_policy_keys(&directory.path).expect_err("no key")
        );
        assert!(said.contains("is no PCR policy key"), "{said}");
        assert!(said.contains("not a private key"), "{said}");
        // A link where it belongs is not followed, nor made over, nor
        // counted as missing.
        std::fs::remove_file(&path).expect("removed");
        std::os::unix::fs::symlink("elsewhere", &path).expect("a link");
        for said in [
            format!(
                "{:#}",
                super::pcr_policy_keys_made(&directory.path).expect_err("a link")
            ),
            format!(
                "{:#}",
                super::missing_pcr_policy_keys(&directory.path).expect_err("a link")
            ),
        ] {
            assert!(said.contains("is a link"), "{said}");
        }
    }

    #[test]
    fn a_file_is_kept_whole_beside_nothing_of_its_making_or_not_at_all() {
        // Written beside its place and linked into it: what is there is the
        // whole file, nothing of the writing is left beside it, and a name
        // that cannot be had leaves nothing either.
        let directory = Directory::new("whole");
        assert!(super::keep_file(&directory.path, "kept", "all of it\n", 0o600).expect("kept"));
        assert!(!super::keep_file(&directory.path, "kept", "another\n", 0o600).expect("kept"));
        super::replace_file(&directory.path, "replaced", "first\n", 0o644).expect("replaced");
        super::replace_file(&directory.path, "replaced", "second\n", 0o644).expect("replaced");
        let mut names: Vec<String> = std::fs::read_dir(&directory.path)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, ["kept", "replaced"]);
        assert_eq!(
            std::fs::read_to_string(directory.path.join("kept")).expect("read"),
            "all of it\n"
        );
        assert_eq!(
            std::fs::read_to_string(directory.path.join("replaced")).expect("read"),
            "second\n"
        );
        assert_eq!(mode(&directory.path.join("replaced")), 0o644);
        // A name longer than a directory holds: refused naming it, nothing
        // left -- the file beside it has a short name of its own.
        let long = "k".repeat(256);
        let said = format!(
            "{:#}",
            super::keep_file(&directory.path, &long, "a key\n", 0o600).expect_err("too long")
        );
        assert!(said.starts_with(&format!("writing {}", directory.path.join(&long).display())));
        let said = format!(
            "{:#}",
            super::replace_file(&directory.path, &long, "a key\n", 0o600).expect_err("too long")
        );
        assert!(said.starts_with("putting "), "{said}");
        assert_eq!(
            std::fs::read_dir(&directory.path).expect("listed").count(),
            2
        );
    }

    #[test]
    fn the_material_of_a_configuration_sits_beside_it() {
        // The same reasoning as the vault: it belongs to the machine the
        // configuration describes, not to wherever the last image was written.
        assert_eq!(
            beside(std::path::Path::new("/srv/office-gateway.atomos.yaml")),
            std::path::Path::new("/srv/office-gateway.atomos.keys")
        );
    }

    #[test]
    fn a_first_build_finds_nothing_and_says_so_without_complaining() {
        let directory = Directory::new("first");
        assert!(
            given(&directory.path, &wanted())
                .expect("an absent directory is not an error")
                .is_empty()
        );
    }

    #[test]
    fn what_was_written_is_what_comes_back() {
        let directory = Directory::new("roundtrip");
        let material = Material::produced(&wanted(), &super::Given::new()).expect("a key");
        let written = keep(&directory.path, &material).expect("it is written");
        assert_eq!(written.len(), 2, "the private half and the public one");

        let read_back = given(&directory.path, &wanted()).expect("it is read");
        let (name, pair) = material.pairs().next().expect("one pair");
        assert_eq!(read_back[name].expose_secret(), pair.private());
    }

    #[test]
    fn a_private_key_is_readable_by_its_owner_and_nobody_else() {
        let directory = Directory::new("modes");
        let material = Material::produced(&wanted(), &super::Given::new()).expect("a key");
        keep(&directory.path, &material).expect("it is written");

        assert_eq!(mode(&directory.path), 0o700, "and so is the directory");
        assert_eq!(mode(&directory.path.join("ssh-nick")), 0o600);
        assert_eq!(
            mode(&directory.path.join("ssh-nick.pub")),
            0o644,
            "the public half is public: it gets pasted into other machines"
        );
    }

    #[test]
    fn a_key_that_is_already_there_is_left_exactly_as_it_is() {
        // The property everything else here exists for. The operator has the
        // only copy; a build that replaced it would end the machine's life as
        // something anybody can log into.
        let directory = Directory::new("never-overwritten");
        let first = Material::produced(&wanted(), &super::Given::new()).expect("a key");
        keep(&directory.path, &first).expect("it is written");
        let on_disk = std::fs::read(directory.path.join("ssh-nick")).expect("it is there");

        // A second build that made a new key anyway -- which is what would
        // happen if somebody moved the directory and put it back, or if two
        // builds ran at once. The key on disk stays, and the build stops: its
        // image trusts the key it made, which nobody would have.
        let second = Material::produced(&wanted(), &super::Given::new()).expect("another key");
        let said = format!("{:#}", keep(&directory.path, &second).expect_err("refused"));
        assert!(said.contains("not put in place"), "{said}");
        assert_eq!(
            std::fs::read(directory.path.join("ssh-nick")).expect("still there"),
            on_disk
        );

        // A build that read the key and used it again writes nothing, and
        // that is not an error.
        let given = given(&directory.path, &wanted()).expect("it is read");
        let again = Material::produced(&wanted(), &given).expect("the same key");
        assert_eq!(
            keep(&directory.path, &again).expect("kept"),
            Vec::<std::path::PathBuf>::new()
        );
    }

    #[test]
    fn a_link_where_a_key_belongs_is_not_followed() {
        // A dangling link read as "nothing there" made a fresh key the
        // writer then could not write; one that points somewhere would have
        // made the build trust whatever it points at.
        let directory = Directory::new("link");
        std::fs::create_dir_all(&directory.path).expect("made");
        std::os::unix::fs::symlink("/nonexistent/key", directory.path.join("ssh-nick"))
            .expect("a link");
        let said = format!(
            "{:#}",
            given(&directory.path, &wanted()).expect_err("refused")
        );
        assert!(said.contains("is a link"), "{said}");
    }

    #[test]
    fn a_key_or_directory_others_can_touch_is_not_trusted() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = Directory::new("open");
        let material = Material::produced(&wanted(), &super::Given::new()).expect("a key");
        keep(&directory.path, &material).expect("it is written");

        let key = directory.path.join("ssh-nick");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("opened");
        let said = format!(
            "{:#}",
            given(&directory.path, &wanted()).expect_err("refused")
        );
        assert!(said.contains("can be read by others"), "{said}");
        assert!(said.contains("chmod 600"), "and says how: {said}");

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("closed");
        std::fs::set_permissions(&directory.path, std::fs::Permissions::from_mode(0o777))
            .expect("opened");
        let said = format!(
            "{:#}",
            given(&directory.path, &wanted()).expect_err("refused")
        );
        std::fs::set_permissions(&directory.path, std::fs::Permissions::from_mode(0o700))
            .expect("closed again");
        assert!(said.contains("can be written to by others"), "{said}");
    }

    #[test]
    fn a_directory_its_own_group_may_write_to_is_trusted_and_another_group_is_not() {
        // A umask of 002 with a group per user leaves every directory
        // writable by that group, which is the builder alone; any other group
        // is other people.
        use std::os::unix::fs::PermissionsExt as _;
        let directory = Directory::new("group");
        let material = Material::produced(&wanted(), &super::Given::new()).expect("a key");
        keep(&directory.path, &material).expect("it is written");
        let mode = |bits| {
            std::fs::set_permissions(&directory.path, std::fs::Permissions::from_mode(bits))
                .expect("chmod");
        };

        mode(0o770);
        given(&directory.path, &wanted()).expect("its own group is the builder");
        mode(0o702);
        let said = format!(
            "{:#}",
            given(&directory.path, &wanted()).expect_err("refused")
        );
        assert!(said.contains("can be written to by others"), "{said}");
        mode(0o700);
    }

    #[test]
    fn another_group_s_write_bit_is_forbidden_and_the_builder_s_own_is_not() {
        // Decided apart from the directory, so that it is held on every
        // machine: a directory given to another group needs a builder in
        // two groups, which a machine that tests need not have, and a test
        // that only ran where it had one was a skip that read as a pass
        // (the review of 2026-12-21).
        assert_eq!(forbidden_writers(1000, 1000), 0o002);
        assert_eq!(forbidden_writers(27, 1000), 0o022);
        // The group's bit alone is the difference.
        assert_eq!(
            forbidden_writers(27, 1000) & !forbidden_writers(1000, 1000),
            0o020
        );
    }

    #[test]
    fn a_public_half_without_its_private_half_stops_the_build_before_it_starts() {
        let directory = Directory::new("orphan");
        std::fs::create_dir_all(&directory.path).expect("made");
        std::fs::write(
            directory.path.join("ssh-nick.pub"),
            "ssh-ed25519 AAAA old\n",
        )
        .expect("written");
        let said = format!(
            "{:#}",
            given(&directory.path, &wanted()).expect_err("refused")
        );
        assert!(said.contains("private half is gone"), "{said}");
    }

    #[test]
    fn a_configuration_that_needs_no_material_leaves_no_directory() {
        // Most machines. An empty directory beside every configuration would be
        // a thing to explain, and there is nothing to keep in it.
        let directory = Directory::new("none");
        let nothing = Material::produced(&[], &super::Given::new()).expect("nothing to make");
        assert_eq!(
            keep(&directory.path, &nothing).expect("nothing to write"),
            Vec::<std::path::PathBuf>::new()
        );
        assert!(!directory.path.exists());
    }

    fn private_dir(directory: &Directory) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir_all(&directory.path).expect("made");
        std::fs::set_permissions(&directory.path, std::fs::Permissions::from_mode(0o700))
            .expect("the builder's alone");
    }

    #[test]
    fn the_secure_boot_key_is_both_halves_always_and_the_builder_s_alone() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = Directory::new("secure-boot");
        private_dir(&directory);
        let (key, certificate) = (
            directory.path.join("secure-boot-db.key"),
            directory.path.join("secure-boot-db.crt"),
        );
        // What makes the key, as the caller says it: asked for only where
        // the key is not there.
        let made_by = || "`atomos key create secure-boot` makes it".to_owned();
        let unasked = || -> String { panic!("asked what makes a key that is there") };
        // Neither: nothing is built unsigned, and what makes it is said.
        let said = format!(
            "{:#}",
            secure_boot(&directory.path, made_by).expect_err("neither")
        );
        assert_eq!(
            said,
            format!(
                "no Secure Boot db key in {}, the project's keys: every machine starts under \
                 Secure Boot, signed by its key set's db key, and nothing is built unsigned \
                 (Q-405, decision 0063, crypto-policy section 3.6), so `secure-boot-db.key` and \
                 `secure-boot-db.crt` belong there. `atomos key create secure-boot` makes it",
                directory.path.display()
            )
        );
        // A certificate without its key signs nothing either: half a pair,
        // said with the way out.
        std::fs::write(&certificate, "the certificate").expect("written");
        let said = format!(
            "{:#}",
            secure_boot(&directory.path, made_by).expect_err("half")
        );
        assert_eq!(said, half(&certificate, &key));
        std::fs::write(&key, "the key").expect("written");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("a mode");
        let (held, said_with) = secure_boot(&directory.path, unasked).expect("both");
        assert_eq!(
            (held.expose_secret(), said_with.as_str()),
            ("the key", "the certificate")
        );
        // Readable by others: not trusted.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("a mode");
        let said = format!(
            "{:#}",
            secure_boot(&directory.path, unasked).expect_err("readable")
        );
        assert!(
            said.starts_with(&format!(
                "{} can be read by others (mode 644)",
                key.display()
            )),
            "{said}"
        );
        // The key without its certificate.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("a mode");
        std::fs::remove_file(&certificate).expect("removed");
        let said = format!(
            "{:#}",
            secure_boot(&directory.path, unasked).expect_err("no certificate")
        );
        assert_eq!(said, half(&key, &certificate));
        // A certificate that cannot be read is said as that.
        std::fs::create_dir(&certificate).expect("a directory in its place");
        let said = format!(
            "{:#}",
            secure_boot(&directory.path, unasked).expect_err("no file")
        );
        assert!(
            said.starts_with(&format!(
                "reading {}, the certificate of the db key beside it",
                certificate.display()
            )),
            "{said}"
        );
    }

    /// The refusal of a part of a Secure Boot key set, `there` without
    /// `missing`, word for word: which half is there and which is not, and
    /// the way out, which the person takes and atomos never does.
    fn half(there: &std::path::Path, missing: &std::path::Path) -> String {
        format!(
            "{there} is there and {missing} is not: a part of a Secure Boot key set, which no \
             build signs with, and which atomos neither makes whole nor makes a new set over. \
             If nothing has been signed with it yet -- a first `atomos init` stopped before it \
             ended -- delete the set's files that are there and run the command again; \
             otherwise restore {missing} from your backup",
            there = there.display(),
            missing = missing.display()
        )
    }

    /// A db key and its self-signed certificate of the test's own, as an
    /// atomos before the key sets made a project's one pair (decision
    /// 0063): an RSA-2048 key, PKCS #8, and its certificate, both in PEM,
    /// and no PK or KEK beside them.
    pub(crate) fn a_pair_made_before_the_sets() -> (atomos_secret::SecretString, String) {
        use atomos_cryptography::certificate::Issuer;
        use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
        use atomos_cryptography::policy::keys::KeyKind;

        let key = PrivateKey::made(KeyKind::probe(Kind::Rsa(RsaBits::B2048))).expect("a key");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let now = i64::try_from(now).expect("in range");
        let certificate = atomos_pki::profile::issue(
            &atomos_pki::profile::Profile::SecureBootSigner {
                name: "atomos test db",
            },
            &key.public().expect("its public half"),
            Issuer::Itself(&key),
            now,
            now + 86_400,
        )
        .expect("signed");
        (key.pem().expect("PKCS #8"), certificate.pem().expect("PEM"))
    }

    #[test]
    fn makers_at_once_lay_one_pair_and_every_one_reads_that_pair() {
        // Two `atomos init`s at once, or a `key create` beside one: each
        // has made a pair before it looks, and they look at one moment. One
        // pair is laid, whole, one maker's own; every other finds it and
        // reads both its halves -- each build after signs with the one pair.
        // Without the lock, each finds nothing and lays its halves beside
        // another's: more than one says it laid a pair, or one fails.
        let directory = Directory::new("at-once");
        private_dir(&directory);
        let pairs: Vec<_> = (0..8).map(|_| a_pair_made_before_the_sets()).collect();
        let start = std::sync::Barrier::new(pairs.len());
        let made: Vec<(bool, String)> = std::thread::scope(|all| {
            let makers: Vec<_> = pairs
                .iter()
                .map(|(key, certificate)| {
                    let (start, directory) = (&start, &directory.path);
                    all.spawn(move || {
                        start.wait();
                        let laid = super::secure_boot_laid(
                            directory,
                            || {
                                Ok((
                                    super::Laying {
                                        key: key.expose_secret().into(),
                                        certificate: certificate.clone(),
                                        enrolled: None,
                                    },
                                    (),
                                ))
                            },
                            |()| Ok(()),
                        )
                        .unwrap_or_else(|error| {
                            panic!("laid or found: {}", atomos_error::said(error.as_ref()))
                        });
                        (
                            laid,
                            secure_boot(directory, String::new).expect("the pair").1,
                        )
                    })
                })
                .collect();
            makers
                .into_iter()
                .map(|maker| maker.join().expect("a maker"))
                .collect()
        });
        assert_eq!(made.iter().filter(|(laid, _)| *laid).count(), 1, "{made:?}");
        let (key, certificate) = secure_boot(&directory.path, String::new).expect("one pair");
        atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
            .expect("a pair a build signs with");
        assert!(
            pairs
                .iter()
                .any(|(own, its)| own.expose_secret() == key.expose_secret() && *its == certificate),
            "one maker's own pair, whole"
        );
        assert!(
            made.iter().all(|(_, read)| *read == certificate),
            "{made:?}"
        );
    }

    #[test]
    fn a_pair_another_lays_meanwhile_is_never_written_over() {
        // Something that takes no lock -- a copy, a person -- lays a pair
        // while a maker holds it and makes its own: the maker's halves are
        // not written over it, and that is said. A write that replaced
        // would leave the maker's key where the other's was.
        use std::os::unix::fs::PermissionsExt as _;

        let directory = Directory::new("meanwhile");
        private_dir(&directory);
        let (key, certificate) = (
            directory.path.join(SECURE_BOOT_KEY),
            directory.path.join(SECURE_BOOT_CERTIFICATE),
        );
        let (theirs, own) = (a_pair_made_before_the_sets(), a_pair_made_before_the_sets());
        let said = super::secure_boot_laid(
            &directory.path,
            || {
                std::fs::write(&key, theirs.0.expose_secret()).expect("their key");
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
                    .expect("its own");
                std::fs::write(&certificate, &theirs.1).expect("their certificate");
                Ok((
                    super::Laying {
                        key: own.0,
                        certificate: own.1,
                        enrolled: None,
                    },
                    (),
                ))
            },
            |()| Ok(()),
        )
        .map_err(|error| atomos_error::said(error.as_ref()))
        .expect_err("laid meanwhile");
        assert_eq!(
            said,
            format!(
                "{} appeared while this command made the Secure Boot key set, under {}, which \
                 every atomos command that makes one holds: something else wrote it, and it is \
                 not written over. Look at what wrote it, then run the command again",
                key.display(),
                directory.path.join(super::SECURE_BOOT_LOCK).display()
            )
        );
        let (kept, kept_with) = secure_boot(&directory.path, String::new).expect("theirs");
        assert_eq!(
            (kept.expose_secret(), kept_with.as_str()),
            (theirs.0.expose_secret(), theirs.1.as_str()),
            "their pair, as they laid it"
        );
    }

    #[test]
    fn half_a_pair_left_by_a_stop_is_said_with_the_way_out_and_never_made_whole() {
        // A stop between the pair's two writes -- the key laid, the
        // certificate not -- leaves half a pair. The next command that makes
        // the pair, and the next build that reads it, say which half is
        // there and the way out; neither makes it whole, nor a new pair over
        // it, nor removes anything.
        use std::os::unix::fs::PermissionsExt as _;

        let directory = Directory::new("stopped");
        private_dir(&directory);
        let (key, certificate) = (
            directory.path.join(SECURE_BOOT_KEY),
            directory.path.join(SECURE_BOOT_CERTIFICATE),
        );
        let (laid, _) = a_pair_made_before_the_sets();
        std::fs::write(&key, laid.expose_secret()).expect("the key, laid first");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("its own");
        for said in [
            secure_boot_made(&directory.path, ("test", Set::Rsa2048), |_| Ok(()))
                .expect_err("half"),
            secure_boot(&directory.path, String::new).expect_err("half"),
        ] {
            assert_eq!(format!("{said:#}"), half(&key, &certificate));
        }
        assert_eq!(
            std::fs::read_to_string(&key).expect("still there"),
            laid.expose_secret(),
            "the half there, untouched"
        );
        assert!(!certificate.exists(), "nothing made whole");
        // The other half alone, as a lost key leaves it.
        std::fs::remove_file(&key).expect("removed");
        std::fs::write(&certificate, "the certificate").expect("written");
        for said in [
            secure_boot_made(&directory.path, ("test", Set::Rsa2048), |_| Ok(()))
                .expect_err("half"),
            secure_boot(&directory.path, String::new).expect_err("half"),
        ] {
            assert_eq!(format!("{said:#}"), half(&certificate, &key));
        }
        assert!(!key.exists(), "no new key over it");
        // A pair whose key is not its certificate's is not taken either.
        let (other, _) = a_pair_made_before_the_sets();
        let (_, its) = a_pair_made_before_the_sets();
        std::fs::write(&key, other.expose_secret()).expect("a key");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("its own");
        std::fs::write(&certificate, its).expect("another's certificate");
        let said = format!(
            "{:#}",
            secure_boot_made(&directory.path, ("test", Set::Rsa2048), |_| Ok(()))
                .expect_err("mixed")
        );
        assert!(
            said.starts_with(&format!(
                "{} and {} are no pair a build signs with: ",
                key.display(),
                certificate.display()
            )),
            "{said}"
        );
    }

    /// The second of the pair's two writes, as a maker does it, and the
    /// lock it holds let go after: what [`let_go_while_waited`] lets go.
    struct Laying<'a> {
        /// Where the certificate is written.
        certificate: &'a std::path::Path,
        /// What it is written with.
        contents: &'a str,
        /// The maker's lock, let go once the certificate is written.
        _held: atomos_syscall_process::locked::Locked,
    }

    impl Drop for Laying<'_> {
        fn drop(&mut self) {
            std::fs::write(self.certificate, self.contents).expect("the second half");
        }
    }

    #[test]
    fn a_pair_being_laid_is_read_whole_once_its_lock_is_let_go_and_never_said_half() {
        // A build reads the project's keys while `atomos init` lays the
        // pair, between its two writes: the key there, its certificate not
        // yet, the lock held. The build waits for the lock and reads the
        // whole pair; it never tells the person to delete a key being made
        // (finding folds2-dblock-1). Held past the build's wait, the lock
        // is said, not the half; the maker writes the certificate and lets
        // go while the build waits: the build reads the whole pair.
        use std::os::unix::fs::PermissionsExt as _;

        let directory = Directory::new("being-laid");
        private_dir(&directory);
        let (key, certificate) = (
            directory.path.join(SECURE_BOOT_KEY),
            directory.path.join(SECURE_BOOT_CERTIFICATE),
        );
        let lock = directory.path.join(super::SECURE_BOOT_LOCK);
        let (laid, its) = a_pair_made_before_the_sets();
        let held = super::locked(&lock, "laying it", Duration::ZERO).expect("taken");
        std::fs::write(&key, laid.expose_secret()).expect("the first half");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("its own");
        let laying = Laying {
            certificate: &certificate,
            contents: &its,
            _held: held,
        };
        let said = super::secure_boot_waited(&directory.path, String::new, Duration::ZERO)
            .expect_err("held");
        let said = atomos_error::said(said.as_ref());
        assert!(
            said.starts_with(&format!(
                "{} is held by another command making the Secure Boot key set in {}, and was \
                 not let go within 0 seconds",
                lock.display(),
                directory.path.display()
            )),
            "{said}"
        );
        let (read, read_with) = let_go_while_waited(laying, || {
            super::secure_boot_waited(
                &directory.path,
                String::new,
                atomos_testkit::timeout::Timeout::Answer.duration(),
            )
            .map_err(|error| atomos_error::said(error.as_ref()))
        })
        .expect("the whole pair");
        assert_eq!(
            (read.expose_secret(), read_with.as_str()),
            (laid.expose_secret(), its.as_str()),
            "the pair as it was laid"
        );
        // Half a pair no command lays -- its lock free, or never taken -- is
        // said at once, with its way out, and a read makes no lock file.
        std::fs::remove_file(&certificate).expect("lost");
        let said = super::secure_boot_waited(&directory.path, String::new, Duration::ZERO)
            .expect_err("half");
        assert_eq!(atomos_error::said(said.as_ref()), half(&key, &certificate));
        std::fs::remove_file(&lock).expect("removed");
        let said = super::secure_boot_waited(&directory.path, String::new, Duration::ZERO)
            .expect_err("half");
        assert_eq!(atomos_error::said(said.as_ref()), half(&key, &certificate));
        assert!(!lock.exists(), "a read makes no lock");
    }

    #[test]
    fn a_db_key_left_in_a_machine_s_directory_is_named_and_no_new_one_is_made() {
        // The review of projectdbkey, finding 1, as the coordinator ruled
        // (b): a project laid out before the db key's one place (M8.52) has
        // a copy in a machine's directory and none above. It is found by its
        // name, never read, and said with where it goes; a new key is not
        // made over it, as the machines' firmware trusts the old one.
        use std::os::unix::fs::PermissionsExt as _;

        let directory = Directory::new("left");
        private_dir(&directory);
        let machine = directory.path.join("gw");
        std::fs::create_dir(&machine).expect("the machine's directory");
        // Another machine's own key, and the project's root beside the
        // machines' directories, are no db key.
        std::fs::create_dir(directory.path.join("files")).expect("another machine's");
        std::fs::write(directory.path.join("files/pcr-policy.key"), "its own").expect("written");
        std::fs::write(directory.path.join("ca-root.crt"), "the root").expect("written");
        // A key no one may read: named by its name alone.
        std::fs::write(machine.join(SECURE_BOOT_KEY), "the key").expect("written");
        std::fs::set_permissions(
            machine.join(SECURE_BOOT_KEY),
            std::fs::Permissions::from_mode(0o000),
        )
        .expect("unreadable");
        std::fs::write(machine.join(SECURE_BOOT_CERTIFICATE), "its certificate").expect("written");
        let both = format!(
            "{}, {}",
            machine.join(SECURE_BOOT_CERTIFICATE).display(),
            machine.join(SECURE_BOOT_KEY).display()
        );
        let up = format!(
            "Move the pair the machines' firmware trusts up into {}, and remove every other copy",
            directory.path.display()
        );
        // The build's refusal names them and where they go.
        let said = format!(
            "{:#}",
            secure_boot(&directory.path, String::new).expect_err("none above")
        );
        assert!(
            said.starts_with(&format!(
                "no Secure Boot db key in {}, the project's keys, and {both} lies in a machine's \
                 directory, where nothing reads it",
                directory.path.display()
            )) && said.contains(&up),
            "{said}"
        );
        // Neither `atomos key create secure-boot` nor `atomos init` makes a
        // set over them.
        for refused in [
            no_secure_boot_key(&directory.path).expect_err("left"),
            secure_boot_made(&directory.path, ("test", Set::Rsa2048), |_| Ok(()))
                .expect_err("left"),
        ] {
            let said = format!("{refused:#}");
            assert!(
                said.starts_with(&format!("no Secure Boot key set is made, as {both} lies"))
                    && said.contains(&up),
                "{said}"
            );
        }
        assert!(!directory.path.join(SECURE_BOOT_KEY).exists(), "no new key");
        // Moved up, the copies gone: the project's key, which is kept.
        for name in [SECURE_BOOT_KEY, SECURE_BOOT_CERTIFICATE] {
            std::fs::remove_file(machine.join(name)).expect("moved");
        }
        assert!(
            secure_boot_made(&directory.path, ("test", Set::Rsa2048), |_| Ok(())).expect("made")
        );
        // A keys directory not there yet holds no copy; one that cannot be
        // listed is said, not passed over.
        assert_eq!(
            left_in_machines(&directory.path.join("none")).expect("not there"),
            Vec::<std::path::PathBuf>::new()
        );
        let file = directory.path.join("ca-root.crt");
        let said = format!("{:#}", left_in_machines(&file).expect_err("no directory"));
        assert!(
            said.starts_with(&format!("listing {}", file.display())),
            "{said}"
        );
    }

    #[test]
    fn a_db_key_is_never_written_into_a_directory_others_can_write_to() {
        // Review of f5fd66de, m1: the directory is held to what every
        // directory of keys is before the private key goes in, not after:
        // into one anybody may write to, somebody else could have put a
        // link where the key goes, or take it away again.
        use std::os::unix::fs::PermissionsExt as _;

        let directory = Directory::new("open");
        std::fs::create_dir_all(&directory.path).expect("made");
        std::fs::set_permissions(&directory.path, std::fs::Permissions::from_mode(0o777))
            .expect("open to all");
        let unasked = |_| -> Result<(), Error> { panic!("the vault asked") };
        let said = format!(
            "{:#}",
            secure_boot_made(&directory.path, ("test", Set::Rsa2048), unasked)
                .expect_err("open to all")
        );
        assert!(
            said.starts_with(&format!(
                "{} can be written to by others",
                directory.path.display()
            )),
            "{said}"
        );
        assert_eq!(
            std::fs::read_dir(&directory.path).expect("read").count(),
            0,
            "no key and no certificate written"
        );
        // The builder's alone, the set is made -- once: the db key the
        // builder's alone, the three certificates public, and PK's and
        // KEK's private halves handed to the vault alone. No machine's
        // record is written with it: a build writes that.
        private_dir(&directory);
        let administrator = atomos_vault::administrator::PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("an administrator");
        let mut vault =
            atomos_vault::project::Vault::create(&[administrator]).expect("a project's vault");
        assert!(
            secure_boot_made(&directory.path, ("test", Set::Rsa2048), |handed| {
                handed.into_compartment(&mut vault)?;
                Ok(())
            })
            .expect("made")
        );
        assert_eq!(
            vault
                .compartments()
                .map(atomos_vault::compartment::Compartment::name)
                .collect::<Vec<_>>(),
            [
                "signing/secure_boot_rsa_2048_pk",
                "signing/secure_boot_rsa_2048_kek"
            ]
        );
        let mut written: Vec<(String, u32)> = std::fs::read_dir(&directory.path)
            .expect("read")
            .filter(|entry| {
                entry
                    .as_ref()
                    .is_ok_and(|entry| entry.file_name() != super::SECURE_BOOT_LOCK)
            })
            .map(|entry| {
                let entry = entry.expect("an entry");
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    mode(&entry.path()),
                )
            })
            .collect();
        written.sort();
        assert_eq!(
            written,
            [
                ("secure-boot-db.crt".to_owned(), 0o644),
                ("secure-boot-db.key".to_owned(), 0o600),
                ("secure-boot-kek.crt".to_owned(), 0o644),
                ("secure-boot-pk.crt".to_owned(), 0o644),
            ],
            "the keys directory receives the db key and certificates alone, beside its lock"
        );
        let (key, certificate) = secure_boot(&directory.path, String::new).expect("read");
        let signer = atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
            .expect("the db key and its certificate");
        assert_eq!(signer.set(), Set::Rsa2048);
        let made = std::fs::read(directory.path.join(SECURE_BOOT_KEY)).expect("the key");
        assert!(
            !secure_boot_made(&directory.path, ("test", Set::Rsa2048), unasked).expect("kept"),
            "a set there is read, never made over"
        );
        assert_eq!(
            std::fs::read(directory.path.join(SECURE_BOOT_KEY)).expect("the key"),
            made
        );
    }

    #[test]
    fn a_set_the_vault_refuses_leaves_no_file_of_the_set() {
        // Fault injection: the vault refuses PK's and KEK's halves after the
        // set's files are written. Oracle: decision 0063 -- a set is whole
        // or not there: every file written is taken back by its name.
        let refusing = Directory::new("refusing");
        private_dir(&refusing);
        let said = format!(
            "{:#}",
            secure_boot_made(&refusing.path, ("test", Set::Rsa2048), |_| {
                anyhow::bail!("the vault keeps the set already")
            })
            .expect_err("refused")
        );
        assert_eq!(said, "the vault keeps the set already");
        assert_eq!(
            std::fs::read_dir(&refusing.path)
                .expect("read")
                .map(|entry| entry.expect("an entry").file_name())
                .collect::<Vec<_>>(),
            [super::SECURE_BOOT_LOCK],
            "a refused set left a file beside its lock"
        );
    }

    #[test]
    fn a_key_that_is_no_file_or_cannot_be_opened_is_refused_saying_which() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = Directory::new("unopened");
        private_dir(&directory);
        let key = directory.path.join("ssh-nick");
        std::fs::create_dir(&key).expect("a directory where the key goes");
        let said = format!(
            "{:#}",
            given(&directory.path, &wanted()).expect_err("no file")
        );
        assert!(
            said.starts_with(&format!("{} is not a file", key.display())),
            "{said}"
        );
        std::fs::remove_dir(&key).expect("removed");
        std::fs::write(&key, "a key").expect("written");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o000)).expect("a mode");
        let said = format!(
            "{:#}",
            given(&directory.path, &wanted()).expect_err("unopened")
        );
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("a mode");
        assert!(
            said.starts_with(&format!("reading the key at {}", key.display())),
            "{said}"
        );
    }

    /// A private key is text (OpenSSH's and PEM's armour): bytes that are
    /// no UTF-8 are refused, naming the file and nothing of what it holds.
    #[test]
    fn a_key_that_is_no_text_is_refused_without_its_bytes() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = Directory::new("binary");
        private_dir(&directory);
        let key = directory.path.join("ssh-nick");
        std::fs::write(&key, [b's', b'e', 0xff, 0xfe]).expect("written");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("a mode");
        let said = format!(
            "{:#}",
            given(&directory.path, &wanted()).expect_err("no text")
        );
        assert_eq!(
            said,
            format!(
                "reading the key at {}: a private key is text, and this is not",
                key.display()
            )
        );
    }

    #[test]
    fn a_directory_that_cannot_be_made_synced_or_locked_in_is_said() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let file = temporary.path().join("file");
        std::fs::write(&file, "").expect("written");
        let said = |refused: anyhow::Error| atomos_error::said(refused.as_ref());
        let unmade = said(super::make(&file.join("keys")).expect_err("under a file"));
        assert!(
            unmade.starts_with(&format!("making {}", file.join("keys").display())),
            "{unmade}"
        );
        let missing = temporary.path().join("missing");
        let unsynced = said(super::synced(&missing).expect_err("not there"));
        assert!(
            unsynced.starts_with(&format!("syncing {}: ", missing.display())),
            "{unsynced}"
        );
        let lock = missing.join("lock");
        let unopened = said(
            super::locked(&lock, "doing it", std::time::Duration::ZERO).expect_err("not there"),
        );
        assert!(
            unopened.starts_with(&format!("opening {}: ", lock.display())),
            "{unopened}"
        );
    }
}
