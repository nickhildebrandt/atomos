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
use atomos_engine::material::{Given, Material, Want};
use atomos_secret::SecretString;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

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

/// What the db key of a machine's Secure Boot key set is kept as, in its
/// keys directory: where the build signs (Q-489 as amended by R-23).
pub(crate) const SECURE_BOOT_KEY: &str = "secure-boot-db.key";

/// And its certificate, beside it.
pub(crate) const SECURE_BOOT_CERTIFICATE: &str = "secure-boot-db.crt";

/// The set's platform key's certificate, PK's, beside them: public, its
/// private half in the project's vault (crypto-policy section 3.6).
pub(crate) const SECURE_BOOT_PLATFORM_CERTIFICATE: &str = "secure-boot-pk.crt";

/// The set's key exchange key's certificate, KEK's, beside them: public, its
/// private half in the project's vault.
pub(crate) const SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE: &str = "secure-boot-kek.crt";

/// The files a machine's Secure Boot key set is kept as in its keys
/// directory, the db key first: the key and the three certificates.
pub(crate) const SECURE_BOOT_FILES: [&str; 4] = [
    SECURE_BOOT_KEY,
    SECURE_BOOT_CERTIFICATE,
    SECURE_BOOT_PLATFORM_CERTIFICATE,
    SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE,
];

/// The files of a machine's Secure Boot key set, as a refusal names them:
/// never its enrolment record, which names the set its firmware takes and
/// stays where it is.
pub(crate) fn secure_boot_files_said() -> String {
    SECURE_BOOT_FILES.map(|file| format!("`{file}`")).join(", ")
}

/// What is done where a set's files are lost from a machine's keys
/// (crypto-policy section 3.6, roadmap M4.26): its db key is in no vault,
/// so the files are copied back from a keys directory that still holds
/// them; where none does, the set is replaced -- a new set made by an
/// explicit act, `atomos key rotate secure-boot` of part 2, which is not
/// built yet, and every machine of the set enrolled anew with it.
pub(crate) fn secure_boot_set_lost() -> String {
    format!(
        "Copy the set's files -- {} -- from a keys directory that still holds them, another \
         administrator's or a build machine's; where none does, the set is replaced by `atomos \
         key rotate secure-boot` (roadmap M4.26 part 2, not built yet), a new set made by an \
         explicit act, with which every machine of the set is enrolled anew",
        secure_boot_files_said()
    )
}

/// The command that makes the set `record` names, as a refusal says it:
/// its set and its firmware where it is a weaker set's.
pub(crate) fn secure_boot_made_as(record: &crate::enrolment::Record) -> String {
    match &record.firmware {
        Some(firmware) => format!(
            "`atomos key create secure-boot --set {} --firmware {firmware:?}`",
            record.set
        ),
        None => format!("`atomos key create secure-boot --set {}`", record.set),
    }
}

/// The Secure Boot db key and its certificate (Q-137): `secure-boot-db.key`
/// read as every private key here is, `secure-boot-db.crt` beside it. Every
/// project has them, and nothing is built or started without them (Q-405,
/// decision 0063): where the key is not there, `made_by` says what makes
/// it -- for a build, [`crate::key::secure_boot_made_by`].
///
/// # Errors
///
/// If either is not there, or the key cannot be trusted or read.
pub(crate) fn secure_boot(
    directory: &Path,
    made_by: impl FnOnce() -> String,
) -> Result<(SecretString, String), Error> {
    let (key, certificate) = (
        directory.join(SECURE_BOOT_KEY),
        directory.join(SECURE_BOOT_CERTIFICATE),
    );
    let Some(contents) = private(&key)? else {
        bail!(
            "no Secure Boot db key in {}: every machine starts under Secure Boot, signed by its \
             key set's db key (Q-405, decision 0063, crypto-policy section 3.6), so \
             `{SECURE_BOOT_KEY}` and `{SECURE_BOOT_CERTIFICATE}` belong there. {}",
            directory.display(),
            made_by()
        );
    };
    let certificate = std::fs::read_to_string(&certificate).with_context(|| {
        format!(
            "reading {}, the certificate of the db key beside it",
            certificate.display()
        )
    })?;
    Ok((contents, certificate))
}

/// The Secure Boot key set `set` of the project `project` made for the
/// machine whose keys directory is `directory`, where no file of a set is
/// there (crypto-policy section 3.6): the db key, the builder's alone, and
/// its three certificates written first, each whole or not at all and
/// never over one that is there; then PK's and KEK's private halves handed
/// to `vaulted`, the vault's writer of the set's compartments -- and where
/// a file cannot be written or the vault refuses, every file this wrote
/// taken away again, so that nothing of the set is left anywhere and the
/// command can be given again; then the machine's enrolment record
/// `record`. The vault is written last of the set's homes because what it
/// keeps is kept for good (a `signing/` compartment is never taken out),
/// while the files can be taken back. The directory is held to what every
/// directory of keys is ([`given`]) before anything is made, not after.
///
/// # Errors
///
/// A directory somebody else could write to; a file of a set there, which
/// is never made over (decision 0063); a key OpenSSL could not make; a
/// directory or a file that cannot be made or written; or the vault's
/// refusal.
pub(crate) fn secure_boot_made(
    directory: &Path,
    (project, record): (&str, &crate::enrolment::Record),
    vaulted: impl FnOnce(atomos_engine::secure_boot::set::Vaulted) -> Result<(), Error>,
) -> Result<(), Error> {
    no_secure_boot_key(directory)?;
    let made = atomos_engine::secure_boot::set::made(project, record.set)
        .with_context(|| format!("making the Secure Boot key set {}", record.set))?;
    let mut written: Vec<&str> = Vec::with_capacity(SECURE_BOOT_FILES.len());
    let mut kept = Ok(());
    for (file, contents, mode) in [
        (SECURE_BOOT_KEY, made.db.expose_secret(), 0o600),
        (
            SECURE_BOOT_CERTIFICATE,
            made.certificates.db.as_str(),
            0o644,
        ),
        (
            SECURE_BOOT_PLATFORM_CERTIFICATE,
            made.certificates.platform.as_str(),
            0o644,
        ),
        (
            SECURE_BOOT_KEY_EXCHANGE_CERTIFICATE,
            made.certificates.key_exchange.as_str(),
            0o644,
        ),
    ] {
        match keep_file(directory, file, contents, mode) {
            Ok(true) => written.push(file),
            Ok(false) => {
                kept = Err(anyhow::anyhow!(
                    "{} was put there meanwhile, while a key set was made for it: the set made \
                     is dropped",
                    directory.join(file).display()
                ));
                break;
            }
            Err(error) => {
                kept = Err(error);
                break;
            }
        }
    }
    if let Err(refused) = kept.and_then(|()| vaulted(made.vaulted)) {
        // Taken back by their exact names: the files this wrote, and no
        // other.
        for file in written {
            let _ = std::fs::remove_file(directory.join(file));
        }
        return Err(refused);
    }
    crate::enrolment::write(directory, record)
}

/// Refused where `directory` holds a db key without the certificates of its
/// set's PK and KEK beside it: a db key made before the key sets, which is
/// refused and never kept (decision 0082, crypto-policy section 3.6) --
/// `atomos test` enrols all three, and a machine's firmware holds them.
///
/// # Errors
///
/// As said, naming the files that are missing.
pub(crate) fn secure_boot_whole(directory: &Path) -> Result<(), Error> {
    let missing: Vec<&str> = SECURE_BOOT_FILES
        .into_iter()
        .filter(|file| !directory.join(file).exists())
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let record = crate::enrolment::kept(directory)?.unwrap_or(crate::enrolment::Record::DEFAULT);
    bail!(
        "{} holds a Secure Boot db key without {} beside it: a db key made before the key sets \
         is refused, never kept (decision 0082; crypto-policy section 3.6). Move the set's files \
         that are there -- of {} -- out of it, keeping its enrolment record `{}`, which names \
         the set the machine's firmware takes, and make that set with {}, or copy it from a \
         keys directory that holds it",
        directory.display(),
        missing.join(" and "),
        secure_boot_files_said(),
        crate::enrolment::RECORD,
        secure_boot_made_as(&record)
    );
}

/// Refused where `directory` cannot hold a new Secure Boot key set: one that
/// cannot be trusted, or one that holds a file of a set, which is never made
/// over -- a machine whose firmware trusts its certificates starts nothing
/// signed with another (decision 0063).
///
/// # Errors
///
/// As said.
pub(crate) fn no_secure_boot_key(directory: &Path) -> Result<(), Error> {
    given(directory, &[])?;
    if let Some(there) = secure_boot_half(directory) {
        bail!(
            "{} is there, and a Secure Boot key set is never made over one: a machine whose \
             firmware trusts its certificates starts nothing signed with another (decision \
             0063). Build with it, or move the set's files -- {} -- out of {} first, keeping \
             its enrolment record `{}`",
            there.display(),
            secure_boot_files_said(),
            directory.display(),
            crate::enrolment::RECORD
        );
    }
    Ok(())
}

/// The first file of a Secure Boot key set that is in `directory` -- a
/// link, whatever it names, counted -- where one is there.
pub(crate) fn secure_boot_half(directory: &Path) -> Option<PathBuf> {
    SECURE_BOOT_FILES
        .iter()
        .map(|file| directory.join(file))
        .find(|path| std::fs::symlink_metadata(path).is_ok())
}

/// What a machine's PCR policy key is kept as, in its directory of its
/// project's keys (decision 0065).
pub(crate) const PCR_POLICY_KEY: &str = "pcr-policy.key";

/// The key a machine's images sign their PCR policy with (decision 0065):
/// [`PCR_POLICY_KEY`] in `directory`, RSA-2048 as PKCS #8 in PEM, read as
/// every private key here is. Never made here: a key made where the
/// machine's was lost would ship an update no installed machine opens its
/// sealed secrets under, and nobody would be told until it stopped at its
/// next start. [`pcr_policy_key_made`] makes one, asked.
///
/// # Errors
///
/// If it is not there, if the directory or the file cannot be trusted or
/// read, or if the file is no such key.
pub(crate) fn pcr_policy_key(
    directory: &Path,
) -> Result<atomos_engine::pcr_policy::PolicyKey, Error> {
    given(directory, &[])?;
    let path = directory.join(PCR_POLICY_KEY);
    let Some(contents) = private(&path)? else {
        bail!(
            "no PCR policy key in {}: every image of the machine signs its PCR policy with \
             `{PCR_POLICY_KEY}`, and an installed machine opens what it sealed only under the key \
             it sealed to (decision 0065). Put the machine's key back. `atomos init` makes the \
             first machine's; for a machine never installed, or one whose sealed secrets are to \
             be opened by its recovery path once and sealed again, `atomos key create \
             pcr-policy --machine <name>` makes one",
            directory.display()
        );
    };
    atomos_engine::pcr_policy::PolicyKey::new(contents.expose_secret())
        .with_context(|| format!("{} is no PCR policy key", path.display()))
}

/// A PCR policy key made and kept as [`PCR_POLICY_KEY`] in `directory`,
/// never over one that is there: whether it was made -- or one was there,
/// or another build kept one meanwhile, which is then the key.
///
/// # Errors
///
/// If the directory is there and cannot be trusted, or the key cannot be
/// made or kept.
pub(crate) fn pcr_policy_key_made(directory: &Path) -> Result<bool, Error> {
    given(directory, &[])?;
    if unlinked(&directory.join(PCR_POLICY_KEY))?.is_some() {
        return Ok(false);
    }
    let made =
        atomos_engine::pcr_policy::PolicyKey::generate().context("making the PCR policy key")?;
    keep_file(
        directory,
        PCR_POLICY_KEY,
        made.private_pem()?.expose_secret(),
        0o600,
    )
}

/// Refused where `directory` cannot hold a new PCR policy key: one that
/// cannot be trusted, or one that holds a key, which is never replaced
/// (decision 0065).
///
/// # Errors
///
/// As said.
pub(crate) fn no_pcr_policy_key(directory: &Path) -> Result<(), Error> {
    given(directory, &[])?;
    if unlinked(&directory.join(PCR_POLICY_KEY))?.is_some() {
        bail!(
            "{} is there, and a machine's PCR policy key is never replaced: an installed machine \
             opens what it sealed only under the key it sealed to (decision 0065). Build with it",
            directory.join(PCR_POLICY_KEY).display()
        );
    }
    Ok(())
}

/// A new PCR policy key in `directory`, for `atomos key create pcr-policy`:
/// refused where one is there, which is never replaced -- and where another
/// command kept one meanwhile, that is the key.
///
/// # Errors
///
/// If a key is there, or none could be made or kept.
pub(crate) fn new_pcr_policy_key(directory: &Path) -> Result<(), Error> {
    no_pcr_policy_key(directory)?;
    pcr_policy_key_made(directory).map(drop)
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

/// `directory` synced: the names in it on the disk, as the files are.
///
/// # Errors
///
/// It cannot be opened or synced.
pub(crate) fn synced(directory: &Path) -> Result<(), Error> {
    std::fs::File::open(directory)
        .and_then(|opened| opened.sync_all())
        .with_context(|| format!("syncing {}", directory.display()))
}

/// How often a lock another command holds is tried again while it is
/// waited for ([`locked`]).
pub(crate) const LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// The lock file at `lock`, made where it is not there, taken: `flock(2)`,
/// exclusive, on the open file -- held while what it guards is read and
/// written, `doing` it, so that two commands at once never write over
/// what the other kept. Let go the moment it is dropped
/// ([`atomos_syscall_process::locked::Locked`]), whatever process carries a copy of its
/// descriptor, or when its command ends however it ends. Waited for,
/// tried again every [`LOCK_POLL`] on `clock` -- the machine's own,
/// [`atomos_monotonic::Monotonic`], in a command -- for `wait` at most: a
/// lock held past it is said rather than waited on for ever.
///
/// # Errors
///
/// The lock file cannot be opened or locked, or another holds it past
/// `wait`, naming it and what it guards.
pub(crate) fn locked(
    lock: &Path,
    doing: &str,
    wait: std::time::Duration,
    clock: &dyn atomos_monotonic::Clock,
) -> Result<atomos_syscall_process::locked::Locked, Error> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock)
        .with_context(|| format!("opening {}", lock.display()))?;
    let began = clock.now();
    loop {
        match atomos_syscall_process::locked::Locked::try_exclusive(file) {
            Ok(held) => return Ok(held),
            Err(atomos_syscall_process::locked::Untaken::Held(again)) => {
                anyhow::ensure!(
                    clock.now().duration_since(began) < wait,
                    "{} is held by another command {doing}, and was not let go within {} \
                     seconds: a lock is let go when its command ends, so one is still running \
                     -- let it finish, or stop it, and run this again",
                    lock.display(),
                    wait.as_secs()
                );
                file = again;
                clock.pause(LOCK_POLL);
            }
            Err(atomos_syscall_process::locked::Untaken::Failed(error)) => {
                return Err(error).with_context(|| format!("locking {}", lock.display()));
            }
        }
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

    use std::cell::{Cell, RefCell};
    use std::time::{Duration, Instant};

    use atomos_engine::material::{Material, Want};
    use atomos_monotonic::{Clock, Moved};

    use super::{
        Error, SECURE_BOOT_KEY, beside, forbidden_writers, given, keep, ready, secure_boot,
        secure_boot_made,
    };

    /// A clock of a lock's test that lets go what holds the lock -- the lock
    /// itself, or what keeps it -- at the first pause of the wait it counts: the moment the second locker, having
    /// found the lock held, pauses before it tries again. So the wait is
    /// seen to happen by its own event -- not assumed of a head start, which
    /// a loaded machine may spend before the second locker asks -- and how
    /// often it paused is counted.
    pub(crate) struct LettingGo<Holding> {
        /// What holds the lock, until the first pause.
        held: RefCell<Option<Holding>>,
        /// The time, moved by the pauses alone.
        clock: Moved,
        /// How often the wait paused.
        paused: Cell<u32>,
    }

    impl<Holding> LettingGo<Holding> {
        /// A clock that lets `held` go at the first pause.
        pub(crate) fn of(held: Holding) -> Self {
            Self {
                held: RefCell::new(Some(held)),
                clock: Moved::new(),
                paused: Cell::new(0),
            }
        }

        /// How often the wait paused, and how long it took on this clock.
        pub(crate) fn waited(&self) -> (u32, Duration) {
            (self.paused.get(), self.clock.passed())
        }
    }

    impl<Holding> Clock for LettingGo<Holding> {
        fn now(&self) -> Instant {
            self.clock.now()
        }

        fn pause(&self, pause: Duration) {
            self.paused.set(self.paused.get() + 1);
            drop(self.held.borrow_mut().take());
            self.clock.pause(pause);
        }
    }

    #[test]
    fn a_lock_held_past_its_wait_is_tried_again_every_poll_and_said_at_the_wait_s_end() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let lock = temporary.path().join("lock");
        let clock = Moved::new();
        let held = super::locked(&lock, "doing it", Duration::ZERO, &clock).expect("taken");
        // Held for ever: tried again every poll, said once the wait is over,
        // to the poll -- the wait on a clock only its pauses move.
        let wait = 20 * super::LOCK_POLL;
        let said = atomos_error::said(
            super::locked(&lock, "doing it", wait, &clock)
                .expect_err("held")
                .as_ref(),
        );
        assert!(
            said.starts_with(&format!(
                "{} is held by another command doing it, and was not let go within 2 seconds",
                lock.display()
            )),
            "{said}"
        );
        assert_eq!(clock.passed(), wait);
        // Let go at the first pause: taken on the next try, one poll later.
        let letting_go = LettingGo::of(held);
        super::locked(&lock, "doing it", wait, &letting_go).expect("taken once let go");
        assert_eq!(letting_go.waited(), (1, super::LOCK_POLL));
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

    #[test]
    fn the_pcr_policy_key_is_made_only_where_asked_and_never_over_one() {
        // Decision 0065: a machine's own RSA-2048 key, the builder's alone,
        // and the same key at every build after. A build never makes one
        // where it is missing -- an update signed with another key strands
        // every installed machine at its next start -- but says how one is
        // made; asked for one where one is, it is refused.
        use std::os::unix::fs::PermissionsExt as _;
        let directory = Directory::new("pcr-policy");
        let said = format!(
            "{:#}",
            super::pcr_policy_key(&directory.path).expect_err("none there")
        );
        assert!(said.starts_with("no PCR policy key in "), "{said}");
        assert!(said.contains("Put the machine's key back"), "{said}");
        assert!(
            said.contains("`atomos key create pcr-policy --machine <name>`"),
            "{said}"
        );
        assert!(said.contains("`atomos init`"), "{said}");
        assert!(
            !directory.path.join(super::PCR_POLICY_KEY).exists(),
            "nothing made"
        );

        super::new_pcr_policy_key(&directory.path).expect("made");
        let path = directory.path.join(super::PCR_POLICY_KEY);
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&directory.path), 0o700);
        let kept = std::fs::read_to_string(&path).expect("kept");
        assert!(kept.starts_with("-----BEGIN PRIVATE KEY-----"));
        let print =
            |key: &atomos_engine::pcr_policy::PolicyKey| key.fingerprint().expect("a print");
        let made = super::pcr_policy_key(&directory.path).expect("read");
        assert_eq!(
            print(&super::pcr_policy_key(&directory.path).expect("read")),
            print(&made)
        );
        // Made again where it is: refused, the key as it was.
        let said = format!(
            "{:#}",
            super::new_pcr_policy_key(&directory.path).expect_err("one is there")
        );
        assert!(said.contains("is never replaced"), "{said}");
        assert!(!super::pcr_policy_key_made(&directory.path).expect("kept"));
        assert_eq!(std::fs::read_to_string(&path).expect("kept"), kept);
        // Another machine's is another key.
        let other = Directory::new("pcr-policy-other");
        assert!(super::pcr_policy_key_made(&other.path).expect("made"));
        assert_ne!(
            print(&super::pcr_policy_key(&other.path).expect("read")),
            print(&made)
        );
        // One others may read is not trusted; one that is no key is said.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let said = format!(
            "{:#}",
            super::pcr_policy_key(&directory.path).expect_err("read by others")
        );
        assert!(said.contains("can be read by others"), "{said}");
        std::fs::remove_file(&path).expect("removed");
        super::keep_file(&directory.path, super::PCR_POLICY_KEY, "not a key\n", 0o600)
            .expect("kept");
        let said = format!(
            "{:#}",
            super::pcr_policy_key(&directory.path).expect_err("no key")
        );
        assert!(said.contains("is no PCR policy key"), "{said}");
        assert!(said.contains("not a private key"), "{said}");
        // A link where it belongs is not followed, nor made over.
        std::fs::remove_file(&path).expect("removed");
        std::os::unix::fs::symlink("elsewhere", &path).expect("a link");
        let said = format!(
            "{:#}",
            super::pcr_policy_key_made(&directory.path).expect_err("a link")
        );
        assert!(said.contains("is a link"), "{said}");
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
                "no Secure Boot db key in {}: every machine starts under Secure Boot, signed by \
                 its key set's db key (Q-405, decision 0063, crypto-policy section 3.6), so \
                 `secure-boot-db.key` and `secure-boot-db.crt` belong there. `atomos key create \
                 secure-boot` makes it",
                directory.path.display()
            )
        );
        // A certificate without its key signs nothing either.
        std::fs::write(&certificate, "the certificate").expect("written");
        let said = format!(
            "{:#}",
            secure_boot(&directory.path, made_by).expect_err("half")
        );
        assert!(said.starts_with("no Secure Boot db key in "), "{said}");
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
        assert!(
            said.starts_with(&format!(
                "reading {}, the certificate of the db key beside it",
                certificate.display()
            )),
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
        let record = crate::enrolment::Record::DEFAULT;
        let unasked = |_| -> Result<(), Error> { panic!("the vault asked") };
        let said = format!(
            "{:#}",
            secure_boot_made(&directory.path, ("test", &record), unasked).expect_err("open to all")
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
        // builder's alone, the three certificates and the record public,
        // and PK's and KEK's private halves handed to the vault alone.
        private_dir(&directory);
        let record = crate::enrolment::Record::of(
            atomos_cryptography::policy::SecureBootSet::Rsa2048,
            Some("a firmware of the test's"),
        )
        .expect("a record");
        let administrator = atomos_vault::administrator::PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("an administrator");
        let mut vault =
            atomos_vault::project::Vault::create(&[administrator]).expect("a project's vault");
        secure_boot_made(&directory.path, ("test", &record), |handed| {
            handed.into_compartment(&mut vault)?;
            Ok(())
        })
        .expect("made");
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
                ("secure-boot-enrolment.yaml".to_owned(), 0o644),
                ("secure-boot-kek.crt".to_owned(), 0o644),
                ("secure-boot-pk.crt".to_owned(), 0o644),
            ],
            "the keys directory receives the db key and certificates alone"
        );
        let (key, certificate) = secure_boot(&directory.path, String::new).expect("read");
        let signer = atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
            .expect("the db key and its certificate");
        assert_eq!(signer.set(), record.set);
        assert_eq!(
            crate::enrolment::kept(&directory.path).expect("read"),
            Some(record.clone())
        );
        let made = std::fs::read(directory.path.join(SECURE_BOOT_KEY)).expect("the key");
        let said = format!(
            "{:#}",
            secure_boot_made(&directory.path, ("test", &record), unasked).expect_err("there")
        );
        assert!(said.contains("never made over one"), "{said}");
        assert_eq!(
            std::fs::read(directory.path.join(SECURE_BOOT_KEY)).expect("the key"),
            made
        );
    }

    #[test]
    fn a_set_the_vault_refuses_leaves_no_file_and_no_record() {
        // Fault injection: the vault refuses PK's and KEK's halves after the
        // set's files are written. Oracle: decision 0063 -- a set is whole
        // or not there: every file written is taken back by its name.
        let refusing = Directory::new("refusing");
        private_dir(&refusing);
        let record = crate::enrolment::Record::DEFAULT;
        let said = format!(
            "{:#}",
            secure_boot_made(&refusing.path, ("test", &record), |_| {
                anyhow::bail!("the vault keeps the set already")
            })
            .expect_err("refused")
        );
        assert_eq!(said, "the vault keeps the set already");
        assert_eq!(
            std::fs::read_dir(&refusing.path).expect("read").count(),
            0,
            "a refused set left a file"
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
            super::locked(
                &lock,
                "doing it",
                std::time::Duration::ZERO,
                &atomos_monotonic::Monotonic,
            )
            .expect_err("not there"),
        );
        assert!(
            unopened.starts_with(&format!("opening {}: ", lock.display())),
            "{unopened}"
        );
    }
}
