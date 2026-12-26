// SPDX-License-Identifier: Apache-2.0

//! The version that runs, proven (decision 0078): no byte of a UKI says the
//! version it is (Q-325), and its name on the ESP is signed by nothing. So
//! the version a machine runs is the name systemd-boot started its UKI
//! under -- exactly a version's UKI's name (`atomos_init::slot::version`)
//! -- believed only where the manifest an administrator signed for that
//! version lies beside it on the ESP ([`atomos_image::disk::boot_manifest`])
//! and names the system that booted:
//!
//! 1. it reads as a manifest, whole, at most [`LARGEST`] -- an update's or
//!    a build's proof ([`crate::manifest::Purpose`]);
//! 2. its signature is one of the administrators the image lists -- in the
//!    verified root, so held by the UKI's own signed command line -- whatever
//!    day it is now: a signature that held does not stop holding when its
//!    key expires, or a version would stop being proven with it; but by a
//!    key whose days meet the manifest's own, from the day before its
//!    version was built to the day it expires -- the days on which a writer
//!    could have taken it, or a build signed it, at all. A key that expired
//!    before the minimum's day so proves no version of that day or after
//!    it, whoever holds it;
//! 3. it is for this project and this machine;
//! 4. it is for the version the UKI is named for -- an older UKI renamed to
//!    a newer version's name, its own manifest renamed with it, is the
//!    version its manifest names, and refused as such;
//! 5. its root hash is the one the running system was verified against,
//!    as the kernel shows the identifier `atomos-init` made the verified
//!    root with from what it gave dm-verity
//!    ([`crate::machine::Machine::root_hash`]) -- an older UKI started under
//!    a newer version's name beside that version's manifest starts another
//!    system;
//! 6. what it declares is what the image carries ([`crate::manifest::Declared`]):
//!    the administrators, in their order, the recovery key, the velocity
//!    brake's limits and the entries that keep the workloads' data. The
//!    brake counted a publish's acts from what its
//!    manifest declared before a byte was written, and judged them by the
//!    limits it declared (decision 0097); a manifest that declared one thing
//!    over an image of another proves no version -- on trial, the machine
//!    falls back from it.
//!
//! Check 5 binds the proof to what booted, not to a file chosen by name:
//! the root hash comes from the command line of the UKI the firmware
//! started, which Secure Boot's signature covers, so it binds that UKI as
//! well -- a UKI that names the root hash of a version's system is that
//! version's, as no other build makes one. No file on the ESP is read for
//! it: a name the boot loader started need not be the file a check would
//! pick, under a suffix it does not count, a `.conf` entry that starts any
//! file, or a rename it could not make.
//!
//! No UKI is laid without its manifest: the build signs one for the
//! version it built, with the key of an administrator the project admits
//! ([`of_a_build`]), and lays it beside the UKI on the disk it writes; an
//! installation copies the build's onto every disk, held to the UKI first
//! ([`proves`]); the writer keeps each one it takes beside the UKI it writes
//! ([`crate::esp::Esp::keep_manifest`]). A build's is a proof and no
//! update ([`crate::manifest::Purpose::Proof`]): its first line, which its
//! signature covers, says so, and no machine takes it as one
//! ([`crate::judged`]) -- publishing a version is `atomos publish`'s. It
//! expires the day it is signed, which bounds the days its signer's key
//! must meet (check 2), and proves the version for good.
//!
//! So a UKI with none beside it is one whose manifest was taken away, and
//! the minimum's anchor says so ([`atomos_image::floor::Floor::anchored`]):
//! once a proven version raised it, none there is refused as a manifest
//! refused is ([`Unproven::Required`]) -- on trial the machine falls back.
//! Before ([`Unproven::Absent`]) -- a manifest taken away before any
//! proven version was marked good -- the
//! name is all there is: held to the minimum, said at the highest priority
//! at every start, raising nothing, and an update held to the minimum and
//! that name.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use atomos_image::disk;
use atomos_vault::administrator::Day;

use crate::judged::Refusal;
use crate::manifest::{self, LARGEST};
use crate::settings::Settings;
use crate::verifier::Verifier;

/// The version a machine was started as, and the system it was verified
/// against: what a proof is asked of.
#[derive(Debug, Clone, Copy)]
pub struct Started<'a> {
    /// The version its UKI is named for, in capitals.
    pub version: &'a str,
    /// The root hash the running system was verified against
    /// ([`crate::machine::Machine::root_hash`]).
    pub booted: &'a [u8; 32],
    /// Where the ESP is mounted.
    pub esp: &'a Path,
    /// What the image carries that decides whom the machine trusts and how
    /// it brakes.
    pub declared: &'a crate::manifest::Declared,
}

impl Started<'_> {
    /// Where the manifest of its version lies.
    #[must_use]
    pub fn manifest(&self) -> PathBuf {
        self.esp.join(disk::boot_manifest(self.version))
    }
}

/// What proves the version that runs ([`proven`]): who signed the manifest
/// beside its UKI, and what it was signed as, to which day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The administrator who signed it.
    pub administrator: String,
    /// An update's manifest, or a build's proof.
    pub purpose: crate::manifest::Purpose,
    /// The last day it is taken on.
    pub expires: Day,
    /// The day the version it proves was built on; none for a version of
    /// no day.
    pub built: Option<Day>,
    /// The least the version needs of a machine's hardware, as the manifest
    /// signs it: what the machine it runs on is proven to have, which an
    /// update is held to beyond (decision 0099).
    pub minimum: atomos_hardware::requirements::Level,
}

impl Proof {
    /// The last day the manifest that proves the version is taken on where
    /// the TPM holds no record of the last version proven and the minimum
    /// is ahead of the clock -- what the check of the boot's assessment
    /// admits a version by there (decision 0094): an update's, one an
    /// administrator signed for this machine with `atomos publish`, to the
    /// day it expires; and a build's proof, which expires the day it is
    /// signed, on that day where the version was built on it or on the day
    /// before -- a build spanning midnight -- as the proof an installation
    /// laid is at the first start of a machine installed the day it was
    /// built, which then records the version it was installed with. None
    /// for the proof of an earlier build, which a rollback to it would
    /// bring.
    #[must_use]
    pub fn taken_until(&self) -> Option<Day> {
        match self.purpose {
            crate::manifest::Purpose::Update => Some(self.expires),
            crate::manifest::Purpose::Proof => self
                .built
                .filter(|built| built.days_later(1) >= self.expires)
                .map(|_| self.expires),
        }
    }
}

/// Why the version that runs is not proven.
#[derive(Debug, thiserror::Error)]
pub enum Unproven {
    /// No manifest beside the UKI, and the minimum not anchored: no proven
    /// version raised it.
    #[error(
        "no manifest an administrator signed for {version} lies beside its UKI, at {}, and \
         no version a manifest proves raised this machine's minimum yet: a manifest taken \
         away before the first boot was marked good -- nothing else may say which version it \
         runs",
        path.display()
    )]
    Absent {
        /// The version.
        version: String,
        /// Where it would lie.
        path: PathBuf,
    },
    /// No manifest beside the UKI, and the minimum anchored: a proven
    /// version raised it, and every version since carries its manifest.
    #[error(
        "no manifest an administrator signed for {version} lies beside its UKI, at {}, and \
         this machine's minimum version, of {minimum}, was raised by a version a manifest \
         proved: every disk a build lays, an installation writes and an update brings carries \
         the manifest of its version, so a UKI without one is one whose manifest was taken \
         away -- an older UKI renamed is not told from a newer one by its name -- and it is \
         refused as a manifest refused is (decision 0078)",
        path.display()
    )]
    Required {
        /// The version.
        version: String,
        /// Where it would lie.
        path: PathBuf,
        /// The day the minimum is of.
        minimum: Day,
    },
    /// A file that does not read.
    #[error("{} does not read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// A manifest that is no manifest.
    #[error("the manifest of {version} at {}", path.display())]
    Malformed {
        /// The version it lies beside.
        version: String,
        /// Where it lies.
        path: PathBuf,
        /// Why it does not read.
        #[source]
        source: manifest::Error,
    },
    /// A manifest not signed by one of the image's administrators.
    #[error(
        "the manifest of {version} beside its UKI is not one this image's administrators signed"
    )]
    Unsigned {
        /// The version.
        version: String,
        /// Why not.
        #[source]
        source: Refusal,
    },
    /// Signed by a key whose days do not meet the manifest's own.
    #[error(
        "the manifest of {version} is signed by {signer}, whose key signs from {created} to \
         before {expires}, and it could have been taken only from {from} to {until}: no writer \
         took it while that key signed"
    )]
    Undated {
        /// The version.
        version: String,
        /// Who signed it.
        signer: String,
        /// The first day the key signs on.
        created: Day,
        /// The day it no longer does.
        expires: Day,
        /// The day before the version was built.
        from: Day,
        /// The day the manifest expires.
        until: Day,
    },
    /// For another project or machine.
    #[error(
        "the manifest of {version} beside its UKI is for {project}'s {machine}, and this is \
         {own_project}'s {own_machine}"
    )]
    Elsewhere {
        /// The version.
        version: String,
        /// The project it is for.
        project: String,
        /// The machine it is for.
        machine: String,
        /// This machine's project.
        own_project: String,
        /// This machine.
        own_machine: String,
    },
    /// The UKI is named for another version than its manifest is signed for.
    #[error(
        "systemd-boot started the UKI named for {named}, and the manifest beside it is signed \
         for {signed}: a UKI renamed on the ESP is the version its manifest names, and one \
         started under another version's name is held to the minimum, raises it and takes an \
         update as none (decision 0078)"
    )]
    Misnamed {
        /// The version its name says.
        named: String,
        /// The version its manifest is signed for.
        signed: String,
    },
    /// The manifest names another system than the one that booted, or
    /// than the one the UKI an installation lays starts.
    #[error(
        "the system started as {version} is verified against the root hash {booted}, and the \
         manifest signed for {version} names {named}: another version's UKI under the name of \
         {version} (decision 0078)"
    )]
    OtherSystem {
        /// The version.
        version: String,
        /// The root hash the system is verified against: `none` where the
        /// UKI names none.
        booted: String,
        /// The root hash the manifest names.
        named: String,
    },
    /// The manifest declares other administrators, another recovery key,
    /// other limits or other entries than the image carries.
    #[error(
        "the manifest signed for {version} declares {declared}, and the image carries \
         {carried}: the velocity brake counted the acts and held them to the limits the \
         manifest declared, so one that declares other than its image proves no version \
         (decision 0097)"
    )]
    OtherDeclared {
        /// The version.
        version: String,
        /// What the manifest declares that the image does not carry, said.
        declared: String,
        /// What the image carries in its place, said.
        carried: String,
    },
    /// The UKI an installation would lay is not the one the build's
    /// manifest names.
    #[error(
        "the UKI of {version}, {}, is {bytes} bytes of SHA-256 {sha256}, and the manifest \
         signed for {version} names {named_bytes} bytes of SHA-256 {named_sha256}: another UKI \
         than the one it proves",
        path.display()
    )]
    OtherImage {
        /// The version.
        version: String,
        /// The UKI.
        path: PathBuf,
        /// How many bytes it is.
        bytes: u64,
        /// Their SHA-256.
        sha256: String,
        /// How many the manifest names.
        named_bytes: u64,
        /// The SHA-256 it names.
        named_sha256: String,
    },
}

impl Unproven {
    /// Whether nothing of a proof is there and none is asked yet -- no
    /// manifest beside the UKI, the minimum not anchored -- rather than one
    /// that is refused: the version then held to the minimum by its name.
    #[must_use]
    pub fn absent(&self) -> bool {
        matches!(self, Self::Absent { .. })
    }
}

/// What proves `started` the version it is named for -- who signed its
/// manifest, and as what -- its signatures held by `verifier` -- the
/// image's administrators --
/// and it to this machine's `settings`, in the order the module says;
/// `anchored`, the day of the minimum where it is anchored
/// ([`atomos_image::floor::Floor::anchored`]), which none there is refused
/// under.
///
/// # Errors
///
/// [`Unproven`], the first check that does not hold.
pub fn proven(
    started: &Started<'_>,
    verifier: &impl Verifier,
    settings: &Settings,
    anchored: Option<Day>,
) -> Result<Proof, Unproven> {
    let version = started.version.to_owned();
    let path = started.manifest();
    let mut bytes = Vec::new();
    match std::fs::File::open(&path) {
        Ok(file) => file
            .take(LARGEST)
            .read_to_end(&mut bytes)
            .map_err(|source| Unproven::Unread {
                path: path.clone(),
                source,
            })?,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(match anchored {
                Some(minimum) => Unproven::Required {
                    version,
                    path,
                    minimum,
                },
                None => Unproven::Absent { version, path },
            });
        }
        Err(source) => return Err(Unproven::Unread { path, source }),
    };
    let whose = (settings.project.as_str(), settings.machine.as_str());
    let (administrator, manifest) = signed_for(&bytes, (&version, &path), verifier, whose)?;
    names_the_system(&manifest, &version, Some(*started.booted))?;
    declares_what_it_carries(&manifest, &version, started.declared)?;
    Ok(Proof {
        administrator,
        purpose: manifest.purpose,
        expires: manifest.expires,
        built: crate::floor::day_of(&manifest.version),
        minimum: manifest.requirements.minimum,
    })
}

/// Who signed `bytes`, the manifest at `path` -- a build's, before an
/// installation copies it beside `uki` -- as proving `uki` the version
/// `version` of the machine `whose` names, of its project, held by
/// `verifier` as [`proven`] holds one on the machine: what an installation
/// asks before it writes a byte, so that no disk is written whose start
/// would refuse it: checks 1 to 4, the UKI's bytes the ones it names, and
/// the root hash the UKI's command line names -- what the system it starts
/// is verified against -- the one it names (check 5).
///
/// # Errors
///
/// [`Unproven`], the first check that does not hold.
pub fn proves(
    bytes: &[u8],
    (version, path): (&str, &Path),
    uki: (&Path, &[u8]),
    verifier: &impl Verifier,
    whose: (&str, &str),
) -> Result<String, Unproven> {
    let (administrator, manifest) = signed_for(bytes, (version, path), verifier, whose)?;
    let held = (
        uki.1.len() as u64,
        atomos_cryptography::digest::sha256(uki.1),
    );
    names_the_image(&manifest, version, (uki.0, held))?;
    names_the_system(&manifest, version, named_root_hash(uki.1))?;
    Ok(administrator)
}

/// The root hash the signed command line of the UKI `uki` names
/// (`roothash=`): what the system it starts is verified against. Nothing
/// for bytes that are no UKI with one.
#[must_use]
pub fn named_root_hash(uki: &[u8]) -> Option<[u8; 32]> {
    let line = atomos_image::uki::carried(uki, atomos_image::uki::Section::Cmdline).ok()?;
    std::str::from_utf8(line)
        .ok()?
        .split_ascii_whitespace()
        .find_map(|word| word.strip_prefix("roothash="))
        .and_then(|value| hex::decode(value).ok()?.try_into().ok())
}

/// Check 5: `manifest`, signed for `version`, names the root hash `booted`
/// -- the one the system was verified against, or that a UKI names; none
/// where it names none.
fn names_the_system(
    manifest: &crate::manifest::Manifest,
    version: &str,
    booted: Option<[u8; 32]>,
) -> Result<(), Unproven> {
    if booted == Some(manifest.root_hash) {
        return Ok(());
    }
    Err(Unproven::OtherSystem {
        version: version.to_owned(),
        booted: booted.map_or_else(|| "none".to_owned(), hex::encode),
        named: hex::encode(manifest.root_hash),
    })
}

/// Check 6: `manifest`, signed for `version`, declares exactly what the
/// image carries, `carried`: the administrators in their order, the
/// recovery key, the brake's limits and the entries that keep the
/// workloads' data -- the first that differs said: a manifest that declared
/// entries its image does not carry would hide their removal from the next
/// update's count.
fn declares_what_it_carries(
    manifest: &crate::manifest::Manifest,
    version: &str,
    carried: &crate::manifest::Declared,
) -> Result<(), Unproven> {
    let declared = &manifest.declared;
    let names = |listed: &[atomos_vault::administrator::Administrator]| {
        let named: Vec<String> = listed
            .iter()
            .map(|each| format!("{} until {}", each.name, each.expires))
            .collect();
        format!("the administrators {}", named.join(", "))
    };
    let recovery = |key: &Option<atomos_vault::administrator::PublicKey>| {
        key.as_ref().map_or_else(
            || "no recovery key".to_owned(),
            |key| format!("the recovery key {}", key.fingerprint()),
        )
    };
    let (said, saying) = if declared.administrators != carried.administrators {
        (
            names(&declared.administrators),
            names(&carried.administrators),
        )
    } else if declared.recovery != carried.recovery {
        (recovery(&declared.recovery), recovery(&carried.recovery))
    } else if declared.limits != carried.limits {
        let limits = |limits: &atomos_brake::limits::Limits| {
            format!("the brake's limits {:?}", limits.text().trim_end())
        };
        (limits(&declared.limits), limits(&carried.limits))
    } else if declared.entries != carried.entries {
        let entries =
            |kept: &atomos_brake::kept::Kept| format!("the entries {:?}", kept.text().trim_end());
        (entries(&declared.entries), entries(&carried.entries))
    } else {
        return Ok(());
    };
    Err(Unproven::OtherDeclared {
        version: version.to_owned(),
        declared: said,
        carried: saying,
    })
}

/// The manifest a build signs on `today` for the version it built,
/// `version` of the machine `machine` of `project`, its root hash
/// `root_hash`, its parts `held` -- the system, its verity partition and
/// the UKI -- and what it needs of a machine's hardware, and what its image
/// declares -- the administrators it carries, the recovery key and the
/// brake's limits: a proof and no update
/// ([`crate::manifest::Purpose::Proof`]),
/// which no machine takes as one ([`crate::judged`]) -- publishing a
/// version is `atomos publish`'s -- expiring that day, the days its
/// signer's key must meet, and proving the version for good, as a proof is
/// held to no day but its signer's ([`proven`]).
#[must_use]
pub fn of_a_build(
    (project, machine): (&str, &str),
    version: &str,
    root_hash: [u8; 32],
    ([system, verity, uki], requirements): (
        [crate::manifest::Held; 3],
        atomos_hardware::requirements::Requirements,
    ),
    declared: &crate::manifest::Declared,
    today: Day,
) -> crate::manifest::Manifest {
    crate::manifest::Manifest {
        project: project.to_owned(),
        machine: machine.to_owned(),
        version: version.to_owned(),
        requires: None,
        root_hash,
        system,
        verity,
        uki,
        requirements,
        expires: today,
        declared: declared.clone(),
        purpose: crate::manifest::Purpose::Proof,
    }
}

/// Who signed `bytes`, the manifest at `path`, for `version` of the machine
/// `whose` names: checks 1 to 4.
fn signed_for(
    bytes: &[u8],
    (version, path): (&str, &Path),
    verifier: &impl Verifier,
    (project, machine): (&str, &str),
) -> Result<(String, crate::manifest::Manifest), Unproven> {
    let version = version.to_owned();
    let signed = manifest::read(bytes).map_err(|source| Unproven::Malformed {
        version: version.clone(),
        path: path.to_path_buf(),
        source,
    })?;
    let manifest = signed.manifest;
    let administrator = verifier
        .authenticated(manifest.statement().as_bytes(), &signed.signatures)
        .map_err(|source| Unproven::Unsigned {
            version: version.clone(),
            source,
        })?;
    // The days a writer could have taken it on, or a build signed it on:
    // from the day before its version was built -- a build host's clock a
    // day ahead -- to the day it expires.
    let from = crate::floor::day_of(&manifest.version)
        .unwrap_or(manifest.expires)
        .days_later(-1);
    let until = manifest.expires;
    if administrator.created > until || from >= administrator.expires {
        return Err(Unproven::Undated {
            version,
            signer: administrator.name.clone(),
            created: administrator.created,
            expires: administrator.expires,
            from,
            until,
        });
    }
    if manifest.project != project || manifest.machine != machine {
        return Err(Unproven::Elsewhere {
            version,
            project: manifest.project.clone(),
            machine: manifest.machine.clone(),
            own_project: project.to_owned(),
            own_machine: machine.to_owned(),
        });
    }
    if manifest.version != version {
        return Err(Unproven::Misnamed {
            named: version,
            signed: manifest.version.clone(),
        });
    }
    Ok((administrator.name.clone(), manifest))
}

/// Check 5: the UKI at `image`, of `held` -- its size and SHA-256 -- is
/// the one `manifest`, signed for `version`, names.
fn names_the_image(
    manifest: &crate::manifest::Manifest,
    version: &str,
    (image, (bytes, sha256)): (&Path, (u64, [u8; 32])),
) -> Result<(), Unproven> {
    if (bytes, sha256) != (manifest.uki.bytes, manifest.uki.sha256) {
        return Err(Unproven::OtherImage {
            version: version.to_owned(),
            path: image.to_path_buf(),
            bytes,
            sha256: hex::encode(sha256),
            named_bytes: manifest.uki.bytes,
            named_sha256: hex::encode(manifest.uki.sha256),
        });
    }
    Ok(())
}
