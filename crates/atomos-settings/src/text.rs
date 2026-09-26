// SPDX-License-Identifier: Apache-2.0

//! The file, in and out.
//!
//! Read with `serde-saphyr`, the same parser the image's own configuration uses,
//! so that two YAML files in one project are not two dialects. Written by hand,
//! because what the installer leaves on a disk is read by people at the worst
//! moment: it carries the comments that say what each line is for, and the order
//! is fixed so that two machines bound the same way have identical files (§13).

use serde::Deserialize;

use crate::{Key, Pool, Settings, Unlocking, VERSION, Wiring, check::Error};

/// The file as `serde` sees it.
///
/// Separate from [`Settings`] rather than derived on it, because what is
/// convenient to parse and what is convenient to use are different shapes: the
/// version is a field here and a refusal there, and `vault.unlock` is a word
/// here and a type there.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// Which version wrote it.
    settings: u32,
    /// What the machine is called.
    hostname: String,
    /// The wiring, network by network.
    #[serde(default)]
    networks: Vec<Wired>,
    /// The disks, pool by pool.
    #[serde(default)]
    storage: Vec<Made>,
    /// How the vault opens.
    vault: Vault,
    /// The storage layout this machine was installed against.
    #[serde(default)]
    layout: Option<String>,
}

/// One network's socket.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wired {
    name: String,
    port: String,
    tagged: bool,
}

/// One pool's disks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Made {
    pool: String,
    disks: Vec<String>,
    #[serde(default)]
    adopt: bool,
}

/// How the vault opens.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
    unlock: String,
}

/// Read a settings file.
///
/// # Errors
///
/// [`Error::Unreadable`] for something that is not this file at all,
/// [`Error::Later`] for a version this atomos does not know, and
/// [`Error::Unusable`] for a word where a choice was expected.
pub(crate) fn read(written: &str) -> Result<Settings, Error> {
    let file: File = serde_saphyr::from_str(written).map_err(|error| Error::Unreadable {
        why: error.to_string(),
    })?;

    if file.settings != VERSION {
        return Err(Error::Later {
            wrote: file.settings,
            known: VERSION,
        });
    }

    let by = match file.vault.unlock.as_str() {
        "passphrase" => Key::Passphrase,
        "tpm" => Key::Tpm,
        other => {
            return Err(Error::Unusable {
                field: "vault.unlock",
                value: other.to_owned(),
                expected: "passphrase, or tpm",
            });
        }
    };

    Ok(Settings {
        hostname: file.hostname,
        networks: file
            .networks
            .into_iter()
            .map(|wired| Wiring {
                name: wired.name,
                port: wired.port,
                tagged: wired.tagged,
            })
            .collect(),
        storage: file
            .storage
            .into_iter()
            .map(|made| Pool {
                pool: made.pool,
                disks: made.disks,
                adopt: made.adopt,
            })
            .collect(),
        vault: Unlocking { by },
        layout: file.layout,
    })
}

/// Write a settings file, comments and all.
pub(crate) fn write(settings: &Settings) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(512);

    let _ = writeln!(
        out,
        "# Which machine this is. Written when it was installed, kept across \
         every update.\n\
         # No secret belongs in here: a passphrase, a key and a password are \
         the vault's.\n\
         settings: {VERSION}\n\
         \n\
         # What this machine is called. Asked for once, at installation.\n\
         hostname: {}",
        settings.hostname
    );

    if !settings.networks.is_empty() {
        let _ = writeln!(
            out,
            "\n# Which socket each network is on, by the hardware address of the \
             interface.\n\
             # Exactly one network per socket arrives untagged; any number \
             arrive tagged on top."
        );
        let _ = writeln!(out, "networks:");
        for wiring in &settings.networks {
            let _ = writeln!(out, "  - name: {}", wiring.name);
            let _ = writeln!(out, "    port: {}", wiring.port);
            let _ = writeln!(out, "    tagged: {}", wiring.tagged);
        }
    }

    if !settings.storage.is_empty() {
        let _ = writeln!(
            out,
            "\n# Which disks each pool is made of, by serial number -- never by \
             /dev path,\n\
             # which is where the kernel happened to find them this boot."
        );
        let _ = writeln!(out, "storage:");
        for pool in &settings.storage {
            let _ = writeln!(out, "  - pool: {}", pool.pool);
            let _ = writeln!(out, "    disks: [{}]", pool.disks.join(", "));
            let _ = writeln!(out, "    adopt: {}", pool.adopt);
        }
    }

    let _ = writeln!(
        out,
        "\n# How the vault is opened here. The choice was made when the image \
         was built.\n\
         vault:\n\
         \x20 unlock: {}",
        settings.vault.by.word()
    );

    if let Some(layout) = &settings.layout {
        let _ = writeln!(
            out,
            "\n# The storage layout this machine was installed against. An \
             update that would\n\
             # change it is a barrier, never a surprise.\n\
             layout: {layout}"
        );
    }
    out
}
