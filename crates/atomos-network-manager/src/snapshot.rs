// SPDX-License-Identifier: Apache-2.0

//! The model kept across a restart of the service (research
//! atomos-network-manager, section 4.12): after every transaction that
//! changes what a restart cannot read again -- the leases, the served
//! leases, the enforcement, the links persons' profiles are joined on and
//! their open checkpoint --, the model is written into a sealed memfd and
//! handed to systemd's file-descriptor store in place of the one before; at
//! the next start systemd hands it back, and [`read`] -- the one reader of
//! it, fuzzed as `read_model_snapshot` -- takes it up, so that a restart
//! loses no lease and no enforcement element, and the generations go on
//! where they were.
//!
//! **Which one.** Two names take turns ([`NAMES`]): the new memfd is stored
//! under the name the last did not use, and only then is the older one
//! removed, so that the store is never without a model between the two
//! messages, and never holds more than two (`FileDescriptorStoreMax=2`). At
//! a start, of those handed back, the one of this program's version with
//! the higher generation is taken up; one of another version is refused (no
//! compatibility before 1.0), as is one that does not hold together. Where
//! both were handed back, the next is stored under the name not taken up,
//! what systemd holds under it removed first.
//!
//! **Its lineage.** The model kept carries its lineage ([`Model::lineage`]),
//! which a restart that takes it up goes on with; a start that takes none
//! up draws a new one ([`lineage`]).
//!
//! **Sealed.** The memfd is sealed against writing, growing, shrinking and
//! further seals before it is handed over: what systemd holds is what was
//! written.

use std::fs::File;
use std::io::{self, Read as _, Seek as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsFd as _, OwnedFd};
use std::str::FromStr;

use atomos_network_plan::{InterfaceName, Prefix};
use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_syscall::net::SocketAddrUnix;
use serde::{Deserialize, Serialize};

use crate::intended::{Hardware, Lease, LeaseRoute, Served};
use crate::model::{Enforced, Kind, LINEAGE_DIGITS, Model, Object, is_lineage, lineage_of};
use crate::profile::layer::Retained;
use crate::transaction::Layers;

/// The names the memfd is stored under in turn.
pub const NAMES: [&str; 2] = ["model-a", "model-b"];

/// The longest memfd taken up, in bytes.
pub const LONGEST: u64 = 64 * 1024 * 1024;

/// What a restart keeps: the program's version, the model, and what of
/// the persons' profiles is no profile's file -- the links joined and the
/// open checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Kept {
    /// The version of the program that wrote it.
    pub version: String,
    /// The model.
    pub model: Model,
    /// What of the profiles is retained.
    pub profiles: Retained,
}

/// Why a kept model is not taken up.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is not a kept model's JSON: where it breaks, never what serde
    /// found there.
    #[error("it is no JSON of a kept model's form, from line {line}, column {column}")]
    Malformed {
        /// The line, counted from 1.
        line: usize,
        /// The column, counted from 1.
        column: usize,
    },
    /// It was written by another version.
    #[error("it was written by {0}, not by this version")]
    Version(String),
    /// An object of it does not hold together.
    #[error("its object {0} does not hold together")]
    Object(String),
    /// It could not be read.
    #[error("it could not be read")]
    Unread(#[source] io::Error),
    /// It is longer than is taken up.
    #[error("it is longer than the {LONGEST} bytes taken up")]
    TooLong,
    /// Its lineage is none.
    #[error("its lineage {0:?} is no {LINEAGE_DIGITS} lowercase hexadecimal digits")]
    Lineage(String),
    /// What it retains of the profiles names a profile no directory keeps.
    #[error("what it retains of the persons' profiles names a profile no directory keeps")]
    Profiles,
}

impl Kept {
    /// What `model` and `profiles` keep, of this version.
    #[must_use]
    pub fn of(model: &Model, profiles: &Retained) -> Self {
        Self {
            version: atomos_version::STATED.to_owned(),
            model: model.clone(),
            profiles: profiles.clone(),
        }
    }

    /// Its JSON.
    #[must_use]
    pub fn json(&self) -> Vec<u8> {
        // Every value of it is written by serde's derived forms.
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// A kept model, read: its form, and every object of the layers a restart
/// takes up held together.
///
/// # Errors
///
/// [`Error::Malformed`], [`Error::Lineage`], [`Error::Object`] and
/// [`Error::Profiles`].
pub fn read(input: &[u8]) -> Result<Kept, Error> {
    let kept: Kept = serde_json::from_slice(input).map_err(|error| Error::Malformed {
        line: error.line(),
        column: error.column(),
    })?;
    if !is_lineage(&kept.model.lineage) {
        return Err(Error::Lineage(kept.model.lineage));
    }
    layers(&kept.model)?;
    if !kept.profiles.holds_together() {
        return Err(Error::Profiles);
    }
    Ok(kept)
}

/// A value of the model's words, or the object `named` refused.
fn word<T: FromStr>(word: &str, named: &str) -> Result<T, Error> {
    word.parse().map_err(|_| Error::Object(named.to_owned()))
}

/// The layers `model` holds: its leases, served leases and enforcement.
///
/// # Errors
///
/// [`Error::Object`], naming the object that does not hold together.
pub fn layers(model: &Model) -> Result<Layers, Error> {
    let mut layers = Layers::default();
    for ((kind, key), entry) in &model.entries {
        let named = format!("{} {key}", kind.word());
        let refused = || Error::Object(named.clone());
        match (&entry.object, kind) {
            (Object::Lease(lease), Kind::Lease) => {
                let network =
                    InterfaceName::try_from(lease.network.clone()).map_err(|_| refused())?;
                let local: Prefix = word(&lease.address, &named)?;
                let router = lease
                    .router
                    .as_deref()
                    .map(|router| word::<IpAddr>(router, &named))
                    .transpose()?;
                let named_routes = lease
                    .routes
                    .iter()
                    .map(|route| {
                        Ok(LeaseRoute {
                            destination: word(&route.destination, &named)?,
                            gateway: route
                                .gateway
                                .as_deref()
                                .map(|gateway| word::<IpAddr>(gateway, &named))
                                .transpose()?,
                        })
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                if network.word() != key {
                    return Err(refused());
                }
                layers.facts.leases.insert(
                    network,
                    Lease {
                        local,
                        router,
                        routes: named_routes,
                    },
                );
            }
            (Object::ServedLease(served), Kind::ServedLease) => {
                let network =
                    InterfaceName::try_from(served.network.clone()).map_err(|_| refused())?;
                let address: Ipv4Addr = word(&served.address, &named)?;
                let hardware: Hardware = word(&served.hardware, &named)?;
                if served
                    .hostname
                    .as_deref()
                    .is_some_and(|name| atomos_dns::name::host(name).is_err())
                    || crate::model::served_key(network.word(), address) != *key
                {
                    return Err(refused());
                }
                layers.facts.served.insert(
                    (network, address),
                    Served {
                        hardware,
                        hostname: served.hostname.clone(),
                        expires: served.expires,
                    },
                );
            }
            (Object::Enforcement(enforcement), Kind::Enforcement) => {
                let element: Prefix = word(&enforcement.element, &named)?;
                if crate::model::enforcement_key(&enforcement.set, element) != *key {
                    return Err(refused());
                }
                layers.enforcement.elements.insert(
                    (enforcement.set.clone(), element),
                    Enforced {
                        expires: enforcement.expires,
                        cause: enforcement.cause.clone(),
                        requester: enforcement.requester.clone(),
                    },
                );
            }
            // What the kernel and the plan say, read again at the start.
            (Object::Network(_), Kind::Network)
            | (Object::Link(_), Kind::Link)
            | (Object::LearntRoute(_), Kind::LearntRoute) => {}
            _ => return Err(refused()),
        }
    }
    Ok(layers)
}

/// `bytes` in a memfd sealed against any change.
///
/// # Errors
///
/// Where it cannot be made, written or sealed.
pub fn sealed(bytes: &[u8]) -> Result<OwnedFd, io::Error> {
    let memfd = atomos_syscall::fs::memfd_create(
        c"atomos-network-manager-model",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?;
    let mut file = File::from(memfd);
    file.write_all(bytes)?;
    atomos_syscall::fs::fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?;
    Ok(OwnedFd::from(file))
}

/// What the descriptor `memfd` holds, [`LONGEST`] bytes at most.
fn contents(memfd: OwnedFd) -> Result<Vec<u8>, Error> {
    let mut file = File::from(memfd);
    file.rewind().map_err(Error::Unread)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(LONGEST + 1)
        .read_to_end(&mut bytes)
        .map_err(Error::Unread)?;
    if bytes.len() as u64 > LONGEST {
        return Err(Error::TooLong);
    }
    Ok(bytes)
}

/// A model taken up at a start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The model.
    pub model: Model,
    /// Its leases, served leases and enforcement.
    pub layers: Layers,
    /// What of the persons' profiles it retains.
    pub profiles: Retained,
    /// The name of [`NAMES`] it was kept under.
    pub name: &'static str,
    /// Whether another model handed in was refused: one that may have been
    /// newer, so that the one taken up may lie behind what subscribers
    /// saw, and goes on under a new lineage.
    pub beside_refused: bool,
}

/// The model to take up of `inherited`, the descriptors systemd handed in
/// by their names: of those named in [`NAMES`] and of this version, the one
/// of the higher generation; none where none was kept.
///
/// # Errors
///
/// What [`read`] refuses, and a version not this one's -- where nothing
/// is taken up.
pub fn taken_up(inherited: Vec<(String, OwnedFd)>) -> Result<Option<Taken>, Error> {
    let mut best: Option<(Kept, &'static str)> = None;
    let mut refused = None;
    for (name, descriptor) in inherited {
        let Some(name) = NAMES.into_iter().find(|known| *known == name) else {
            continue;
        };
        let kept = match contents(descriptor).and_then(|bytes| read(&bytes)) {
            Ok(kept) => kept,
            Err(error) => {
                refused = Some(error);
                continue;
            }
        };
        if kept.version != atomos_version::STATED {
            refused = Some(Error::Version(kept.version));
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(best, _)| kept.model.generation > best.model.generation)
        {
            best = Some((kept, name));
        }
    }
    match best {
        Some((kept, name)) => {
            let layers = layers(&kept.model)?;
            Ok(Some(Taken {
                model: kept.model,
                layers,
                profiles: kept.profiles,
                name,
                beside_refused: refused.is_some(),
            }))
        }
        None => refused.map_or(Ok(None), Err),
    }
}

/// systemd's file-descriptor store, reached on its notification socket.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Store {
    /// The notification socket, `NOTIFY_SOCKET`'s value; none where systemd
    /// does not listen.
    socket: Option<String>,
    /// Which of [`NAMES`] the next memfd is stored under.
    next: usize,
    /// Under which of [`NAMES`] systemd may hold a memfd.
    held: [bool; 2],
}

impl Store {
    /// The store behind `socket`, `NOTIFY_SOCKET`'s value, which handed in
    /// descriptors of the names `handed` at the start: the next memfd is
    /// stored under a name of [`NAMES`] it did not hand in -- where it
    /// handed in both, under the one not taken up ([`Store::took`]). Where
    /// what it handed in is not known, it may hold both.
    #[must_use]
    pub fn at(socket: Option<String>, handed: Option<&[String]>) -> Self {
        let held = handed.map_or([true; 2], |handed| {
            NAMES.map(|name| handed.iter().any(|handed| handed == name))
        });
        let next = held.iter().position(|held| !held).unwrap_or(0);
        Self { socket, next, held }
    }

    /// The model kept under `name` was taken up: the next is stored under
    /// the other name, so that the one taken up stays until a newer one is
    /// stored.
    pub fn took(&mut self, name: &str) {
        if let Some(taken) = NAMES.iter().position(|known| *known == name) {
            self.next = 1 - taken;
        }
    }

    /// `bytes` kept: what systemd still holds under the next name removed,
    /// a sealed memfd stored under it, and only then the one under the
    /// other name removed -- never more than two held
    /// (`FileDescriptorStoreMax=2`), and never none.
    ///
    /// # Errors
    ///
    /// Where the memfd cannot be made or the socket reached.
    pub fn store(&mut self, bytes: &[u8]) -> Result<(), io::Error> {
        let Some(socket) = self.socket.as_deref().filter(|socket| !socket.is_empty()) else {
            return Ok(());
        };
        let address = match socket.strip_prefix('@') {
            Some(name) => SocketAddrUnix::new_abstract_name(name.as_bytes())?,
            None => SocketAddrUnix::new(socket)?,
        };
        let memfd = sealed(bytes)?;
        let (name, older) = (NAMES[self.next], NAMES[1 - self.next]);
        let sender = std::os::unix::net::UnixDatagram::unbound()?;
        let removed = |name: &str| {
            atomos_syscall::net::sendmsg_to(
                &sender,
                format!("FDSTOREREMOVE=1\nFDNAME={name}").as_bytes(),
                &[],
                &address,
            )
        };
        if self.held[self.next] {
            removed(name)?;
            self.held[self.next] = false;
        }
        atomos_syscall::net::sendmsg_to(
            &sender,
            format!("FDSTORE=1\nFDNAME={name}").as_bytes(),
            &[memfd.as_fd()],
            &address,
        )?;
        self.held[self.next] = true;
        removed(older)?;
        self.held[1 - self.next] = false;
        self.next = 1 - self.next;
        Ok(())
    }
}

/// A lineage for a start that takes no model up: 128 bits of the kernel's
/// randomness -- an identifier, not a secret (decision 0136).
///
/// # Errors
///
/// Where the kernel gives none.
pub fn lineage() -> Result<String, io::Error> {
    let mut bytes = [0; LINEAGE_DIGITS / 2];
    atomos_syscall::random::fill(&mut bytes)?;
    Ok(lineage_of(bytes))
}

/// The descriptors systemd handed in at the start, by their names, as
/// `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` say them
/// (`sd_listen_fds_with_names(3)`); none where they name another process or
/// no count; unknown -- none, where they could not be taken: what systemd
/// holds is then not known ([`Store::at`]).
#[must_use]
pub fn inherited(
    pid: Option<&str>,
    count: Option<&str>,
    names: Option<&str>,
    ours: i32,
) -> Option<Vec<(String, OwnedFd)>> {
    let ours = ours.to_string();
    if pid != Some(ours.as_str()) {
        return Some(Vec::new());
    }
    let Some(count) = count.and_then(|count| count.parse::<usize>().ok()) else {
        return Some(Vec::new());
    };
    let descriptors = atomos_syscall::io::take_inherited(count).ok()?;
    let names: Vec<String> = names
        .unwrap_or_default()
        .split(':')
        .map(str::to_owned)
        .collect();
    Some(
        descriptors
            .into_iter()
            .enumerate()
            .map(|(index, descriptor)| (names.get(index).cloned().unwrap_or_default(), descriptor))
            .collect(),
    )
}
