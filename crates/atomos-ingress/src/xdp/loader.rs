// SPDX-License-Identifier: Apache-2.0

//! The ingress program over aya (decision 0086): loaded and pinned, its
//! tables written, its links made and pinned -- the one file of atomos that
//! asks the kernel to load or attach a BPF program.
//!
//! [`Loaded`] is an instance of the program with maps of its own, made from
//! the object: the one `atomos-ingress load` pins, and the one the test
//! daemon runs frames through. [`Pinned`] is the program, its maps and its
//! links as they are pinned in the ingress program's BPF filesystem
//! ([`super::layout::PINS`]): what `atomos-ingress attach` and `detach`
//! write, holding `CAP_BPF` and `CAP_NET_ADMIN` for as long as each runs,
//! and what `atomos-ingress clients` writes the clients into, holding
//! neither -- a pinned map is opened by its file's permissions alone,
//! whatever `kernel.unprivileged_bpf_disabled` says (Linux 6.5's
//! `bpf: move unprivileged checks into map_create() and bpf_prog_load()`).
//!
//! Every call here acts on the kernel of the machine it runs on, and the
//! build machine's kernel loads no program for an unprivileged user; so no
//! test outside a machine reaches it, and the file is on
//! `ci/coverage-machines.tsv`, measured in the gateway's machine of an
//! acceptance test (M0.101). It decides nothing: what is written where
//! is `program`'s and `clients`', each covered whole with a stand-in; the
//! acceptance tests hold its effect -- the tag of what the kernel runs, the
//! frames it drops -- on a booted machine.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use aya::Ebpf;
use aya::maps::{Array, HashMap, Map, MapData};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{TestRun, TestRunOptions, Xdp, XdpMode};
use aya_obj::programs::XdpAttachType;

use super::budgets::{self, Class};
use super::layout::{
    BROADCASTERS, CLIENTS, INTERFACES, LIMITS, LINKS, MAPS, MULTICASTERS, NEWCOMERS, PINNED,
    PROGRAM,
};
use super::leases::Hardware;
use super::runs::{self, Run, context, uninterrupted};
use super::{Mode, links};

/// What the kernel would not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The object was not loaded: unreadable, or refused by the kernel.
    #[error("the ingress program was not loaded")]
    Loaded(#[source] aya::EbpfError),
    /// The object has no program or map of the name the loader asks for.
    #[error("the object has no {0}")]
    Absent(&'static str),
    /// A program the kernel would not take or attach.
    #[error("the kernel refused the program")]
    Program(#[source] aya::programs::ProgramError),
    /// A run of the program the kernel did not make to its end.
    #[error(transparent)]
    Run(runs::Error),
    /// A link the kernel says nothing of.
    #[error("the kernel says nothing of the program's link")]
    Link(#[source] aya::programs::links::LinkError),
    /// A map the kernel would not open or write.
    #[error("the kernel refused the map `{0}`")]
    Map(&'static str, #[source] aya::maps::MapError),
    /// What was not pinned.
    #[error("{0} was not pinned")]
    Pin(String, #[source] aya::pin::PinError),
    /// A pin, or the directory of the links, that the filesystem refused.
    #[error("{0}")]
    Pins(String, #[source] std::io::Error),
}

/// A source as the program keys it: the network's number, the hardware
/// address, and two bytes of nought (`struct source` in `ingress.c`).
#[must_use]
pub fn source(network: u32, hardware: Hardware) -> [u8; 12] {
    let mut key = [0_u8; 12];
    key[..4].copy_from_slice(&network.to_ne_bytes());
    key[4..10].copy_from_slice(&hardware);
    key
}

/// The program, loaded with maps of its own.
#[derive(Debug)]
pub struct Loaded {
    ebpf: Ebpf,
}

impl Loaded {
    /// The object's program loaded -- the kernel's verifier its first
    /// judge -- and every budget written.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel takes the object, its program or a
    /// budget not.
    pub fn new(object: &[u8]) -> Result<Self, Error> {
        let mut ebpf = Ebpf::load(object).map_err(Error::Loaded)?;
        {
            let map = ebpf
                .map_mut(LIMITS.name)
                .ok_or(Error::Absent("map `limits`"))?;
            let mut limits: Array<_, [u64; 2]> =
                Array::try_from(map).map_err(|error| Error::Map(LIMITS.name, error))?;
            for (index, limit) in (0_u32..).zip(budgets::limits()) {
                limits
                    .set(index, &limit, 0)
                    .map_err(|error| Error::Map(LIMITS.name, error))?;
            }
        }
        program(&mut ebpf)?.load().map_err(Error::Program)?;
        Ok(Self { ebpf })
    }

    /// The program and every map pinned under `directory`, by their names,
    /// with the directory of the links beside them: the program's owner's
    /// alone, but for the clients, which its group may write too.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel or the filesystem pins one not.
    pub fn pin(&mut self, directory: &Path) -> Result<(), Error> {
        for map in MAPS {
            let path = directory.join(map.name);
            self.ebpf
                .map(map.name)
                .ok_or(Error::Absent("map"))?
                .pin(&path)
                .map_err(|error| Error::Pin(format!("the map `{}`", map.name), error))?;
        }
        let clients = directory.join(CLIENTS.name);
        #[expect(
            clippy::disallowed_methods,
            reason = "the clients' map is pinned writable by the program's group at 0660"
        )]
        std::fs::set_permissions(&clients, std::fs::Permissions::from_mode(0o660)).map_err(
            |error| {
                Error::Pins(
                    format!(
                        "the clients' table at {} kept from its group",
                        clients.display()
                    ),
                    error,
                )
            },
        )?;
        program(&mut self.ebpf)?
            .pin(directory.join(PINNED))
            .map_err(|error| Error::Pin("the program".to_owned(), error))?;
        let links = directory.join(LINKS);
        std::fs::create_dir(&links).map_err(|error| {
            Error::Pins(format!("the links' directory {}", links.display()), error)
        })
    }

    /// The network `network` -- the bits of its protections and its number
    /// -- for the frames that arrive as `at` says: the port's index and the
    /// VLAN's number, nought for none.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not write it.
    pub fn enter(&mut self, at: [u32; 2], network: [u32; 2]) -> Result<(), Error> {
        let mut interfaces = hash::<[u32; 2], [u32; 2]>(&mut self.ebpf, INTERFACES.name)?;
        interfaces
            .insert(&at, &network, 0)
            .map_err(|error| Error::Map(INTERFACES.name, error))
    }

    /// The clients that hold a lease, each by its network and hardware
    /// address ([`source`]): `known`, and no other.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not write one.
    pub fn know(&mut self, known: &BTreeSet<[u8; 12]>) -> Result<(), Error> {
        let mut clients = hash::<[u8; 12], u64>(&mut self.ebpf, CLIENTS.name)?;
        for key in known {
            clients
                .insert(key, &0, 1)
                .map_err(|error| Error::Map(CLIENTS.name, error))?;
        }
        Ok(())
    }

    /// The records the program holds of `class`'s sources, by their keys
    /// (`struct source`): the clients with a lease for DHCP, and the table
    /// of the class's own for the others.
    ///
    /// # Errors
    ///
    /// [`Error`] where the object has no such table.
    pub fn records(&mut self, class: Class) -> Result<BTreeSet<[u8; 12]>, Error> {
        let name = match class {
            Class::Dhcp => CLIENTS.name,
            Class::Newcomer => NEWCOMERS.name,
            Class::Broadcast => BROADCASTERS.name,
            Class::Multicast => MULTICASTERS.name,
        };
        let records = hash::<[u8; 12], u64>(&mut self.ebpf, name)?;
        Ok(records.keys().filter_map(Result::ok).collect())
    }

    /// The kernel's verdict on `frame`, arriving on the interface
    /// `ifindex`, and what a run cost it: the program run `repeat` times by
    /// `BPF_PROG_TEST_RUN`, on this instance's maps, and the mean of the
    /// runs' times -- made again where the kernel cut it short
    /// ([`runs`]), and how often it was. A run of many is handed only a
    /// frame whose verdict does not depend on what its earlier runs wrote
    /// to the maps, which a run made again runs more often.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not run it.
    pub fn run(
        &mut self,
        frame: &[u8],
        ifindex: u32,
        repeat: u32,
    ) -> Result<Run<(u32, std::time::Duration)>, Error> {
        let context = context(frame, ifindex);
        let xdp = program(&mut self.ebpf)?;
        let run = uninterrupted(|| {
            xdp.test_run(TestRunOptions {
                data_in: Some(frame),
                ctx_in: Some(&context),
                repeat,
                ..TestRunOptions::new()
            })
        })
        .map_err(Error::Run)?;
        Ok(Run {
            ran: (run.ran.return_value, run.ran.duration),
            interruptions: run.interruptions,
        })
    }

    /// The tag the kernel gave the program: the first eight bytes of the
    /// SHA-1 of its instructions, the maps' descriptors left out -- the
    /// kernel's own name for exactly this program.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not say it.
    pub fn tag(&mut self) -> Result<u64, Error> {
        let info = program(&mut self.ebpf)?.info().map_err(Error::Program)?;
        Ok(info.tag())
    }
}

/// The program the kernel has loaded under the id `id`, by its name and its
/// tag -- what `ip -details link show` says after `prog/xdp`: none where
/// the kernel lists none of that id.
///
/// # Errors
///
/// [`Error::Program`] where the kernel refused to describe a program and
/// none of that id was described.
pub fn running(id: u32) -> Result<Option<(String, u64)>, Error> {
    let found = super::links::first_described(aya::programs::loaded_programs(), |program| {
        program.id() == id
    })
    .map_err(Error::Program)?;
    Ok(found.map(|program| {
        let name = program.name_as_str().unwrap_or_default().to_owned();
        (name, program.tag())
    }))
}

/// The object's hash map `name`, of keys `K` and values `V`.
fn hash<'a, K: aya::Pod, V: aya::Pod>(
    ebpf: &'a mut Ebpf,
    name: &'static str,
) -> Result<HashMap<&'a mut MapData, K, V>, Error> {
    let map = ebpf.map_mut(name).ok_or(Error::Absent("a map"))?;
    HashMap::try_from(map).map_err(|error| Error::Map(name, error))
}

/// The object's ingress program.
fn program(ebpf: &mut Ebpf) -> Result<&mut Xdp, Error> {
    ebpf.program_mut(PROGRAM)
        .ok_or(Error::Absent("program `atomos_ingress`"))?
        .try_into()
        .map_err(Error::Program)
}

/// The program, its maps and its links as they are pinned under a
/// directory.
#[derive(Debug, Clone)]
pub struct Pinned {
    directory: PathBuf,
}

impl Pinned {
    /// What is pinned under `directory`.
    #[must_use]
    pub fn at(directory: &Path) -> Self {
        Self {
            directory: directory.to_path_buf(),
        }
    }

    /// The pinned hash map `name`, of keys `K` and values `V`.
    fn table<K: aya::Pod, V: aya::Pod>(
        &self,
        name: &'static str,
    ) -> Result<HashMap<MapData, K, V>, Error> {
        let data = MapData::from_pin(self.directory.join(name))
            .map_err(|error| Error::Map(name, error))?;
        HashMap::try_from(Map::HashMap(data)).map_err(|error| Error::Map(name, error))
    }

    /// Where the link of the port `port` is pinned.
    fn link_pin(&self, port: u32) -> PathBuf {
        self.directory.join(LINKS).join(port.to_string())
    }

    /// The pinned program's verdict on `frame`, arriving on the interface
    /// `ifindex`: run once by `BPF_PROG_TEST_RUN` on the live maps, as the
    /// kernel runs it on a frame of the interface's -- what a record it
    /// makes is the program's own judgement of where the frame arrived.
    ///
    /// # Errors
    ///
    /// [`Error`] where the program is not pinned or the kernel does not
    /// run it.
    pub fn tried(&self, frame: &[u8], ifindex: u32) -> Result<u32, Error> {
        let context = context(frame, ifindex);
        let xdp = Xdp::from_pin(self.directory.join(PINNED), XdpAttachType::Interface)
            .map_err(Error::Program)?;
        // A run of one, which the kernel never cuts short (`runs`):
        // through the one way every run is made all the same.
        let run = uninterrupted(|| {
            xdp.test_run(TestRunOptions {
                data_in: Some(frame),
                ctx_in: Some(&context),
                repeat: 1,
                ..TestRunOptions::new()
            })
        })
        .map_err(Error::Run)?;
        Ok(run.ran.return_value)
    }

    /// The pinned table of `class`'s records, by their keys, as
    /// [`Loaded::records`] reads an instance's.
    ///
    /// # Errors
    ///
    /// [`Error`] where the table is not pinned.
    pub fn records(&self, class: Class) -> Result<BTreeSet<[u8; 12]>, Error> {
        let name = match class {
            Class::Dhcp => CLIENTS.name,
            Class::Newcomer => NEWCOMERS.name,
            Class::Broadcast => BROADCASTERS.name,
            Class::Multicast => MULTICASTERS.name,
        };
        let records = self.table::<[u8; 12], u64>(name)?;
        Ok(records.keys().filter_map(Result::ok).collect())
    }

    /// Every pin taken away -- each link with its pin detached by the
    /// kernel, the maps freed once nothing holds them -- and the directory
    /// of the links with them: what is gone already is no failure.
    ///
    /// # Errors
    ///
    /// [`Error::Pins`] for a pin the filesystem kept.
    pub fn unpin_all(&self) -> Result<(), Error> {
        let gone = |path: &Path| match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(Error::Pins(
                format!("the pin {} taken away", path.display()),
                error,
            )),
            _ => Ok(()),
        };
        let links = self.directory.join(LINKS);
        if let Ok(entries) = std::fs::read_dir(&links) {
            for entry in entries.filter_map(Result::ok) {
                gone(&entry.path())?;
            }
        }
        match std::fs::remove_dir(&links) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::Pins(
                    format!("the links' directory {} taken away", links.display()),
                    error,
                ));
            }
            _ => {}
        }
        gone(&self.directory.join(PINNED))?;
        for map in MAPS {
            gone(&self.directory.join(map.name))?;
        }
        Ok(())
    }
}

impl crate::program::Kernel for Pinned {
    type Error = Error;

    fn load(&mut self, object: &[u8]) -> Result<u64, Error> {
        let mut loaded = Loaded::new(object)?;
        loaded.pin(&self.directory)?;
        loaded.tag()
    }

    fn unload(&mut self) -> Result<(), Error> {
        self.unpin_all()
    }

    fn entries(&mut self) -> Result<BTreeMap<[u32; 2], [u32; 2]>, Error> {
        let interfaces = self.table::<[u32; 2], [u32; 2]>(INTERFACES.name)?;
        Ok(interfaces.iter().filter_map(Result::ok).collect())
    }

    fn enter(&mut self, at: [u32; 2], network: [u32; 2]) -> Result<(), Error> {
        let mut interfaces = self.table::<[u32; 2], [u32; 2]>(INTERFACES.name)?;
        interfaces
            .insert(&at, &network, 0)
            .map_err(|error| Error::Map(INTERFACES.name, error))
    }

    fn remove(&mut self, at: [u32; 2]) -> Result<(), Error> {
        let mut interfaces = self.table::<[u32; 2], [u32; 2]>(INTERFACES.name)?;
        match interfaces.remove(&at) {
            Err(aya::maps::MapError::KeyNotFound) | Ok(()) => Ok(()),
            Err(error) => Err(Error::Map(INTERFACES.name, error)),
        }
    }

    fn linked(&mut self) -> Result<BTreeMap<u32, u32>, Error> {
        let directory = self.directory.join(LINKS);
        let entries = std::fs::read_dir(&directory).map_err(|error| {
            Error::Pins(
                format!("the links' directory {} read", directory.display()),
                error,
            )
        })?;
        // Each pinned link opened -- its descriptor held while the kernel
        // is asked of all of them -- by the port its pin is named for.
        let mut opened = Vec::new();
        for entry in entries.filter_map(Result::ok) {
            let Some(port) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let link = FdLink::from(PinnedLink::from_pin(entry.path()).map_err(Error::Link)?);
            let id = link.info().map_err(Error::Link)?.id();
            opened.push((port, id, link));
        }
        let running = links::held(Path::new(links::DESCRIPTORS));
        Ok(opened
            .iter()
            .map(|(port, id, _)| (*port, running.get(id).copied().unwrap_or(0)))
            .collect())
    }

    fn link(&mut self, port: u32) -> Result<Mode, Error> {
        let mut xdp = Xdp::from_pin(self.directory.join(PINNED), XdpAttachType::Interface)
            .map_err(Error::Program)?;
        let (id, mode) = match xdp.attach(port, XdpMode::Driver).ok() {
            Some(id) => (id, Mode::Native),
            None => (
                xdp.attach(port, XdpMode::Skb).map_err(Error::Program)?,
                Mode::Generic,
            ),
        };
        let taken = xdp.take_link(id).map_err(Error::Program)?;
        let link = FdLink::try_from(taken).map_err(Error::Link)?;
        let path = self.link_pin(port);
        link.pin(&path)
            .map_err(|error| Error::Pin(format!("the link at {}", path.display()), error))?;
        Ok(mode)
    }

    fn unlink(&mut self, port: u32) -> Result<(), Error> {
        let path = self.link_pin(port);
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(Error::Pins(
                format!("the link's pin {} taken away", path.display()),
                error,
            )),
            _ => Ok(()),
        }
    }
}

impl crate::clients::Table for Pinned {
    type Error = Error;

    fn keys(&mut self) -> Result<BTreeSet<[u8; 12]>, Error> {
        let clients = self.table::<[u8; 12], u64>(CLIENTS.name)?;
        Ok(clients.keys().filter_map(Result::ok).collect())
    }

    fn insert(&mut self, key: [u8; 12]) -> Result<(), Error> {
        let mut clients = self.table::<[u8; 12], u64>(CLIENTS.name)?;
        // BPF_NOEXIST: a client the program counts already keeps its count.
        match clients.insert(&key, &0, 1) {
            Ok(()) => Ok(()),
            Err(aya::maps::MapError::SyscallError(failed))
                if failed.io_error.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                Ok(())
            }
            Err(error) => Err(Error::Map(CLIENTS.name, error)),
        }
    }

    fn remove(&mut self, key: [u8; 12]) -> Result<(), Error> {
        let mut clients = self.table::<[u8; 12], u64>(CLIENTS.name)?;
        match clients.remove(&key) {
            Err(aya::maps::MapError::KeyNotFound) | Ok(()) => Ok(()),
            Err(error) => Err(Error::Map(CLIENTS.name, error)),
        }
    }
}
