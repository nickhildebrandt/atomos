// SPDX-License-Identifier: Apache-2.0

//! The ingress program loaded and pinned, its tables written, its links
//! made and pinned (decision 0086, roadmap M5.159) -- the one file of
//! atomos that asks the kernel to load or attach a BPF program, through
//! `atomos-syscall`'s bpf(2) and the object's own reader ([`super::object`]).
//!
//! [`Loaded`] is an instance of the program with maps of its own, made from
//! the object: the one `atomos-ingress load` pins, and the one the test
//! daemon runs frames through. [`Pinned`] is the program, its maps and its
//! links as they are pinned in the ingress program's BPF filesystem
//! ([`PINS`](atomos_ingress_definition::layout::PINS)): what `atomos-ingress
//! attach` and `detach` write, holding `CAP_BPF` and `CAP_NET_ADMIN` for as
//! long as each runs, and what `atomos-ingress clients` writes the clients
//! into, holding neither -- a pinned map is opened by its file's
//! permissions alone, whatever `kernel.unprivileged_bpf_disabled` says
//! (Linux 6.5's `bpf: move unprivileged checks into map_create() and
//! bpf_prog_load()`).
//!
//! **What is loaded is what the layout says.** The object is read whole
//! first, and loaded only where every map it defines is the one the
//! program's layout defines (`layout::MAPS`), by name, kind and sizes, and
//! the program is the layout's: an object the build did not compile from
//! the program's sources is refused before the kernel is asked anything
//! ([`prepared`]). Each map is made, the budgets written, each map reference
//! of the program made the map's descriptor, and the program loaded -- the
//! kernel's verifier its judge; where it refuses, the program is loaded
//! again with the verifier's log asked for, and the log's last lines are
//! said with the refusal.
//!
//! Every call to the kernel here acts on the kernel of the machine it runs
//! on, and the build machine's kernel loads no program for an unprivileged
//! user; so no test outside a machine reaches those, and the file is on
//! `ci/coverage-machines.tsv`, measured in the gateway's machine of an
//! acceptance test (M0.101). What it decides before the kernel is asked --
//! the object held to the layout -- is covered here with built objects;
//! what is written where is `program`'s and `clients`', each covered whole
//! with a stand-in; the acceptance tests hold its effect -- the tag of what
//! the kernel runs, the frames it drops -- on a booted machine.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_ingress_definition::budgets::{self, Class};
use atomos_ingress_definition::layout::{
    BROADCASTERS, CLIENTS, INTERFACES, LIMITS, LINKS, MAPS, MULTICASTERS, NEWCOMERS, PINNED,
    PROGRAM,
};
use atomos_ingress_definition::leases::Hardware;
use atomos_syscall::bpf::{
    ATTACH_TYPE_XDP, Link, Map, MapDefinition, PROG_TYPE_XDP, Program, ProgramDefinition, Update,
    XdpMode,
};
use atomos_syscall_process::Errno;

use super::Mode;
use super::object::{self, Object};
use super::runs::{self, Run, context, uninterrupted};

/// The section an XDP program's object holds it in.
const SECTION: &str = "xdp";

/// The bytes of the verifier's log the program is loaded again with where
/// the kernel refused it: the kernel keeps the log's end where it is
/// longer (Linux 6.4), and the reason is in its last lines.
const LOG: usize = 1 << 22;

/// How many of the log's last lines are said with a refusal.
const SAID: usize = 12;

/// What the kernel would not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The object is none the loader loads.
    #[error("the ingress program's object is not loaded")]
    Object(#[source] object::Error),
    /// The object is not the program's layout.
    #[error(
        "the ingress program's object is not the program its layout defines: {0}; only the \
         object the build compiles from the program's sources is loaded"
    )]
    Layout(String),
    /// A map the kernel would not make, open or write.
    #[error("the kernel refused the map `{0}`")]
    Map(&'static str, #[source] Errno),
    /// The program the kernel would not load, and the verifier's last
    /// lines.
    #[error("the kernel refused the program{}", said_log(.1))]
    Loaded(#[source] Errno, String),
    /// The program the kernel would not open or say anything of.
    #[error("the kernel refused the pinned program")]
    Program(#[source] Errno),
    /// A run of the program the kernel did not make to its end.
    #[error(transparent)]
    Run(runs::Error),
    /// A link the kernel would not make, open or say anything of.
    #[error("the kernel refused the program's link on the interface {0}")]
    Link(u32, #[source] Errno),
    /// What was not pinned.
    #[error("{0} was not pinned")]
    Pin(String, #[source] Errno),
    /// A pin, or the directory of the links, that the filesystem refused.
    #[error("{0}")]
    Pins(String, #[source] std::io::Error),
}

/// The verifier's last lines, as a refusal says them: none where it said
/// nothing.
fn said_log(log: &str) -> String {
    if log.is_empty() {
        String::new()
    } else {
        format!(", its verifier saying: {log}")
    }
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

/// The object `object`, held to the program's layout: the program
/// [`PROGRAM`] of the section `xdp`, the one program, and every map
/// the layout's, by name, kind and sizes, and no other.
///
/// # Errors
///
/// [`Error::Object`] where it is no object, [`Error::Layout`] where it is
/// not the layout's.
pub fn prepared(object: &[u8]) -> Result<Object, Error> {
    let read = object::read(object).map_err(Error::Object)?;
    match read.programs.as_slice() {
        [program] if program.name == PROGRAM && program.section == SECTION => {}
        _ => {
            let found: Vec<String> = read
                .programs
                .iter()
                .map(|program| format!("{} in `{}`", program.name, program.section))
                .collect();
            return Err(Error::Layout(format!(
                "its programs are [{}], and the layout's is {PROGRAM} in `{SECTION}`",
                found.join(", ")
            )));
        }
    }
    let defined: BTreeMap<&str, (u32, u32, u32, u32, u32)> = read
        .maps
        .iter()
        .map(|map| {
            (
                map.name.as_str(),
                (map.kind, map.key, map.value, map.entries, map.flags),
            )
        })
        .collect();
    let laid: BTreeMap<&str, (u32, u32, u32, u32, u32)> = MAPS
        .iter()
        .map(|map| (map.name, (map.kind, map.key, map.value, map.entries, 0)))
        .collect();
    if defined != laid {
        let differing: Vec<&str> = laid
            .keys()
            .chain(defined.keys())
            .filter(|name| laid.get(*name) != defined.get(*name))
            .copied()
            .collect::<BTreeSet<&str>>()
            .into_iter()
            .collect();
        return Err(Error::Layout(format!(
            "its maps {} differ from the layout's",
            differing.join(", ")
        )));
    }
    Ok(read)
}

/// The program, loaded with maps of its own.
#[derive(Debug)]
pub struct Loaded {
    program: Program,
    maps: BTreeMap<&'static str, Map>,
}

impl Loaded {
    /// The object's program loaded -- the kernel's verifier its first
    /// judge -- and every budget written.
    ///
    /// # Errors
    ///
    /// [`Error`] where the object is not the layout's, or the kernel takes
    /// a map, a budget or the program not.
    pub fn new(object: &[u8]) -> Result<Self, Error> {
        let object = prepared(object)?;
        let mut maps = BTreeMap::new();
        for map in MAPS {
            let made = Map::create(
                map.name,
                &MapDefinition {
                    kind: map.kind,
                    key: map.key,
                    value: map.value,
                    entries: map.entries,
                    flags: 0,
                },
            )
            .map_err(|error| Error::Map(map.name, error))?;
            maps.insert(map.name, made);
        }
        let loaded = Self::of(&object, maps)?;
        {
            let limits = loaded.map(LIMITS.name)?;
            for (index, limit) in (0_u32..).zip(budgets::limits()) {
                let value: Vec<u8> = limit.iter().flat_map(|half| half.to_ne_bytes()).collect();
                limits
                    .update(&index.to_ne_bytes(), &value, Update::Any)
                    .map_err(|error| Error::Map(LIMITS.name, error))?;
            }
        }
        Ok(loaded)
    }

    /// The program of `object` loaded on `maps`, each map reference made
    /// its map's descriptor; where the kernel refuses it, loaded again for
    /// the verifier's log.
    fn of(object: &Object, maps: BTreeMap<&'static str, Map>) -> Result<Self, Error> {
        let [read] = object.programs.as_slice() else {
            return Err(Error::Layout("it holds no one program".to_owned()));
        };
        let instructions = read
            .relocated(|name| {
                maps.get(name)
                    .map(|map| map.as_fd().as_raw_fd().cast_unsigned())
            })
            .map_err(|unresolved| Error::Layout(atomos_error::said(&unresolved)))?;
        let licence = CString::new(object.licence.as_str())
            .map_err(|_| Error::Layout("its licence holds a NUL".to_owned()))?;
        let definition = ProgramDefinition {
            kind: PROG_TYPE_XDP,
            name: PROGRAM,
            attach: ATTACH_TYPE_XDP,
            license: &licence,
        };
        let program = match Program::load(&definition, &instructions, (&mut [], 0)) {
            Ok(program) => program,
            Err(Errno::PERM) => return Err(Error::Loaded(Errno::PERM, String::new())),
            Err(_) => {
                let mut log = vec![0_u8; LOG];
                let refused = Program::load(&definition, &instructions, (&mut log, 1));
                let error = match refused {
                    Ok(program) => return Ok(Self { program, maps }),
                    Err(error) => error,
                };
                return Err(Error::Loaded(error, last_lines(&log)));
            }
        };
        Ok(Self { program, maps })
    }

    /// The map `name` of the instance.
    fn map(&self, name: &'static str) -> Result<&Map, Error> {
        self.maps.get(name).ok_or(Error::Map(name, Errno::NOENT))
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
            self.map(map.name)?
                .pin(directory.join(map.name))
                .map_err(|error| Error::Pin(format!("the map `{}`", map.name), error))?;
        }
        let clients = directory.join(CLIENTS.name);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the clients' map pinned just above, given to its group"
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
        self.program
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
        written(self.map(INTERFACES.name)?, at, network)
    }

    /// The clients that hold a lease, each by its network and hardware
    /// address ([`source`]): `known`, and no other.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not write one.
    pub fn know(&mut self, known: &BTreeSet<[u8; 12]>) -> Result<(), Error> {
        let clients = self.map(CLIENTS.name)?;
        for key in known {
            clients
                .update(key, &0_u64.to_ne_bytes(), Update::Made)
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
    /// [`Error`] where the kernel does not say them.
    pub fn records(&mut self, class: Class) -> Result<BTreeSet<[u8; 12]>, Error> {
        let name = records_of(class);
        sources(self.map(name)?, name)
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
        let run =
            uninterrupted(|| self.program.test_run(frame, &context, repeat)).map_err(Error::Run)?;
        Ok(Run {
            ran: (run.ran.verdict, run.ran.duration),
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
        self.program.tag().map_err(Error::Program)
    }
}

/// The program the kernel has loaded under the id `id`, by its name and its
/// tag -- what `ip -details link show` says after `prog/xdp`, of the id
/// route netlink names on an interface: none where the kernel has no
/// program of that id, one unloaded between the two asked among them.
///
/// # Errors
///
/// [`Error::Program`] where the kernel refused to open the program or to
/// describe it.
pub fn running(id: u32) -> Result<Option<(String, u64)>, Error> {
    let program = match Program::by_id(id) {
        Ok(program) => program,
        Err(error) if error == Errno::NOENT => return Ok(None),
        Err(error) => return Err(Error::Program(error)),
    };
    let name = program.name().map_err(Error::Program)?;
    let tag = program.tag().map_err(Error::Program)?;
    Ok(Some((name, tag)))
}

/// The last [`SAID`] lines of the verifier's log `log`, up to its NUL,
/// joined by ` | `.
fn last_lines(log: &[u8]) -> String {
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    let text = String::from_utf8_lossy(&log[..end]);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(SAID)..].join(" | ")
}

/// The table of `class`'s records.
const fn records_of(class: Class) -> &'static str {
    match class {
        Class::Dhcp => CLIENTS.name,
        Class::Newcomer => NEWCOMERS.name,
        Class::Broadcast => BROADCASTERS.name,
        Class::Multicast => MULTICASTERS.name,
    }
}

/// The keys of the table `map`, named `name`, each a source.
fn sources(map: &Map, name: &'static str) -> Result<BTreeSet<[u8; 12]>, Error> {
    Ok(map
        .keys()
        .map_err(|error| Error::Map(name, error))?
        .into_iter()
        .filter_map(|key| key.try_into().ok())
        .collect())
}

/// The table of networks `map` written at `at` with `network`.
fn written(map: &Map, at: [u32; 2], network: [u32; 2]) -> Result<(), Error> {
    map.update(&words(at), &words(network), Update::Any)
        .map_err(|error| Error::Map(INTERFACES.name, error))
}

/// Two words in the machine's order, as the program's tables key them.
fn words(pair: [u32; 2]) -> [u8; 8] {
    let mut bytes = [0_u8; 8];
    bytes[..4].copy_from_slice(&pair[0].to_ne_bytes());
    bytes[4..].copy_from_slice(&pair[1].to_ne_bytes());
    bytes
}

/// The pair of words `bytes` holds, as [`words`] writes them.
fn pair(bytes: &[u8]) -> Option<[u32; 2]> {
    let first = u32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?);
    let second = u32::from_ne_bytes(bytes.get(4..8)?.try_into().ok()?);
    Some([first, second])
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

    /// The pinned map `name`.
    fn table(&self, name: &'static str) -> Result<Map, Error> {
        Map::open(self.directory.join(name)).map_err(|error| Error::Map(name, error))
    }

    /// The pinned program.
    fn program(&self) -> Result<Program, Error> {
        Program::open(self.directory.join(PINNED)).map_err(Error::Program)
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
        let program = self.program()?;
        // A run of one, which the kernel never cuts short (`runs`):
        // through the one way every run is made all the same.
        let run = uninterrupted(|| program.test_run(frame, &context, 1)).map_err(Error::Run)?;
        Ok(run.ran.verdict)
    }

    /// The pinned table of `class`'s records, by their keys, as
    /// [`Loaded::records`] reads an instance's.
    ///
    /// # Errors
    ///
    /// [`Error`] where the table is not pinned.
    pub fn records(&self, class: Class) -> Result<BTreeSet<[u8; 12]>, Error> {
        let name = records_of(class);
        sources(&self.table(name)?, name)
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
        let interfaces = self.table(INTERFACES.name)?;
        let mut entries = BTreeMap::new();
        let mut value = [0_u8; 8];
        for key in interfaces
            .keys()
            .map_err(|error| Error::Map(INTERFACES.name, error))?
        {
            // An entry taken away between the keys and its value: gone.
            let found = interfaces
                .lookup(&key, &mut value)
                .map_err(|error| Error::Map(INTERFACES.name, error))?;
            if let (true, Some(at), Some(network)) = (found, pair(&key), pair(&value)) {
                entries.insert(at, network);
            }
        }
        Ok(entries)
    }

    fn enter(&mut self, at: [u32; 2], network: [u32; 2]) -> Result<(), Error> {
        written(&self.table(INTERFACES.name)?, at, network)
    }

    fn remove(&mut self, at: [u32; 2]) -> Result<(), Error> {
        self.table(INTERFACES.name)?
            .delete(&words(at))
            .map(drop)
            .map_err(|error| Error::Map(INTERFACES.name, error))
    }

    fn linked(&mut self) -> Result<BTreeMap<u32, u32>, Error> {
        let directory = self.directory.join(LINKS);
        let entries = std::fs::read_dir(&directory).map_err(|error| {
            Error::Pins(
                format!("the links' directory {} read", directory.display()),
                error,
            )
        })?;
        // Each pinned link asked of the kernel, by the port its pin is
        // named for: the interface it runs on -- nought once another
        // process with `CAP_NET_ADMIN` detached it, or its interface went
        // (`bpf_xdp_link_fill_link_info`).
        let mut linked = BTreeMap::new();
        for entry in entries.filter_map(Result::ok) {
            let Some(port) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let information = Link::open(entry.path())
                .and_then(|link| link.information())
                .map_err(|error| Error::Link(port, error))?;
            linked.insert(port, information.ifindex.unwrap_or(0));
        }
        Ok(linked)
    }

    fn link(&mut self, port: u32) -> Result<Mode, Error> {
        let program = self.program()?;
        let (link, mode) = match program.link_xdp(port, XdpMode::Driver) {
            Ok(link) => (link, Mode::Native),
            Err(_) => (
                program
                    .link_xdp(port, XdpMode::Generic)
                    .map_err(|error| Error::Link(port, error))?,
                Mode::Generic,
            ),
        };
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
        sources(&self.table(CLIENTS.name)?, CLIENTS.name)
    }

    fn insert(&mut self, key: [u8; 12]) -> Result<(), Error> {
        // BPF_NOEXIST: a client the program counts already keeps its count.
        match self
            .table(CLIENTS.name)?
            .update(&key, &0_u64.to_ne_bytes(), Update::Made)
        {
            Ok(()) | Err(Errno::EXIST) => Ok(()),
            Err(error) => Err(Error::Map(CLIENTS.name, error)),
        }
    }

    fn remove(&mut self, key: [u8; 12]) -> Result<(), Error> {
        self.table(CLIENTS.name)?
            .delete(&key)
            .map(drop)
            .map_err(|error| Error::Map(CLIENTS.name, error))
    }
}

#[cfg(test)]
mod tests {
    use atomos_ingress_definition::layout::{MAPS, PROGRAM};
    use atomos_syscall_process::Errno;

    use super::{Error, last_lines, pair, prepared, words};
    use crate::xdp::object::tests::Built;

    /// The layout's maps, each by its name and its definition's five words.
    fn laid() -> Vec<(&'static str, [u32; 5])> {
        MAPS.iter()
            .map(|map| (map.name, [map.kind, map.key, map.value, map.entries, 0]))
            .collect()
    }

    #[test]
    fn an_object_of_the_layout_s_maps_and_program_is_prepared() {
        let object = prepared(&Built::of(PROGRAM, "xdp", &laid()).bytes()).expect("the layout's");
        assert_eq!(object.programs[0].name, PROGRAM);
        assert_eq!(object.maps.len(), MAPS.len());
    }

    #[test]
    fn an_object_that_is_not_the_layout_s_is_refused_before_the_kernel_is_asked() {
        let said = |bytes: &[u8]| atomos_error::said(&prepared(bytes).expect_err("refused"));
        assert!(
            said(b"no object").starts_with("the ingress program's object is not loaded: "),
            "{}",
            said(b"no object")
        );
        assert_eq!(
            said(&Built::of("other", "xdp", &laid()).bytes()),
            "the ingress program's object is not the program its layout defines: its programs \
             are [other in `xdp`], and the layout's is atomos_ingress in `xdp`; only the object \
             the build compiles from the program's sources is loaded"
        );
        assert!(
            said(&Built::of(PROGRAM, "tc", &laid()).bytes()).contains("[atomos_ingress in `tc`]")
        );
        // A map of other sizes, one missing, one more.
        let mut other = laid();
        other[1].1[2] = 8;
        assert!(
            said(&Built::of(PROGRAM, "xdp", &other).bytes())
                .contains("its maps limits differ from the layout's"),
            "{}",
            said(&Built::of(PROGRAM, "xdp", &other).bytes())
        );
        let mut fewer = laid();
        fewer.pop();
        assert!(
            said(&Built::of(PROGRAM, "xdp", &fewer).bytes()).contains("its maps dropped differ")
        );
        let mut more = laid();
        more.push(("extra", [1, 4, 4, 1, 0]));
        assert!(said(&Built::of(PROGRAM, "xdp", &more).bytes()).contains("its maps extra differ"));
        // Flags the layout does not give a map.
        let mut flagged = laid();
        flagged[0].1[4] = 1;
        assert!(
            said(&Built::of(PROGRAM, "xdp", &flagged).bytes())
                .contains("its maps interfaces differ")
        );
    }

    #[test]
    fn a_refusal_says_the_verifier_s_last_lines() {
        let mut log = Vec::new();
        for line in 0..20 {
            log.extend_from_slice(format!("{line}: r0 = 1\n\n").as_bytes());
        }
        log.extend_from_slice(b"\0what the kernel left behind");
        let last = last_lines(&log);
        assert!(last.starts_with("8: r0 = 1 | 9: r0 = 1"), "{last}");
        assert!(last.ends_with("19: r0 = 1"), "{last}");
        assert_eq!(last.matches(" | ").count(), 11);
        assert_eq!(last_lines(b"one line"), "one line");
        assert_eq!(
            Error::Loaded(Errno::ACCESS, last_lines(b"R1 invalid mem access\n")).to_string(),
            "the kernel refused the program, its verifier saying: R1 invalid mem access"
        );
        assert_eq!(
            Error::Loaded(Errno::PERM, String::new()).to_string(),
            "the kernel refused the program"
        );
    }

    #[test]
    fn a_table_s_pair_of_words_is_written_and_read_in_the_machine_s_order() {
        let written = words([3, 30]);
        assert_eq!(written[..4], 3_u32.to_ne_bytes());
        assert_eq!(pair(&written), Some([3, 30]));
        assert_eq!(pair(&written[..7]), None);
    }
}
