// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: rustix has no bpf(2) (dependency audit, item 9; decision
// 0086 as amended by roadmap M5.159).

//! bpf(2): the kernel's BPF maps, programs and links, made, pinned in a BPF
//! file system and opened from there, a map's elements read and written, a
//! program run on a frame, an XDP program linked to an interface, and a
//! control group's device program asked for, opened by its number and
//! replaced by another.
//!
//! Every function opens with the command it makes, as `<linux/bpf.h>` names
//! it and bpf(2) describes it; the header of Linux 6.12 is the reference
//! each structure is laid out by (`raw::bpf`), and the tests hold every
//! field's place to it.
//!
//! The kernel reads a map's key and value through an address alone, by the
//! sizes the map was made with, so a [`Map`] knows its sizes -- from its
//! making, or from the kernel where it is opened -- and refuses a buffer of
//! another length before it asks; a map whose values the kernel keeps for
//! each processor is refused its elements, since the kernel would read and
//! write a value for every one of them (SC-19).
//!
//! The commands a process without `CAP_BPF` may make where
//! `kernel.unprivileged_bpf_disabled` is set are those on objects already
//! made and pinned -- opening a pin by its file's permissions, a map's
//! elements, the information of an object (Linux 6.5); making a map or a
//! program is refused with [`Errno::PERM`].

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use atomos_syscall_process::Errno;

use crate::path::Argument;
use crate::raw;
use crate::raw::bpf::{
    ById, Element, Information, LinkCreate, MapCreate, OBJ_NAME_LEN, Object, ProgAttach, ProgLoad,
    ProgQuery, Second, TestRun,
};

/// `BPF_MAP_TYPE_PERCPU_HASH`, `BPF_MAP_TYPE_PERCPU_ARRAY`,
/// `BPF_MAP_TYPE_LRU_PERCPU_HASH` and `BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE`:
/// the maps whose element calls read and write a value for each processor.
const PER_PROCESSOR: [u32; 4] = [5, 6, 10, 21];

/// `BPF_PROG_TYPE_XDP`.
pub const PROG_TYPE_XDP: u32 = 6;

/// `BPF_XDP`: the attach type of an XDP program on an interface.
pub const ATTACH_TYPE_XDP: u32 = 37;

/// `BPF_LINK_TYPE_XDP`.
pub const LINK_TYPE_XDP: u32 = 6;

/// `BPF_PROG_TYPE_CGROUP_DEVICE`: a program that judges each access of a
/// control group's processes to a device node.
pub const PROG_TYPE_CGROUP_DEVICE: u32 = 15;

/// `BPF_CGROUP_DEVICE`: the attach type of a device program on a control
/// group.
pub const ATTACH_TYPE_CGROUP_DEVICE: u32 = 6;

/// `BPF_F_ALLOW_MULTI`: a program attached beside the group's others, each
/// of which must allow what is asked.
pub const ALLOW_MULTI: u32 = 1 << 1;

/// `BPF_F_REPLACE`: a program attached in the place of one named.
pub const REPLACE: u32 = 1 << 2;

/// `BPF_DEVCG_ACC_MKNOD`: a device program asked of a device node made.
pub const DEVICE_ACCESS_MKNOD: u32 = 1;

/// `BPF_DEVCG_ACC_READ`: a device program asked of a device read.
pub const DEVICE_ACCESS_READ: u32 = 2;

/// `BPF_DEVCG_ACC_WRITE`: a device program asked of a device written.
pub const DEVICE_ACCESS_WRITE: u32 = 4;

/// `BPF_DEVCG_DEV_BLOCK`: a device program asked of a block device.
pub const DEVICE_BLOCK: u32 = 1;

/// `BPF_DEVCG_DEV_CHAR`: a device program asked of a character device.
pub const DEVICE_CHARACTER: u32 = 2;

/// The most programs the kernel attaches to one control group for one
/// attach type (`BPF_CGROUP_MAX_PROGS`); one more is refused (`E2BIG`).
const MOST_IN_A_GROUP: usize = 64;

/// An object's name as the kernel keeps one: at most 15 bytes, letters,
/// digits, `_` and `.` (`bpf_obj_name_cpy`), and its NUL.
fn name(name: &str) -> Result<[u8; OBJ_NAME_LEN], Errno> {
    let bytes = name.as_bytes();
    if bytes.len() >= OBJ_NAME_LEN
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
    {
        return Err(Errno::INVAL);
    }
    let mut kept = [0_u8; OBJ_NAME_LEN];
    kept[..bytes.len()].copy_from_slice(bytes);
    Ok(kept)
}

/// What a map is made as: the fields of `BPF_MAP_CREATE` a map's
/// definition gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapDefinition {
    /// `map_type`: its kind, as `enum bpf_map_type` numbers it.
    pub kind: u32,
    /// `key_size`: the bytes of a key.
    pub key: u32,
    /// `value_size`: the bytes of a value.
    pub value: u32,
    /// `max_entries`: how many it holds at most.
    pub entries: u32,
    /// `map_flags`.
    pub flags: u32,
}

/// How an element is written: `BPF_ANY`, `BPF_NOEXIST`, `BPF_EXIST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Update {
    /// `BPF_ANY`: made or replaced.
    Any,
    /// `BPF_NOEXIST`: made, where there is none; [`Errno::EXIST`] where
    /// there is.
    Made,
    /// `BPF_EXIST`: replaced, where there is one; [`Errno::NOENT`] where
    /// there is none.
    Replaced,
}

impl Update {
    /// Its flag.
    const fn flag(self) -> u64 {
        match self {
            Self::Any => 0,
            Self::Made => 1,
            Self::Replaced => 2,
        }
    }
}

/// A BPF map, by its descriptor, and the sizes of its keys and values.
#[derive(Debug)]
pub struct Map {
    fd: OwnedFd,
    kind: u32,
    key: u32,
    value: u32,
}

impl AsFd for Map {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Map {
    /// `bpf(BPF_MAP_CREATE)`: a map made as `definition` says, named
    /// `name`.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a name the kernel keeps none of; else what the
    /// kernel answered: [`Errno::PERM`] without `CAP_BPF`.
    #[doc(alias = "BPF_MAP_CREATE")]
    pub fn create(name_of: &str, definition: &MapDefinition) -> Result<Self, Errno> {
        let fd = raw::bpf::map_create(&MapCreate {
            map_type: definition.kind,
            key_size: definition.key,
            value_size: definition.value,
            max_entries: definition.entries,
            map_flags: definition.flags,
            inner_map_fd: 0,
            numa_node: 0,
            map_name: name(name_of)?,
        })?;
        Ok(Self {
            fd,
            kind: definition.kind,
            key: definition.key,
            value: definition.value,
        })
    }

    /// `bpf(BPF_OBJ_GET)` of the map pinned at `path`, and
    /// `bpf(BPF_OBJ_GET_INFO_BY_FD)` of its kind and sizes.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::NOENT`] where nothing is pinned
    /// there, [`Errno::ACCESS`] where it is no BPF object or its file's
    /// permissions refuse it, [`Errno::INVAL`] where it is no map.
    #[doc(alias = "BPF_OBJ_GET")]
    pub fn open(path: impl Argument) -> Result<Self, Errno> {
        let fd = path.with_c_str(|path| raw::bpf::obj_get(&Object::new(path, None, 0)))?;
        // `struct bpf_map_info` up to `map_flags`: its type, its number, its
        // key's and its value's sizes, its entries and its flags.
        let mut information = [0_u8; 24];
        if information_of(fd.as_fd(), &mut information)? < 16 {
            return Err(Errno::INVAL);
        }
        Ok(Self {
            kind: word(&information, 0),
            key: word(&information, 8),
            value: word(&information, 12),
            fd,
        })
    }

    /// `bpf(BPF_OBJ_PIN)`: the map pinned at `path`.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::EXIST`] where something is there.
    #[doc(alias = "BPF_OBJ_PIN")]
    pub fn pin(&self, path: impl Argument) -> Result<(), Errno> {
        pin(self.fd.as_fd(), path)
    }

    /// The bytes of a key.
    #[must_use]
    pub const fn key_size(&self) -> u32 {
        self.key
    }

    /// The bytes of a value.
    #[must_use]
    pub const fn value_size(&self) -> u32 {
        self.value
    }

    /// Whether `buffer` is of `size`, and the map one whose elements are
    /// asked once (SC-19).
    fn holds(&self, buffer: &[u8], size: u32) -> Result<(), Errno> {
        if PER_PROCESSOR.contains(&self.kind) || u32::try_from(buffer.len()) != Ok(size) {
            return Err(Errno::INVAL);
        }
        Ok(())
    }

    /// `bpf(BPF_MAP_LOOKUP_ELEM)`: the value at `key` written into `value`;
    /// false where there is none.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a buffer of another size than the map's, or a
    /// map that keeps a value for each processor; else what the kernel
    /// answered.
    #[doc(alias = "BPF_MAP_LOOKUP_ELEM")]
    pub fn lookup(&self, key: &[u8], value: &mut [u8]) -> Result<bool, Errno> {
        self.holds(key, self.key)?;
        self.holds(value, self.value)?;
        found(raw::bpf::element(
            raw::bpf::MAP_LOOKUP_ELEM,
            &Element::new(self.fd.as_fd(), Some(key), Second::Written(value), 0),
        ))
    }

    /// `bpf(BPF_MAP_UPDATE_ELEM)`: `value` written at `key`, as `update`
    /// says.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] as for [`Map::lookup`]; else what the kernel
    /// answered: [`Errno::EXIST`] and [`Errno::NOENT`] as [`Update`] says,
    /// and `E2BIG` where a hash map is full.
    #[doc(alias = "BPF_MAP_UPDATE_ELEM")]
    pub fn update(&self, key: &[u8], value: &[u8], update: Update) -> Result<(), Errno> {
        self.holds(key, self.key)?;
        self.holds(value, self.value)?;
        raw::bpf::element(
            raw::bpf::MAP_UPDATE_ELEM,
            &Element::new(
                self.fd.as_fd(),
                Some(key),
                Second::Read(value),
                update.flag(),
            ),
        )
    }

    /// `bpf(BPF_MAP_DELETE_ELEM)`: the element at `key` taken away; false
    /// where there was none.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] as for [`Map::lookup`]; else what the kernel
    /// answered.
    #[doc(alias = "BPF_MAP_DELETE_ELEM")]
    pub fn delete(&self, key: &[u8]) -> Result<bool, Errno> {
        self.holds(key, self.key)?;
        found(raw::bpf::element(
            raw::bpf::MAP_DELETE_ELEM,
            &Element::new(self.fd.as_fd(), Some(key), Second::None, 0),
        ))
    }

    /// `bpf(BPF_MAP_GET_NEXT_KEY)`: the key after `key` -- the first for
    /// none -- written into `next`; false where there is none after it.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] as for [`Map::lookup`]; else what the kernel
    /// answered.
    #[doc(alias = "BPF_MAP_GET_NEXT_KEY")]
    pub fn next_key(&self, key: Option<&[u8]>, next: &mut [u8]) -> Result<bool, Errno> {
        if let Some(key) = key {
            self.holds(key, self.key)?;
        }
        self.holds(next, self.key)?;
        found(raw::bpf::element(
            raw::bpf::MAP_GET_NEXT_KEY,
            &Element::new(self.fd.as_fd(), key, Second::Written(next), 0),
        ))
    }

    /// Every key of the map, in the kernel's order: asked one after the
    /// other, each from the one before.
    ///
    /// # Errors
    ///
    /// As [`Map::next_key`].
    pub fn keys(&self) -> Result<Vec<Vec<u8>>, Errno> {
        let size = usize::try_from(self.key).map_err(|_| Errno::OVERFLOW)?;
        let mut keys: Vec<Vec<u8>> = Vec::new();
        loop {
            let mut next = vec![0_u8; size];
            if !self.next_key(keys.last().map(Vec::as_slice), &mut next)? {
                return Ok(keys);
            }
            keys.push(next);
        }
    }
}

/// A call that answers [`Errno::NOENT`] for an element that is not there:
/// false for it.
fn found(answered: Result<(), Errno>) -> Result<bool, Errno> {
    match answered {
        Ok(()) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(error) => Err(error),
    }
}

/// `bpf(BPF_OBJ_PIN)` of `object` at `path`.
fn pin(object: BorrowedFd<'_>, path: impl Argument) -> Result<(), Errno> {
    path.with_c_str(|path| raw::bpf::obj_pin(&Object::new(path, Some(object), 0)))
}

/// `bpf(BPF_OBJ_GET)` of what is pinned at `path`.
fn opened(path: impl Argument) -> Result<OwnedFd, Errno> {
    path.with_c_str(|path| raw::bpf::obj_get(&Object::new(path, None, 0)))
}

/// `bpf(BPF_OBJ_GET_INFO_BY_FD)` of `object`, written into `into`: the
/// bytes the kernel wrote.
fn information_of(object: BorrowedFd<'_>, into: &mut [u8]) -> Result<usize, Errno> {
    let length = into.len();
    let mut information = Information::new(object, into)?;
    raw::bpf::obj_get_info_by_fd(&mut information)?;
    Ok(usize::try_from(information.info_len).map_or(length, |written| written.min(length)))
}

/// The four bytes at `at` of `bytes`, in the machine's order: nought past
/// their end.
fn word(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|word| word.try_into().ok())
        .map_or(0, u32::from_ne_bytes)
}

/// How an XDP program is linked to an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpMode {
    /// `XDP_FLAGS_DRV_MODE`: by the driver, before it makes a socket
    /// buffer of the frame.
    Driver,
    /// `XDP_FLAGS_SKB_MODE`: by the kernel, where the driver has none.
    Generic,
}

impl XdpMode {
    /// Its flag.
    const fn flag(self) -> u32 {
        match self {
            Self::Driver => 1 << 2,
            Self::Generic => 1 << 1,
        }
    }
}

/// A run of a program by `BPF_PROG_TEST_RUN`: its verdict, and the mean
/// time of its runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ran {
    /// The verdict of the last run (`retval`).
    pub verdict: u32,
    /// The mean time of the runs (`duration`, in nanoseconds).
    pub duration: Duration,
}

/// A BPF program, by its descriptor.
#[derive(Debug)]
pub struct Program {
    fd: OwnedFd,
}

impl AsFd for Program {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// What the kernel says of a program: its number, its tag and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramInformation {
    /// `id`: its number, the kernel's for as long as it is loaded.
    pub id: u32,
    /// `tag`: the first eight bytes of the SHA-1 of its instructions with
    /// the maps' descriptors left out -- the kernel's own name for exactly
    /// this program.
    pub tag: u64,
    /// `name`: the name it was loaded with, up to its NUL.
    pub name: String,
}

/// `struct bpf_prog_info` up to the end of its name: its type, its number,
/// its tag, the lengths and addresses of its instructions, when and by whom
/// it was loaded, its maps', and its name.
const PROGRAM_INFORMATION: usize = 64 + OBJ_NAME_LEN;

/// What `information` -- `struct bpf_prog_info`'s first
/// [`PROGRAM_INFORMATION`] bytes, as the kernel wrote them -- says of a
/// program: none where it is shorter than the tag's end.
fn program_information(information: &[u8]) -> Option<ProgramInformation> {
    let tag: [u8; 8] = information.get(8..16)?.try_into().ok()?;
    let name = information.get(64..).unwrap_or_default();
    let name = &name[..name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len())];
    Some(ProgramInformation {
        id: word(information, 4),
        tag: u64::from_be_bytes(tag),
        name: String::from_utf8_lossy(name).into_owned(),
    })
}

/// What a program is loaded as: its type, its name and the attach type it
/// is made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramDefinition<'a> {
    /// `prog_type`, as `enum bpf_prog_type` numbers it.
    pub kind: u32,
    /// `prog_name`: at most 15 letters, digits, `_` or `.`.
    pub name: &'a str,
    /// `expected_attach_type`, as `enum bpf_attach_type` numbers it.
    pub attach: u32,
    /// `license`.
    pub license: &'a CStr,
}

impl Program {
    /// `bpf(BPF_PROG_LOAD)`: `instructions` loaded as `definition` says --
    /// the kernel's verifier its first judge -- its log written into `log`
    /// at `log_level` (1 the verifier's account of each path, 2 of each
    /// instruction), or nowhere where `log` is empty.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a name the kernel keeps none of; else what the
    /// kernel answered: [`Errno::PERM`] without `CAP_BPF`, and the
    /// verifier's refusal ([`Errno::INVAL`], [`Errno::ACCESS`]), which
    /// `log` says the reason of; [`Errno::NOSPC`] for a log too short for
    /// what the verifier had to say.
    #[doc(alias = "BPF_PROG_LOAD")]
    pub fn load(
        definition: &ProgramDefinition<'_>,
        instructions: &[u64],
        (log, log_level): (&mut [u8], u32),
    ) -> Result<Self, Errno> {
        let mut attr = ProgLoad::new(
            definition.kind,
            instructions,
            definition.license,
            name(definition.name)?,
            definition.attach,
            (log, log_level),
        )?;
        Ok(Self {
            fd: raw::bpf::prog_load(&mut attr)?,
        })
    }

    /// `bpf(BPF_OBJ_GET)` of the program pinned at `path`.
    ///
    /// # Errors
    ///
    /// As [`Map::open`]; a pin that is no program opens, and the kernel
    /// refuses what is asked of it ([`Errno::INVAL`]).
    #[doc(alias = "BPF_OBJ_GET")]
    pub fn open(path: impl Argument) -> Result<Self, Errno> {
        Ok(Self { fd: opened(path)? })
    }

    /// `bpf(BPF_PROG_GET_FD_BY_ID)`: the program the kernel has loaded
    /// under the number `id` -- a number [`attached`] gives -- opened; none
    /// where it has none of that number, one unloaded since its number was
    /// read among them.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::PERM`] without
    /// `CAP_SYS_ADMIN`.
    #[doc(alias = "BPF_PROG_GET_FD_BY_ID")]
    pub fn by_id(id: u32) -> Result<Option<Self>, Errno> {
        match raw::bpf::prog_get_fd_by_id(&ById {
            prog_id: id,
            next_id: 0,
            open_flags: 0,
        }) {
            Ok(fd) => Ok(Some(Self { fd })),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// `bpf(BPF_OBJ_PIN)`: the program pinned at `path`.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::EXIST`] where something is there.
    #[doc(alias = "BPF_OBJ_PIN")]
    pub fn pin(&self, path: impl Argument) -> Result<(), Errno> {
        pin(self.fd.as_fd(), path)
    }

    /// `bpf(BPF_OBJ_GET_INFO_BY_FD)`: what the kernel says of the program,
    /// its number, its tag and its name.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::INVAL`] where it is no program.
    #[doc(alias = "BPF_OBJ_GET_INFO_BY_FD")]
    pub fn information(&self) -> Result<ProgramInformation, Errno> {
        let mut information = [0_u8; PROGRAM_INFORMATION];
        let written = information_of(self.fd.as_fd(), &mut information)?;
        program_information(&information[..written]).ok_or(Errno::INVAL)
    }

    /// The program's tag, as [`Program::information`] says it.
    ///
    /// # Errors
    ///
    /// As [`Program::information`].
    pub fn tag(&self) -> Result<u64, Errno> {
        self.information().map(|information| information.tag)
    }

    /// `bpf(BPF_PROG_TEST_RUN)`: the program run `repeat` times on `data`,
    /// in the context `context`, on the maps it was loaded with.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::INTR`] for a run of many it cut
    /// short, which it never restarts.
    #[doc(alias = "BPF_PROG_TEST_RUN")]
    pub fn test_run(&self, data: &[u8], context: &[u8], repeat: u32) -> Result<Ran, Errno> {
        let mut attr = TestRun::new(self.fd.as_fd(), data, context, repeat)?;
        raw::bpf::prog_test_run(&mut attr)?;
        Ok(Ran {
            verdict: attr.retval,
            duration: Duration::from_nanos(u64::from(attr.duration)),
        })
    }

    /// `bpf(BPF_PROG_ATTACH)`: the program attached to the control group
    /// whose directory `group` is, for `attach`, in the place of `replaced`
    /// ([`REPLACE`]), among any others attached there ([`ALLOW_MULTI`]),
    /// each of which must allow what is asked -- as runc's
    /// `LoadAttachCgroupDeviceFilter` replaces a group's one device program.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_ADMIN`,
    /// [`Errno::BADF`] where `group` is no directory of a control group,
    /// [`Errno::NOENT`] where `replaced` is not attached there.
    #[doc(alias = "BPF_PROG_ATTACH")]
    pub fn attach_in_place_of(
        &self,
        group: BorrowedFd<'_>,
        attach: u32,
        replaced: &Self,
    ) -> Result<(), Errno> {
        use std::os::fd::AsRawFd as _;
        raw::bpf::prog_attach(&ProgAttach {
            target_fd: group.as_raw_fd().cast_unsigned(),
            attach_bpf_fd: self.fd.as_raw_fd().cast_unsigned(),
            attach_type: attach,
            attach_flags: ALLOW_MULTI | REPLACE,
            replace_bpf_fd: replaced.fd.as_raw_fd().cast_unsigned(),
        })
    }

    /// `bpf(BPF_LINK_CREATE)`: the program, loaded for [`ATTACH_TYPE_XDP`],
    /// linked to the interface `ifindex` as `mode` says.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::OPNOTSUPP`] where the driver has
    /// no XDP of its own, [`Errno::BUSY`] where a program is there already.
    #[doc(alias = "BPF_LINK_CREATE")]
    pub fn link_xdp(&self, ifindex: u32, mode: XdpMode) -> Result<Link, Errno> {
        use std::os::fd::AsRawFd as _;
        Ok(Link {
            fd: raw::bpf::link_create(&LinkCreate {
                prog_fd: self.fd.as_raw_fd().cast_unsigned(),
                target_ifindex: ifindex,
                attach_type: ATTACH_TYPE_XDP,
                flags: mode.flag(),
            })?,
        })
    }
}

/// `bpf(BPF_PROG_QUERY)`: the numbers of the programs attached for
/// `attach` to the control group whose directory `group` is itself -- not
/// those its ancestors' programs add -- in the order they run; at most as
/// many as the kernel attaches to one group (`BPF_CGROUP_MAX_PROGS`).
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_SYS_ADMIN`,
/// [`Errno::BADF`] where `group` is no directory of a control group.
#[doc(alias = "BPF_PROG_QUERY")]
pub fn attached(group: BorrowedFd<'_>, attach: u32) -> Result<Vec<u32>, Errno> {
    // Room for as many as the kernel attaches: asked once, never
    // [`Errno::NOSPC`].
    let mut ids = vec![0; MOST_IN_A_GROUP];
    let mut attr = ProgQuery::new(group, attach, &mut ids)?;
    raw::bpf::prog_query(&mut attr)?;
    let count = attr.count();
    ids.truncate(usize::try_from(count).map_err(|_| Errno::OVERFLOW)?);
    Ok(ids)
}

/// A BPF link, by its descriptor: a program attached for as long as a
/// descriptor or a pin of it is there.
#[derive(Debug)]
pub struct Link {
    fd: OwnedFd,
}

impl AsFd for Link {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// What the kernel says of a link: its type, its number, its program's
/// number and, for an XDP link, the interface it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkInformation {
    /// `type`, as `enum bpf_link_type` numbers it.
    pub kind: u32,
    /// `id`: its number, the kernel's for as long as it is there.
    pub id: u32,
    /// `prog_id`: its program's number.
    pub program: u32,
    /// `xdp.ifindex`, for an XDP link: nought once it is detached.
    pub ifindex: Option<u32>,
}

impl Link {
    /// `bpf(BPF_OBJ_GET)` of the link pinned at `path`.
    ///
    /// # Errors
    ///
    /// As [`Program::open`].
    #[doc(alias = "BPF_OBJ_GET")]
    pub fn open(path: impl Argument) -> Result<Self, Errno> {
        Ok(Self { fd: opened(path)? })
    }

    /// `bpf(BPF_OBJ_PIN)`: the link pinned at `path`, which keeps its
    /// program attached once every descriptor of it is closed, until the
    /// pin is taken away.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::EXIST`] where something is there.
    #[doc(alias = "BPF_OBJ_PIN")]
    pub fn pin(&self, path: impl Argument) -> Result<(), Errno> {
        pin(self.fd.as_fd(), path)
    }

    /// `bpf(BPF_OBJ_GET_INFO_BY_FD)`: what the kernel says of the link.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::INVAL`] where it is no link.
    #[doc(alias = "BPF_OBJ_GET_INFO_BY_FD")]
    pub fn information(&self) -> Result<LinkInformation, Errno> {
        // `struct bpf_link_info` up to its XDP part: its type, its number,
        // its program's, and the interface after the union's alignment.
        let mut information = [0_u8; 20];
        if information_of(self.fd.as_fd(), &mut information)? < 12 {
            return Err(Errno::INVAL);
        }
        let kind = word(&information, 0);
        Ok(LinkInformation {
            kind,
            id: word(&information, 4),
            program: word(&information, 8),
            ifindex: (kind == LINK_TYPE_XDP).then(|| word(&information, 16)),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;

    use atomos_syscall_process::Errno;

    use super::{
        Map, MapDefinition, Program, ProgramDefinition, ProgramInformation, Update, XdpMode, name,
        program_information,
    };
    use crate::raw::bpf::OBJ_NAME_LEN;

    /// A hash map of four-byte keys and eight-byte values.
    const HASH: MapDefinition = MapDefinition {
        kind: 1,
        key: 4,
        value: 8,
        entries: 16,
        flags: 0,
    };

    /// Whether the kernel lets this process make BPF objects: as root, or
    /// where `kernel.unprivileged_bpf_disabled` is nought.
    fn privileged() -> bool {
        crate::process::geteuid().is_root()
            || std::fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled")
                .is_ok_and(|setting| setting.trim() == "0")
    }

    /// A map over a descriptor that is none -- `/dev/null` -- with `kind`
    /// and the sizes of `HASH`: what [`Map`]'s own checks see, and the
    /// kernel refuses as no map.
    fn stand_in(kind: u32) -> Map {
        Map {
            fd: std::fs::File::open("/dev/null").expect("/dev/null").into(),
            kind,
            key: HASH.key,
            value: HASH.value,
        }
    }

    /// A buffer of another size than the map's key or value is refused
    /// before the kernel is asked, and so is any element of a map that
    /// keeps a value for each processor; buffers of the map's own sizes
    /// reach the kernel, which refuses a descriptor that is no map.
    ///
    /// Verifies: SC-19
    #[test]
    fn a_map_s_buffers_are_held_to_its_own_sizes() {
        let map = stand_in(HASH.kind);
        let mut value = [0_u8; 8];
        for (key, size) in [(&[0_u8; 3][..], 3), (&[0_u8; 5][..], 5), (&[][..], 0)] {
            assert_eq!(map.lookup(key, &mut value), Err(Errno::INVAL), "{size}");
            assert_eq!(map.delete(key), Err(Errno::INVAL), "{size}");
            assert_eq!(map.next_key(Some(key), &mut [0; 4]), Err(Errno::INVAL));
            assert_eq!(map.update(key, &value, Update::Any), Err(Errno::INVAL));
        }
        assert_eq!(map.lookup(&[0; 4], &mut [0; 7]), Err(Errno::INVAL));
        assert_eq!(
            map.update(&[0; 4], &[0; 9], Update::Made),
            Err(Errno::INVAL)
        );
        assert_eq!(map.next_key(None, &mut [0; 8]), Err(Errno::INVAL));
        // Of the map's sizes: the kernel's to judge, and /dev/null is no
        // map (`__bpf_map_get`).
        assert_eq!(map.lookup(&[0; 4], &mut value), Err(Errno::INVAL));
        assert_eq!(
            map.update(&[0; 4], &value, Update::Replaced),
            Err(Errno::INVAL)
        );
        assert_eq!(map.delete(&[0; 4]), Err(Errno::INVAL));
        assert_eq!(map.next_key(None, &mut [0; 4]), Err(Errno::INVAL));
        assert_eq!(map.keys(), Err(Errno::INVAL));
        assert_eq!((map.key_size(), map.value_size()), (4, 8));
        // A map of a value for each processor: refused whatever the sizes.
        for kind in [5, 6, 10, 21] {
            let map = stand_in(kind);
            assert_eq!(map.lookup(&[0; 4], &mut value), Err(Errno::INVAL), "{kind}");
            assert_eq!(map.update(&[0; 4], &value, Update::Any), Err(Errno::INVAL));
        }
    }

    /// An object is opened by its pin: nothing at a path, and a file that is
    /// no pin, are refused by the kernel as such, a path with a NUL before
    /// any call; and the descriptor of a file that is no BPF object has no
    /// information, no tag, no link and no run.
    ///
    /// Verifies: SC-1, SC-2, SC-3
    #[test]
    fn what_is_no_pin_is_refused_as_such() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("file");
        std::fs::write(&file, b"no pin").expect("a file");
        assert_eq!(
            Map::open(directory.path().join("none")).map(drop),
            Err(Errno::NOENT)
        );
        assert_eq!(Map::open(&file).map(drop), Err(Errno::ACCESS));
        assert_eq!(Program::open(&file).map(drop), Err(Errno::ACCESS));
        assert_eq!(super::Link::open(&file).map(drop), Err(Errno::ACCESS));
        assert_eq!(Map::open("a\0b").map(drop), Err(Errno::INVAL));
        let program = Program {
            fd: std::fs::File::open("/dev/null").expect("/dev/null").into(),
        };
        assert_eq!(program.tag(), Err(Errno::INVAL));
        assert_eq!(program.information(), Err(Errno::INVAL));
        assert_eq!(program.test_run(&[0; 14], &[0; 24], 1), Err(Errno::INVAL));
        assert!(program.link_xdp(1, XdpMode::Generic).is_err());
        assert_eq!(
            program.pin(directory.path().join("pinned")),
            Err(Errno::INVAL)
        );
        let link = super::Link {
            fd: std::fs::File::open("/dev/null").expect("/dev/null").into(),
        };
        assert_eq!(link.information(), Err(Errno::INVAL));
        assert_eq!(link.pin(directory.path().join("linked")), Err(Errno::INVAL));
        assert_eq!(
            stand_in(1).pin(directory.path().join("mapped")),
            Err(Errno::INVAL)
        );
        let _ = program.as_fd();
    }

    /// A map or a program is made only by a process the kernel lets make
    /// one: elsewhere refused with `EPERM`, the name checked first.
    ///
    /// Verifies: SC-4, SC-5, SC-19
    #[test]
    fn a_map_and_a_program_are_made_by_a_process_with_the_right_to() {
        assert_eq!(
            Map::create("a name too long!", &HASH).map(drop),
            Err(Errno::INVAL)
        );
        assert_eq!(Map::create("a space", &HASH).map(drop), Err(Errno::INVAL));
        let made = Map::create("atomos_test", &HASH);
        let license = c"Apache-2.0";
        // `r0 = 2; exit`: XDP_PASS.
        let instructions = [0x0000_0002_0000_00b7_u64, 0x0000_0000_0000_0095];
        let definition = ProgramDefinition {
            kind: super::PROG_TYPE_XDP,
            name: "atomos_test",
            attach: super::ATTACH_TYPE_XDP,
            license,
        };
        let mut log = vec![0_u8; 4096];
        let loaded = Program::load(&definition, &instructions, (&mut log, 1));
        // Refused where the kernel lets no process without CAP_BPF make
        // either, as the build machines' do; what a made map and a loaded
        // program do, the guests of the acceptance tests reach, as root
        // (ci/coverage-machines.tsv).
        let privileged = privileged();
        assert!(privileged || matches!(made, Err(Errno::PERM)));
        assert!(privileged || matches!(loaded, Err(Errno::PERM)));
        let unnamed = ProgramDefinition {
            name: "no/name",
            ..definition
        };
        assert_eq!(
            Program::load(&unnamed, &instructions, (&mut [], 0)).map(drop),
            Err(Errno::INVAL)
        );
    }

    /// A control group's programs are asked for and replaced only by a
    /// process the kernel lets: elsewhere refused; and a descriptor that is
    /// no control group, or no program, is refused as such whoever asks.
    /// What the calls do on a group, the
    /// guests of the cluster's acceptance test reach, as root
    /// (`atomos-testd grant-device`, roadmap M11.22).
    ///
    /// Verifies: SC-2, SC-4, SC-5. Technique: error guessing. Oracle:
    /// bpf(2)'s errors.
    #[test]
    fn a_control_group_s_programs_are_asked_for_and_changed_by_a_process_with_the_right_to() {
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        let privileged = crate::process::geteuid().is_root();
        let refused = Err(if privileged { Errno::BADF } else { Errno::PERM });
        let asked = super::attached(null.as_fd(), super::ATTACH_TYPE_CGROUP_DEVICE).map(drop);
        assert_eq!(asked, refused);
        let program = Program {
            fd: std::fs::File::open("/dev/null").expect("/dev/null").into(),
        };
        let replaced = Program {
            fd: std::fs::File::open("/dev/null").expect("/dev/null").into(),
        };
        // No program's descriptor is refused before the group is looked
        // at, whoever asks.
        assert_eq!(
            program.attach_in_place_of(null.as_fd(), super::ATTACH_TYPE_CGROUP_DEVICE, &replaced),
            Err(Errno::INVAL)
        );
    }

    /// A program is opened by the number the kernel gave it: a number no
    /// program has is none, and a process without `CAP_SYS_ADMIN` is
    /// refused whatever the number -- the build machines' tests run so;
    /// the guests of the acceptance tests open the program an interface
    /// runs, as root (ci/coverage-machines.tsv).
    ///
    /// Verifies: SC-4, SC-5. Technique: partition. Oracle: bpf(2).
    #[test]
    fn a_program_is_opened_by_its_number_or_is_none() {
        let opened = Program::by_id(u32::MAX).map(|program| program.is_some());
        if crate::process::geteuid().is_root() {
            assert_eq!(opened, Ok(false));
        } else {
            assert_eq!(opened, Err(Errno::PERM));
        }
    }

    /// What the kernel writes of a program is read by its places in
    /// `struct bpf_prog_info`: the number, the tag in its bytes' order and
    /// the name up to its NUL, or every byte of one that holds none;
    /// an answer that ends before the tag's end is none, one before the
    /// name's start names nothing.
    ///
    /// Verifies: SC-19. Technique: boundary value. Oracle: bpf(2)'s
    /// `struct bpf_prog_info`.
    #[test]
    fn a_program_s_information_is_read_by_its_places() {
        let mut written = [0_u8; super::PROGRAM_INFORMATION];
        written[4..8].copy_from_slice(&42_u32.to_ne_bytes());
        written[8..16].copy_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        written[64..78].copy_from_slice(b"atomos_ingress");
        assert_eq!(
            program_information(&written),
            Some(ProgramInformation {
                id: 42,
                tag: 0x0123_4567_89ab_cdef,
                name: "atomos_ingress".to_owned(),
            })
        );
        written[64..].copy_from_slice(&[b'x'; OBJ_NAME_LEN]);
        assert_eq!(
            program_information(&written).map(|information| information.name),
            Some("x".repeat(OBJ_NAME_LEN))
        );
        assert_eq!(
            program_information(&written[..16]).map(|information| information.name),
            Some(String::new())
        );
        assert_eq!(program_information(&written[..15]), None);
    }

    #[test]
    fn a_name_is_kept_as_the_kernel_keeps_one() {
        let mut expected = [0_u8; OBJ_NAME_LEN];
        expected[..14].copy_from_slice(b"atomos_ingress");
        assert_eq!(name("atomos_ingress"), Ok(expected));
        assert_eq!(name(&"x".repeat(15)).map(|kept| kept[15]), Ok(0));
        assert_eq!(name(&"x".repeat(16)), Err(Errno::INVAL));
        assert_eq!(name("a-b"), Err(Errno::INVAL));
        assert_eq!(name(""), Ok([0; OBJ_NAME_LEN]));
    }
}
