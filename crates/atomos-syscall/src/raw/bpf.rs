// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: rustix has no bpf(2) (dependency audit, item 9).

//! bpf(2), through `syscall(2)`: glibc wraps none. Each command's part of
//! `union bpf_attr` is a structure of its own here, field for field as
//! Linux 6.12's `<linux/bpf.h>` lays it out and held to that header by the
//! tests of `bpf`; an address the kernel reads or writes through is set
//! only by a constructor that borrows the memory for as long as the
//! structure lives (SC-19), and the kernel is handed the structure's own
//! size, so that every field past it reads as nought.

use std::ffi::CStr;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use atomos_syscall_process::Errno;

use super::{checked_long, owned_long};

/// `BPF_MAP_CREATE`.
pub(crate) const MAP_CREATE: u32 = 0;
/// `BPF_MAP_LOOKUP_ELEM`.
pub(crate) const MAP_LOOKUP_ELEM: u32 = 1;
/// `BPF_MAP_UPDATE_ELEM`.
pub(crate) const MAP_UPDATE_ELEM: u32 = 2;
/// `BPF_MAP_DELETE_ELEM`.
pub(crate) const MAP_DELETE_ELEM: u32 = 3;
/// `BPF_MAP_GET_NEXT_KEY`.
pub(crate) const MAP_GET_NEXT_KEY: u32 = 4;
/// `BPF_PROG_LOAD`.
pub(crate) const PROG_LOAD: u32 = 5;
/// `BPF_OBJ_PIN`.
pub(crate) const OBJ_PIN: u32 = 6;
/// `BPF_OBJ_GET`.
pub(crate) const OBJ_GET: u32 = 7;
/// `BPF_PROG_TEST_RUN`.
pub(crate) const PROG_TEST_RUN: u32 = 10;
/// `BPF_PROG_GET_FD_BY_ID`.
pub(crate) const PROG_GET_FD_BY_ID: u32 = 13;
/// `BPF_OBJ_GET_INFO_BY_FD`.
pub(crate) const OBJ_GET_INFO_BY_FD: u32 = 15;
/// `BPF_LINK_CREATE`.
pub(crate) const LINK_CREATE: u32 = 28;

/// `BPF_OBJ_NAME_LEN`: the bytes of an object's name, its NUL among them.
pub(crate) const OBJ_NAME_LEN: usize = 16;

/// An address as `bpf_attr` carries one, `__aligned_u64`.
fn address(bytes: *const u8) -> u64 {
    bytes.expose_provenance() as u64
}

/// The address of `bytes`, or nought where it is empty: the kernel takes
/// an input it is given the address of as present, and a context of no
/// bytes as one of all nought, which it refuses for a frame of any length.
fn present(bytes: &[u8]) -> u64 {
    if bytes.is_empty() {
        0
    } else {
        address(bytes.as_ptr())
    }
}

/// The command `BPF_MAP_CREATE`'s part of `union bpf_attr`, up to its
/// name: no inner map, no NUMA node, no BTF.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MapCreate {
    /// `map_type`.
    pub(crate) map_type: u32,
    /// `key_size`.
    pub(crate) key_size: u32,
    /// `value_size`.
    pub(crate) value_size: u32,
    /// `max_entries`.
    pub(crate) max_entries: u32,
    /// `map_flags`.
    pub(crate) map_flags: u32,
    /// `inner_map_fd`: none.
    pub(crate) inner_map_fd: u32,
    /// `numa_node`: none asked.
    pub(crate) numa_node: u32,
    /// `map_name`, ended by a NUL.
    pub(crate) map_name: [u8; OBJ_NAME_LEN],
}

/// The command `BPF_PROG_LOAD`'s part of `union bpf_attr`, up to
/// `expected_attach_type`: the instructions, the licence and the
/// verifier's log, each borrowed for `'a`.
#[repr(C)]
#[derive(Debug)]
pub(crate) struct ProgLoad<'a> {
    /// `prog_type`.
    prog_type: u32,
    /// `insn_cnt`.
    insn_cnt: u32,
    /// `insns`.
    insns: u64,
    /// `license`.
    license: u64,
    /// `log_level`.
    log_level: u32,
    /// `log_size`.
    log_size: u32,
    /// `log_buf`.
    log_buffer: u64,
    /// `kern_version`: not used.
    kern_version: u32,
    /// `prog_flags`.
    prog_flags: u32,
    /// `prog_name`, ended by a NUL.
    prog_name: [u8; OBJ_NAME_LEN],
    /// `prog_ifindex`: none, no offload.
    prog_ifindex: u32,
    /// `expected_attach_type`.
    expected_attach_type: u32,
    /// What the addresses above borrow.
    borrowed: PhantomData<&'a mut [u8]>,
}

impl<'a> ProgLoad<'a> {
    /// A program of `prog_type` made of `insns`, under `license`, named
    /// `prog_name`, for `expected_attach_type`; the verifier writes its
    /// log into `log` at `log_level`, or nowhere where `log` is empty.
    pub(crate) fn new(
        prog_type: u32,
        insns: &'a [u64],
        license: &'a CStr,
        prog_name: [u8; OBJ_NAME_LEN],
        expected_attach_type: u32,
        (log, log_level): (&'a mut [u8], u32),
    ) -> Result<Self, Errno> {
        let insn_cnt = u32::try_from(insns.len()).map_err(|_| Errno::OVERFLOW)?;
        let log_size = u32::try_from(log.len()).map_err(|_| Errno::OVERFLOW)?;
        let (log_buffer, log_level) = if log.is_empty() {
            (0, 0)
        } else {
            (address(log.as_mut_ptr()), log_level)
        };
        Ok(Self {
            prog_type,
            insn_cnt,
            insns: address(insns.as_ptr().cast()),
            license: address(license.as_ptr().cast()),
            log_level,
            log_size,
            log_buffer,
            kern_version: 0,
            prog_flags: 0,
            prog_name,
            prog_ifindex: 0,
            expected_attach_type,
            borrowed: PhantomData,
        })
    }
}

/// The commands `BPF_MAP_*_ELEM`'s and `BPF_MAP_GET_NEXT_KEY`'s part of
/// `union bpf_attr`: a map, the key and the value or the next key, each
/// borrowed for `'a`, and the flags.
#[repr(C)]
#[derive(Debug)]
pub(crate) struct Element<'a> {
    /// `map_fd`.
    map_fd: u32,
    /// The padding before the aligned `key`.
    padding: u32,
    /// `key`: nought for none, where the call asks for the first key.
    key: u64,
    /// `value`, or `next_key`: nought for none.
    value: u64,
    /// `flags`.
    flags: u64,
    /// What the addresses above borrow.
    borrowed: PhantomData<&'a mut [u8]>,
}

/// What the kernel does with an element's second buffer.
#[derive(Debug)]
pub(crate) enum Second<'a> {
    /// None: `BPF_MAP_DELETE_ELEM`.
    None,
    /// Read: the value `BPF_MAP_UPDATE_ELEM` writes into the map.
    Read(&'a [u8]),
    /// Written: the value `BPF_MAP_LOOKUP_ELEM` finds, or the key
    /// `BPF_MAP_GET_NEXT_KEY` finds after the first.
    Written(&'a mut [u8]),
}

impl<'a> Element<'a> {
    /// The element of `map` at `key` -- none for the first key -- with
    /// `second` and `flags`. The buffers are the map's own sizes: `bpf::Map`
    /// holds them to it (SC-19).
    pub(crate) fn new(
        map: BorrowedFd<'a>,
        key: Option<&'a [u8]>,
        second: Second<'a>,
        flags: u64,
    ) -> Self {
        Self {
            map_fd: map.as_raw_fd().cast_unsigned(),
            padding: 0,
            key: key.map_or(0, |key| address(key.as_ptr())),
            value: match second {
                Second::None => 0,
                Second::Read(value) => address(value.as_ptr()),
                Second::Written(value) => address(value.as_mut_ptr()),
            },
            flags,
            borrowed: PhantomData,
        }
    }
}

/// The commands `BPF_OBJ_PIN`'s and `BPF_OBJ_GET`'s part of `union
/// bpf_attr`: a path in a BPF file system, borrowed for `'a`, and the
/// object pinned there.
#[repr(C)]
#[derive(Debug)]
pub(crate) struct Object<'a> {
    /// `pathname`.
    pathname: u64,
    /// `bpf_fd`: the object pinned; nought where one is opened.
    bpf_fd: u32,
    /// `file_flags`.
    file_flags: u32,
    /// What the address above borrows.
    borrowed: PhantomData<&'a CStr>,
}

impl<'a> Object<'a> {
    /// The object at `pathname`, `bpf_fd` pinned there or none where one
    /// is opened, with `file_flags`.
    pub(crate) fn new(pathname: &'a CStr, bpf_fd: Option<BorrowedFd<'a>>, file_flags: u32) -> Self {
        Self {
            pathname: address(pathname.as_ptr().cast()),
            bpf_fd: bpf_fd.map_or(0, |fd| fd.as_raw_fd().cast_unsigned()),
            file_flags,
            borrowed: PhantomData,
        }
    }
}

/// The command `BPF_PROG_TEST_RUN`'s part of `union bpf_attr`: a program,
/// the frame and the context it is run on, each borrowed for `'a`, and
/// how often; no output copied back but the verdict and the time.
#[repr(C)]
#[derive(Debug)]
pub(crate) struct TestRun<'a> {
    /// `prog_fd`.
    prog_fd: u32,
    /// `retval`: written by the kernel.
    pub(crate) retval: u32,
    /// `data_size_in`.
    data_size_in: u32,
    /// `data_size_out`: none.
    data_size_out: u32,
    /// `data_in`.
    data_in: u64,
    /// `data_out`: none.
    data_out: u64,
    /// `repeat`.
    repeat: u32,
    /// `duration`: written by the kernel, the mean of the runs in
    /// nanoseconds.
    pub(crate) duration: u32,
    /// `ctx_size_in`.
    ctx_size_in: u32,
    /// `ctx_size_out`: none.
    ctx_size_out: u32,
    /// `ctx_in`.
    ctx_in: u64,
    /// `ctx_out`: none.
    ctx_out: u64,
    /// `flags`.
    flags: u32,
    /// `cpu`.
    cpu: u32,
    /// `batch_size`.
    batch_size: u32,
    /// The padding to the structure's alignment.
    padding: u32,
    /// What the addresses above borrow.
    borrowed: PhantomData<&'a [u8]>,
}

impl<'a> TestRun<'a> {
    /// The program `program` run `repeat` times on the frame `data`, in the
    /// context `context`.
    pub(crate) fn new(
        program: BorrowedFd<'a>,
        data: &'a [u8],
        context: &'a [u8],
        repeat: u32,
    ) -> Result<Self, Errno> {
        Ok(Self {
            prog_fd: program.as_raw_fd().cast_unsigned(),
            retval: 0,
            data_size_in: u32::try_from(data.len()).map_err(|_| Errno::OVERFLOW)?,
            data_size_out: 0,
            data_in: present(data),
            data_out: 0,
            repeat,
            duration: 0,
            ctx_size_in: u32::try_from(context.len()).map_err(|_| Errno::OVERFLOW)?,
            ctx_size_out: 0,
            ctx_in: present(context),
            ctx_out: 0,
            flags: 0,
            cpu: 0,
            batch_size: 0,
            padding: 0,
            borrowed: PhantomData,
        })
    }
}

/// The command `BPF_OBJ_GET_INFO_BY_FD`'s part of `union bpf_attr`: an
/// object, and the buffer its information is written into, borrowed for
/// `'a`.
#[repr(C)]
#[derive(Debug)]
pub(crate) struct Information<'a> {
    /// `bpf_fd`.
    bpf_fd: u32,
    /// `info_len`: the buffer's length, and then the bytes the kernel
    /// wrote.
    pub(crate) info_len: u32,
    /// `info`.
    info: u64,
    /// What the address above borrows.
    borrowed: PhantomData<&'a mut [u8]>,
}

impl<'a> Information<'a> {
    /// The information of `object`, written into `into`, which starts all
    /// nought: the kernel refuses an address it was not asked for.
    pub(crate) fn new(object: BorrowedFd<'a>, into: &'a mut [u8]) -> Result<Self, Errno> {
        Ok(Self {
            bpf_fd: object.as_raw_fd().cast_unsigned(),
            info_len: u32::try_from(into.len()).map_err(|_| Errno::OVERFLOW)?,
            info: address(into.as_mut_ptr()),
            borrowed: PhantomData,
        })
    }
}

/// The command `BPF_PROG_GET_FD_BY_ID`'s part of `union bpf_attr`: the
/// program's number, integers alone.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ById {
    /// `prog_id`.
    pub(crate) prog_id: u32,
    /// `next_id`: none.
    pub(crate) next_id: u32,
    /// `open_flags`: none, the program opened to be read and written.
    pub(crate) open_flags: u32,
}

/// The command `BPF_LINK_CREATE`'s part of `union bpf_attr`, for a link of
/// a program to an interface: integers alone.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkCreate {
    /// `prog_fd`.
    pub(crate) prog_fd: u32,
    /// `target_ifindex`.
    pub(crate) target_ifindex: u32,
    /// `attach_type`.
    pub(crate) attach_type: u32,
    /// `flags`.
    pub(crate) flags: u32,
}

/// `bpf(BPF_MAP_CREATE)`: a map made as `attr` says.
pub(crate) fn map_create(attr: &MapCreate) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-4, SC-19 -- the kernel's layout of the command's part of
    // `bpf_attr`, integers and a name of bytes alone, borrowed for the
    // call, and its size. SC-5 for the descriptor it returns.
    owned_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            MAP_CREATE,
            std::ptr::from_ref(attr),
            std::mem::size_of::<MapCreate>(),
        )
    })
}

/// `bpf(BPF_PROG_LOAD)`: the program `attr` says, loaded.
pub(crate) fn prog_load(attr: &mut ProgLoad<'_>) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-4, SC-19 -- the kernel's layout, borrowed for the call,
    // whose instructions, licence and log are borrows that outlive it,
    // each with the length the kernel reads or writes -- the licence a
    // `CStr`, ended by its NUL (SC-1); and its size. SC-5 for the
    // descriptor it returns.
    owned_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            PROG_LOAD,
            std::ptr::from_mut(attr),
            std::mem::size_of::<ProgLoad<'_>>(),
        )
    })
}

/// `bpf(command)` of a map's element, `command` one of
/// `BPF_MAP_{LOOKUP,UPDATE,DELETE}_ELEM` and `BPF_MAP_GET_NEXT_KEY`, as
/// `attr` says.
pub(crate) fn element(command: u32, attr: &Element<'_>) -> Result<(), Errno> {
    debug_assert!(matches!(
        command,
        MAP_LOOKUP_ELEM | MAP_UPDATE_ELEM | MAP_DELETE_ELEM | MAP_GET_NEXT_KEY
    ));
    // SAFETY: SC-2, SC-4, SC-19 -- the kernel's layout, borrowed for the
    // call, whose key and value are borrows that outlive it, each of the
    // map's own size, which `bpf::Map` holds them to before it asks; and
    // its size.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            std::ptr::from_ref(attr),
            std::mem::size_of::<Element<'_>>(),
        )
    })
    .map(drop)
}

/// `bpf(BPF_OBJ_PIN)`: the object `attr` names pinned at its path.
pub(crate) fn obj_pin(attr: &Object<'_>) -> Result<(), Errno> {
    // SAFETY: SC-1, SC-2, SC-4, SC-19 -- the kernel's layout, borrowed for
    // the call, whose path is a `CStr` that outlives it; and its size.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            OBJ_PIN,
            std::ptr::from_ref(attr),
            std::mem::size_of::<Object<'_>>(),
        )
    })
    .map(drop)
}

/// `bpf(BPF_OBJ_GET)`: the object pinned at `attr`'s path, opened.
pub(crate) fn obj_get(attr: &Object<'_>) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-1, SC-4, SC-19 -- the kernel's layout, borrowed for the
    // call, whose path is a `CStr` that outlives it; and its size. SC-5 for
    // the descriptor it returns.
    owned_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            OBJ_GET,
            std::ptr::from_ref(attr),
            std::mem::size_of::<Object<'_>>(),
        )
    })
}

/// `bpf(BPF_PROG_TEST_RUN)`: the run `attr` says, its verdict and time
/// written back into it.
pub(crate) fn prog_test_run(attr: &mut TestRun<'_>) -> Result<(), Errno> {
    // SAFETY: SC-2, SC-4, SC-19 -- the kernel's layout, borrowed mutably
    // for the call, whose frame and context are borrows that outlive it,
    // each with its length, and no output buffer; and its size: the kernel
    // writes the verdict and the time into it.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            PROG_TEST_RUN,
            std::ptr::from_mut(attr),
            std::mem::size_of::<TestRun<'_>>(),
        )
    })
    .map(drop)
}

/// `bpf(BPF_OBJ_GET_INFO_BY_FD)`: an object's information, written into
/// `attr`'s buffer and its length into `attr`.
pub(crate) fn obj_get_info_by_fd(attr: &mut Information<'_>) -> Result<(), Errno> {
    // SAFETY: SC-2, SC-3, SC-4, SC-19 -- the kernel's layout, borrowed
    // mutably for the call, whose buffer is a mutable borrow that outlives
    // it, of the length the kernel is told and writes no more than; and
    // its size.
    checked_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            OBJ_GET_INFO_BY_FD,
            std::ptr::from_mut(attr),
            std::mem::size_of::<Information<'_>>(),
        )
    })
    .map(drop)
}

/// `bpf(BPF_PROG_GET_FD_BY_ID)`: the program the kernel numbers as `attr`
/// says, opened.
pub(crate) fn prog_get_fd_by_id(attr: &ById) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2, SC-4 -- the kernel's layout of integers alone,
    // borrowed for the call, and its size. SC-5 for the descriptor it
    // returns.
    owned_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            PROG_GET_FD_BY_ID,
            std::ptr::from_ref(attr),
            std::mem::size_of::<ById>(),
        )
    })
}

/// `bpf(BPF_LINK_CREATE)`: the link `attr` says, made.
pub(crate) fn link_create(attr: &LinkCreate) -> Result<OwnedFd, Errno> {
    // SAFETY: SC-2, SC-4 -- the kernel's layout of integers alone,
    // borrowed for the call, and its size. SC-5 for the descriptor it
    // returns.
    owned_long(unsafe {
        libc::syscall(
            libc::SYS_bpf,
            LINK_CREATE,
            std::ptr::from_ref(attr),
            std::mem::size_of::<LinkCreate>(),
        )
    })
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    use super::{
        ById, Element, Information, LINK_CREATE, LinkCreate, MAP_CREATE, MAP_DELETE_ELEM,
        MAP_GET_NEXT_KEY, MAP_LOOKUP_ELEM, MAP_UPDATE_ELEM, MapCreate, OBJ_GET, OBJ_GET_INFO_BY_FD,
        OBJ_NAME_LEN, OBJ_PIN, Object, PROG_GET_FD_BY_ID, PROG_LOAD, PROG_TEST_RUN, ProgLoad,
        TestRun,
    };

    /// Every field's place this module gives the kernel, by the name
    /// `<linux/bpf.h>` gives it within `union bpf_attr`, and the size each
    /// command's structure hands it: the end of the last field it sets.
    fn places() -> Vec<(&'static str, usize)> {
        vec![
            ("map_type", offset_of!(MapCreate, map_type)),
            ("key_size", offset_of!(MapCreate, key_size)),
            ("value_size", offset_of!(MapCreate, value_size)),
            ("max_entries", offset_of!(MapCreate, max_entries)),
            ("map_flags", offset_of!(MapCreate, map_flags)),
            ("inner_map_fd", offset_of!(MapCreate, inner_map_fd)),
            ("numa_node", offset_of!(MapCreate, numa_node)),
            ("map_name", offset_of!(MapCreate, map_name)),
            ("map_ifindex", size_of::<MapCreate>()),
            ("prog_type", offset_of!(ProgLoad<'_>, prog_type)),
            ("insn_cnt", offset_of!(ProgLoad<'_>, insn_cnt)),
            ("insns", offset_of!(ProgLoad<'_>, insns)),
            ("license", offset_of!(ProgLoad<'_>, license)),
            ("log_level", offset_of!(ProgLoad<'_>, log_level)),
            ("log_size", offset_of!(ProgLoad<'_>, log_size)),
            ("log_buf", offset_of!(ProgLoad<'_>, log_buffer)),
            ("kern_version", offset_of!(ProgLoad<'_>, kern_version)),
            ("prog_flags", offset_of!(ProgLoad<'_>, prog_flags)),
            ("prog_name", offset_of!(ProgLoad<'_>, prog_name)),
            ("prog_ifindex", offset_of!(ProgLoad<'_>, prog_ifindex)),
            (
                "expected_attach_type",
                offset_of!(ProgLoad<'_>, expected_attach_type),
            ),
            ("prog_btf_fd", size_of::<ProgLoad<'_>>()),
            ("map_fd", offset_of!(Element<'_>, map_fd)),
            ("key", offset_of!(Element<'_>, key)),
            ("value", offset_of!(Element<'_>, value)),
            ("next_key", offset_of!(Element<'_>, value)),
            ("flags", offset_of!(Element<'_>, flags)),
            ("pathname", offset_of!(Object<'_>, pathname)),
            ("bpf_fd", offset_of!(Object<'_>, bpf_fd)),
            ("file_flags", offset_of!(Object<'_>, file_flags)),
            ("path_fd", size_of::<Object<'_>>()),
            ("test.prog_fd", offset_of!(TestRun<'_>, prog_fd)),
            ("test.retval", offset_of!(TestRun<'_>, retval)),
            ("test.data_size_in", offset_of!(TestRun<'_>, data_size_in)),
            ("test.data_size_out", offset_of!(TestRun<'_>, data_size_out)),
            ("test.data_in", offset_of!(TestRun<'_>, data_in)),
            ("test.data_out", offset_of!(TestRun<'_>, data_out)),
            ("test.repeat", offset_of!(TestRun<'_>, repeat)),
            ("test.duration", offset_of!(TestRun<'_>, duration)),
            ("test.ctx_size_in", offset_of!(TestRun<'_>, ctx_size_in)),
            ("test.ctx_size_out", offset_of!(TestRun<'_>, ctx_size_out)),
            ("test.ctx_in", offset_of!(TestRun<'_>, ctx_in)),
            ("test.ctx_out", offset_of!(TestRun<'_>, ctx_out)),
            ("test.flags", offset_of!(TestRun<'_>, flags)),
            ("test.cpu", offset_of!(TestRun<'_>, cpu)),
            ("test.batch_size", offset_of!(TestRun<'_>, batch_size)),
            ("info.bpf_fd", offset_of!(Information<'_>, bpf_fd)),
            ("info.info_len", offset_of!(Information<'_>, info_len)),
            ("info.info", offset_of!(Information<'_>, info)),
            ("prog_id", offset_of!(ById, prog_id)),
            ("next_id", offset_of!(ById, next_id)),
            ("open_flags", offset_of!(ById, open_flags)),
            ("link_create.prog_fd", offset_of!(LinkCreate, prog_fd)),
            (
                "link_create.target_ifindex",
                offset_of!(LinkCreate, target_ifindex),
            ),
            (
                "link_create.attach_type",
                offset_of!(LinkCreate, attach_type),
            ),
            ("link_create.flags", offset_of!(LinkCreate, flags)),
        ]
    }

    /// Each command's part of `union bpf_attr` is laid out field for field
    /// as Linux 6.12's `<linux/bpf.h>` lays it out -- the places written
    /// out here from the header, which the oracle
    /// `the_attributes_are_laid_out_as_the_kernel_header_lays_them_out`
    /// holds to the header itself -- and each command is the header's
    /// number.
    ///
    /// Verifies: SC-4, SC-19
    #[test]
    fn each_command_s_attribute_is_laid_out_as_the_kernel_reads_it() {
        let places: std::collections::BTreeMap<&str, usize> = places().into_iter().collect();
        for (field, place) in [
            ("map_flags", 16),
            ("map_name", 28),
            ("map_ifindex", 44),
            ("insns", 8),
            ("license", 16),
            ("log_buf", 32),
            ("prog_name", 48),
            ("expected_attach_type", 68),
            ("prog_btf_fd", 72),
            ("key", 8),
            ("value", 16),
            ("flags", 24),
            ("bpf_fd", 8),
            ("path_fd", 16),
            ("test.retval", 4),
            ("test.data_in", 16),
            ("test.repeat", 32),
            ("test.duration", 36),
            ("test.ctx_in", 48),
            ("test.batch_size", 72),
            ("info.info", 8),
            ("prog_id", 0),
            ("next_id", 4),
            ("open_flags", 8),
            ("link_create.flags", 12),
        ] {
            assert_eq!(places.get(field), Some(&place), "{field}");
        }
        assert_eq!(size_of::<TestRun<'_>>(), 80);
        assert_eq!(size_of::<LinkCreate>(), 16);
        assert_eq!(size_of::<ById>(), 12);
        assert_eq!(
            [
                MAP_CREATE,
                MAP_LOOKUP_ELEM,
                MAP_UPDATE_ELEM,
                MAP_DELETE_ELEM,
                MAP_GET_NEXT_KEY,
                PROG_LOAD,
                OBJ_PIN,
                OBJ_GET,
                PROG_TEST_RUN,
                PROG_GET_FD_BY_ID,
                OBJ_GET_INFO_BY_FD,
                LINK_CREATE
            ],
            [0, 1, 2, 3, 4, 5, 6, 7, 10, 13, 15, 28]
        );
        assert_eq!(OBJ_NAME_LEN, 16);
    }

    /// An empty buffer handed as no address, a log of none at level nought,
    /// and one with bytes by the address of its first.
    ///
    /// Verifies: SC-19. Technique: boundary value. Oracle: bpf(2).
    #[test]
    fn an_empty_buffer_is_handed_as_no_address() {
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        let program = std::os::fd::AsFd::as_fd(&null);
        let frame = [1_u8; 14];
        let run = TestRun::new(program, &frame, &[], 1).expect("a run");
        assert_eq!((run.ctx_in, run.ctx_size_in), (0, 0));
        assert_eq!(run.data_in, super::address(frame.as_ptr()));
        let run = TestRun::new(program, &[], &frame, 1).expect("a run");
        assert_eq!(
            (run.data_in, run.ctx_in),
            (0, super::address(frame.as_ptr()))
        );
        let instructions = [0x95_u64];
        let mut log = [0_u8; 8];
        let unlogged = ProgLoad::new(
            6,
            &instructions,
            c"GPL",
            [0; OBJ_NAME_LEN],
            37,
            (&mut [], 1),
        )
        .expect("a load");
        assert_eq!(
            (unlogged.log_buffer, unlogged.log_size, unlogged.log_level),
            (0, 0, 0)
        );
        let logged = ProgLoad::new(
            6,
            &instructions,
            c"GPL",
            [0; OBJ_NAME_LEN],
            37,
            (&mut log, 1),
        )
        .expect("a load");
        assert_eq!((logged.log_size, logged.log_level), (8, 1));
        assert_ne!(logged.log_buffer, 0);
    }

    /// The oracle of the layout: every place, command and number this crate
    /// hands the kernel for bpf(2) written as C's static assertions against
    /// the kernel's own header, `<linux/bpf.h>` as the machine's
    /// linux-libc-dev installs it, and judged by clang-19.
    ///
    /// Verifies: SC-4, SC-19
    #[test]
    #[ignore = "an oracle: needs clang-19, and the mechanism stage runs it"]
    fn the_attributes_are_laid_out_as_the_kernel_header_lays_them_out() {
        use std::fmt::Write as _;
        let mut source = String::from(
            "#include <stddef.h>\n#include <linux/bpf.h>\n#include <linux/if_link.h>\n",
        );
        let mut assert = |claim: String| {
            let _ = writeln!(
                source,
                "_Static_assert({claim}, \"{}\");",
                claim.replace('"', "")
            );
        };
        for (field, place) in places() {
            assert(format!("offsetof(union bpf_attr, {field}) == {place}"));
        }
        for (name, number) in [
            ("BPF_MAP_CREATE", MAP_CREATE),
            ("BPF_MAP_LOOKUP_ELEM", MAP_LOOKUP_ELEM),
            ("BPF_MAP_UPDATE_ELEM", MAP_UPDATE_ELEM),
            ("BPF_MAP_DELETE_ELEM", MAP_DELETE_ELEM),
            ("BPF_MAP_GET_NEXT_KEY", MAP_GET_NEXT_KEY),
            ("BPF_PROG_LOAD", PROG_LOAD),
            ("BPF_OBJ_PIN", OBJ_PIN),
            ("BPF_OBJ_GET", OBJ_GET),
            ("BPF_PROG_TEST_RUN", PROG_TEST_RUN),
            ("BPF_PROG_GET_FD_BY_ID", PROG_GET_FD_BY_ID),
            ("BPF_OBJ_GET_INFO_BY_FD", OBJ_GET_INFO_BY_FD),
            ("BPF_LINK_CREATE", LINK_CREATE),
            ("BPF_PROG_TYPE_XDP", crate::bpf::PROG_TYPE_XDP),
            ("BPF_XDP", crate::bpf::ATTACH_TYPE_XDP),
            ("BPF_LINK_TYPE_XDP", crate::bpf::LINK_TYPE_XDP),
            ("BPF_MAP_TYPE_PERCPU_HASH", 5),
            ("BPF_MAP_TYPE_PERCPU_ARRAY", 6),
            ("BPF_MAP_TYPE_LRU_PERCPU_HASH", 10),
            ("BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE", 21),
            ("BPF_ANY", 0),
            ("BPF_NOEXIST", 1),
            ("BPF_EXIST", 2),
            ("XDP_FLAGS_SKB_MODE", 2),
            ("XDP_FLAGS_DRV_MODE", 4),
        ] {
            assert(format!("{name} == {number}"));
        }
        assert(format!("BPF_OBJ_NAME_LEN == {OBJ_NAME_LEN}"));
        // What the information calls read: a map's kind and sizes, a
        // program's number, tag and name, a link's kind, numbers and
        // interface.
        for (structure, field, place) in [
            ("bpf_map_info", "type", 0),
            ("bpf_map_info", "key_size", 8),
            ("bpf_map_info", "value_size", 12),
            ("bpf_prog_info", "id", 4),
            ("bpf_prog_info", "tag", 8),
            ("bpf_prog_info", "name", 64),
            ("bpf_link_info", "type", 0),
            ("bpf_link_info", "id", 4),
            ("bpf_link_info", "prog_id", 8),
            ("bpf_link_info", "xdp.ifindex", 16),
        ] {
            assert(format!("offsetof(struct {structure}, {field}) == {place}"));
        }
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("bpf.c");
        std::fs::write(&file, &source).expect("the assertions");
        let out = atomos_testkit::run::cleared("/usr/bin/clang-19")
            .args(["-fsyntax-only", "-Werror"])
            .arg(&file)
            .output()
            .expect("clang-19 runs");
        assert!(
            out.status.success(),
            "the header lays bpf(2) out otherwise: {}\n{source}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
