// SPDX-License-Identifier: Apache-2.0

//! OpenZFS's C interface -- libzfs, `libzfs_core` and libnvpair of the
//! pinned release -- and the one-call functions over it: the only module
//! of atomos that may say `unsafe` for ZFS (CONTRIBUTING §3, its exception
//! for OpenZFS, the owner's of 2026-12-22, evening item 6.1).
//!
//! `ffi` is bindgen's translation of OpenZFS 2.4.5's headers for exactly
//! the symbols of `bindings.list` (see its header). Every function here
//! makes one foreign call in one `unsafe` block -- a list's packing makes
//! two, `nvlist_pack` into a buffer it allocates and that buffer's `free`,
//! each in its own, the buffer read between them in a third -- and hands
//! the safe layer owned values, never a pointer. A name-value list crosses only in
//! its packed form ([`atomos_zfs_model::nvlist`]): it is unpacked into a
//! [`List`] the call is given, and an answer is packed into bytes the
//! moment it is had, so that no `unsafe` walks a C structure.
//!
//! # Preconditions
//!
//! Each `SAFETY:` comment names which of these its call rests on and why it
//! holds there.
//!
//! - **ZF-1** The declarations are the pinned release's: `ffi` is generated
//!   from its headers, the libraries linked are its build (the project's
//!   sysroot at build time, the image's `atomos-openzfs` at run time), and
//!   `Zfs::open` refuses a library or a kernel module of another release
//!   before any other call.
//! - **ZF-2** A handle handed to the library is live: a [`Library`] is made
//!   by `libzfs_init` and freed once by `libzfs_fini` when dropped; a
//!   [`PoolHandle`] or a [`DatasetHandle`] borrows its library for its
//!   lifetime, is made by its open call and closed once when dropped.
//! - **ZF-3** A string handed to the library is a `CStr`: one NUL, at its
//!   end; a string the library answers is read as a `CStr` only where its
//!   header documents the NUL, and copied before anything can free it.
//! - **ZF-4** A list handed to the library is a [`List`]: made by
//!   `nvlist_unpack` from bytes the model packed, freed once by
//!   `nvlist_free` when dropped, and never handed to a call that takes it
//!   over -- none of the calls declared here does.
//! - **ZF-5** A list the library answers is packed into bytes before the
//!   next call on its handle: one it keeps (`zpool_get_config`,
//!   `zfs_get_user_props`, `zfs_get_recvd_props`) is borrowed and never
//!   freed; one it hands over
//!   (`zpool_search_import`, `zpool_get_history`, `zfs_get_fsacl`,
//!   `zfs_send_resume_token_to_nvlist`, and the answers and failures of
//!   the `lzc_*` calls) is freed once, by `nvlist_free`, after it is
//!   packed.
//! - **ZF-6** A buffer the library writes or reads is passed with its
//!   length: a list packed by `nvlist_pack` into a buffer it allocates,
//!   copied out of it by the size it said and the buffer freed once by
//!   `free`, as libspl frees it; a pool's name `zpool_in_use` answers,
//!   which `zfs_strdup` allocated, copied and freed once by `free`; a
//!   property's text into an array of `ZFS_MAXPROPLEN` bytes, a key as a
//!   slice whose length fits `uint_t`. A packed list's buffer needs no
//!   alignment: libnvpair reads and writes XDR through libtirpc's memory
//!   stream, by words of four bytes, which x86-64 -- the one architecture
//!   atomos builds for -- reads and writes at any address.
//! - **ZF-7** A handle is used from one thread: libzfs's handles are not
//!   safe to share, and none of these types is `Send` or `Sync` (a raw
//!   pointer inside each keeps both from being derived).
//! - **ZF-8** A pointer the library writes an answer through points to a
//!   local the function owns and initialised, living past the call.
//! - **ZF-9** `libzfs_core` is initialised before an `lzc_*` call and as long
//!   as the [`Library`] it is made through lives: `libzfs_init` initialises
//!   it (`libzfs_core_init`, which counts its users) and fails where it
//!   cannot, and `libzfs_fini` ends that use (`libzfs_core_fini`), so an
//!   `lzc_*` call is made only through a live [`Library`].
//! - **ZF-10** The pool features' table, `spa_feature_table`, is libzfs's
//!   own static, which every `libzfs_init` writes (`zpool_feature_init`):
//!   it is read only through a live [`Library`], so after an init has
//!   filled it, and under [`FEATURES`], which every init holds as well, so
//!   that no read meets a write -- `zpool_load_compat()`'s too, which
//!   matches the names of a feature set against it; each name in it is a
//!   static string. The
//!   init writes libzfs's tables of properties too, which its calls read
//!   without the lock: a second [`Library`] is opened on no other thread
//!   while one is in use -- the program opens one, once.
//! - **ZF-11** A function the library calls back is handed, as its data,
//!   a pointer to a value the calling function owns, lends to nothing else
//!   while the call runs and outlives it; the callback reads it as that
//!   type alone, and closes the handle it is handed once.
//! - **ZF-12** A file descriptor handed to the library is open for the
//!   whole call: it is borrowed (`BorrowedFd`) from its owner for it, and
//!   the library neither closes nor keeps it -- but a hold's cleanup
//!   descriptor, which the kernel watches until it is closed, and which a
//!   [`Cleanup`] owns and closes once.
//!
//! # Held
//!
//! Each precondition is held by a test of this module's or the crate's
//! that fails where it is broken, run on the host in every stage; and the
//! tests of ZF-2 and ZF-10, whose oracle is whether `/dev/zfs` opens, run
//! as root in the pooled machine as well, where it does -- roadmap M19.51's
//! QEMU test hands them to it -- so that each says both what is had where
//! ZFS opens and what is refused where it does not. The crate's
//! `tests/pooled.rs`, which the same machine runs on scratch disks of its
//! own (roadmap M0.358), holds what only a pool shows: ZF-2 for a
//! [`PoolHandle`] and a [`DatasetHandle`], opened and closed on a pool;
//! ZF-5 for the lists libzfs itself answers, `zpool_get_config`'s borrowed
//! and `zpool_search_import`'s handed over; ZF-9, an `lzc_*` call through
//! one library after another was let go; and ZF-10's read of the features'
//! table after an init has filled it, every pool it makes created with
//! them. On a host without ZFS those tests return at once, having asked
//! nothing: each first holds that `/dev/zfs` is not there either, and fails
//! where it is and no disks were handed to it.

// The one place this crate lifts the lint, and the reason §3 names this module.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, decision 0054: the calls into OpenZFS's libzfs, libzfs_core and libnvpair, and nothing beyond them.

#[expect(
    non_camel_case_types,
    unreachable_pub,
    dead_code,
    clippy::struct_field_names,
    reason = "bindgen's translation of OpenZFS's headers keeps their names and declares every constant of an enumeration the safe layer maps"
)]
pub(crate) mod ffi;

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::{Mutex, PoisonError};

/// The most a property's value takes as text, `ZFS_MAXPROPLEN`
/// (`<libzfs.h>`: `ZAP_MAXVALUELEN`, `<sys/fs/zfs.h>`), the most a user
/// property holds.
const MAXPROPLEN: usize = 8192;

/// Held while `libzfs_init` writes the features' table and while it is
/// read (ZF-10).
static FEATURES: Mutex<()> = Mutex::new(());

/// How many items an array of the type `array` points to holds: for the
/// features' table, `SPA_FEATURES`, as its declaration has it -- as many as
/// `zpool_load_compat()` writes a boolean for.
const fn length<T, const N: usize>(_array: *const [T; N]) -> usize {
    N
}

/// The most of a report of `zpool_load_compat()` kept, as `zpool` keeps it.
const REPORT: usize = 1024;

/// What `zpool_load_compat()` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Compatible {
    /// Its status, `zpool_compat_status_t`.
    pub(crate) status: ffi::zpool_compat_status_t,
    /// Whether each feature, in the table's order, is named.
    pub(crate) named: Vec<bool>,
    /// What it reported.
    pub(crate) report: String,
}

/// The library: a `libzfs_handle_t`.
#[derive(Debug)]
pub(crate) struct Library(NonNull<ffi::libzfs_handle_t>);

impl Library {
    /// The library opened, `libzfs_init()`; none where it cannot be --
    /// `/dev/zfs` missing, the module not loaded -- which it says in
    /// `errno` and on nothing else.
    pub(crate) fn init() -> Option<Self> {
        let writing = FEATURES.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: ZF-1, ZF-10: `libzfs_init` takes nothing and answers a
        // handle or null, which `NonNull::new` tells apart; the features'
        // table it writes is held.
        let handle = unsafe { ffi::libzfs_init() };
        drop(writing);
        let handle = NonNull::new(handle)?;
        // SAFETY: ZF-1, ZF-2: the handle was just made by `libzfs_init`;
        // the library is told never to print an error itself -- every
        // error is the safe layer's to say.
        unsafe { ffi::libzfs_print_on_error(handle.as_ptr(), ffi::B_FALSE) };
        Some(Self(handle))
    }

    /// The handle, for a call.
    fn as_ptr(&self) -> *mut ffi::libzfs_handle_t {
        self.0.as_ptr()
    }

    /// The error of the library's last failed call, `libzfs_errno()`: a
    /// `zfs_error_t`.
    pub(crate) fn errno(&self) -> c_int {
        // SAFETY: ZF-1, ZF-2: a live handle; the call reads its field.
        unsafe { ffi::libzfs_errno(self.as_ptr()) }
    }

    /// What the library says of its last failed call,
    /// `libzfs_error_description()`.
    pub(crate) fn description(&self) -> String {
        // SAFETY: ZF-1, ZF-2: a live handle; the call answers a pointer to
        // the handle's own NUL-terminated buffer (ZF-3), copied at once.
        let text = unsafe { ffi::libzfs_error_description(self.as_ptr()) };
        copied(text)
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: ZF-2: the handle `libzfs_init` made, freed once, here;
        // every pool and dataset handle borrowed it and is gone.
        unsafe { ffi::libzfs_fini(self.as_ptr()) };
    }
}

/// The text `text` points to, copied; empty for a null pointer.
fn copied(text: *const c_char) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: ZF-3, ZF-10: a pointer the library answered or keeps in its
    // features' table as a NUL-terminated string, not null, read before
    // any call can free it.
    let text = unsafe { CStr::from_ptr(text) };
    text.to_string_lossy().into_owned()
}

/// The release of the libraries loaded, `zfs_version_userland()`:
/// `zfs-2.4.5-1`.
pub(crate) fn version_userland() -> String {
    // SAFETY: ZF-1: the call answers a pointer to a static string (ZF-3).
    let text = unsafe { ffi::zfs_version_userland() };
    copied(text)
}

/// A name-value list the library is given: unpacked from bytes the model
/// packed, freed when dropped (ZF-4).
#[derive(Debug)]
pub(crate) struct List(NonNull<ffi::nvlist_t>);

impl List {
    /// The list `bytes` hold, packed in XDR; the error number
    /// `nvlist_unpack` answers where it refuses them.
    pub(crate) fn unpack(bytes: &[u8]) -> Result<Self, c_int> {
        let mut list: *mut ffi::nvlist_t = std::ptr::null_mut();
        // SAFETY: ZF-1, ZF-6, ZF-8: the bytes with their length, which the
        // call only reads and copies (its parameter is not `const` in the
        // header alone); the answer written to a local.
        let error = unsafe {
            ffi::nvlist_unpack(
                bytes.as_ptr().cast_mut().cast(),
                bytes.len(),
                &raw mut list,
                0,
            )
        };
        match NonNull::new(list) {
            Some(list) if error == 0 => Ok(Self(list)),
            _ => Err(error),
        }
    }

    /// The list, for a call that reads it.
    fn as_ptr(&self) -> *mut ffi::nvlist_t {
        self.0.as_ptr()
    }

    /// The list packed again by libnvpair: what a test holds the model's
    /// packing to.
    #[cfg(test)]
    pub(crate) fn packed(&self) -> Result<Vec<u8>, c_int> {
        packed(self.as_ptr())
    }
}

impl Drop for List {
    fn drop(&mut self) {
        // SAFETY: ZF-4: the list `nvlist_unpack` made, freed once, here.
        unsafe { ffi::nvlist_free(self.as_ptr()) };
    }
}

/// `zfs_get_recvd_props()`'s failure of the kernel's reason `code`: none
/// for `ENOTSUP` (95 in `<asm-generic/errno.h>`), the kernel's answer for a
/// dataset that never received a property; the reason for any other.
const fn never_received(code: c_int) -> Result<Option<Vec<u8>>, c_int> {
    if code == 95 { Ok(None) } else { Err(code) }
}

/// The list at `list` packed in XDR, while it is the library's still; the
/// error number where it cannot be.
fn packed(list: *mut ffi::nvlist_t) -> Result<Vec<u8>, c_int> {
    let encoding = c_int::try_from(ffi::NV_ENCODE_XDR).unwrap_or(1);
    let mut at: *mut c_char = std::ptr::null_mut();
    let mut size = 0;
    // SAFETY: ZF-5, ZF-6, ZF-8: a list the library answered and has not
    // freed; handed no buffer, the call sizes the list and packs it into one
    // it allocates, writing its place and size to locals, and keeps nothing
    // allocated where it fails.
    let error = unsafe { ffi::nvlist_pack(list, &raw mut at, &raw mut size, encoding, 0) };
    if error != 0 {
        return Err(error);
    }
    // SAFETY: ZF-6: the buffer the call allocated, `size` bytes it wrote.
    let bytes = unsafe { std::slice::from_raw_parts(at.cast::<u8>(), size) }.to_vec();
    // SAFETY: ZF-6: that buffer, once, as libspl's `umem_free` frees what
    // its `umem_alloc` -- `malloc` -- allocated.
    unsafe { ffi::free(at.cast()) };
    Ok(bytes)
}

/// What a search answered: the list of the pools it found, packed, and
/// where a device it was given could not be opened for want of the right
/// (`EACCES`, libzutil's `lpc_open_access_error`), libzutil's error for it,
/// `LPC_EACCESS`, and what it says of it.
pub(crate) struct Searched {
    /// The pools found, by name, packed.
    pub(crate) packed: Vec<u8>,
    /// libzutil's error for a device refused to the search, and what it
    /// says of it.
    pub(crate) denied: Option<(c_int, String)>,
}

/// Why a search answered no list: libzutil's error, as its handle carries
/// it, and what it says of it; or libnvpair's error number packing the list
/// it answered.
pub(crate) enum Unsearched {
    /// The search failed.
    Refused(c_int, String),
    /// The list answered could not be packed.
    Unpacked(c_int),
}

/// The list at `list`, which the library handed over, packed and freed.
fn taken(list: NonNull<ffi::nvlist_t>) -> Result<Vec<u8>, c_int> {
    let bytes = packed(list.as_ptr());
    // SAFETY: ZF-5: a list the library handed over, freed once, here,
    // after it was packed.
    unsafe { ffi::nvlist_free(list.as_ptr()) };
    bytes
}

/// What libzutil says of the error the search's handle `handle` carries,
/// `libpc_error_description()`, copied.
fn reason(handle: &mut ffi::libpc_handle_t) -> String {
    // SAFETY: ZF-1, ZF-3, ZF-8: a search's own handle, which the search
    // wrote its error to; the answer is its NUL-terminated description or a
    // static one, copied at once.
    copied(unsafe { ffi::libpc_error_description(handle) })
}

/// A pool open: a `zpool_handle_t` of `'a`'s library.
#[derive(Debug)]
pub(crate) struct PoolHandle<'a>(NonNull<ffi::zpool_handle_t>, PhantomData<&'a Library>);

impl<'a> PoolHandle<'a> {
    /// The pool `name` opened even where it is faulted,
    /// `zpool_open_canfail()`; none where no such pool is imported.
    pub(crate) fn open(library: &'a Library, name: &CStr) -> Option<Self> {
        // SAFETY: ZF-1, ZF-2, ZF-3: a live library and a C string.
        let handle = unsafe { ffi::zpool_open_canfail(library.as_ptr(), name.as_ptr()) };
        NonNull::new(handle).map(|handle| Self(handle, PhantomData))
    }

    /// The handle, for a call.
    fn as_ptr(&self) -> *mut ffi::zpool_handle_t {
        self.0.as_ptr()
    }

    /// The pool's configuration as it is now, its stats refreshed
    /// (`zpool_refresh_stats()`, `zpool_get_config()`), packed; why not.
    pub(crate) fn config(&self) -> Result<Vec<u8>, Unread> {
        let mut missing = ffi::B_FALSE;
        // SAFETY: ZF-1, ZF-2, ZF-8: a live pool; whether it is missing
        // written to a local.
        let error = unsafe { ffi::zpool_refresh_stats(self.as_ptr(), &raw mut missing) };
        refreshed(error, missing)?;
        // SAFETY: ZF-1, ZF-2: a live pool; the old configuration is not
        // asked for (null), and the answer is the handle's own (ZF-5).
        let config = unsafe { ffi::zpool_get_config(self.as_ptr(), std::ptr::null_mut()) };
        let config = NonNull::new(config).ok_or(Unread::Refused(-1))?;
        packed(config.as_ptr()).map_err(Unread::Refused)
    }

    /// Why the pool is as it is, `zpool_get_status()`: a `zpool_status_t`
    /// and the message ID of ZFS's knowledge base it names, where any.
    pub(crate) fn status(&self) -> (ffi::zpool_status_t, Option<String>) {
        let mut message: *const c_char = std::ptr::null();
        let mut errata: ffi::zpool_errata_t = 0;
        let pool = self.as_ptr();
        // SAFETY: ZF-1, ZF-2, ZF-8: a live pool; the message ID and the
        // errata written to locals, the ID a static string (ZF-3).
        let status = unsafe { ffi::zpool_get_status(pool, &raw mut message, &raw mut errata) };
        let message = (!message.is_null()).then(|| copied(message));
        (status, message)
    }

    /// The pool's property `property` as a number, `zpool_get_prop_int()`.
    pub(crate) fn property(&self, property: ffi::zpool_prop_t) -> u64 {
        // SAFETY: ZF-1, ZF-2: a live pool and a property of the generated
        // enumeration; where it came from is not asked (null).
        unsafe { ffi::zpool_get_prop_int(self.as_ptr(), property, std::ptr::null_mut()) }
    }

    /// The pool's user property `name` as the pool holds it now, read anew
    /// (`zpool_props_refresh()`, then `zpool_get_userprop()`): its value
    /// where it is set, none where it is not; the library's answer where
    /// the pool's properties could not be read.
    pub(crate) fn user_property(&self, name: &CStr) -> Result<Option<String>, c_int> {
        // SAFETY: ZF-1, ZF-2: a live pool; the properties the handle keeps
        // are read anew into it, and the old ones freed by the library.
        let refreshed = unsafe { ffi::zpool_props_refresh(self.as_ptr()) };
        if refreshed != 0 {
            return Err(refreshed);
        }
        let mut text = [0 as c_char; MAXPROPLEN];
        let mut source: ffi::zprop_source_t = ffi::ZPROP_SRC_NONE;
        // SAFETY: ZF-1, ZF-2, ZF-3, ZF-6, ZF-8: a live pool, a C string, a
        // buffer with its length, which the call fills with a NUL-ended
        // text (`strlcpy`), and where the value came from written to a
        // local.
        let answered = unsafe {
            ffi::zpool_get_userprop(
                self.as_ptr(),
                name.as_ptr(),
                text.as_mut_ptr(),
                text.len(),
                &raw mut source,
            )
        };
        user_value(answered, source, copied(text.as_ptr()))
    }

    /// A scan begun, `zpool_scan()`.
    pub(crate) fn scan(
        &self,
        function: ffi::pool_scan_func_t,
        command: ffi::pool_scrub_cmd_t,
    ) -> c_int {
        // SAFETY: ZF-1, ZF-2: a live pool and two values of the generated
        // enumerations.
        unsafe { ffi::zpool_scan(self.as_ptr(), function, command) }
    }

    /// The pool let go, `zpool_export()`: never forced, and said to no
    /// history (null).
    pub(crate) fn export(&self) -> c_int {
        // SAFETY: ZF-1, ZF-2: a live pool, not forced (`B_FALSE`), and no
        // message for the pool's history (null); the handle stays the
        // caller's to close.
        unsafe { ffi::zpool_export(self.as_ptr(), ffi::B_FALSE, std::ptr::null()) }
    }

    /// Waited until the activity `activity` ended, `zpool_wait()`.
    pub(crate) fn wait(&self, activity: ffi::zpool_wait_activity_t) -> c_int {
        // SAFETY: ZF-1, ZF-2: a live pool and a value of the generated
        // enumeration; the call blocks and returns.
        unsafe { ffi::zpool_wait(self.as_ptr(), activity) }
    }

    /// The trim of the devices `devices` -- a list of their names, each a
    /// flag -- begun, not waited for, `zpool_trim()`: named, not the whole
    /// pool, so that a device that takes no discard is refused as that
    /// (`EZFS_TRIM_NOTSUP`).
    pub(crate) fn trim(&self, devices: &List) -> c_int {
        let mut flags = ffi::trimflags_t {
            fullpool: ffi::B_FALSE,
            secure: ffi::B_FALSE,
            wait: ffi::B_FALSE,
            rate: 0,
        };
        // SAFETY: ZF-1, ZF-2, ZF-4, ZF-8: a live pool, a list the call only
        // reads, and the flags in a local.
        unsafe {
            ffi::zpool_trim(
                self.as_ptr(),
                ffi::POOL_TRIM_START,
                devices.as_ptr(),
                &raw mut flags,
            )
        }
    }

    /// The pool's history from `offset`, `zpool_get_history()`: its
    /// records packed, the offset to read on from, and whether it ended.
    pub(crate) fn history(&self, offset: u64) -> Result<(Vec<u8>, u64, bool), c_int> {
        let mut list: *mut ffi::nvlist_t = std::ptr::null_mut();
        let mut offset = offset;
        let mut ended = ffi::B_FALSE;
        // SAFETY: ZF-1, ZF-2, ZF-8: a live pool; the list, the offset and
        // the end written to locals; the list is handed over (ZF-5).
        let error = unsafe {
            ffi::zpool_get_history(
                self.as_ptr(),
                &raw mut list,
                &raw mut offset,
                &raw mut ended,
            )
        };
        history_answered(NonNull::new(list), error)
            .map(|bytes| (bytes, offset, ended == ffi::B_TRUE))
    }
}

/// Why a pool's configuration was not read: libzfs refused, by its
/// error; or the pool is no longer imported, which `zpool_refresh_stats()`
/// answers as success, `missing` set, keeping the configuration it read
/// before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unread {
    /// libzfs refused, by its error.
    Refused(c_int),
    /// The pool is no longer imported.
    Missing,
}

/// What `zpool_get_userprop()` answered -- its code, where the value came
/// from and the text it wrote -- judged: the text where the pool holds the
/// property, none where the library says it does not (`ZPROP_SRC_DEFAULT`,
/// which it answers with the text `-`), and its code where it failed.
fn user_value(
    answered: c_int,
    source: ffi::zprop_source_t,
    text: String,
) -> Result<Option<String>, c_int> {
    match (answered, source) {
        (0, ffi::ZPROP_SRC_DEFAULT) => Ok(None),
        (0, _) => Ok(Some(text)),
        (error, _) => Err(error),
    }
}

/// What `zpool_refresh_stats()` answered (`error`, and `missing`), judged.
fn refreshed(error: c_int, missing: ffi::boolean_t) -> Result<(), Unread> {
    match (error, missing) {
        (0, ffi::B_FALSE) => Ok(()),
        (0, _) => Err(Unread::Missing),
        (error, _) => Err(Unread::Refused(error)),
    }
}

/// What `zpool_get_history()` answered -- the list it handed over, if any,
/// and its error -- packed: the list where it succeeded; its error where it
/// failed, a list it began freed all the same.
fn history_answered(list: Option<NonNull<ffi::nvlist_t>>, error: c_int) -> Result<Vec<u8>, c_int> {
    match list {
        Some(list) if error == 0 => taken(list),
        Some(list) => taken(list).and(Err(error)),
        None => Err(error),
    }
}

impl Drop for PoolHandle<'_> {
    fn drop(&mut self) {
        // SAFETY: ZF-2: the handle its open call made, closed once, here.
        unsafe { ffi::zpool_close(self.as_ptr()) };
    }
}

impl Library {
    /// The pool `name` created on the vdev tree `tree`, with the pool's
    /// properties `properties` and its root dataset's `root`,
    /// `zpool_create()`.
    pub(crate) fn create(&self, name: &CStr, tree: &List, properties: &List, root: &List) -> c_int {
        // SAFETY: ZF-1, ZF-2, ZF-3, ZF-4: a live library, a C string, and
        // three lists the call only reads.
        unsafe {
            ffi::zpool_create(
                self.as_ptr(),
                name.as_ptr(),
                tree.as_ptr(),
                properties.as_ptr(),
                root.as_ptr(),
            )
        }
    }

    /// Every pool feature, in the order of `spa_feature_table`, which
    /// `libzfs_init` filled with each feature and whether the module has it
    /// (`/sys/module/zfs/features.pool`): its name, and whether the kernel
    /// module loaded supports it.
    #[expect(
        clippy::unused_self,
        reason = "the table is filled by `libzfs_init`: a live library is what makes it readable (ZF-10)"
    )]
    pub(crate) fn features(&self) -> Vec<(String, bool)> {
        let reading = FEATURES.lock().unwrap_or_else(PoisonError::into_inner);
        let table = &raw const ffi::spa_feature_table;
        // SAFETY: ZF-1, ZF-10: libzfs's own table, filled by the init that
        // made this live library and read under the lock every init holds;
        // the reference ends before the lock does.
        let table = unsafe { &*table };
        let every = table
            .iter()
            .map(|feature| {
                (
                    copied(feature.fi_uname),
                    feature.fi_zfs_mod_supported != ffi::B_FALSE,
                )
            })
            .collect();
        drop(reading);
        every
    }

    /// Which pool features, in the order of `spa_feature_table`, the
    /// feature sets `sets` name -- the pool property `compatibility`'s
    /// value: files of `/etc/zfs/compatibility.d` or
    /// `/usr/share/zfs/compatibility.d`, apart by commas, a feature taken
    /// where every one names it -- as `zpool_load_compat()` reads them for
    /// `zpool create -o compatibility=`; with its status and its report.
    #[expect(
        clippy::unused_self,
        reason = "the call matches names against the table `libzfs_init` fills: a live library is what makes it readable (ZF-10)"
    )]
    pub(crate) fn compatible(&self, sets: &CStr) -> Compatible {
        let reading = FEATURES.lock().unwrap_or_else(PoisonError::into_inner);
        let mut named = vec![ffi::B_FALSE; length(&raw const ffi::spa_feature_table)];
        let mut report: [c_char; REPORT] = [0; REPORT];
        // SAFETY: ZF-1, ZF-3, ZF-6, ZF-8, ZF-10: a C string; the array the
        // call writes one boolean into for each of the `SPA_FEATURES`
        // features -- as long as the table's declaration -- of the table
        // it matches names against, which a live
        // library filled and which is read under the lock every init
        // holds; and the report's buffer, with its length, which the call
        // ends with a NUL within it (`strlcpy`, `snprintf`).
        let status = unsafe {
            ffi::zpool_load_compat(
                sets.as_ptr(),
                named.as_mut_ptr(),
                report.as_mut_ptr(),
                report.len(),
            )
        };
        drop(reading);
        Compatible {
            status,
            named: named.iter().map(|one| *one != ffi::B_FALSE).collect(),
            report: copied(report.as_ptr()),
        }
    }

    /// The pools whose labels the devices `devices` carry, of the GUID
    /// `guid` alone, `zpool_search_import()` with `libzfs_config_ops`:
    /// their configurations by name, packed; none found is an empty list;
    /// and whether a device could not be opened for want of the right
    /// ([`Searched`]) -- which libzutil itself says only to a caller that
    /// is not root, while a root without `CAP_DAC_OVERRIDE`, as each unit
    /// of the pools is, meets it too. Where the search fails, libzutil's
    /// error as its handle carries it and what it says of it
    /// (`libpc_error_description()`); where the list it answered could not
    /// be packed, libnvpair's error number ([`Unsearched`]).
    pub(crate) fn search(&self, devices: &[CString], guid: u64) -> Result<Searched, Unsearched> {
        let mut paths: Vec<*mut c_char> =
            devices.iter().map(|one| one.as_ptr().cast_mut()).collect();
        let mut arguments = ffi::importargs_t {
            path: paths.as_mut_ptr(),
            paths: c_int::try_from(paths.len()).unwrap_or(c_int::MAX),
            poolname: std::ptr::null(),
            guid,
            cachefile: std::ptr::null(),
            can_be_active: ffi::B_FALSE,
            scan: ffi::B_FALSE,
            policy: std::ptr::null_mut(),
            do_destroyed: ffi::B_FALSE,
            do_all: ffi::B_FALSE,
        };
        let mut handle = ffi::libpc_handle_t {
            lpc_error: 0,
            lpc_printerr: ffi::B_FALSE,
            lpc_open_access_error: ffi::B_FALSE,
            lpc_desc_active: ffi::B_FALSE,
            lpc_desc: [0; 1024],
            lpc_ops: &raw const ffi::libzfs_config_ops,
            lpc_lib_handle: self.as_ptr().cast::<c_void>(),
        };
        // SAFETY: ZF-1, ZF-2, ZF-3, ZF-8: the search's handle and arguments
        // in locals that outlive the call -- the library's handle, the
        // operations libzfs exports for it, the devices' C strings, which
        // the call only reads; the answer is handed over (ZF-5).
        let found = unsafe { ffi::zpool_search_import(&raw mut handle, &raw mut arguments) };
        if let Some(found) = NonNull::new(found) {
            let packed = taken(found).map_err(Unsearched::Unpacked)?;
            let denied = (handle.lpc_open_access_error != ffi::B_FALSE).then(|| {
                // What libzutil says of the error it gives a caller that
                // is not root for the same: its handle's error set to it,
                // as `zpool_search_import()` sets it there, and no text of
                // an earlier error kept, which libzutil would say instead.
                handle.lpc_error = c_int::try_from(ffi::LPC_EACCESS).unwrap_or(c_int::MAX);
                handle.lpc_desc_active = ffi::B_FALSE;
                handle.lpc_desc[0] = 0;
                (handle.lpc_error, reason(&mut handle))
            });
            return Ok(Searched { packed, denied });
        }
        Err(Unsearched::Refused(handle.lpc_error, reason(&mut handle)))
    }

    /// The pool whose configuration `config` is imported with the
    /// properties `properties`, under its own name, `zpool_import_props()`.
    pub(crate) fn import(&self, config: &List, properties: &List) -> c_int {
        let flags = c_int::try_from(ffi::ZFS_IMPORT_NORMAL).unwrap_or(0);
        // SAFETY: ZF-1, ZF-2, ZF-4: a live library and two lists the call
        // only reads; no new name (null).
        unsafe {
            ffi::zpool_import_props(
                self.as_ptr(),
                config.as_ptr(),
                std::ptr::null(),
                properties.as_ptr(),
                flags,
            )
        }
    }
}

/// A dataset open: a `zfs_handle_t` of `'a`'s library.
#[derive(Debug)]
pub(crate) struct DatasetHandle<'a>(NonNull<ffi::zfs_handle_t>, PhantomData<&'a Library>);

impl<'a> DatasetHandle<'a> {
    /// The dataset `name` of one of the kinds `kinds` -- a bitwise or of
    /// `zfs_type_t`'s -- opened, `zfs_open()`; none where there is no such
    /// dataset.
    pub(crate) fn open(library: &'a Library, name: &CStr, kinds: ffi::zfs_type_t) -> Option<Self> {
        let kinds = c_int::try_from(kinds).unwrap_or(0);
        // SAFETY: ZF-1, ZF-2, ZF-3: a live library, a C string, and types
        // of the generated enumeration.
        let handle = unsafe { ffi::zfs_open(library.as_ptr(), name.as_ptr(), kinds) };
        NonNull::new(handle).map(|handle| Self(handle, PhantomData))
    }

    /// The handle, for a call.
    fn as_ptr(&self) -> *mut ffi::zfs_handle_t {
        self.0.as_ptr()
    }

    /// The property `name` set to `value`, `zfs_prop_set()`.
    pub(crate) fn set(&self, name: &CStr, value: &CStr) -> c_int {
        // SAFETY: ZF-1, ZF-2, ZF-3: a live dataset and two C strings.
        unsafe { ffi::zfs_prop_set(self.as_ptr(), name.as_ptr(), value.as_ptr()) }
    }

    /// The property `property` as its exact text, `zfs_prop_get()` with
    /// `literal`; none where the dataset has no such property.
    pub(crate) fn property(&self, property: ffi::zfs_prop_t) -> Option<String> {
        let mut text = [0 as c_char; MAXPROPLEN];
        // SAFETY: ZF-1, ZF-2, ZF-6: a live dataset, a property of the
        // generated enumeration, and a buffer with its length; where it
        // came from is not asked (nulls).
        let error = unsafe {
            ffi::zfs_prop_get(
                self.as_ptr(),
                property,
                text.as_mut_ptr(),
                text.len(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                ffi::B_TRUE,
            )
        };
        (error == 0).then(|| copied(text.as_ptr()))
    }

    /// The dataset's user properties, `zfs_get_user_props()`, packed.
    pub(crate) fn user_properties(&self) -> Result<Vec<u8>, c_int> {
        // SAFETY: ZF-1, ZF-2: a live dataset; the answer is the handle's
        // own (ZF-5).
        let list = unsafe { ffi::zfs_get_user_props(self.as_ptr()) };
        NonNull::new(list).map_or(Err(-1), |list| packed(list.as_ptr()))
    }

    /// The property `property` as a number, `zfs_prop_get_int()`.
    pub(crate) fn number(&self, property: ffi::zfs_prop_t) -> u64 {
        // SAFETY: ZF-1, ZF-2: a live dataset and a property of the
        // generated enumeration.
        unsafe { ffi::zfs_prop_get_int(self.as_ptr(), property) }
    }

    /// Its name, `zfs_get_name()`.
    pub(crate) fn name(&self) -> String {
        // SAFETY: ZF-1, ZF-2: a live dataset; the answer is the handle's
        // own NUL-terminated buffer (ZF-3), copied at once.
        let name = unsafe { ffi::zfs_get_name(self.as_ptr()) };
        copied(name)
    }

    /// Its snapshots, each as [`each_snapshot`] reads it,
    /// `zfs_iter_snapshots_v2()`; the library's error where the listing
    /// failed.
    pub(crate) fn snapshots(&self) -> Result<Vec<Listed>, c_int> {
        let mut listed: Vec<Listed> = Vec::new();
        // SAFETY: ZF-1, ZF-2, ZF-11: a live dataset, the callback of the
        // generated type, and as its data the local `listed`, which nothing
        // else borrows until the call has returned; every transaction group
        // (noughts).
        let error = unsafe {
            ffi::zfs_iter_snapshots_v2(
                self.as_ptr(),
                0,
                Some(each_snapshot),
                (&raw mut listed).cast::<c_void>(),
                0,
                0,
            )
        };
        (error == 0).then_some(listed).ok_or(error)
    }

    /// The names of the datasets right below it, each as [`each_child`]
    /// reads it, `zfs_iter_filesystems_v2()`; the library's error where
    /// the listing failed.
    pub(crate) fn children(&self) -> Result<Vec<String>, c_int> {
        let mut named: Vec<String> = Vec::new();
        // SAFETY: ZF-1, ZF-2, ZF-11: a live dataset, the callback of the
        // generated type, and as its data the local `named`, which nothing
        // else borrows until the call has returned; no flag (nought).
        let error = unsafe {
            ffi::zfs_iter_filesystems_v2(
                self.as_ptr(),
                0,
                Some(each_child),
                (&raw mut named).cast::<c_void>(),
            )
        };
        (error == 0).then_some(named).ok_or(error)
    }

    /// The grants `grants` added to the dataset's delegation,
    /// `zfs_set_fsacl()`.
    pub(crate) fn allow(&self, grants: &List) -> c_int {
        // SAFETY: ZF-1, ZF-2, ZF-4: a live dataset, adding (`B_FALSE`, not
        // taking away), and a list the call only reads.
        unsafe { ffi::zfs_set_fsacl(self.as_ptr(), ffi::B_FALSE, grants.as_ptr()) }
    }

    /// The grants `grants` taken away from the dataset's delegation,
    /// `zfs_set_fsacl()`.
    pub(crate) fn unallow(&self, grants: &List) -> c_int {
        // SAFETY: ZF-1, ZF-2, ZF-4: a live dataset, taking away (`B_TRUE`),
        // and a list the call only reads.
        unsafe { ffi::zfs_set_fsacl(self.as_ptr(), ffi::B_TRUE, grants.as_ptr()) }
    }

    /// The properties the dataset holds as it received them,
    /// `zfs_get_recvd_props()`, packed; none where it never received one.
    ///
    /// The library answers null and leaves its own error untouched where
    /// its ioctl failed, so the kernel's reason is read from `errno` right
    /// after the call: `ENOTSUP` is the kernel's answer for a dataset that
    /// never received a property -- one made here, or received of a stream
    /// that carried none (`zfs_ioc_objset_recvd_props()`, `zfs_ioctl.c` of
    /// OpenZFS 2.4.5) -- and no failure.
    pub(crate) fn received(&self) -> Result<Option<Vec<u8>>, c_int> {
        // SAFETY: ZF-1, ZF-2: a live dataset; the answer is the handle's
        // own, fetched the first time it is asked (ZF-5), or null where
        // that failed.
        let list = unsafe { ffi::zfs_get_recvd_props(self.as_ptr()) };
        let Some(list) = NonNull::new(list) else {
            let code = std::io::Error::last_os_error().raw_os_error();
            return never_received(code.unwrap_or(-1));
        };
        packed(list.as_ptr()).map(Some)
    }

    /// The dataset's delegation and its ancestors', `zfs_get_fsacl()`,
    /// packed.
    pub(crate) fn granted(&self) -> Result<Vec<u8>, c_int> {
        let mut list: *mut ffi::nvlist_t = std::ptr::null_mut();
        // SAFETY: ZF-1, ZF-2, ZF-8: a live dataset; the list written to a
        // local and handed over (ZF-5).
        let error = unsafe { ffi::zfs_get_fsacl(self.as_ptr(), &raw mut list) };
        answer(error, list)
    }
}

/// A snapshot as a listing reads it of the handle it is handed: its name,
/// its GUID, the transaction group it was taken in, when, and its user
/// properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    /// Its name, `<dataset>@<short>`.
    pub(crate) name: String,
    /// Its GUID.
    pub(crate) guid: u64,
    /// The transaction group it was taken in.
    pub(crate) createtxg: u64,
    /// When, in seconds since the epoch.
    pub(crate) creation: u64,
    /// Its user properties, `zfs_get_user_props()`, packed; empty where
    /// the library answered none, which no reader takes for a list.
    pub(crate) properties: Vec<u8>,
}

/// What `zfs_iter_snapshots_v2()` calls for each snapshot: its handle read
/// into the listing `data` lends, then closed. Always nought: the listing
/// goes on.
// SAFETY: ZF-11: called by `zfs_iter_snapshots_v2()` alone, with `data` the
// listing `DatasetHandle::snapshots` lends for the call, and a handle the
// library hands over, closed here once.
unsafe extern "C" fn each_snapshot(handle: *mut ffi::zfs_handle_t, data: *mut c_void) -> c_int {
    let Some(handle) = NonNull::new(handle) else {
        return 0;
    };
    // The handle is the callback's to close (`zfs_iter_snapshots`,
    // `libzfs_iter.c`): owned here, closed once when dropped (ZF-2).
    let handle: DatasetHandle<'_> = DatasetHandle(handle, PhantomData);
    let snapshot = Listed {
        name: handle.name(),
        guid: handle.number(ffi::ZFS_PROP_GUID),
        createtxg: handle.number(ffi::ZFS_PROP_CREATETXG),
        creation: handle.number(ffi::ZFS_PROP_CREATION),
        properties: handle.user_properties().unwrap_or_default(),
    };
    // SAFETY: ZF-11: `data` is the `Vec<Listed>` the listing lends for the
    // call, alive and borrowed by nothing else while it runs.
    let listed = unsafe { &mut *data.cast::<Vec<Listed>>() };
    listed.push(snapshot);
    0
}

/// What `zfs_iter_filesystems_v2()` calls for each dataset right below the
/// one it lists: its name read into the names `data` lends, its handle then
/// closed. Always nought: the listing goes on.
// SAFETY: ZF-11: called by `zfs_iter_filesystems_v2()` alone, with `data`
// the names `DatasetHandle::children` lends for the call, and a handle the
// library hands over, closed here once.
unsafe extern "C" fn each_child(handle: *mut ffi::zfs_handle_t, data: *mut c_void) -> c_int {
    let Some(handle) = NonNull::new(handle) else {
        return 0;
    };
    // The handle is the callback's to close (`zfs_iter_filesystems_v2`,
    // `libzfs_iter.c`): owned here, closed once when dropped (ZF-2).
    let handle: DatasetHandle<'_> = DatasetHandle(handle, PhantomData);
    // SAFETY: ZF-11: `data` is the `Vec<String>` the listing lends for the
    // call, alive and borrowed by nothing else while it runs.
    let named = unsafe { &mut *data.cast::<Vec<String>>() };
    named.push(handle.name());
    0
}

impl Drop for DatasetHandle<'_> {
    fn drop(&mut self) {
        // SAFETY: ZF-2: the handle `zfs_open` made, closed once, here.
        unsafe { ffi::zfs_close(self.as_ptr()) };
    }
}

#[expect(
    clippy::unused_self,
    reason = "a live `Library` is the proof that libzfs_core is initialised (ZF-9): no `lzc_*` call is made without one"
)]
impl Library {
    /// Whether the dataset `name` exists, `lzc_exists()`.
    pub(crate) fn exists(&self, name: &CStr) -> bool {
        // SAFETY: ZF-1, ZF-3, ZF-9: libzfs_core in use and a C string.
        unsafe { ffi::lzc_exists(name.as_ptr()) == ffi::B_TRUE }
    }

    /// The filesystem `name` created with the properties `properties`, and
    /// the wrapping key `key` where it is its own encryption root,
    /// `lzc_create()`; its error number.
    pub(crate) fn make(&self, name: &CStr, properties: &List, key: Option<&[u8]>) -> c_int {
        let (data, length) = key.map_or((std::ptr::null_mut(), 0), |key| {
            (
                key.as_ptr().cast_mut(),
                ffi::uint_t::try_from(key.len()).unwrap_or(0),
            )
        });
        // SAFETY: ZF-1, ZF-3, ZF-4, ZF-6, ZF-9: a C string, a list the call
        // only reads, and the key with its length, which the call copies
        // into its arguments and never writes.
        unsafe {
            ffi::lzc_create(
                name.as_ptr(),
                ffi::LZC_DATSET_TYPE_ZFS,
                properties.as_ptr(),
                data,
                length,
            )
        }
    }

    /// The wrapping key `key` loaded for the dataset `name`,
    /// `lzc_load_key()`; its error number.
    pub(crate) fn load_key(&self, name: &CStr, key: &[u8]) -> c_int {
        let length = ffi::uint_t::try_from(key.len()).unwrap_or(0);
        // SAFETY: ZF-1, ZF-3, ZF-6, ZF-9: a C string and the key with its
        // length, which the call copies and never writes; not a dry run.
        unsafe { ffi::lzc_load_key(name.as_ptr(), ffi::B_FALSE, key.as_ptr().cast_mut(), length) }
    }

    /// The key of the dataset `name` let go of, `lzc_unload_key()`; its
    /// error number.
    pub(crate) fn unload_key(&self, name: &CStr) -> c_int {
        // SAFETY: ZF-1, ZF-3: a C string, which the call only reads.
        unsafe { ffi::lzc_unload_key(name.as_ptr()) }
    }

    /// The snapshots `snapshots` -- a list of their names, each a flag --
    /// taken at one moment with the user properties `properties`,
    /// `lzc_snapshot()`.
    pub(crate) fn snapshot(&self, snapshots: &List, properties: &List) -> Answered {
        let mut failures: *mut ffi::nvlist_t = std::ptr::null_mut();
        // SAFETY: ZF-1, ZF-4, ZF-8, ZF-9: two lists the call only reads;
        // its failures written to a local and handed over (ZF-5).
        let code = unsafe {
            ffi::lzc_snapshot(snapshots.as_ptr(), properties.as_ptr(), &raw mut failures)
        };
        Answered::of(code, failures)
    }

    /// The bookmarks `bookmarks` -- a list of each bookmark's name and its
    /// snapshot's -- made, `lzc_bookmark()`.
    pub(crate) fn bookmark(&self, bookmarks: &List) -> Answered {
        let mut failures: *mut ffi::nvlist_t = std::ptr::null_mut();
        // SAFETY: ZF-1, ZF-4, ZF-8, ZF-9: a list the call only reads; its
        // failures written to a local and handed over (ZF-5).
        let code = unsafe { ffi::lzc_bookmark(bookmarks.as_ptr(), &raw mut failures) };
        Answered::of(code, failures)
    }

    /// The bookmarks of the dataset `dataset`, with the properties `asked`
    /// names, `lzc_get_bookmarks()`, packed.
    pub(crate) fn bookmarks(&self, dataset: &CStr, asked: &List) -> Result<Vec<u8>, c_int> {
        let mut list: *mut ffi::nvlist_t = std::ptr::null_mut();
        let (named, asked) = (dataset.as_ptr(), asked.as_ptr());
        // SAFETY: ZF-1, ZF-3, ZF-4, ZF-8, ZF-9: a C string and a list the
        // call only reads; the answer written to a local and handed over
        // (ZF-5).
        let error = unsafe { ffi::lzc_get_bookmarks(named, asked, &raw mut list) };
        answer(error, list)
    }

    /// The bookmarks `bookmarks` -- a list of their names, each a flag --
    /// destroyed, `lzc_destroy_bookmarks()`.
    pub(crate) fn destroy_bookmarks(&self, bookmarks: &List) -> Answered {
        let mut failures: *mut ffi::nvlist_t = std::ptr::null_mut();
        // SAFETY: ZF-1, ZF-4, ZF-8, ZF-9: a list the call only reads; its
        // failures written to a local and handed over (ZF-5).
        let code = unsafe { ffi::lzc_destroy_bookmarks(bookmarks.as_ptr(), &raw mut failures) };
        Answered::of(code, failures)
    }

    /// The holds `holds` -- a list of each snapshot's name and its tag --
    /// put, `lzc_hold()`: lasting, or while `cleanup` is open.
    pub(crate) fn hold(&self, holds: &List, cleanup: Option<&Cleanup>) -> Answered {
        let cleanup = cleanup.map_or(-1, |cleanup| cleanup.0.as_raw_fd());
        let mut failures: *mut ffi::nvlist_t = std::ptr::null_mut();
        // SAFETY: ZF-1, ZF-4, ZF-8, ZF-9, ZF-12: a list the call only reads,
        // and a cleanup descriptor of `/dev/zfs` a `Cleanup` owns, or none
        // (-1); its failures written to a local and handed over (ZF-5).
        let code = unsafe { ffi::lzc_hold(holds.as_ptr(), cleanup, &raw mut failures) };
        Answered::of(code, failures)
    }

    /// The holds `holds` -- a list of each snapshot's name and a list of
    /// its tags -- let go, `lzc_release()`.
    pub(crate) fn release(&self, holds: &List) -> Answered {
        let mut failures: *mut ffi::nvlist_t = std::ptr::null_mut();
        // SAFETY: ZF-1, ZF-4, ZF-8, ZF-9: a list the call only reads; its
        // failures written to a local and handed over (ZF-5).
        let code = unsafe { ffi::lzc_release(holds.as_ptr(), &raw mut failures) };
        Answered::of(code, failures)
    }

    /// The holds of the snapshot `snapshot`, `lzc_get_holds()`, packed.
    pub(crate) fn holds(&self, snapshot: &CStr) -> Result<Vec<u8>, c_int> {
        let mut list: *mut ffi::nvlist_t = std::ptr::null_mut();
        // SAFETY: ZF-1, ZF-3, ZF-8, ZF-9: a C string; the answer written to
        // a local and handed over (ZF-5).
        let error = unsafe { ffi::lzc_get_holds(snapshot.as_ptr(), &raw mut list) };
        answer(error, list)
    }

    /// The snapshot `snapshot` sent raw into `to`, whole or from `from`,
    /// `lzc_send()` of [`SENT`]; its error number.
    pub(crate) fn send(&self, snapshot: &CStr, from: Option<&CStr>, to: BorrowedFd<'_>) -> c_int {
        let from = from.map_or(std::ptr::null(), CStr::as_ptr);
        // SAFETY: ZF-1, ZF-3, ZF-9, ZF-12: C strings, or none for a whole
        // send (null), and a descriptor open for the call.
        unsafe { ffi::lzc_send(snapshot.as_ptr(), from, to.as_raw_fd(), SENT) }
    }

    /// The raw send of `snapshot`, whole or from `from`, resumed at the
    /// object `object` and its offset `offset` into `to`,
    /// `lzc_send_resume()` of [`SENT`]; its error number.
    pub(crate) fn send_resumed(
        &self,
        snapshot: &CStr,
        from: Option<&CStr>,
        to: BorrowedFd<'_>,
        object: u64,
        offset: u64,
    ) -> c_int {
        let from = from.map_or(std::ptr::null(), CStr::as_ptr);
        // SAFETY: ZF-1, ZF-3, ZF-9, ZF-12: C strings, or none for a whole
        // send (null), and a descriptor open for the call.
        unsafe {
            ffi::lzc_send_resume(
                snapshot.as_ptr(),
                from,
                to.as_raw_fd(),
                SENT,
                object,
                offset,
            )
        }
    }

    /// The stream read from `from` received as the snapshot `snapshot`,
    /// with the received properties `properties`, a clone of `origin` where
    /// it is one, `lzc_receive()`: never forced; `raw` set, which picks the
    /// newer receive (`ZFS_IOC_RECV_NEW`) that takes received properties
    /// and holds no stream to being raw -- its records say what it is; its
    /// error number.
    pub(crate) fn receive(
        &self,
        snapshot: &CStr,
        properties: &List,
        origin: Option<&CStr>,
        from: BorrowedFd<'_>,
    ) -> c_int {
        let origin = origin.map_or(std::ptr::null(), CStr::as_ptr);
        // SAFETY: ZF-1, ZF-3, ZF-4, ZF-9, ZF-12: C strings, or no origin
        // (null), a list the call only reads, never forced (`B_FALSE`), and
        // a descriptor open for the call.
        unsafe {
            ffi::lzc_receive(
                snapshot.as_ptr(),
                properties.as_ptr(),
                origin,
                ffi::B_FALSE,
                ffi::B_TRUE,
                from.as_raw_fd(),
            )
        }
    }

    /// As [`Library::receive`], keeping what was received of a stream cut
    /// short for a resume, `lzc_receive_resumable()`.
    pub(crate) fn receive_resumable(
        &self,
        snapshot: &CStr,
        properties: &List,
        from: BorrowedFd<'_>,
    ) -> c_int {
        // SAFETY: ZF-1, ZF-3, ZF-4, ZF-9, ZF-12: a C string, no origin
        // (null), a list the call only reads, never forced (`B_FALSE`), and
        // a descriptor open for the call.
        unsafe {
            ffi::lzc_receive_resumable(
                snapshot.as_ptr(),
                properties.as_ptr(),
                std::ptr::null(),
                ffi::B_FALSE,
                ffi::B_TRUE,
                from.as_raw_fd(),
            )
        }
    }

    /// The snapshots `snapshots` -- a list of their names, each a flag --
    /// destroyed, not deferred, `lzc_destroy_snaps()`.
    pub(crate) fn destroy_snapshots(&self, snapshots: &List) -> Answered {
        let mut failures: *mut ffi::nvlist_t = std::ptr::null_mut();
        let named = snapshots.as_ptr();
        // SAFETY: ZF-1, ZF-4, ZF-8, ZF-9: a list the call only reads, not
        // deferred (`B_FALSE`); its failures written to a local and handed
        // over (ZF-5).
        let code = unsafe { ffi::lzc_destroy_snaps(named, ffi::B_FALSE, &raw mut failures) };
        Answered::of(code, failures)
    }

    /// The dataset `from` renamed `to`, `lzc_rename()`; its error number.
    pub(crate) fn rename(&self, from: &CStr, to: &CStr) -> c_int {
        // SAFETY: ZF-1, ZF-3, ZF-9: two C strings.
        unsafe { ffi::lzc_rename(from.as_ptr(), to.as_ptr()) }
    }

    /// The pool `pool`'s open transaction group synced, forced as
    /// `arguments` says, `lzc_sync()`; its error number.
    pub(crate) fn sync(&self, pool: &CStr, arguments: &List) -> c_int {
        // SAFETY: ZF-1, ZF-3, ZF-4, ZF-9: a C string and a list the call
        // only reads; nothing is answered (null).
        unsafe { ffi::lzc_sync(pool.as_ptr(), arguments.as_ptr(), std::ptr::null_mut()) }
    }
}

/// The flags of every send: raw (`LZC_SEND_FLAG_RAW`), so that an
/// encrypted dataset is sent as it lies on disk, still encrypted -- and,
/// as raw implies, with large blocks and compressed records
/// (`setup_featureflags()`, `module/zfs/dmu_send.c`). No other value is
/// ever handed: no send decrypts.
const SENT: ffi::lzc_send_flags = ffi::LZC_SEND_FLAG_RAW;

/// What a batch call answered: its error number, and its failures by name,
/// packed, where it answered a list of them.
#[derive(Debug)]
pub(crate) struct Answered {
    /// Its error number.
    pub(crate) code: c_int,
    /// Its failures, packed.
    pub(crate) failures: Option<Vec<u8>>,
}

impl Answered {
    /// The answer of a call that returned `code` and wrote `failures`,
    /// which is handed over.
    fn of(code: c_int, failures: *mut ffi::nvlist_t) -> Self {
        Self {
            code,
            failures: NonNull::new(failures).and_then(|list| taken(list).ok()),
        }
    }
}

/// The answer `list` of a call that returned `error`, handed over: packed
/// where it succeeded; its error -- or -1 where it gave no list -- where
/// it did not, the list freed all the same.
fn answer(error: c_int, list: *mut ffi::nvlist_t) -> Result<Vec<u8>, c_int> {
    match NonNull::new(list) {
        Some(list) if error == 0 => taken(list),
        Some(list) => {
            taken(list)?;
            Err(error)
        }
        None if error == 0 => Err(-1),
        None => Err(error),
    }
}

/// A hold's cleanup descriptor: `/dev/zfs` opened for the holds put with
/// it, which the kernel lets go the moment it is closed -- when this is
/// dropped, or the process ends however it ends -- and, after a machine
/// stopped uncleanly, when the pool is next imported (`lzc_hold()`,
/// `<libzfs_core.h>`).
#[derive(Debug)]
pub(crate) struct Cleanup(OwnedFd);

impl Cleanup {
    /// `/dev/zfs` opened for reading and writing, closed on `exec`.
    pub(crate) fn open() -> Result<Self, std::io::Error> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/zfs")?;
        Ok(Self(file.into()))
    }
}

impl Library {
    /// The list a resume token is, `zfs_send_resume_token_to_nvlist()`,
    /// packed; none where libzfs refuses the token.
    pub(crate) fn resume_token(&self, token: &CStr) -> Option<Vec<u8>> {
        // SAFETY: ZF-1, ZF-2, ZF-3: a live library and a C string whose
        // header the safe layer held to its bounds; the answer handed over
        // (ZF-5).
        let list = unsafe { ffi::zfs_send_resume_token_to_nvlist(self.as_ptr(), token.as_ptr()) };
        NonNull::new(list).and_then(|list| taken(list).ok())
    }
}

impl Library {
    /// The pool that holds the device open as `device` and the state it is
    /// in, `zpool_in_use()`, which reads the device's labels: a member of
    /// an exported pool, of an active one -- or one maybe active on another
    /// machine -- or a spare or cache device of an imported pool; none
    /// where no pool holds it, a destroyed pool's member among them; the
    /// error number where its labels cannot be read.
    pub(crate) fn in_use(
        &self,
        device: BorrowedFd<'_>,
    ) -> Result<Option<(String, ffi::pool_state_t)>, c_int> {
        let mut state: ffi::pool_state_t = ffi::POOL_STATE_UNINITIALIZED;
        let mut name: *mut c_char = std::ptr::null_mut();
        let mut held = ffi::B_FALSE;
        let (library, descriptor) = (self.as_ptr(), device.as_raw_fd());
        // SAFETY: ZF-1, ZF-2, ZF-8, ZF-12: a live library and a descriptor
        // borrowed for the call; the state, the name and the answer written
        // to locals.
        let error = unsafe {
            ffi::zpool_in_use(
                library,
                descriptor,
                &raw mut state,
                &raw mut name,
                &raw mut held,
            )
        };
        let named = copied(name);
        // SAFETY: ZF-6: the name `zfs_strdup` allocated where a pool holds
        // the device, freed once, here; still null where none does, which
        // `free` leaves alone.
        unsafe { ffi::free(name.cast()) };
        (error == 0)
            .then(|| (held != ffi::B_FALSE).then_some((named, state)))
            .ok_or(error)
    }
}

impl PoolHandle<'_> {
    /// The device `new`, the only leaf of the tree `tree`, attached to the
    /// member `member` -- a mirror's new member, or, `replacing`, its
    /// replacement -- resilvered by healing, `zpool_vdev_attach()`.
    pub(crate) fn attach(&self, member: &CStr, new: &CStr, tree: &List, replacing: bool) -> c_int {
        // SAFETY: ZF-1, ZF-2, ZF-3, ZF-4: a live pool, two C strings and a
        // list the call only reads; a healing resilver, not a rebuild
        // (`B_FALSE`).
        unsafe {
            ffi::zpool_vdev_attach(
                self.as_ptr(),
                member.as_ptr(),
                new.as_ptr(),
                tree.as_ptr(),
                c_int::from(replacing),
                ffi::B_FALSE,
            )
        }
    }

    /// The member `member` detached from its mirror, `zpool_vdev_detach()`.
    pub(crate) fn detach(&self, member: &CStr) -> c_int {
        // SAFETY: ZF-1, ZF-2, ZF-3: a live pool and a C string.
        unsafe { ffi::zpool_vdev_detach(self.as_ptr(), member.as_ptr()) }
    }

    /// The member `member` brought online, `zpool_vdev_online()`: its error
    /// and the state it is in after.
    pub(crate) fn online(&self, member: &CStr) -> (c_int, ffi::vdev_state_t) {
        let mut state: ffi::vdev_state_t = ffi::VDEV_STATE_UNKNOWN;
        let (pool, named) = (self.as_ptr(), member.as_ptr());
        // SAFETY: ZF-1, ZF-2, ZF-3, ZF-8: a live pool, a C string, no flag
        // (nought), and the state written to a local.
        let error = unsafe { ffi::zpool_vdev_online(pool, named, 0, &raw mut state) };
        (error, state)
    }

    /// The member `member` taken offline, until the pool is next imported
    /// where `temporary`, `zpool_vdev_offline()`.
    pub(crate) fn offline(&self, member: &CStr, temporary: bool) -> c_int {
        let temporary = if temporary { ffi::B_TRUE } else { ffi::B_FALSE };
        // SAFETY: ZF-1, ZF-2, ZF-3: a live pool, a C string and a flag.
        unsafe { ffi::zpool_vdev_offline(self.as_ptr(), member.as_ptr(), temporary) }
    }
}

#[cfg(test)]
mod tests {
    use std::mem::ManuallyDrop;
    use std::time::Duration;

    use atomos_zfs_model::nvlist::{NvList, Value};

    use super::{
        Cleanup, DatasetHandle, FEATURES, Library, List, Listed, PoolHandle, Unread, answer,
        copied, each_child, each_snapshot, ffi, history_answered, never_received, packed,
        refreshed, taken, user_value,
    };

    /// Requirement: §3, what C answers judged before it is used. Technique:
    /// decision table of what `zpool_refresh_stats()` answers: success,
    /// success with the pool missing, an error with it or without.
    /// Oracle: specification (`<libzfs.h>`: a pool exported meanwhile is
    /// missing, its old configuration kept).
    ///
    /// Verifies: REQ-ZFS-3
    #[test]
    fn a_refresh_is_read_as_done_missing_or_refused() {
        assert_eq!(refreshed(0, ffi::B_FALSE), Ok(()));
        assert_eq!(refreshed(0, ffi::B_TRUE), Err(Unread::Missing));
        assert_eq!(refreshed(5, ffi::B_FALSE), Err(Unread::Refused(5)));
        assert_eq!(refreshed(5, ffi::B_TRUE), Err(Unread::Refused(5)));
    }

    /// Requirement: §3, what C answers judged before it is used. Technique:
    /// decision table of what `zpool_get_userprop()` answers: success with
    /// the property set (its source any but the default), success without
    /// it (`ZPROP_SRC_DEFAULT`, the text `-`), and an error. Oracle:
    /// specification (`zpool_get_userprop()`, `libzfs_pool.c` of OpenZFS
    /// 2.4.5: a property the pool does not hold is answered as the default,
    /// `-`).
    ///
    /// Verifies: REQ-ZFS-24
    #[test]
    fn a_pool_s_user_property_is_read_as_its_text_as_none_or_as_its_error() {
        let text = || "data=made".to_owned();
        assert_eq!(
            user_value(0, ffi::ZPROP_SRC_LOCAL, text()),
            Ok(Some(text()))
        );
        assert_eq!(
            user_value(0, ffi::ZPROP_SRC_RECEIVED, text()),
            Ok(Some(text()))
        );
        assert_eq!(
            user_value(0, ffi::ZPROP_SRC_DEFAULT, "-".to_owned()),
            Ok(None)
        );
        assert_eq!(user_value(-1, ffi::ZPROP_SRC_LOCAL, text()), Err(-1));
        assert_eq!(user_value(-1, ffi::ZPROP_SRC_DEFAULT, text()), Err(-1));
    }

    /// Implemented for every type with the parameter `()`, and with `u8`
    /// for a type that is `Clone`: naming the item of a type that is both
    /// is ambiguous, which does not compile.
    trait OneIfNotClone<A> {
        /// Nothing: its name is what is asked.
        fn named() {}
    }
    impl<T: ?Sized> OneIfNotClone<()> for T {}
    impl<T: Clone> OneIfNotClone<u8> for T {}

    /// Whether this machine's `/dev/zfs` opens for reading and writing: the
    /// one condition on which libzfs and `libzfs_core` open.
    fn zfs_opens() -> bool {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/zfs")
            .is_ok()
    }

    /// A list packed by the model, handed to libnvpair.
    fn unpacked() -> (Vec<u8>, List) {
        let bytes = NvList::new()
            .with("pool", Value::String("data".to_owned()))
            .with("guid", Value::Uint64(7))
            .encoded()
            .expect("encoded");
        let list = List::unpack(&bytes).expect("unpacked");
        (bytes, list)
    }

    /// Requirement: §3, a handle is the library's own, made by its open call
    /// and freed once. Technique: equivalence partitioning of the machine,
    /// with ZFS's device and without, and a compile-time check that no
    /// handle is copied -- the test does not compile where one is `Clone`.
    /// Oracle: specification (`libzfs_init` answers null where `/dev/zfs`
    /// does not open).
    ///
    /// Verifies: ZF-2
    #[test]
    fn a_library_is_had_only_where_zfs_opens_and_no_handle_is_copied() {
        assert_eq!(Library::init().is_some(), zfs_opens());
        <Library as OneIfNotClone<_>>::named();
        <PoolHandle<'static> as OneIfNotClone<_>>::named();
        <DatasetHandle<'static> as OneIfNotClone<_>>::named();
        <List as OneIfNotClone<_>>::named();
    }

    /// Requirement: §3, a list the library answers is packed before it is
    /// let go -- borrowed, or handed over and freed once, after. Technique:
    /// the two paths over a list libnvpair made. Oracle: the model's packing
    /// of the same list.
    ///
    /// Verifies: ZF-5, ZF-8
    #[test]
    fn a_list_answered_is_packed_before_it_is_let_go() {
        let (bytes, list) = unpacked();
        // Borrowed, as `zpool_get_config` answers one: packed, never freed.
        assert_eq!(packed(list.as_ptr()), Ok(bytes.clone()));
        assert_eq!(list.packed(), Ok(bytes.clone()));
        // Handed over, as `zpool_search_import` answers one: packed, then
        // freed once -- by `taken`, never by the list's own drop.
        let handed = ManuallyDrop::new(list);
        assert_eq!(taken(handed.0), Ok(bytes));
    }

    /// GCC's address sanitiser, Debian's `libasan8` (ci/tools.tsv; the C
    /// compiler every machine atomos is developed on has brings it along,
    /// and no image has it): preloaded, it takes `malloc` and `free` over
    /// and says any free of what it did not allocate.
    const SANITISER: &str = "/usr/lib/x86_64-linux-gnu/libasan.so.8";

    /// Requirement: ZF-6, the buffer `nvlist_pack` allocates when handed
    /// none is `malloc`'s, so that `free` frees it -- a foreign buffer this
    /// crate frees, held to the allocator by a sanitiser rather than by a
    /// reading of OpenZFS's source alone, so that a raise of the pin checks
    /// it again. Technique: the packing tests of this module run again in
    /// a process of their own, the address sanitiser preloaded, which ends
    /// it with an error at a free of anything `malloc` did not hand out, or
    /// at one freed twice. Oracle: the address sanitiser (leaks are not
    /// asked: the test harness's own are no concern of ZF-6). The host's
    /// alone: the pooled machine skips it.
    ///
    /// Verifies: ZF-6
    #[test]
    fn a_list_packed_and_freed_passes_the_address_sanitiser() {
        let this = std::env::current_exe().expect("the test program");
        let output = atomos_testkit::run::Run::new(this)
            .args([
                "--exact",
                "--test-threads=1",
                "raw::tests::a_list_answered_is_packed_before_it_is_let_go",
                "raw::tests::a_history_s_answer_is_its_list_or_its_error_and_its_list_freed",
            ])
            .env("LD_PRELOAD", SANITISER)
            .env(
                "ASAN_OPTIONS",
                "verbosity=1:detect_leaks=0:halt_on_error=1:alloc_dealloc_mismatch=1",
            )
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("the packing tests run again");
        let said = String::from_utf8_lossy(&output.stderr);
        let told = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success()
                && said.contains("AddressSanitizer")
                && !said.contains("ERROR: AddressSanitizer")
                && told.contains("test result: ok. 2 passed"),
            "under the address sanitiser:\n{told}\n{said}"
        );
    }

    /// Requirement: §3, a list the library hands over is freed once, also
    /// where its call failed. Technique: equivalence partitioning of what
    /// `zpool_get_history()` answers: a list and no error, a list and an
    /// error, no list and an error. Oracle: specification (the list is the
    /// caller's to free, ZF-5).
    ///
    /// Verifies: REQ-ZFS-4, ZF-5
    #[test]
    fn a_history_s_answer_is_its_list_or_its_error_and_its_list_freed() {
        let (bytes, list) = unpacked();
        assert_eq!(
            history_answered(Some(ManuallyDrop::new(list).0), 0),
            Ok(bytes)
        );
        let (_, list) = unpacked();
        assert_eq!(history_answered(Some(ManuallyDrop::new(list).0), 5), Err(5));
        assert_eq!(history_answered(None, 5), Err(5));
    }

    /// Requirement: §3, a list a call hands over -- `zfs_get_fsacl()`'s --
    /// is freed once, also where the call failed. Technique: equivalence
    /// partitioning of its answers: a list and no error, a list and an
    /// error, no list and no error, no list and an error. Oracle:
    /// specification (the list is the caller's to free, ZF-5; no list
    /// with nought is an answer of none, -1).
    ///
    /// Verifies: ZF-5
    #[test]
    fn an_answer_handed_over_is_its_list_or_its_error_and_its_list_freed() {
        let (bytes, list) = unpacked();
        assert_eq!(answer(0, ManuallyDrop::new(list).0.as_ptr()), Ok(bytes));
        let (_, list) = unpacked();
        assert_eq!(answer(5, ManuallyDrop::new(list).0.as_ptr()), Err(5));
        assert_eq!(answer(0, std::ptr::null_mut()), Err(-1));
        assert_eq!(answer(5, std::ptr::null_mut()), Err(5));
    }

    /// Requirement: §3, what C answers judged before it is used: a dataset's
    /// received properties the library answers as null are none where the
    /// kernel said `ENOTSUP` -- it never received one -- and the kernel's
    /// reason for any other. Technique: partition. Oracle: specification
    /// (`zfs_ioc_objset_recvd_props()`, `zfs_ioctl.c` of OpenZFS 2.4.5).
    ///
    /// Verifies: ZF-5
    #[test]
    fn received_properties_answered_null_are_none_only_for_enotsup() {
        assert_eq!(never_received(95), Ok(None));
        // EPERM, ENOENT, EIO and the library's -1 where errno said nothing.
        for code in [1, 2, 5, -1] {
            assert_eq!(never_received(code), Err(code));
        }
    }

    /// Requirement: §3, nothing is read through a pointer the library
    /// answers as null, and a list libnvpair cannot size is said by its
    /// error, never packed. Technique: boundary value, the null pointer.
    /// Oracle: specification (`nvlist_pack` refuses a null list with
    /// `EINVAL`, `nvpair.c` of OpenZFS 2.4.5).
    ///
    /// Verifies: ZF-3, ZF-5
    #[test]
    fn a_null_text_is_empty_and_a_null_list_is_refused_by_libnvpair() {
        assert_eq!(copied(std::ptr::null()), "");
        assert_eq!(copied(c"zfs-2.4.5-1".as_ptr()), "zfs-2.4.5-1");
        // EINVAL, 22 in `<asm-generic/errno-base.h>`.
        assert_eq!(packed(std::ptr::null_mut()), Err(22));
    }

    /// The callbacks of a listing -- of snapshots, of the datasets below
    /// one -- touch their data only for a handle the library hands them:
    /// for none (null) each answers nought -- the listing goes on -- and
    /// leaves the listing's own list as it was. Their reading of a handle
    /// into that list is held where pools are, by the listings
    /// of the tests on pools (`tests::pools_of_files`). Technique: partition. Oracle:
    /// specification.
    ///
    /// Verifies: ZF-11
    #[test]
    fn a_listing_s_callback_leaves_its_data_alone_without_a_handle() {
        let mut listed = vec![Listed {
            name: "data@a".to_owned(),
            guid: 1,
            createtxg: 2,
            creation: 3,
            properties: Vec::new(),
        }];
        // SAFETY: ZF-11: the data is this local list, lent for the call.
        let answered = unsafe {
            each_snapshot(
                std::ptr::null_mut(),
                (&raw mut listed).cast::<std::ffi::c_void>(),
            )
        };
        assert_eq!(answered, 0);
        assert_eq!(listed.len(), 1);
        let mut named = vec!["data/a".to_owned()];
        // SAFETY: ZF-11: the data is this local list of names, lent for
        // the call.
        let answered = unsafe {
            each_child(
                std::ptr::null_mut(),
                (&raw mut named).cast::<std::ffi::c_void>(),
            )
        };
        assert_eq!(answered, 0);
        assert_eq!(named, ["data/a"]);
    }

    /// A hold's cleanup descriptor is had only where `/dev/zfs` opens, and
    /// is owned -- closed once, when dropped -- never copied: the test does
    /// not compile where it is `Clone`. Technique: partition. Oracle:
    /// specification.
    ///
    /// Verifies: ZF-12
    #[test]
    fn a_cleanup_descriptor_is_had_only_where_zfs_opens_and_never_copied() {
        assert_eq!(Cleanup::open().is_ok(), zfs_opens());
        <Cleanup as OneIfNotClone<_>>::named();
    }

    /// Requirement: §3, the features' table is never read while an init
    /// writes it. Technique: the lock held while an init is asked on
    /// another thread, which waits for it. Oracle: specification (every
    /// `libzfs_init` holds [`FEATURES`]).
    ///
    /// Verifies: ZF-10
    #[test]
    fn an_init_waits_for_the_features_table_s_lock() {
        let held = FEATURES.lock().expect("the lock");
        let opening = std::thread::spawn(|| Library::init().is_some());
        #[expect(
            clippy::disallowed_methods,
            reason = "a case whose subject is the time, where the kernel says nothing: an init \
                      that waits for the lock is a futex wait no file and no event names, so \
                      the init is given 200 ms in which it would have ended unheld"
        )]
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !opening.is_finished(),
            "an init ran while the lock was held"
        );
        drop(held);
        assert_eq!(opening.join().expect("the init"), zfs_opens());
    }
}
