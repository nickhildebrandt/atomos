// SPDX-License-Identifier: Apache-2.0

//! libwayland-server, the reference the differential test holds
//! atomos-wayland-server to: Debian's library (`libwayland-server0`,
//! 1.23.1, `ci/tools.tsv`) loaded into the test's process and driven by its
//! own C interface -- a display, the shared memory libwayland serves
//! itself, and a `wl_compositor` whose regions this module serves -- so
//! that each case is answered by libwayland's own code, not by a reading
//! of it (the coordinator's grant of 2026-12-27, under the owner's
//! D-20261227-1526-33; roadmap M22.5).
//!
//! The one test-only exception to CONTRIBUTING §3: a module of the test
//! tree, no dependency of a shipped crate, the library opened with
//! `dlopen(3)` so that nothing is linked. [`Library`] owns the handle and
//! [`Reference`] the display: every call goes through them, on the thread
//! that made them. Each `unsafe` block names the preconditions it rests
//! on:
//!
//! - **LW-1** Each symbol is called through the type libwayland-server
//!   1.23's headers declare it with (`wayland-server-core.h`,
//!   `wayland-server.h`), resolved by a NUL-ended name and found: a null
//!   symbol is refused before it is cast.
//! - **LW-2** The library stays loaded while anything resolved from it or
//!   made by it is used: [`Library`] closes the handle on its drop, which
//!   comes after [`Reference`] has ended the display's clients and
//!   destroyed the display with everything of it.
//! - **LW-3** Every pointer handed to libwayland is one it made and has not
//!   freed: the display while its [`Reference`] lives, a client or a
//!   resource within the call libwayland handed it to; and a callback runs
//!   only within [`Reference::turn`], which lends it the resolved calls.
//! - **LW-4** An implementation table holds a function for every request
//!   of its interface, in the protocol's order and of the type libwayland
//!   calls it with: `wl_compositor`'s two, `wl_region`'s three.
//! - **LW-5** libwayland-server is called from one thread: [`Reference`]
//!   holds raw pointers and so is neither `Send` nor `Sync`, and the calls
//!   a callback borrows are its thread's own.

// The exception's one lift, and the reason §3 names this file.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3's test-only exception, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, the coordinator's grant of 2026-12-27: the calls into libwayland-server, and nothing beyond them.

use std::cell::Cell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::os::fd::IntoRawFd as _;
use std::os::unix::net::UnixStream;
use std::ptr::{self, NonNull};

/// The library's name, as Debian's `libwayland-server0` installs it.
const LIBRARY: &CStr = c"libwayland-server.so.0";

/// `dlopen(3)`'s `RTLD_NOW`: every symbol bound as the library is opened.
const RTLD_NOW: c_int = 2;

/// The version of `wl_compositor` the reference offers: the newest of
/// libwayland 1.23's protocol, as Weston offers it.
const COMPOSITOR_VERSION: c_int = 6;

// The C library's loader, in glibc's libc.so.6, which every Rust program
// links (glibc 2.34 moved it out of libdl).
// SAFETY: LW-1: each declaration is the type glibc's `dlfcn.h` declares the
// function with; each call below names what it rests on.
unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *mut c_char;
}

/// `struct wl_display`, never read.
#[repr(C)]
pub(crate) struct WlDisplay {
    _opaque: [u8; 0],
}

/// `struct wl_event_loop`, never read.
#[repr(C)]
pub(crate) struct WlEventLoop {
    _opaque: [u8; 0],
}

/// `struct wl_client`, never read.
#[repr(C)]
pub(crate) struct WlClient {
    _opaque: [u8; 0],
}

/// `struct wl_resource`, never read.
#[repr(C)]
pub(crate) struct WlResource {
    _opaque: [u8; 0],
}

/// `struct wl_global`, never read.
#[repr(C)]
pub(crate) struct WlGlobal {
    _opaque: [u8; 0],
}

/// `struct wl_interface`, never read: only handed back to libwayland.
#[repr(C)]
pub(crate) struct WlInterface {
    _opaque: [u8; 0],
}

/// `wl_global_bind_func_t`.
type Bind = extern "C" fn(*mut WlClient, *mut c_void, u32, u32);

/// `wl_resource_destroy_func_t`.
type Destroy = extern "C" fn(*mut WlResource);

/// What the loader said of its last failure.
fn loader_said() -> String {
    // SAFETY: LW-1: `dlerror` takes nothing and returns null or a string
    // of the loader's, NUL-ended, valid until the next call of it on this
    // thread (LW-5), which is read at once.
    let said = unsafe { dlerror() };
    if said.is_null() {
        return "no reason given".to_owned();
    }
    // SAFETY: LW-1: a non-null `dlerror` result is a NUL-ended string,
    // read before the loader is called again.
    unsafe { CStr::from_ptr(said) }
        .to_string_lossy()
        .into_owned()
}

/// libwayland-server, loaded: the handle, closed on drop (LW-2).
pub(crate) struct Library {
    handle: NonNull<c_void>,
}

impl Library {
    /// The library loaded, or the test failed naming why.
    fn opened() -> Self {
        // SAFETY: LW-1: the name is a NUL-ended literal, and the flags one
        // of dlopen's own.
        let handle = unsafe { dlopen(LIBRARY.as_ptr(), RTLD_NOW) };
        let Some(handle) = NonNull::new(handle) else {
            panic!(
                "libwayland-server could not be loaded: {}; the tests need Debian's \
                 libwayland-server0 (ci/tools.tsv, `cargo xtask setup`)",
                loader_said()
            );
        };
        Self { handle }
    }

    /// The address of `name` in the library, or the test failed naming it.
    fn address(&self, name: &CStr) -> NonNull<c_void> {
        // SAFETY: LW-1, LW-2: the handle is open while `self` lives, and the
        // name is NUL-ended.
        let address = unsafe { dlsym(self.handle.as_ptr(), name.as_ptr()) };
        NonNull::new(address).unwrap_or_else(|| {
            panic!(
                "libwayland-server has no {}: {}",
                name.to_string_lossy(),
                loader_said()
            )
        })
    }

    /// The function `name`, as the type `F` its header declares.
    ///
    /// # Safety
    ///
    /// `F` is a function pointer of the type libwayland-server 1.23
    /// declares `name` with (LW-1).
    // SAFETY: LW-1: unsafe to call, as the type its caller names is
    // trusted; each call names that type for its symbol.
    unsafe fn function<F: Copy>(&self, name: &CStr) -> F {
        assert_eq!(
            size_of::<F>(),
            size_of::<*mut c_void>(),
            "a function pointer"
        );
        let address = self.address(name).as_ptr();
        // SAFETY: LW-1: the caller names the symbol's declared type, of a
        // pointer's size (asserted), and the address is the symbol's,
        // found and not null.
        unsafe { std::mem::transmute_copy::<*mut c_void, F>(&address) }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: LW-2: the handle was opened by `opened` and is closed
        // once, after the display of the reference that held it is gone.
        let closed = unsafe { dlclose(self.handle.as_ptr()) };
        debug_assert_eq!(closed, 0, "{}", loader_said());
    }
}

/// `wl_global_create`'s type.
// SAFETY: LW-1: as `wayland-server-core.h` declares `wl_global_create`.
type GlobalCreate = unsafe extern "C" fn(
    *mut WlDisplay,
    *const WlInterface,
    c_int,
    *mut c_void,
    Bind,
) -> *mut WlGlobal;

/// `wl_resource_create`'s type. Not formatted: the formatter would drop
/// the `SAFETY:` line the `unsafe` it wraps onto a line of its own needs.
#[rustfmt::skip]
type ResourceCreate =
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_resource_create`.
    unsafe extern "C" fn(*mut WlClient, *const WlInterface, c_int, u32) -> *mut WlResource;

/// `wl_resource_set_implementation`'s type. Not formatted, as
/// [`ResourceCreate`] is not.
#[rustfmt::skip]
type SetImplementation =
    // SAFETY: LW-1: as `wayland-server-core.h` declares
    // `wl_resource_set_implementation`.
    unsafe extern "C" fn(*mut WlResource, *const c_void, *mut c_void, Option<Destroy>);

/// The functions of libwayland-server the reference calls, and the two
/// interfaces it hands it, each of the type its header declares (LW-1):
/// each `unsafe` here is a type; a call through it is a block that names
/// its preconditions.
struct Calls {
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_display_create`.
    display_create: unsafe extern "C" fn() -> *mut WlDisplay,
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_display_destroy`.
    display_destroy: unsafe extern "C" fn(*mut WlDisplay),
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_display_destroy_clients`.
    display_destroy_clients: unsafe extern "C" fn(*mut WlDisplay),
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_display_get_event_loop`.
    display_get_event_loop: unsafe extern "C" fn(*mut WlDisplay) -> *mut WlEventLoop,
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_display_flush_clients`.
    display_flush_clients: unsafe extern "C" fn(*mut WlDisplay),
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_display_init_shm`.
    display_init_shm: unsafe extern "C" fn(*mut WlDisplay) -> c_int,
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_event_loop_dispatch`.
    event_loop_dispatch: unsafe extern "C" fn(*mut WlEventLoop, c_int) -> c_int,
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_client_create`.
    client_create: unsafe extern "C" fn(*mut WlDisplay, c_int) -> *mut WlClient,
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_client_post_no_memory`.
    client_post_no_memory: unsafe extern "C" fn(*mut WlClient),
    global_create: GlobalCreate,
    resource_create: ResourceCreate,
    resource_set_implementation: SetImplementation,
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_resource_get_version`.
    resource_get_version: unsafe extern "C" fn(*mut WlResource) -> c_int,
    // SAFETY: LW-1: as `wayland-server-core.h` declares `wl_resource_destroy`.
    resource_destroy: unsafe extern "C" fn(*mut WlResource),
    compositor_interface: *const WlInterface,
    region_interface: *const WlInterface,
}

impl Calls {
    /// Each function and interface resolved from `library`.
    fn resolved(library: &Library) -> Self {
        // Each function's type is the one its header declares it with, a
        // struct pointer as a pointer to its opaque type here.
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_display_create` with.
        let display_create = unsafe { library.function(c"wl_display_create") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_display_destroy` with.
        let display_destroy = unsafe { library.function(c"wl_display_destroy") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_display_destroy_clients` with.
        let display_destroy_clients = unsafe { library.function(c"wl_display_destroy_clients") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_display_get_event_loop` with.
        let display_get_event_loop = unsafe { library.function(c"wl_display_get_event_loop") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_display_flush_clients` with.
        let display_flush_clients = unsafe { library.function(c"wl_display_flush_clients") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_display_init_shm` with.
        let display_init_shm = unsafe { library.function(c"wl_display_init_shm") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_event_loop_dispatch` with.
        let event_loop_dispatch = unsafe { library.function(c"wl_event_loop_dispatch") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_client_create` with.
        let client_create = unsafe { library.function(c"wl_client_create") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_client_post_no_memory` with.
        let client_post_no_memory = unsafe { library.function(c"wl_client_post_no_memory") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_global_create` with.
        let global_create = unsafe { library.function(c"wl_global_create") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_resource_create` with.
        let resource_create = unsafe { library.function(c"wl_resource_create") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_resource_set_implementation` with.
        let set_implementation = unsafe { library.function(c"wl_resource_set_implementation") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_resource_get_version` with.
        let resource_get_version = unsafe { library.function(c"wl_resource_get_version") };
        // SAFETY: LW-1: the type of the field is the one libwayland-server
        // 1.23's `wayland-server-core.h` declares `wl_resource_destroy` with.
        let resource_destroy = unsafe { library.function(c"wl_resource_destroy") };
        // The interfaces are data, `const struct wl_interface`, taken by
        // address alone.
        Self {
            display_create,
            display_destroy,
            display_destroy_clients,
            display_get_event_loop,
            display_flush_clients,
            display_init_shm,
            event_loop_dispatch,
            client_create,
            client_post_no_memory,
            global_create,
            resource_create,
            resource_set_implementation: set_implementation,
            resource_get_version,
            resource_destroy,
            compositor_interface: library.address(c"wl_compositor_interface").as_ptr().cast(),
            region_interface: library.address(c"wl_region_interface").as_ptr().cast(),
        }
    }
}

thread_local! {
    /// The calls a callback of the turn under way may make: set by
    /// [`Reference::turn`] for its length alone (LW-3, LW-5).
    static TURNING: Cell<*const Calls> = const { Cell::new(ptr::null()) };
}

/// The calls lent to the callbacks for one turn, taken back on its drop.
struct Lent;

impl Lent {
    fn to(calls: &Calls) -> Self {
        TURNING.set(ptr::from_ref(calls));
        Self
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        TURNING.set(ptr::null());
    }
}

/// `then` with the calls of the turn under way; a callback outside a turn
/// is a broken LW-3, and aborts the test (it cannot unwind into C).
fn with_calls(then: impl FnOnce(&Calls)) {
    let calls = TURNING.get();
    assert!(!calls.is_null(), "a callback of libwayland outside a turn");
    // SAFETY: LW-3, LW-5: the pointer is set by `Reference::turn` on this
    // thread to the calls the reference owns, for the turn's length, and
    // libwayland calls back only within that turn's dispatch.
    then(unsafe { &*calls });
}

/// `wl_compositor`'s implementation (LW-4): its requests in the
/// protocol's order.
#[repr(C)]
struct CompositorRequests {
    create_surface: extern "C" fn(*mut WlClient, *mut WlResource, u32),
    create_region: extern "C" fn(*mut WlClient, *mut WlResource, u32),
}

/// `wl_region`'s implementation (LW-4): its requests in the protocol's
/// order.
#[repr(C)]
struct RegionRequests {
    destroy: extern "C" fn(*mut WlClient, *mut WlResource),
    add: extern "C" fn(*mut WlClient, *mut WlResource, i32, i32, i32, i32),
    subtract: extern "C" fn(*mut WlClient, *mut WlResource, i32, i32, i32, i32),
}

static COMPOSITOR: CompositorRequests = CompositorRequests {
    create_surface,
    create_region,
};

static REGION: RegionRequests = RegionRequests {
    destroy: region_destroy,
    add: region_changed,
    subtract: region_changed,
};

/// A client's `wl_compositor` bound: served by [`COMPOSITOR`].
extern "C" fn compositor_bound(client: *mut WlClient, _data: *mut c_void, version: u32, id: u32) {
    with_calls(|calls| {
        // At most the global's version, which is a `c_int`.
        let version = c_int::try_from(version).unwrap_or(COMPOSITOR_VERSION);
        let interface = calls.compositor_interface;
        // SAFETY: LW-1, LW-3: the client is the one libwayland binds for,
        // within this call; the interface is the library's own.
        let resource = unsafe { (calls.resource_create)(client, interface, version, id) };
        if resource.is_null() {
            // SAFETY: LW-1, LW-3: the client of this call.
            unsafe { (calls.client_post_no_memory)(client) };
            return;
        }
        // SAFETY: LW-1, LW-3, LW-4: the resource was just made, and the
        // table is `wl_compositor`'s, static.
        unsafe {
            (calls.resource_set_implementation)(
                resource,
                ptr::from_ref(&COMPOSITOR).cast(),
                ptr::null_mut(),
                None,
            );
        }
    });
}

/// `wl_compositor.create_surface`: no case makes a surface, so none is
/// served; a client that asks is told the server is out of memory, as
/// libwayland tells one it cannot serve.
extern "C" fn create_surface(client: *mut WlClient, _compositor: *mut WlResource, _id: u32) {
    with_calls(|calls| {
        // SAFETY: LW-1, LW-3: the client of this call.
        unsafe { (calls.client_post_no_memory)(client) };
    });
}

/// `wl_compositor.create_region`: a region of the compositor's version,
/// served by [`REGION`].
extern "C" fn create_region(client: *mut WlClient, compositor: *mut WlResource, id: u32) {
    with_calls(|calls| {
        // SAFETY: LW-1, LW-3: the compositor of this call.
        let version = unsafe { (calls.resource_get_version)(compositor) };
        let interface = calls.region_interface;
        // SAFETY: LW-1, LW-3: the client of this call; the interface is the
        // library's own.
        let region = unsafe { (calls.resource_create)(client, interface, version, id) };
        if region.is_null() {
            // SAFETY: LW-1, LW-3: the client of this call.
            unsafe { (calls.client_post_no_memory)(client) };
            return;
        }
        // SAFETY: LW-1, LW-3, LW-4: the region was just made, and the table
        // is `wl_region`'s, static.
        unsafe {
            (calls.resource_set_implementation)(
                region,
                ptr::from_ref(&REGION).cast(),
                ptr::null_mut(),
                None,
            );
        }
    });
}

/// `wl_region.destroy`.
extern "C" fn region_destroy(_client: *mut WlClient, region: *mut WlResource) {
    with_calls(|calls| {
        // SAFETY: LW-1, LW-3: the region of this call, destroyed once: the
        // request is its destructor, and nothing holds it after.
        unsafe { (calls.resource_destroy)(region) };
    });
}

/// `wl_region.add` and `wl_region.subtract`: a region the cases never ask
/// about, so what it holds is not kept.
extern "C" fn region_changed(
    _client: *mut WlClient,
    _region: *mut WlResource,
    _x: i32,
    _y: i32,
    _width: i32,
    _height: i32,
) {
}

/// libwayland-server serving: a display with shared memory and a
/// compositor, and the library it came from, which outlives it (LW-2).
pub(crate) struct Reference {
    display: NonNull<WlDisplay>,
    calls: Box<Calls>,
    /// Dropped after the display is destroyed: fields drop after
    /// [`Reference`]'s own `drop`.
    _library: Library,
}

impl Reference {
    /// libwayland-server loaded and serving, with no client yet.
    pub(crate) fn new() -> Self {
        let library = Library::opened();
        let calls = Box::new(Calls::resolved(&library));
        // SAFETY: LW-1, LW-2: a function of the library just loaded, taking
        // nothing.
        let display = unsafe { (calls.display_create)() };
        let display = NonNull::new(display).expect("libwayland made a display");
        let reference = Self {
            display,
            calls,
            _library: library,
        };
        // SAFETY: LW-1, LW-3: the display just made.
        let shm = unsafe { (reference.calls.display_init_shm)(reference.display.as_ptr()) };
        assert_eq!(shm, 0, "libwayland serves shared memory");
        // SAFETY: LW-1, LW-3: the display just made; the interface is the
        // library's own; the callback's type is `wl_global_bind_func_t`.
        let global = unsafe {
            (reference.calls.global_create)(
                reference.display.as_ptr(),
                reference.calls.compositor_interface,
                COMPOSITOR_VERSION,
                ptr::null_mut(),
                compositor_bound,
            )
        };
        assert!(!global.is_null(), "libwayland offers the compositor");
        reference
    }

    /// A client's end of a new connection, its other end taken in by
    /// libwayland, which owns that descriptor from then on.
    pub(crate) fn connected(&mut self) -> UnixStream {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let theirs = theirs.into_raw_fd();
        // SAFETY: LW-1, LW-3: the display is this reference's; the
        // descriptor is open and handed over, `wl_client_create` closing it
        // with the client.
        let client = unsafe { (self.calls.client_create)(self.display.as_ptr(), theirs) };
        assert!(!client.is_null(), "libwayland took the client in");
        ours
    }

    /// One turn: what the clients sent read and served, without waiting,
    /// and what they were told sent.
    pub(crate) fn turn(&mut self) {
        let _lent = Lent::to(&self.calls);
        // SAFETY: LW-1, LW-3: the display is this reference's.
        let event_loop = unsafe { (self.calls.display_get_event_loop)(self.display.as_ptr()) };
        // SAFETY: LW-1, LW-3: the display's own loop; a timeout of 0 waits
        // for nothing; the callbacks it runs borrow the calls lent above.
        let dispatched = unsafe { (self.calls.event_loop_dispatch)(event_loop, 0) };
        assert!(dispatched >= 0, "libwayland's loop dispatched");
        // SAFETY: LW-1, LW-3: the display is this reference's.
        unsafe { (self.calls.display_flush_clients)(self.display.as_ptr()) };
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        // SAFETY: LW-2, LW-3: the display this reference made, its clients
        // ended first -- `wl_display_destroy` leaves them, their descriptors
        // open, to `wl_display_destroy_clients` -- while the library is
        // loaded.
        unsafe { (self.calls.display_destroy_clients)(self.display.as_ptr()) };
        // SAFETY: LW-2, LW-3: the same display, now with no client,
        // destroyed once with its globals, while the library is loaded.
        unsafe { (self.calls.display_destroy)(self.display.as_ptr()) };
    }
}
