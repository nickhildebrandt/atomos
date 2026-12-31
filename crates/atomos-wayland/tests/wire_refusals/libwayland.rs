// SPDX-License-Identifier: Apache-2.0

//! libwayland-server, the reference the differential test holds
//! atomos-wayland-server to: Debian's library (`libwayland-server0`,
//! 1.23.1, `ci/tools.tsv`) loaded into the test's process and driven by its
//! own C interface -- a display, the shared memory libwayland serves
//! itself, a `wl_compositor` whose regions and surfaces this module serves,
//! and xdg-shell's `xdg_wm_base`, whose surfaces and toplevels it serves
//! and whose interfaces it describes itself, libwayland holding none of
//! xdg-shell's -- so that each case is answered by libwayland's own code,
//! not by a reading of it (the coordinator's grant of 2026-12-27, under the
//! owner's D-20261227-1526-33; roadmap M22.5).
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
//!   calls it with: `wl_compositor`'s two, `wl_region`'s three,
//!   `wl_surface`'s eleven, and xdg-shell's `xdg_wm_base`'s four,
//!   `xdg_surface`'s five and `xdg_toplevel`'s fourteen. A description of
//!   xdg-shell's interfaces, which libwayland does not hold, is the
//!   protocol's at version 1 as wayland-scanner writes it from
//!   `xdg-shell.xml`: each message's name, signature and the interface of
//!   each argument that names an object, an interface of another protocol
//!   named by a description of its name alone, which is what libwayland
//!   compares (`wl_interface_equal`). Every table and description is
//!   static and never written: libwayland only reads them.
//! - **LW-5** libwayland-server is called from one thread: [`Reference`]
//!   holds raw pointers and so is neither `Send` nor `Sync`, and the calls
//!   a callback borrows are its thread's own.

// The exception's one lift, and the reason §3 names this file.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3's test-only exception, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, the coordinator's grant of 2026-12-27: the calls into libwayland-server, and nothing beyond them.

use std::cell::{Cell, RefCell};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::fd::IntoRawFd as _;
use std::os::unix::net::UnixStream;
use std::ptr::{self, NonNull};

/// The library's name, as Debian's `libwayland-server0` installs it.
const LIBRARY: &CStr = c"libwayland-server.so.0";

/// `dlopen(3)`'s `RTLD_NOW`: every symbol bound as the library is opened.
const RTLD_NOW: c_int = 2;

/// The version of `wl_compositor` the reference offers: the newest of
/// libwayland 1.23's protocol, as Weston offers it.
pub(crate) const COMPOSITOR_VERSION: c_int = 6;

/// The version of `xdg_wm_base` the reference offers: the one its
/// descriptions are of.
const WM_BASE_VERSION: c_int = 1;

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

/// `struct wl_message`, as `wayland-util.h` declares it: a message's name,
/// its signature, and the interface of each of its arguments, null for an
/// argument that names no object.
#[repr(C)]
pub(crate) struct WlMessage {
    name: *const c_char,
    signature: *const c_char,
    types: *const *const Described,
}

/// `struct wl_interface`, as `wayland-util.h` declares it: an interface
/// this module describes itself (LW-4).
#[repr(C)]
pub(crate) struct Described {
    name: *const c_char,
    version: c_int,
    method_count: c_int,
    methods: *const WlMessage,
    event_count: c_int,
    events: *const WlMessage,
}

/// A description libwayland reads and nothing writes (LW-4).
#[repr(transparent)]
struct Static<T>(T);

// SAFETY: LW-4: a description is static and never written -- libwayland
// only reads it -- and points at string literals and at other descriptions
// alone, so that any thread may read it.
unsafe impl<T> Sync for Static<T> {}

/// A message named `name` of `signature`, its arguments' interfaces
/// `types`.
const fn message_of(
    name: &'static CStr,
    signature: &'static CStr,
    types: &[*const Described],
) -> WlMessage {
    WlMessage {
        name: name.as_ptr(),
        signature: signature.as_ptr(),
        types: types.as_ptr(),
    }
}

/// An interface of another protocol, described by its name alone: what an
/// argument's type is compared by (LW-4).
const fn by_name(name: &'static CStr) -> Described {
    Described {
        name: name.as_ptr(),
        version: 1,
        method_count: 0,
        methods: ptr::null(),
        event_count: 0,
        events: ptr::null(),
    }
}

/// How many `messages` there are, as a `c_int`: counted, never cast.
const fn count(messages: &[WlMessage]) -> c_int {
    let mut counted: c_int = 0;
    let mut at = 0;
    while at < messages.len() {
        counted += 1;
        at += 1;
    }
    counted
}

/// An interface of xdg-shell at version 1: its `requests` and `events`.
const fn interface(name: &'static CStr, requests: &[WlMessage], events: &[WlMessage]) -> Described {
    Described {
        name: name.as_ptr(),
        version: WM_BASE_VERSION,
        method_count: count(requests),
        methods: requests.as_ptr(),
        event_count: count(events),
        events: events.as_ptr(),
    }
}

static WL_SURFACE: Static<Described> = Static(by_name(c"wl_surface"));
static WL_SEAT: Static<Described> = Static(by_name(c"wl_seat"));
static WL_OUTPUT: Static<Described> = Static(by_name(c"wl_output"));
static XDG_POSITIONER: Static<Described> = Static(by_name(c"xdg_positioner"));
static XDG_POPUP: Static<Described> = Static(by_name(c"xdg_popup"));

/// The interfaces of a message whose arguments name no object.
static NONE: Static<[*const Described; 4]> = Static([ptr::null(); 4]);
static CREATE_POSITIONER: Static<[*const Described; 1]> =
    Static([ptr::from_ref(&XDG_POSITIONER.0)]);
static GET_XDG_SURFACE: Static<[*const Described; 2]> =
    Static([ptr::from_ref(&XDG_SURFACE.0), ptr::from_ref(&WL_SURFACE.0)]);
static GET_TOPLEVEL: Static<[*const Described; 1]> = Static([ptr::from_ref(&XDG_TOPLEVEL.0)]);
static GET_POPUP: Static<[*const Described; 3]> = Static([
    ptr::from_ref(&XDG_POPUP.0),
    ptr::from_ref(&XDG_SURFACE.0),
    ptr::from_ref(&XDG_POSITIONER.0),
]);
static SET_PARENT: Static<[*const Described; 1]> = Static([ptr::from_ref(&XDG_TOPLEVEL.0)]);
static SEAT_FIRST: Static<[*const Described; 4]> = Static([
    ptr::from_ref(&WL_SEAT.0),
    ptr::null(),
    ptr::null(),
    ptr::null(),
]);
static SET_FULLSCREEN: Static<[*const Described; 1]> = Static([ptr::from_ref(&WL_OUTPUT.0)]);

static WM_BASE_REQUESTS: Static<[WlMessage; 4]> = Static([
    message_of(c"destroy", c"", &NONE.0),
    message_of(c"create_positioner", c"n", &CREATE_POSITIONER.0),
    message_of(c"get_xdg_surface", c"no", &GET_XDG_SURFACE.0),
    message_of(c"pong", c"u", &NONE.0),
]);
static WM_BASE_EVENTS: Static<[WlMessage; 1]> = Static([message_of(c"ping", c"u", &NONE.0)]);
static XDG_WM_BASE: Static<Described> = Static(interface(
    c"xdg_wm_base",
    &WM_BASE_REQUESTS.0,
    &WM_BASE_EVENTS.0,
));

static XDG_SURFACE_REQUESTS: Static<[WlMessage; 5]> = Static([
    message_of(c"destroy", c"", &NONE.0),
    message_of(c"get_toplevel", c"n", &GET_TOPLEVEL.0),
    message_of(c"get_popup", c"n?oo", &GET_POPUP.0),
    message_of(c"set_window_geometry", c"iiii", &NONE.0),
    message_of(c"ack_configure", c"u", &NONE.0),
]);
static XDG_SURFACE_EVENTS: Static<[WlMessage; 1]> =
    Static([message_of(c"configure", c"u", &NONE.0)]);
static XDG_SURFACE: Static<Described> = Static(interface(
    c"xdg_surface",
    &XDG_SURFACE_REQUESTS.0,
    &XDG_SURFACE_EVENTS.0,
));

static TOPLEVEL_REQUESTS: Static<[WlMessage; 14]> = Static([
    message_of(c"destroy", c"", &NONE.0),
    message_of(c"set_parent", c"?o", &SET_PARENT.0),
    message_of(c"set_title", c"s", &NONE.0),
    message_of(c"set_app_id", c"s", &NONE.0),
    message_of(c"show_window_menu", c"ouii", &SEAT_FIRST.0),
    message_of(c"move", c"ou", &SEAT_FIRST.0),
    message_of(c"resize", c"ouu", &SEAT_FIRST.0),
    message_of(c"set_max_size", c"ii", &NONE.0),
    message_of(c"set_min_size", c"ii", &NONE.0),
    message_of(c"set_maximized", c"", &NONE.0),
    message_of(c"unset_maximized", c"", &NONE.0),
    message_of(c"set_fullscreen", c"?o", &SET_FULLSCREEN.0),
    message_of(c"unset_fullscreen", c"", &NONE.0),
    message_of(c"set_minimized", c"", &NONE.0),
]);
static TOPLEVEL_EVENTS: Static<[WlMessage; 2]> = Static([
    message_of(c"configure", c"iia", &NONE.0),
    message_of(c"close", c"", &NONE.0),
]);
static XDG_TOPLEVEL: Static<Described> = Static(interface(
    c"xdg_toplevel",
    &TOPLEVEL_REQUESTS.0,
    &TOPLEVEL_EVENTS.0,
));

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
    surface_interface: *const WlInterface,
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
            surface_interface: library.address(c"wl_surface_interface").as_ptr().cast(),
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

thread_local! {
    /// The app id `xdg_toplevel.set_app_id` was served with last, as
    /// libwayland handed it to its handler (LW-5).
    static APP_ID: RefCell<Option<CString>> = const { RefCell::new(None) };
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

/// `wl_surface`'s implementation (LW-4): its requests in the protocol's
/// order, of libwayland 1.23's version 6.
#[repr(C)]
struct SurfaceRequests {
    destroy: extern "C" fn(*mut WlClient, *mut WlResource),
    attach: extern "C" fn(*mut WlClient, *mut WlResource, *mut WlResource, i32, i32),
    damage: extern "C" fn(*mut WlClient, *mut WlResource, i32, i32, i32, i32),
    frame: extern "C" fn(*mut WlClient, *mut WlResource, u32),
    set_opaque_region: extern "C" fn(*mut WlClient, *mut WlResource, *mut WlResource),
    set_input_region: extern "C" fn(*mut WlClient, *mut WlResource, *mut WlResource),
    commit: extern "C" fn(*mut WlClient, *mut WlResource),
    set_buffer_transform: extern "C" fn(*mut WlClient, *mut WlResource, i32),
    set_buffer_scale: extern "C" fn(*mut WlClient, *mut WlResource, i32),
    damage_buffer: extern "C" fn(*mut WlClient, *mut WlResource, i32, i32, i32, i32),
    offset: extern "C" fn(*mut WlClient, *mut WlResource, i32, i32),
}

/// `xdg_wm_base`'s implementation (LW-4): its requests in the protocol's
/// order.
#[repr(C)]
struct WmBaseRequests {
    destroy: extern "C" fn(*mut WlClient, *mut WlResource),
    create_positioner: extern "C" fn(*mut WlClient, *mut WlResource, u32),
    get_xdg_surface: extern "C" fn(*mut WlClient, *mut WlResource, u32, *mut WlResource),
    pong: extern "C" fn(*mut WlClient, *mut WlResource, u32),
}

/// `xdg_surface`'s implementation (LW-4): its requests in the protocol's
/// order.
#[repr(C)]
struct XdgSurfaceRequests {
    destroy: extern "C" fn(*mut WlClient, *mut WlResource),
    get_toplevel: extern "C" fn(*mut WlClient, *mut WlResource, u32),
    get_popup: extern "C" fn(*mut WlClient, *mut WlResource, u32, *mut WlResource, *mut WlResource),
    set_window_geometry: extern "C" fn(*mut WlClient, *mut WlResource, i32, i32, i32, i32),
    ack_configure: extern "C" fn(*mut WlClient, *mut WlResource, u32),
}

/// `xdg_toplevel`'s implementation (LW-4): its requests in the protocol's
/// order.
#[repr(C)]
struct ToplevelRequests {
    destroy: extern "C" fn(*mut WlClient, *mut WlResource),
    set_parent: extern "C" fn(*mut WlClient, *mut WlResource, *mut WlResource),
    set_title: extern "C" fn(*mut WlClient, *mut WlResource, *const c_char),
    set_app_id: extern "C" fn(*mut WlClient, *mut WlResource, *const c_char),
    show_window_menu: extern "C" fn(*mut WlClient, *mut WlResource, *mut WlResource, u32, i32, i32),
    move_: extern "C" fn(*mut WlClient, *mut WlResource, *mut WlResource, u32),
    resize: extern "C" fn(*mut WlClient, *mut WlResource, *mut WlResource, u32, u32),
    set_max_size: extern "C" fn(*mut WlClient, *mut WlResource, i32, i32),
    set_min_size: extern "C" fn(*mut WlClient, *mut WlResource, i32, i32),
    set_maximized: extern "C" fn(*mut WlClient, *mut WlResource),
    unset_maximized: extern "C" fn(*mut WlClient, *mut WlResource),
    set_fullscreen: extern "C" fn(*mut WlClient, *mut WlResource, *mut WlResource),
    unset_fullscreen: extern "C" fn(*mut WlClient, *mut WlResource),
    set_minimized: extern "C" fn(*mut WlClient, *mut WlResource),
}

static COMPOSITOR: CompositorRequests = CompositorRequests {
    create_surface,
    create_region,
};

static REGION: RegionRequests = RegionRequests {
    destroy: destroyed,
    add: ignored_area,
    subtract: ignored_area,
};

static SURFACE: SurfaceRequests = SurfaceRequests {
    destroy: destroyed,
    attach: buffer_attached,
    damage: ignored_area,
    frame: unserved,
    set_opaque_region: ignored_object,
    set_input_region: ignored_object,
    commit: ignored,
    set_buffer_transform: ignored_number,
    set_buffer_scale: ignored_number,
    damage_buffer: ignored_area,
    offset: ignored_pair,
};

static WM_BASE: WmBaseRequests = WmBaseRequests {
    destroy: destroyed,
    create_positioner: unserved,
    get_xdg_surface,
    pong: ignored_word,
};

static XDG_SURFACE_SERVED: XdgSurfaceRequests = XdgSurfaceRequests {
    destroy: destroyed,
    get_toplevel,
    get_popup,
    set_window_geometry: ignored_area,
    ack_configure: ignored_word,
};

static TOPLEVEL: ToplevelRequests = ToplevelRequests {
    destroy: destroyed,
    set_parent: ignored_object,
    set_title: ignored_text,
    set_app_id: app_id_set,
    show_window_menu,
    move_: moved,
    resize: resized,
    set_max_size: ignored_pair,
    set_min_size: ignored_pair,
    set_maximized: ignored,
    unset_maximized: ignored,
    set_fullscreen: ignored_object,
    unset_fullscreen: ignored,
    set_minimized: ignored,
};

/// A resource of `interface` at `version` made for `client` as `id`,
/// served by `table`; a client it cannot be made for is told the server is
/// out of memory, as libwayland tells one. Called within a callback, with
/// that callback's client.
fn made(
    calls: &Calls,
    client: *mut WlClient,
    (interface, version): (*const WlInterface, c_int),
    id: u32,
    table: *const c_void,
) {
    // SAFETY: LW-1, LW-3: the client of the callback under way; the
    // interface is the library's own or one of this module's static
    // descriptions (LW-4).
    let resource = unsafe { (calls.resource_create)(client, interface, version, id) };
    if resource.is_null() {
        // SAFETY: LW-1, LW-3: the client of the callback under way.
        unsafe { (calls.client_post_no_memory)(client) };
        return;
    }
    // SAFETY: LW-1, LW-3, LW-4: the resource was just made, and the table
    // is its interface's, static.
    unsafe { (calls.resource_set_implementation)(resource, table, ptr::null_mut(), None) };
}

/// The version of `resource`, an object of the callback under way: what
/// the objects it makes are of.
fn version_of(calls: &Calls, resource: *mut WlResource) -> c_int {
    // SAFETY: LW-1, LW-3: the resource of the callback under way.
    unsafe { (calls.resource_get_version)(resource) }
}

/// A client's `wl_compositor` bound: served by [`COMPOSITOR`].
extern "C" fn compositor_bound(client: *mut WlClient, _data: *mut c_void, version: u32, id: u32) {
    with_calls(|calls| {
        // At most the global's version, which is a `c_int`.
        let version = c_int::try_from(version).unwrap_or(COMPOSITOR_VERSION);
        let interface = (calls.compositor_interface, version);
        made(
            calls,
            client,
            interface,
            id,
            ptr::from_ref(&COMPOSITOR).cast(),
        );
    });
}

/// A client's `xdg_wm_base` bound: served by [`WM_BASE`].
extern "C" fn wm_base_bound(client: *mut WlClient, _data: *mut c_void, version: u32, id: u32) {
    with_calls(|calls| {
        // At most the global's version, which is a `c_int`.
        let version = c_int::try_from(version).unwrap_or(WM_BASE_VERSION);
        let interface = (ptr::from_ref(&XDG_WM_BASE.0).cast(), version);
        made(calls, client, interface, id, ptr::from_ref(&WM_BASE).cast());
    });
}

/// `wl_compositor.create_surface`: a surface of the compositor's version,
/// served by [`SURFACE`].
extern "C" fn create_surface(client: *mut WlClient, compositor: *mut WlResource, id: u32) {
    with_calls(|calls| {
        let interface = (calls.surface_interface, version_of(calls, compositor));
        made(calls, client, interface, id, ptr::from_ref(&SURFACE).cast());
    });
}

/// `wl_compositor.create_region`: a region of the compositor's version,
/// served by [`REGION`].
extern "C" fn create_region(client: *mut WlClient, compositor: *mut WlResource, id: u32) {
    with_calls(|calls| {
        let interface = (calls.region_interface, version_of(calls, compositor));
        made(calls, client, interface, id, ptr::from_ref(&REGION).cast());
    });
}

/// `xdg_wm_base.get_xdg_surface`: an `xdg_surface` of the base's version,
/// served by [`XDG_SURFACE_SERVED`]; the surface it is of is not kept.
extern "C" fn get_xdg_surface(
    client: *mut WlClient,
    wm_base: *mut WlResource,
    id: u32,
    _surface: *mut WlResource,
) {
    with_calls(|calls| {
        let interface = (
            ptr::from_ref(&XDG_SURFACE.0).cast(),
            version_of(calls, wm_base),
        );
        made(
            calls,
            client,
            interface,
            id,
            ptr::from_ref(&XDG_SURFACE_SERVED).cast(),
        );
    });
}

/// `xdg_surface.get_toplevel`: an `xdg_toplevel` of the surface's version,
/// served by [`TOPLEVEL`].
extern "C" fn get_toplevel(client: *mut WlClient, xdg_surface: *mut WlResource, id: u32) {
    with_calls(|calls| {
        let interface = (
            ptr::from_ref(&XDG_TOPLEVEL.0).cast(),
            version_of(calls, xdg_surface),
        );
        made(
            calls,
            client,
            interface,
            id,
            ptr::from_ref(&TOPLEVEL).cast(),
        );
    });
}

/// A request that makes an object no case asks for -- `wl_surface.frame`,
/// `xdg_wm_base.create_positioner` -- not served: its client is told the
/// server is out of memory, as libwayland tells one it cannot serve.
extern "C" fn unserved(client: *mut WlClient, _resource: *mut WlResource, _id: u32) {
    with_calls(|calls| {
        // SAFETY: LW-1, LW-3: the client of this call.
        unsafe { (calls.client_post_no_memory)(client) };
    });
}

/// `xdg_surface.get_popup`, not served, as [`unserved`].
extern "C" fn get_popup(
    client: *mut WlClient,
    xdg_surface: *mut WlResource,
    id: u32,
    _parent: *mut WlResource,
    _positioner: *mut WlResource,
) {
    unserved(client, xdg_surface, id);
}

/// A destructor request: `destroy` of each interface served.
extern "C" fn destroyed(_client: *mut WlClient, resource: *mut WlResource) {
    with_calls(|calls| {
        // SAFETY: LW-1, LW-3: the resource of this call, destroyed once: the
        // request is its destructor, and nothing holds it after.
        unsafe { (calls.resource_destroy)(resource) };
    });
}

/// `xdg_toplevel.set_app_id`: the app id kept as libwayland handed it, for
/// the test to read ([`Reference::served_app_id`]).
extern "C" fn app_id_set(
    _client: *mut WlClient,
    _toplevel: *mut WlResource,
    app_id: *const c_char,
) {
    // SAFETY: LW-3: libwayland hands a string it read and checked
    // NUL-ended, valid for this call, which copies it at once.
    let app_id = unsafe { CStr::from_ptr(app_id) }.to_owned();
    APP_ID.set(Some(app_id));
}

/// A request whose effect no case asks about, so that nothing of it is
/// kept: `wl_surface.commit`, and the toplevel's states.
extern "C" fn ignored(_client: *mut WlClient, _resource: *mut WlResource) {}

/// A request of an area no case asks about: `wl_region.add` and
/// `subtract`, `wl_surface.damage` and `damage_buffer`,
/// `xdg_surface.set_window_geometry`.
extern "C" fn ignored_area(
    _client: *mut WlClient,
    _resource: *mut WlResource,
    _x: i32,
    _y: i32,
    _width: i32,
    _height: i32,
) {
}

/// A request of two numbers no case asks about: `wl_surface.offset`, the
/// toplevel's least and largest size.
extern "C" fn ignored_pair(_client: *mut WlClient, _resource: *mut WlResource, _x: i32, _y: i32) {}

/// A request of a number no case asks about: the surface's transform and
/// scale.
extern "C" fn ignored_number(_client: *mut WlClient, _resource: *mut WlResource, _number: i32) {}

/// A request of a word no case asks about: `xdg_wm_base.pong`,
/// `xdg_surface.ack_configure`.
extern "C" fn ignored_word(_client: *mut WlClient, _resource: *mut WlResource, _word: u32) {}

/// A request naming an object no case asks about: the surface's opaque and
/// input regions, the toplevel's parent and the output it is full screen
/// on.
extern "C" fn ignored_object(
    _client: *mut WlClient,
    _resource: *mut WlResource,
    _object: *mut WlResource,
) {
}

/// `xdg_toplevel.set_title`, a title no case asks about.
extern "C" fn ignored_text(
    _client: *mut WlClient,
    _toplevel: *mut WlResource,
    _title: *const c_char,
) {
}

/// `wl_surface.attach`, a buffer no case asks about.
extern "C" fn buffer_attached(
    _client: *mut WlClient,
    _surface: *mut WlResource,
    _buffer: *mut WlResource,
    _x: i32,
    _y: i32,
) {
}

/// `xdg_toplevel.show_window_menu`, never shown.
extern "C" fn show_window_menu(
    _client: *mut WlClient,
    _toplevel: *mut WlResource,
    _seat: *mut WlResource,
    _serial: u32,
    _x: i32,
    _y: i32,
) {
}

/// `xdg_toplevel.move`, never moved.
extern "C" fn moved(
    _client: *mut WlClient,
    _toplevel: *mut WlResource,
    _seat: *mut WlResource,
    _serial: u32,
) {
}

/// `xdg_toplevel.resize`, never resized.
extern "C" fn resized(
    _client: *mut WlClient,
    _toplevel: *mut WlResource,
    _seat: *mut WlResource,
    _serial: u32,
    _edges: u32,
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
        // SAFETY: LW-1, LW-3, LW-4: the display just made; the description
        // is this module's own, static; the callback's type is
        // `wl_global_bind_func_t`.
        let global = unsafe {
            (reference.calls.global_create)(
                reference.display.as_ptr(),
                ptr::from_ref(&XDG_WM_BASE.0).cast(),
                WM_BASE_VERSION,
                ptr::null_mut(),
                wm_base_bound,
            )
        };
        assert!(!global.is_null(), "libwayland offers xdg-shell");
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

    /// The app id `xdg_toplevel.set_app_id` was last served with on this
    /// thread since this was asked, as libwayland handed it to its handler
    /// (LW-5).
    pub(crate) fn served_app_id() -> Option<CString> {
        APP_ID.take()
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
