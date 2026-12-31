// SPDX-License-Identifier: Apache-2.0

//! The raw module's tests: each precondition held by a test that says it,
//! against a plugin of the tests' own that answers wrongly (`plugin`) and
//! against SPA's own support plugin, which the build machines carry.

use std::cell::Cell;
use std::ffi::{c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::rc::Rc;

use atomos_pipewire::pod::{Text, Value};

use super::{
    Factory, Handle, Host, Library, MOST_FACTORIES, MOST_ITEMS, MOST_POD, MOST_STRING, Support,
    aligned, answer, factories, factory_names, ffi, heard, kept, named, names, params, pod,
    resumed, string, succeeded,
};
use crate::{Error, Event, Kind, Plugin, Sequence, Status, Unreadable};

/// A plugin of the tests' own: a device factory whose device answers as
/// the scenario its properties name -- `test.scenario` -- asks, wrongly
/// where the scenario says so.
mod plugin {
    use std::cell::Cell;
    use std::ffi::{c_char, c_int, c_void};
    use std::ptr::NonNull;

    use atomos_pipewire::pod::Value;

    use super::super::{Factory, dictionary, ffi};

    /// The factory's name.
    pub(super) const NAME: &std::ffi::CStr = c"test.wrong.device";

    thread_local! {
        /// Whether the last device cleared on this thread still had a hook
        /// linked when it was cleared.
        pub(super) static CLEARED_LINKED: Cell<Option<bool>> = const { Cell::new(None) };
        /// How many devices were cleared on this thread.
        pub(super) static CLEARED: Cell<usize> = const { Cell::new(0) };
        /// The support interfaces the last device was handed: its loop's.
        pub(super) static LOOP: Cell<*mut c_void> = const { Cell::new(std::ptr::null_mut()) };
        /// Whether the last POD `set_param` was handed was aligned to
        /// eight, and its first word.
        pub(super) static SET: Cell<Option<(bool, u64)>> = const { Cell::new(None) };
    }

    /// The device, as the handle's memory holds it.
    #[repr(C)]
    struct Fake {
        handle: ffi::spa_handle,
        device: ffi::spa_device,
        hooks: ffi::spa_list,
        scenario: u32,
    }

    /// A device that says what a plugin may say, much of it wrongly.
    pub(super) const PLAIN: u32 = 1;
    /// A factory whose `init` refuses, `-ENODEV`.
    pub(super) const REFUSE: u32 = 2;
    /// A handle that answers no interface.
    pub(super) const FACELESS: u32 = 3;
    /// A handle whose interface is a node's, not a device's.
    pub(super) const MISNAMED: u32 = 4;
    /// A device of no method table.
    pub(super) const TABLELESS: u32 = 5;
    /// A device whose table holds `add_listener` alone.
    pub(super) const SPARSE: u32 = 6;
    /// A device that says more than is read.
    pub(super) const HUGE: u32 = 7;
    /// A factory that asks for no memory.
    pub(super) const EMPTY: u32 = 8;
    /// A factory that asks for all the memory there is.
    pub(super) const VAST: u32 = 9;
    /// A device that refuses a listener, `-EIO`.
    pub(super) const DEAF: u32 = 10;
    /// A device that says nothing when heard.
    pub(super) const SILENT: u32 = 11;
    /// A handle of no `clear`.
    pub(super) const UNCLEARED: u32 = 12;

    /// The scenario a dictionary names.
    fn scenario(info: *const ffi::spa_dict) -> u32 {
        // SAFETY: SP-8 -- test-only: the dictionary the binding hands a
        // factory, alive for the call.
        unsafe { dictionary(info) }
            .ok()
            .and_then(|properties| properties.get("test.scenario").cloned())
            .and_then(|value| value.to_str().and_then(|text| text.parse().ok()))
            .unwrap_or(PLAIN)
    }

    /// The factory, of this program's own.
    pub(super) fn factory() -> Factory {
        let table = Box::leak(Box::new(ffi::spa_handle_factory {
            version: ffi::SPA_VERSION_HANDLE_FACTORY,
            name: NAME.as_ptr(),
            info: std::ptr::null(),
            get_size: Some(get_size),
            init: Some(init),
            enum_interface_info: None,
        }));
        Factory {
            factory: NonNull::from(table),
            library: None,
        }
    }

    extern "C" fn get_size(
        _: *const ffi::spa_handle_factory,
        params: *const ffi::spa_dict,
    ) -> usize {
        match scenario(params) {
            EMPTY => 0,
            VAST => usize::MAX,
            _ => size_of::<Fake>(),
        }
    }

    /// The methods every scenario but `SPARSE` offers.
    static METHODS: ffi::spa_device_methods = ffi::spa_device_methods {
        version: ffi::SPA_VERSION_DEVICE_METHODS,
        add_listener: Some(add_listener),
        sync: Some(sync),
        enum_params: Some(enum_params),
        set_param: Some(set_param),
    };

    /// `SPARSE`'s: no method but `add_listener`.
    static SPARSE_METHODS: ffi::spa_device_methods = ffi::spa_device_methods {
        version: ffi::SPA_VERSION_DEVICE_METHODS,
        add_listener: Some(add_listener),
        sync: None,
        enum_params: None,
        set_param: None,
    };

    extern "C" fn init(
        _: *const ffi::spa_handle_factory,
        handle: *mut ffi::spa_handle,
        info: *const ffi::spa_dict,
        support: *const ffi::spa_support,
        count: u32,
    ) -> c_int {
        let scenario = scenario(info);
        if scenario == REFUSE {
            return -19;
        }
        // SAFETY: SP-6 -- test-only: the support array the binding hands,
        // `count` long.
        let support = unsafe { std::slice::from_raw_parts(support, count as usize) };
        LOOP.set(
            support
                .iter()
                .find(|entry| {
                    // SAFETY: SP-6 -- test-only: each entry's type, a
                    // NUL-terminated name.
                    let kind = unsafe { std::ffi::CStr::from_ptr(entry.type_) };
                    kind == ffi::SPA_TYPE_INTERFACE_Loop
                })
                .map_or(std::ptr::null_mut(), |entry| entry.data),
        );
        let fake = handle.cast::<Fake>();
        let funcs: *const ffi::spa_device_methods = match scenario {
            TABLELESS => std::ptr::null(),
            SPARSE => &raw const SPARSE_METHODS,
            _ => &raw const METHODS,
        };
        let kind = if scenario == MISNAMED {
            ffi::SPA_TYPE_INTERFACE_Node.as_ptr()
        } else {
            ffi::SPA_TYPE_INTERFACE_Device.as_ptr()
        };
        // SAFETY: SP-4 -- test-only: the zeroed memory of the size
        // `get_size` asked, written as the device it is, which nothing
        // else reaches while it is made.
        let this = unsafe { &mut *fake };
        this.handle.get_interface = Some(get_interface);
        if scenario != UNCLEARED {
            this.handle.clear = Some(clear);
        }
        this.device.iface = ffi::spa_interface {
            type_: kind,
            version: ffi::SPA_VERSION_DEVICE,
            cb: ffi::spa_callbacks {
                funcs: funcs.cast::<c_void>(),
                data: fake.cast::<c_void>(),
            },
        };
        let head = &raw mut this.hooks;
        this.hooks.next = head;
        this.hooks.prev = head;
        this.scenario = scenario;
        0
    }

    extern "C" fn get_interface(
        handle: *mut ffi::spa_handle,
        _: *const c_char,
        interface: *mut *mut c_void,
    ) -> c_int {
        let fake = handle.cast::<Fake>();
        // SAFETY: SP-5 -- test-only: the device `init` made.
        if unsafe { (*fake).scenario } == FACELESS {
            return -2;
        }
        // SAFETY: SP-5 -- test-only: the device `init` made.
        let device = unsafe { &raw mut (*fake).device };
        // SAFETY: SP-5 -- test-only: the pointer the binding handed.
        unsafe { interface.write(device.cast::<c_void>()) };
        0
    }

    extern "C" fn clear(handle: *mut ffi::spa_handle) -> c_int {
        let fake = handle.cast::<Fake>();
        // SAFETY: SP-7 -- test-only: the device's list of hooks, whose
        // head points at itself where no hook is linked.
        let this = unsafe { &mut *fake };
        let linked = this.hooks.next != &raw mut this.hooks;
        CLEARED_LINKED.set(Some(linked));
        CLEARED.set(CLEARED.get() + 1);
        0
    }

    /// The table and data of the one hook linked, where one is.
    fn listener(fake: *mut Fake) -> Option<(&'static ffi::spa_device_events, *mut c_void)> {
        // SAFETY: SP-7 -- test-only: the device `init` made.
        let this = unsafe { &mut *fake };
        let head = &raw mut this.hooks;
        let first = this.hooks.next;
        if first == head {
            return None;
        }
        // SAFETY: SP-7 -- test-only: the device's list, its first member a
        // hook's link, which `spa_hook` begins with, alive while linked.
        let hook = unsafe { &*first.cast::<ffi::spa_hook>() };
        // SAFETY: SP-7 -- test-only: the table of callbacks the binding
        // handed with its hook, a static of the binding's.
        let events = unsafe { &*hook.cb.funcs.cast::<ffi::spa_device_events>() };
        Some((events, hook.cb.data))
    }

    /// A dictionary of `items`, each a key and value with their NULs.
    fn items(items: &[(&'static [u8], &'static [u8])]) -> Vec<ffi::spa_dict_item> {
        items
            .iter()
            .map(|(key, value)| ffi::spa_dict_item {
                key: key.as_ptr().cast::<c_char>(),
                value: value.as_ptr().cast::<c_char>(),
            })
            .collect()
    }

    /// What `PLAIN` says first: its information, two objects -- a node and
    /// one of a type SPA does not know --, one taken back, an answer to a
    /// sequence nobody asked, a result of a kind SPA does not define, an
    /// event too large and one as it should be.
    fn plain(events: &ffi::spa_device_events, data: *mut c_void) {
        let properties = items(&[
            (b"device.name\0", b"alsa_card.test\0"),
            (b"bytes\0", b"\xff\xfe\0"),
        ]);
        let dictionary = ffi::spa_dict {
            flags: 0,
            n_items: 2,
            items: properties.as_ptr(),
        };
        let mut params = [
            ffi::spa_param_info {
                id: 8,
                flags: ffi::SPA_PARAM_INFO_READ,
                user: 0,
                seq: 0,
                padding: [0; 4],
            },
            ffi::spa_param_info {
                id: 9,
                flags: ffi::SPA_PARAM_INFO_READ | ffi::SPA_PARAM_INFO_WRITE,
                user: 0,
                seq: 0,
                padding: [0; 4],
            },
        ];
        let info = ffi::spa_device_info {
            version: ffi::SPA_VERSION_DEVICE_INFO,
            change_mask: u64::from(
                ffi::SPA_DEVICE_CHANGE_MASK_FLAGS
                    | ffi::SPA_DEVICE_CHANGE_MASK_PROPS
                    | ffi::SPA_DEVICE_CHANGE_MASK_PARAMS,
            ),
            flags: 0,
            props: &raw const dictionary,
            params: params.as_mut_ptr(),
            n_params: 2,
        };
        let node = ffi::spa_device_object_info {
            version: ffi::SPA_VERSION_DEVICE_OBJECT_INFO,
            type_: ffi::SPA_TYPE_INTERFACE_Node.as_ptr(),
            factory_name: c"api.alsa.pcm.sink".as_ptr(),
            change_mask: u64::from(ffi::SPA_DEVICE_OBJECT_CHANGE_MASK_PROPS),
            flags: 0,
            props: &raw const dictionary,
        };
        let gadget = ffi::spa_device_object_info {
            type_: c"Spa:Pointer:Interface:Gadget".as_ptr(),
            change_mask: 0,
            ..node
        };
        let too_large: Vec<u64> = {
            let mut words = vec![0_u64; (super::MOST_POD as usize + 8) / 8 + 1];
            words[0] = u64::from(super::MOST_POD + 1) | (4_u64 << 32);
            words
        };
        let int = Value::Int(5).encode().expect("written");
        let int = super::super::aligned(&int);
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them, alive for each call.
        unsafe { (events.info.expect("info"))(data, &raw const info) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them, alive for each call.
        unsafe { (events.object_info.expect("object_info"))(data, 0, &raw const node) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them, alive for each call.
        unsafe { (events.object_info.expect("object_info"))(data, 1, &raw const gadget) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them, alive for each call.
        unsafe { (events.object_info.expect("object_info"))(data, 1, std::ptr::null()) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them, alive for each call.
        unsafe { (events.result.expect("result"))(data, 77, 0, 0, std::ptr::null()) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them, alive for each call.
        unsafe {
            (events.event.expect("event"))(data, too_large.as_ptr().cast::<ffi::spa_event>());
        }
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them, alive for each call.
        unsafe { (events.event.expect("event"))(data, int.as_ptr().cast::<ffi::spa_event>()) };
    }

    /// What `HUGE` says: a dictionary of more items than are read, one
    /// with a string longer than is read, more parameters than are read,
    /// and an object of no type.
    fn huge(events: &ffi::spa_device_events, data: *mut c_void) {
        let long = vec![b'x'; super::MOST_STRING + 1]
            .into_iter()
            .chain([0])
            .collect::<Vec<u8>>();
        let item = [ffi::spa_dict_item {
            key: c"long".as_ptr(),
            value: long.as_ptr().cast::<c_char>(),
        }];
        let many = ffi::spa_dict {
            flags: 0,
            n_items: super::MOST_ITEMS + 1,
            items: std::ptr::null(),
        };
        let one = ffi::spa_dict {
            flags: 0,
            n_items: 1,
            items: item.as_ptr(),
        };
        let props = u64::from(ffi::SPA_DEVICE_CHANGE_MASK_PROPS);
        let info = |props_at: *const ffi::spa_dict| ffi::spa_device_info {
            version: 0,
            change_mask: props,
            flags: 0,
            props: props_at,
            params: std::ptr::null_mut(),
            n_params: 0,
        };
        let too_many = info(&raw const many);
        let too_long = info(&raw const one);
        let listing = ffi::spa_device_info {
            change_mask: u64::from(ffi::SPA_DEVICE_CHANGE_MASK_PARAMS),
            n_params: super::super::MOST_PARAMS + 1,
            ..info(std::ptr::null())
        };
        let typeless = ffi::spa_device_object_info {
            version: 0,
            type_: std::ptr::null(),
            factory_name: c"api.alsa.pcm.sink".as_ptr(),
            change_mask: 0,
            flags: 0,
            props: std::ptr::null(),
        };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them; a dictionary's items are not read past its
        // bound, which the first exceeds.
        unsafe { (events.info.expect("info"))(data, &raw const too_many) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them; a dictionary's items are not read past its
        // bound, which the first exceeds.
        unsafe { (events.info.expect("info"))(data, &raw const too_long) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them; a dictionary's items are not read past its
        // bound, which the first exceeds.
        unsafe { (events.info.expect("info"))(data, std::ptr::null()) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them; a dictionary's items are not read past its
        // bound, which the first exceeds.
        unsafe { (events.info.expect("info"))(data, &raw const listing) };
        // SAFETY: SP-8 -- test-only: the binding's callbacks, handed what
        // a plugin hands them; a dictionary's items are not read past its
        // bound, which the first exceeds.
        unsafe { (events.object_info.expect("object_info"))(data, 2, &raw const typeless) };
    }

    extern "C" fn add_listener(
        object: *mut c_void,
        hook: *mut ffi::spa_hook,
        events: *const ffi::spa_device_events,
        data: *mut c_void,
    ) -> c_int {
        let fake = object.cast::<Fake>();
        // SAFETY: SP-7 -- test-only: the device `init` made.
        let this = unsafe { &mut *fake };
        if this.scenario == DEAF {
            return -5;
        }
        // SAFETY: SP-7 -- test-only: the binding's hook, alive while it is
        // linked.
        let hooked = unsafe { &mut *hook };
        hooked.cb = ffi::spa_callbacks {
            funcs: events.cast::<c_void>(),
            data,
        };
        // Linked at the end of the device's list, as
        // `spa_hook_list_append` links one.
        let head = &raw mut this.hooks;
        let link = &raw mut hooked.link;
        let last = this.hooks.prev;
        hooked.link.prev = last;
        hooked.link.next = head;
        // SAFETY: SP-7 -- test-only: the list's last member, its head where
        // it is empty, alive.
        unsafe { (*last).next = link };
        this.hooks.prev = link;
        let Some((events, data)) = listener(fake) else {
            return -5;
        };
        // SAFETY: SP-7 -- test-only: the device `init` made.
        match unsafe { (*fake).scenario } {
            PLAIN => plain(events, data),
            HUGE => huge(events, data),
            _ => {}
        }
        0
    }

    extern "C" fn sync(object: *mut c_void, seq: c_int) -> c_int {
        if let Some((events, data)) = listener(object.cast::<Fake>()) {
            // SAFETY: SP-7 -- test-only: the listener's own callback.
            unsafe { (events.result.expect("result"))(data, seq, 0, 0, std::ptr::null()) };
        }
        0
    }

    extern "C" fn enum_params(
        object: *mut c_void,
        seq: c_int,
        id: u32,
        start: u32,
        count: u32,
        _: *const ffi::spa_pod,
    ) -> c_int {
        if id == 99 {
            return -22;
        }
        let Some((events, data)) = listener(object.cast::<Fake>()) else {
            return -5;
        };
        for index in start..start + count {
            let param =
                super::super::aligned(&Value::Int(index.cast_signed()).encode().expect("written"));
            let mut result = ffi::spa_result_device_params {
                id,
                index,
                next: index + 1,
                param: param.as_ptr().cast_mut().cast::<ffi::spa_pod>(),
            };
            // SAFETY: SP-8 -- test-only: the listener's own callback,
            // handed a parameter alive for the call.
            unsafe {
                (events.result.expect("result"))(
                    data,
                    seq,
                    0,
                    ffi::SPA_RESULT_TYPE_DEVICE_PARAMS,
                    (&raw mut result).cast::<c_void>(),
                );
            }
        }
        // A failure said after the method returned, and a result of a
        // kind SPA does not define, for the same sequence.
        // SAFETY: SP-8 -- test-only: the listener's own callback.
        unsafe { (events.result.expect("result"))(data, seq, -5, 0, std::ptr::null()) };
        // SAFETY: SP-8 -- test-only: the listener's own callback.
        unsafe { (events.result.expect("result"))(data, seq, 0, 42, std::ptr::null()) };
        // SAFETY: SP-8 -- test-only: the listener's own callback.
        unsafe {
            (events.result.expect("result"))(
                data,
                seq,
                0,
                ffi::SPA_RESULT_TYPE_DEVICE_PARAMS,
                std::ptr::null(),
            );
        }
        0
    }

    extern "C" fn set_param(_: *mut c_void, _: u32, _: u32, param: *const ffi::spa_pod) -> c_int {
        let aligned = param.addr().is_multiple_of(8);
        // SAFETY: SP-10 -- test-only: the POD the binding handed, of at
        // least its header and its body's first word.
        let first = unsafe { param.cast::<u64>().read_unaligned() };
        SET.set(Some((aligned, first)));
        let word = param.cast::<i32>().wrapping_add(2);
        // SAFETY: SP-10 -- test-only: as above, its body's first word.
        let body = unsafe { word.read_unaligned() };
        if body == 1 { 0 } else { -22 }
    }
}

/// SPA's support plugin, which the build machines carry.
fn host() -> Host {
    Host::new(Plugin::Support.path()).expect("SPA's support plugin, of libspa-0.2-modules")
}

/// The device of the tests' plugin in `scenario`, made on `host`.
fn device(host: &Host, scenario: u32) -> Result<super::Device, Error> {
    let value = format!("{scenario}\0").into_bytes();
    host.device(plugin::factory(), &[(b"test.scenario\0".to_vec(), value)])
}

/// A table that lacks a method -- none at all, or no `sync`,
/// `enum_params` or `set_param` -- is said to lack it, and nothing is
/// called through it.
///
/// Verifies: SP-1
#[test]
fn a_method_the_table_lacks_is_unimplemented_and_never_called() {
    let host = host();
    assert!(matches!(
        device(&host, plugin::TABLELESS),
        Err(Error::Unimplemented {
            kind: "Device",
            method: "add_listener"
        })
    ));
    let sparse = device(&host, plugin::SPARSE).expect("a device of add_listener alone");
    assert!(matches!(
        sparse.sync(),
        Err(Error::Unimplemented { method: "sync", .. })
    ));
    assert!(matches!(
        sparse.enum_params(8, 0, 1),
        Err(Error::Unimplemented {
            method: "enum_params",
            ..
        })
    ));
    assert!(matches!(
        sparse.set_param(9, &Value::Int(0)),
        Err(Error::Unimplemented {
            method: "set_param",
            ..
        })
    ));
    assert_eq!(sparse.listener().asked.get(), 0, "no sequence asked");
    // The declarations are SPA 1.4's: the versions the binding calls.
    assert_eq!(super::NEEDED, ffi::SPA_VERSION_DEVICE_METHODS);
    assert_eq!(ffi::SPA_VERSION_DEVICE, 0);
    assert_eq!(ffi::SPA_VERSION_HANDLE_FACTORY, 1);
}

/// A plugin is loaded by its path, or said why not: a path that is not
/// there, and a library that is no plugin; a factory holds its plugin
/// loaded.
///
/// Verifies: SP-2
#[test]
fn a_plugin_is_loaded_by_its_path_or_said_why_not() {
    let missing = Library::open(c"/usr/lib/x86_64-linux-gnu/spa-0.2/none/libspa-none.so");
    assert!(
        matches!(&missing, Err(Error::Load { path, said }) if path.ends_with("libspa-none.so") && said.contains("libspa-none.so")),
        "{missing:?}"
    );
    let unplugged = Library::open(c"/usr/lib/x86_64-linux-gnu/libc.so.6");
    assert!(
        matches!(&unplugged, Err(Error::NoEntryPoint { path }) if path.ends_with("libc.so.6")),
        "{unplugged:?}"
    );
    let library = Library::open(Plugin::Support.path()).expect("the support plugin");
    let found = factories(&library).expect("its factories");
    assert_eq!(Rc::strong_count(&library), 1 + found.len());
    drop(library);
    let names: Vec<Text> = found
        .iter()
        .map(|factory| factory.name().expect("a name"))
        .collect();
    assert!(
        names.contains(&Text::new("support.loop").expect("text")),
        "{names:?}"
    );
    assert!(format!("{:?}", found[0]).contains("libspa-support.so"));
    assert_eq!(
        factory_names(Plugin::Support.path()).expect("the names"),
        names
    );
    assert!(factory_names(c"/nowhere.so").is_err());
}

thread_local! {
    /// What the tests' entry points answer: how many factories, then what.
    static ENTRY: Cell<(u32, c_int)> = const { Cell::new((0, 0)) };
}

/// An entry point of the tests' own: `ENTRY`'s count of the tests'
/// factory, then its status, a null factory where that is 1.
// SAFETY: SP-3: test-only: an entry point of the type SPA's header
// declares, called by the binding with pointers it owns.
unsafe extern "C" fn entry(factory: *mut *const ffi::spa_handle_factory, index: *mut u32) -> c_int {
    let (count, then) = ENTRY.get();
    // SAFETY: SP-3 -- test-only: the local index the binding hands.
    let index = unsafe { &mut *index };
    // SAFETY: SP-3 -- test-only: the local pointer the binding hands.
    let factory = unsafe { &mut *factory };
    if *index < count {
        *index += 1;
        *factory = plugin::factory().factory.as_ptr();
        return 1;
    }
    *factory = std::ptr::null();
    then
}

/// An entry point of the tests' own that names one factory of no name.
// SAFETY: SP-3: test-only: an entry point of the type SPA's header
// declares, called by the binding with pointers it owns.
unsafe extern "C" fn nameless(
    factory: *mut *const ffi::spa_handle_factory,
    index: *mut u32,
) -> c_int {
    let table = Box::leak(Box::new(ffi::spa_handle_factory {
        name: std::ptr::null(),
        ..*plugin::factory().table()
    }));
    // SAFETY: SP-3 -- test-only: the local index the binding hands.
    let index = unsafe { &mut *index };
    if *index > 0 {
        return 0;
    }
    *index += 1;
    // SAFETY: SP-3 -- test-only: the local pointer the binding hands.
    unsafe { *factory = &raw const *table };
    1
}

/// SPA's support plugin, its entry point replaced by `point`.
fn entered(
    // SAFETY: SP-3: test-only: an entry point of the type SPA's header
    // declares, one of the two above.
    point: unsafe extern "C" fn(*mut *const ffi::spa_handle_factory, *mut u32) -> c_int,
) -> Rc<Library> {
    let mut library = Rc::into_inner(Library::open(Plugin::Support.path()).expect("a plugin"))
        .expect("held once");
    library.entry = point;
    Rc::new(library)
}

/// The enumeration ends at 0, fails at a negative status or a null
/// factory, and stops after its bound.
///
/// Verifies: SP-3
#[test]
fn a_plugin_s_factories_are_enumerated_within_their_bound() {
    let library = || entered(entry);
    ENTRY.set((3, 0));
    assert_eq!(factories(&library()).expect("three").len(), 3);
    ENTRY.set((1, -5));
    assert!(matches!(
        factories(&library()),
        Err(Error::Enumeration { why }) if why.starts_with("-5")
    ));
    ENTRY.set((0, 1));
    assert!(matches!(
        factories(&library()),
        Err(Error::Enumeration { why }) if why.contains("null pointer")
    ));
    let most = u32::try_from(MOST_FACTORIES).expect("few");
    ENTRY.set((most, 0));
    assert_eq!(
        factories(&library()).expect("the most").len(),
        MOST_FACTORIES
    );
    ENTRY.set((most + 1, 0));
    assert!(factories(&library()).is_err(), "one past the most");
    ENTRY.set((u32::MAX, 0));
    assert!(matches!(
        factories(&library()),
        Err(Error::Enumeration { why }) if why.contains(&MOST_FACTORIES.to_string())
    ));
}

/// A factory of no name is said unnamed, its plugin's names unreadable,
/// and a factory not among those found is said missing.
///
/// Verifies: SP-3
#[test]
fn a_factory_of_no_name_is_said_and_one_not_there_missed() {
    let library = entered(nameless);
    let found = factories(&library).expect("one factory");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].said(), "(unnamed)");
    assert!(matches!(
        names(&library),
        Err(Error::Enumeration { why }) if why.contains("name could not be read")
    ));
    assert!(matches!(
        named(found, ffi::SPA_NAME_SUPPORT_LOOP),
        Err(Error::NoFactory { name }) if name == "support.loop"
    ));
    assert_eq!(plugin::factory().said(), "test.wrong.device");
}

/// A handle is made of the size its factory asks -- none and more than the
/// bound refused before anything is allocated --, freed without `clear`
/// where `init` refuses, and cleared once when it goes.
///
/// Verifies: SP-4
#[test]
fn a_factory_s_handle_is_made_of_the_size_it_asks_and_cleared_once() {
    let host = host();
    for scenario in [plugin::EMPTY, plugin::VAST] {
        let made = device(&host, scenario);
        assert!(
            matches!(&made, Err(Error::Size { factory, .. }) if factory == "test.wrong.device"),
            "{made:?}"
        );
    }
    let before = plugin::CLEARED.get();
    assert!(matches!(
        device(&host, plugin::REFUSE),
        Err(Error::Refused {
            status: Status(-19),
            ..
        })
    ));
    assert_eq!(
        plugin::CLEARED.get(),
        before,
        "a refused handle is not cleared"
    );
    let made = device(&host, plugin::PLAIN).expect("a device");
    assert!(format!("{made:?}").contains("test.wrong.device"));
    drop(made);
    assert_eq!(plugin::CLEARED.get(), before + 1, "cleared once");
    let uncleared = device(&host, plugin::UNCLEARED).expect("a device of no `clear`");
    drop(uncleared);
    assert_eq!(
        plugin::CLEARED.get(),
        before + 1,
        "a handle of no `clear` freed alone"
    );
    let lacking = Factory {
        factory: NonNull::from(Box::leak(Box::new(ffi::spa_handle_factory {
            get_size: None,
            ..*plugin::factory().table()
        }))),
        library: None,
    };
    assert!(matches!(
        Handle::made(lacking, &[], &[]),
        Err(Error::Unimplemented { .. })
    ));
}

/// An interface is taken only where `get_interface` answers one, of the
/// type asked.
///
/// Verifies: SP-5
#[test]
fn an_interface_is_taken_only_of_the_type_and_version_asked() {
    let host = host();
    for scenario in [plugin::FACELESS, plugin::MISNAMED] {
        assert!(matches!(
            device(&host, scenario),
            Err(Error::Interface {
                kind: "Spa:Pointer:Interface:Device",
                version: 0
            })
        ));
    }
    let made = Handle::made(plugin::factory(), &[], &[]).expect("a handle");
    assert!(
        made.interface(ffi::SPA_TYPE_INTERFACE_Device, 1).is_err(),
        "a version too new"
    );
    assert!(made.interface(ffi::SPA_TYPE_INTERFACE_Device, 0).is_ok());
}

/// A device is handed the host's loop, the interface the support plugin
/// made, alive for as long as the device is.
///
/// Verifies: SP-6
#[test]
fn a_device_is_handed_the_host_s_loop_which_outlives_it() {
    let host = host();
    let made = device(&host, plugin::PLAIN).expect("a device");
    assert_eq!(plugin::LOOP.get(), host.shared.main.as_ptr());
    assert_eq!(
        Rc::strong_count(&host.shared),
        2,
        "the device holds the loop"
    );
    drop(host);
    assert!(
        made.sync().is_ok(),
        "the loop is the device's while it lives"
    );
    let support = Support {
        kind: ffi::SPA_TYPE_INTERFACE_Loop,
        interface: NonNull::dangling(),
    };
    assert!(format!("{support:?}").contains("Loop"));
}

/// The listener's hook is unlinked from the device's list before the
/// device is cleared; a device that refuses a listener is cleared with
/// nothing linked.
///
/// Verifies: SP-7
#[test]
fn a_listener_is_unlinked_before_its_device_is_cleared() {
    let host = host();
    let made = device(&host, plugin::PLAIN).expect("a device");
    // SAFETY: SP-7 -- test-only: the listener's hook, linked.
    assert!(!unsafe { (*made.listener().hook.get()).link.prev }.is_null());
    drop(made);
    assert_eq!(plugin::CLEARED_LINKED.get(), Some(false));
    plugin::CLEARED_LINKED.set(None);
    let before = plugin::CLEARED.get();
    assert!(matches!(
        device(&host, plugin::DEAF),
        Err(Error::Failed {
            method: "spa_device_add_listener",
            status: Status(-5)
        })
    ));
    assert_eq!(
        plugin::CLEARED.get(),
        before + 1,
        "the refusing device cleared"
    );
    assert_eq!(plugin::CLEARED_LINKED.get(), Some(false));
}

/// Everything a plugin hands over is read within its bounds and said:
/// a string not UTF-8 kept as its bytes, an object of a type SPA does not
/// know kept with its name, a result nobody asked and one of no kind SPA
/// defines said unreadable, an oversized POD refused unread; a dictionary
/// of too many items, a string too long, a null where SPA promises none
/// said.
///
/// Verifies: SP-8
#[test]
fn what_a_plugin_hands_over_is_read_within_its_bounds() {
    let host = host();
    let made = device(&host, plugin::PLAIN).expect("a device");
    let events = made.drain();
    assert_eq!(events.len(), 7, "{events:#?}");
    let Event::Info(info) = &events[0] else {
        panic!("information first: {events:?}");
    };
    assert_eq!(info.flags, Some(0));
    let properties = info.properties.as_ref().expect("properties");
    assert_eq!(
        properties.get("bytes").map(Text::as_bytes),
        Some(&b"\xff\xfe"[..])
    );
    let params = info.params.as_ref().expect("params");
    assert_eq!(params.len(), 2);
    assert!(params[1].writable() && !params[0].writable());
    let Event::Object { id: 0, object } = &events[1] else {
        panic!("a node: {events:?}");
    };
    assert_eq!(object.kind, Kind::Node);
    assert_eq!(object.factory.as_bytes(), b"api.alsa.pcm.sink");
    assert!(object.properties.is_some() && object.flags.is_none());
    let Event::Object { id: 1, object } = &events[2] else {
        panic!("a gadget: {events:?}");
    };
    assert_eq!(
        object.kind,
        Kind::Other(Text::new("Spa:Pointer:Interface:Gadget").expect("text"))
    );
    assert!(object.properties.is_none());
    assert_eq!(events[3], Event::Removed { id: 1 });
    assert_eq!(events[4], Event::Unreadable(Unreadable::Unasked(77)));
    assert_eq!(
        events[5],
        Event::Unreadable(Unreadable::PodSize(MOST_POD + 1))
    );
    assert_eq!(events[6], Event::Event(Value::Int(5)));
    assert!(made.drain().is_empty(), "drained");

    let sequence = made.enum_params(8, 2, 2).expect("enumerated");
    let answered = made.drain();
    let expected = vec![
        Event::Param {
            sequence: Sequence(sequence),
            id: 8,
            index: 2,
            next: 3,
            param: Value::Int(2),
        },
        Event::Param {
            sequence: Sequence(sequence),
            id: 8,
            index: 3,
            next: 4,
            param: Value::Int(3),
        },
        Event::Failed {
            sequence: Sequence(sequence),
            status: Status(-5),
        },
        Event::Unreadable(Unreadable::ResultKind(42)),
        Event::Unreadable(Unreadable::Null),
    ];
    assert_eq!(answered, expected);
    assert!(matches!(
        made.enum_params(99, 0, 1),
        Err(Error::Failed {
            status: Status(-22),
            ..
        })
    ));
    let synced = made.sync().expect("synced");
    assert_eq!(
        made.drain(),
        [Event::Done {
            sequence: Sequence(synced)
        }]
    );

    let huge = device(&host, plugin::HUGE).expect("a device");
    assert_eq!(
        huge.drain(),
        [
            Event::Unreadable(Unreadable::Items(MOST_ITEMS + 1)),
            Event::Unreadable(Unreadable::String),
            Event::Unreadable(Unreadable::Null),
            Event::Unreadable(Unreadable::Params(super::MOST_PARAMS + 1)),
            Event::Unreadable(Unreadable::Null),
        ]
    );
}

/// A panic of a callback is kept, not unwound into the plugin, and
/// resumed when the call into SPA has returned: a sync whose answer finds
/// the device's queue borrowed panics once the plugin's `sync` returned,
/// the device whole after it; of two panics the first is kept, and a
/// callback of no listener hears nothing.
///
/// Verifies: SP-9
#[test]
fn a_callback_s_panic_is_resumed_after_spa_returns() {
    let host = host();
    let made = device(&host, plugin::PLAIN).expect("a device");
    drop(made.drain());
    let queue = made.listener().events.borrow();
    let caught = catch_unwind(AssertUnwindSafe(|| made.sync()));
    drop(queue);
    let panic = caught.expect_err("resumed after the plugin's sync returned");
    let said = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied());
    assert!(
        said.is_some_and(|said| said.contains("already borrowed")),
        "{said:?}"
    );
    let synced = made.sync().expect("the device whole");
    assert_eq!(
        made.drain(),
        [Event::Done {
            sequence: Sequence(synced)
        }]
    );
    // SAFETY: SP-7 -- test-only: no listener, which is heard as none.
    unsafe { heard(std::ptr::null_mut(), |_| panic!("never heard")) };
    resumed(&made.listener().caught);
    let slot = Cell::new(None);
    kept(&slot, Box::new(1_u8));
    kept(&slot, Box::new(2_u8));
    assert_eq!(
        slot.take()
            .and_then(|kept| kept.downcast::<u8>().ok())
            .as_deref(),
        Some(&1)
    );
}

/// A POD handed to a plugin is the writer's, aligned to eight; one the
/// device refuses is its failure.
///
/// Verifies: SP-10
#[test]
fn a_pod_is_handed_aligned_and_a_refusal_said() {
    let host = host();
    let made = device(&host, plugin::PLAIN).expect("a device");
    drop(made.drain());
    let one = Value::Int(1).encode().expect("written");
    made.set_param(9, &Value::Int(1)).expect("accepted");
    let (aligned_at, first) = plugin::SET.get().expect("handed");
    assert!(aligned_at);
    assert_eq!(first.to_ne_bytes(), one[..8]);
    assert!(matches!(
        made.set_param(9, &Value::Int(2)),
        Err(Error::Failed {
            method: "spa_device_set_param",
            status: Status(-22)
        })
    ));
    assert_eq!(
        aligned(&[1, 2, 3]),
        [u64::from_ne_bytes([1, 2, 3, 0, 0, 0, 0, 0])]
    );
    assert_eq!(aligned(&[]), Vec::<u64>::new());
}

/// The loop's descriptor is open while the host lives, and an iteration
/// that has nothing to do returns, its timeout zero: one that waited would
/// wait for ever, there being nothing to wake it.
///
/// Verifies: SP-11
#[test]
fn the_loop_s_descriptor_is_its_own_and_its_iteration_waits_for_nothing() {
    use std::os::fd::AsRawFd as _;
    let host = host();
    let descriptor = host.descriptor().as_raw_fd();
    // SAFETY: SP-11 -- test-only: the loop's descriptor, asked its flags.
    assert!(unsafe { libc::fcntl(descriptor, libc::F_GETFD) } >= 0);
    for _ in 0..100 {
        host.dispatch().expect("iterated");
    }
    assert!(format!("{host:?}").contains("support.loop"));
}

/// A result's reading, case by case, and a sequence's bound.
#[test]
fn a_result_is_read_by_its_sequence_and_kind() {
    let answered = [(0, 0), (4, 0), (3, 0)].map(|(seq, res)| {
        // SAFETY: SP-8 -- test-only: a result of no pointer, which none of
        // these reads.
        unsafe { answer(3, seq, res, 0, std::ptr::null()) }
    });
    assert_eq!(
        answered,
        [
            Err(Unreadable::Unasked(0)),
            Err(Unreadable::Unasked(4)),
            Ok(Event::Done {
                sequence: Sequence(3)
            })
        ]
    );
    let host = host();
    let made = device(&host, plugin::PLAIN).expect("a device");
    made.listener().asked.set(i32::MAX);
    assert!(matches!(made.sync(), Err(Error::Exhausted)));
}

/// A device's parameters are read up to their bound, none where it
/// counts none, a null said; a dictionary of items at null said; a
/// status below zero a failure of its method.
///
/// Verifies: SP-8
#[test]
fn parameters_and_items_are_read_within_their_bound() {
    let read = [super::MOST_PARAMS + 1, 0, 1].map(|count| {
        // SAFETY: SP-8 -- test-only: parameters at null, which the reader
        // refuses before it reads.
        unsafe { params(std::ptr::null(), count) }
    });
    assert_eq!(
        read,
        [
            Err(Unreadable::Params(super::MOST_PARAMS + 1)),
            Ok(Vec::new()),
            Err(Unreadable::Null)
        ]
    );
    let itemless = ffi::spa_dict {
        flags: 0,
        n_items: 1,
        items: std::ptr::null(),
    };
    // SAFETY: SP-8 -- test-only: a dictionary alive for the call, its
    // items at null.
    let itemless = unsafe { super::dictionary(&raw const itemless) };
    assert_eq!(itemless.map(|_| ()), Err(Unreadable::Null));
    assert!(succeeded("spa_loop_control_get_fd", 0).is_ok());
    assert!(matches!(
        succeeded("spa_loop_control_get_fd", -9),
        Err(Error::Failed {
            method: "spa_loop_control_get_fd",
            status: Status(-9)
        })
    ));
}

/// A string is copied up to its NUL, none past the bound; a POD within
/// the size it says; a null said.
#[test]
fn strings_and_pods_are_copied_within_their_bounds() {
    let exact: Vec<u8> = vec![b'a'; MOST_STRING].into_iter().chain([0]).collect();
    let words: [u64; 2] = [4 | (4 << 32), 9];
    let strings = [
        std::ptr::null(),
        exact.as_ptr().cast::<c_char>(),
        c"".as_ptr(),
    ]
    .map(|pointer| {
        // SAFETY: SP-8 -- test-only: a null, a string of the bound and its
        // NUL, and an empty one.
        unsafe { string(pointer) }
    });
    let pods = [std::ptr::null(), words.as_ptr().cast::<ffi::spa_pod>()].map(|pointer| {
        // SAFETY: SP-8 -- test-only: a null, and a POD whose header says
        // the one word it has.
        unsafe { pod(pointer) }
    });
    let lengths = strings.map(|read| read.map(|text| text.as_bytes().len()));
    assert_eq!(lengths, [Err(Unreadable::Null), Ok(MOST_STRING), Ok(0)]);
    let pods = pods.map(|read| read.map(|bytes| bytes.len()));
    assert_eq!(pods, [Err(Unreadable::Null), Ok(16)]);
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Any dictionary of strings without a NUL -- not UTF-8 among them --
    /// is read back as itself, key by key; any POD body of up to a
    /// kilobyte is copied as its header says and padded to eight.
    ///
    /// Verifies: SP-8
    #[test]
    fn any_dictionary_and_pod_is_copied_as_it_is(
        pairs in proptest::collection::vec(
            (proptest::collection::vec(1_u8..=255, 0..40), proptest::option::of(proptest::collection::vec(1_u8..=255, 0..40))),
            0..12,
        ),
        body in proptest::collection::vec(proptest::num::u8::ANY, 0..1024),
    ) {
        let owned: Vec<(Vec<u8>, Option<Vec<u8>>)> = pairs
            .iter()
            .map(|(key, value)| {
                let mut key = key.clone();
                key.push(0);
                (key, value.clone().map(|mut value| { value.push(0); value }))
            })
            .collect();
        let items: Vec<ffi::spa_dict_item> = owned
            .iter()
            .map(|(key, value)| ffi::spa_dict_item {
                key: key.as_ptr().cast::<c_char>(),
                value: value.as_ref().map_or(std::ptr::null(), |value| value.as_ptr().cast::<c_char>()),
            })
            .collect();
        let dictionary = ffi::spa_dict {
            flags: 0,
            n_items: u32::try_from(items.len()).expect("few"),
            items: if items.is_empty() { std::ptr::null() } else { items.as_ptr() },
        };
        // SAFETY: SP-8 -- test-only: the dictionary, its items and strings
        // alive for the call.
        let read = unsafe { super::dictionary(&raw const dictionary) }.expect("a dictionary");
        let back: Vec<(Vec<u8>, Option<Vec<u8>>)> = read
            .iter()
            .map(|(key, value)| (key.as_bytes().to_vec(), value.map(|value| value.as_bytes().to_vec())))
            .collect();
        proptest::prop_assert_eq!(back, pairs);

        let mut memory = vec![0_u8; 8 + body.len()];
        memory[..4].copy_from_slice(&u32::try_from(body.len()).expect("short").to_ne_bytes());
        memory[4..8].copy_from_slice(&4_u32.to_ne_bytes());
        memory[8..].copy_from_slice(&body);
        let words = aligned(&memory);
        // SAFETY: SP-8 -- test-only: a POD whose header says its body.
        let copied = unsafe { pod(words.as_ptr().cast::<ffi::spa_pod>()) }.expect("copied");
        proptest::prop_assert_eq!(copied.len(), memory.len().next_multiple_of(8));
        proptest::prop_assert_eq!(&copied[..memory.len()], &memory[..]);
        proptest::prop_assert!(copied[memory.len()..].iter().all(|byte| *byte == 0));
    }
}

/// A queue at its bound keeps what it holds and counts what follows, said
/// last as its overflow when it is drained, and empty again after.
///
/// Verifies: SP-8
#[test]
fn a_full_queue_counts_what_it_cannot_keep_and_says_it() {
    let host = host();
    let made = device(&host, plugin::SILENT).expect("a device that says nothing");
    let data = made.listener.data();
    for id in 0..super::MOST_EVENTS + 2 {
        let removed = Event::Removed {
            id: u32::try_from(id).expect("few"),
        };
        // SAFETY: SP-7 -- test-only: the device's listener, alive.
        unsafe { heard(data, |_| removed) };
    }
    let drained = made.drain();
    assert_eq!(drained.len(), super::MOST_EVENTS + 1);
    assert_eq!(
        drained.last(),
        Some(&Event::Unreadable(Unreadable::Overflow(2)))
    );
    assert_eq!(drained[super::MOST_EVENTS - 1], Event::Removed { id: 4095 });
    assert!(made.drain().is_empty(), "the count starts again");
}

/// The fuzz workspace's way in builds each of the four callbacks'
/// structures from its bytes and hears them as a device's listener does.
#[test]
fn the_harness_hears_each_callback_built_from_its_bytes() {
    let int = Value::Int(5).encode().expect("written");
    let mut input = vec![
        3, // the last sequence asked
        0, 7, 1, 1, b'a', 255, 1, 8, 2, 0, // info: a key without value, one param
        1, 1, 0, 1, // result of sequence 1, its status 0, a parameter
    ];
    input.extend(u16::try_from(int.len()).expect("short").to_le_bytes());
    input.extend(&int);
    input.extend([8, 0, 1]); // its id, index and next
    input.extend([2, 2, 0, 0xff, 0xff]); // an event whose header claims the most
    input.extend([3, 255]); // an object gone
    input.extend([3, 4, 1, b'x', 255, 2, 0, 0]); // an object of no factory
    let heard = crate::harness::heard(&input);
    assert_eq!(heard.len(), 5, "{heard:#?}");
    let Event::Info(info) = &heard[0] else {
        panic!("{heard:?}");
    };
    assert_eq!(info.params.as_deref().map(<[_]>::len), Some(1));
    assert!(matches!(
        &heard[1],
        Event::Param {
            index: 0,
            param: Value::Int(5),
            ..
        }
    ));
    assert!(matches!(&heard[2], Event::Unreadable(_)));
    assert_eq!(heard[3], Event::Removed { id: 255 });
    assert_eq!(heard[4], Event::Unreadable(Unreadable::Null));
    assert_eq!(crate::harness::heard(&[]), Vec::new());
}
