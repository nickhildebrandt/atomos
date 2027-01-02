// SPDX-License-Identifier: Apache-2.0

//! Every precondition of the binding held on the build host, over a
//! firmware of the test's own: tables laid out as the specification lays
//! them, whose slots are functions of the `efiapi` ABI that record what
//! they were asked and answer as the specification says a firmware
//! answers.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::offset_of;
use std::ptr;

use super::{
    ALREADY_STARTED, Allocator, BUFFER_TOO_SMALL, BootServices, DEVICE_PATH, DEVICE_PATH_MOST,
    Guid, Handle, INITRD_PATH, INVALID_PARAMETER, InitrdFile, LINUX_INITRD_MEDIA, LOAD_FILE2,
    LOADED_IMAGE, LoadFile2, LoadedImage, MEMORY_ATTRIBUTE, MemoryAttribute, PAGE, Pages,
    RuntimeServices, SUCCESS, SimpleTextOutput, Slot, Status, SystemTable, TCG2, TableHeader,
    Tables, Tcg2, UNSUPPORTED, ucs2,
};

/// `EFI_NOT_FOUND` (Appendix D), which the test's firmware answers with
/// and the binding only passes on.
const NOT_FOUND: Status = super::ERROR | 0xE;

/// What the test's firmware holds and was asked.
#[derive(Debug, Default)]
pub(crate) struct Fake {
    /// Every page run it handed out, by its address, with its count.
    pub(crate) allocated: BTreeMap<u64, usize>,
    /// Every page run handed back that it had handed out.
    pub(crate) freed: Vec<(u64, usize)>,
    /// What the console was handed, each string's code units.
    pub(crate) said: Vec<Vec<u16>>,
    /// Every protocol installed: the handle, the protocol, the interface.
    pub(crate) installed: Vec<(usize, Guid, usize)>,
    /// Every protocol uninstalled, in the same form.
    pub(crate) uninstalled: Vec<(usize, Guid, usize)>,
    /// Whether an initrd is registered before the stub.
    pub(crate) registered: bool,
    /// The variables set: name, vendor's first group, attributes, data.
    pub(crate) variables: Vec<(Vec<u16>, u32, u32, Vec<u8>)>,
    /// The TCG2 protocol's answer, where it has one.
    pub(crate) tpm: Option<Status>,
    /// Every event measured: the data hashed and the event recorded.
    pub(crate) measured: Vec<(Vec<u8>, Vec<u8>)>,
    /// The memory attribute protocol's calls: set or not, base, length,
    /// attributes.
    pub(crate) attributed: Vec<(bool, u64, u64, u64)>,
    /// Whether the memory attribute protocol is installed.
    pub(crate) attributes: bool,
    /// The loaded image the image handle has.
    pub(crate) loaded: Option<usize>,
    /// The device path the device handle has.
    pub(crate) device_path: Option<usize>,
    /// The kernel's entry's arguments.
    pub(crate) entered: Option<(usize, usize)>,
    /// What a page allocation is answered with instead of success, where
    /// the test's firmware refuses it.
    pub(crate) refused_pages: Option<Status>,
    /// From which install on, counted from nought, and with what, the
    /// test's firmware refuses installs, single and multiple alike, where
    /// it refuses them.
    pub(crate) refused_installs: Option<(usize, Status)>,
    /// How many installs it answered with success.
    pub(crate) installs: usize,
    /// What the memory attribute protocol's calls are answered with
    /// instead of success, where the test's firmware refuses them.
    pub(crate) refused_attributes: Option<Status>,
    /// What a variable's setting is answered with instead of success,
    /// where the test's firmware refuses it.
    pub(crate) refused_variables: Option<Status>,
}

thread_local! {
    static FAKE: RefCell<Fake> = RefCell::new(Fake::default());
}

/// `f` of the test's firmware.
pub(crate) fn fake<T>(f: impl FnOnce(&mut Fake) -> T) -> T {
    FAKE.with(|fake| f(&mut fake.borrow_mut()))
}

/// An address the binding passed as a `u64`, on the host.
fn host(address: u64) -> usize {
    usize::try_from(address).expect("an address of the host's")
}

/// A page run's layout on the host.
fn layout(count: usize) -> std::alloc::Layout {
    std::alloc::Layout::from_size_align(count.max(1) * PAGE, PAGE).expect("a page's layout")
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn allocate_pages(
    kind: u32,
    _memory: u32,
    count: usize,
    address: *mut u64,
) -> Status {
    assert_eq!(kind, 0, "AllocateAnyPages");
    if let Some(refused) = fake(|fake| fake.refused_pages) {
        return refused;
    }
    // SAFETY: UE-2 -- a layout of at least one page.
    let at = unsafe { std::alloc::alloc(layout(count)) };
    if at.is_null() {
        return super::ERROR | 9;
    }
    // Filled with a pattern, so that a slice of what was not filled with
    // noughts is seen.
    // SAFETY: UE-2 -- the run just allocated.
    unsafe { ptr::write_bytes(at, 0xA5, count * PAGE) };
    let at = at as u64;
    fake(|fake| fake.allocated.insert(at, count));
    // SAFETY: UE-2 -- the caller's output pointer.
    unsafe { address.write(at) };
    SUCCESS
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn free_pages(address: u64, count: usize) -> Status {
    let known = fake(|fake| fake.allocated.remove(&address));
    if known != Some(count) {
        return NOT_FOUND;
    }
    fake(|fake| fake.freed.push((address, count)));
    // SAFETY: UE-2 -- a run allocated above, of that count.
    unsafe { std::alloc::dealloc(host(address) as *mut u8, layout(count)) };
    SUCCESS
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn install_protocol_interface(
    handle: *mut Handle,
    protocol: *const Guid,
    kind: u32,
    interface: *mut c_void,
) -> Status {
    assert_eq!(kind, 0, "EFI_NATIVE_INTERFACE");
    if let Some(refused) = refused_install() {
        return refused;
    }
    // SAFETY: UE-2 -- the caller's handle.
    let mut at = unsafe { handle.read() };
    // SAFETY: UE-2 -- the caller's protocol.
    let protocol = unsafe { protocol.read() };
    if at == Handle::NONE {
        at = Handle(Box::into_raw(Box::new(0u8)).cast());
    }
    // SAFETY: UE-2 -- the caller's handle.
    unsafe { handle.write(at) };
    fake(|fake| {
        fake.installs += 1;
        fake.installed
            .push((at.0 as usize, protocol, interface as usize));
    });
    SUCCESS
}

/// What the test's firmware answers an install with instead of success,
/// where it refuses this one.
fn refused_install() -> Option<Status> {
    fake(|fake| {
        fake.refused_installs
            .filter(|(from, _)| fake.installs >= *from)
            .map(|(_, status)| status)
    })
}

/// Whether the device path at `path` stands installed on some handle: the
/// initrd registered before the stub, or installed and not uninstalled.
fn standing(fake: &Fake, path: usize) -> bool {
    let count = |list: &[(usize, Guid, usize)]| {
        list.iter()
            .filter(|(_, protocol, interface)| *protocol == DEVICE_PATH && *interface == path)
            .count()
    };
    fake.registered || count(&fake.installed) > count(&fake.uninstalled)
}

/// The fixed form of `InstallMultipleProtocolInterfaces()` the test's fake
/// has: the handle, two pairs and the null that ends them.
// SAFETY: UE-11 -- the fake's own type, called only through the variadic
// slot it is put in (`system`), with these six pointers.
type FixedInstall = unsafe extern "efiapi" fn(
    *mut Handle,
    *const Guid,
    *mut c_void,
    *const Guid,
    *mut c_void,
    *const c_void,
) -> Status;

/// The fixed form of `UninstallMultipleProtocolInterfaces()` the test's
/// fake has.
// SAFETY: UE-11 -- as `FixedInstall`.
type FixedUninstall = unsafe extern "efiapi" fn(
    Handle,
    *const Guid,
    *mut c_void,
    *const Guid,
    *mut c_void,
    *const c_void,
) -> Status;

// SAFETY: UE-2, UE-11 -- the test's firmware's slot, called by the binding
// with two pairs and the null that ends them.
unsafe extern "efiapi" fn install_multiple_protocol_interfaces(
    handle: *mut Handle,
    first: *const Guid,
    first_interface: *mut c_void,
    second: *const Guid,
    second_interface: *mut c_void,
    end: *const c_void,
) -> Status {
    assert!(end.is_null(), "the pairs end in a null");
    if let Some(refused) = refused_install() {
        return refused;
    }
    // SAFETY: UE-2 -- the caller's first protocol.
    let first = unsafe { first.read() };
    // SAFETY: UE-2 -- the caller's second protocol.
    let second = unsafe { second.read() };
    let pairs = [
        (first, first_interface as usize),
        (second, second_interface as usize),
    ];
    if pairs.iter().any(|(protocol, interface)| {
        *protocol == DEVICE_PATH && fake(|fake| standing(fake, *interface))
    }) {
        return ALREADY_STARTED;
    }
    // SAFETY: UE-2 -- the caller's handle.
    let mut at = unsafe { handle.read() };
    if at == Handle::NONE {
        at = Handle(Box::into_raw(Box::new(0u8)).cast());
    }
    // SAFETY: UE-2 -- the caller's handle.
    unsafe { handle.write(at) };
    fake(|fake| {
        fake.installs += 1;
        for (protocol, interface) in pairs {
            fake.installed.push((at.0 as usize, protocol, interface));
        }
    });
    SUCCESS
}

// SAFETY: UE-2, UE-11 -- the test's firmware's slot, called by the binding
// with two pairs and the null that ends them.
unsafe extern "efiapi" fn uninstall_multiple_protocol_interfaces(
    handle: Handle,
    first: *const Guid,
    first_interface: *mut c_void,
    second: *const Guid,
    second_interface: *mut c_void,
    end: *const c_void,
) -> Status {
    assert!(end.is_null(), "the pairs end in a null");
    // SAFETY: UE-2 -- the caller's first protocol.
    let first = unsafe { first.read() };
    // SAFETY: UE-2 -- the caller's second protocol.
    let second = unsafe { second.read() };
    let pairs = [
        (first, first_interface as usize),
        (second, second_interface as usize),
    ];
    fake(|fake| {
        for (protocol, interface) in pairs {
            fake.uninstalled
                .push((handle.0 as usize, protocol, interface));
        }
    });
    SUCCESS
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn uninstall_protocol_interface(
    handle: Handle,
    protocol: *const Guid,
    interface: *mut c_void,
) -> Status {
    // SAFETY: UE-2 -- the caller's protocol.
    let protocol = unsafe { protocol.read() };
    fake(|fake| {
        fake.uninstalled
            .push((handle.0 as usize, protocol, interface as usize));
    });
    SUCCESS
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn handle_protocol(
    _handle: Handle,
    protocol: *const Guid,
    interface: *mut *mut c_void,
) -> Status {
    // SAFETY: UE-2 -- the caller's protocol.
    let protocol = unsafe { protocol.read() };
    let answer = fake(|fake| match protocol {
        LOADED_IMAGE => fake.loaded,
        DEVICE_PATH => fake.device_path,
        _ => None,
    });
    let Some(answer) = answer else {
        return UNSUPPORTED;
    };
    // SAFETY: UE-2 -- the caller's output.
    unsafe { interface.write(answer as *mut c_void) };
    SUCCESS
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn locate_device_path(
    protocol: *const Guid,
    path: *mut *const u8,
    device: *mut Handle,
) -> Status {
    // SAFETY: UE-2 -- the caller's protocol.
    let protocol = unsafe { protocol.read() };
    // SAFETY: UE-2 -- the caller's path.
    let at = unsafe { path.read() };
    assert_eq!(protocol, LOAD_FILE2);
    // SAFETY: UE-2 -- the caller's path: the vendor node whole.
    let node = unsafe { std::slice::from_raw_parts(at, 20) };
    assert_eq!(&node[..4], [4, 3, 20, 0]);
    // The handle that has the path: one registered before the stub, or
    // the last that installed it and has not uninstalled it.
    let found = fake(|fake| {
        if fake.registered {
            return Some(Handle(ptr::dangling_mut()));
        }
        let standing = |handle: usize| {
            let on = |list: &[(usize, Guid, usize)]| {
                list.iter()
                    .filter(|(at, protocol, _)| *at == handle && *protocol == LOAD_FILE2)
                    .count()
            };
            on(&fake.installed) > on(&fake.uninstalled)
        };
        fake.installed
            .iter()
            .rev()
            .find(|(handle, protocol, interface)| {
                *protocol == DEVICE_PATH && *interface == at as usize && standing(*handle)
            })
            .map(|(handle, _, _)| Handle(*handle as *mut c_void))
    });
    let Some(found) = found else {
        return NOT_FOUND;
    };
    // SAFETY: UE-2 -- within the caller's path, over its vendor node, to the end,
    // as a firmware does where a handle's path is the whole of it.
    let end = unsafe { at.add(20) };
    // SAFETY: UE-2 -- the caller's output.
    unsafe { path.write(end) };
    // SAFETY: UE-2 -- the caller's output.
    unsafe { device.write(found) };
    SUCCESS
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn hash_log_extend_event(
    _this: *mut Tcg2,
    flags: u64,
    data: u64,
    length: u64,
    event: *const u8,
) -> Status {
    assert_eq!(flags, 0);
    let length = usize::try_from(length).expect("a length of the host's");
    // SAFETY: UE-2 -- the caller's data, of its length.
    let hashed = unsafe { std::slice::from_raw_parts(host(data) as *const u8, length) }.to_vec();
    // SAFETY: UE-2 -- the event's size, its first four bytes, then the whole.
    let size = unsafe { event.cast::<u32>().read_unaligned() } as usize;
    // SAFETY: UE-2 -- as above.
    let recorded = unsafe { std::slice::from_raw_parts(event, size) }.to_vec();
    fake(|fake| {
        fake.measured.push((hashed, recorded));
        fake.tpm.unwrap_or(SUCCESS)
    })
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn set_memory_attributes(
    _this: *mut MemoryAttribute,
    base: u64,
    length: u64,
    attributes: u64,
) -> Status {
    fake(|fake| {
        fake.attributed.push((true, base, length, attributes));
        fake.refused_attributes.unwrap_or(SUCCESS)
    })
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn clear_memory_attributes(
    _this: *mut MemoryAttribute,
    base: u64,
    length: u64,
    attributes: u64,
) -> Status {
    fake(|fake| {
        fake.attributed.push((false, base, length, attributes));
        fake.refused_attributes.unwrap_or(SUCCESS)
    })
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn locate_protocol(
    protocol: *const Guid,
    registration: *mut c_void,
    interface: *mut *mut c_void,
) -> Status {
    assert!(registration.is_null());
    // SAFETY: UE-2 -- the caller's protocol.
    let protocol = unsafe { protocol.read() };
    let answer: Option<*mut c_void> = match protocol {
        TCG2 if fake(|fake| fake.tpm.is_some()) => Some(
            Box::into_raw(Box::new(Tcg2 {
                capability_and_log: [0; 2],
                hash_log_extend_event,
            }))
            .cast(),
        ),
        MEMORY_ATTRIBUTE if fake(|fake| fake.attributes) => Some(
            Box::into_raw(Box::new(MemoryAttribute {
                get: 0,
                set: set_memory_attributes,
                clear: clear_memory_attributes,
            }))
            .cast(),
        ),
        _ => None,
    };
    let Some(answer) = answer else {
        return NOT_FOUND;
    };
    // SAFETY: UE-2 -- the caller's output.
    unsafe { interface.write(answer) };
    SUCCESS
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn get_variable(
    name: *const u16,
    _vendor: *const Guid,
    attributes: *mut u32,
    size: *mut usize,
    data: *mut c_void,
) -> Status {
    assert!(attributes.is_null() && data.is_null());
    // SAFETY: UE-2 -- the caller's size.
    assert_eq!(unsafe { size.read() }, 0);
    let name = named(name);
    if fake(|fake| fake.variables.iter().any(|(set, ..)| *set == name)) {
        // SAFETY: UE-2 -- the caller's size.
        unsafe { size.write(16) };
        BUFFER_TOO_SMALL
    } else {
        NOT_FOUND
    }
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn set_variable(
    name: *const u16,
    vendor: *const Guid,
    attributes: u32,
    size: usize,
    data: *const c_void,
) -> Status {
    // SAFETY: UE-2 -- the caller's vendor.
    let vendor = unsafe { vendor.read() };
    // SAFETY: UE-2 -- the caller's data of its size.
    let data = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), size) }.to_vec();
    let name = named(name);
    fake(|fake| {
        if let Some(refused) = fake.refused_variables {
            return refused;
        }
        fake.variables.push((name, vendor.data1, attributes, data));
        SUCCESS
    })
}

// SAFETY: UE-2 -- the test's firmware's slot, called by the binding with what its section declares.
unsafe extern "efiapi" fn output_string(_this: *mut SimpleTextOutput, text: *const u16) -> Status {
    let text = named(text);
    fake(|fake| fake.said.push(text));
    SUCCESS
}

/// The code units of a UCS-2 string up to its nought.
fn named(text: *const u16) -> Vec<u16> {
    let mut units = Vec::new();
    for at in 0.. {
        // SAFETY: UE-2 -- within a string the binding ended with its nought.
        let unit = unsafe { text.add(at) };
        // SAFETY: UE-2 -- as above.
        let unit = unsafe { unit.read() };
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    units
}

/// A header of nothing.
fn header() -> TableHeader {
    TableHeader {
        signature: 0,
        revision: 0x0002_000B,
        header_size: 0,
        crc32: 0,
        reserved: 0,
    }
}

/// The test's firmware's system table, for the image handle `image`.
fn system() -> &'static SystemTable {
    let boot = Box::leak(Box::new(BootServices {
        hdr: header(),
        task_priority: [0; 2],
        allocate_pages,
        free_pages,
        memory_and_events: [0; 9],
        install_protocol_interface,
        reinstall_protocol_interface: 0,
        uninstall_protocol_interface,
        handle_protocol,
        notify_and_handles: [0; 3],
        locate_device_path,
        images_and_controllers: [0; 16],
        locate_protocol,
        // SAFETY: UE-11 -- a mismatch the host tests alone have: the slot
        // is variadic, as the firmware's function is, and the fake is of
        // the fixed form the binding calls it in (stable Rust defines no
        // variadic function), which Rust leaves undefined; on x86-64's
        // `efiapi` both pass these six pointers in the same registers and
        // stack slots, and no firmware is ever handed the fake.
        install_multiple_protocol_interfaces: unsafe {
            std::mem::transmute::<FixedInstall, super::InstallMultipleProtocolInterfaces>(
                install_multiple_protocol_interfaces,
            )
        },
        // SAFETY: UE-11 -- the same mismatch, as above.
        uninstall_multiple_protocol_interfaces: unsafe {
            std::mem::transmute::<FixedUninstall, super::UninstallMultipleProtocolInterfaces>(
                uninstall_multiple_protocol_interfaces,
            )
        },
    }));
    let runtime = Box::leak(Box::new(RuntimeServices {
        hdr: header(),
        time_and_mapping: [0; 6],
        get_variable,
        get_next_variable_name: 0,
        set_variable,
    }));
    let console = Box::leak(Box::new(SimpleTextOutput {
        reset: 0,
        output_string,
    }));
    Box::leak(Box::new(SystemTable {
        hdr: header(),
        firmware_vendor: ptr::null(),
        firmware_revision: 0,
        console_in_handle: Handle::NONE,
        con_in: 0,
        console_out_handle: Handle::NONE,
        con_out: console,
        standard_error_handle: Handle::NONE,
        standard_error: 0,
        runtime_services: runtime,
        boot_services: boot,
    }))
}

/// The loaded image of `image`, loaded from a device of the test's, with
/// no load options.
pub(crate) fn loaded_image(image: &mut [u8]) -> LoadedImage {
    LoadedImage {
        revision: 0x1000,
        parent_handle: Handle::NONE,
        system_table: ptr::null_mut(),
        device_handle: Handle(ptr::dangling_mut()),
        file_path: ptr::null(),
        reserved: ptr::null_mut(),
        load_options_size: 0,
        load_options: ptr::null(),
        image_base: image.as_mut_ptr().cast(),
        image_size: image.len() as u64,
        image_code_type: 1,
        image_data_type: 2,
        unload: 0,
    }
}

/// The tables of [`system`], for an image of the test's.
pub(crate) fn tables() -> Tables {
    // SAFETY: UE-1 -- the test's own system table, whole and leaked.
    unsafe { Tables::of(Handle(ptr::dangling_mut()), system()) }.expect("whole tables")
}

/// Verifies: UE-3. Technique: a review of every slot called. Oracle: UEFI
/// 2.11 sections 4.2 to 4.5 (the two multiple installs' slots after
/// `LocateProtocol`), 9.1.1, 12.4.1, 13.2.1, 37.7.1 and the TCG EFI
/// Protocol Specification 6.2 -- each slot at the byte offset its
/// position gives it on x86-64, eight bytes a slot after a header of
/// twenty-four.
#[test]
fn every_slot_called_is_at_the_offset_the_specification_gives_it() {
    assert_eq!(size_of::<TableHeader>(), 24);
    assert_eq!(offset_of!(SystemTable, con_out), 64);
    assert_eq!(offset_of!(SystemTable, runtime_services), 88);
    assert_eq!(offset_of!(SystemTable, boot_services), 96);
    assert_eq!(offset_of!(BootServices, allocate_pages), 24 + 2 * 8);
    assert_eq!(offset_of!(BootServices, free_pages), 24 + 3 * 8);
    assert_eq!(
        offset_of!(BootServices, install_protocol_interface),
        24 + 13 * 8
    );
    assert_eq!(
        offset_of!(BootServices, uninstall_protocol_interface),
        24 + 15 * 8
    );
    assert_eq!(offset_of!(BootServices, handle_protocol), 24 + 16 * 8);
    assert_eq!(offset_of!(BootServices, locate_device_path), 24 + 20 * 8);
    assert_eq!(offset_of!(BootServices, locate_protocol), 24 + 37 * 8);
    assert_eq!(
        offset_of!(BootServices, install_multiple_protocol_interfaces),
        24 + 38 * 8
    );
    assert_eq!(
        offset_of!(BootServices, uninstall_multiple_protocol_interfaces),
        24 + 39 * 8
    );
    assert_eq!(offset_of!(RuntimeServices, get_variable), 24 + 6 * 8);
    assert_eq!(offset_of!(RuntimeServices, set_variable), 24 + 8 * 8);
    assert_eq!(offset_of!(SimpleTextOutput, output_string), 8);
    assert_eq!(offset_of!(LoadedImage, load_options_size), 48);
    assert_eq!(offset_of!(LoadedImage, load_options), 56);
    assert_eq!(offset_of!(LoadedImage, image_base), 64);
    assert_eq!(offset_of!(LoadedImage, image_size), 72);
    assert_eq!(size_of::<LoadedImage>(), 96);
    assert_eq!(offset_of!(LoadFile2, load_file), 0);
    assert_eq!(offset_of!(Tcg2, hash_log_extend_event), 16);
    assert_eq!(offset_of!(MemoryAttribute, set), 8);
    assert_eq!(offset_of!(MemoryAttribute, clear), 16);
    assert_eq!(size_of::<Guid>(), 16);
    assert_eq!(size_of::<super::InitrdPath>(), 24);
    assert_eq!(size_of::<Slot>(), 8);
    assert_eq!({ INITRD_PATH.guid }, LINUX_INITRD_MEDIA);
}

/// Verifies: UE-1. Technique: partition -- a whole system table, one with
/// each service table null, and one without a console. Oracle: UEFI 2.11
/// section 4.3 -- a firmware's system table names its boot and runtime
/// services, and its console where the machine has one; the tables are
/// made of one with both services alone, and without a console say
/// nothing.
#[test]
fn tables_are_made_of_a_whole_system_table_alone() {
    let whole = system();
    // SAFETY: UE-1 -- null.
    assert!(unsafe { Tables::of(Handle::NONE, ptr::null()) }.is_none());
    for cut in 0..2 {
        let mut broken = SystemTable { ..*whole };
        match cut {
            0 => broken.boot_services = ptr::null_mut(),
            _ => broken.runtime_services = ptr::null_mut(),
        }
        // SAFETY: UE-1 -- the test's table, a table the stub reads null.
        let tables = unsafe { Tables::of(Handle::NONE, &raw const broken) };
        assert!(tables.is_none(), "{cut}");
    }
    let headless = Box::leak(Box::new(SystemTable {
        con_out: ptr::null_mut(),
        ..*whole
    }));
    // SAFETY: UE-1 -- the test's table, without a console.
    let without = unsafe { Tables::of(Handle::NONE, headless) }.expect("tables");
    assert_eq!(without.output_string(&ucs2("unseen")), UNSUPPORTED);
    let tables = tables();
    assert_eq!(tables.image, Handle(ptr::dangling_mut()));
}

/// Verifies: UE-2. Technique: partition -- each call with what it is to
/// be handed, and a string without its nought. Oracle: UEFI 2.11 sections
/// 12.4.3, 8.2.1 and 8.2.3 -- strings end in their nought, a variable's
/// size asked alone answers `EFI_BUFFER_TOO_SMALL` where it is set.
#[test]
fn every_call_is_handed_what_its_section_declares() {
    let tables = tables();
    assert_eq!(tables.output_string(&ucs2("said")), SUCCESS);
    assert_eq!(tables.output_string(&[0x41]), INVALID_PARAMETER);
    let name = ucs2("StubInfo");
    let vendor = Guid {
        data1: 7,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
    assert!(!tables.variable_is_set(&name, &vendor));
    assert_eq!(tables.set_variable(&name, &vendor, 6, b"xy"), SUCCESS);
    assert!(tables.variable_is_set(&name, &vendor));
    assert!(!tables.variable_is_set(&[0x41], &vendor));
    assert_eq!(
        tables.set_variable(&[0x41], &vendor, 6, b""),
        INVALID_PARAMETER
    );
    fake(|fake| {
        assert_eq!(fake.said, [ucs2("said")[..4].to_vec()]);
        assert_eq!(
            fake.variables,
            [(ucs2("StubInfo")[..8].to_vec(), 7, 6, b"xy".to_vec())]
        );
    });
    assert!(!tables.initrd_registered());
    fake(|fake| fake.registered = true);
    assert!(tables.initrd_registered());
}

/// Verifies: UE-4. Technique: scenario. Oracle: UEFI 2.11 section 7.2 --
/// pages of four kilobytes at the address answered, the caller's until it
/// frees them by their count; every byte seen as nought before it is read.
#[test]
fn pages_are_the_caller_s_filled_with_noughts_and_freed_by_their_count() {
    let tables = tables();
    let mut pages = tables.allocate_pages(super::LOADER_CODE, 3).expect("pages");
    assert_eq!(pages.len(), 3 * PAGE);
    assert!(pages.bytes().iter().all(|byte| *byte == 0));
    pages.bytes()[5] = 9;
    let address = pages.address();
    assert_eq!(address % PAGE as u64, 0);
    drop(pages);
    fake(|fake| assert_eq!(fake.freed, [(address, 3)]));
    // More pages than an address reaches: refused, the firmware not asked.
    let overflowing = tables.allocate_pages(super::LOADER_CODE, usize::MAX / PAGE + 1);
    assert_eq!(overflowing.err(), Some(INVALID_PARAMETER));
    fake(|fake| assert!(fake.allocated.is_empty()));
}

/// Verifies: UE-5, UE-6, UE-10. Technique: partition -- ranges within the
/// image and past it, load options given and none. Oracle: UEFI 2.11
/// section 9.1.1 -- `ImageSize` bytes from `ImageBase`, `LoadOptionsSize`
/// bytes at `LoadOptions`; the headers as long as `SizeOfHeaders` says.
#[test]
fn the_loaded_image_is_read_within_itself_and_its_options_by_their_length() {
    let image: &'static mut [u8] = Box::leak(vec![0u8; 0x2000].into_boxed_slice());
    image[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    image[0x40 + 24 + 60..0x40 + 24 + 64].copy_from_slice(&0x400u32.to_le_bytes());
    image[0x1000] = 0x77;
    let options: &'static [u8] = b"@\x001\0";
    let loaded = Box::leak(Box::new(LoadedImage {
        load_options_size: 4,
        load_options: options.as_ptr().cast(),
        ..loaded_image(image)
    }));
    fake(|fake| fake.loaded = Some(ptr::from_mut(loaded) as usize));
    let tables = tables();
    let read = tables.loaded_image().expect("the image's");
    assert_eq!(read.load_options(), options);
    assert_eq!(read.size(), 0x2000);
    assert_eq!(read.memory(0x1000..0x1001), Some(&[0x77u8][..]));
    assert_eq!(read.memory(0x1fff..0x2001), None);
    assert_eq!(read.headers().map(<[u8]>::len), Some(0x400));
    assert_eq!(read.device(), Handle(ptr::dangling_mut()));
    assert!(read.loaded.file_path.is_null());
    // Its options said to be none: none read, whatever the pointer says.
    let without = Box::leak(Box::new(LoadedImage {
        load_options_size: 0,
        load_options: options.as_ptr().cast(),
        ..loaded_image(image)
    }));
    fake(|fake| fake.loaded = Some(ptr::from_mut(without) as usize));
    let read = tables.loaded_image().expect("the image's");
    assert_eq!(read.load_options(), b"");
    // No loaded image: none read.
    fake(|fake| fake.loaded = None);
    assert!(tables.loaded_image().is_none());
}

/// Verifies: UE-6, UE-10. Technique: partition, boundary -- no path, a
/// disk's path to its end, a node shorter than its header, a path whose
/// end node ends at the bound, one whose nodes end two bytes short of it
/// with no end, one whose end never comes. Oracle: UEFI 2.11 section
/// 10.3.1 -- each node its header's length long, the path ended by the
/// node 0x7f, 0xff; nothing read past the end or past
/// [`DEVICE_PATH_MOST`] bytes.
#[test]
fn a_device_path_is_read_node_by_node_to_its_end() {
    let tables = tables();
    assert_eq!(tables.device_path(Handle::NONE), None);
    // A hard drive node of 42 bytes, the end, and a byte past it.
    let mut path = vec![4, 1, 42, 0];
    path.resize(42, 0xAB);
    path.extend_from_slice(&[0x7F, 0xFF, 4, 0, 0xEE]);
    let path: &'static [u8] = Box::leak(path.into_boxed_slice());
    fake(|fake| fake.device_path = Some(path.as_ptr() as usize));
    assert_eq!(tables.device_path(Handle::NONE), Some(&path[..46]));
    let short: &'static [u8] = &[4, 1, 2, 0, 0x7F, 0xFF, 4, 0];
    fake(|fake| fake.device_path = Some(short.as_ptr() as usize));
    assert_eq!(tables.device_path(Handle::NONE), None);
    // A path at the bound: its end node's last byte the last one read.
    let mut at_most = [6u8, 1, 6, 0, 0, 0].to_vec();
    at_most.extend([1u8, 1, 4, 0].repeat((DEVICE_PATH_MOST - 6 - 4) / 4 - 1));
    at_most.extend([1u8, 1, 6, 0, 0, 0]);
    at_most.extend([0x7F, 0xFF, 4, 0]);
    assert_eq!(at_most.len(), DEVICE_PATH_MOST);
    let at_most: &'static [u8] = Box::leak(at_most.into_boxed_slice());
    fake(|fake| fake.device_path = Some(at_most.as_ptr() as usize));
    assert_eq!(tables.device_path(Handle::NONE), Some(at_most));
    // Nodes ending two bytes short of the bound, and no end: no header
    // read past the bound (the sanitizers' run of these tests sees any
    // byte read past this allocation).
    let mut short_of = [6u8, 1, 6, 0, 0, 0].to_vec();
    short_of.extend([1u8, 1, 4, 0].repeat((DEVICE_PATH_MOST - 2 - 6) / 4));
    assert_eq!(short_of.len(), DEVICE_PATH_MOST - 2);
    let short_of: &'static [u8] = Box::leak(short_of.into_boxed_slice());
    fake(|fake| fake.device_path = Some(short_of.as_ptr() as usize));
    assert_eq!(tables.device_path(Handle::NONE), None);
    let endless: &'static [u8] = Box::leak(
        [1u8, 1, 4, 0]
            .repeat(DEVICE_PATH_MOST / 4 + 1)
            .into_boxed_slice(),
    );
    fake(|fake| fake.device_path = Some(endless.as_ptr() as usize));
    assert_eq!(tables.device_path(Handle::NONE), None);
}

/// Verifies: UE-6. Technique: partition -- a TPM, one that refuses, none;
/// the memory attribute protocol and none. Oracle: the TCG EFI Protocol
/// Specification, section 6.6.5; UEFI 2.11 section 37.7.
#[test]
fn a_protocol_is_reached_where_it_is_installed_and_answers_as_it_does() {
    let tables = tables();
    assert_eq!(tables.hash_log_extend_event(b"data", b"event"), None);
    assert!(tables.memory_attribute().is_none());
    fake(|fake| {
        fake.tpm = Some(SUCCESS);
        fake.attributes = true;
    });
    let event = super::super::tcg2_event(11, 13, b".linux\0");
    assert_eq!(
        tables.hash_log_extend_event(b"kernel", &event),
        Some(SUCCESS)
    );
    fake(|fake| fake.tpm = Some(super::SECURITY_VIOLATION));
    assert_eq!(
        tables.hash_log_extend_event(b"kernel", &event),
        Some(super::SECURITY_VIOLATION)
    );
    fake(|fake| assert_eq!(fake.measured[0], (b"kernel".to_vec(), event.clone())));
    let attributes = tables.memory_attribute().expect("installed");
    assert_eq!(
        attributes.set(0x1000, 0x2000, super::NOT_EXECUTABLE),
        SUCCESS
    );
    assert_eq!(attributes.clear(0x1000, 0x1000, super::READ_ONLY), SUCCESS);
    fake(|fake| {
        assert_eq!(
            fake.attributed,
            [
                (true, 0x1000, 0x2000, super::NOT_EXECUTABLE),
                (false, 0x1000, 0x1000, super::READ_ONLY)
            ]
        );
    });
}

/// Verifies: UE-7, UE-11. Technique: partition -- the size asked with no
/// buffer, a buffer too small, a buffer whole, `BootPolicy` true, no size;
/// a registration, a second while it stands, one after a program's
/// before, one the firmware refuses. Oracle: UEFI 2.11 section 13.2.2 --
/// `EFI_BUFFER_TOO_SMALL` and the size, then the file whole; sections
/// 7.3.16 and 7.3.17 -- the initrd's path and `LoadFile2` installed on one
/// handle in one call of two pairs and the null that ends them, taken
/// back in one, and a path some handle has already refused
/// (`EFI_ALREADY_STARTED`).
#[test]
fn the_initrd_is_served_through_load_file2_and_taken_back() {
    let parts: [&[u8]; 2] = [b"abcde", b"fgh"];
    let initrd = atomos_stub::initrd::Initrd::of(&parts);
    let mut file = InitrdFile::of(&initrd);
    let load = file.protocol.load_file;
    // The whole file, as the registration installs it (UE-7).
    let this = ptr::from_mut(&mut file).cast::<LoadFile2>();
    let mut size = 0usize;
    // SAFETY: UE-7 -- the file's own protocol.
    let status = unsafe { load(this, ptr::null(), 0, &raw mut size, ptr::null_mut()) };
    assert_eq!((status, size), (BUFFER_TOO_SMALL, 11));
    let mut buffer = vec![0xFFu8; 11];
    size = 4;
    // SAFETY: UE-7 -- as above.
    let status = unsafe {
        load(
            this,
            ptr::null(),
            0,
            &raw mut size,
            buffer.as_mut_ptr().cast(),
        )
    };
    assert_eq!((status, size), (BUFFER_TOO_SMALL, 11));
    // SAFETY: UE-7 -- as above, a buffer of the size.
    let status = unsafe {
        load(
            this,
            ptr::null(),
            0,
            &raw mut size,
            buffer.as_mut_ptr().cast(),
        )
    };
    assert_eq!(
        (status, buffer.as_slice()),
        (SUCCESS, &b"abcde\0\0\0fgh"[..])
    );
    // SAFETY: UE-7 -- as above.
    let status = unsafe { load(this, ptr::null(), 1, &raw mut size, ptr::null_mut()) };
    assert_eq!(status, UNSUPPORTED);
    // SAFETY: UE-7 -- as above.
    let status = unsafe { load(this, ptr::null(), 0, ptr::null_mut(), ptr::null_mut()) };
    assert_eq!(status, INVALID_PARAMETER);
    // SAFETY: UE-7 -- no protocol at all.
    let status = unsafe {
        load(
            ptr::null_mut(),
            ptr::null(),
            0,
            &raw mut size,
            ptr::null_mut(),
        )
    };
    assert_eq!(status, INVALID_PARAMETER);
    let tables = tables();
    let registered = tables.register_initrd(&mut file).expect("registered");
    // The initrd the kernel would load is the one on its handle.
    assert_eq!(tables.initrd_handle(), Some(registered.handle()));
    // A second registration while the first stands: the path refused.
    let mut again = InitrdFile::of(&initrd);
    assert_eq!(
        tables.register_initrd(&mut again).err(),
        Some(ALREADY_STARTED)
    );
    drop(registered);
    assert_eq!(tables.initrd_handle(), None, "taken back, none registered");
    fake(|fake| {
        let installed: Vec<Guid> = fake.installed.iter().map(|(_, guid, _)| *guid).collect();
        assert_eq!(installed, [DEVICE_PATH, LOAD_FILE2]);
        let handles: Vec<usize> = fake.installed.iter().map(|(handle, ..)| *handle).collect();
        assert_eq!(handles[0], handles[1], "one handle");
        assert_eq!(
            fake.uninstalled, fake.installed,
            "both taken back, from the handle they were installed on"
        );
        fake.installed.clear();
        fake.uninstalled.clear();
        // An initrd registered by a program started before: refused.
        fake.registered = true;
    });
    assert_eq!(
        tables.register_initrd(&mut file).err(),
        Some(ALREADY_STARTED)
    );
    // The firmware refusing: nothing installed, and nothing to take back.
    fake(|fake| {
        fake.registered = false;
        fake.refused_installs = Some((0, UNSUPPORTED));
    });
    assert_eq!(tables.register_initrd(&mut file).err(), Some(UNSUPPORTED));
    fake(|fake| assert!(fake.installed.is_empty() && fake.uninstalled.is_empty()));
}

/// The kernel of [`the_kernel_is_called_with_its_own_image_and_the_system_table`].
// SAFETY: UE-8 -- the test's kernel entry, called by the binding as a kernel's is.
unsafe extern "efiapi" fn kernel(image: Handle, system: *mut SystemTable) -> Status {
    fake(|fake| fake.entered = Some((image.0 as usize, system as usize)));
    0x55
}

/// Verifies: UE-8. Technique: scenario. Oracle: UEFI 2.11 section 4.1.1
/// -- the entry called with the handle its loaded image is installed on
/// and the system table, the image taken back once it returns; an entry
/// past the kernel's memory is not called.
#[test]
fn the_kernel_is_called_with_its_own_image_and_the_system_table() {
    let tables = tables();
    let pages = Pages {
        start: (kernel as *const ()).cast_mut().cast::<u8>(),
        count: 1,
        boot: tables.boot,
    };
    let mut loaded = LoadedImage {
        revision: 0x1000,
        parent_handle: Handle::NONE,
        system_table: tables.system(),
        device_handle: Handle::NONE,
        file_path: ptr::null(),
        reserved: ptr::null_mut(),
        load_options_size: 0,
        load_options: ptr::null(),
        image_base: ptr::null_mut(),
        image_size: 0,
        image_code_type: 1,
        image_data_type: 2,
        unload: 0,
    };
    assert_eq!(
        tables.start_kernel(&pages, PAGE, &mut loaded),
        super::LOAD_ERROR
    );
    // Its loaded image's install refused: the entry not called.
    fake(|fake| fake.refused_installs = Some((0, UNSUPPORTED)));
    assert_eq!(tables.start_kernel(&pages, 0, &mut loaded), UNSUPPORTED);
    fake(|fake| {
        assert!(fake.entered.is_none());
        fake.refused_installs = None;
    });
    assert_eq!(tables.start_kernel(&pages, 0, &mut loaded), 0x55);
    // The function is no run of the firmware's: not freed as one.
    std::mem::forget(pages);
    fake(|fake| {
        let (handle, system) = fake.entered.expect("entered");
        assert_eq!(system, tables.system() as usize);
        assert_eq!(fake.installed.len(), 1);
        assert_eq!(fake.installed[0].0, handle);
        assert_eq!(fake.installed[0].1, LOADED_IMAGE);
        assert_eq!(fake.uninstalled, fake.installed);
    });
}

/// Verifies: UE-9. Technique: partition -- before the entry, an alignment
/// a page holds and one it does not. Oracle: UEFI 2.11 section 7.2 and
/// `GlobalAlloc`'s contract -- null where it cannot serve the layout,
/// whole pages otherwise, freed by the same count.
#[test]
fn the_allocator_serves_whole_pages_after_the_entry_alone() {
    use core::alloc::{GlobalAlloc as _, Layout};
    let small = Layout::from_size_align(10, 8).expect("a layout");
    let allocator = Allocator::new();
    // SAFETY: UE-9 -- a layout of ten bytes; null is its answer before the entry.
    assert!(unsafe { allocator.alloc(small) }.is_null());
    // SAFETY: UE-9 -- before the entry nothing was handed out, and nothing
    // is handed back.
    unsafe { allocator.dealloc(ptr::dangling_mut(), small) };
    let tables = tables();
    allocator.serve(&tables);
    super::serve(&tables);
    // SAFETY: UE-9 -- as above.
    let at = unsafe { allocator.alloc(small) };
    assert!(!at.is_null());
    assert_eq!(at as usize % PAGE, 0);
    let huge = Layout::from_size_align(10, 2 * PAGE).expect("a layout");
    // SAFETY: UE-9 -- as above.
    assert!(unsafe { allocator.alloc(huge) }.is_null());
    fake(|fake| fake.refused_pages = Some(UNSUPPORTED));
    // SAFETY: UE-9 -- as above; the firmware's refusal answered by null.
    assert!(unsafe { allocator.alloc(small) }.is_null());
    fake(|fake| fake.refused_pages = None);
    // SAFETY: UE-9 -- what `alloc` answered, by its layout.
    unsafe { allocator.dealloc(at, small) };
    fake(|fake| assert_eq!(fake.freed, [(at as u64, 1)]));
    assert!(
        fake(|fake| fake.allocated.is_empty()),
        "the pages given back"
    );
}

/// Verifies: UE-1. Technique: partition -- no system table, and the test's
/// firmware, which names no loaded image of the program. Oracle: UEFI 2.11
/// section 4.1.1 -- an entry answers with a status: a system table that
/// is none is a parameter refused, and a program that cannot read itself
/// is not loaded.
#[test]
fn the_entry_answers_the_firmware_with_a_status() {
    // SAFETY: UE-1 -- null.
    let none = unsafe { super::efi_main(Handle::NONE, ptr::null()) };
    assert_eq!(none, INVALID_PARAMETER);
    // SAFETY: UE-1 -- the test's system table, whole.
    let unloaded = unsafe { super::efi_main(Handle(ptr::dangling_mut()), system()) };
    assert_eq!(unloaded, super::LOAD_ERROR);
}
