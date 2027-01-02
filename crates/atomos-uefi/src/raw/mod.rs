// SPDX-License-Identifier: Apache-2.0

//! The calls and tables of the UEFI firmware's interface that atomos's own
//! stub makes and reads, and the only module of this crate that may say
//! `unsafe`: the grant of D-20270101-0915 under D-20261227-1526-33
//! (CONTRIBUTING §3, "The firmware's interface") -- for the calls and
//! tables of the firmware interface alone, each wrapped, fuzzed on the
//! structures read from firmware.
//!
//! Every declaration is written by hand from the specification it cites,
//! UEFI 2.11 (section numbers as printed there), the TCG EFI Protocol
//! Specification (family 2.0, level 00 revision 00.13) for `EFI_TCG2` and
//! the Linux kernel's initrd media GUID: the firmware is no library whose
//! headers a generator reads. A table is declared whole up to the last
//! slot called, in the specification's order; a slot not called is an
//! opaque word ([`Slot`]), so that no function of the firmware is callable
//! here that the stub does not call. Each function below makes one call,
//! or reads one table, and no function here is `unsafe` to call: what each
//! call needs is held by the types it takes. The preconditions are named
//! once, here, so that each `SAFETY:` comment says only which it relies on,
//! and each has a test that names it.
//!
//! - **UE-1** The image handle and the system table the firmware hands the
//!   entry are its own and live while its boot services run, which is for
//!   the whole life of the stub: nothing here calls `ExitBootServices()`
//!   (UEFI 2.11 section 4.1). [`Tables`] is made from them once, with the
//!   system table and its boot and runtime services checked against null --
//!   a console too where it names one, which a machine without a screen
//!   may not -- and every table read through it is read through
//!   references to those the firmware keeps.
//! - **UE-2** Every slot called is a function of the ABI the specification
//!   gives its tables, `efiapi`, with the parameters its section declares,
//!   in that order: each pointer handed in points at what the parameter
//!   names and lives until the call returns, and each output pointer is
//!   written by the firmware before it returns `EFI_SUCCESS` alone.
//! - **UE-3** Every table and protocol is laid out as its section declares
//!   it (`#[repr(C)]`, `packed` where the specification packs it), each
//!   slot at the offset its position gives it: a test holds each offset
//!   called to the specification's.
//! - **UE-4** Pages `AllocatePages()` answered with are the caller's alone
//!   until they are handed to `FreePages()` or to the kernel: `count`
//!   pages of [`PAGE`] bytes at the address it wrote. They are filled with
//!   noughts through the pointer before any slice of them is made.
//! - **UE-5** The loaded image's headers, from `ImageBase`, and every
//!   section of it that is not [`atomos_pe::WRITABLE`] are written by
//!   nobody while the stub runs: the firmware wrote them before it started
//!   the image, and the program writes its own writable sections alone,
//!   which no slice here covers. Each slice made of them lies within
//!   `ImageSize` bytes from `ImageBase`.
//! - **UE-6** A protocol interface `HandleProtocol()` or `LocateProtocol()`
//!   answered with is the firmware's, of the protocol asked for, and lives
//!   while its handle does: the stub uninstalls none but its own.
//! - **UE-7** The `LoadFile2` the stub installs is the first field of an
//!   [`InitrdFile`], so that the `This` the firmware hands its function is
//!   that file; the file and the initrd it refers to live until the stub
//!   uninstalls it, after the kernel returned, and the kernel calls it
//!   from the same thread, before `ExitBootServices()`.
//! - **UE-8** The kernel's entry is called with a handle the stub installed
//!   the kernel's `EFI_LOADED_IMAGE_PROTOCOL` on, and the system table; the
//!   memory it is in holds the kernel as its plan laid it, and the entry
//!   lies in a section of its code (`atomos_stub::kernel::plan`).
//! - **UE-9** The allocator hands out whole pages of `AllocatePages()` for
//!   every layout whose alignment a page holds, and frees them by the same
//!   count; it refuses -- a null pointer -- any other, and any request
//!   before the entry handed it the boot services.
//! - **UE-10** A structure read from the firmware's memory -- the loaded
//!   image's load options, the device path of the device it was loaded
//!   from -- is read through a pointer to the specification's structure,
//!   copied, or as a slice of the length the structure itself gives, once:
//!   a device path node by node, by each node's header, to the node that
//!   ends it, within [`DEVICE_PATH_MOST`] bytes; what it holds is then read
//!   by the safe readers, fuzzed as a structure read from firmware.
//! - **UE-11** `InstallMultipleProtocolInterfaces()` and
//!   `UninstallMultipleProtocolInterfaces()`, which the specification
//!   declares variadic (sections 7.3.16 and 7.3.17), are declared variadic
//!   as it declares them, and called with the handle, two protocols each
//!   with its interface, and the null that ends them: six pointers, each
//!   of the type its place in the list names, live for the call.
//!
//! Where these references resolve: the UEFI Specification 2.11 (UEFI
//! Forum, 2024) at uefi.org, the TCG EFI Protocol Specification at
//! trustedcomputinggroup.org.

// The one place this crate lifts the lint, and the reason §3 names this directory.
#![expect(
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3 in this crate, worded as it words it and as its CI stage counts it"
)]
#![allow(unsafe_code)] // §3, D-20270101-0915: the calls and tables of the UEFI firmware interface, and nothing beyond them.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;

/// `EFI_PAGE_SIZE` (UEFI 2.11 section 7.2): what `AllocatePages()` counts
/// in.
pub(crate) const PAGE: usize = 4096;

/// `EFI_HANDLE` (section 2.3.1): a firmware's handle, opaque.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct Handle(*mut c_void);

impl Handle {
    /// No handle: `NULL`, where a call is to make one.
    pub(crate) const NONE: Self = Self(ptr::null_mut());
}

/// `EFI_STATUS` (section 2.3.1, Appendix D): success, or an error with the
/// high bit set.
pub(crate) type Status = usize;

/// The high bit of an error's status (Appendix D).
const ERROR: Status = 1 << (usize::BITS - 1);

/// `EFI_SUCCESS`.
pub(crate) const SUCCESS: Status = 0;

/// `EFI_LOAD_ERROR`.
pub(crate) const LOAD_ERROR: Status = ERROR | 1;

/// `EFI_INVALID_PARAMETER`.
pub(crate) const INVALID_PARAMETER: Status = ERROR | 2;

/// `EFI_UNSUPPORTED`.
pub(crate) const UNSUPPORTED: Status = ERROR | 3;

/// `EFI_BUFFER_TOO_SMALL`.
pub(crate) const BUFFER_TOO_SMALL: Status = ERROR | 5;

/// `EFI_VOLUME_FULL`: from `HashLogExtendEvent()`, the PCR extended and
/// the event not logged, the log being full (TCG EFI Protocol
/// Specification, section 6.6.5).
pub(crate) const VOLUME_FULL: Status = ERROR | 0x0B;

/// `EFI_ALREADY_STARTED`: from `InstallMultipleProtocolInterfaces()`, a
/// device path some handle has already (section 7.3.16).
pub(crate) const ALREADY_STARTED: Status = ERROR | 0x14;

/// `EFI_SECURITY_VIOLATION`.
pub(crate) const SECURITY_VIOLATION: Status = ERROR | 0x1A;

/// `EFI_GUID` (section 2.3.1, Appendix A): its fields, the first three
/// little-endian as every field of the interface is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub(crate) struct Guid {
    /// The first group.
    pub(crate) data1: u32,
    /// The second group.
    pub(crate) data2: u16,
    /// The third group.
    pub(crate) data3: u16,
    /// The last two groups' eight bytes, as written.
    pub(crate) data4: [u8; 8],
}

/// `EFI_LOADED_IMAGE_PROTOCOL_GUID` (section 9.1.1).
pub(crate) const LOADED_IMAGE: Guid = Guid {
    data1: 0x5B1B_31A1,
    data2: 0x9562,
    data3: 0x11D2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

/// `EFI_DEVICE_PATH_PROTOCOL_GUID` (section 10.2).
pub(crate) const DEVICE_PATH: Guid = Guid {
    data1: 0x0957_6E91,
    data2: 0x6D3F,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

/// `EFI_LOAD_FILE2_PROTOCOL_GUID` (section 13.2).
pub(crate) const LOAD_FILE2: Guid = Guid {
    data1: 0x4006_C0C1,
    data2: 0xFCB3,
    data3: 0x403E,
    data4: [0x99, 0x6D, 0x4A, 0x6C, 0x87, 0x24, 0xE0, 0x6D],
};

/// `EFI_MEMORY_ATTRIBUTE_PROTOCOL_GUID` (section 37.7).
pub(crate) const MEMORY_ATTRIBUTE: Guid = Guid {
    data1: 0xF456_0CF6,
    data2: 0x40EC,
    data3: 0x4B4A,
    data4: [0xA1, 0x92, 0xBF, 0x1D, 0x57, 0xD0, 0xB1, 0x89],
};

/// `EFI_TCG2_PROTOCOL_GUID` (TCG EFI Protocol Specification, section 6.1).
pub(crate) const TCG2: Guid = Guid {
    data1: 0x607F_766C,
    data2: 0x7455,
    data3: 0x42BE,
    data4: [0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F],
};

/// `LINUX_EFI_INITRD_MEDIA_GUID`: the vendor media device path the Linux
/// kernel's EFI stub loads its initrd from through `LoadFile2` (Linux 6.12
/// `include/linux/efi.h`, the GUID as a fact).
pub(crate) const LINUX_INITRD_MEDIA: Guid = Guid {
    data1: 0x5568_E427,
    data2: 0x68FC,
    data3: 0x4F3D,
    data4: [0xAC, 0x74, 0xCA, 0x55, 0x52, 0x31, 0xCC, 0x68],
};

/// A slot of a table the stub does not call: a function of the firmware's
/// it never reaches, a word of the table's layout alone.
pub(crate) type Slot = usize;

/// `EFI_TABLE_HEADER` (section 4.2).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub(crate) struct TableHeader {
    /// `Signature`.
    pub(crate) signature: u64,
    /// `Revision`.
    pub(crate) revision: u32,
    /// `HeaderSize`.
    pub(crate) header_size: u32,
    /// `CRC32`.
    pub(crate) crc32: u32,
    /// `Reserved`.
    pub(crate) reserved: u32,
}

/// `EFI_SYSTEM_TABLE` (section 4.3).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub(crate) struct SystemTable {
    /// `Hdr`.
    pub(crate) hdr: TableHeader,
    /// `FirmwareVendor`.
    pub(crate) firmware_vendor: *const u16,
    /// `FirmwareRevision`.
    pub(crate) firmware_revision: u32,
    /// `ConsoleInHandle`.
    pub(crate) console_in_handle: Handle,
    /// `ConIn`.
    pub(crate) con_in: Slot,
    /// `ConsoleOutHandle`.
    pub(crate) console_out_handle: Handle,
    /// `ConOut`.
    pub(crate) con_out: *mut SimpleTextOutput,
    /// `StandardErrorHandle`.
    pub(crate) standard_error_handle: Handle,
    /// `StdErr`.
    pub(crate) standard_error: Slot,
    /// `RuntimeServices`.
    pub(crate) runtime_services: *mut RuntimeServices,
    /// `BootServices`.
    pub(crate) boot_services: *mut BootServices,
}

/// `EFI_ALLOCATE_PAGES` (section 7.2).
// rustfmt drops a comment inside an alias; the one `unsafe` needs it above.
#[rustfmt::skip]
pub(crate) type AllocatePages =
    // SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
    // arguments its section declares, called by this module's wrappers alone.
    unsafe extern "efiapi" fn(kind: u32, memory: u32, pages: usize, address: *mut u64) -> Status;

/// `EFI_FREE_PAGES` (section 7.2).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type FreePages = unsafe extern "efiapi" fn(address: u64, pages: usize) -> Status;

/// `EFI_INSTALL_PROTOCOL_INTERFACE` (section 7.3.2).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type InstallProtocolInterface = unsafe extern "efiapi" fn(
    handle: *mut Handle,
    protocol: *const Guid,
    kind: u32,
    interface: *mut c_void,
) -> Status;

/// `EFI_UNINSTALL_PROTOCOL_INTERFACE` (section 7.3.3).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type UninstallProtocolInterface = unsafe extern "efiapi" fn(
    handle: Handle,
    protocol: *const Guid,
    interface: *mut c_void,
) -> Status;

/// `EFI_HANDLE_PROTOCOL` (section 7.3.7).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type HandleProtocol = unsafe extern "efiapi" fn(
    handle: Handle,
    protocol: *const Guid,
    interface: *mut *mut c_void,
) -> Status;

/// `EFI_LOCATE_DEVICE_PATH` (section 7.3.10).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type LocateDevicePath = unsafe extern "efiapi" fn(
    protocol: *const Guid,
    path: *mut *const u8,
    device: *mut Handle,
) -> Status;

/// `EFI_LOCATE_PROTOCOL` (section 7.3.16).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type LocateProtocol = unsafe extern "efiapi" fn(
    protocol: *const Guid,
    registration: *mut c_void,
    interface: *mut *mut c_void,
) -> Status;

/// `EFI_IMAGE_ENTRY_POINT` (section 4.1.1): a program's entry, the
/// kernel's as the stub calls it.
// SAFETY: UE-8 -- called once, with the handle of the program's loaded
// image and the system table, as the firmware calls an entry.
pub(crate) type ImageEntryPoint = unsafe extern "efiapi" fn(Handle, *mut SystemTable) -> Status;

/// `EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES` (section 7.3.16): the
/// handle, then pairs of a protocol and its interface, ended by a null
/// (UE-11).
// rustfmt drops a comment inside an alias; the one `unsafe` needs it above.
#[rustfmt::skip]
pub(crate) type InstallMultipleProtocolInterfaces =
    // SAFETY: UE-2, UE-3, UE-11 -- a slot of the firmware's, variadic as the
    // specification declares it, called by this module's wrappers alone.
    unsafe extern "efiapi" fn(handle: *mut Handle, ...) -> Status;

/// `EFI_UNINSTALL_MULTIPLE_PROTOCOL_INTERFACES` (section 7.3.17): the
/// handle, then the pairs it was installed with, ended by a null (UE-11).
// rustfmt drops a comment inside an alias; the one `unsafe` needs it above.
#[rustfmt::skip]
pub(crate) type UninstallMultipleProtocolInterfaces =
    // SAFETY: UE-2, UE-3, UE-11 -- a slot of the firmware's, variadic as the
    // specification declares it, called by this module's wrappers alone.
    unsafe extern "efiapi" fn(handle: Handle, ...) -> Status;

/// `EFI_BOOT_SERVICES` (section 4.4), to
/// `UninstallMultipleProtocolInterfaces()`, the last slot called.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct BootServices {
    /// `Hdr`.
    pub(crate) hdr: TableHeader,
    /// `RaiseTPL`, `RestoreTPL`.
    pub(crate) task_priority: [Slot; 2],
    /// `AllocatePages`.
    pub(crate) allocate_pages: AllocatePages,
    /// `FreePages`.
    pub(crate) free_pages: FreePages,
    /// `GetMemoryMap`, `AllocatePool`, `FreePool`, `CreateEvent`,
    /// `SetTimer`, `WaitForEvent`, `SignalEvent`, `CloseEvent`,
    /// `CheckEvent`.
    pub(crate) memory_and_events: [Slot; 9],
    /// `InstallProtocolInterface`.
    pub(crate) install_protocol_interface: InstallProtocolInterface,
    /// `ReinstallProtocolInterface`.
    pub(crate) reinstall_protocol_interface: Slot,
    /// `UninstallProtocolInterface`.
    pub(crate) uninstall_protocol_interface: UninstallProtocolInterface,
    /// `HandleProtocol`.
    pub(crate) handle_protocol: HandleProtocol,
    /// `Reserved`, `RegisterProtocolNotify`, `LocateHandle`.
    pub(crate) notify_and_handles: [Slot; 3],
    /// `LocateDevicePath`.
    pub(crate) locate_device_path: LocateDevicePath,
    /// `InstallConfigurationTable`, `LoadImage`, `StartImage`, `Exit`,
    /// `UnloadImage`, `ExitBootServices`, `GetNextMonotonicCount`,
    /// `Stall`, `SetWatchdogTimer`, `ConnectController`,
    /// `DisconnectController`, `OpenProtocol`, `CloseProtocol`,
    /// `OpenProtocolInformation`, `ProtocolsPerHandle`,
    /// `LocateHandleBuffer`.
    pub(crate) images_and_controllers: [Slot; 16],
    /// `LocateProtocol`.
    pub(crate) locate_protocol: LocateProtocol,
    /// `InstallMultipleProtocolInterfaces`.
    pub(crate) install_multiple_protocol_interfaces: InstallMultipleProtocolInterfaces,
    /// `UninstallMultipleProtocolInterfaces`.
    pub(crate) uninstall_multiple_protocol_interfaces: UninstallMultipleProtocolInterfaces,
}

/// `EFI_GET_VARIABLE` (section 8.2.1).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type GetVariable = unsafe extern "efiapi" fn(
    name: *const u16,
    vendor: *const Guid,
    attributes: *mut u32,
    size: *mut usize,
    data: *mut c_void,
) -> Status;

/// `EFI_SET_VARIABLE` (section 8.2.3).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type SetVariable = unsafe extern "efiapi" fn(
    name: *const u16,
    vendor: *const Guid,
    attributes: u32,
    size: usize,
    data: *const c_void,
) -> Status;

/// `EFI_RUNTIME_SERVICES` (section 4.5), to `SetVariable()`, the last slot
/// called.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct RuntimeServices {
    /// `Hdr`.
    pub(crate) hdr: TableHeader,
    /// `GetTime`, `SetTime`, `GetWakeupTime`, `SetWakeupTime`,
    /// `SetVirtualAddressMap`, `ConvertPointer`.
    pub(crate) time_and_mapping: [Slot; 6],
    /// `GetVariable`.
    pub(crate) get_variable: GetVariable,
    /// `GetNextVariableName`.
    pub(crate) get_next_variable_name: Slot,
    /// `SetVariable`.
    pub(crate) set_variable: SetVariable,
}

/// `EFI_TEXT_STRING` (section 12.4.3).
// rustfmt drops a comment inside an alias; the one `unsafe` needs it above.
#[rustfmt::skip]
pub(crate) type OutputString =
    // SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
    // arguments its section declares, called by this module's wrappers alone.
    unsafe extern "efiapi" fn(this: *mut SimpleTextOutput, text: *const u16) -> Status;

/// `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL` (section 12.4.1), to `OutputString()`.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct SimpleTextOutput {
    /// `Reset`.
    pub(crate) reset: Slot,
    /// `OutputString`.
    pub(crate) output_string: OutputString,
}

/// `EFI_LOADED_IMAGE_PROTOCOL` (section 9.1.1).
#[derive(Debug)]
#[repr(C)]
pub(crate) struct LoadedImage {
    /// `Revision`: `EFI_LOADED_IMAGE_PROTOCOL_REVISION`, 0x1000.
    pub(crate) revision: u32,
    /// `ParentHandle`.
    pub(crate) parent_handle: Handle,
    /// `SystemTable`.
    pub(crate) system_table: *mut SystemTable,
    /// `DeviceHandle`.
    pub(crate) device_handle: Handle,
    /// `FilePath`.
    pub(crate) file_path: *const u8,
    /// `Reserved`.
    pub(crate) reserved: *mut c_void,
    /// `LoadOptionsSize`.
    pub(crate) load_options_size: u32,
    /// `LoadOptions`.
    pub(crate) load_options: *const c_void,
    /// `ImageBase`.
    pub(crate) image_base: *mut c_void,
    /// `ImageSize`.
    pub(crate) image_size: u64,
    /// `ImageCodeType`.
    pub(crate) image_code_type: u32,
    /// `ImageDataType`.
    pub(crate) image_data_type: u32,
    /// `Unload`.
    pub(crate) unload: Slot,
}

/// `EFI_LOAD_FILE2` (section 13.2.2).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type LoadFile = unsafe extern "efiapi" fn(
    this: *mut LoadFile2,
    path: *const u8,
    boot_policy: u8,
    size: *mut usize,
    buffer: *mut c_void,
) -> Status;

/// `EFI_LOAD_FILE2_PROTOCOL` (section 13.2.1).
#[derive(Debug)]
#[repr(C)]
pub(crate) struct LoadFile2 {
    /// `LoadFile`.
    pub(crate) load_file: LoadFile,
}

/// `EFI_TCG2_HASH_LOG_EXTEND_EVENT` (TCG EFI Protocol Specification,
/// section 6.6.5).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type HashLogExtendEvent = unsafe extern "efiapi" fn(
    this: *mut Tcg2,
    flags: u64,
    data: u64,
    length: u64,
    event: *const u8,
) -> Status;

/// `EFI_TCG2_PROTOCOL` (TCG EFI Protocol Specification, section 6.2), to
/// `HashLogExtendEvent()`.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct Tcg2 {
    /// `GetCapability`, `GetEventLog`.
    pub(crate) capability_and_log: [Slot; 2],
    /// `HashLogExtendEvent`.
    pub(crate) hash_log_extend_event: HashLogExtendEvent,
}

/// `EFI_SET_MEMORY_ATTRIBUTES` and `EFI_CLEAR_MEMORY_ATTRIBUTES` (UEFI
/// 2.11 section 37.7.2, 37.7.3).
// SAFETY: UE-2, UE-3 -- a slot of the firmware's, of the ABI and the
// arguments its section declares, called by this module's wrappers alone.
pub(crate) type MemoryAttributes = unsafe extern "efiapi" fn(
    this: *mut MemoryAttribute,
    base: u64,
    length: u64,
    attributes: u64,
) -> Status;

/// `EFI_MEMORY_ATTRIBUTE_PROTOCOL` (section 37.7.1).
#[derive(Debug)]
#[repr(C)]
pub(crate) struct MemoryAttribute {
    /// `GetMemoryAttributes`.
    pub(crate) get: Slot,
    /// `SetMemoryAttributes`.
    pub(crate) set: MemoryAttributes,
    /// `ClearMemoryAttributes`.
    pub(crate) clear: MemoryAttributes,
}

/// `EFI_MEMORY_RO` (section 7.2): the memory is read-only.
pub(crate) const READ_ONLY: u64 = 0x0000_0000_0002_0000;

/// `EFI_MEMORY_XP` (section 7.2): the memory is not executable.
pub(crate) const NOT_EXECUTABLE: u64 = 0x0000_0000_0000_4000;

/// `EfiLoaderCode` (section 7.2, `EFI_MEMORY_TYPE`).
pub(crate) const LOADER_CODE: u32 = 1;

/// `EfiLoaderData`.
pub(crate) const LOADER_DATA: u32 = 2;

/// `AllocateAnyPages` (section 7.2, `EFI_ALLOCATE_TYPE`).
const ANY_PAGES: u32 = 0;

/// `EFI_NATIVE_INTERFACE` (section 7.3.2).
const NATIVE_INTERFACE: u32 = 0;

/// The type and sub-type of the node that ends a whole device path
/// (section 10.3.1).
const END_OF_PATH: [u8; 2] = [0x7F, 0xFF];

/// The most bytes of a device path read: far past any path of a disk's
/// partition, so that a path the firmware never ended is not read on.
pub(crate) const DEVICE_PATH_MOST: usize = 0x1_0000;

/// The initrd's device path: the Linux kernel's vendor media node
/// (section 10.3.5.6: type 4, sub-type 3, twenty bytes) and the node that
/// ends the whole path (section 10.3.1: 0x7f, 0xff, four bytes).
#[derive(Debug)]
#[repr(C, packed)]
pub(crate) struct InitrdPath {
    /// The vendor node's type, sub-type and length.
    pub(crate) vendor: [u8; 4],
    /// Its vendor's GUID.
    pub(crate) guid: Guid,
    /// The end.
    pub(crate) end: [u8; 4],
}

/// [`InitrdPath`], the one every initrd registered for the Linux kernel is
/// found by.
pub(crate) static INITRD_PATH: InitrdPath = InitrdPath {
    vendor: [0x04, 0x03, 20, 0],
    guid: LINUX_INITRD_MEDIA,
    end: [0x7F, 0xFF, 4, 0],
};

/// The tables of the firmware, as the entry was handed them (UE-1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tables {
    image: Handle,
    system: &'static SystemTable,
    boot: &'static BootServices,
    runtime: &'static RuntimeServices,
    console: Option<&'static SimpleTextOutput>,
}

impl Tables {
    /// The tables of `system`, the entry's, for the image `image`; none
    /// where a table the stub reads is null.
    ///
    /// # Safety
    ///
    /// UE-1: `system` is null or the system table the firmware handed the
    /// entry with `image`.
    #[must_use]
    // SAFETY: UE-1 -- its caller hands it what the firmware handed the entry.
    pub(crate) unsafe fn of(image: Handle, system: *const SystemTable) -> Option<Self> {
        // SAFETY: UE-1 -- null, or the firmware's system table, live while
        // its boot services run; each table it points to is checked against
        // null before a reference is made of it.
        let system = unsafe { system.as_ref() }?;
        // SAFETY: UE-1, as above: the firmware's own tables.
        let boot = unsafe { system.boot_services.as_ref() }?;
        // SAFETY: UE-1.
        let runtime = unsafe { system.runtime_services.as_ref() }?;
        // SAFETY: UE-1: null where the machine has no console.
        let console = unsafe { system.con_out.as_ref() };
        Some(Self {
            image,
            system,
            boot,
            runtime,
            console,
        })
    }

    /// `ConOut->OutputString()` of `text`, UCS-2 ending in its nought;
    /// `EFI_UNSUPPORTED` where the machine has no console.
    pub(crate) fn output_string(&self, text: &[u16]) -> Status {
        let Some(console) = self.console else {
            return UNSUPPORTED;
        };
        if text.last() != Some(&0) {
            return INVALID_PARAMETER;
        }
        let this = ptr::from_ref(console).cast_mut();
        // SAFETY: UE-2 -- the console the system table names, and a
        // string that ends in its nought, live for the call.
        unsafe { (console.output_string)(this, text.as_ptr()) }
    }

    /// `AllocatePages(AllocateAnyPages, memory, count)`: `count` pages of
    /// the type `memory`, filled with noughts.
    /// `EFI_INVALID_PARAMETER`, asking the firmware nothing, where `count`
    /// pages are more bytes than an address reaches.
    pub(crate) fn allocate_pages(&self, memory: u32, count: usize) -> Result<Pages, Status> {
        let length = count.checked_mul(PAGE).ok_or(INVALID_PARAMETER)?;
        let mut address = 0u64;
        let allocate = self.boot.allocate_pages;
        // SAFETY: UE-2 -- the address written before success alone.
        let status = unsafe { allocate(ANY_PAGES, memory, count, &raw mut address) };
        if status != SUCCESS {
            return Err(status);
        }
        let start = usize::try_from(address).or(Err(INVALID_PARAMETER))? as *mut u8;
        // SAFETY: UE-4 -- `count` pages at the address the firmware
        // answered with, the caller's alone, filled through the pointer
        // before any slice is made of them.
        unsafe { ptr::write_bytes(start, 0, length) };
        Ok(Pages {
            start,
            count,
            boot: self.boot,
        })
    }

    /// `HandleProtocol(handle, protocol)`: the interface of `protocol`
    /// `handle` has, where it has one.
    fn handle_protocol(&self, handle: Handle, protocol: &Guid) -> Option<*mut c_void> {
        let mut interface = ptr::null_mut();
        // SAFETY: UE-2 -- the interface written before success alone.
        let status = unsafe { (self.boot.handle_protocol)(handle, protocol, &raw mut interface) };
        (status == SUCCESS && !interface.is_null()).then_some(interface)
    }

    /// `LocateProtocol(protocol)`: the first interface of `protocol`, where
    /// one is installed.
    fn locate_protocol(&self, protocol: &Guid) -> Option<*mut c_void> {
        let mut interface = ptr::null_mut();
        let locate = self.boot.locate_protocol;
        // SAFETY: UE-2 -- no registration, the interface written before
        // success alone.
        let status = unsafe { locate(protocol, ptr::null_mut(), &raw mut interface) };
        (status == SUCCESS && !interface.is_null()).then_some(interface)
    }

    /// `LocateDevicePath(LoadFile2, INITRD_PATH)`: whether a handle has
    /// `LoadFile2` and a device path of [`INITRD_PATH`] whole -- an initrd
    /// registered.
    pub(crate) fn initrd_registered(&self) -> bool {
        self.initrd_handle().is_some()
    }

    /// `LocateDevicePath(LoadFile2, INITRD_PATH)`: the handle that has
    /// `LoadFile2` and a device path of [`INITRD_PATH`] whole, where one
    /// has -- the initrd the kernel would load.
    pub(crate) fn initrd_handle(&self) -> Option<Handle> {
        let mut path: *const u8 = ptr::from_ref(&INITRD_PATH).cast();
        let mut device = Handle::NONE;
        let locate = self.boot.locate_device_path;
        // SAFETY: UE-2 -- the path a static of the specification's form,
        // moved forward over what matched, and the handle written before
        // success alone.
        let status = unsafe { locate(&LOAD_FILE2, &raw mut path, &raw mut device) };
        // What is left of the path is its end where the whole of it
        // matched.
        (status == SUCCESS && path == ptr::from_ref(&INITRD_PATH.end).cast()).then_some(device)
    }

    /// `GetVariable(name, vendor)` asked for its size alone: whether it is
    /// set.
    pub(crate) fn variable_is_set(&self, name: &[u16], vendor: &Guid) -> bool {
        if name.last() != Some(&0) {
            return false;
        }
        let mut size = 0usize;
        // SAFETY: UE-2 -- a name ending in its nought, no buffer and a
        // size of nought: the firmware writes the size alone.
        let status = unsafe {
            (self.runtime.get_variable)(
                name.as_ptr(),
                vendor,
                ptr::null_mut(),
                &raw mut size,
                ptr::null_mut(),
            )
        };
        status == SUCCESS || status == BUFFER_TOO_SMALL
    }

    /// `SetVariable(name, vendor, attributes, data)`.
    pub(crate) fn set_variable(
        &self,
        name: &[u16],
        vendor: &Guid,
        attributes: u32,
        data: &[u8],
    ) -> Status {
        if name.last() != Some(&0) {
            return INVALID_PARAMETER;
        }
        // SAFETY: UE-2 -- a name ending in its nought, the data its length.
        unsafe {
            (self.runtime.set_variable)(
                name.as_ptr(),
                vendor,
                attributes,
                data.len(),
                data.as_ptr().cast(),
            )
        }
    }

    /// `EFI_TCG2_PROTOCOL.HashLogExtendEvent(0, data, event)`: `data`
    /// hashed by every active bank, extended into the PCR `event` names,
    /// and `event`, an `EFI_TCG2_EVENT` whole, logged; `None` where no
    /// TCG2 protocol is installed.
    pub(crate) fn hash_log_extend_event(&self, data: &[u8], event: &[u8]) -> Option<Status> {
        let tcg2 = self.locate_protocol(&TCG2)?.cast::<Tcg2>();
        // SAFETY: UE-6 -- the firmware's TCG2 protocol, live while its
        // handle is.
        let function = unsafe { (*tcg2).hash_log_extend_event };
        // SAFETY: UE-2 -- the data by its address and length, the event
        // whole, live for the call.
        Some(unsafe {
            function(
                tcg2,
                0,
                data.as_ptr() as u64,
                data.len() as u64,
                event.as_ptr(),
            )
        })
    }

    /// The firmware's memory attribute protocol, where one is installed.
    pub(crate) fn memory_attribute(&self) -> Option<Attributes> {
        self.locate_protocol(&MEMORY_ATTRIBUTE)
            .map(|protocol| Attributes {
                protocol: protocol.cast(),
            })
    }

    /// The loaded image the entry was started as
    /// (`HandleProtocol(image, LoadedImage)`).
    pub(crate) fn loaded_image(&self) -> Option<Loaded> {
        let loaded = self
            .handle_protocol(self.image, &LOADED_IMAGE)?
            .cast::<LoadedImage>();
        // SAFETY: UE-6 -- the firmware's loaded image protocol of this
        // image, live for the whole life of the stub.
        let loaded = unsafe { &*loaded };
        Some(Loaded { loaded })
    }

    /// The device path `device` has (`HandleProtocol(device, DevicePath)`,
    /// section 10.2): its nodes to the one that ends the whole path, read
    /// by their headers alone; `None` where it has none, where a node is
    /// shorter than its header, or where no end comes within
    /// [`DEVICE_PATH_MOST`] bytes. Its nodes are read by
    /// `atomos_stub::device_path`.
    pub(crate) fn device_path(&self, device: Handle) -> Option<&'static [u8]> {
        let start = self
            .handle_protocol(device, &DEVICE_PATH)?
            .cast::<u8>()
            .cast_const();
        let mut length: usize = 0;
        loop {
            if length + 4 > DEVICE_PATH_MOST {
                return None;
            }
            // SAFETY: UE-6, UE-10 -- a node's header, within the bound, where
            // the node before it ended: every node before it had its
            // header's length and none ended the path.
            let header = unsafe {
                start
                    .wrapping_add(length)
                    .cast::<[u8; 4]>()
                    .read_unaligned()
            };
            let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
            if size < 4 || length + size > DEVICE_PATH_MOST {
                return None;
            }
            length += size;
            if header[..2] == END_OF_PATH {
                // SAFETY: UE-6, UE-10 -- the whole path, node by node to its
                // end, live while the device's handle is.
                return Some(unsafe { core::slice::from_raw_parts(start, length) });
            }
        }
    }

    /// `InstallProtocolInterface()` of `interface` as `protocol` on
    /// `handle`, a new one where it is [`Handle::NONE`]; the handle.
    fn install(
        &self,
        handle: Handle,
        protocol: &Guid,
        interface: *mut c_void,
    ) -> Result<Handle, Status> {
        let mut handle = handle;
        // SAFETY: UE-2 -- the interface the caller keeps until it
        // uninstalls it (UE-7, UE-8).
        let status = unsafe {
            (self.boot.install_protocol_interface)(
                &raw mut handle,
                protocol,
                NATIVE_INTERFACE,
                interface,
            )
        };
        if status == SUCCESS {
            Ok(handle)
        } else {
            Err(status)
        }
    }

    /// `UninstallProtocolInterface()` of what [`Tables::install`] installed.
    fn uninstall(&self, handle: Handle, protocol: &Guid, interface: *mut c_void) -> Status {
        // SAFETY: UE-2 -- the stub's own interface on its own handle.
        unsafe { (self.boot.uninstall_protocol_interface)(handle, protocol, interface) }
    }

    /// Registers `initrd` as the Linux kernel's initrd: a new handle with
    /// [`INITRD_PATH`] and a `LoadFile2` that serves it; taken back when
    /// the registration is dropped.
    ///
    /// Both go on in one `InstallMultipleProtocolInterfaces()`, which
    /// installs neither where it cannot install both, and refuses the
    /// path, [`ALREADY_STARTED`], where some handle has it already: an
    /// initrd registered after the stub looked is refused as one before.
    pub(crate) fn register_initrd<'f>(
        &self,
        file: &'f mut InitrdFile<'_>,
    ) -> Result<Registered<'f>, Status> {
        let path = ptr::from_ref(&INITRD_PATH).cast_mut().cast();
        // The whole file, whose first field the protocol is: the callback
        // reads the file through it (UE-7).
        let interface = ptr::from_mut(file).cast();
        let mut handle = Handle::NONE;
        let install = self.boot.install_multiple_protocol_interfaces;
        // SAFETY: UE-2, UE-11 -- the path and the file live until the
        // registration uninstalls them (UE-7); two pairs, then the null.
        let status = unsafe {
            install(
                &raw mut handle,
                ptr::from_ref(&DEVICE_PATH),
                path,
                ptr::from_ref(&LOAD_FILE2),
                interface,
                ptr::null::<c_void>(),
            )
        };
        if status != SUCCESS {
            return Err(status);
        }
        Ok(Registered {
            tables: *self,
            handle,
            path,
            interface,
            _file: core::marker::PhantomData,
        })
    }

    /// Installs `loaded`, the kernel's loaded image, on a new handle, and
    /// calls the kernel's entry at `entry` with it; takes the image back
    /// once the kernel returns, and returns what it returned.
    pub(crate) fn start_kernel(
        &self,
        kernel: &Pages,
        entry: usize,
        loaded: &mut LoadedImage,
    ) -> Status {
        if entry >= kernel.len() {
            return LOAD_ERROR;
        }
        let interface = ptr::from_mut(loaded).cast();
        let handle = match self.install(Handle::NONE, &LOADED_IMAGE, interface) {
            Ok(handle) => handle,
            Err(status) => return status,
        };
        let at = kernel.start.wrapping_add(entry);
        // SAFETY: UE-8 -- the kernel's entry within its pages, laid out
        // by its plan, an `EFI_IMAGE_ENTRY_POINT` (section 4.1.1).
        let entered: ImageEntryPoint = unsafe { core::mem::transmute(at) };
        let system = ptr::from_ref(self.system).cast_mut();
        // SAFETY: UE-8 -- the handle its loaded image is installed on,
        // and the system table.
        let status = unsafe { entered(handle, system) };
        self.uninstall(handle, &LOADED_IMAGE, interface);
        status
    }

    /// The system table, for a loaded image the stub installs.
    #[must_use]
    pub(crate) fn system(&self) -> *mut SystemTable {
        ptr::from_ref(self.system).cast_mut()
    }
}

/// Pages `AllocatePages()` answered with, filled with noughts, freed when
/// dropped unless handed on (UE-4).
#[derive(Debug)]
pub(crate) struct Pages {
    start: *mut u8,
    count: usize,
    boot: &'static BootServices,
}

impl Pages {
    /// How many bytes they are.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.count * PAGE
    }

    /// Their bytes.
    pub(crate) fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: UE-4 -- the caller's pages, filled with noughts when
        // they were allocated, borrowed as long as the pages are.
        unsafe { core::slice::from_raw_parts_mut(self.start, self.len()) }
    }

    /// Where they start, as the firmware's interface says an address.
    #[must_use]
    pub(crate) fn address(&self) -> u64 {
        self.start as usize as u64
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: UE-4 -- the pages this value was made of, by their count.
        unsafe { (self.boot.free_pages)(self.address(), self.count) };
    }
}

/// The firmware's memory attribute protocol (UE-6).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Attributes {
    protocol: *mut MemoryAttribute,
}

impl Attributes {
    /// `SetMemoryAttributes(base, length, attributes)`.
    pub(crate) fn set(&self, base: u64, length: u64, attributes: u64) -> Status {
        // SAFETY: UE-6 -- the firmware's protocol, live while its handle is.
        let function = unsafe { (*self.protocol).set };
        // SAFETY: UE-2 -- words alone.
        unsafe { function(self.protocol, base, length, attributes) }
    }

    /// `ClearMemoryAttributes(base, length, attributes)`.
    pub(crate) fn clear(&self, base: u64, length: u64, attributes: u64) -> Status {
        // SAFETY: UE-6 -- the firmware's protocol, live while its handle is.
        let function = unsafe { (*self.protocol).clear };
        // SAFETY: UE-2 -- words alone.
        unsafe { function(self.protocol, base, length, attributes) }
    }
}

/// The image the entry was started as, as the firmware loaded it (UE-5,
/// UE-6).
#[derive(Debug)]
pub(crate) struct Loaded {
    loaded: &'static LoadedImage,
}

impl Loaded {
    /// Its load options, the bytes as handed (UE-10).
    #[must_use]
    pub(crate) fn load_options(&self) -> &'static [u8] {
        let length = self.loaded.load_options_size as usize;
        if self.loaded.load_options.is_null() || length == 0 {
            return &[];
        }
        // SAFETY: UE-10 -- `LoadOptionsSize` bytes at `LoadOptions`, the
        // firmware's for the image's life.
        unsafe { core::slice::from_raw_parts(self.loaded.load_options.cast(), length) }
    }

    /// The device it was loaded from.
    #[must_use]
    pub(crate) fn device(&self) -> Handle {
        self.loaded.device_handle
    }

    /// How large it is loaded, `ImageSize`.
    #[must_use]
    pub(crate) fn size(&self) -> usize {
        usize::try_from(self.loaded.image_size).unwrap_or(0)
    }

    /// The image as the firmware loaded it, read by the one PE reader as
    /// loaded (`atomos_pe::loaded`), which asks for its headers and for the
    /// sections nobody writes alone (UE-5).
    ///
    /// # Errors
    ///
    /// [`atomos_pe::Error`], naming what of the headers does not hold.
    pub(crate) fn image(&self) -> Result<atomos_pe::Headers<'static>, atomos_pe::Error> {
        let headers = self.headers().unwrap_or_default();
        atomos_pe::loaded(headers, self.size(), |range| self.memory(range))
    }

    /// The `length` bytes at `start` from its base, where they lie in it
    /// and nobody writes them (UE-5): its headers, and every section the
    /// program does not write, as `atomos_pe::loaded` asks -- and nothing
    /// else asks, so that no slice is made of what the program writes.
    #[must_use]
    fn memory(&self, range: core::ops::Range<usize>) -> Option<&'static [u8]> {
        let base = self.loaded.image_base.cast::<u8>();
        if base.is_null() || range.start > range.end || range.end > self.size() {
            return None;
        }
        // SAFETY: UE-5 -- `range.start` is within `ImageSize` bytes of
        // `ImageBase`, one allocation.
        let start = unsafe { base.add(range.start) };
        // SAFETY: UE-5 -- within `ImageSize` bytes of `ImageBase`, of the
        // headers or of a section nobody writes.
        Some(unsafe { core::slice::from_raw_parts(start, range.len()) })
    }

    /// The loaded image's headers' bytes, `SizeOfHeaders` of them as its
    /// optional header says, read through the pointer field by field
    /// first (UE-5).
    #[must_use]
    fn headers(&self) -> Option<&'static [u8]> {
        let word = |at: usize| -> Option<u32> {
            let bytes = self.memory(at..at.checked_add(4)?)?;
            Some(u32::from_le_bytes(bytes.try_into().ok()?))
        };
        let signature = word(0x3C)? as usize;
        // `SizeOfHeaders`: the signature's four bytes, the file header's
        // twenty, then sixty bytes into the optional header.
        let size = word(signature.checked_add(4 + 20 + 60)?)? as usize;
        self.memory(0..size)
    }

    /// A loaded image of the kernel, laid in `kernel`, whose parent this is,
    /// handed `options` as its load options -- UCS-2 ending in its nought,
    /// which the caller keeps until the kernel returns.
    #[must_use]
    pub(crate) fn of_the_kernel(
        &self,
        tables: &Tables,
        kernel: &Pages,
        options: &[u8],
    ) -> LoadedImage {
        LoadedImage {
            revision: 0x1000,
            parent_handle: tables.image,
            system_table: tables.system(),
            device_handle: self.loaded.device_handle,
            file_path: self.loaded.file_path,
            reserved: ptr::null_mut(),
            load_options_size: u32::try_from(options.len()).unwrap_or(0),
            load_options: options.as_ptr().cast(),
            image_base: kernel.start.cast(),
            image_size: kernel.len() as u64,
            image_code_type: LOADER_CODE,
            image_data_type: LOADER_DATA,
            unload: 0,
        }
    }
}

/// The initrd the kernel loads through `LoadFile2` (UE-7): the protocol
/// first, so that its `This` is this file.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct InitrdFile<'i> {
    protocol: LoadFile2,
    initrd: &'i atomos_stub::initrd::Initrd<'i>,
}

impl<'i> InitrdFile<'i> {
    /// The file that serves `initrd`.
    #[must_use]
    pub(crate) fn of(initrd: &'i atomos_stub::initrd::Initrd<'i>) -> Self {
        Self {
            protocol: LoadFile2 {
                load_file: load_initrd,
            },
            initrd,
        }
    }
}

/// `LoadFile2.LoadFile()` of the initrd: its size where the buffer is none
/// or too small, else the whole initrd into it.
// SAFETY: UE-7 -- the firmware calls it with the protocol the stub
// installed, the first field of its `InitrdFile`, and a buffer of the size
// it says, or none.
unsafe extern "efiapi" fn load_initrd(
    this: *mut LoadFile2,
    _path: *const u8,
    boot_policy: u8,
    size: *mut usize,
    buffer: *mut c_void,
) -> Status {
    if this.is_null() || size.is_null() {
        return INVALID_PARAMETER;
    }
    // `BootPolicy` is TRUE for `EFI_LOAD_FILE_PROTOCOL` alone (section
    // 13.2.2): a `LoadFile2` asked so refuses.
    if boot_policy != 0 {
        return UNSUPPORTED;
    }
    // SAFETY: UE-7 -- `This` is the protocol, the first field of the
    // `InitrdFile` the stub installed and keeps.
    let file = unsafe { &*this.cast::<InitrdFile<'_>>() };
    let whole = file.initrd.size();
    // SAFETY: UE-2 -- the size the caller handed, read and written.
    let asked = unsafe { size.read() };
    // SAFETY: UE-2, as above.
    unsafe { size.write(whole) };
    if buffer.is_null() || asked < whole {
        return BUFFER_TOO_SMALL;
    }
    // SAFETY: UE-2 -- a buffer of at least the size asked, which is at
    // least the initrd's.
    let into = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), whole) };
    file.initrd.fill(into);
    SUCCESS
}

/// An initrd registered (UE-7), taken back when dropped: it borrows the
/// file it serves from, so that the file outlives the registration.
#[derive(Debug)]
pub(crate) struct Registered<'f> {
    tables: Tables,
    handle: Handle,
    path: *mut c_void,
    interface: *mut c_void,
    _file: core::marker::PhantomData<&'f mut ()>,
}

impl Registered<'_> {
    /// The handle the initrd is registered on.
    pub(crate) const fn handle(&self) -> Handle {
        self.handle
    }
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        let uninstall = self.tables.boot.uninstall_multiple_protocol_interfaces;
        // SAFETY: UE-2, UE-11 -- the stub's own two interfaces on its own
        // handle, as they were installed; two pairs, then the null.
        unsafe {
            uninstall(
                self.handle,
                ptr::from_ref(&DEVICE_PATH),
                self.path,
                ptr::from_ref(&LOAD_FILE2),
                self.interface,
                ptr::null::<c_void>(),
            )
        };
    }
}

/// The allocator of the program: whole pages of `AllocatePages()` of the
/// boot services the entry hands it, set once (UE-9).
#[derive(Debug)]
#[cfg_attr(
    all(not(target_os = "uefi"), not(test)),
    expect(
        dead_code,
        reason = "the program's allocator is the firmware's target's alone; on the build host its tests make their own"
    )
)]
pub(crate) struct Allocator {
    /// The boot services, null until the entry hands them.
    boot: core::sync::atomic::AtomicPtr<BootServices>,
}

#[cfg_attr(
    all(not(target_os = "uefi"), not(test)),
    expect(
        dead_code,
        reason = "the program's allocator is the firmware's target's alone; on the build host its tests make their own"
    )
)]
impl Allocator {
    /// An allocator that serves nothing until it is handed the boot
    /// services.
    pub(crate) const fn new() -> Self {
        Self {
            boot: core::sync::atomic::AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// Hands the allocator the boot services of `tables`.
    pub(crate) fn serve(&self, tables: &Tables) {
        // Ordering: Release -- the entry stores the boot services once,
        // before anything allocates; an allocation's Acquire sees the tables
        // whole.
        self.boot.store(
            ptr::from_ref(tables.boot).cast_mut(),
            core::sync::atomic::Ordering::Release,
        );
    }
}

/// Hands the program's allocator the boot services of `tables` (UE-9); on
/// the build host, where the standard library's allocator serves,
/// nothing.
pub(crate) fn serve(tables: &Tables) {
    #[cfg(target_os = "uefi")]
    ALLOCATOR.serve(tables);
    #[cfg(not(target_os = "uefi"))]
    let _ = tables;
}

// SAFETY: UE-9 -- whole pages for every layout a page's alignment holds,
// freed by the same count; null for any other, and before the entry.
unsafe impl core::alloc::GlobalAlloc for Allocator {
    // SAFETY: UE-9 -- whole pages of the firmware's, or null.
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        // Ordering: Acquire -- pairs with the entry's Release in `serve`.
        let boot = self.boot.load(core::sync::atomic::Ordering::Acquire);
        // SAFETY: UE-1 -- null, or the boot services the entry stored.
        let Some(boot) = (unsafe { boot.as_ref() }) else {
            return ptr::null_mut();
        };
        if layout.align() > PAGE {
            return ptr::null_mut();
        }
        let mut address = 0u64;
        let count = layout.size().div_ceil(PAGE).max(1);
        let allocate = boot.allocate_pages;
        // SAFETY: UE-2 -- the address written before success alone.
        let status = unsafe { allocate(ANY_PAGES, LOADER_DATA, count, &raw mut address) };
        match usize::try_from(address) {
            Ok(address) if status == SUCCESS => address as *mut u8,
            _ => ptr::null_mut(),
        }
    }

    // SAFETY: UE-9 -- the pages `alloc` answered with, by their count.
    unsafe fn dealloc(&self, at: *mut u8, layout: core::alloc::Layout) {
        // Ordering: Acquire -- pairs with the entry's Release in `serve`.
        let boot = self.boot.load(core::sync::atomic::Ordering::Acquire);
        // SAFETY: UE-1, UE-9 -- the boot services that allocated it.
        if let Some(boot) = unsafe { boot.as_ref() } {
            let count = layout.size().div_ceil(PAGE).max(1);
            // SAFETY: UE-9 -- the pages `alloc` answered with, by their count.
            unsafe { (boot.free_pages)(at as usize as u64, count) };
        }
    }
}

/// The program's entry, `EFI_IMAGE_ENTRY_POINT` (section 4.1.1): the
/// tables made of what the firmware hands it, then the stub. Built for the
/// build host too, where nothing calls it but its tests.
///
/// # Safety
///
/// UE-1: `system` is null or the system table the firmware hands the entry
/// with `image`.
// SAFETY: UE-1 -- the one symbol of the entry, the name the target's
// linker makes the image's entry; no other item of the program has it.
#[unsafe(no_mangle)]
// SAFETY: UE-1 -- called by the firmware alone, with its own tables.
unsafe extern "efiapi" fn efi_main(image: Handle, system: *const SystemTable) -> Status {
    // SAFETY: UE-1 -- what the firmware handed the entry.
    match unsafe { Tables::of(image, system) } {
        Some(tables) => crate::started(&tables),
        None => INVALID_PARAMETER,
    }
}

/// The program's allocator (UE-9).
#[cfg(target_os = "uefi")]
#[global_allocator]
static ALLOCATOR: Allocator = Allocator::new();

/// What names the program, its own section (`atomos_stub::NAME_SECTION`):
/// `atomos-stub` and its version, which a build reads (REQ-BOOT-278).
#[cfg(target_os = "uefi")]
// SAFETY: UE-3 -- a section of bytes alone, read by no code, which
// only names the program.
#[unsafe(link_section = ".stub")]
#[used]
static NAMED: [u8; atomos_stub::NAME.len()] = atomos_stub::NAMED;

/// What the program does where its own code panics -- none of its code
/// indexes, unwraps or divides unchecked, so no input reaches it: it
/// halts, and the watchdog the boot manager arms for five minutes before
/// it starts a boot option (UEFI 2.11 section 3.1.2) restarts the machine,
/// whose boot loader counts the try and falls back to the other slot
/// (decision 0061).
#[cfg(target_os = "uefi")]
#[panic_handler]
fn panicked(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// `text` as UCS-2 ending in its nought, for the firmware's calls.
#[must_use]
pub(crate) fn ucs2(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
pub(crate) mod tests;
