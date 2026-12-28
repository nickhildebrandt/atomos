// SPDX-License-Identifier: Apache-2.0

//! A UUID, its URN, a machine's ID, a hardware address and an interface's
//! name as their texts write them, read by the one reader of each that
//! every crate reads them by (`atomos_uuid`, `atomos_hardware_address`,
//! `atomos_interface_name`): PID 1 the partition
//! systemd-stub names and the machine's ID on the ESP, the configuration
//! and the services what a person or a peer wrote. Any text is read or
//! refused, never a panic; a text read is written in lower case and reads
//! back as itself; a UUID's bytes in UEFI's order are the same UUID again;
//! the `const` check of a lower-case UUID's text says what its reader says;
//! a machine's ID is never all noughts; an interface's name is 1 to 15
//! bytes, none of them `%`, `:` or `/`, and it writes itself.
//!
//! Checksums: none.

use atomos_hardware_address::HardwareAddress;
use atomos_interface_name::InterfaceName;
use atomos_uuid::{MachineId, Uuid};

/// One run: the text read by every reader, each read written and read
/// again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(uuid) = Uuid::read(text) {
        let written = uuid.to_string();
        assert_eq!(written, text.to_ascii_lowercase());
        assert_eq!(Uuid::read_lower_case(&written), Ok(uuid));
        assert_eq!(Uuid::from_gpt_bytes(uuid.gpt_bytes()), uuid);
        assert_eq!(Uuid::read_urn(&uuid.urn()), Ok(uuid));
    }
    assert_eq!(
        Uuid::is_lower_case_text(text),
        Uuid::read_lower_case(text).is_ok()
    );
    if Uuid::read_lower_case(text).is_ok() {
        assert_eq!(text, text.to_ascii_lowercase());
    }
    if let Ok(uuid) = Uuid::read_urn(text) {
        assert_eq!(uuid.urn(), text.to_ascii_lowercase());
    }
    if let Ok(id) = MachineId::read(text) {
        let written = id.to_string();
        assert_eq!(written, text.trim_end_matches('\n'));
        assert_ne!(id.uuid().bytes(), [0; 16]);
        assert_eq!(MachineId::read(&written), Ok(id));
    }
    if let Ok(address) = HardwareAddress::read(text) {
        let written = address.to_string();
        assert_eq!(written, text.to_ascii_lowercase());
        assert_eq!(HardwareAddress::read_lower_case(&written), Ok(address));
    }
    if let Ok(name) = InterfaceName::read(text) {
        assert_eq!(name.to_string(), text);
        assert!((1..=InterfaceName::LONGEST).contains(&text.len()));
        assert!(!text.contains(['%', ':', '/']));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
