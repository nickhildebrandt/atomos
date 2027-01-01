// SPDX-License-Identifier: Apache-2.0

//! The network's encrypted DNS resolvers as a DHCPv4 client reads option
//! 162 (§7: every parser boundary; RFC 9463 section 5.1), joined as RFC
//! 3396 joins it: each instance after its length, its priority, its name
//! uncompressed and no root, and unless it is named alone an address or
//! more and service parameters, read by atomos-dns, without address hints.
//! Anybody on the segment may send one; OpenWrt's odhcpd had two leaks
//! in its reader of it in December 2026.
//!
//! What is read is written again as the same bytes and reads back as
//! itself; each instance, made again from its parts, is the same -- one
//! named alone, which no product code makes, by its parts written as the
//! option carries them and read.
//!
//! Its seeds are a router's own resolver, a name alone and two resolvers,
//! one of DNS over HTTPS. Its input comes from: any server on the segment,
//! or anybody who answers in a server's place.
//!
//! Checksums: none.

use atomos_dhcp::dnr::{self, Instance};

/// One run: the bytes as option 162's value.
fn exercise(data: &[u8]) {
    let Ok(instances) = dnr::read(data) else {
        return;
    };
    let written = dnr::bytes(&instances);
    assert_eq!(written, data);
    assert_eq!(dnr::read(&written).as_ref(), Ok(&instances));
    for instance in &instances {
        let Some(parameters) = instance.parameters() else {
            // Named alone: its parts written as option 162 carries them
            // (RFC 9463 section 5.1), read as itself.
            let name = instance.name().wire();
            let length = u16::try_from(name.len() + 3).expect("a name of a byte's length");
            let again = [
                &length.to_be_bytes()[..],
                &instance.priority().to_be_bytes(),
                &[u8::try_from(name.len()).expect("a name of a byte's length")],
                name,
            ]
            .concat();
            assert_eq!(
                dnr::read(&again).as_deref(),
                Ok(std::slice::from_ref(instance))
            );
            continue;
        };
        let again = Instance::new(
            instance.priority(),
            instance.name().clone(),
            instance.addresses().to_vec(),
            parameters.clone(),
        );
        assert_eq!(again.as_ref(), Ok(instance));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
