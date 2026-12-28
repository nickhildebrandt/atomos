// SPDX-License-Identifier: Apache-2.0

//! A device the USB service kept in what was admitted when the lock began,
//! as `atomos-hotplug` reads its place again when it starts while the lock
//! lasts (decision 0310): its three files -- its port as text, what it says
//! it is, and the numbers of its interfaces admitted then, in order and
//! each once. The input is framed: its first byte is the port's length,
//! its second and third the length of what the device says it is, high
//! byte first; the port and that follow in this order, each cut to what
//! remains, and the rest is the interfaces' file. What reads is written
//! again as the very files, and reads back as itself. Written by the
//! service alone, in its runtime directory, which root alone may write.
//!
//! Checksums: none.

use atomos_hotplug::service::Kept;

/// The parts of `data` as the input frames them: the port, what the device
/// says it is, and the interfaces' file; none where the input is shorter
/// than its three bytes of lengths.
fn framed(data: &[u8]) -> Option<[&[u8]; 3]> {
    let (&[port, high, low], rest) = data.split_first_chunk::<3>()?;
    let (port, rest) = rest.split_at(usize::from(port).min(rest.len()));
    let identity = usize::from(u16::from_be_bytes([high, low]));
    let (identity, interfaces) = rest.split_at(identity.min(rest.len()));
    Some([port, identity, interfaces])
}

/// One run: the place's files read as a device kept.
fn exercise(data: &[u8]) {
    let Some([port, identity, interfaces]) = framed(data) else {
        return;
    };
    let Ok(kept) = Kept::read(port, identity, interfaces) else {
        return;
    };
    // What reads is what is written, and reads back as itself.
    let [
        (_, port_written),
        (_, identity_written),
        (_, interfaces_written),
    ] = kept.written();
    assert_eq!(port_written, port);
    assert_eq!(identity_written, identity);
    assert_eq!(interfaces_written, interfaces);
    assert_eq!(
        Kept::read(&port_written, &identity_written, &interfaces_written).ok(),
        Some(kept)
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
