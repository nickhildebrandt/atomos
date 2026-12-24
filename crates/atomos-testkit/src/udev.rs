// SPDX-License-Identifier: Apache-2.0

//! udev's events as a test sends them: the message udev sends on its group
//! of `NETLINK_KOBJECT_UEVENT` once it has handled a device, for the reader
//! of them, `atomos_syscall::net::netlink::udev`, and its callers -- the
//! compositor's hot plug, the Network Manager's cards -- to be handed.

use atomos_syscall::net::netlink::udev::subsystem_hash;

/// The message udev sends of a device of `subsystem` with `fields`, each
/// `KEY=VALUE`, ended here by a NUL: libudev's header -- its name and a
/// NUL, the magic `0xfeedcafe` in network order, then its own size, where
/// the fields begin and how many bytes they take, in the machine's order,
/// the subsystem's hash in network order, and the device type's hash and
/// the tags' filter, nought -- then the fields.
///
/// # Panics
///
/// Where the fields take more bytes than a 32-bit word counts.
#[must_use]
pub fn event(subsystem: &str, fields: &[&[u8]]) -> Vec<u8> {
    const HEADER: usize = 40;
    let mut text = Vec::new();
    for field in fields {
        text.extend(*field);
        text.push(0);
    }
    let word = |value: usize| {
        u32::try_from(value)
            .expect("a message of udev's size")
            .to_ne_bytes()
    };
    let mut message = b"libudev\0".to_vec();
    message.extend(0xfeed_cafe_u32.to_be_bytes());
    message.extend(word(HEADER));
    message.extend(word(HEADER));
    message.extend(word(text.len()));
    message.extend(subsystem_hash(subsystem).to_be_bytes());
    message.extend([0; 12]);
    message.extend(text);
    message
}

#[cfg(test)]
mod tests {
    use super::event;

    #[test]
    fn an_event_is_libudev_s_header_then_its_fields() {
        let message = event("drm", &[b"ACTION=change", b"SEQNUM=1"]);
        let mut expected = b"libudev\0\xfe\xed\xca\xfe".to_vec();
        for word in [40_u32, 40, 23] {
            expected.extend(word.to_ne_bytes());
        }
        // libudev's own hash of "drm", read back from the filter it
        // attaches.
        expected.extend(0x1666_4179_u32.to_be_bytes());
        expected.extend([0; 12]);
        expected.extend(b"ACTION=change\0SEQNUM=1\0");
        assert_eq!(message, expected);
    }
}
