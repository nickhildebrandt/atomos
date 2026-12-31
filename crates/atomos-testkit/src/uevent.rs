// SPDX-License-Identifier: Apache-2.0

//! The kernel's announcements of its devices as a test sends them: the
//! datagram the kernel sends on its own group of `NETLINK_KOBJECT_UEVENT`
//! (`lib/kobject_uevent.c`), for the one listener and reader of them,
//! `atomos_syscall::net::netlink::uevent`, and its callers -- PID 1's wait
//! for its disk, the power and hotplug services, the health watch -- to be
//! handed.

/// The announcement the kernel sends of `action` on the device at `devpath`
/// of `subsystem`, with `between` -- each `KEY=VALUE` -- among its fields:
/// the header, `ACTION@DEVPATH`, then `ACTION`, `DEVPATH` and `SUBSYSTEM`,
/// `between`, and `SEQNUM`, 2817, in the kernel's order, each ended by a
/// NUL.
#[must_use]
pub fn announcement(action: &str, devpath: &str, subsystem: &str, between: &[&str]) -> Vec<u8> {
    let mut message =
        format!("{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM={subsystem}\0");
    for field in between {
        message.push_str(field);
        message.push('\0');
    }
    message.push_str("SEQNUM=2817\0");
    message.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::announcement;

    #[test]
    fn an_announcement_is_its_header_then_its_fields_in_the_kernel_s_order() {
        assert_eq!(
            announcement(
                "add",
                "/devices/virtual/block/vdb",
                "block",
                &["DEVTYPE=disk"]
            ),
            b"add@/devices/virtual/block/vdb\0ACTION=add\0DEVPATH=/devices/virtual/block/vdb\0\
              SUBSYSTEM=block\0DEVTYPE=disk\0SEQNUM=2817\0"
        );
    }
}
