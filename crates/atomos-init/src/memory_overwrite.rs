// SPDX-License-Identifier: Apache-2.0

//! The TCG Memory Overwrite Request asked at every start, before systemd,
//! as atomos asks it (decision 0250, amended 2026-12-31; roadmap M4.332):
//! `0x11`, `ClearMemory` and `DisableAutoDetect` (PC Client Platform Reset
//! Attack Mitigation 1.2, section 4.1.2). The kernel sets `0x01` at every
//! start where the firmware keeps the variable
//! (`CONFIG_RESET_ATTACK_MITIGATION`), which lets a firmware that detects an
//! orderly stop leave memory as it is (section 3.3); with both bits the
//! firmware overwrites memory after every reset, an orderly stop's
//! included. Nothing of atomos clears the request.
//!
//! What is written is decided here ([`to_write`]), and what the start says
//! of it ([`said`]); PID 1 writes it through the one writer of firmware
//! variables, `atomos-uefi-variables`, which lifts and lays again the
//! immutable flag efivarfs puts on a variable the kernel does not know.

use atomos_journal::Priority;
use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::Value;

/// The request atomos asks: `ClearMemory` (bit 0), the firmware to
/// overwrite memory at the next start, and `DisableAutoDetect` (bit 4),
/// whatever ended this one.
pub const ASKED: u8 = 0x11;

/// What to write of the request the firmware holds, `held`: [`ASKED`],
/// under the attributes the firmware keeps it under, which it refuses a
/// write under others of; nothing where it holds [`ASKED`] already, and
/// nothing where it holds no request -- a firmware that keeps none is asked
/// nothing, and no variable is made (section 4.1.3 makes it the
/// firmware's).
#[must_use]
pub fn to_write(held: Option<&Value>) -> Option<Value> {
    held.filter(|held| held.data() != [ASKED])
        .map(|held| Value::new(held.attributes(), vec![ASKED]))
}

/// What the start says of the request `asked`, as PID 1 asked it: the
/// request held before it was written, where it was written; nothing where
/// nothing was -- or why it could not be. A request not asked is a warning:
/// the start goes on, and the claim on every machine
/// (`hardening:memory_overwrite_requested`) fails. Efivarfs `left_mounted`
/// is a warning of its own, beside whichever of them it was, worded by what
/// was done: it stays mounted as atomos-init mounted it, without the options
/// systemd mounts it with, as systemd finds it mounted and leaves it so.
#[must_use]
pub fn said<E: std::error::Error>(
    asked: Result<Option<&Value>, &E>,
    left_mounted: Option<&E>,
) -> Vec<(Priority, String)> {
    let request = Variable::MEMORY_OVERWRITE_REQUEST;
    let (line, done) = match asked {
        Ok(Some(held)) => (
            (
                Priority::Info,
                format!(
                    "atomos-init: the firmware asked to overwrite memory after every reset, an \
                     orderly stop's included: {request} written {ASKED:#04x} over {}\n",
                    held_as(held)
                ),
            ),
            "writing",
        ),
        Ok(None) => (
            (
                Priority::Info,
                format!(
                    "atomos-init: {request} is {ASKED:#04x} already, or the firmware keeps none: \
                     nothing written\n"
                ),
            ),
            "reading",
        ),
        Err(error) => (
            (
                Priority::Warning,
                format!(
                    "atomos-init: the firmware is not asked to overwrite memory after an orderly \
                     stop, {request} not written {ASKED:#04x}: {}\n",
                    atomos_error::said(error)
                ),
            ),
            "failing to write",
        ),
    };
    let mut said = vec![line];
    if let Some(error) = left_mounted {
        said.push((
            Priority::Warning,
            format!(
                "atomos-init: efivarfs stays mounted as atomos-init mounted it after {done} \
                 {request}, without the options systemd mounts it with: {}\n",
                atomos_error::said(error)
            ),
        ));
    }
    said
}

/// The request's data as it was held, each byte in hexadecimal.
fn held_as(held: &Value) -> String {
    match held.data() {
        [] => "no byte".to_owned(),
        data => data
            .iter()
            .map(|byte| format!("{byte:#04x}"))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_uefi_variables::{Attributes, Value};

    use super::{ASKED, said, to_write};

    /// A request the firmware holds under its attributes, `data`.
    fn held(data: &[u8]) -> Value {
        Value::new(Attributes::PERSISTENT_RUNTIME, data.to_vec())
    }

    /// Verifies: M4.332. Technique: partition. Oracle: specification
    /// (PC Client Platform Reset Attack Mitigation 1.2, section 4.1.2;
    /// decision 0250).
    #[test]
    fn the_request_is_written_0x11_where_the_firmware_keeps_another_and_never_made() {
        for data in [&[0x01][..], &[0x00], &[0x10], &[0xff], &[], &[0x11, 0x00]] {
            assert_eq!(
                to_write(Some(&held(data))),
                Some(held(&[ASKED])),
                "{data:?}"
            );
        }
        // Under the attributes the firmware keeps it under.
        let boot_only = Value::new(Attributes::BOOTSERVICE_ACCESS, vec![0x01]);
        assert_eq!(
            to_write(Some(&boot_only)).map(|value| value.attributes()),
            Some(Attributes::BOOTSERVICE_ACCESS)
        );
        assert_eq!(to_write(Some(&held(&[0x11]))), None);
        assert_eq!(to_write(None), None);
    }

    /// Verifies: M4.332. Technique: partition. Oracle: specification
    /// (decision 0250: a request not asked is said, and the start goes on;
    /// efivarfs left mounted is said apart, by what was done).
    #[test]
    fn the_start_says_what_it_wrote_over_and_warns_where_it_could_not() {
        let request = "MemoryOverwriteRequestControl-e20939be-32d4-41be-a150-897f85d49829";
        let none: Option<&std::io::Error> = None;
        let written = (
            Priority::Info,
            format!(
                "atomos-init: the firmware asked to overwrite memory after every reset, an \
                 orderly stop's included: {request} written 0x11 over 0x01\n"
            ),
        );
        assert_eq!(said(Ok(Some(&held(&[0x01]))), none), vec![written.clone()]);
        assert!(
            said(Ok(Some(&held(&[0x11, 0x00]))), none)[0]
                .1
                .ends_with("written 0x11 over 0x11 0x00\n")
        );
        assert!(
            said(Ok(Some(&held(&[]))), none)[0]
                .1
                .ends_with("written 0x11 over no byte\n")
        );
        let nothing = (
            Priority::Info,
            format!(
                "atomos-init: {request} is 0x11 already, or the firmware keeps none: nothing \
                 written\n"
            ),
        );
        assert_eq!(said(Ok(None), none), vec![nothing.clone()]);
        let refused = std::io::Error::from_raw_os_error(1);
        let unwritten = (
            Priority::Warning,
            format!(
                "atomos-init: the firmware is not asked to overwrite memory after an orderly \
                 stop, {request} not written 0x11: {}\n",
                atomos_error::said(&refused)
            ),
        );
        assert_eq!(said(Err(&refused), none), vec![unwritten.clone()]);
        // Efivarfs not let go of: said apart from whichever it was, by
        // what was done, the write's line never taken back.
        let busy = std::io::Error::from_raw_os_error(16);
        let mounted = |done: &str| {
            (
                Priority::Warning,
                format!(
                    "atomos-init: efivarfs stays mounted as atomos-init mounted it after {done} \
                     {request}, without the options systemd mounts it with: {}\n",
                    atomos_error::said(&busy)
                ),
            )
        };
        assert_eq!(
            said(Ok(Some(&held(&[0x01]))), Some(&busy)),
            vec![written, mounted("writing")]
        );
        assert_eq!(
            said(Ok(None), Some(&busy)),
            vec![nothing, mounted("reading")]
        );
        assert_eq!(
            said(Err(&refused), Some(&busy)),
            vec![unwritten, mounted("failing to write")]
        );
    }
}
