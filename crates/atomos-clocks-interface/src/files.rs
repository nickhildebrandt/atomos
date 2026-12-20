// SPDX-License-Identifier: GPL-3.0-or-later

//! The files the Clocks keep a person's state in, under
//! `$XDG_STATE_HOME/atomos-clocks/` (decision 0138), the XDG Base Directory
//! specification's place for "data that should persist between restarts":
//! state, not settings -- it changes while the clocks run, and a person
//! never sets it.
//!
//! Each file is one `GVariant` of a fixed type in its normal form, written
//! whole to a new file renamed over the old, readable by the person alone
//! ([`FLAGS`]): Clocks keeps its stopwatches in `stopwatches`, an
//! `aa{sv}`; the alarm service its alarms and timers in `alarms`, an
//! `(aa{sv}aa{sv})`. A file is untrusted input (rules R18.2): one not in
//! the normal form of its type is refused whole ([`decoded`]).
//!
//! The time since boot a record keeps counts in one boot: its identity is
//! the kernel's, at [`BOOT_ID`] ([`boot`]).

use std::path::{Path, PathBuf};

use atomos_clocks_model::moment;

/// The directory under the person's state directory the Clocks keep their
/// files in.
pub const DIRECTORY: &str = "atomos-clocks";

/// Clocks' file of stopwatches.
pub const STOPWATCHES: &str = "stopwatches";

/// The type of [`STOPWATCHES`].
pub const STOPWATCHES_TYPE: &str = "aa{sv}";

/// The alarm service's file of alarms and timers.
pub const ALARMS: &str = "alarms";

/// The type of [`ALARMS`]: the alarms' records, then the timers'.
pub const ALARMS_TYPE: &str = "(aa{sv}aa{sv})";

/// How a file is written: to a new file renamed over the old, so that a
/// reader finds the old file or the new and never part of one, readable by
/// the person alone.
pub const FLAGS: gio::FileCreateFlags =
    gio::FileCreateFlags::PRIVATE.union(gio::FileCreateFlags::REPLACE_DESTINATION);

/// Where the kernel gives the identity of the boot.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// The path of the file `name` under `state`, the person's state directory
/// (`glib::user_state_dir`).
#[must_use]
pub fn path(state: &Path, name: &str) -> PathBuf {
    state.join(DIRECTORY).join(name)
}

/// The value of a file's `bytes`, of the type `kind`; none where they are
/// not its normal form, or `kind` is no type.
#[must_use]
pub fn decoded(bytes: &[u8], kind: &str) -> Option<glib::Variant> {
    let kind = glib::VariantTy::new(kind).ok()?;
    let value = glib::Variant::from_bytes_with_type(&glib::Bytes::from(bytes), kind);
    value.is_normal_form().then_some(value)
}

/// The bytes of a file of `value`: its normal form.
#[must_use]
pub fn encoded(value: &glib::Variant) -> glib::Bytes {
    value.normal_form().data_as_bytes()
}

/// The identity of the boot, as the kernel writes it -- its UUID and a line
/// break -- or none where `text` is not one.
#[must_use]
pub fn boot(text: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(text).ok()?;
    let identity = text.strip_suffix('\n').unwrap_or(text);
    moment::is_boot(identity).then(|| identity.to_owned())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use glib::prelude::*;

    use super::{ALARMS, ALARMS_TYPE, STOPWATCHES_TYPE, boot, decoded, encoded, path};

    /// A boot's identity.
    const BOOT: &str = "0d7f3c6e-55aa-4f0e-9b1c-2a3b4c5d6e7f";

    #[test]
    fn the_kernel_s_boot_identity_is_read_without_its_line_break() {
        assert_eq!(boot(format!("{BOOT}\n").as_bytes()).as_deref(), Some(BOOT));
        assert_eq!(boot(BOOT.as_bytes()).as_deref(), Some(BOOT));
        assert_eq!(boot(b"not a boot\n"), None);
        assert_eq!(boot(&[0xff; 37]), None);
    }

    #[test]
    fn a_file_reads_back_as_written_and_one_not_in_the_normal_form_is_refused() {
        let value = glib::Variant::tuple_from_iter([
            crate::records::written(&[]),
            crate::records::written(&[]),
        ]);
        let bytes = encoded(&value);
        assert_eq!(decoded(&bytes, ALARMS_TYPE), Some(value));
        assert_eq!(decoded(b"\x01\x02\x03", STOPWATCHES_TYPE), None);
        assert_eq!(decoded(&bytes, "no type"), None);
        assert_eq!(
            path(Path::new("/state"), ALARMS),
            Path::new("/state/atomos-clocks/alarms")
        );
        assert_eq!(().to_variant().type_().as_str(), "()");
    }
}
