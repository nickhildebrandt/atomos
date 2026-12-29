// SPDX-License-Identifier: Apache-2.0

//! The directories systemd reads units and presets from and runs
//! generators and programs from: what a file there starts, so that only the
//! unit builder writes there. The image's tree (`atomos-modulekit`), which
//! keeps them for the unit builder, the realisers (`atomos-composition`),
//! which refuse a file of another kind there, and the configuration
//! (`atomos-config`), which refuses a person's copy into them (Q-099), read
//! one list.

/// Every directory systemd reads units from, in an image: the ones its own
/// search path names, those that outrank `/etc/systemd/system` included --
/// `system.control` is read before it, and `system.attached` holds portable
/// services -- and the system-wide ones of a person's manager, those under
/// `share` included, which it reads through `$XDG_DATA_DIRS`.
///
/// What a person's files may not reach into, and what the build's system-file
/// writer refuses to everything but the unit builder: a unit in an image is
/// the builder's typed record, rendered.
pub const UNIT_DIRECTORIES: &[&str] = &[
    "/etc/systemd/system",
    "/etc/systemd/system.control",
    "/etc/systemd/system.attached",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/systemd/user",
    "/etc/xdg/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
    "/usr/local/share/systemd/user",
    "/usr/share/systemd/user",
];

/// Every directory systemd runs generators from, in an image: a system
/// manager's and a person's, those under `/usr/local` and `/lib` included,
/// and those of the generators of the managers' environment
/// (systemd.generator(7), systemd.environment-generator(7)). A generator
/// runs at every start and every reload, before any unit is loaded --
/// a system manager's as root -- and what it writes is a unit, or the
/// environment every unit starts in: a link here is a unit's writer as much
/// as a file in [`UNIT_DIRECTORIES`] is a unit.
pub const GENERATOR_DIRECTORIES: &[&str] = &[
    "/etc/systemd/system-generators",
    "/usr/local/lib/systemd/system-generators",
    "/usr/lib/systemd/system-generators",
    "/lib/systemd/system-generators",
    "/etc/systemd/user-generators",
    "/usr/local/lib/systemd/user-generators",
    "/usr/lib/systemd/user-generators",
    "/lib/systemd/user-generators",
    "/etc/systemd/system-environment-generators",
    "/usr/local/lib/systemd/system-environment-generators",
    "/usr/lib/systemd/system-environment-generators",
    "/lib/systemd/system-environment-generators",
    "/etc/systemd/user-environment-generators",
    "/usr/local/lib/systemd/user-environment-generators",
    "/usr/lib/systemd/user-environment-generators",
    "/lib/systemd/user-environment-generators",
];

/// Every directory systemd reads presets from, in an image: a system
/// manager's and a person's (systemd.preset(5)). `systemctl preset` and
/// `preset-all` enable what an `enable` line there names -- a package's
/// script asks for it as it installs, and systemd applies them all at a
/// first boot, which an image's empty `/etc/machine-id` says this is not
/// (machine-id(5)) and a machine whose identity is made again would be --
/// so a preset is a link that enables a unit, written later and in no
/// build's record.
pub const PRESET_DIRECTORIES: &[&str] = &[
    "/etc/systemd/system-preset",
    "/usr/local/lib/systemd/system-preset",
    "/usr/lib/systemd/system-preset",
    "/lib/systemd/system-preset",
    "/etc/systemd/user-preset",
    "/usr/local/lib/systemd/user-preset",
    "/usr/lib/systemd/user-preset",
    "/lib/systemd/user-preset",
];

/// Every directory systemd runs programs from at shutdown or around sleep,
/// in an image (systemd-shutdown(8), systemd-suspend.service(8)): each runs
/// as root, outside every unit and so without the baseline, as a generator
/// does.
pub const SHUTDOWN_AND_SLEEP_DIRECTORIES: &[&str] = &[
    "/etc/systemd/system-shutdown",
    "/usr/local/lib/systemd/system-shutdown",
    "/usr/lib/systemd/system-shutdown",
    "/lib/systemd/system-shutdown",
    "/etc/systemd/system-sleep",
    "/usr/local/lib/systemd/system-sleep",
    "/usr/lib/systemd/system-sleep",
    "/lib/systemd/system-sleep",
];

/// Whether `path` -- absolute, or as an image keys it, without its leading
/// slash -- is in, or is, one of systemd's directories: one it reads units
/// from ([`UNIT_DIRECTORIES`]), runs generators from
/// ([`GENERATOR_DIRECTORIES`]), reads presets from
/// ([`PRESET_DIRECTORIES`]) or runs programs from at shutdown or around
/// sleep ([`SHUTDOWN_AND_SLEEP_DIRECTORIES`]). What the build's tree keeps
/// for the unit builder alone: anything else that wrote there would start
/// something without the baseline (§12).
#[must_use]
pub fn in_systemd_s_directories(path: &str) -> bool {
    let path = path.trim_start_matches('/');
    systemd_s_directories().any(|directory| {
        path.strip_prefix(directory)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Whether `path` -- absolute, or as an image keys it -- is a directory
/// above one of systemd's directories ([`in_systemd_s_directories`]):
/// `/usr/lib`, `/etc/systemd`, `/lib`. A link or a file there decides where
/// what systemd reads from below it is, so it is kept as one of them is.
#[must_use]
pub fn leads_into_systemd_s_directories(path: &str) -> bool {
    let path = path.trim_start_matches('/');
    !path.is_empty()
        && systemd_s_directories().any(|directory| {
            directory
                .strip_prefix(path)
                .is_some_and(|rest| rest.starts_with('/'))
        })
}

/// Systemd's directories as an image keys them, without the leading slash.
fn systemd_s_directories() -> impl Iterator<Item = &'static str> {
    UNIT_DIRECTORIES
        .iter()
        .chain(GENERATOR_DIRECTORIES)
        .chain(PRESET_DIRECTORIES)
        .chain(SHUTDOWN_AND_SLEEP_DIRECTORIES)
        .map(|directory| directory.trim_start_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::{
        GENERATOR_DIRECTORIES, PRESET_DIRECTORIES, SHUTDOWN_AND_SLEEP_DIRECTORIES,
        UNIT_DIRECTORIES, in_systemd_s_directories, leads_into_systemd_s_directories,
    };

    /// Verifies: REQ-RESOURCE-78. Technique: partition -- each directory
    /// of each of the four lists, a file in it, with and without the
    /// leading slash, a directory above one, and the paths beside them.
    /// Oracle: systemd.unit(5)'s, systemd.generator(7)'s,
    /// systemd.preset(5)'s and systemd-shutdown(8)'s search paths: a path is
    /// in one of them, above one, or neither, never both.
    #[test]
    fn a_path_is_in_above_or_beside_systemd_s_directories() {
        for directory in UNIT_DIRECTORIES
            .iter()
            .chain(GENERATOR_DIRECTORIES)
            .chain(PRESET_DIRECTORIES)
            .chain(SHUTDOWN_AND_SLEEP_DIRECTORIES)
        {
            for path in [
                (*directory).to_owned(),
                format!("{directory}/mine.service"),
                format!(
                    "{}/mine.service.d/a.conf",
                    directory.trim_start_matches('/')
                ),
            ] {
                assert!(in_systemd_s_directories(&path), "{path}");
                assert!(!leads_into_systemd_s_directories(&path), "{path}");
            }
        }
        for above in [
            "/etc/systemd",
            "/usr/lib",
            "usr/lib/systemd",
            "/lib",
            "/etc",
        ] {
            assert!(leads_into_systemd_s_directories(above), "{above}");
            assert!(!in_systemd_s_directories(above), "{above}");
        }
        for beside in [
            "",
            "/",
            "/etc/systemd/systemx/a.service",
            "/etc/systemd/journald.conf",
            "/usr/lib/systemd/systemd-udevd",
            "/srv/etc/systemd/system/a.service",
        ] {
            assert!(!in_systemd_s_directories(beside), "{beside}");
            assert!(!leads_into_systemd_s_directories(beside), "{beside}");
        }
    }
}
