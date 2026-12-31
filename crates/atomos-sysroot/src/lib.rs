// SPDX-License-Identifier: Apache-2.0

//! atomos's sysroot: the libraries atomos builds itself, with their headers
//! and pkg-config files, laid where a build of atomos's programs links
//! against them -- never a library of the machine that builds (roadmap
//! M24.8, its first slice) -- and the firmware atomos builds itself, which
//! every machine a test of atomos's starts boots on -- never the firmware of
//! the machine that tests (decision 0300 point 12, P5).
//!
//! ## What it is
//!
//! A root of its own, `target/sysroot` beneath the workspace, whatever
//! target directory cargo builds into (the variable [`VARIABLE`], which
//! `.cargo/config.toml` sets for every build), laid out as an image lays the
//! same files: the libraries in one of [`LIBRARIES`] -- Debian's multiarch
//! place for a component built in a Debian environment's layout, the base
//! line's `usr/lib` for one built by the line's recipes --, their headers
//! under `usr/include`, their pkg-config files in `pkgconfig` beside the
//! libraries; and the firmware in [`FIRMWARE`]. It is made of
//! **components**, each
//! the result of one recipe of the build facility, by the step an image's
//! build runs: OpenZFS's userland first, built by the same recipe, from the
//! same release, held to the same signature and key, with the same
//! switches. Its environment is held to the sysroot's own lock list, so the
//! result is one with an image's where the image's lock list gives the same
//! packages -- the key then is one -- and a build of its own where not:
//! byte for byte the same as what every image ships once a release builds
//! the userland once and every image takes it (roadmap M24.4).
//!
//! ## Pinned, checked, laid
//!
//! - **Pinned:** each component's pin ([`pin`]) names every file it lays by
//!   its mode and SHA-256, every link, and the step key the facility built
//!   it under. The pins are this crate's own data, `data/<component>.pin`,
//!   written by `cargo xtask sysroot update` from a build of the facility, and
//!   reviewed as every change of what atomos links is.
//! - **Checked:** a build script that links a library of the sysroot calls
//!   [`link`], which holds the sysroot to the pin of each component that
//!   lays a library it links, byte for byte ([`laid::check`]). A sysroot missing, stale or changed ends
//!   the build with one sentence naming [`SETUP`], the command that lays it.
//!   The program `atomos-sysroot-check`, a crate of its own on this one,
//!   says the same of the sysroot before anything compiles ([`verified`]):
//!   what `cargo xtask validate sysroot`, `cargo xtask doctor` and the
//!   CI's driver run, at the cost of compiling the two crates alone. Asked
//!   [`ANSWER`], it also answers, where the sysroot is its pins, each
//!   component's release and the SHA-256 of its pin ([`identified`]), which
//!   a binding generated from a component's headers names (`cargo xtask
//!   build binding`).
//! - **Laid:** `cargo xtask setup` -- and with it every run of the CI's
//!   driver and every release build, before they compile -- lays a sysroot
//!   that is not its pins: each component that is not is built by the
//!   facility, or taken from its kept result, and the sysroot is laid whole,
//!   refusing a result other than its pin ([`laid::lay`]): under another
//!   step key than the pin's as a pin of an older recipe, under the pin's
//!   own as a build that is not reproducible.
//!
//! ## What a build is linked with
//!
//! [`link`] points the linker at a directory of its own in the build
//! script's `OUT_DIR`, and names each library it links by the pinned file's
//! own SHA-256 ([`linked_name`]): a name only that directory holds, so the
//! linker takes the pinned file whatever other directories it searches and
//! in whatever order, and a library of the machine's of the same name is
//! never taken. The directory also holds a link to each library of the
//! sysroot by the names the loader asks for; cargo puts it, being in the
//! target directory, on the dynamic loader's path of every program it runs
//! -- `cargo test`, `cargo run`, and the programs a test starts -- so the
//! tests run against the sysroot's libraries too. A program as shipped
//! carries no run path: on an image the loader finds the libraries where the
//! image's package puts them.
//!
//! ## Adding a component
//!
//! A component is a pin in [`COMPONENTS`] and the recipe that makes it. The
//! components already there are not built again: one laid as its pin is
//! carried over from the sysroot, and one that is not is laid from its own
//! kept result, under its own key.
//!
//! ## Linked by a build script
//!
//! A crate that links a library of the sysroot says so in its build
//! script, whose whole `main` is [`link`]; where the sysroot is not named,
//! as here, what it says to cargo is the one sentence that ends the build:
//!
//! ```
//! let said = atomos_sysroot::link(&["zfs"], |_| None);
//! assert_eq!(
//!     said,
//!     [format!(
//!         "cargo::error=the sysroot cannot be linked against: {} is not set: \
//!          `.cargo/config.toml` names the sysroot, and cargo gives a build script its \
//!          OUT_DIR; `{}` lays it",
//!         atomos_sysroot::VARIABLE,
//!         atomos_sysroot::SETUP
//!     )]
//! );
//! ```
//!
//! This crate is a library alone, no program's, so that a build script may
//! link it (CONTRIBUTING.md §5d, rule 4, C-DEPS-3): what build scripts, the
//! program `atomos-sysroot-check`, the workspace's own tasks
//! (`atomos-manual-build`) and the fuzz target of the pin's reader link.

#![forbid(unsafe_code)]

pub mod laid;
pub mod pin;

use std::path::{Path, PathBuf};

use crate::pin::Pin;

/// The variable that names the sysroot: `.cargo/config.toml` sets it to
/// `target/sysroot` below the workspace, for every build and every program
/// cargo runs.
pub const VARIABLE: &str = "ATOMOS_SYSROOT";

/// The command that lays the sysroot.
pub const SETUP: &str = "cargo xtask setup";

/// Where the sysroot's libraries are, below it, in the order a library is
/// looked for: Debian's multiarch place, where a component built in a
/// Debian environment's layout puts them (OpenZFS's userland), and the base
/// line's own, `/usr/lib` (its layout's `libraries`), where a component
/// built by the line's recipes puts them (FFmpeg).
pub const LIBRARIES: [&str; 2] = ["usr/lib/x86_64-linux-gnu", "usr/lib"];

/// The directory below a build script's `OUT_DIR` the linker is pointed at.
pub const LINKED: &str = "sysroot-libraries";

/// Where the sysroot's firmware is, below it: edk2's OVMF built for Secure
/// Boot (`atomos_modules::ovmf`), its flash images by the names Debian's
/// OVMF gives the same build, and the record of its build beside them.
pub const FIRMWARE: &str = "usr/share/OVMF";

/// Every component of the sysroot, by its pin's text: the recipe's name and
/// what it lays.
pub const COMPONENTS: &[(&str, &str)] = &[
    ("ffmpeg", include_str!("../data/ffmpeg.pin")),
    ("openzfs", include_str!("../data/openzfs.pin")),
    ("libpq", include_str!("../data/libpq.pin")),
    ("ovmf", include_str!("../data/ovmf.pin")),
];

/// Why the sysroot cannot be linked against.
#[derive(Debug, thiserror::Error)]
pub enum Unlinkable {
    /// The build was not given a variable it needs: [`VARIABLE`], which
    /// `.cargo/config.toml` sets for every build, or `OUT_DIR`, which cargo
    /// gives every build script.
    #[error(
        "{0} is not set: `.cargo/config.toml` names the sysroot, and cargo gives a build script its OUT_DIR"
    )]
    Unnamed(&'static str),
    /// A pin of this crate does not read.
    #[error("the pin of {component}")]
    Pin {
        /// Which.
        component: &'static str,
        /// What is wrong with it.
        #[source]
        source: pin::Malformed,
    },
    /// A library asked for is in no component, or its development link
    /// leads to no file of its pin.
    #[error("no component of the sysroot lays a file for lib{0}.so")]
    Unknown(String),
    /// No component of the sysroot is of the name asked for.
    #[error("the sysroot has no component {0}")]
    NoSuchComponent(String),
    /// The sysroot is not its pins'.
    #[error(transparent)]
    Stale(#[from] laid::Stale),
    /// An earlier directory the linker was pointed at could not be taken
    /// away.
    #[error(transparent)]
    Removed(#[from] atomos_removal::Error),
    /// The directory the linker is pointed at could not be made.
    #[error("making {}", path.display())]
    Linked {
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// The pin of the component `name`: the firmware's, `ovmf`, which
/// `atomos_qemu` holds a machine's firmware to.
///
/// # Errors
///
/// [`Unlinkable::Pin`] for a pin that does not read, and
/// [`Unlinkable::NoSuchComponent`] for a name no component has.
pub fn component(name: &str) -> Result<Pin, Unlinkable> {
    components()?
        .into_iter()
        .find(|pin| pin.component == name)
        .ok_or_else(|| Unlinkable::NoSuchComponent(name.to_owned()))
}

/// Every component's pin.
///
/// # Errors
///
/// [`Unlinkable::Pin`] for a pin that does not read.
pub fn components() -> Result<Vec<Pin>, Unlinkable> {
    COMPONENTS
        .iter()
        .map(|(component, text)| {
            pin::read(text).map_err(|source| Unlinkable::Pin { component, source })
        })
        .collect()
}

/// Whether `path`, of a recipe's result, is laid into the sysroot: what a
/// build of atomos's programs reads ([`is_development`]), and the firmware
/// its tests' machines start on ([`is_firmware`]).
#[must_use]
pub fn holds(path: &str) -> bool {
    is_development(path) || is_firmware(path)
}

/// Whether `path`, of a recipe's result, is of the firmware: a file of
/// [`FIRMWARE`] itself, none of a directory below it.
#[must_use]
pub fn is_firmware(path: &str) -> bool {
    path.strip_prefix(FIRMWARE)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

/// Whether `path`, of a recipe's result, is what a compile and a link of a
/// program read -- the headers, every shared library with its links, and
/// the pkg-config files. Not a static archive or a libtool file: atomos
/// links dynamically, one copy per library (§3).
#[must_use]
pub fn is_development(path: &str) -> bool {
    path.starts_with("usr/include/")
        || LIBRARIES.iter().any(|libraries| {
            path.strip_prefix(libraries)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(is_development_below_libraries)
        })
}

/// Whether `name`, a path below a directory of [`LIBRARIES`], is laid: a
/// shared library or a link to one directly in it, or a pkg-config file
/// directly in its `pkgconfig`.
fn is_development_below_libraries(name: &str) -> bool {
    match name.strip_prefix("pkgconfig/") {
        Some(file) => {
            !file.contains('/')
                && file
                    .rsplit_once('.')
                    .is_some_and(|(_, suffix)| suffix == "pc")
        }
        None => {
            !name.contains('/')
                && name.starts_with("lib")
                && name.split('.').skip(1).any(|suffix| suffix == "so")
        }
    }
}

/// The name the linker is given for the library `library` whose file has
/// the SHA-256 `sha256`: `libzfs-<SHA-256>.so`, a name no directory but the
/// one [`directives`] makes holds, so that the linker can take no other
/// file, wherever else it searches and in whatever order.
#[must_use]
pub fn linked_name(library: &str, sha256: &[u8; 32]) -> String {
    format!("lib{library}-{}.so", atomos_hexadecimal::encode(sha256))
}

/// The file's name of `path` where it lies directly in `libraries`, a
/// directory of [`LIBRARIES`]: a library, or a link to one, the loader asks
/// for by that name.
fn library_name<'a>(path: &'a str, libraries: &str) -> Option<&'a str> {
    path.strip_prefix(libraries)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|name| !name.contains('/'))
}

/// What a build script says to cargo to link `libraries` -- `zfs` for
/// `libzfs.so` -- against the sysroot at `sysroot` of `components`, with
/// `out` its `OUT_DIR`: each component that lays one of `libraries` held to
/// its pin first -- that one alone, so that a build linking OpenZFS waits
/// for no firmware and is not built again when the firmware is pinned anew
/// -- then the directory the linker is pointed at made anew in `out`, and
/// each of `libraries` linked dynamically by the pinned file's own path.
///
/// That directory holds a link to every library of those pins, by the names
/// the loader asks for, for the programs cargo runs; and, for each of
/// `libraries`, a link to its pinned file by [`linked_name`], which the
/// linker is given verbatim (`-l:libzfs-<SHA-256>.so`). A library of the
/// machine's -- the same name, even the same soname -- is in no directory
/// the linker searches under that name, so no search order can bring it in.
/// The linker drops a library a program calls nothing of (`--as-needed`).
///
/// # Errors
///
/// [`Unlinkable`]: a library no component lays, a sysroot not its pins',
/// or the directory not made.
pub fn directives(
    components: &[Pin],
    libraries: &[&str],
    (sysroot, out): (&Path, &Path),
) -> Result<Vec<String>, Unlinkable> {
    let files = libraries
        .iter()
        .map(|library| {
            components
                .iter()
                .enumerate()
                .find_map(|(index, pin)| pin.library(library).map(|found| (index, found)))
                .map(|(index, (file, sha256))| (index, linked_name(library, sha256), file))
                .ok_or_else(|| Unlinkable::Unknown((*library).to_owned()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    // The components that lay a library asked for, and no other: a build
    // that links libzfs is held to OpenZFS's pin alone, never waits for the
    // firmware to be built, and is not built again when it is pinned anew.
    let supplying: Vec<&Pin> = components
        .iter()
        .enumerate()
        .filter(|(index, _)| files.iter().any(|(by, ..)| by == index))
        .map(|(_, pin)| pin)
        .collect();
    let mut said = vec![format!("cargo:rerun-if-env-changed={VARIABLE}")];
    let linked = out.join(LINKED);
    let made = |source| Unlinkable::Linked {
        path: linked.clone(),
        source,
    };
    for pin in &supplying {
        laid::check(sysroot, pin)?;
    }
    atomos_removal::taken_away(&linked)?;
    std::fs::create_dir_all(&linked).map_err(made)?;
    for pin in &supplying {
        said.extend(
            (pin.entries.keys())
                .map(|path| format!("cargo:rerun-if-changed={}", sysroot.join(path).display())),
        );
        // A name a component lays in two directories is the one the loader
        // finds first, as `Pin::library` takes it: multiarch's.
        let mut named = std::collections::BTreeSet::new();
        for libraries in LIBRARIES {
            for (path, name) in (pin.entries.keys())
                .filter_map(|path| library_name(path, libraries).map(|name| (path, name)))
            {
                if named.insert(name) {
                    std::os::unix::fs::symlink(sysroot.join(path), linked.join(name))
                        .map_err(made)?;
                }
            }
        }
    }
    for (_, name, file) in &files {
        std::os::unix::fs::symlink(sysroot.join(file), linked.join(name)).map_err(made)?;
    }
    said.push(format!(
        "cargo:rustc-link-search=native={}",
        linked.display()
    ));
    said.extend(
        files
            .iter()
            .map(|(_, name, _)| format!("cargo:rustc-link-lib=dylib:+verbatim={name}")),
    );
    Ok(said)
}

/// The sysroot [`VARIABLE`] names, read with `variable`, held to every
/// component's pin: what the program `atomos-sysroot-check` says before
/// anything compiles, and what [`link`] holds a build to.
///
/// # Errors
///
/// [`Unlinkable`]: no sysroot named, a pin that does not read, or a
/// sysroot not its pins'.
pub fn verified(
    variable: impl Fn(&'static str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, Unlinkable> {
    let sysroot = variable(VARIABLE)
        .filter(|named| !named.is_empty())
        .map(PathBuf::from)
        .ok_or(Unlinkable::Unnamed(VARIABLE))?;
    for pin in components()? {
        laid::check(&sysroot, &pin)?;
    }
    Ok(sysroot)
}

/// The word the program `atomos-sysroot-check` is given to answer, beside
/// its check, each component's release and pin ([`identified`]).
pub const ANSWER: &str = "components";

/// What the program `atomos-sysroot-check components` answers of the
/// sysroot at `sysroot` once it is every one of `pins` ([`verified`]), a
/// line each: `sysroot <path>`, then, in the pins' order, `component <name>
/// <release> <SHA-256 of its pin>`, the digest of the pin's text -- its
/// file's bytes, which [`Pin::text`] writes again byte for byte -- in
/// lowercase hexadecimal: what a binding generated from a component's
/// headers names as the headers it was generated from (atomos-ci's
/// `binding`, decision 0261), so that a pin that moves moves the binding
/// with it.
#[must_use]
pub fn identified(sysroot: &Path, pins: &[Pin]) -> String {
    let mut lines = vec![format!("sysroot {}", sysroot.display())];
    lines.extend(pins.iter().map(|pin| {
        format!(
            "component {} {} {}",
            pin.component,
            pin.version,
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(pin.text().as_bytes()))
        )
    }));
    lines.join("\n") + "\n"
}

/// What a build script says to cargo to link `libraries` -- `zfs` for
/// `libzfs.so` -- against the sysroot [`VARIABLE`] names, its `OUT_DIR` as
/// cargo gives it, each read with `variable`: the whole body of the
/// script's `main` is
///
/// ```
/// for line in atomos_sysroot::link(&["zfs"], std::env::var_os) {
///     println!("{line}");
/// }
/// ```
///
/// A sysroot missing, stale or changed ends the build with one sentence
/// that names [`SETUP`]: cargo's `cargo::error`, after which the script
/// ends well, so that cargo says that sentence and not the script's whole
/// output.
#[must_use]
pub fn link(
    libraries: &[&str],
    variable: impl Fn(&'static str) -> Option<std::ffi::OsString>,
) -> Vec<String> {
    let named = |name: &'static str| {
        variable(name)
            .filter(|named| !named.is_empty())
            .map(PathBuf::from)
            .ok_or(Unlinkable::Unnamed(name))
    };
    said(
        named(VARIABLE).and_then(|sysroot| {
            directives(&components()?, libraries, (&sysroot, &named("OUT_DIR")?))
        }),
    )
}

/// What a build script says to cargo for `directives`.
#[must_use]
pub fn said(directives: Result<Vec<String>, Unlinkable>) -> Vec<String> {
    match directives {
        Ok(lines) => lines,
        Err(error) => vec![format!("cargo::error={}", refusal(&error))],
    }
}

/// The one sentence a build that cannot link says: what is wrong, and the
/// command that lays the sysroot.
#[must_use]
pub fn refusal(error: &Unlinkable) -> String {
    format!(
        "the sysroot cannot be linked against: {}; `{SETUP}` lays it",
        atomos_error::said(error).replace('\n', " ")
    )
}

#[cfg(test)]
mod tests {
    use super::{
        COMPONENTS, FIRMWARE, LIBRARIES, component, components, holds, identified, is_development,
    };

    #[test]
    fn the_sysroot_and_each_component_are_said_with_its_release_and_its_pin_s_digest() {
        // Requirement: a binding generated from a component's headers
        // names the component's release and its pin (decision 0261, the
        // generator's sysroot source). Technique: every component of the
        // table said. Oracle: the pin's own first line and the SHA-256 of
        // its text, as the digest's one crate computes it.
        let pins = components().expect("every pin reads");
        let said = identified(std::path::Path::new("/the/sysroot"), &pins);
        let mut lines = said.lines();
        assert_eq!(lines.next(), Some("sysroot /the/sysroot"));
        for ((component, text), pin) in COMPONENTS.iter().zip(&pins) {
            // The digest is the pin file's own: its text, as read, written
            // again byte for byte.
            assert_eq!(
                lines.next().map(str::to_owned),
                Some(format!(
                    "component {component} {} {}",
                    pin.version,
                    atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                        text.as_bytes()
                    ))
                ))
            );
        }
        assert_eq!(lines.next(), None);
        assert!(said.ends_with('\n'), "{said:?}");
    }

    #[test]
    fn a_component_is_found_by_its_name_and_a_name_of_none_is_refused() {
        // Requirement: the firmware's pin is had by its component's name
        // (ovmfsipi addendum R128-6 (1)). Technique: each name of the table,
        // and one of none. Oracle: the table's names.
        for (name, _) in COMPONENTS {
            assert_eq!(component(name).expect("a component").component, *name);
        }
        assert!(matches!(
            component("seabios"),
            Err(super::Unlinkable::NoSuchComponent(name)) if name == "seabios"
        ));
    }

    #[test]
    fn every_component_s_pin_reads_and_is_named_as_its_recipe() {
        // Requirement: the pins are this crate's data and read (module
        // documentation). Technique: every pin read. Oracle: the table's
        // name equals the pin's own.
        let pins = components().expect("every pin reads");
        for ((name, _), pin) in COMPONENTS.iter().zip(&pins) {
            assert_eq!(*name, pin.component);
        }
    }

    #[test]
    fn the_sysroot_takes_headers_shared_libraries_and_pkg_config_files_alone() {
        // Requirement: the sysroot holds headers, `.so` and pkg-config
        // files (zfssysroot, item 1). Technique: equivalence classes of a
        // result's paths. Oracle: §3, dynamic linking only.
        for path in [
            "usr/include/libzfs/libzfs.h",
            "usr/include/libspl/sys/list.h",
            "usr/lib/x86_64-linux-gnu/libzfs.so",
            "usr/lib/x86_64-linux-gnu/libzfs.so.7",
            "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0",
            "usr/lib/x86_64-linux-gnu/pkgconfig/libzfs.pc",
        ] {
            assert!(is_development(path), "{path} is laid");
        }
        for path in [
            "usr/lib/x86_64-linux-gnu/libzfs.a",
            "usr/lib/x86_64-linux-gnu/libzfs.la",
            "usr/lib/x86_64-linux-gnu/security/pam_zfs_key.so",
            "usr/lib/x86_64-linux-gnu/pkgconfig/nested/libzfs.pc",
            "usr/lib/x86_64-linux-gnu/pkgconfig/README",
            "usr/lib/x86_64-linux-gnu/zfs.so",
            "usr/sbin/zpool",
            "usr/lib/systemd/system/zfs-zed.service",
            LIBRARIES[0],
            LIBRARIES[1],
        ] {
            assert!(!is_development(path), "{path} is not laid");
        }
    }

    #[test]
    fn the_line_s_usr_lib_is_taken_as_multiarch_is() {
        // Requirement: a component the line's recipes build lays its
        // libraries and pkg-config files in the line's `/usr/lib`
        // (atomos_base_line::BASE's layout; mediacodec, the FFmpeg
        // component). Technique: equivalence classes of a line recipe's
        // result's paths. Oracle: §3, dynamic linking only, as for
        // multiarch.
        for path in [
            "usr/include/libavcodec/avcodec.h",
            "usr/lib/libavcodec.so",
            "usr/lib/libavcodec.so.63",
            "usr/lib/libavcodec.so.63.24.100",
            "usr/lib/pkgconfig/libavcodec.pc",
        ] {
            assert!(is_development(path), "{path} is laid");
        }
        for path in [
            "usr/lib/libz_rs.a",
            "usr/lib/libvorbis.la",
            "usr/lib/pkgconfig/nested/libavcodec.pc",
            "usr/lib/pkgconfig/README",
            "usr/lib/systemd/libsystemd-shared.so",
            "usr/lib/x86_64-linux-gnu/nested/libz.so",
            "usr/share/ffmpeg/examples/demux.c",
            "usr/bin/ffmpeg",
        ] {
            assert!(!is_development(path), "{path} is not laid");
        }
    }

    #[test]
    fn the_sysroot_takes_the_firmware_s_files_and_what_a_build_reads_alone() {
        // Requirement: the sysroot holds the firmware every test machine
        // starts on beside what a build reads (decision 0300 point 12, P5;
        // ovmfsipi addendum R128-6 (1)). Technique: equivalence classes of
        // a result's paths. Oracle: the firmware's one directory and the
        // development files.
        for path in [
            "usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
            "usr/share/OVMF/OVMF_VARS_4M.fd",
            "usr/share/OVMF/OVMF_CODE_4M.secboot.record",
            "usr/include/libzfs/libzfs.h",
            "usr/lib/x86_64-linux-gnu/libzfs.so.7",
        ] {
            assert!(holds(path), "{path} is laid");
        }
        for path in [
            FIRMWARE,
            "usr/share/OVMF/",
            "usr/share/OVMF/nested/OVMF_VARS_4M.fd",
            "usr/share/OVMFX/OVMF_VARS_4M.fd",
            "usr/share/qemu/edk2-x86_64-secure-code.fd",
            "usr/sbin/zpool",
        ] {
            assert!(!holds(path), "{path} is not laid");
        }
    }
}
