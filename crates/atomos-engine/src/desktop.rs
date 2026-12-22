// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop, laid into the image of a machine with a desktop
//! session (Q-465, roadmap M12.1): its internal programs -- the compositor,
//! and the Clocks' alarm service and the broker that wakes the machine for
//! it (decision 0138) -- every app of the kit, and what each app needs
//! beside its program -- its desktop entry, its icons, its message
//! catalogues and its compiled settings schema.
//!
//! The desktop is atomos's own, as its programs and its manual are, and
//! reaches an image as they do: the release step builds it into a directory
//! beside `atomos` -- the Debian package lays it there -- which the command
//! line reads, or the one it is told, and hands to the build, which writes
//! it once the steps have run, when the image's libraries are there to hold
//! each program to (decision 0039). No module builds it, as none compiles a
//! program (decision 0070). The libraries, Mesa, the fonts, the icon theme
//! and the session's bus come from Debian's packages, which the `desktop`
//! module installs.
//!
//! The directory is a tree rooted where the image is: what is in it is
//! where it goes. So that a directory handed to the build can put nothing
//! anywhere else -- over a program of the image's own, say -- every file in
//! it is one of the places `placed` names, or the directory is refused.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_config::schema::Config;
use atomos_config::schema::desktop::{
    APPS, App, CONSOLES_PROGRAM, CONSOLES_UNIT, INTERNAL_PROGRAMS, SCHEMAS,
};
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;

/// The atomos Desktop's files, read: each by its path under the image's
/// root, without the leading `/`, in path order.
#[derive(Clone, PartialEq, Eq)]
pub struct Desktop {
    files: BTreeMap<String, Vec<u8>>,
}

impl std::fmt::Debug for Desktop {
    /// By how much it is, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Desktop({} files, {} bytes)",
            self.files.len(),
            self.files.values().map(Vec::len).sum::<usize>()
        )
    }
}

/// Why the desktop could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The directory could not be read as a release lays it out.
    #[error(transparent)]
    Tree(#[from] crate::tree::Unread),
    /// A file the desktop needs, missing: the directory is not this
    /// atomos's desktop, or not whole.
    #[error("{} has no {file}: it is no atomos Desktop this atomos built", directory.display())]
    Missing {
        /// The directory.
        directory: PathBuf,
        /// The file, by its path under the image's root.
        file: String,
    },
    /// A file in a place no part of the desktop goes.
    #[error("{} has {file}, which is no part of the atomos Desktop: it lays its programs, their entries, icons, catalogues and settings schemas, and nothing else", directory.display())]
    Elsewhere {
        /// The directory.
        directory: PathBuf,
        /// The file, by its path under the image's root.
        file: String,
    },
}

/// What a file of the desktop is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    /// A program, by the name the build holds it to the image's libraries
    /// under.
    Program(&'static str),
    /// Anything else of it: data everybody reads.
    Data,
}

/// `path`'s file under `relative`, without its leading `/`.
fn under(relative: &str) -> &str {
    relative.trim_start_matches('/')
}

/// An internal program's name, the last component of its path.
fn named(path: &'static str) -> &'static str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// What `file` -- a path under the image's root, without the leading `/` --
/// is of the desktop, or `None` where no part of it goes there: an internal
/// program -- the compositor, the broker that wakes the machine and the
/// alarm service; an app's program, desktop entry, metadata, compiled schema
/// and its source; an icon named by an app's identifier in the `hicolor`
/// theme; and a message catalogue of an app's domain, its program's name.
fn placed(file: &str) -> Option<Placed> {
    if let Some(program) = INTERNAL_PROGRAMS
        .into_iter()
        .find(|program| file == under(program))
    {
        return Some(Placed::Program(named(program)));
    }
    let schemas = under(SCHEMAS);
    if file == format!("{schemas}/gschemas.compiled") {
        return Some(Placed::Data);
    }
    APPS.iter().find_map(|app| of_app(app, file, schemas))
}

/// What `file` is of `app`, where it is the app's.
fn of_app(app: &App, file: &str, schemas: &str) -> Option<Placed> {
    let App {
        program,
        identifier,
    } = *app;
    if file == format!("usr/bin/{program}") {
        return Some(Placed::Program(program));
    }
    let named = [
        format!("usr/share/applications/{identifier}.desktop"),
        format!("{schemas}/{identifier}.gschema.xml"),
    ];
    if named.contains(&file.to_owned()) {
        return Some(Placed::Data);
    }
    let icon = file
        .strip_prefix("usr/share/icons/hicolor/")
        .and_then(|rest| rest.rsplit('/').next())
        .is_some_and(|name| {
            name.strip_prefix(identifier)
                .is_some_and(|rest| rest.starts_with(['.', '-']))
        });
    let catalogue = file
        .strip_prefix("usr/share/locale/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(language, rest)| {
            !language.is_empty() && rest == format!("LC_MESSAGES/{program}.mo")
        });
    (icon || catalogue).then_some(Placed::Data)
}

/// Every file a desktop cannot be without: each program, each app's desktop
/// entry and settings schema, and the schemas compiled.
fn needed() -> Vec<String> {
    let schemas = under(SCHEMAS);
    INTERNAL_PROGRAMS
        .into_iter()
        .map(|program| under(program).to_owned())
        .chain(std::iter::once(format!("{schemas}/gschemas.compiled")))
        .chain(APPS.iter().flat_map(|app| {
            [
                format!("usr/bin/{}", app.program),
                format!("usr/share/applications/{}.desktop", app.identifier),
                format!("{schemas}/{}.gschema.xml", app.identifier),
            ]
        }))
        .collect()
}

impl Desktop {
    /// The desktop in `directory`, as the release step laid it out
    /// (`tree::read`): every file one of the desktop's, and each it
    /// needs there.
    ///
    /// # Errors
    ///
    /// [`Unread`]: what could not be read, a file no part of the desktop
    /// goes where it is, or the first file it needs that is not there.
    pub fn read(directory: &Path) -> Result<Self, Unread> {
        let files = crate::tree::read(directory)?;
        if let Some(file) = files.keys().find(|file| placed(file).is_none()) {
            return Err(Unread::Elsewhere {
                directory: directory.to_owned(),
                file: file.clone(),
            });
        }
        if let Some(file) = needed().into_iter().find(|file| !files.contains_key(file)) {
            return Err(Unread::Missing {
                directory: directory.to_owned(),
                file,
            });
        }
        Ok(Self { files })
    }
}

/// The desktop written into the image, for a machine with a desktop
/// session: each program everyone's to run, held to the image's libraries
/// first (decision 0039), and every other file everyone's to read, all
/// root's. Nothing for a machine without one; a desktop handed for the one
/// and missing for the other is the caller's mistake, said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    desktop: Option<&Desktop>,
) -> Result<(), Error> {
    let desktop = match (config.desktop.is_some(), desktop) {
        (true, Some(desktop)) => desktop,
        (false, None) => return Ok(()),
        (session, _) => return Err(Error::Desktop(session)),
    };
    for (file, contents) in &desktop.files {
        let mode = match placed(file) {
            Some(Placed::Program(name)) => {
                crate::deliver::loadable(rootfs, contents, name)?;
                0o755
            }
            // Read whole and checked: nothing else is in it.
            Some(Placed::Data) | None => 0o644,
        };
        rootfs
            .write(&format!("/{file}"), contents, mode)
            .map_err(|error| Error::DesktopLaid(Box::new(error)))?;
    }
    Ok(())
}

/// The units systemd's emergency and rescue modes run their shell in:
/// `atomos_init::slot::RESCUE_UNITS`, held equal to it by the test.
const RESCUE_UNITS: [&str; 2] = ["emergency.service", "rescue.service"];

/// The name the consoles' drop-in is laid over each of [`RESCUE_UNITS`]
/// under.
const CONSOLES_DROP_IN: &str = "atomos-consoles.conf";

/// What puts every console back on the screen, for a machine with a desktop
/// session, whose kernel line keeps them off it until the compositor shows
/// the session (decision 0269): `atomos-init`, the program that does it at
/// a failed boot, in the root at [`CONSOLES_PROGRAM`], root's alone to run
/// and held to the image's libraries first (decision 0039); the unit that
/// runs it, [`CONSOLES_UNIT`]; and over emergency and rescue mode a drop-in
/// that starts the unit before their shell, so that the shell's prompt and
/// every word before it are read on the screen. The desktop's session
/// starts the unit where it fails for good (the `desktop` module). Nothing
/// for a machine without one.
///
/// # Errors
///
/// [`Error::Deliver`] where the image cannot run `init`;
/// [`Error::DesktopLaid`] where a place is held by something else.
pub(crate) fn consoles_written(
    config: &Config,
    rootfs: &mut Rootfs,
    init: &[u8],
) -> Result<(), Error> {
    if config.desktop.is_none() {
        return Ok(());
    }
    crate::deliver::loadable(rootfs, init, "atomos-init")?;
    let laid = |error| Error::DesktopLaid(Box::new(error));
    rootfs.write(CONSOLES_PROGRAM, init, 0o700).map_err(laid)?;
    rootfs
        .write(
            &format!("{}/{CONSOLES_UNIT}", crate::build::UNITS),
            crate::build::consoles_unit().as_bytes(),
            0o644,
        )
        .map_err(laid)?;
    for unit in RESCUE_UNITS {
        rootfs
            .write(
                &format!("{}/{unit}.d/{CONSOLES_DROP_IN}", crate::build::UNITS),
                crate::build::consoles_drop_in().as_bytes(),
                0o644,
            )
            .map_err(laid)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The desktop, read as the release step lays it out, and laid into the
    //! image of a machine with a desktop session.

    use std::path::Path;

    use atomos_config::schema::desktop::{ALARMS, APPS, COMPOSITOR, SCHEMAS, WAKE};
    use atomos_modulekit::rootfs::Rootfs;

    use super::{
        CONSOLES_DROP_IN, Desktop, Placed, RESCUE_UNITS, Unread, consoles_written, needed, placed,
        written,
    };
    use crate::build::Error;

    /// A person, and a desktop session for her.
    const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                           desktop:\n  users: [ada]\n";

    /// A desktop laid out as the release step lays it, its programs `program`.
    fn laid(at: &Path, program: &[u8]) {
        let put = |file: &str, contents: &[u8]| {
            let path = at.join(file);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, contents).expect("written");
        };
        for file in needed() {
            let program_file = matches!(placed(&file), Some(Placed::Program(_)));
            put(&file, if program_file { program } else { b"data" });
        }
        let app = APPS[1];
        put(
            &format!(
                "usr/share/icons/hicolor/scalable/apps/{}.svg",
                app.identifier
            ),
            b"<svg/>",
        );
        put(
            &format!(
                "usr/share/icons/hicolor/symbolic/apps/{}-symbolic.svg",
                app.identifier
            ),
            b"<svg/>",
        );
        put(
            &format!("usr/share/locale/de/LC_MESSAGES/{}.mo", app.program),
            b"mo",
        );
    }

    #[test]
    fn every_place_of_the_desktop_is_named_and_nothing_beside_them() {
        for (program, name) in [
            (COMPOSITOR, "atomos-compositor"),
            (WAKE, "atomos-wake"),
            (ALARMS, "atomos-clocks-alarms"),
        ] {
            assert_eq!(placed(&program[1..]), Some(Placed::Program(name)));
        }
        for app in APPS {
            assert_eq!(
                placed(&format!("usr/bin/{}", app.program)),
                Some(Placed::Program(app.program))
            );
        }
        let identifier = APPS[0].identifier;
        for data in [
            format!("{}/gschemas.compiled", &SCHEMAS[1..]),
            format!("{}/{identifier}.gschema.xml", &SCHEMAS[1..]),
            format!("usr/share/applications/{identifier}.desktop"),
            format!("usr/share/icons/hicolor/48x48/apps/{identifier}.png"),
            format!("usr/share/icons/hicolor/symbolic/apps/{identifier}-symbolic.svg"),
            "usr/share/locale/pt_BR/LC_MESSAGES/atomos-text-editor.mo".to_owned(),
        ] {
            assert_eq!(placed(&data), Some(Placed::Data), "{data}");
        }
        for elsewhere in [
            "usr/bin/sudo",
            "usr/lib/atomos/atomos-keyring",
            "usr/share/applications/chromium.desktop",
            // An icon of another name, one whose name only begins with an
            // identifier, and one outside the hicolor theme.
            "usr/share/icons/hicolor/scalable/apps/other.svg",
            "usr/share/icons/hicolor/scalable/apps/de.ts13.atomos.TextEditorX.svg",
            "usr/share/icons/Adwaita/scalable/apps/de.ts13.atomos.TextEditor.svg",
            // A catalogue of no app's domain, and one of no language.
            "usr/share/locale/de/LC_MESSAGES/sudo.mo",
            "usr/share/locale//LC_MESSAGES/atomos-calculator.mo",
            "usr/share/locale/de",
            "etc/passwd",
            // AppStream's metadata, which the bundle does not carry: there
            // is no software centre to read it (atomos-manual-build's desktop).
            "usr/share/metainfo/de.ts13.atomos.TextEditor.metainfo.xml",
        ] {
            assert_eq!(placed(elsewhere), None, "{elsewhere}");
        }
    }

    #[test]
    fn a_desktop_that_is_not_whole_or_lays_anything_else_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let unread = Desktop::read(&at.join("nowhere")).expect_err("missing");
        assert!(
            matches!(unread, Unread::Tree(crate::tree::Unread::Io { .. })),
            "{unread:?}"
        );
        assert!(
            atomos_error::said(&unread).starts_with("reading "),
            "{}",
            atomos_error::said(&unread)
        );

        laid(at, b"program");
        std::fs::write(at.join("usr/bin/sudo"), "sudo").expect("written");
        let elsewhere = Desktop::read(at).expect_err("elsewhere");
        assert_eq!(
            elsewhere.to_string(),
            format!(
                "{} has usr/bin/sudo, which is no part of the atomos Desktop: it lays its \
                 programs, their entries, icons, catalogues and settings schemas, and nothing \
                 else",
                at.display()
            )
        );
        std::fs::remove_file(at.join("usr/bin/sudo")).expect("removed");

        let gone = format!("usr/share/applications/{}.desktop", APPS[4].identifier);
        std::fs::remove_file(at.join(&gone)).expect("removed");
        let missing = Desktop::read(at).expect_err("missing");
        assert_eq!(
            missing.to_string(),
            format!(
                "{} has no {gone}: it is no atomos Desktop this atomos built",
                at.display()
            )
        );
    }

    /// A program that needs nothing to start, as far as anything asks: a
    /// 64-bit ELF for x86-64 with no program headers -- as the build's own
    /// tests hand its other programs.
    fn program() -> Vec<u8> {
        let mut out = vec![0u8; 0x40];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out
    }

    #[test]
    fn a_desktop_session_s_image_carries_the_desktop_with_its_programs_held_to_its_libraries() {
        let directory = tempfile::tempdir().expect("a directory");
        let program = program();
        laid(directory.path(), &program);
        let desktop = Desktop::read(directory.path()).expect("read");
        let files = needed().len() + 3;
        assert!(
            format!("{desktop:?}").starts_with(&format!("Desktop({files} files, ")),
            "{desktop:?}"
        );
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", DESKTOP).expect("assembles");
        let mut rootfs = Rootfs::new();
        written(&config, &mut rootfs, Some(&desktop)).expect("written");
        let entry = |path: &str| rootfs.entries().get(&path[1..]).cloned().expect(path);
        for internal in [COMPOSITOR, WAKE, ALARMS] {
            assert_eq!(entry(internal).mode, 0o755, "{internal}");
            assert_eq!(rootfs.read(internal), Some(program.as_slice()));
        }
        assert_eq!(entry(&format!("/usr/bin/{}", APPS[2].program)).mode, 0o755);
        let compiled = format!("{SCHEMAS}/gschemas.compiled");
        assert_eq!(entry(&compiled).mode, 0o644);
        assert_eq!(rootfs.read(&compiled), Some(&b"data"[..]));

        // A program the image cannot run is refused before the machine
        // starts.
        let unrunnable = tempfile::tempdir().expect("a directory");
        laid(unrunnable.path(), b"no program");
        let refused = written(
            &config,
            &mut Rootfs::new(),
            Some(&Desktop::read(unrunnable.path()).expect("read")),
        )
        .expect_err("unrunnable");
        assert!(matches!(refused, Error::Deliver(_)), "{refused:?}");

        // A machine without one carries nothing of it.
        let bare =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("assembles");
        let mut rootfs = Rootfs::new();
        written(&bare, &mut rootfs, None).expect("nothing");
        assert!(rootfs.entries().is_empty());

        // The one handed for the other is said.
        let handed = written(&bare, &mut Rootfs::new(), Some(&desktop)).expect_err("handed");
        assert!(matches!(handed, Error::Desktop(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration has no desktop session, and the build was handed the atomos \
             Desktop for it"
        );
        let missing = written(&config, &mut Rootfs::new(), None).expect_err("none handed");
        assert!(matches!(missing, Error::Desktop(true)), "{missing:?}");
        assert_eq!(
            missing.to_string(),
            "the configuration has a desktop session, and the build was handed no atomos \
             Desktop for it"
        );

        // Where it goes is held by something else: said.
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(
                &format!("{SCHEMAS}/gschemas.compiled"),
                0o755,
                atomos_modulekit::rootfs::Owner::ROOT,
            )
            .expect("a directory");
        let refused = written(&config, &mut rootfs, Some(&desktop)).expect_err("occupied");
        assert!(matches!(refused, Error::DesktopLaid(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("the atomos Desktop"),
            "{}",
            atomos_error::said(&refused)
        );
    }
    #[test]
    fn a_desktop_session_s_image_puts_the_consoles_back_on_the_screen_where_it_fails() {
        use atomos_config::schema::desktop::{CONSOLES_PROGRAM, CONSOLES_UNIT, CONSOLES_WORD};
        // The build's names are the program's own.
        assert_eq!(CONSOLES_PROGRAM, atomos_init::boot::IN_THE_ROOT);
        assert_eq!(CONSOLES_WORD, atomos_init::boot::CONSOLES_ONTO_THE_SCREEN);
        assert_eq!(CONSOLES_UNIT, atomos_init::boot::CONSOLES_UNIT);
        assert_eq!(RESCUE_UNITS, atomos_init::slot::RESCUE_UNITS);
        let init = program();
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", DESKTOP).expect("assembles");
        let mut rootfs = Rootfs::new();
        consoles_written(&config, &mut rootfs, &init).expect("written");
        // atomos-init in the root, root's alone to run.
        let entry = rootfs
            .entries()
            .get(&CONSOLES_PROGRAM[1..])
            .cloned()
            .expect("laid");
        assert_eq!(entry.mode, 0o700);
        assert_eq!(rootfs.read(CONSOLES_PROGRAM), Some(init.as_slice()));
        // Its unit: the program's one word, once, as root with no
        // capability, and started where the boot's own units failed.
        let text =
            |path: &str| String::from_utf8(rootfs.read(path).expect(path).to_vec()).expect("text");
        let unit = text(&format!("/etc/systemd/system/{CONSOLES_UNIT}"));
        for line in [
            "ExecStart=/usr/lib/atomos/atomos-init consoles-onto-the-screen",
            "Type=oneshot",
            "DefaultDependencies=no",
            "StandardError=journal+console",
            "CapabilityBoundingSet=",
            "NoNewPrivileges=yes",
            "DevicePolicy=closed",
            "DeviceAllow=/dev/fb0 w",
            "PrivateNetwork=yes",
            "ProtectSystem=strict",
            "PrivatePIDs=yes",
            "ProcSubset=pid",
        ] {
            assert!(
                unit.lines().any(|written| written == line),
                "{line} in {unit}"
            );
        }
        assert!(!unit.contains("User="), "{unit}");
        // A unit of root's the shipping audit passes: in a PID namespace of
        // its own, and of /proc the processes alone.
        crate::audit::fit_to_ship(&rootfs).unwrap_or_else(|why| panic!("{why}"));
        // Emergency and rescue mode each start it before their shell.
        for rescue in RESCUE_UNITS {
            let drop_in = text(&format!(
                "/etc/systemd/system/{rescue}.d/{CONSOLES_DROP_IN}"
            ));
            assert_eq!(drop_in, crate::build::consoles_drop_in());
            assert!(
                drop_in
                    .ends_with("\nWants=atomos-consoles.service\nAfter=atomos-consoles.service\n"),
                "{drop_in}"
            );
        }
        assert_eq!(
            rootfs
                .entries()
                .values()
                .filter(|entry| entry.mode == 0o644)
                .count(),
            3
        );

        // A machine without a desktop session carries none of it.
        let bare =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("assembles");
        let mut rootfs = Rootfs::new();
        consoles_written(&bare, &mut rootfs, &init).expect("nothing");
        assert!(rootfs.entries().is_empty());
        // An init the image cannot run is refused before the machine starts.
        let refused =
            consoles_written(&config, &mut Rootfs::new(), b"no program").expect_err("unrunnable");
        assert!(matches!(refused, Error::Deliver(_)), "{refused:?}");
        // Each place held by something else is said.
        for held in [
            CONSOLES_PROGRAM.to_owned(),
            format!("/etc/systemd/system/{CONSOLES_UNIT}"),
            format!("/etc/systemd/system/emergency.service.d/{CONSOLES_DROP_IN}"),
        ] {
            let mut rootfs = Rootfs::new();
            rootfs
                .directory(&held, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
                .expect("a directory");
            let refused = consoles_written(&config, &mut rootfs, &init).expect_err("occupied");
            assert!(
                matches!(refused, Error::DesktopLaid(_)),
                "{held}: {refused:?}"
            );
        }
    }
    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_verifies_what_is_laid_over_the_rescue_modes_for_the_consoles() {
        use atomos_config::schema::desktop::CONSOLES_UNIT;
        // The unit, and the drop-in over the units Debian's systemd ships:
        // every word of them read.
        let verified = |unit: &str| {
            let temporary = tempfile::tempdir().expect("a directory");
            let directory = temporary.path();
            let mut paths = vec![directory.join(CONSOLES_UNIT)];
            std::fs::write(&paths[0], unit).expect("written");
            for name in RESCUE_UNITS {
                let path = directory.join(name);
                std::fs::copy(Path::new("/usr/lib/systemd/system").join(name), &path)
                    .expect("Debian's unit");
                let drop_ins = directory.join(format!("{name}.d"));
                std::fs::create_dir_all(&drop_ins).expect("made");
                std::fs::write(
                    drop_ins.join(CONSOLES_DROP_IN),
                    crate::build::consoles_drop_in(),
                )
                .expect("written");
                paths.push(path);
            }
            let argv = atomos_testkit::systemd::verify(&paths);
            let out = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .output()
                .expect("systemd-analyze runs");
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .lines()
            .filter(|line| {
                ["ignoring", "bad unit file setting", "fatal error"]
                    .iter()
                    .any(|said| line.contains(said))
            })
            .map(str::to_owned)
            .collect::<Vec<_>>()
        };
        assert_eq!(
            verified(&crate::build::consoles_unit()),
            Vec::<String>::new()
        );
        // A word systemd does not know is said: the unit is read.
        let said = verified(&crate::build::consoles_unit().replace("DevicePolicy", "DevicePolcy"));
        assert!(
            said.iter().any(|line| line.contains("DevicePolcy")),
            "{said:?}"
        );
    }
}
