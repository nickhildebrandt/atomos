// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop, laid into the image of a machine with a desktop
//! session (Q-465, roadmap M12.1): what the Desktop root of atomos's one
//! table of programs takes with the applications the configuration chooses
//! ([`atomos_programs::desktop_of`]) -- its session's own programs, each
//! application chosen, and the programs each needs, the Clocks' alarm
//! service and the broker that wakes the machine for it among them
//! (decision 0138) -- each with the data its crate declares: its desktop
//! entry, its icons, its message catalogues, its compiled settings schema
//! and its D-Bus activation file -- and the index GIO finds an app for a
//! type by, `/usr/share/applications/mimeinfo.cache`, written over every
//! entry the image has once the desktop is laid. The icon themes' caches,
//! which would name the desktop's icons only once they are laid, are the
//! image's cache builders', run last over the finished tree (CONTRIBUTING
//! §15.18).
//!
//! The desktop is atomos's own, as its programs and its manual are, built
//! once whole -- every application -- and reaches an image as they do, which
//! takes its part of it: the release step builds it into a directory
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
//! it is one of the places its programs' facts name, or the directory is
//! refused.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_config::schema::Config;
use atomos_config::schema::desktop::{CONSOLES_PROGRAM, Carried, SCHEMAS};
use atomos_desktop_entry::entry::GROUP;
use atomos_desktop_entry::keyfile::{self, KeyFile, Unwritable, Value};
use atomos_modulekit::rootfs::Rootfs;
use atomos_programs::{ICONS, Program};

use crate::build::Error;

/// The atomos Desktop's files, read: each by its path under the image's
/// root, without the leading `/`, in path order -- and the programs whose
/// places they are.
#[derive(Clone, PartialEq, Eq)]
pub struct Desktop {
    files: BTreeMap<String, Vec<u8>>,
    programs: Vec<&'static Program>,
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
    #[error("{} has {file}, which is no part of the atomos Desktop: it lays its programs, their entries, icons, catalogues, settings schemas and activation files, and nothing else", directory.display())]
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
    /// A program: the build holds it to the image's libraries under its
    /// name, and lays it with its mode ([`Program::mode`]).
    Program(&'static Program),
    /// Anything else of it: data everybody reads.
    Data,
}

/// `path`'s file under `relative`, without its leading `/`.
fn under(relative: &str) -> &str {
    relative.trim_start_matches('/')
}

/// The compiled schemas' file, under the image's root.
fn compiled() -> String {
    format!("{}/gschemas.compiled", under(SCHEMAS))
}

/// What `file` -- a path under the image's root, without the leading `/` --
/// is of the desktop of `programs`, or `None` where no part of it goes
/// there: a program, at its role's place; and of a program's data what it
/// declares -- its desktop entry, its settings schema and their compiled
/// form, where any declares one, its D-Bus activation file, an icon named
/// by its identifier in the `hicolor` theme, and a message catalogue of its
/// domain, its name; and a catalogue of a library with a domain of its own
/// ([`atomos_programs::CATALOGUE_LIBRARIES`], roadmap M22.628).
fn placed(programs: &[&'static Program], file: &str) -> Option<Placed> {
    if let Some(program) = programs.iter().find(|program| file == under(program.path)) {
        return Some(Placed::Program(program));
    }
    if file == compiled() {
        return programs
            .iter()
            .any(|program| program.carries(atomos_programs::Datum::Schema))
            .then_some(Placed::Data);
    }
    if of_library(file) {
        return Some(Placed::Data);
    }
    programs
        .iter()
        .any(|program| of_program(program, file))
        .then_some(Placed::Data)
}

/// Whether `file` is a message catalogue, in a language, of a library with
/// a domain of its own.
fn of_library(file: &str) -> bool {
    file.strip_prefix("usr/share/locale/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(language, _)| {
            !language.is_empty()
                && atomos_programs::CATALOGUE_LIBRARIES.iter().any(|library| {
                    under(&atomos_programs::catalogue_place(library, language)) == file
                })
        })
}

/// Whether `file` is data `program` declares.
fn of_program(program: &Program, file: &str) -> bool {
    let named = [
        program.entry(),
        program.activation(),
        program.schema().map(|schema| format!("{SCHEMAS}/{schema}")),
    ];
    if named.iter().flatten().any(|named| under(named) == file) {
        return true;
    }
    let icon = file
        .strip_prefix(under(ICONS))
        .and_then(|rest| rest.strip_prefix('/'))
        .and_then(|rest| rest.rsplit('/').next())
        .is_some_and(|name| program.names_icon(name));
    let catalogue = file
        .strip_prefix("usr/share/locale/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(language, _)| {
            !language.is_empty()
                && program
                    .catalogue(language)
                    .is_some_and(|catalogue| under(&catalogue) == file)
        });
    icon || catalogue
}

/// Every file the desktop of `programs` cannot be without: each program,
/// and of each the desktop entry, settings schema and activation file it
/// declares, and the schemas compiled where any declares one.
fn needed(programs: &[&'static Program]) -> Vec<String> {
    let schemas = programs
        .iter()
        .any(|program| program.carries(atomos_programs::Datum::Schema));
    programs
        .iter()
        .map(|program| under(program.path).to_owned())
        .chain(schemas.then(compiled))
        .chain(programs.iter().flat_map(|program| {
            [
                program.entry(),
                program.activation(),
                program.schema().map(|schema| format!("{SCHEMAS}/{schema}")),
            ]
            .into_iter()
            .flatten()
            .map(|place| under(&place).to_owned())
        }))
        .collect()
}

impl Desktop {
    /// The desktop in `directory`, as the release step laid it out
    /// (`tree::read`): every file one of the desktop's, and each it
    /// needs there -- the desktop of what the Desktop root takes.
    ///
    /// # Errors
    ///
    /// [`Unread`]: what could not be read, a file no part of the desktop
    /// goes where it is, or the first file it needs that is not there.
    pub fn read(directory: &Path) -> Result<Self, Unread> {
        Self::of(directory, atomos_programs::desktop())
    }

    /// [`Desktop::read`], of the desktop of `programs`.
    fn of(directory: &Path, programs: Vec<&'static Program>) -> Result<Self, Unread> {
        let files = crate::tree::read(directory)?;
        if let Some(file) = files.keys().find(|file| placed(&programs, file).is_none()) {
            return Err(Unread::Elsewhere {
                directory: directory.to_owned(),
                file: file.clone(),
            });
        }
        if let Some(file) = needed(&programs)
            .into_iter()
            .find(|file| !files.contains_key(file))
        {
            return Err(Unread::Missing {
                directory: directory.to_owned(),
                file,
            });
        }
        Ok(Self { files, programs })
    }

    /// Each of its files, by its path under the image's root without the
    /// leading `/`, in path order, with the program's name where it is one
    /// of the desktop's programs: what the record names as laid (roadmap
    /// M4.102).
    pub(crate) fn files(&self) -> impl Iterator<Item = (&str, Option<&'static str>)> {
        self.files
            .keys()
            .map(|file| match placed(&self.programs, file) {
                Some(Placed::Program(program)) => (file.as_str(), Some(program.name)),
                _ => (file.as_str(), None),
            })
    }

    /// The programs it holds, each by its name: what the list of the
    /// crates each is built from is named by ([`crate::sbom::crates`]).
    pub fn programs(&self) -> impl Iterator<Item = &'static str> {
        self.files().filter_map(|(_, program)| program)
    }
}

/// The desktop written into the image, as much of it as the machine's
/// screen shows ([`atomos_config::schema::desktop::carried`]): for a
/// desktop session its session's own programs and the applications it
/// chooses, each with what it needs and the data each declares, and
/// nothing of an application not chosen; the compositor alone for a
/// graphical kiosk -- each program everyone's to run, held to the image's
/// libraries first (decision 0039), and every other file everyone's to
/// read, all root's; and for a desktop session the index of its apps' types
/// ([`MIME_CACHE`]). Nothing for a machine that shows none; a desktop
/// handed for the one and missing for the other is the caller's mistake,
/// said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    desktop: Option<&Desktop>,
) -> Result<(), Error> {
    let carried = atomos_config::schema::desktop::carried(config);
    let (carried, desktop) = match (carried, desktop) {
        (Some(carried), Some(desktop)) => (carried, desktop),
        (None, None) => return Ok(()),
        (carried, _) => return Err(Error::Desktop(carried.is_some())),
    };
    // The index of the apps' types, for a desktop session's apps: a kiosk
    // carries no app of the desktop's, and its one program opens nothing
    // GIO is asked for.
    let indexed = carried != Carried::Compositor;
    lay(rootfs, desktop, &carried.programs(), indexed)
}

/// Of `desktop`, the files of `programs` laid into `rootfs`, and where
/// `indexed`, the index of the types the image's applications open.
fn lay(
    rootfs: &mut Rootfs,
    desktop: &Desktop,
    programs: &[&'static Program],
    indexed: bool,
) -> Result<(), Error> {
    for (file, contents, placed) in desktop
        .files
        .iter()
        .filter_map(|(file, contents)| Some((file, contents, placed(programs, file)?)))
    {
        let mode = match placed {
            // Owned by root: executable by all, and readable but where the
            // kernel is to start it undumpable (the compositor's).
            Placed::Program(program) => {
                crate::deliver::loadable(rootfs, &format!("/{file}"), contents, program.name)?;
                program.mode()
            }
            Placed::Data => 0o644,
        };
        rootfs
            .write(&format!("/{file}"), contents, mode)
            .map_err(|error| Error::DesktopLaid(Box::new(error)))?;
    }
    if !indexed {
        return Ok(());
    }
    let cache = mime_cache(rootfs).map_err(Error::MimeCache)?;
    rootfs
        .write(&format!("/{MIME_CACHE}"), &cache, 0o644)
        .map_err(|error| Error::DesktopLaid(Box::new(error)))
}

/// Where GIO looks up which apps open a type: the index of the entries'
/// `MimeType` keys that `update-desktop-database` writes beside them
/// (shared-mime-info's "Association between MIME types and applications").
/// GIO lists an app for a type by it alone, so without it Files finds no
/// app for a file: Debian's trigger writes it only where
/// `desktop-file-utils` is installed, and the image has none.
pub(crate) const MIME_CACHE: &str = "usr/share/applications/mimeinfo.cache";

/// Where the application entries are, the kit's and the packages'.
const APPLICATIONS: &str = "usr/share/applications";

/// The index of every application entry under `usr/share/applications`
/// -- the kit's and the packages' alike, in its subdirectories too -- as
/// `update-desktop-database` writes it: `[MIME Cache]`, then each type its
/// entries name, in order, with their desktop file IDs in order -- an
/// entry's path below the directory, each `/` a `-` (the Desktop Entry
/// Specification's "Desktop File ID") -- each ended by `;`, a `;` in one
/// escaped, as the one writer of the format writes a list (decision 0342).
/// An entry that is hidden, or no application, names none.
///
/// # Errors
///
/// [`Unwritable`] where a desktop file ID holds a control character, which
/// no key file writes.
fn mime_cache(rootfs: &Rootfs) -> Result<Vec<u8>, Unwritable> {
    let mut types: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let entries: Vec<(String, String)> = rootfs
        .entries()
        .keys()
        .filter_map(|key| {
            let id = key.strip_prefix(APPLICATIONS)?.strip_prefix('/')?;
            id.ends_with(".desktop")
                .then(|| (key.clone(), id.replace('/', "-")))
        })
        .collect();
    for (key, id) in entries {
        let named = rootfs
            .read(&format!("/{key}"))
            .map_or_default(|contents| mime_types(&String::from_utf8_lossy(contents)));
        for mime_type in named {
            types.entry(mime_type).or_default().push(id.clone());
        }
    }
    let mut pairs = Vec::with_capacity(types.len());
    for (mime_type, ids) in &types {
        pairs.push((mime_type.as_str(), Value::from_list(ids)?));
    }
    Ok(KeyFile::of_group("MIME Cache", pairs)?
        .to_string()
        .into_bytes())
}

/// The types an entry's `[Desktop Entry]` group names in `MimeType`, each
/// element of the list as GLib reads it and as `update-desktop-database`
/// takes it ([`media_type`]), one that is no media type passed over: none
/// where it is no application, or hidden (the Desktop Entry
/// Specification's `Type` and `Hidden`), or GLib reads the file or the list
/// as none -- every entry read by the one reader of the format (decision
/// 0342), as GIO reads it on the machine.
fn mime_types(entry: &str) -> Vec<String> {
    let Ok(file) = keyfile::read(entry) else {
        return Vec::new();
    };
    let application = file.string(GROUP, "Type") == Ok(Some("Application".to_owned()));
    let hidden = file.value(GROUP, "Hidden").map(Value::boolean) == Some(Ok(true));
    if !application || hidden {
        return Vec::new();
    }
    file.list(GROUP, "MimeType")
        .unwrap_or_default()
        .iter()
        .filter_map(|element| media_type(element).map(str::to_owned))
        .collect()
}

/// `element` of a `MimeType` list as the media type it names, where it
/// names one: its trailing blanks taken off, as `update-desktop-database`
/// takes them off (`g_strchomp`), and held to RFC 6838's form,
/// `type/subtype`, each a restricted name (section 4.2) -- so that each
/// type the cache writes is a key GLib reads, with no blank, `=`, bracket
/// or line break in it.
fn media_type(element: &str) -> Option<&str> {
    let media_type = element.trim_end_matches(|character: char| character.is_ascii_whitespace());
    let (kind, subtype) = media_type.split_once('/')?;
    (restricted_name(kind) && restricted_name(subtype)).then_some(media_type)
}

/// Whether `name` is a restricted name of RFC 6838 (section 4.2): a letter
/// or a digit, then at most 126 letters, digits and `!#$&-^_.+`.
fn restricted_name(name: &str) -> bool {
    name.len() <= 127
        && name
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "!#$&-^_.+".contains(character))
}

/// What puts every console back on the screen, for a machine with a desktop
/// session, whose kernel line keeps them off it until the compositor shows
/// the session (decision 0269), and what holds the console of every
/// compositor's session (decision 0293, rule 2), a graphical kiosk's too:
/// `atomos-init`, the program that does the one at a failed boot, in the
/// root at [`CONSOLES_PROGRAM`], root's alone to run and held to the
/// image's libraries first (decision 0039). The units that run it, and what
/// starts them -- emergency and rescue mode, a session failed for good, a
/// compositor's session --, are the `desktop` and `systemd-unit` modules'.
/// Nothing for a machine that shows no compositor.
///
/// # Errors
///
/// [`Error::Deliver`] where the image cannot run `init`;
/// [`Error::DesktopLaid`] where its place is held by something else.
pub(crate) fn consoles_written(
    config: &Config,
    rootfs: &mut Rootfs,
    init: &[u8],
) -> Result<(), Error> {
    if atomos_config::schema::desktop::carried(config).is_none() {
        return Ok(());
    }
    crate::deliver::loadable(rootfs, CONSOLES_PROGRAM, init, "atomos-init")?;
    rootfs
        .write(CONSOLES_PROGRAM, init, 0o700)
        .map_err(|error| Error::DesktopLaid(Box::new(error)))
}

#[cfg(test)]
pub(crate) mod tests {
    //! The desktop, read as the release step lays it out, and laid into the
    //! image of a machine with a desktop session.

    use std::path::Path;

    use atomos_config::schema::desktop::SCHEMAS;
    use atomos_desktop_entry::keyfile::Unwritable;
    use atomos_modulekit::rootfs::{Owner, Rootfs};
    use atomos_programs::{
        ARCHIVE_MANAGER, CALCULATOR, CLOCKS, COMPOSITOR, Datum, Program, Reach, Role, TEXT_EDITOR,
    };

    use super::{
        Desktop, MIME_CACHE, Placed, Unread, consoles_written, lay, mime_cache, mime_types, needed,
        placed, written,
    };
    use crate::build::Error;

    /// A person, and a desktop session for her.
    pub(crate) const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                           desktop:\n  users: [ada]\n";

    /// A desktop laid out as the release step lays it, its programs `program`.
    pub(crate) fn laid(at: &Path, program: &[u8]) {
        let put = |file: &str, contents: &[u8]| {
            let path = at.join(file);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, contents).expect("written");
        };
        let programs = atomos_programs::desktop();
        for file in needed(&programs) {
            let program_file = matches!(placed(&programs, &file), Some(Placed::Program(_)));
            put(&file, if program_file { program } else { b"data" });
        }
        let identifier = CALCULATOR.identifier.expect("the Calculator's identifier");
        put(
            &format!("usr/share/icons/hicolor/scalable/apps/{identifier}.svg"),
            b"<svg/>",
        );
        put(
            &format!("usr/share/icons/hicolor/symbolic/apps/{identifier}-symbolic.svg"),
            b"<svg/>",
        );
        put(
            &format!("usr/share/locale/de/LC_MESSAGES/{}.mo", CALCULATOR.name),
            b"mo",
        );
    }

    #[test]
    fn every_place_of_the_desktop_is_named_and_nothing_beside_them() {
        // Requirement: the desktop lays each program the Desktop root takes
        // where its role puts it, and nothing else (decision 0264; the
        // coordinator's placement ruling of 2026-12-22). Technique:
        // equivalence classes of places. Oracle: the roles' directories, as
        // the rule writes them.
        let programs = atomos_programs::desktop();
        for (name, place) in [
            ("atomos-compositor", "usr/lib/atomos/atomos-compositor"),
            ("atomos-wake", "usr/lib/atomos/atomos-wake"),
            ("atomos-realtime", "usr/lib/atomos/atomos-realtime"),
            (
                "atomos-clocks-alarms",
                "usr/lib/atomos/atomos-clocks-alarms",
            ),
            (
                "atomos-secret-service",
                "usr/lib/atomos/atomos-secret-service",
            ),
            ("atomos-operations", "usr/lib/atomos/atomos-operations"),
            (
                "atomos-archive-reader",
                "usr/libexec/atomos/atomos-archive-reader",
            ),
            ("atomos-clocks", "usr/bin/atomos-clocks"),
            ("atomos-text-editor", "usr/bin/atomos-text-editor"),
        ] {
            assert_eq!(
                placed(&programs, place),
                atomos_programs::program(name).map(Placed::Program)
            );
        }
        for program in &programs {
            assert_eq!(
                placed(&programs, &program.path[1..]),
                Some(Placed::Program(program))
            );
        }
        let identifier = TEXT_EDITOR.identifier.expect("an identifier");
        for data in [
            format!("{}/gschemas.compiled", &SCHEMAS[1..]),
            format!("{}/{identifier}.gschema.xml", &SCHEMAS[1..]),
            format!("usr/share/applications/{identifier}.desktop"),
            format!("usr/share/icons/hicolor/48x48/apps/{identifier}.png"),
            format!("usr/share/icons/hicolor/symbolic/apps/{identifier}-symbolic.svg"),
            "usr/share/locale/pt_BR/LC_MESSAGES/atomos-text-editor.mo".to_owned(),
            // The catalogue of the desktop's one writer of quantities, a
            // library with a domain of its own.
            "usr/share/locale/de/LC_MESSAGES/atomos-quantity-notation.mo".to_owned(),
        ] {
            assert_eq!(placed(&programs, &data), Some(Placed::Data), "{data}");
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
            "usr/share/locale//LC_MESSAGES/atomos-quantity-notation.mo",
            "usr/share/locale/de/LC_MESSAGES/atomos-quantity-notation.po",
            "usr/share/locale/de",
            "etc/passwd",
            // AppStream's metadata, which the bundle does not carry: there
            // is no software centre to read it (atomos-manual-build's desktop).
            "usr/share/metainfo/de.ts13.atomos.TextEditor.metainfo.xml",
        ] {
            assert_eq!(placed(&programs, elsewhere), None, "{elsewhere}");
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
                 programs, their entries, icons, catalogues, settings schemas and activation \
                 files, and nothing else",
                at.display()
            )
        );
        std::fs::remove_file(at.join("usr/bin/sudo")).expect("removed");

        let gone = ARCHIVE_MANAGER.entry().expect("an entry")[1..].to_owned();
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
    /// program for x86-64 linked statically, as the one writer of a test's
    /// ELF files makes one -- as the build's own tests hand its other
    /// programs.
    pub(crate) fn program() -> Vec<u8> {
        atomos_testkit::elf::Builder::new()
            .statically_linked()
            .bytes()
    }

    #[test]
    fn a_desktop_names_each_of_its_programs_once_and_none_of_its_data() {
        // Requirement: the list of the crates each of the desktop's
        // programs is built from is looked for by the program's name
        // (roadmap M4.102). Technique: a desktop laid as the release lays
        // it. Oracle: the Desktop root's closure, as atomos_programs
        // derives it.
        let directory = tempfile::tempdir().expect("a directory");
        laid(directory.path(), &program());
        let desktop = Desktop::read(directory.path()).expect("read");
        let mut programs: Vec<&str> = desktop.programs().collect();
        programs.sort_unstable();
        let mut expected: Vec<&str> = atomos_programs::desktop()
            .iter()
            .map(|program| program.name)
            .collect();
        expected.sort_unstable();
        assert_eq!(programs, expected);
    }

    #[test]
    fn a_desktop_session_s_image_carries_the_desktop_with_its_programs_held_to_its_libraries() {
        let directory = tempfile::tempdir().expect("a directory");
        let program = program();
        laid(directory.path(), &program);
        let desktop = Desktop::read(directory.path()).expect("read");
        let files = needed(&atomos_programs::desktop()).len() + 3;
        assert!(
            format!("{desktop:?}").starts_with(&format!("Desktop({files} files, ")),
            "{desktop:?}"
        );
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", DESKTOP).expect("assembles");
        let mut rootfs = Rootfs::new();
        written(&config, &mut rootfs, Some(&desktop)).expect("written");
        let entry = |path: &str| rootfs.entries().get(&path[1..]).cloned().expect(path);
        // Each owned by root, readable by all but the compositor, which the
        // kernel is to start undumpable: executable and not readable by
        // the person it runs as (lane lockrecord).
        for laid in atomos_programs::desktop() {
            let mode = if laid == &COMPOSITOR { 0o711 } else { 0o755 };
            assert_eq!(entry(laid.path).mode, mode, "{}", laid.path);
            assert_eq!(entry(laid.path).owner, Owner::ROOT, "{}", laid.path);
            assert_eq!(rootfs.read(laid.path), Some(program.as_slice()));
        }
        assert_eq!(entry(CLOCKS.path).mode, 0o755);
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
            "the configuration shows no atomos Desktop, and the build was handed the atomos \
             Desktop for it"
        );
        let missing = written(&config, &mut Rootfs::new(), None).expect_err("none handed");
        assert!(matches!(missing, Error::Desktop(true)), "{missing:?}");
        assert_eq!(
            missing.to_string(),
            "the configuration shows the atomos Desktop, a session or a kiosk in its \
             compositor, and the build was handed no atomos Desktop for it"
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

    /// Verifies: REQ-SEC-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_desktop_file_id_is_written_into_the_index_as_the_one_writer_writes_it() {
        let rootfs = |name: &str| {
            let mut rootfs = Rootfs::new();
            rootfs
                .write(
                    &format!("/usr/share/applications/{name}"),
                    b"[Desktop Entry]\nType=Application\nMimeType=text/plain;\n",
                    0o644,
                )
                .expect("written");
            rootfs
        };
        // A `;` in an ID is escaped, so that GLib reads one ID, not two.
        assert_eq!(
            mime_cache(&rootfs("a;b.desktop")).map(String::from_utf8),
            Ok(Ok("[MIME Cache]\ntext/plain=a\\;b.desktop;\n".to_owned()))
        );
        assert_eq!(
            mime_cache(&Rootfs::new()).map(String::from_utf8),
            Ok(Ok("[MIME Cache]\n".to_owned()))
        );
        // A control character no key file writes: refused, never written.
        assert_eq!(
            mime_cache(&rootfs("a\u{1}b.desktop")),
            Err(Unwritable::Control('\u{1}'))
        );
        assert_eq!(
            Error::MimeCache(Unwritable::Control('\u{1}')).to_string(),
            "the index of the apps' types cannot be written"
        );
    }

    #[test]
    fn the_image_s_applications_are_indexed_by_the_types_they_open() {
        let directory = tempfile::tempdir().expect("a directory");
        laid(directory.path(), &program());
        let desktop = Desktop::read(directory.path()).expect("read");
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", DESKTOP).expect("assembles");
        // A package's entry, one in a directory below, by its desktop file
        // ID, and a file that is no entry: the entries are indexed with the
        // kit's.
        let mut rootfs = Rootfs::new();
        for (path, contents) in [
            (
                "/usr/share/applications/chromium.desktop",
                "[Desktop Entry]\nType=Application\nMimeType=text/html;x-scheme-handler/https;\n",
            ),
            (
                "/usr/share/applications/kde/below.desktop",
                "[Desktop Entry]\nType=Application\nMimeType=text/plain;\n",
            ),
            (
                "/usr/share/applications/mimeapps.list",
                "[Default Applications]\ntext/html=chromium.desktop\n",
            ),
        ] {
            rootfs
                .write(path, contents.as_bytes(), 0o644)
                .expect("written");
        }
        written(&config, &mut rootfs, Some(&desktop)).expect("written");
        assert_eq!(
            rootfs.entries().get(MIME_CACHE).map(|entry| entry.mode),
            Some(0o644)
        );
        assert_eq!(
            rootfs.read(&format!("/{MIME_CACHE}")),
            Some(
                &b"[MIME Cache]\ntext/html=chromium.desktop;\n\
                   text/plain=kde-below.desktop;\n\
                   x-scheme-handler/https=chromium.desktop;\n"[..]
            )
        );
        // The desktop's icons are laid into the theme, whose cache the
        // image's cache builders write last, over the finished tree
        // (CONTRIBUTING §15.18).
        assert!(
            rootfs
                .entries()
                .keys()
                .any(|key| key.starts_with("usr/share/icons/hicolor/"))
        );

        // Where the index goes is held by something else: said.
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(
                &format!("/{MIME_CACHE}"),
                0o755,
                atomos_modulekit::rootfs::Owner::ROOT,
            )
            .expect("a directory");
        let refused = written(&config, &mut rootfs, Some(&desktop)).expect_err("occupied");
        assert!(matches!(refused, Error::DesktopLaid(_)), "{refused:?}");

        // Where the desktop's icons go is under a file: said, and the index
        // of the apps' types not written.
        let mut rootfs = Rootfs::new();
        rootfs
            .write("/usr/share/icons", b"no directory", 0o644)
            .expect("written");
        let refused = written(&config, &mut rootfs, Some(&desktop)).expect_err("under a file");
        assert!(matches!(refused, Error::DesktopLaid(_)), "{refused:?}");
        assert!(!rootfs.exists(&format!("/{MIME_CACHE}")));
    }

    /// Verifies: REQ-SEC-18. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_entry_names_the_types_of_its_desktop_entry_group_where_it_is_a_shown_application() {
        // Technique: equivalence partitioning over the entry's group, type,
        // visibility, the key file's lines and each element of the list;
        // oracle: the Desktop Entry Specification as GLib reads it (decision
        // 0342), each element as `update-desktop-database` takes it and RFC
        // 6838 forms a media type.
        let entry = |text: &str| mime_types(text);
        let long = format!("a/{}", "b".repeat(128));
        assert_eq!(
            entry(&format!(
                "# a comment\n[Desktop Entry]\nName=Editor\nType = Application\n\
                 #MimeType=image/gif;\nMimeType= text/plain ; ;;application/x-zerosize;\
                 \\stext/html;image/*;a/b/c;/a;a/;=a/b;{long};a/{};text/x-c++src\\n;\
                 x-scheme-handler/https\t;\n[Desktop Action new]\nMimeType=image/png;\n",
                "b".repeat(127)
            )),
            [
                "text/plain".to_owned(),
                "application/x-zerosize".to_owned(),
                format!("a/{}", "b".repeat(127)),
                "text/x-c++src".to_owned(),
                "x-scheme-handler/https".to_owned(),
            ]
        );
        for refused in [
            "[Desktop Entry]\nType=Application\nHidden=true\nMimeType=text/plain;\n",
            "[Desktop Entry]\nType=Application\nHidden=1\nMimeType=text/plain;\n",
            "[Desktop Entry]\nType=Link\nMimeType=text/plain;\n",
            "[Desktop Entry]\nMimeType=text/plain;\n",
            "[Desktop Action new]\nType=Application\nMimeType=text/plain;\n",
            "[Desktop Entry]\nType=Application\nMimeType=text/plain\\q;\n",
            "[Desktop Entry]\nType=Application\nMimeType=text/plain;\nno key\n",
        ] {
            assert_eq!(entry(refused), Vec::<String>::new(), "{refused}");
        }
    }

    #[test]
    fn a_graphical_kiosk_s_image_carries_the_compositor_alone_and_one_on_the_console_nothing() {
        // The owner, 2026-12-22: a kiosk ships without the apps and without
        // the shell -- of the desktop, the compositor and nothing else.
        let directory = tempfile::tempdir().expect("a directory");
        let program = program();
        laid(directory.path(), &program);
        let desktop = Desktop::read(directory.path()).expect("read");
        let kiosk = |display: &str| {
            atomos_config::recommended::alone(
                "lobby.atomos.yaml",
                "lobby",
                &format!(
                    "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                     command: [/usr/bin/foot]\n  display: {display}\n"
                ),
            )
            .expect("assembles")
        };
        let mut rootfs = Rootfs::new();
        written(&kiosk("graphical"), &mut rootfs, Some(&desktop)).expect("written");
        let laid: Vec<&String> = rootfs
            .entries()
            .iter()
            .filter(|(_, entry)| {
                matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
            })
            .map(|(path, _)| path)
            .collect();
        assert_eq!(laid, [&atomos_programs::COMPOSITOR.path[1..]], "{laid:?}");
        assert_eq!(
            rootfs.read(atomos_programs::COMPOSITOR.path),
            Some(program.as_slice())
        );
        assert_eq!(
            rootfs
                .entries()
                .get(&atomos_programs::COMPOSITOR.path[1..])
                .map(|entry| (entry.mode, entry.owner)),
            Some((0o711, Owner::ROOT))
        );
        // Without the desktop handed, a graphical kiosk is refused as a
        // desktop session is; on the console it needs none, and is handed
        // none.
        let missing =
            written(&kiosk("graphical"), &mut Rootfs::new(), None).expect_err("none handed");
        assert!(matches!(missing, Error::Desktop(true)), "{missing:?}");
        let mut rootfs = Rootfs::new();
        written(&kiosk("text"), &mut rootfs, None).expect("nothing");
        assert!(rootfs.entries().is_empty());
        let handed =
            written(&kiosk("text"), &mut Rootfs::new(), Some(&desktop)).expect_err("handed");
        assert!(matches!(handed, Error::Desktop(false)), "{handed:?}");
    }

    #[test]
    fn a_desktop_session_s_image_carries_the_program_that_puts_the_consoles_back() {
        use atomos_config::schema::desktop::{
            CONSOLES_PROGRAM, CONSOLES_UNIT, CONSOLES_WORD, RESCUE_UNITS,
        };
        // The build's names are the program's own, and the rescue modes the
        // desktop module lays its drop-in over are those the program knows.
        assert_eq!(CONSOLES_PROGRAM, atomos_init::boot::IN_THE_ROOT);
        assert_eq!(CONSOLES_WORD, atomos_init::boot::CONSOLES_ONTO_THE_SCREEN);
        assert_eq!(CONSOLES_UNIT, atomos_init::boot::CONSOLES_UNIT);
        assert_eq!(RESCUE_UNITS, atomos_init::slot::RESCUE_UNITS);
        let init = program();
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", DESKTOP).expect("assembles");
        let mut rootfs = Rootfs::new();
        consoles_written(&config, &mut rootfs, &init).expect("written");
        // atomos-init in the root, root's alone to run, and nothing else.
        let entry = rootfs
            .entries()
            .get(&CONSOLES_PROGRAM[1..])
            .cloned()
            .expect("laid");
        assert_eq!(entry.mode, 0o700);
        assert_eq!(rootfs.read(CONSOLES_PROGRAM), Some(init.as_slice()));
        assert_eq!(
            rootfs
                .entries()
                .values()
                .filter(|entry| matches!(entry.content, atomos_modulekit::rootfs::Content::File(_)))
                .count(),
            1
        );

        // A graphical kiosk's compositor has its console held by it as
        // well (decision 0293, rule 2); a machine without a compositor --
        // none at all, or a kiosk on the console -- carries none of it.
        let kiosk = |display: &str| {
            atomos_config::recommended::alone(
                "lobby.atomos.yaml",
                "lobby",
                &format!(
                    "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                     command: [/usr/bin/foot]\n  display: {display}\n"
                ),
            )
            .expect("assembles")
        };
        let mut rootfs = Rootfs::new();
        consoles_written(&kiosk("graphical"), &mut rootfs, &init).expect("written");
        assert_eq!(rootfs.read(CONSOLES_PROGRAM), Some(init.as_slice()));
        let bare =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("assembles");
        for config in [bare, kiosk("text")] {
            let mut rootfs = Rootfs::new();
            consoles_written(&config, &mut rootfs, &init).expect("nothing");
            assert!(rootfs.entries().is_empty());
        }
        // An init the image cannot run is refused before the machine starts.
        let refused =
            consoles_written(&config, &mut Rootfs::new(), b"no program").expect_err("unrunnable");
        assert!(matches!(refused, Error::Deliver(_)), "{refused:?}");
        // Its place held by something else is said.
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(
                CONSOLES_PROGRAM,
                0o755,
                atomos_modulekit::rootfs::Owner::ROOT,
            )
            .expect("a directory");
        let refused = consoles_written(&config, &mut rootfs, &init).expect_err("occupied");
        assert!(matches!(refused, Error::DesktopLaid(_)), "{refused:?}");
    }

    /// A service of the session of the test's own, with an identifier, a
    /// catalogue, a schema and an activation file and no entry.
    const SERVICE: Program = Program {
        name: "atomos-example",
        package: "atomos-example",
        role: Role::Service,
        path: "/usr/lib/atomos/atomos-example",
        identifier: Some(atomos_namespace::name!("Example")),
        data: &[Datum::Schema, Datum::Catalogue, Datum::Activation],
        desktop: true,
        set: None,
        needs: &[],
        packages: &[],
        opens: &[],
        reach: Reach::Carried,
        plane: false,
        profile: "release",
        undumpable: false,
    };

    #[test]
    fn an_internal_program_is_laid_with_its_catalogue_schema_and_activation_file() {
        // Requirement: an internal program and an app go through one shape
        // -- each kind of data its crate declares is laid where its
        // specification puts it (archreview-r3's addendum: the session's
        // services, 19-sessioncompose). Technique: an example of a service
        // with every kind but an entry. Oracle: the D-Bus Specification's
        // place of an activation file, GNU gettext's of a catalogue and
        // the desktop's schema directory.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let put = |file: &str, contents: &[u8]| {
            let path = at.join(file);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, contents).expect("written");
        };
        let schemas = &SCHEMAS[1..];
        let files = [
            ("usr/lib/atomos/atomos-example".to_owned(), program()),
            (format!("{schemas}/gschemas.compiled"), b"data".to_vec()),
            (
                format!("{schemas}/de.ts13.atomos.Example.gschema.xml"),
                b"data".to_vec(),
            ),
            (
                "usr/share/dbus-1/services/de.ts13.atomos.Example.service".to_owned(),
                b"data".to_vec(),
            ),
            (
                "usr/share/locale/de/LC_MESSAGES/atomos-example.mo".to_owned(),
                b"mo".to_vec(),
            ),
        ];
        for (file, contents) in &files {
            put(file, contents);
        }
        let desktop = Desktop::of(at, vec![&SERVICE]).expect("read");
        assert_eq!(desktop.programs().collect::<Vec<_>>(), ["atomos-example"]);
        let mut rootfs = Rootfs::new();
        lay(&mut rootfs, &desktop, &[&SERVICE], true).expect("written");
        for (file, contents) in &files {
            let laid = rootfs.entries().get(file.as_str()).cloned().expect(file);
            let mode = if file.ends_with("atomos-example") {
                0o755
            } else {
                0o644
            };
            assert_eq!(laid.mode, mode, "{file}");
            assert_eq!(rootfs.read(&format!("/{file}")), Some(contents.as_slice()));
        }
        // The activation file is needed: without it the desktop is not whole.
        std::fs::remove_file(at.join(&files[3].0)).expect("removed");
        let missing = Desktop::of(at, vec![&SERVICE]).expect_err("not whole");
        assert!(matches!(missing, Unread::Missing { ref file, .. } if *file == files[3].0));
    }

    #[test]
    fn a_desktop_session_s_image_carries_the_closure_of_its_choice_and_nothing_else() {
        // Requirement: what a desktop session's image carries of the atomos
        // Desktop is the closure of its roots -- the session's own programs
        // and the applications its configuration chooses, each with what it
        // needs -- and an application not chosen leaves nothing behind
        // (decision 0264 point 2; the owner, 2026-12-22, the desktop in
        // sensible blocks). Technique: equivalence classes of the choice --
        // every application, none, one with needs, all but two -- and the
        // equality of what is laid with what the roots reach. Oracle: the
        // table's `desktop_of`, and each program's declared places (its
        // program, entry, activation file and schema, the icons and the
        // catalogue the bundle holds of the Calculator).
        let directory = tempfile::tempdir().expect("a directory");
        laid(directory.path(), &program());
        let desktop = Desktop::read(directory.path()).expect("read");
        let every = atomos_programs::applications();
        let but = |left: &[&Program]| -> Vec<&'static Program> {
            every
                .iter()
                .copied()
                .filter(|program| !left.contains(program))
                .collect()
        };
        for (choice, chosen) in [
            ("", every.clone()),
            ("  applications: []\n", Vec::new()),
            ("  applications: [clocks]\n", vec![&CLOCKS]),
            (
                "  without: [text_editor, calculator]\n",
                but(&[&TEXT_EDITOR, &CALCULATOR]),
            ),
        ] {
            let config = atomos_config::recommended::alone(
                "gw.atomos.yaml",
                "gw",
                &format!("{DESKTOP}{choice}"),
            )
            .expect("assembles");
            let mut rootfs = Rootfs::new();
            written(&config, &mut rootfs, Some(&desktop)).expect("written");
            let files: std::collections::BTreeSet<String> = rootfs
                .entries()
                .iter()
                .filter(|(path, entry)| {
                    matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
                        && path.as_str() != MIME_CACHE
                })
                .map(|(path, _)| format!("/{path}"))
                .collect();
            let taken = atomos_programs::desktop_of(chosen.iter().copied());
            let mut expected: std::collections::BTreeSet<String> = taken
                .iter()
                .flat_map(|program| {
                    [
                        Some(program.path.to_owned()),
                        program.entry(),
                        program.activation(),
                        program.schema().map(|schema| format!("{SCHEMAS}/{schema}")),
                    ]
                })
                .flatten()
                .collect();
            expected.insert(format!("{SCHEMAS}/gschemas.compiled"));
            if taken.contains(&&CALCULATOR) {
                let identifier = CALCULATOR.identifier.expect("an identifier");
                expected.extend([
                    format!("/usr/share/icons/hicolor/scalable/apps/{identifier}.svg"),
                    format!("/usr/share/icons/hicolor/symbolic/apps/{identifier}-symbolic.svg"),
                    format!("/usr/share/locale/de/LC_MESSAGES/{}.mo", CALCULATOR.name),
                ]);
            }
            assert_eq!(files, expected, "{choice}");
            // The index of the types is written for every choice, the
            // session alone too.
            assert!(rootfs.exists(&format!("/{MIME_CACHE}")), "{choice}");
        }
    }
}
