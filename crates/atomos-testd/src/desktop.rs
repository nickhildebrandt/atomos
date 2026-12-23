// SPDX-License-Identifier: Apache-2.0

//! The claims of a desktop session: what a page handed to the desktop opens
//! in, whether a page of the manual is there whole, whether the
//! machine's fonts draw every script, and whether its toolkit's catalogues
//! translate what they are asked.
//!
//! **What a page opens in** is asked as GIO answers it for `GtkUriLauncher`
//! and `g_app_info_get_default_for_type`, following the freedesktop
//! specification of MIME applications associations (1.0.1) for the system:
//! no person's own `mimeapps.list` -- the claim is about what the image
//! gives every person -- and no desktop's own (`<desktop>-mimeapps.list`),
//! as no desktop names itself yet. The lists are read in their precedence,
//! `$XDG_CONFIG_DIRS` (`/etc/xdg`) before `$XDG_DATA_DIRS/applications`
//! (`/usr/local/share`, then `/usr/share`), each where the daemon's own
//! environment sets none: a list's default for the type is taken where its
//! entry is installed and can run; with none, the first entry an
//! `Added Associations` group names, then the entries that declare the type
//! themselves, each where no list of the same or a higher precedence removes
//! it. An entry is installed where a data directory's `applications` holds
//! it, the first that does; it can run where it is an application not
//! hidden, its `TryExec` is there, and the program its `Exec` starts with is
//! an executable file -- by its path, or found on the system's `PATH` -- as
//! GIO passes over one that is not. Where this departs from GIO: an `Exec`
//! the Desktop Entry Specification does not allow -- unquoted `'`, a field
//! code inside a quote -- names no program here (decision 0342), so its
//! entry cannot run for the claim, where GIO's more lenient split may still
//! start it; the image's audit of makeshifts finds the same entry
//! unreadable, so the two say alike that it is none the specification
//! allows.
//!
//! **What its toolkit says** is asked of the machine's catalogues, as the C
//! library looks a message up ([`crate::translated`]).
//!
//! **A page of the manual** is asked of the files: the page, and each file
//! it loads or links to and the search index it names, relative to it
//! ([`atomos_testd::manual`]).
//!
//! **The machine's fonts** are asked of the one reader the PDF engine
//! draws a font a document does not embed from (`atomos-pdf-font`'s
//! `SystemFonts`, decision 0254 section 5): a face for every script it
//! draws, and each Han script a face of its own region.

use std::path::{Component, Path, PathBuf};

use atomos_desktop_entry::entry::GROUP;
use atomos_desktop_entry::exec;
use atomos_desktop_entry::keyfile::{self, KeyFile, Value};
use atomos_directories::Directories;
use atomos_pdf_font::substitute::{DRAWN, Letterforms, Script, SystemFonts};

use crate::answer::Answer;

/// `default-application`: a file of `media_type` opens, on this machine, in
/// `entry` -- or, where the claim names none, in any application installed
/// here, as the project's own list chooses it.
pub(crate) fn default_application(media_type: &str, entry: Option<&str>) -> Answer {
    opens_in(
        Path::new("/"),
        &Dirs::of_the_environment(),
        media_type,
        entry,
    )
}

/// `manual-page`: the page of the manual at `page` is here whole.
pub(crate) fn manual_page(page: &str) -> Answer {
    whole(Path::new("/"), page)
}

/// `font-scripts`: the fonts beneath `directory` draw every script.
pub(crate) fn font_scripts(directory: &str) -> Answer {
    every_script_drawn(Path::new(directory))
}

/// `translated`: the messages of `domain` are, for `locale`, the
/// translations `release` gives them.
pub(crate) fn translated(
    domain: &str,
    release: &str,
    locale: &str,
    messages: &[atomos_test_world::claim::Translated],
) -> Answer {
    crate::translated::answer(Path::new("/"), domain, release, locale, messages)
}

/// Whether the fonts beneath `directory`, read as the PDF engine reads
/// them for a font a document does not embed, draw every substitute of the
/// desktop image ([`DRAWN`]): for each script the engine draws and each
/// letterform a descriptor asks for -- upright and regular, as a document
/// whose font names nothing the machine has asks -- the family the table
/// names, Han in its region's face.
fn every_script_drawn(directory: &Path) -> Answer {
    let fonts = SystemFonts::read(directory);
    let read = format!("{} faces beneath {}", fonts.faces(), directory.display());
    judged(&read, |script, letterforms| {
        fonts
            .find(&letterforms.request(script))
            .map(|face| face.family)
    })
}

/// The answer for the family `family_of` gives each substitute of
/// [`DRAWN`] -- none where no face draws it -- the fonts `read` said first.
fn judged(read: &str, family_of: impl Fn(Script, Letterforms) -> Option<String>) -> Answer {
    let mut drawn = Vec::new();
    let mut lacking = Vec::new();
    for substitute in DRAWN {
        let asked = format!("{:?} {:?}", substitute.script, substitute.letterforms);
        match family_of(substitute.script, substitute.letterforms) {
            Some(family) if family == substitute.family => {
                drawn.push(format!("{asked} by {family}"));
            }
            Some(family) => lacking.push(format!("{asked} by {family}, not {}", substitute.family)),
            None => lacking.push(format!("{asked} by no face")),
        }
    }
    if lacking.is_empty() {
        Answer::Measured(format!("{read}: {}", drawn.join(", ")))
    } else {
        Answer::Failed(format!("{read}: {}", lacking.join(", ")))
    }
}

/// Whether `media_type` opens in `entry` on the machine under `root` -- in
/// any application there where `entry` is none -- and what it opens in.
fn opens_in(root: &Path, dirs: &Dirs, media_type: &str, entry: Option<&str>) -> Answer {
    match resolved(root, dirs, media_type) {
        Some(found) if entry.is_none_or(|entry| found.entry == entry) => {
            Answer::Measured(found.said(media_type))
        }
        Some(found) => Answer::Failed(found.said(media_type)),
        None => Answer::Failed(format!("{media_type} opens in nothing")),
    }
}

/// Where the lists and the entries are looked for, in their precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dirs {
    /// `$XDG_CONFIG_DIRS`.
    config: Vec<PathBuf>,
    /// `$XDG_DATA_DIRS`.
    data: Vec<PathBuf>,
}

impl Dirs {
    /// As the base directory specification gives them, of the daemon's own
    /// environment.
    fn of_the_environment() -> Self {
        Self::of(&Directories::of_this_process())
    }

    /// The system's configuration and data directories of `directories`.
    fn of(directories: &Directories) -> Self {
        Self {
            config: directories.config_directories().to_vec(),
            data: directories.data_directories().to_vec(),
        }
    }

    /// Every `mimeapps.list`, in its precedence.
    fn lists(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.config
            .iter()
            .map(|dir| dir.join("mimeapps.list"))
            .chain(
                self.data
                    .iter()
                    .map(|dir| dir.join("applications/mimeapps.list")),
            )
    }
}

/// The system's `PATH`, which a program an `Exec` names without its path is
/// found on: systemd's default, as a session's begins.
const PATH: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// The application a type opens in, and how it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    /// Its desktop entry's ID.
    entry: String,
    /// The file the entry is.
    file: PathBuf,
    /// The program its `Exec` starts.
    program: PathBuf,
    /// The list whose default it is, or none where no list names a default
    /// and the entry is the type's most preferred.
    list: Option<PathBuf>,
}

impl Found {
    /// What the answer says of it.
    fn said(&self, media_type: &str) -> String {
        format!(
            "{media_type} opens in {} ({}), which runs {}, {}",
            self.entry,
            self.file.display(),
            self.program.display(),
            self.list.as_ref().map_or_else(
                || "the type's most preferred entry: no list names a default".to_owned(),
                |list| format!("the default {} names", list.display())
            )
        )
    }
}

/// `path`, an absolute path of the machine, under `root`.
fn under(root: &Path, path: &Path) -> PathBuf {
    root.join(path.strip_prefix("/").unwrap_or(path))
}

/// The key file at `path` under `root`, where it is there and reads.
fn key_file(root: &Path, path: &Path) -> Option<KeyFile> {
    let text = std::fs::read_to_string(under(root, path)).ok()?;
    keyfile::read(&text).ok()
}

/// The list `key` holds in `group` of `file`, as GIO takes it: none where
/// it does not decode.
fn list_of(file: &KeyFile, group: &str, key: &str) -> Vec<String> {
    file.list(group, key).unwrap_or_default()
}

/// What `media_type` opens in, as GIO resolves it, on the machine under
/// `root`: none where nothing does.
fn resolved(root: &Path, dirs: &Dirs, media_type: &str) -> Option<Found> {
    let lists: Vec<(PathBuf, KeyFile)> = dirs
        .lists()
        .filter_map(|list| key_file(root, &list).map(|file| (list, file)))
        .collect();
    let runnable = |entry: &str, list: Option<&PathBuf>| {
        runnable(root, dirs, entry).map(|(file, program)| Found {
            entry: entry.to_owned(),
            file,
            program,
            list: list.cloned(),
        })
    };
    // A default, the first list's that names one installed.
    for (list, file) in &lists {
        for entry in list_of(file, "Default Applications", media_type) {
            if let Some(found) = runnable(&entry, Some(list)) {
                return Some(found);
            }
        }
    }
    // Else the most preferred association no list of the same or a higher
    // precedence removes: the added ones, then the entries' own.
    let removed = |at: usize, entry: &str| {
        lists.iter().take(at.saturating_add(1)).any(|(_, file)| {
            list_of(file, "Removed Associations", media_type)
                .iter()
                .any(|removed| removed == entry)
        })
    };
    for (at, (_, file)) in lists.iter().enumerate() {
        for entry in list_of(file, "Added Associations", media_type) {
            if !removed(at, &entry)
                && let Some(found) = runnable(&entry, None)
            {
                return Some(found);
            }
        }
    }
    declaring(root, dirs, media_type)
        .into_iter()
        .filter(|entry| !removed(usize::MAX, entry))
        .find_map(|entry| runnable(&entry, None))
}

/// The entries of the data directories that declare `media_type` in their
/// `MimeType`, the first directory's first, each by its ID once, in the
/// order of their names.
fn declaring(root: &Path, dirs: &Dirs, media_type: &str) -> Vec<String> {
    let mut entries: Vec<String> = Vec::new();
    for dir in &dirs.data {
        let applications = dir.join("applications");
        let Ok(listed) = std::fs::read_dir(under(root, &applications)) else {
            continue;
        };
        let mut names: Vec<String> = listed
            .filter_map(Result::ok)
            .filter_map(|found| found.file_name().into_string().ok())
            .filter(|name| name.ends_with(".desktop"))
            .collect();
        names.sort();
        for name in names {
            if entries.contains(&name) {
                continue;
            }
            let declares = key_file(root, &applications.join(&name)).is_some_and(|file| {
                list_of(&file, GROUP, "MimeType")
                    .iter()
                    .any(|declared| declared == media_type)
            });
            if declares {
                entries.push(name);
            }
        }
    }
    entries
}

/// The file the entry `entry` is and the program it runs, where it is
/// installed and can run.
fn runnable(root: &Path, dirs: &Dirs, entry: &str) -> Option<(PathBuf, PathBuf)> {
    if entry.contains('/') || !entry.ends_with(".desktop") {
        return None;
    }
    let (file, read) = dirs.data.iter().find_map(|dir| {
        let path = dir.join("applications").join(entry);
        key_file(root, &path).map(|read| (path, read))
    })?;
    let value = |key: &str| read.string(GROUP, key).ok().flatten();
    let hidden = read.value(GROUP, "Hidden").map(Value::boolean) == Some(Ok(true));
    if value("Type").as_deref() != Some("Application") || hidden {
        return None;
    }
    if let Some(trying) = value("TryExec")
        && executable(root, &trying).is_none()
    {
        return None;
    }
    let command = exec::read(&value("Exec")?).ok()?;
    Some((file, executable(root, command.program())?))
}

/// The executable file `program` names under `root` -- by its path, or on
/// [`PATH`] -- where there is one.
fn executable(root: &Path, program: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;

    let candidates: Vec<PathBuf> = if program.contains('/') {
        vec![PathBuf::from(program)]
    } else {
        PATH.iter()
            .map(|dir| Path::new(dir).join(program))
            .collect()
    };
    candidates.into_iter().find(|candidate| {
        candidate.is_absolute()
            && std::fs::metadata(under(root, candidate))
                .is_ok_and(|found| found.is_file() && found.permissions().mode() & 0o111 != 0)
    })
}

/// Whether the manual's page `page` is there under `root` whole: the page,
/// each file it loads or links to, and its search index.
fn whole(root: &Path, page: &str) -> Answer {
    let at = Path::new(page);
    let Ok(html) = std::fs::read_to_string(under(root, at)) else {
        return Answer::Failed(format!("{page} is not there"));
    };
    let loads = match atomos_testd::manual::read(&html) {
        Ok(loads) => loads,
        Err(error) => {
            return Answer::Failed(format!(
                "{page} does not read: {}",
                atomos_error::said(&error)
            ));
        }
    };
    let Some(index) = &loads.search_index else {
        return Answer::Failed(format!("{page} names no search index"));
    };
    let beside = at.parent().unwrap_or(Path::new("/"));
    let missing: Vec<String> = loads
        .references
        .iter()
        .chain(std::iter::once(index))
        .map(|reference| folded(&beside.join(reference)))
        .filter(|file| !under(root, file).exists())
        .map(|file| file.display().to_string())
        .collect();
    if missing.is_empty() {
        Answer::Measured(format!(
            "{page} is there with the {} files it loads or links to and its search index, {}",
            loads.references.len(),
            folded(&beside.join(index)).display()
        ))
    } else {
        Answer::Failed(format!(
            "{page} loads or links to what is not there: {}",
            missing.join(", ")
        ))
    }
}

/// `path` with its `.` and `..` folded away, as a browser resolves a
/// reference against its page: never above the root.
fn folded(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use atomos_directories::{Directories, Variable};
    use atomos_pdf_font::substitute::{DRAWN, Letterforms, Script};

    use super::{
        Dirs, Found, default_application, folded, font_scripts, judged, manual_page, opens_in,
        resolved, translated, whole,
    };
    use crate::answer::Answer;

    /// The directories as they are where nothing sets them.
    fn standard() -> Dirs {
        Dirs {
            config: vec![PathBuf::from("/etc/xdg")],
            data: vec![
                PathBuf::from("/usr/local/share"),
                PathBuf::from("/usr/share"),
            ],
        }
    }

    /// `contents` written at `path` under `root`, its directories made.
    fn put(root: &Path, path: &str, contents: &str) {
        let file = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, contents).expect("written");
    }

    /// An executable program at `path` under `root`.
    fn program(root: &Path, path: &str) {
        put(root, path, "#!/bin/sh\n");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test makes the program it just wrote executable"
        )]
        std::fs::set_permissions(
            root.join(path.trim_start_matches('/')),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("made executable");
    }

    /// An application's entry `name` that runs `exec` and declares `types`.
    fn entry(root: &Path, dir: &str, name: &str, exec: &str, types: &str) {
        put(
            root,
            &format!("{dir}/applications/{name}"),
            &format!(
                "[Desktop Entry]\nType=Application\nName={name}\nExec={exec}\nMimeType={types}\n"
            ),
        );
    }

    /// The entry `text/html` opens in under `root`, by its ID.
    fn opens(root: &Path) -> Option<String> {
        resolved(root, &standard(), "text/html").map(|found| found.entry)
    }

    #[test]
    fn the_first_list_s_installed_default_wins() {
        let root = tempfile::tempdir().expect("a directory");
        let root = root.path();
        program(root, "/usr/bin/chromium");
        program(root, "/usr/bin/other");
        entry(
            root,
            "/usr/share",
            "chromium.desktop",
            "/usr/bin/chromium %U",
            "text/html;",
        );
        entry(
            root,
            "/usr/share",
            "other.desktop",
            "other %U",
            "text/html;",
        );
        // With no list, the entries that declare it, by their names.
        assert_eq!(opens(root).as_deref(), Some("chromium.desktop"));
        // The distribution's default; a missing entry before it passed over.
        put(
            root,
            "/usr/share/applications/mimeapps.list",
            "[Default Applications]\ntext/html=missing.desktop;other.desktop;\n",
        );
        let found = resolved(root, &standard(), "text/html").expect("found");
        assert_eq!(
            found,
            Found {
                entry: "other.desktop".to_owned(),
                file: PathBuf::from("/usr/share/applications/other.desktop"),
                program: PathBuf::from("/usr/bin/other"),
                list: Some(PathBuf::from("/usr/share/applications/mimeapps.list")),
            }
        );
        assert_eq!(
            found.said("text/html"),
            "text/html opens in other.desktop (/usr/share/applications/other.desktop), which \
             runs /usr/bin/other, the default /usr/share/applications/mimeapps.list names"
        );
        // The administrator's list before the distribution's.
        put(
            root,
            "/etc/xdg/mimeapps.list",
            "[Default Applications]\ntext/html=chromium.desktop\n",
        );
        assert_eq!(opens(root).as_deref(), Some("chromium.desktop"));
    }

    #[test]
    fn an_entry_that_cannot_run_is_passed_over() {
        let root = tempfile::tempdir().expect("a directory");
        let root = root.path();
        put(
            root,
            "/etc/xdg/mimeapps.list",
            "[Default Applications]\ntext/html=chromium.desktop\n",
        );
        // Its program not there.
        entry(
            root,
            "/usr/share",
            "chromium.desktop",
            "/usr/bin/chromium %U",
            "text/html;",
        );
        assert_eq!(opens(root), None);
        // There, and not executable.
        put(root, "/usr/bin/chromium", "");
        assert_eq!(opens(root), None);
        program(root, "/usr/bin/chromium");
        assert_eq!(opens(root).as_deref(), Some("chromium.desktop"));
        // Hidden, by either of GLib's words for it; not an application; its
        // TryExec not there; no Exec, or one the specification refuses --
        // which the image's audit names unreadable (`atomos-engine`'s
        // `an_entry_whose_exec_the_specification_refuses_is_named_unreadable`,
        // decision 0342).
        for body in [
            "Type=Application\nHidden=true\nExec=/usr/bin/chromium\n",
            "Type=Application\nHidden=1\nExec=/usr/bin/chromium\n",
            "Type=Link\nExec=/usr/bin/chromium\n",
            "Type=Application\nTryExec=/usr/bin/gone\nExec=/usr/bin/chromium\n",
            "Type=Application\n",
            "Type=Application\nExec=\n",
            "Type=Application\nExec=/usr/bin/chromium '%U'\n",
        ] {
            put(
                root,
                "/usr/share/applications/chromium.desktop",
                &format!("[Desktop Entry]\n{body}"),
            );
            assert_eq!(opens(root), None, "{body}");
        }
        // A program named by its path in quotes, as the specification
        // quotes it.
        put(
            root,
            "/usr/share/applications/chromium.desktop",
            "[Desktop Entry]\nType=Application\nExec=\"/usr/bin/chromium\" %U\n",
        );
        assert_eq!(opens(root).as_deref(), Some("chromium.desktop"));
        // An ID that is a path, or no desktop entry's, is none.
        let dirs = standard();
        assert_eq!(super::runnable(root, &dirs, "../x.desktop"), None);
        assert_eq!(super::runnable(root, &dirs, "chromium"), None);
    }

    #[test]
    fn without_a_default_the_added_ones_come_first_and_removed_ones_not_at_all() {
        let root = tempfile::tempdir().expect("a directory");
        let root = root.path();
        program(root, "/usr/bin/a");
        program(root, "/usr/bin/b");
        // In the local directory first, and once though twice installed.
        entry(
            root,
            "/usr/local/share",
            "b.desktop",
            "/usr/bin/b",
            "text/html;",
        );
        entry(root, "/usr/share", "a.desktop", "/usr/bin/a", "text/html;");
        entry(root, "/usr/share", "b.desktop", "/usr/bin/b", "text/html;");
        entry(root, "/usr/share", "c.desktop", "/usr/bin/a", "text/plain;");
        assert_eq!(opens(root).as_deref(), Some("b.desktop"));
        put(
            root,
            "/usr/share/applications/mimeapps.list",
            "[Added Associations]\ntext/html=a.desktop;\n",
        );
        assert_eq!(opens(root).as_deref(), Some("a.desktop"));
        // Removed by the administrator: not added, not declared either.
        put(
            root,
            "/etc/xdg/mimeapps.list",
            "[Removed Associations]\ntext/html=a.desktop;\n",
        );
        assert_eq!(opens(root).as_deref(), Some("b.desktop"));
        put(
            root,
            "/etc/xdg/mimeapps.list",
            "[Removed Associations]\ntext/html=a.desktop;b.desktop;\n",
        );
        assert_eq!(opens(root), None);
        // A list that does not read is one GIO passes over.
        put(root, "/etc/xdg/mimeapps.list", "not a key file\n");
        assert_eq!(opens(root).as_deref(), Some("a.desktop"));
    }

    #[test]
    fn the_directories_are_the_environment_s_or_the_specification_s() {
        let of = |config: Option<&str>, data: Option<&str>| {
            Dirs::of(&Directories::of(|variable| match variable {
                Variable::ConfigDirectories => config.map(OsString::from),
                Variable::DataDirectories => data.map(OsString::from),
                _ => None,
            }))
        };
        assert_eq!(of(None, None), standard());
        assert_eq!(of(Some(""), Some("")), standard());
        // A list of relative entries alone is as empty: the defaults.
        assert_eq!(of(Some("xdg"), Some("share:local")), standard());
        let set = of(Some("/etc/atomos-xdg:relative"), Some("/opt/share"));
        assert_eq!(set.config, [PathBuf::from("/etc/atomos-xdg")]);
        assert_eq!(set.data, [PathBuf::from("/opt/share")]);
        assert_eq!(
            set.lists().collect::<Vec<_>>(),
            [
                PathBuf::from("/etc/atomos-xdg/mimeapps.list"),
                PathBuf::from("/opt/share/applications/mimeapps.list"),
            ]
        );
        // The daemon's own, whatever its environment holds.
        let own = Dirs::of_the_environment();
        assert_eq!(own.lists().count(), own.config.len() + own.data.len());
    }

    #[test]
    fn the_answer_names_what_the_type_opens_in_whichever_it_is() {
        let root = tempfile::tempdir().expect("a directory");
        let root = root.path();
        let dirs = standard();
        for entry in [Some("chromium.desktop"), None] {
            assert_eq!(
                opens_in(root, &dirs, "text/html", entry),
                Answer::Failed("text/html opens in nothing".to_owned())
            );
        }
        program(root, "/usr/bin/chromium");
        entry(
            root,
            "/usr/share",
            "chromium.desktop",
            "/usr/bin/chromium %U",
            "text/html;",
        );
        let said = "text/html opens in chromium.desktop \
                    (/usr/share/applications/chromium.desktop), which runs /usr/bin/chromium, the \
                    type's most preferred entry: no list names a default";
        assert_eq!(
            opens_in(root, &dirs, "text/html", Some("chromium.desktop")),
            Answer::Measured(said.to_owned())
        );
        assert_eq!(
            opens_in(root, &dirs, "text/html", Some("firefox.desktop")),
            Answer::Failed(said.to_owned())
        );
        // A project's own list chooses: any application there will do.
        assert_eq!(
            opens_in(root, &dirs, "text/html", None),
            Answer::Measured(said.to_owned())
        );
    }

    #[test]
    fn a_page_of_the_manual_is_whole_with_what_it_loads_and_its_search_index() {
        let root = tempfile::tempdir().expect("a directory");
        let root = root.path();
        let page = "/usr/share/doc/atomos/html/desktop/calculator.html";
        assert_eq!(
            whole(root, page),
            Answer::Failed(format!("{page} is not there"))
        );
        put(
            root,
            page,
            "<a href=\"../index.html\">x</a> <script src=\"x.js\"></script>",
        );
        assert_eq!(
            whole(root, page),
            Answer::Failed(format!("{page} names no search index"))
        );
        put(
            root,
            page,
            "<a href=\"../index.html#top\">x</a> <script src=\"x.js\"></script>\n\
             <script>path_to_searchindex_js = \"../searchindex-1.js\";</script>",
        );
        assert_eq!(
            whole(root, page),
            Answer::Failed(format!(
                "{page} loads or links to what is not there: /usr/share/doc/atomos/html/index.html, \
                 /usr/share/doc/atomos/html/desktop/x.js, /usr/share/doc/atomos/html/searchindex-1.js"
            ))
        );
        for file in ["index.html", "desktop/x.js", "searchindex-1.js"] {
            put(root, &format!("/usr/share/doc/atomos/html/{file}"), "");
        }
        assert_eq!(
            whole(root, page),
            Answer::Measured(format!(
                "{page} is there with the 2 files it loads or links to and its search index, \
                 /usr/share/doc/atomos/html/searchindex-1.js"
            ))
        );
        put(root, page, "<a href=\"open");
        assert_eq!(
            whole(root, page),
            Answer::Failed(format!(
                "{page} does not read: the value at byte 8 is never closed"
            ))
        );
    }

    #[test]
    fn a_reference_is_folded_as_a_browser_folds_it_never_above_the_root() {
        assert_eq!(
            folded(Path::new(
                "/usr/share/doc/./atomos/html/desktop/../index.html"
            )),
            PathBuf::from("/usr/share/doc/atomos/html/index.html")
        );
        assert_eq!(folded(Path::new("/../../x")), PathBuf::from("/x"));
    }

    #[test]
    fn the_machine_is_asked_where_it_is_and_what_is_not_there_does_not_hold() {
        // Partition: a type nothing on any machine opens, a page that is
        // nowhere, and a catalogue no package installs; oracle: none holds,
        // asked of this machine's own root.
        assert_eq!(
            default_application("application/x-atomos-none", Some("x")),
            Answer::Failed("application/x-atomos-none opens in nothing".to_owned())
        );
        assert!(!manual_page("/nonexistent/page.html").holds());
        let message = atomos_test_world::claim::Translated {
            context: None,
            identifier: "x".to_owned(),
            sha256: "00".to_owned(),
        };
        assert!(!translated("atomos-no-such-domain", "none 1", "de_DE.UTF-8", &[message]).holds());
    }

    /// Verifies: REQ-PDF-42. Technique: decision-table. Oracle:
    /// specification (decision 0254 section 5: every script the engine
    /// draws has its face in every letterform, the table's, and Han the face
    /// of its region).
    #[test]
    fn every_substitute_needs_the_face_the_table_names() {
        let table = |script: Script, letterforms: Letterforms| {
            DRAWN
                .iter()
                .find(|drawn| drawn.script == script && drawn.letterforms == letterforms)
                .map(|drawn| drawn.family.to_owned())
        };
        let Answer::Measured(said) = judged("read", table) else {
            panic!("every substitute has its face");
        };
        for drawn in [
            "read: Latin Sans by Cantarell, ",
            "Thai Serif by Noto Serif Thai",
            "Japanese Serif by Noto Serif CJK JP",
            "Korean Sans by Noto Sans CJK KR",
            "ChineseTraditional Monospace by Noto Sans CJK TC",
        ] {
            assert!(said.contains(drawn), "{said}");
        }
        let Answer::Failed(said) = judged("read", |script, letterforms| {
            table(script, letterforms).map(|family| family.replace(" KR", " JP"))
        }) else {
            panic!("one region's faces draw the others' scripts only as a fallback");
        };
        assert!(
            said.contains("Korean Serif by Noto Serif CJK JP, not Noto Serif CJK KR")
                && !said.contains("Japanese"),
            "{said}"
        );
        let Answer::Failed(said) = judged("read", |script, letterforms| {
            (script != Script::Hebrew)
                .then(|| table(script, letterforms))
                .flatten()
        }) else {
            panic!("Hebrew has no face");
        };
        assert!(
            said.contains("Hebrew Serif by no face") && !said.contains("Thai"),
            "{said}"
        );
    }

    /// A font file of one face of `family` that maps every one of
    /// `characters`: the table directory of ISO/IEC 14496-22 section 4.5.1,
    /// a `cmap` of one format 12 subtable (section 5.1.2.3.8) and a `name`
    /// table of one record, the family (name 1) in Windows' Unicode for
    /// English.
    fn font(family: &str, characters: &[char]) -> Vec<u8> {
        let mut cmap = Vec::new();
        // The header and the one encoding record, Windows' full Unicode,
        // whose subtable follows at offset 12.
        for field in [0_u16, 1, 3, 10, 0, 12, 12, 0] {
            cmap.extend_from_slice(&field.to_be_bytes());
        }
        let count = u32::try_from(characters.len()).expect("a few characters");
        for field in [16 + 12 * count, 0, count] {
            cmap.extend_from_slice(&field.to_be_bytes());
        }
        for (glyph, c) in (1_u32..).zip(characters) {
            for field in [u32::from(*c), u32::from(*c), glyph] {
                cmap.extend_from_slice(&field.to_be_bytes());
            }
        }
        let name: Vec<u8> = family.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let length = u16::try_from(name.len()).expect("a short name");
        let mut names = Vec::new();
        for field in [0_u16, 1, 18, 3, 1, 0x0409, 1, length, 0] {
            names.extend_from_slice(&field.to_be_bytes());
        }
        names.extend_from_slice(&name);
        let mut file = vec![0, 1, 0, 0];
        for field in [2_u16, 32, 1, 0] {
            file.extend_from_slice(&field.to_be_bytes());
        }
        let mut offset = 12_u32 + 2 * 16;
        for (tag, table) in [(b"cmap", &cmap), (b"name", &names)] {
            let length = u32::try_from(table.len()).expect("a small table");
            file.extend_from_slice(tag);
            file.extend_from_slice(&0_u32.to_be_bytes());
            file.extend_from_slice(&offset.to_be_bytes());
            file.extend_from_slice(&length.to_be_bytes());
            offset += length;
        }
        file.extend_from_slice(&cmap);
        file.extend_from_slice(&names);
        file
    }

    /// Verifies: REQ-PDF-42. Technique: boundary. Oracle: specification
    /// (a directory with no font gives no script a face; one face that
    /// draws Latin alone draws each of its letterforms, the table's family
    /// only where the table names it, and no other script).
    #[test]
    fn the_machine_s_fonts_are_read_beneath_their_directory() {
        let empty = tempfile::tempdir().expect("a directory");
        let directory = empty.path().to_str().expect("a path in UTF-8");
        let Answer::Failed(said) = font_scripts(directory) else {
            panic!("an empty directory draws nothing");
        };
        assert!(
            said.starts_with(&format!(
                "0 faces beneath {directory}: Latin Sans by no face, "
            )) && said.ends_with(" by no face"),
            "{said}"
        );
        let latin = tempfile::tempdir().expect("a directory");
        std::fs::write(
            latin.path().join("cantarell.ttf"),
            font("Cantarell", Script::Latin.samples()),
        )
        .expect("written");
        let directory = latin.path().to_str().expect("a path in UTF-8");
        let Answer::Failed(said) = font_scripts(directory) else {
            panic!("one face draws Latin alone");
        };
        assert!(
            said.starts_with(&format!(
                "1 faces beneath {directory}: Latin Serif by Cantarell, not DejaVu Serif, \
                 Latin Monospace by Cantarell, not DejaVu Sans Mono, Greek Sans by no face, "
            )),
            "{said}"
        );
    }
}
