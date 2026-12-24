// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop as a release lays it beside `atomos`: a tree rooted
//! as the image is, which the build lays into the image of every machine
//! with a desktop session, as it lays the atomos Manual (M12.1).
//!
//! What it holds, each from where the workspace keeps it:
//!
//! - **the internal programs** ([`INTERNAL_PROGRAMS`]) under
//!   `/usr/lib/atomos` -- the compositor, the broker that wakes the machine,
//!   the Clocks' alarm service and the Secret Service -- and
//!   `/usr/libexec/atomos` -- the helpers apps start, Files's thumbnailer
//!   and the Archive Manager's archive reader -- and **every app of the
//!   kit** ([`APPS`]) under `/usr/bin`: the release's own programs, as
//!   cargo built them into the target directory -- the compositor into
//!   [`COMPOSITOR_PROFILE`]'s directory, every other one into
//!   [`RELEASE_PROFILE`]'s -- never built here;
//! - each app's **desktop entry**, `usr/share/applications/<id>.desktop`,
//!   its `data/<id>.desktop.in` with every language `po/LINGUAS` ships
//!   merged in as `msgfmt --desktop` merges them ([`entry`]);
//! - each app's **message catalogues**, the MO file of every language
//!   `po/LINGUAS` ships at `usr/share/locale/<language>/LC_MESSAGES/<domain>.mo`,
//!   written by `atomos-gettext` (decision 0105) -- the domain is the
//!   app's program's name, as each app's `messages::DOMAIN` says;
//! - each app's **icons**, its `data/icons/hicolor` as it is, under
//!   `usr/share/icons/hicolor`;
//! - each app's **settings schema** at [`SCHEMAS`], which GLib reads from
//!   there by `GSETTINGS_SCHEMA_DIR`; the release's shell step
//!   (`ci/release-flags.sh`'s `release_desktop`) compiles them beside, as
//!   the one program the bundle needs is GLib's compiler (§3).
//!
//! An app's **AppStream metadata** (`data/<id>.metainfo.xml.in`) is not
//! in it: it is what a software centre reads, an image has none, and no
//! app reads its own -- the kit's About names its facts itself.
//!
//! Programs are written executable, everything else readable by all, the
//! directories as `0755`: as the image is to have them.

mod entry;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_config::schema::desktop::{APPS, COMPOSITOR, INTERNAL_PROGRAMS, SCHEMAS};
use atomos_output::{Output, Summary};

/// Why the bundle could not be made.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// A file that could not be read or written.
    #[error("{doing} {}", path.display())]
    File {
        /// What was being done: `reading`, `writing`.
        doing: &'static str,
        /// The file.
        path: PathBuf,
        /// Why it could not be.
        #[source]
        source: std::io::Error,
    },
    /// A program of the bundle that the release has not built.
    #[error(
        "{program} is not built at {}: build it with `cargo build --profile {profile} -p \
         {program}`",
        path.display()
    )]
    Unbuilt {
        /// The program.
        program: String,
        /// The cargo profile it is built with.
        profile: &'static str,
        /// Where it is looked for.
        path: PathBuf,
    },
    /// A message catalogue that could not be read.
    #[error("reading the catalogue {}", path.display())]
    Catalogue {
        /// The catalogue.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_gettext::Error,
    },
    /// An app's desktop entry whose translations could not be merged in.
    #[error("merging the translations into {}", path.display())]
    Entry {
        /// The entry's template.
        path: PathBuf,
        /// Why.
        #[source]
        source: entry::Error,
    },
    /// A destination the build would empty that is not its own to empty.
    #[error("the desktop is not built into {}: {why}", path.display())]
    Destination {
        /// The destination, as it was named.
        path: PathBuf,
        /// Why not.
        why: &'static str,
    },
    /// The earlier bundle could not be taken away.
    #[error("taking the earlier desktop away")]
    Removed(#[source] atomos_removal::Error),
}

/// One file of the bundle: its mode and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Laid {
    /// Its mode, as the image is to have it.
    pub(crate) mode: u32,
    /// What it holds.
    pub(crate) contents: Vec<u8>,
}

/// The mode of a program in the bundle.
const PROGRAM: u32 = 0o755;

/// The cargo profile the compositor is built with: `release`, unwinding, so
/// that a client whose request fails a handler is ended alone (the
/// workspace's `Cargo.toml`, roadmap M22.8). A panic strategy is a
/// profile's, never a package's; `ci/release-flags.sh` builds it so.
pub(crate) const COMPOSITOR_PROFILE: &str = "release-compositor";

/// The cargo profile every other program of the desktop is built with.
pub(crate) const RELEASE_PROFILE: &str = "release";

/// The cargo profile the desktop's program `name` is built with.
fn profile(name: &str) -> &'static str {
    if Path::new(COMPOSITOR).file_name() == Some(name.as_ref()) {
        COMPOSITOR_PROFILE
    } else {
        RELEASE_PROFILE
    }
}

/// The mode of everything else.
const DATA: u32 = 0o644;

/// The file of `po/` that names the languages an app ships.
const LINGUAS: &str = "LINGUAS";

/// `cargo xtask desktop build`: the bundle of the workspace at `workspace`,
/// its programs from `target`, cargo's target directory, each from its
/// profile's directory, written into `into` -- emptied first where it is
/// empty, absent, or within `target`, and refused otherwise.
pub(crate) fn build(
    workspace: &Path,
    into: &Path,
    target: &Path,
    output: &Output,
) -> Result<(), Error> {
    let route = output.route("Build the desktop");
    let gathered = route.add(format!(
        "Gather the internal programs and the kit's apps from {}, each from its profile's \
         directory, with the apps' entries, catalogues, icons and schemas",
        target.display()
    ));
    let written = route.add(format!("Write them into {}", into.display()));
    route.plan();
    let tree = route.run(gathered, || tree(&workspace.join("crates"), target))?;
    route.run(written, || write(&tree, into, target))?;
    let mut summary = Summary::new("Desktop built");
    summary.row(["Files", &tree.len().to_string()]);
    summary.row([
        "Bytes",
        &tree
            .values()
            .map(|laid| laid.contents.len())
            .sum::<usize>()
            .to_string(),
    ]);
    summary.row(["Into", &into.display().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// The bundle: every file by its path under the image's root, relative --
/// the programs from `target`, cargo's target directory, each app's data
/// from its crate under `crates`, the workspace's directory of crates.
pub(crate) fn tree(crates: &Path, target: &Path) -> Result<BTreeMap<PathBuf, Laid>, Error> {
    let mut tree = BTreeMap::new();
    for internal in INTERNAL_PROGRAMS.map(Path::new) {
        let name = named(internal);
        tree.insert(relative(internal), program(target, profile(&name), &name)?);
    }
    for app in APPS {
        let crate_dir = crates.join(app.program);
        let data = crate_dir.join("data");
        tree.insert(
            PathBuf::from("usr/bin").join(app.program),
            program(target, profile(app.program), app.program)?,
        );
        let languages = catalogues(&crate_dir.join("po"))?;
        let path = data.join(format!("{}.desktop.in", app.identifier));
        let template = read_text(&path)?;
        let merged =
            entry::merged(&template, &languages).map_err(|source| Error::Entry { path, source })?;
        tree.insert(
            PathBuf::from(format!("usr/share/applications/{}.desktop", app.identifier)),
            data_file(merged.into_bytes()),
        );
        for (language, catalogue) in &languages {
            tree.insert(
                PathBuf::from(format!(
                    "usr/share/locale/{language}/LC_MESSAGES/{}.mo",
                    app.program
                )),
                data_file(catalogue.mo()),
            );
        }
        let icons = data.join("icons/hicolor");
        for icon in files_under(&icons)? {
            let path = icons.join(&icon);
            tree.insert(
                PathBuf::from("usr/share/icons/hicolor").join(&icon),
                data_file(read(&path)?),
            );
        }
        let schema = format!("{}.gschema.xml", app.identifier);
        tree.insert(
            relative(Path::new(SCHEMAS)).join(&schema),
            data_file(read(&data.join(&schema))?),
        );
    }
    Ok(tree)
}

/// The tree written into `into`, the earlier one taken away first.
fn write(tree: &BTreeMap<PathBuf, Laid>, into: &Path, target: &Path) -> Result<(), Error> {
    destination(into, target)?;
    atomos_removal::taken_away(into).map_err(Error::Removed)?;
    directory(into)?;
    for (path, laid) in tree {
        let at = into.join(path);
        let mut made = into.to_owned();
        for name in path.parent().into_iter().flat_map(Path::components) {
            made.push(name);
            if !made.is_dir() {
                directory(&made)?;
            }
        }
        std::fs::write(&at, &laid.contents).map_err(writing(&at))?;
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(laid.mode))
            .map_err(writing(&at))?;
    }
    Ok(())
}

/// A directory made, with those above it, as the image is to have it:
/// `0755`, whatever the umask.
fn directory(path: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(path).map_err(writing(path))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(writing(path))
}

/// Whether `into` may be emptied and written: absent, empty, or within
/// `target`, whose contents cargo makes again.
fn destination(into: &Path, target: &Path) -> Result<(), Error> {
    let refused = |why| Error::Destination {
        path: into.to_owned(),
        why,
    };
    let mut entries = match std::fs::read_dir(into) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failed("listing", into)(error)),
        Ok(entries) => entries,
    };
    if entries.next().is_none() {
        return Ok(());
    }
    match (into.canonicalize(), target.canonicalize()) {
        (Ok(into), Ok(target)) if into.ancestors().skip(1).any(|above| above == target) => Ok(()),
        _ => Err(refused(
            "it holds files and is not within the target directory, and a build empties it first",
        )),
    }
}

/// A program of the release, read from the directory of the profile it is
/// built with in `target`, cargo's target directory.
fn program(target: &Path, profile: &'static str, name: &str) -> Result<Laid, Error> {
    let path = target.join(profile).join(name);
    match std::fs::read(&path) {
        Ok(contents) => Ok(Laid {
            mode: PROGRAM,
            contents,
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::Unbuilt {
            program: name.to_owned(),
            profile,
            path,
        }),
        Err(error) => Err(failed("reading", &path)(error)),
    }
}

/// Every language `po/LINGUAS` names, with its catalogue, in its order.
fn catalogues(po: &Path) -> Result<Vec<(String, atomos_gettext::Catalogue)>, Error> {
    languages(&read_text(&po.join(LINGUAS))?)
        .into_iter()
        .map(|language| {
            let path = po.join(format!("{language}.po"));
            let catalogue = atomos_gettext::read(&read(&path)?)
                .map_err(|source| Error::Catalogue { path, source })?;
            Ok((language, catalogue))
        })
        .collect()
}

/// The languages a `LINGUAS` file names: words separated by blanks, a `#`
/// beginning a comment to the line's end.
fn languages(linguas: &str) -> Vec<String> {
    linguas
        .lines()
        .flat_map(|line| {
            line.split('#')
                .next()
                .unwrap_or_default()
                .split_whitespace()
        })
        .map(str::to_owned)
        .collect()
}

/// Every file beneath `directory`, relative to it, in path order.
fn files_under(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut found = Vec::new();
    let mut waiting = vec![PathBuf::new()];
    while let Some(relative) = waiting.pop() {
        let at = directory.join(&relative);
        let entries = std::fs::read_dir(&at).map_err(failed("listing", &at))?;
        for entry in entries {
            let entry = entry.map_err(failed("listing", &at))?;
            let path = relative.join(entry.file_name());
            if entry.path().is_dir() {
                waiting.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// A data file: readable by all.
fn data_file(contents: Vec<u8>) -> Laid {
    Laid {
        mode: DATA,
        contents,
    }
}

/// An absolute path of the image as one relative to its root.
fn relative(path: &Path) -> PathBuf {
    path.strip_prefix("/").unwrap_or(path).to_owned()
}

/// A path's last name.
fn named(path: &Path) -> String {
    path.file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

/// A file read.
fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(failed("reading", path))
}

/// A file read as text.
fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(failed("reading", path))
}

/// What makes an I/O error one of writing `path`.
fn writing(path: &Path) -> impl FnOnce(std::io::Error) -> Error {
    failed("writing", path)
}

/// What makes an I/O error one of `doing` something with `path`.
fn failed(doing: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::File {
        doing,
        path,
        source,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use atomos_config::schema::desktop::{APPS, COMPOSITOR, INTERNAL_PROGRAMS, SCHEMAS};

    use super::{
        COMPOSITOR_PROFILE, DATA, Error, PROGRAM, RELEASE_PROFILE, entry, languages, profile, tree,
        write,
    };

    /// The workspace's directory of crates, each app's data in its own.
    fn crates() -> PathBuf {
        crate::plain(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates"))
    }

    /// A target directory with the programs as a release builds them,
    /// each in its profile's directory: each a few bytes of its own name.
    pub(crate) fn programs() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let unwinding = directory.path().join(COMPOSITOR_PROFILE);
        let release = directory.path().join(RELEASE_PROFILE);
        std::fs::create_dir(&unwinding).expect("made");
        std::fs::create_dir(&release).expect("made");
        for internal in INTERNAL_PROGRAMS {
            let name = Path::new(internal).file_name().expect("its name");
            let made = if internal == COMPOSITOR {
                &unwinding
            } else {
                &release
            };
            std::fs::write(made.join(name), name.as_encoded_bytes()).expect("written");
        }
        for app in APPS {
            std::fs::write(release.join(app.program), app.program).expect("written");
        }
        directory
    }

    /// A workspace of the test's own: each app's crate with a desktop
    /// entry, one icon, a schema, and `de`, which `LINGUAS` ships, and
    /// `fr`, which it does not.
    fn small_workspace() -> tempfile::TempDir {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        for app in APPS {
            let crate_dir = workspace.path().join("crates").join(app.program);
            let icons = crate_dir.join("data/icons/hicolor/scalable/apps");
            std::fs::create_dir_all(&icons).expect("made");
            std::fs::create_dir_all(crate_dir.join("po")).expect("made");
            std::fs::write(icons.join(format!("{}.svg", app.identifier)), "<svg/>")
                .expect("written");
            std::fs::write(
                crate_dir.join(format!("data/{}.desktop.in", app.identifier)),
                format!(
                    "[Desktop Entry]\nType=Application\nName={}\nExec={}\n",
                    app.program, app.program
                ),
            )
            .expect("written");
            std::fs::write(
                crate_dir.join(format!("data/{}.gschema.xml", app.identifier)),
                "<schemalist/>",
            )
            .expect("written");
            std::fs::write(crate_dir.join("po/LINGUAS"), "# shipped\nde # German\n")
                .expect("written");
            for language in ["de", "fr"] {
                std::fs::write(
                    crate_dir.join(format!("po/{language}.po")),
                    format!(
                        "msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n\n\
                         msgid \"{}\"\nmsgstr \"{language} {}\"\n",
                        app.program, app.program
                    ),
                )
                .expect("written");
            }
        }
        workspace
    }

    #[test]
    fn the_bundle_holds_the_programs_and_each_app_s_entry_catalogues_icons_and_schema() {
        let workspace = small_workspace();
        let programs = programs();
        let tree = tree(&workspace.path().join("crates"), programs.path()).expect("gathered");
        for path in INTERNAL_BY_NAME {
            let internal = &tree[&PathBuf::from(path)];
            let name = path.rsplit('/').next().unwrap_or_default();
            assert_eq!(
                (internal.mode, internal.contents.as_slice()),
                (PROGRAM, name.as_bytes())
            );
        }
        let schemas = PathBuf::from(SCHEMAS.trim_start_matches('/'));
        for app in APPS {
            let program = &tree[&PathBuf::from("usr/bin").join(app.program)];
            assert_eq!(
                (program.mode, program.contents.as_slice()),
                (PROGRAM, app.program.as_bytes())
            );
            let entry =
                &tree[&PathBuf::from(format!("usr/share/applications/{}.desktop", app.identifier))];
            assert_eq!(entry.mode, DATA);
            assert_eq!(
                String::from_utf8_lossy(&entry.contents),
                format!(
                    "[Desktop Entry]\nType=Application\nName[de]=de {0}\nName={0}\nExec={0}\n",
                    app.program
                )
            );
            // German, which LINGUAS ships, as atomos-gettext writes it;
            // French, which it does not, nowhere.
            let po = workspace
                .path()
                .join(format!("crates/{}/po/de.po", app.program));
            let mo = &tree[&PathBuf::from(format!(
                "usr/share/locale/de/LC_MESSAGES/{}.mo",
                app.program
            ))];
            assert_eq!(
                mo.contents,
                atomos_gettext::read(&std::fs::read(po).expect("read"))
                    .expect("a catalogue")
                    .mo()
            );
            assert!(!tree.contains_key(&PathBuf::from(format!(
                "usr/share/locale/fr/LC_MESSAGES/{}.mo",
                app.program
            ))));
            let icon = &tree[&PathBuf::from(format!(
                "usr/share/icons/hicolor/scalable/apps/{}.svg",
                app.identifier
            ))];
            assert_eq!(
                (icon.mode, icon.contents.as_slice()),
                (DATA, b"<svg/>".as_slice())
            );
            assert_eq!(
                tree[&schemas.join(format!("{}.gschema.xml", app.identifier))].contents,
                b"<schemalist/>"
            );
        }
        // Exactly these, by name: the internal programs and the five files
        // of each app -- a program dropped, added or swapped in the
        // configuration fails here, where a count would not.
        let expected: BTreeSet<PathBuf> = INTERNAL_BY_NAME
            .iter()
            .map(PathBuf::from)
            .chain(APPS_BY_NAME.iter().flat_map(|(program, identifier)| {
                [
                    format!("usr/bin/{program}"),
                    format!("usr/share/applications/{identifier}.desktop"),
                    format!("usr/share/locale/de/LC_MESSAGES/{program}.mo"),
                    format!("usr/share/icons/hicolor/scalable/apps/{identifier}.svg"),
                    format!("{}/{identifier}.gschema.xml", schemas.display()),
                ]
                .map(PathBuf::from)
            }))
            .collect();
        assert_eq!(tree.keys().cloned().collect::<BTreeSet<_>>(), expected);
    }

    /// The internal programs the desktop lays, by name -- the test's own
    /// oracle for `INTERNAL_PROGRAMS`, the one list the bundle, the
    /// packaging, the release's flags and the package check read: the
    /// compositor, the broker that wakes the machine, the alarm service, the
    /// Secret Service and the grant of realtime scheduling, and the helpers
    /// apps start, Files's thumbnailer and the Archive Manager's archive
    /// reader.
    const INTERNAL_BY_NAME: [&str; 7] = [
        "usr/lib/atomos/atomos-compositor",
        "usr/lib/atomos/atomos-wake",
        "usr/lib/atomos/atomos-clocks-alarms",
        "usr/lib/atomos/atomos-secret-service",
        "usr/lib/atomos/atomos-realtime",
        "usr/libexec/atomos/atomos-files-thumbnailer",
        "usr/libexec/atomos/atomos-archive-reader",
    ];

    /// The desktop's apps, by name: each one's program and identifier.
    const APPS_BY_NAME: [(&str, &str); 10] = [
        ("atomos-text-editor", "de.ts13.atomos.TextEditor"),
        ("atomos-calculator", "de.ts13.atomos.Calculator"),
        ("atomos-clocks", "de.ts13.atomos.Clocks"),
        ("atomos-sound-recorder", "de.ts13.atomos.SoundRecorder"),
        ("atomos-archive-manager", "de.ts13.atomos.ArchiveManager"),
        ("atomos-system-settings", "de.ts13.atomos.SystemSettings"),
        ("atomos-files", "de.ts13.atomos.Files"),
        ("atomos-console", "de.ts13.atomos.Console"),
        ("atomos-camera", "de.ts13.atomos.Camera"),
        ("atomos-system-monitor", "de.ts13.atomos.SystemMonitor"),
    ];

    #[test]
    fn the_desktop_s_programs_are_exactly_these_by_name() {
        // The configuration's lists, held to the names in their order: an
        // entry dropped, added or swapped fails, as the release's list and
        // the bundle follow them.
        assert_eq!(
            INTERNAL_PROGRAMS.map(|path| path.trim_start_matches('/')),
            INTERNAL_BY_NAME
        );
        assert_eq!(APPS.map(|app| (app.program, app.identifier)), APPS_BY_NAME);
    }

    /// The fewest languages an app of the workspace ships: each shipped 35
    /// to 46 when this was written (2026-12-21), so a floor under all of
    /// them that an emptied `LINGUAS` cannot pass.
    const FLOOR: usize = 30;

    #[test]
    fn the_workspace_s_own_apps_are_bundled_whole_each_catalogue_under_its_domain() {
        let crates = crates();
        let programs = programs();
        let tree = tree(&crates, programs.path()).expect("gathered");
        let mut catalogues = 0;
        for app in APPS {
            // The domain each app binds is its program's name: what the
            // catalogues are named by.
            let messages =
                std::fs::read_to_string(crates.join(format!("{}/src/messages.rs", app.program)))
                    .expect("the app's messages");
            assert!(
                messages.contains(&format!("pub const DOMAIN: &str = \"{}\";", app.program)),
                "{} binds another domain",
                app.program
            );
            let shipped = languages(
                &std::fs::read_to_string(crates.join(format!("{}/po/LINGUAS", app.program)))
                    .expect("LINGUAS"),
            );
            // Every language that ships: its catalogue, and the entry's
            // name in it. Each app ships at least FLOOR of them: how many
            // follows the translations (the rulebook, R9), and an emptied
            // LINGUAS -- which once shipped four apps in English alone -- is
            // caught here as well as in the commit stage.
            assert!(
                shipped.len() >= FLOOR,
                "{} ships {} languages, under {FLOOR}",
                app.program,
                shipped.len()
            );
            catalogues += shipped.len();
            for language in &shipped {
                assert!(
                    tree.contains_key(&PathBuf::from(format!(
                        "usr/share/locale/{language}/LC_MESSAGES/{}.mo",
                        app.program
                    ))),
                    "{} in {language}",
                    app.program
                );
            }
            let entry = String::from_utf8(
                tree[&PathBuf::from(format!("usr/share/applications/{}.desktop", app.identifier))]
                    .contents
                    .clone(),
            )
            .expect("UTF-8");
            for language in &shipped {
                assert!(entry.contains(&format!("\nName[{language}]=")), "{entry}");
            }
            assert!(
                entry.contains(&format!("\nExec={}", app.program)),
                "{entry}"
            );
            assert!(
                entry.contains(&format!("\nIcon={}\n", app.identifier)),
                "{entry}"
            );
            for icon in [
                format!("scalable/apps/{}.svg", app.identifier),
                format!("symbolic/apps/{}-symbolic.svg", app.identifier),
            ] {
                assert!(
                    tree.contains_key(&PathBuf::from("usr/share/icons/hicolor").join(&icon)),
                    "{icon}"
                );
            }
        }
        // A language ships once its catalogue is complete (the rulebook,
        // R9): every app's floor, over all of them.
        assert!(catalogues >= FLOOR * APPS.len(), "{catalogues} catalogues");
    }

    #[test]
    fn a_program_the_release_has_not_built_is_named_with_how_to_build_it() {
        let workspace = small_workspace();
        let programs = programs();
        let clocks = programs.path().join("release/atomos-clocks");
        std::fs::remove_file(&clocks).expect("removed");
        let refused = tree(&workspace.path().join("crates"), programs.path()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "atomos-clocks is not built at {}: build it with `cargo build --profile release \
                 -p atomos-clocks`",
                clocks.display()
            )
        );
        // The compositor is looked for where its unwinding profile builds
        // it, and never taken from release, which aborts.
        std::fs::write(&clocks, "atomos-clocks").expect("written");
        let compositor = programs.path().join("release-compositor/atomos-compositor");
        std::fs::rename(
            &compositor,
            programs.path().join("release/atomos-compositor"),
        )
        .expect("moved");
        assert_eq!(
            tree(&workspace.path().join("crates"), programs.path())
                .expect_err("refused")
                .to_string(),
            format!(
                "atomos-compositor is not built at {}: build it with `cargo build --profile \
                 release-compositor -p atomos-compositor`",
                compositor.display()
            )
        );
        // A program that is there and cannot be read is said as a file.
        std::fs::rename(
            programs.path().join("release/atomos-compositor"),
            &compositor,
        )
        .expect("moved back");
        std::fs::remove_file(&clocks).expect("removed");
        std::fs::create_dir(&clocks).expect("made");
        assert!(matches!(
            tree(&workspace.path().join("crates"), programs.path()),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
    }

    #[test]
    fn what_cannot_be_read_is_refused_naming_it() {
        let programs = programs();
        let workspace = small_workspace();
        let po = workspace.path().join("crates/atomos-text-editor/po/de.po");
        std::fs::write(&po, "nonsense\n").expect("written");
        let Err(Error::Catalogue { path, .. }) =
            tree(&workspace.path().join("crates"), programs.path())
        else {
            panic!("a catalogue that is no PO file is refused");
        };
        assert_eq!(path, po);
        // A template that is no desktop entry, named.
        let template = workspace
            .path()
            .join("crates/atomos-text-editor/data/de.ts13.atomos.TextEditor.desktop.in");
        let kept = std::fs::read(&template).expect("read");
        std::fs::write(&po, "").expect("written");
        std::fs::write(&template, "[Desktop Entry]\nno key here\n").expect("written");
        let Err(Error::Entry { path, .. }) =
            tree(&workspace.path().join("crates"), programs.path())
        else {
            panic!("a template that is no desktop entry is refused");
        };
        assert_eq!(path, template);
        std::fs::write(&template, kept).expect("written");
        std::fs::remove_file(&po).expect("removed");
        let Err(Error::File { doing, path, .. }) =
            tree(&workspace.path().join("crates"), programs.path())
        else {
            panic!("a catalogue LINGUAS names and that is missing is refused");
        };
        assert_eq!((doing, path), ("reading", po));
        let icons = workspace
            .path()
            .join("crates/atomos-text-editor/data/icons/hicolor");
        std::fs::remove_dir_all(&icons).expect("removed");
        std::fs::write(
            workspace.path().join("crates/atomos-text-editor/po/de.po"),
            "",
        )
        .expect("written");
        let Err(Error::File { doing, path, .. }) =
            tree(&workspace.path().join("crates"), programs.path())
        else {
            panic!("an app without icons is refused");
        };
        assert_eq!((doing, path), ("listing", icons));
    }

    #[test]
    fn languages_are_the_words_of_linguas_without_its_comments() {
        assert_eq!(
            languages("# SPDX\nde fr\n\n  pt_BR # Brazil\n#en\n"),
            ["de", "fr", "pt_BR"]
        );
    }

    #[test]
    fn the_tree_is_written_with_its_modes_into_a_destination_it_may_empty() {
        let workspace = small_workspace();
        let programs = programs();
        let tree = tree(&workspace.path().join("crates"), programs.path()).expect("gathered");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let into = target.path().join("release/desktop");
        write(&tree, &into, target.path()).expect("written");
        let mode = |path: &str| {
            std::fs::metadata(into.join(path))
                .expect("there")
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode(""), 0o755);
        assert_eq!(mode("usr/bin/atomos-calculator"), 0o755);
        assert_eq!(mode("usr/share/applications"), 0o755);
        assert_eq!(
            mode("usr/share/applications/de.ts13.atomos.Clocks.desktop"),
            0o644
        );
        // Again, over what is there, within the target directory: what the
        // earlier one held and this does not is gone.
        std::fs::write(into.join("stale"), "").expect("written");
        write(&tree, &into, target.path()).expect("written again");
        assert!(!into.join("stale").exists());

        // Empty, anywhere: taken.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        write(&tree, elsewhere.path(), target.path()).expect("written into an empty one");
        // Holding files, outside the target directory: refused, untouched.
        let refused = write(&tree, elsewhere.path(), target.path()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "the desktop is not built into {}: it holds files and is not within the target \
                 directory, and a build empties it first",
                elsewhere.path().display()
            )
        );
        // A file where the directory would be: it cannot be listed.
        let file = elsewhere.path().join("usr/bin/atomos-calculator");
        assert!(matches!(
            write(&tree, &file, target.path()),
            Err(Error::File {
                doing: "listing",
                ..
            })
        ));
    }

    #[test]
    fn what_cannot_be_written_or_taken_away_is_said() {
        let workspace = small_workspace();
        let programs = programs();
        let tree = tree(&workspace.path().join("crates"), programs.path()).expect("gathered");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        // A directory of the tree where a file of it is to go.
        let mut blocked = tree.clone();
        blocked.insert(
            PathBuf::from("usr/bin/atomos-calculator/inside"),
            super::data_file(Vec::new()),
        );
        let into = target.path().join("blocked");
        assert!(matches!(
            write(&blocked, &into, target.path()),
            Err(Error::File {
                doing: "writing",
                ..
            })
        ));
        // A file whose directory is the tree's own file.
        let mut beneath = std::collections::BTreeMap::new();
        beneath.insert(PathBuf::from("a"), super::data_file(Vec::new()));
        beneath.insert(PathBuf::from("a/b/c"), super::data_file(Vec::new()));
        assert!(matches!(
            write(&beneath, &target.path().join("beneath"), target.path()),
            Err(Error::File {
                doing: "writing",
                ..
            })
        ));
        // Within the target directory, where the earlier tree cannot be
        // moved aside: its directory is read-only.
        let locked = target.path().join("locked");
        std::fs::create_dir_all(locked.join("desktop/usr")).expect("made");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).expect("locked");
        let taken = write(&tree, &locked.join("desktop"), target.path());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))
            .expect("unlocked");
        assert!(matches!(taken, Err(Error::Removed(_))), "{taken:?}");
    }

    #[test]
    fn the_release_s_shell_step_names_the_same_programs_and_schema_directory() {
        // ci/release-flags.sh, which the effect stage and the release step
        // build the programs by, the package check finds each in the place
        // it names, and the schemas are compiled in: one list, the
        // configuration's, each program in the directory the tree lays it
        // in.
        let flags = std::fs::read_to_string(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/release-flags.sh"
        )))
        .expect("the release's flags");
        // Each line one quoted word of printf's after its format: the
        // program, its place, and the profile it is built with -- the
        // compositor's unwinding, which no other program's is.
        let listed: Vec<&str> = flags
            .split("release_desktop_programs() {")
            .nth(1)
            .and_then(|rest| rest.split('}').next())
            .expect("release_desktop_programs")
            .split('\'')
            .skip(3)
            .step_by(2)
            .collect();
        let named: Vec<String> = INTERNAL_PROGRAMS
            .iter()
            .map(|internal| {
                let (place, name) = internal.rsplit_once('/').expect("a path");
                format!("{name} {} {}", place.trim_start_matches('/'), profile(name))
            })
            .chain(
                APPS.iter()
                    .map(|app| format!("{} usr/bin {}", app.program, profile(app.program))),
            )
            .collect();
        assert_eq!(listed, named);
        assert_eq!(
            listed.first(),
            Some(&"atomos-compositor usr/lib/atomos release-compositor")
        );
        assert!(
            flags.contains(&format!("schemas=\"$into{SCHEMAS}\"")),
            "release_desktop compiles the schemas in {SCHEMAS}"
        );
    }

    #[test]
    #[ignore = "an oracle: needs msgfmt, and the mechanism stage runs it"]
    fn every_app_s_entry_is_msgfmt_s() {
        // GNU gettext's own merge of every app's entry and catalogues, held
        // to the one atomos writes, byte for byte.
        let crates = crates();
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        for app in APPS {
            let crate_dir = crates.join(app.program);
            let template = crate_dir.join(format!("data/{}.desktop.in", app.identifier));
            let written = scratch.path().join(format!("{}.desktop", app.identifier));
            let status = atomos_testkit::run::command("msgfmt")
                .arg("--desktop")
                .arg("--template")
                .arg(&template)
                .arg("-d")
                .arg(crate_dir.join("po"))
                .arg("-o")
                .arg(&written)
                .status()
                .expect("msgfmt started");
            assert!(status.success(), "msgfmt: {status}");
            let languages = super::catalogues(&crate_dir.join("po")).expect("read");
            assert_eq!(
                entry::merged(
                    &std::fs::read_to_string(&template).expect("read"),
                    &languages
                )
                .expect("merged"),
                std::fs::read_to_string(&written).expect("written"),
                "{}",
                app.identifier
            );
        }
    }
}
