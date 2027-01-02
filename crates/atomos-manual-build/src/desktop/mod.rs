// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop as a release lays it beside `atomos`: a tree rooted
//! as the image is, which the build lays into the image of every machine
//! with a desktop session, as it lays the atomos Manual (M12.1).
//!
//! What it holds, each from where the workspace keeps it:
//!
//! - **every program the Desktop root takes**
//!   ([`atomos_programs::desktop`]) -- its session's services, the kit's
//!   apps and what each needs -- where its role puts it: the release's own
//!   programs, as cargo built them into the target directory, each into its
//!   profile's directory (the compositor's unwinding one, every other
//!   `release`), never built here;
//! - and of each program the data its crate declares: its **desktop entry**, `usr/share/applications/<id>.desktop`,
//!   its `data/<id>.desktop.in` with every language `po/LINGUAS` ships
//!   merged in as `msgfmt --desktop` merges them ([`entry`]);
//! - its **message catalogues**, the MO file of every language
//!   `po/LINGUAS` ships at `usr/share/locale/<language>/LC_MESSAGES/<domain>.mo`,
//!   written by `atomos-gettext` (decision 0105) -- the domain is the
//!   program's name, as each app's `messages::DOMAIN` says;
//! - its **icons**, its `data/icons/hicolor` as it is, under
//!   `usr/share/icons/hicolor`;
//! - its **settings schema** at [`SCHEMAS`], which GLib reads from
//!   there by `GSETTINGS_SCHEMA_DIR`; the release's one build of its
//!   programs (`cargo xtask build programs`, atomos-ci's
//!   `release::programs`) compiles them beside, where it finds them in the
//!   tree, as the one program the bundle needs is GLib's compiler (§3);
//! - its **D-Bus activation file**, `data/<id>.service`, where the session
//!   bus reads it;
//!
//! and the **message catalogues of the libraries** with a domain of their
//! own ([`atomos_programs::CATALOGUE_LIBRARIES`]: the desktop's one writer
//! of quantities), each language its `po/LINGUAS` ships, as a program's.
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

use atomos_config::schema::desktop::SCHEMAS;
use atomos_output::{Output, Summary};
use atomos_programs::{Datum, Program};

atomos_error::error! {
    /// Why the bundle could not be made.
    #[derive(Debug)]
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
        /// A program of the bundle that the release has not built: built by
        /// the one entry point, with every program of the set, each with its
        /// profile (decision 0318).
        #[error(
            "{program} is not built at {}: `{}` builds it with the programs a release ships, \
             with its profile, {profile}",
            path.display(),
            atomos_programs::BUILT_BY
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
        /// A program whose package is no crate of the workspace's, where its
        /// data is read from.
        #[error(
            "{program}'s package {package} is no crate under {}: its data is read from its crate",
            crates.display()
        )]
        Uncrated {
            /// The program.
            program: &'static str,
            /// Its package.
            package: &'static str,
            /// The workspace's directory of crates.
            crates: PathBuf,
        },
        /// A library with a message domain of its own that is no crate of the
        /// workspace's, where its catalogues are read from.
        #[error(
            "the library {library} is no crate under {}: its catalogues are read from its crate",
            crates.display()
        )]
        Unlaid {
            /// The library.
            library: &'static str,
            /// The workspace's directory of crates.
            crates: PathBuf,
        },
    }
}

/// One file of the bundle: its mode and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Laid {
    /// Its mode, as the image is to have it.
    pub(crate) mode: u32,
    /// What it holds.
    pub(crate) contents: Vec<u8>,
}

/// The mode of everything but the programs, each of which has its own
/// ([`Program::mode`]).
const DATA: u32 = 0o644;

/// The file of `po/` that names the languages an app ships.
const LINGUAS: &str = "LINGUAS";

/// `cargo xtask build desktop`: the bundle of the workspace at `workspace`,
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
        "Gather the programs the Desktop root takes from {}, each from its profile's \
         directory, with the entries, catalogues, icons, schemas and activation files their \
         crates declare",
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
/// the programs the Desktop root takes from `target`, cargo's target
/// directory, and each one's data from its crate under `crates`, the
/// workspace's directory of crates.
pub(crate) fn tree(crates: &Path, target: &Path) -> Result<BTreeMap<PathBuf, Laid>, Error> {
    let mut tree = tree_of(&atomos_programs::desktop(), crates, target)?;
    tree.extend(libraries_catalogues(
        atomos_programs::CATALOGUE_LIBRARIES,
        crates,
    )?);
    Ok(tree)
}

/// The catalogues of `libraries`, each a crate under `crates` with a
/// message domain of its own: the MO file of every language its
/// `po/LINGUAS` ships, at its domain's place, as a program's are laid.
fn libraries_catalogues(
    libraries: &[&'static str],
    crates: &Path,
) -> Result<BTreeMap<PathBuf, Laid>, Error> {
    let directories = crates_by_package(crates)?;
    let mut tree = BTreeMap::new();
    for library in libraries {
        let crate_dir = directories.get(*library).ok_or_else(|| Error::Unlaid {
            library,
            crates: crates.to_owned(),
        })?;
        for (language, catalogue) in catalogues(&crate_dir.join("po"))? {
            tree.insert(
                relative(Path::new(&atomos_programs::catalogue_place(
                    library, &language,
                ))),
                data_file(catalogue.mo()),
            );
        }
    }
    Ok(tree)
}

/// Every crate's directory under `crates`, the workspace's directory of
/// crates, by its package's name -- its folder's -- flat or under its place
/// ([`crate::site::facts::crate_directories`]).
fn crates_by_package(crates: &Path) -> Result<BTreeMap<String, PathBuf>, Error> {
    let directories = crate::site::facts::crate_directories(crates, &|path, source| {
        failed("listing", path)(source)
    })?;
    Ok(directories
        .into_iter()
        .filter_map(|directory| {
            let package = directory.file_name()?.to_string_lossy().into_owned();
            Some((package, directory))
        })
        .collect())
}

/// [`tree`], of `programs`.
fn tree_of(
    programs: &[&'static Program],
    crates: &Path,
    target: &Path,
) -> Result<BTreeMap<PathBuf, Laid>, Error> {
    let mut tree = BTreeMap::new();
    let directories = crates_by_package(crates)?;
    for laid in programs {
        tree.insert(relative(Path::new(laid.path)), program(target, laid)?);
        if laid.data.is_empty() {
            continue;
        }
        let crate_dir = directories
            .get(laid.package)
            .ok_or_else(|| Error::Uncrated {
                program: laid.name,
                package: laid.package,
                crates: crates.to_owned(),
            })?;
        let data = crate_dir.join("data");
        let identifier = laid
            .identifier
            .map_or("", atomos_namespace::ReverseDomainName::word);
        let languages = if laid.carries(Datum::Catalogue) {
            catalogues(&crate_dir.join("po"))?
        } else {
            Vec::new()
        };
        if let Some(place) = laid.entry() {
            let path = data.join(format!("{identifier}.desktop.in"));
            let template = read_text(&path)?;
            let merged = entry::merged(&template, &languages)
                .map_err(|source| Error::Entry { path, source })?;
            tree.insert(relative(Path::new(&place)), data_file(merged.into_bytes()));
        }
        tree.extend(languages.iter().filter_map(|(language, catalogue)| {
            laid.catalogue(language)
                .map(|place| (relative(Path::new(&place)), data_file(catalogue.mo())))
        }));
        if laid.carries(Datum::Icons) {
            let icons = data.join("icons/hicolor");
            for icon in files_under(&icons)? {
                let path = icons.join(&icon);
                tree.insert(
                    relative(Path::new(atomos_programs::ICONS)).join(&icon),
                    data_file(read(&path)?),
                );
            }
        }
        if let Some(schema) = laid.schema() {
            tree.insert(
                relative(Path::new(SCHEMAS)).join(&schema),
                data_file(read(&data.join(&schema))?),
            );
        }
        if let Some(place) = laid.activation() {
            tree.insert(
                relative(Path::new(&place)),
                data_file(read(&data.join(format!("{identifier}.service")))?),
            );
        }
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
        #[expect(
            clippy::disallowed_methods,
            reason = "the image's tree: a laid file gets its mode as it is written"
        )]
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(laid.mode))
            .map_err(writing(&at))?;
    }
    Ok(())
}

/// A directory made, with those above it, as the image is to have it:
/// `0755`, whatever the umask.
#[expect(
    clippy::disallowed_methods,
    reason = "the image's tree: a laid directory gets mode 0755 as it is made"
)]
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
/// built with in `target`, cargo's target directory, with the mode the
/// image is to have it with ([`Program::mode`]).
fn program(target: &Path, laid: &Program) -> Result<Laid, Error> {
    let path = target.join(laid.profile).join(laid.name);
    match std::fs::read(&path) {
        Ok(contents) => Ok(Laid {
            mode: laid.mode(),
            contents,
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::Unbuilt {
            program: laid.name.to_owned(),
            profile: laid.profile,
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

/// The languages a `LINGUAS` file names, as the one reader of the list
/// reads them ([`atomos_gettext::languages::listed`]).
fn languages(linguas: &str) -> Vec<String> {
    atomos_gettext::languages::listed(linguas)
        .into_iter()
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
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use atomos_config::schema::desktop::SCHEMAS;
    use atomos_programs::{Datum, Program, Reach, Role, desktop};
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{DATA, Error, entry, languages, tree, tree_of, write};

    /// The apps the Desktop root takes.
    fn apps() -> Vec<&'static Program> {
        desktop()
            .into_iter()
            .filter(|program| program.role == Role::App)
            .collect()
    }

    /// An app's identifier.
    fn identifier(app: &Program) -> &'static str {
        app.identifier.expect("an app's identifier").word()
    }

    /// The workspace's directory of crates, each app's data in its own.
    fn crates() -> PathBuf {
        crate::plain(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates"))
    }

    /// A target directory with the programs as a release builds them,
    /// each in its profile's directory: each a few bytes of its own name.
    pub(crate) fn programs() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        for program in desktop() {
            let profile = directory.path().join(program.profile);
            std::fs::create_dir_all(&profile).expect("made");
            std::fs::write(profile.join(program.name), program.name).expect("written");
        }
        directory
    }

    /// The directory of `package`'s crate in a workspace of the test's
    /// own, its manifest written: an app's under its component, as the
    /// repository's move lays it (roadmap M3.82), every other crate's
    /// directly under `crates/` -- so that the bundle is gathered from both.
    fn crate_directory(workspace: &Path, package: &str) -> PathBuf {
        let crates = workspace.join("crates");
        let directory = if apps().iter().any(|app| app.package == package) {
            crates
                .join("desktop/apps")
                .join(package.trim_start_matches("atomos-"))
                .join(package)
        } else {
            crates.join(package)
        };
        std::fs::create_dir_all(&directory).expect("made");
        std::fs::write(directory.join("Cargo.toml"), "").expect("written");
        directory
    }

    /// A workspace of the test's own: each app's crate with a desktop
    /// entry, one icon, a schema, and `de`, which `LINGUAS` ships, and
    /// `fr`, which it does not.
    fn small_workspace() -> tempfile::TempDir {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        for app in apps() {
            let crate_dir = crate_directory(workspace.path(), app.package);
            let icons = crate_dir.join("data/icons/hicolor/scalable/apps");
            std::fs::create_dir_all(&icons).expect("made");
            std::fs::create_dir_all(crate_dir.join("po")).expect("made");
            std::fs::write(icons.join(format!("{}.svg", identifier(app))), "<svg/>")
                .expect("written");
            std::fs::write(
                crate_dir.join(format!("data/{}.desktop.in", identifier(app))),
                format!(
                    "[Desktop Entry]\nType=Application\nName={}\nExec={}\n",
                    app.name, app.name
                ),
            )
            .expect("written");
            std::fs::write(
                crate_dir.join(format!("data/{}.gschema.xml", identifier(app))),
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
                        app.name, app.name
                    ),
                )
                .expect("written");
            }
        }
        // Each other program's schema -- the shell's -- as an app's.
        for laid in desktop()
            .into_iter()
            .filter(|laid| laid.role != Role::App && laid.carries(Datum::Schema))
        {
            let data = crate_directory(workspace.path(), laid.package).join("data");
            std::fs::create_dir_all(&data).expect("made");
            std::fs::write(
                data.join(format!(
                    "{}.gschema.xml",
                    laid.identifier.expect("an identifier")
                )),
                "<schemalist/>",
            )
            .expect("written");
        }
        // Each other program with messages of its own -- the shell -- its
        // catalogues as an app's.
        for laid in desktop()
            .into_iter()
            .filter(|laid| laid.role != Role::App && laid.carries(Datum::Catalogue))
        {
            let po = crate_directory(workspace.path(), laid.package).join("po");
            std::fs::create_dir_all(&po).expect("made");
            std::fs::write(po.join("LINGUAS"), "de\n").expect("written");
            std::fs::write(
                po.join("de.po"),
                format!(
                    "msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n\n\
                     msgid \"{0}\"\nmsgstr \"de {0}\"\n",
                    laid.name
                ),
            )
            .expect("written");
        }
        // Each library with a domain of its own, its catalogue as an
        // app's.
        for library in atomos_programs::CATALOGUE_LIBRARIES {
            let po = crate_directory(workspace.path(), library).join("po");
            std::fs::create_dir_all(&po).expect("made");
            std::fs::write(po.join("LINGUAS"), "de\n").expect("written");
            std::fs::write(
                po.join("de.po"),
                format!(
                    "msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n\n\
                     msgid \"{library}\"\nmsgstr \"de {library}\"\n"
                ),
            )
            .expect("written");
        }
        for laid in desktop()
            .into_iter()
            .filter(|laid| laid.carries(Datum::Activation))
        {
            let data = crate_directory(workspace.path(), laid.package).join("data");
            std::fs::create_dir_all(&data).expect("made");
            std::fs::write(
                data.join(format!(
                    "{}.service",
                    laid.identifier.expect("an identifier")
                )),
                "[D-BUS Service]\n",
            )
            .expect("written");
        }
        workspace
    }

    #[test]
    fn the_bundle_holds_the_programs_and_each_app_s_entry_catalogues_icons_and_schema() {
        let workspace = small_workspace();
        let programs = programs();
        let tree = tree(&workspace.path().join("crates"), programs.path()).expect("gathered");
        // Every internal program where its role puts it: the services under
        // usr/lib/atomos, the helpers under usr/libexec/atomos.
        for laid in desktop().into_iter().filter(|laid| laid.role != Role::App) {
            let internal = &tree[&PathBuf::from(&laid.path[1..])];
            assert_eq!(
                (internal.mode, internal.contents.as_slice()),
                (laid.mode(), laid.name.as_bytes())
            );
        }
        // Each activation file a program declares, as its crate holds it.
        let activated: Vec<&Program> = desktop()
            .into_iter()
            .filter(|laid| laid.carries(Datum::Activation))
            .collect();
        for laid in &activated {
            let place = laid.activation().expect("an activation file");
            assert_eq!(
                tree[&PathBuf::from(&place[1..])].contents,
                b"[D-BUS Service]\n"
            );
        }
        let schemas = PathBuf::from(SCHEMAS.trim_start_matches('/'));
        for app in apps() {
            let program = &tree[&PathBuf::from("usr/bin").join(app.name)];
            assert_eq!(
                (program.mode, program.contents.as_slice()),
                (app.mode(), app.name.as_bytes())
            );
            let entry = &tree[&PathBuf::from(format!(
                "usr/share/applications/{}.desktop",
                identifier(app)
            ))];
            assert_eq!(entry.mode, DATA);
            assert_eq!(
                String::from_utf8_lossy(&entry.contents),
                format!(
                    "[Desktop Entry]\nType=Application\nName[de]=de {0}\nName={0}\nExec={0}\n",
                    app.name
                )
            );
            // German, which LINGUAS ships, as atomos-gettext writes it;
            // French, which it does not, nowhere.
            let po = crate_directory(workspace.path(), app.package).join("po/de.po");
            let mo =
                &tree[&PathBuf::from(format!("usr/share/locale/de/LC_MESSAGES/{}.mo", app.name))];
            assert_eq!(
                mo.contents,
                atomos_gettext::read(&std::fs::read(po).expect("read"))
                    .expect("a catalogue")
                    .mo()
            );
            assert!(!tree.contains_key(&PathBuf::from(format!(
                "usr/share/locale/fr/LC_MESSAGES/{}.mo",
                app.name
            ))));
            let icon = &tree[&PathBuf::from(format!(
                "usr/share/icons/hicolor/scalable/apps/{}.svg",
                identifier(app)
            ))];
            assert_eq!(
                (icon.mode, icon.contents.as_slice()),
                (DATA, b"<svg/>".as_slice())
            );
            assert_eq!(
                tree[&schemas.join(format!("{}.gschema.xml", identifier(app)))].contents,
                b"<schemalist/>"
            );
        }
        // Each other program's German catalogue, under its own domain.
        let catalogued: Vec<&Program> = desktop()
            .into_iter()
            .filter(|laid| laid.role != Role::App && laid.carries(Datum::Catalogue))
            .collect();
        for laid in &catalogued {
            let place = laid.catalogue("de").expect("a catalogue's place");
            assert_eq!(tree[&PathBuf::from(&place[1..])].mode, DATA);
        }
        // And its schema.
        let schemaed: Vec<&Program> = desktop()
            .into_iter()
            .filter(|laid| laid.role != Role::App && laid.carries(Datum::Schema))
            .collect();
        for laid in &schemaed {
            let schema = format!("{}.gschema.xml", laid.identifier.expect("an identifier"));
            assert_eq!(tree[&schemas.join(schema)].contents, b"<schemalist/>");
        }
        // Every program, four files more of each app, each other program's
        // catalogue and schema, each activation file, and each library's
        // catalogue: nothing else.
        assert_eq!(
            tree.len(),
            desktop().len()
                + apps().len() * 4
                + catalogued.len()
                + schemaed.len()
                + activated.len()
                + atomos_programs::CATALOGUE_LIBRARIES.len()
        );
    }

    #[test]
    fn each_library_s_catalogues_are_laid_under_its_own_domain() {
        let workspace = small_workspace();
        let programs = programs();
        let tree = tree(&workspace.path().join("crates"), programs.path()).expect("gathered");
        for library in atomos_programs::CATALOGUE_LIBRARIES {
            let po = crate_directory(workspace.path(), library).join("po/de.po");
            let place = atomos_programs::catalogue_place(library, "de");
            assert_eq!(
                tree[&PathBuf::from(&place[1..])].contents,
                atomos_gettext::read(&std::fs::read(po).expect("read"))
                    .expect("a catalogue")
                    .mo()
            );
        }
        let refused =
            super::libraries_catalogues(&["atomos-nowhere"], &workspace.path().join("crates"))
                .expect_err("refused");
        assert!(
            matches!(
                refused,
                Error::Unlaid {
                    library: "atomos-nowhere",
                    ..
                }
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn the_workspace_s_own_apps_are_bundled_whole_each_catalogue_under_its_domain() {
        let crates = crates();
        let programs = programs();
        let tree = tree(&crates, programs.path()).expect("gathered");
        let directories = super::crates_by_package(&crates).expect("the crates found");
        for app in apps() {
            let crate_dir = &directories[app.package];
            // The domain each app binds is its program's name: what the
            // catalogues are named by.
            let messages = std::fs::read_to_string(crate_dir.join("src/messages.rs"))
                .expect("the app's messages");
            assert!(
                messages.contains(&format!("pub const DOMAIN: &str = \"{}\";", app.name)),
                "{} binds another domain",
                app.name
            );
            let shipped =
                languages(&std::fs::read_to_string(crate_dir.join("po/LINGUAS")).expect("LINGUAS"));
            // Every language that ships: its catalogue, and the entry's
            // name in it. Each app ships the desktop's languages, every
            // one (the rulebook, R9.5), so an emptied LINGUAS -- which once
            // shipped four apps in English alone -- is caught here as well
            // as in the commit stage.
            assert_eq!(
                shipped,
                atomos_gettext::languages::catalogued().collect::<Vec<_>>(),
                "{}",
                app.name
            );
            for language in &shipped {
                assert!(
                    tree.contains_key(&PathBuf::from(format!(
                        "usr/share/locale/{language}/LC_MESSAGES/{}.mo",
                        app.name
                    ))),
                    "{} in {language}",
                    app.name
                );
            }
            let entry = String::from_utf8(
                tree[&PathBuf::from(format!(
                    "usr/share/applications/{}.desktop",
                    identifier(app)
                ))]
                    .contents
                    .clone(),
            )
            .expect("UTF-8");
            for language in &shipped {
                assert!(entry.contains(&format!("\nName[{language}]=")), "{entry}");
            }
            assert!(entry.contains(&format!("\nExec={}", app.name)), "{entry}");
            assert!(
                entry.contains(&format!("\nIcon={}\n", identifier(app))),
                "{entry}"
            );
            for icon in [
                format!("scalable/apps/{}.svg", identifier(app)),
                format!("symbolic/apps/{}-symbolic.svg", identifier(app)),
            ] {
                assert!(
                    tree.contains_key(&PathBuf::from("usr/share/icons/hicolor").join(&icon)),
                    "{icon}"
                );
            }
        }
    }

    #[test]
    fn the_image_carries_the_writer_of_quantities_in_german() {
        // Requirement: a session in German writes its quantities' words in
        // German -- the units, the percent, an item's plural -- since the
        // image with the atomos Desktop carries the catalogue of the
        // desktop's one writer of quantities (CONTRIBUTING §5d rule 55).
        // Technique: the bundle gathered from the workspace itself, as the
        // release lays it into the image. Oracle: the crate's German PO
        // file, an item's two forms read in the catalogue the image holds.
        let library = "atomos-quantity-notation";
        assert!(atomos_programs::CATALOGUE_LIBRARIES.contains(&library));
        let crates = crates();
        let programs = programs();
        let tree = tree(&crates, programs.path()).expect("gathered");
        let place = atomos_programs::catalogue_place(library, "de");
        let carried = &tree[&PathBuf::from(&place[1..])].contents;
        let directories = super::crates_by_package(&crates).expect("the crates found");
        let german = atomos_gettext::read(
            &std::fs::read(directories[library].join("po/de.po")).expect("its German"),
        )
        .expect("a catalogue");
        let item = german
            .entries
            .iter()
            .find(|entry| entry.identifier == "%s item")
            .expect("an item's words");
        assert_eq!(item.translations, ["%s Objekt", "%s Objekte"]);
        assert!(
            carried
                .windows(b"%s Objekt\0%s Objekte".len())
                .any(|said| said == b"%s Objekt\0%s Objekte"),
            "{place} holds no German item"
        );
        assert_eq!(*carried, german.mo(), "{place}");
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
                "atomos-clocks is not built at {}: `{}` builds it with the programs a release \
                 ships, with its profile, release",
                clocks.display(),
                atomos_programs::BUILT_BY
            )
        );
        // The compositor is looked for where its unwinding profile builds
        // it, and never taken from release, which aborts.
        std::fs::write(&clocks, "atomos-clocks").expect("written");
        let compositor = programs.path().join("release-compositor/atomos-compositor");
        moved(
            Name::path(&compositor),
            Name::path(&programs.path().join("release/atomos-compositor")),
            Existing::Replaced,
        )
        .expect("moved");
        assert_eq!(
            tree(&workspace.path().join("crates"), programs.path())
                .expect_err("refused")
                .to_string(),
            format!(
                "atomos-compositor is not built at {}: `{}` builds it with the programs a \
                 release ships, with its profile, release-compositor",
                compositor.display(),
                atomos_programs::BUILT_BY
            )
        );
        // A program that is there and cannot be read is said as a file.
        moved(
            Name::path(&programs.path().join("release/atomos-compositor")),
            Name::path(&compositor),
            Existing::Replaced,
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
        let editor = crate_directory(workspace.path(), "atomos-text-editor");
        let po = editor.join("po/de.po");
        std::fs::write(&po, "nonsense\n").expect("written");
        let Err(Error::Catalogue { path, .. }) =
            tree(&workspace.path().join("crates"), programs.path())
        else {
            panic!("a catalogue that is no PO file is refused");
        };
        assert_eq!(path, po);
        // A template that is no desktop entry, named.
        let template = editor.join("data/de.ts13.atomos.TextEditor.desktop.in");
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
        let icons = editor.join("data/icons/hicolor");
        std::fs::remove_dir_all(&icons).expect("removed");
        std::fs::write(editor.join("po/de.po"), "").expect("written");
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
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test locks the directory it just made"
        )]
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).expect("locked");
        let taken = write(&tree, &locked.join("desktop"), target.path());
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test unlocks its own directory for cleanup"
        )]
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))
            .expect("unlocked");
        assert!(matches!(taken, Err(Error::Removed(_))), "{taken:?}");
    }

    #[test]
    #[ignore = "an oracle: needs msgfmt, and the mechanism stage runs it"]
    fn every_app_s_entry_is_msgfmt_s() {
        // GNU gettext's own merge of every app's entry and catalogues, held
        // to the one atomos writes, byte for byte.
        let directories = super::crates_by_package(&crates()).expect("the crates found");
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        for app in apps() {
            let crate_dir = &directories[app.package];
            let template = crate_dir.join(format!("data/{}.desktop.in", identifier(app)));
            let written = scratch.path().join(format!("{}.desktop", identifier(app)));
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
                identifier(app)
            );
        }
    }

    /// A service of the session of the test's own: a catalogue, a schema
    /// and an activation file, no entry and no icons.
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
        recommends: &[],
        command: None,
        packages: &[],
        opens: &[],
        reach: Reach::Carried,
        preview: None,
        plane: false,
        profile: "release",
        undumpable: false,
        opens_beneath: false,
        session: None,
        acts: &[],
        changes: &[],
    };

    #[test]
    fn an_internal_program_is_gathered_with_its_catalogue_schema_and_activation_file() {
        // Requirement: an internal program and an app are gathered in one
        // shape, each kind of data its crate declares (archreview-r3's
        // addendum, for the session's services). Technique: an example of
        // a service with every kind but an entry and icons. Oracle: the
        // D-Bus Specification's place of an activation file, GNU gettext's
        // of a catalogue, and the desktop's schema directory.
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let crate_dir = workspace.path().join("crates/atomos-example");
        std::fs::create_dir_all(crate_dir.join("data")).expect("made");
        std::fs::write(crate_dir.join("Cargo.toml"), "").expect("written");
        std::fs::create_dir_all(crate_dir.join("po")).expect("made");
        std::fs::write(crate_dir.join("po/LINGUAS"), "de\n").expect("written");
        std::fs::write(
            crate_dir.join("po/de.po"),
            "msgid \"\"\nmsgstr \"Content-Type: text/plain; charset=UTF-8\\n\"\n\n\
             msgid \"a\"\nmsgstr \"b\"\n",
        )
        .expect("written");
        std::fs::write(
            crate_dir.join("data/de.ts13.atomos.Example.gschema.xml"),
            "<schemalist/>",
        )
        .expect("written");
        std::fs::write(
            crate_dir.join("data/de.ts13.atomos.Example.service"),
            "[D-BUS Service]\n",
        )
        .expect("written");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(target.path().join("release")).expect("made");
        std::fs::write(target.path().join("release/atomos-example"), "example").expect("written");
        let tree = tree_of(&[&SERVICE], &workspace.path().join("crates"), target.path())
            .expect("gathered");
        let schemas = SCHEMAS.trim_start_matches('/');
        assert_eq!(
            tree.iter()
                .map(|(path, laid)| (path.to_string_lossy().into_owned(), laid.mode))
                .collect::<Vec<_>>(),
            [
                ("usr/lib/atomos/atomos-example".to_owned(), SERVICE.mode()),
                (
                    "usr/share/dbus-1/services/de.ts13.atomos.Example.service".to_owned(),
                    DATA
                ),
                (
                    "usr/share/locale/de/LC_MESSAGES/atomos-example.mo".to_owned(),
                    DATA
                ),
                (
                    format!("{schemas}/de.ts13.atomos.Example.gschema.xml"),
                    DATA
                ),
            ]
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
        );
        assert_eq!(
            tree[&PathBuf::from("usr/share/dbus-1/services/de.ts13.atomos.Example.service")]
                .contents,
            b"[D-BUS Service]\n"
        );
        // Its data is read from its crate, a directory with its manifest:
        // without one, the package is no crate, and said so.
        std::fs::remove_file(crate_dir.join("Cargo.toml")).expect("removed");
        let refused = tree_of(&[&SERVICE], &workspace.path().join("crates"), target.path())
            .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "atomos-example's package atomos-example is no crate under {}: its data is read \
                 from its crate",
                workspace.path().join("crates").display()
            )
        );
    }

    /// A service of the test's own that carries its activation file alone:
    /// no catalogue, no schema, no entry and no icons.
    const ACTIVATED: Program = Program {
        data: &[Datum::Activation],
        ..SERVICE
    };

    #[test]
    fn a_program_is_gathered_with_no_more_data_than_it_declares() {
        // Requirement: a program carries the data its crate declares, and
        // nothing it does not -- its crate's directory found wherever it
        // lies, and the crates' directory listed or the gathering refused.
        // Technique: partition (one kind of data alone, in a crate under its
        // place; a directory of crates that is not there). Oracle: the D-Bus
        // Specification's place of an activation file.
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let crate_dir = workspace
            .path()
            .join("crates/desktop/session/example/atomos-example");
        std::fs::create_dir_all(crate_dir.join("data")).expect("made");
        std::fs::write(crate_dir.join("Cargo.toml"), "").expect("written");
        std::fs::write(
            crate_dir.join("data/de.ts13.atomos.Example.service"),
            "[D-BUS Service]\n",
        )
        .expect("written");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(target.path().join("release")).expect("made");
        std::fs::write(target.path().join("release/atomos-example"), "example").expect("written");
        let tree = tree_of(
            &[&ACTIVATED],
            &workspace.path().join("crates"),
            target.path(),
        )
        .expect("gathered");
        assert_eq!(
            tree.keys()
                .map(|path| path.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            [
                "usr/lib/atomos/atomos-example",
                "usr/share/dbus-1/services/de.ts13.atomos.Example.service",
            ]
        );
        let nowhere = workspace.path().join("nowhere");
        let refused = tree_of(&[&ACTIVATED], &nowhere, target.path()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!("listing {}", nowhere.display())
        );
    }
}
