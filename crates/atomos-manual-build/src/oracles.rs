// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask oracle`: Debian's programs the oracle tests ask (§7),
//! pinned as a project's packages are, and laid out for the tests to lay
//! over the machine's own ([decision 0077]).
//!
//! An oracle asks Debian's own program about what atomos writes for it --
//! Unbound about its configuration, Kea about its own -- so the program it
//! asks is the one an image installs, at the version the image installs it,
//! whatever the machine the tests run on has installed. Nothing of it is
//! installed on that machine: a resolver or a DHCP server the package
//! manager installs is started at once, and is the machine's business, not
//! the tests'.
//!
//! - **Pinned** (`cargo xtask oracle update`): the packages [`PACKAGES`] names,
//!   resolved as the build facility resolves an environment's -- a root of
//!   Debian's essential and required packages with the named ones installed
//!   into it ([`atomos_engine::resolve::environment`]), from the indexes the
//!   archive's signature holds -- and written as a lock list, [`LOCK`]: the
//!   archive's state, and each package by its version, SHA-256, size and
//!   address, in the format of every project's ([`atomos_engine::lock`]).
//! - **Laid out** (`cargo xtask build oracles`): each package of the lock list
//!   fetched from the archive, or from snapshot.debian.org at the state the
//!   list names once the archive has moved on, held to its size and SHA-256,
//!   and unpacked into a directory named by the digest of the list and of
//!   the tables its accounts are made by -- a changed list is a new
//!   directory, an unchanged one is laid out once -- whose path is said on
//!   standard output. Nothing runs a maintainer script: what the tests ask
//!   needs none, but for the one alternative a claim runs by its name,
//!   `awk`, made as mawk's own script makes it ([`ALTERNATIVES`]), and the
//!   accounts and groups the packages make, which a ruleset or a
//!   configuration names, made from the product's own table of them
//!   ([`accounts`]).
//!
//! Beside the packages, the environment holds the image's own files a
//! program there reads as the image does ([`images_own`]): the desktop's
//! faces of the fonts library, each a file of its project's release
//! archive, the archive pinned in the lock list beside the packages as an
//! image's lock list pins its downloads, fetched into a file and read from
//! there as a build reads it ([`atomos_engine::download::entry_of`]) -- a
//! list that pins none lays none -- and its order of the faces -- so that
//! the Pango positions
//! of `atomos-desktop-testkit` (roadmap M22.462) lay the desktop's strings
//! out in the image's own faces, as fontconfig there finds them. They are
//! part of what names the directory.
//!
//! The tests lay that directory's `usr` and `etc` over the machine's in a
//! user namespace of their own, and its accounts after the machine's, and
//! run the programs there (`atomos_testkit::oracle`).
//!
//! [decision 0077]: ../../../docs/decisions/0077-oracles-from-pinned-debian-packages.md

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_engine::lock::{Lock, Pinned};
use atomos_engine::mirror::{Mirrors, race};
use atomos_engine::snapshot::{Patience, Snapshot};
use atomos_engine::store::Cache;
use atomos_engine::upstream::{self, Asked, Unfetched};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_oci::digest::{Digest, verified};
use atomos_syscall_process::replacement::{Existing, Name, moved};

/// The packages the oracles ask, a name a line, beneath the workspace.
pub(crate) const PACKAGES: &str = "ci/oracles/packages";

/// The lock list they are pinned by, beneath the workspace.
pub(crate) const LOCK: &str = "ci/oracles/packages.lock";

/// What the lock list names the environment, where a project's names an
/// image.
pub(crate) const IMAGE: &str = "oracles";

/// Where, beneath the target directory, the environment is laid out.
pub(crate) const LAID: &str = "oracles";

/// Where, beneath the target directory, an archive of the image's own is
/// fetched into a file while a file of it is read, and removed again: a
/// directory of this tool's own ([`Owned::place`]), apart from [`LAID`],
/// whose other entries a new environment removes.
pub(crate) const FETCHED: &str = "oracles-fetched";

/// The alternatives the environment is given, as the maintainer script of
/// the package that provides each makes it with `update-alternatives`: the
/// name a program is run by, the link in `/etc/alternatives` it points to,
/// and the program that link names. Only those a test runs by the name:
/// a claim's `awk` is the image's mawk, as mawk's postinst makes it.
pub(crate) const ALTERNATIVES: &[(&str, &str, &str)] =
    &[("/usr/bin/awk", "/etc/alternatives/awk", "/usr/bin/mawk")];

/// Where, in the environment, the accounts and the groups its packages make
/// are written ([`accounts`]): beside its `usr` and `etc` rather than in
/// them, for an overlay lays a file over the machine's whole -- an
/// `/etc/passwd` of the environment's would take the person who runs the
/// tests out of it -- and the tests add them to the machine's instead
/// (`atomos_testkit::oracle::ACCOUNTS`).
pub(crate) const ACCOUNTS: &str = "/accounts";

/// The group of a package's account that has none of its own:
/// base-passwd's `nogroup`, as `adduser --system` gives it.
const NOGROUP: u32 = 65_534;

/// The most an archive's release file, index or list of imports may be.
const LISTED_AT_MOST: u64 = 64 << 20;

/// How a file is fetched, by its address and the most bytes it may be: the
/// network for the program, a fixture for a test.
pub(crate) type Download<'a> = &'a (dyn Fn(&str, u64) -> Result<Vec<u8>, Unfetched> + Sync);

/// How Debian's archives are reached: fetched as [`Download`] fetches, from
/// the places the build machine's mirrors name ([`Mirrors::places`]).
pub(crate) type Reach<'a> = (Download<'a>, &'a Mirrors);

/// The mirrors this machine names of Debian's archives, as a build reads
/// them ([`atomos_engine::mirror::race::VARIABLE`]) -- raced for none: the
/// oracles are pinned and laid out as seldom as the manual is built.
///
/// # Errors
///
/// [`Error::Mirrors`]: the variable does not read.
pub(crate) fn mirrors() -> Result<Mirrors, Error> {
    let named = std::env::var_os(race::VARIABLE).map(|text| text.to_string_lossy().into_owned());
    Ok(race::Setting::of(named.as_deref(), None)?.mirrors())
}

atomos_error::error! {
    /// Why the oracles' packages could not be pinned or laid out.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// A file could not be read or written.
        #[error("{doing} {path}", path = path.display())]
        File {
            /// What was being done.
            doing: &'static str,
            /// The path.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A line of the list of packages that names none.
        #[error("{PACKAGES}, line {line}: {written:?} is not the name of a Debian package")]
        Name {
            /// Which, counting from one.
            line: usize,
            /// What it says.
            written: String,
        },
        /// atomos's modules, which describe the archive, do not register.
        #[error("atomos's modules do not register")]
        Registry(#[source] atomos_modulekit::registry::Error),
        /// The archive gave no answer its signature holds.
        #[error("Debian's archive could not be asked: {0}")]
        Unasked(String),
        /// Its indexes could not be had or read.
        #[error("the archive's indexes could not be read")]
        Indexes(#[source] atomos_engine::index::Error),
        /// The packages do not resolve from them.
        #[error("the packages {PACKAGES} names do not resolve")]
        Unresolved(#[source] atomos_engine::resolve::Error),
        /// The build machine's word on its mirrors does not read.
        #[error(transparent)]
        Mirrors(#[from] race::Error),
        /// The lock list does not read.
        #[error("{0} does not read", .0.display())]
        Lock(PathBuf, #[source] atomos_engine::lock::Error),
        /// A package could not be had as the lock list pins it.
        #[error("{name} {version}, at {path}: {why}")]
        Package {
            /// Its name.
            name: String,
            /// Its version.
            version: String,
            /// Where the lock list says it is, below the root of Debian's
            /// archives.
            path: String,
            /// Why.
            why: String,
        },
        /// The packages could not be unpacked.
        #[error("the packages do not unpack")]
        Unpacked(#[source] atomos_engine::bootstrap::Error),
        /// An earlier list's tree could not be taken away.
        #[error("an earlier list's tree could not be taken away")]
        Removed(#[source] atomos_removal::Error),
        /// An alternative could not be made.
        #[error("an alternative could not be made")]
        Alternative(#[source] atomos_modulekit::rootfs::Error),
        /// The accounts the packages make could not be written.
        #[error("the accounts the packages make could not be written")]
        Accounts(#[source] atomos_modulekit::rootfs::Error),
        /// A file of the image's own could not be had as its download pins it,
        /// or laid.
        #[error("{path}, the image's own, at {url}: {why}")]
        Own {
            /// Where the image has it.
            path: String,
            /// Where it is fetched from.
            url: String,
            /// Why.
            why: String,
        },
    }
}

/// A file of the image's own the environment holds beside the packages'.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Own {
    /// A file of a download that is an archive, laid where the image has
    /// it: its path, what pins the archive, and the file in it.
    Fetched(
        String,
        atomos_modulekit::download::Wanted,
        atomos_modulekit::download::Entry,
    ),
    /// A download that is the file itself, one object of a Git repository
    /// (the emoji's face): its path, and what pins the object.
    Object(String, atomos_modulekit::download::Wanted),
    /// A file atomos writes: its path and its contents.
    Written(String, Vec<u8>),
}

impl Own {
    /// What names it in the directory's name: its path, and its pins or its
    /// contents' SHA-256.
    fn named(&self) -> String {
        match self {
            Self::Fetched(path, wanted, entry) => format!(
                "{path}\t{}\t{} {}\n",
                wanted.sha256.unwrap_or_default(),
                entry.name,
                entry.sha256
            ),
            Self::Object(path, wanted) => format!(
                "{path}\t{}\t{}\n",
                wanted.sha256.unwrap_or_default(),
                wanted.git.map_or("", |object| object.object)
            ),
            Self::Written(path, contents) => format!(
                "{path}\t{}\n",
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(contents))
            ),
        }
    }
}

/// The image's own files the environment holds: the desktop's faces of the
/// fonts library, every one a desktop lays -- a file of its archive, or the
/// emoji's, its download itself --, and its order of the faces, whose bytes
/// are the image's ([`atomos_modules::fonts::order`]).
pub(crate) fn images_own() -> Vec<Own> {
    use atomos_modules::fonts;
    fonts::Shown::ScreenAndDocuments
        .faces()
        .map(|face| match face.entry {
            Some(entry) => Own::Fetched(face.path(), face.download, entry),
            None => Own::Object(face.path(), face.download),
        })
        .chain(std::iter::once(Own::Written(
            fonts::ORDER.to_owned(),
            fonts::order().into_bytes(),
        )))
        .collect()
}

/// The image's own files the environment holds ([`Own`]), and what has an
/// archive of theirs: fetched into a file of its own in its place, held to
/// its size and SHA-256 on the way, and read from there, never whole into
/// memory.
#[derive(Clone, Copy)]
pub(crate) struct Owned<'a> {
    /// The files.
    pub(crate) files: &'a [Own],
    /// What has an archive of theirs in its place.
    pub(crate) fetcher: &'a dyn atomos_engine::pool::Fetcher,
    /// The place: a directory of this tool's own, beneath the target
    /// directory, never one others share as the system's temporary
    /// directory is -- where another user could lay a link or a file of
    /// their own under the name an archive is fetched to.
    pub(crate) place: &'a Path,
}

/// A file's path, and what failing to do something to it is.
fn file<'p>(doing: &'static str, path: &'p Path) -> impl FnOnce(std::io::Error) -> Error + 'p {
    move |source| Error::File {
        doing,
        path: path.to_owned(),
        source,
    }
}

/// The packages `list` names: a name a line, without the white space around
/// it; an empty line and one that starts with `#` name none.
///
/// atomos-conformance's C-ORACLES-1 reads the list a second time, as this
/// reads it (`oracles/pins.rs`): a change of the form is made in both,
/// until the one reader roadmap M0.444 holds open.
///
/// # Errors
///
/// [`Error::Name`] for a line that is not a package's name, as Debian's
/// policy writes one (§5.6.1): lower-case letters, digits, `+`, `-` and
/// `.`, two at least, starting with a letter or a digit.
pub(crate) fn names(list: &str) -> Result<Vec<String>, Error> {
    let mut names = Vec::new();
    for (at, line) in list.lines().enumerate() {
        let name = line.trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        let well_formed = name.len() >= 2
            && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b));
        if !well_formed {
            return Err(Error::Name {
                line: at + 1,
                written: name.to_owned(),
            });
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

/// Pin the packages `workspace`'s [`PACKAGES`] names from the archive
/// `registry` describes, as it is `now`, reached as `reach` says, and the
/// image's `own` downloads, each fetched once and held to its SHA-256, into
/// its [`LOCK`] -- and answer the lock list written. The downloads are
/// pinned as an image's lock list pins its own
/// ([`atomos_engine::lock::Download`]), so that [`lay`] lays exactly what
/// the list pins.
///
/// # Errors
///
/// [`Error`]: the list does not read, the archive gives no answer its
/// signature holds, the packages do not resolve, a download of the image's
/// own cannot be had as it pins it, or the file is not written.
pub(crate) fn pin(
    workspace: &Path,
    registry: &Registry,
    (download, mirrors): Reach<'_>,
    now: SystemTime,
    own: Owned<'_>,
) -> Result<Lock, Error> {
    let listed = workspace.join(PACKAGES);
    let names = names(&std::fs::read_to_string(&listed).map_err(file("reading", &listed))?)?;
    let fetch = |url: &str| download(url, LISTED_AT_MOST);
    let heard = upstream::ask(
        (registry, &Cache::none()),
        true,
        (mirrors, &[]),
        &fetch,
        now,
    );
    let releases = match heard.asked {
        Asked::Answered { releases, .. } => releases,
        Asked::Unknown { why, .. } => return Err(Error::Unasked(why)),
        _ => {
            return Err(Error::Unasked(
                "no module of atomos's names an archive to install from".to_owned(),
            ));
        }
    };
    let (catalogue, _) = atomos_engine::index::read(&heard.indexes, &Cache::none(), &|path| {
        mirrors
            .fetched(path, &fetch, &|_| Ok(()))
            .map(|(bytes, _)| bytes)
    })
    .map_err(Error::Indexes)?;
    let universe = atomos_engine::resolve::Universe::of(&catalogue);
    let pinned = atomos_engine::resolve::environment(
        &universe,
        atomos_modulekit::packages::Variant::Required,
        &names,
    )
    .map_err(Error::Unresolved)?
    .into_iter()
    .filter_map(|chosen| {
        // The resolver chooses from the catalogue alone, so every
        // package it chose is one the catalogue names.
        let entry = catalogue.entry(&chosen.name, &chosen.version, &chosen.architecture)?;
        Some(Pinned {
            sha256: entry.sha256.clone(),
            size: entry.size,
            path: entry.path.clone(),
            name: chosen.name,
            version: chosen.version,
            architecture: chosen.architecture,
            images: [IMAGE.to_owned()].into(),
        })
    })
    .collect();
    let mut downloads = Vec::new();
    for file in own.files {
        let (path, wanted, entry) = match file {
            Own::Fetched(path, wanted, entry) => (path, wanted, Some(entry)),
            Own::Object(path, wanted) => (path, wanted, None),
            Own::Written(..) => continue,
        };
        // Pinned as its module pins it, once the archive fetched is that
        // file and holds the file wanted of it -- or the object fetched is
        // the file.
        let pin = atomos_modulekit::download::Pin {
            url: wanted.template.to_owned(),
            sha256: wanted.sha256.unwrap_or_default().to_owned(),
            size: wanted.most,
        };
        match entry {
            Some(entry) => had(path, &pin, entry, own)?,
            None => object_had(path, (wanted, &pin), own)?,
        };
        downloads.push(atomos_engine::lock::Download {
            name: wanted.name.to_owned(),
            pin,
            images: [IMAGE.to_owned()].into(),
        });
    }
    let lock = Lock::of(releases, pinned).downloading(downloads);
    let written = workspace.join(LOCK);
    std::fs::write(&written, lock.text()).map_err(file("writing", &written))?;
    Ok(lock)
}

/// Lay the packages `lock` pins out beneath `into`, and the image's `own`
/// files beside them -- each written one, and each download the list pins
/// ([`pin`]) -- in a directory named by the digest of the list, of what
/// pins those and of the accounts' tables ([`named`]), fetching each as
/// `reach` says, and the accounts and groups they make written beside them
/// ([`accounts`]) -- and answer that directory. One laid out already is
/// answered as it is; every other beneath `into` is removed, as a list laid
/// out before this one.
///
/// # Errors
///
/// [`Error`]: the lock list does not read, a package or a file of the
/// image's own cannot be had as it pins it, or the packages do not unpack
/// or are not written.
pub(crate) fn lay(
    lock: &Path,
    into: &Path,
    reach: Reach<'_>,
    own: Owned<'_>,
) -> Result<PathBuf, Error> {
    let text = std::fs::read_to_string(lock).map_err(file("reading", lock))?;
    let pinned =
        atomos_engine::lock::read(&text).map_err(|error| Error::Lock(lock.to_owned(), error))?;
    let laid = into.join(named(&text, own.files));
    if laid.is_dir() {
        return Ok(laid);
    }
    let mut snapshot = None;
    let mut packages = Vec::with_capacity(pinned.packages().len());
    for package in pinned.packages() {
        let deb = fetched(package, &pinned, &mut snapshot, reach)?;
        packages.push((package.name.clone(), deb));
    }
    let mut tree = Rootfs::new();
    atomos_engine::bootstrap::extract(&mut tree, &packages).map_err(Error::Unpacked)?;
    drop(packages);
    alternatives(&mut tree)?;
    let names: Vec<&str> = pinned
        .packages()
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    accounts(&mut tree, &names)?;
    for file in own.files {
        laid_own(&mut tree, file, &pinned, own)?;
    }
    if into.is_dir() {
        removed_aside(into)?;
    }
    let partial = laid.with_extension("partial");
    written(&tree, &partial)?;
    // Another run that laid the same list meanwhile left the same tree:
    // an empty name is taken, a laid one refuses the move.
    moved(Name::path(&partial), Name::path(&laid), Existing::Replaced)
        .map_err(file("moving into place", &partial))?;
    Ok(laid)
}

/// `file` laid into `tree` where the image has it: a file of a download as
/// `lock` pins the download, had by `own`'s fetcher and read from its file
/// ([`had`]) -- none where the list pins none of its name -- and a written
/// file as it is.
///
/// # Errors
///
/// [`Error::Own`]: the download cannot be had, or is not what it pins, or
/// holds no such file, or the file cannot be laid.
fn laid_own(tree: &mut Rootfs, file: &Own, lock: &Lock, own: Owned<'_>) -> Result<(), Error> {
    let (path, bytes, url) = match file {
        Own::Fetched(path, wanted, entry) => {
            let Some(pinned) = lock.download(wanted.name) else {
                return Ok(());
            };
            let bytes = had(path, &pinned.pin, entry, own)?;
            (path, bytes, pinned.pin.url.clone())
        }
        Own::Object(path, wanted) => {
            let Some(pinned) = lock.download(wanted.name) else {
                return Ok(());
            };
            let bytes = object_had(path, (wanted, &pinned.pin), own)?;
            (path, bytes, pinned.pin.url.clone())
        }
        Own::Written(path, contents) => (path, contents.clone(), String::new()),
    };
    tree.write(path, &bytes, 0o644).map_err(|error| Error::Own {
        path: path.clone(),
        url,
        why: atomos_error::said(&error),
    })
}

/// `entry`, the file of the archive `pin` names, for the image's own file at
/// `path`: the archive had by `own`'s fetcher into a file of its own in this
/// process's directory beneath `own`'s place, held to the pin's size and SHA-256 as it comes,
/// read from there as a build reads it ([`atomos_engine::download::entry_of`]),
/// and the file removed again.
///
/// # Errors
///
/// [`Error::Own`]: no SHA-256 to hold it to -- nothing is fetched then --,
/// the archive cannot be had, or is not what the pin says, or holds no such
/// file, or one that is not what its module pins.
fn had(
    path: &str,
    pin: &atomos_modulekit::download::Pin,
    entry: &atomos_modulekit::download::Entry,
    own: Owned<'_>,
) -> Result<Vec<u8>, Error> {
    let refused = |why: String| Error::Own {
        path: path.to_owned(),
        url: pin.url.clone(),
        why,
    };
    let digest = Digest::read(&format!("sha256:{}", pin.sha256))
        .map_err(|error| refused(atomos_error::said(&error)))?;
    let into = own
        .place
        .join(format!("fetching-{}", std::process::id()))
        .join(digest.encoded());
    let wanted = atomos_oci::fetch::Wanted {
        sources: vec![pin.url.clone()],
        sha256: pin.sha256.clone(),
        size: pin.size,
        into: into.clone(),
        need: 0,
    };
    let taken = own
        .fetcher
        .have(&wanted)
        .map_err(|error| refused(atomos_error::said(&error)))
        .and_then(|mut archive| {
            atomos_engine::download::entry_of(&mut archive, pin, entry)
                .map_err(|refusal| refused(refusal.0))
        });
    let _ = std::fs::remove_file(&into);
    if let Some(place) = into.parent() {
        let _ = std::fs::remove_dir(place);
    }
    taken
}

/// The file `pin` names, one object of the repository `wanted` names, for
/// the image's own file at `path`: fetched by its name alone through
/// `own`'s fetcher ([`atomos_engine::git_object::fetched`]) into a file of
/// its own in this process's directory beneath `own`'s place, held to the
/// pin's size and SHA-256, and the file removed again.
///
/// # Errors
///
/// [`Error::Own`]: no SHA-256 to hold it to -- nothing is fetched then --,
/// the object cannot be had, or is not the file the pin says.
fn object_had(
    path: &str,
    (wanted, pin): (
        &atomos_modulekit::download::Wanted,
        &atomos_modulekit::download::Pin,
    ),
    own: Owned<'_>,
) -> Result<Vec<u8>, Error> {
    let refused = |why: String| Error::Own {
        path: path.to_owned(),
        url: pin.url.clone(),
        why,
    };
    let digest = Digest::read(&format!("sha256:{}", pin.sha256))
        .map_err(|error| refused(atomos_error::said(&error)))?;
    let place = own.place.join(format!("fetching-{}", std::process::id()));
    let into = place.join(digest.encoded());
    let taken = std::fs::create_dir_all(&place)
        .and_then(|()| {
            std::fs::File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&into)
        })
        .map_err(|error| refused(atomos_error::said(&error)))
        .and_then(|mut file| {
            let object = wanted.git.map_or("", |object| object.object);
            atomos_engine::git_object::fetched(
                own.fetcher,
                (&pin.url, object),
                pin.size,
                &mut file,
            )
            .map_err(|error| refused(atomos_error::said(&error)))?;
            read_back(&mut file, pin, &refused)
        });
    let _ = std::fs::remove_file(&into);
    let _ = std::fs::remove_dir(&place);
    taken
}

/// What `file` holds, read back from its start, held to `pin`'s size and
/// SHA-256.
///
/// # Errors
///
/// What `refused` makes of why: the file not read back, or not the file
/// the pin says.
fn read_back(
    file: &mut (impl std::io::Read + std::io::Seek),
    pin: &atomos_modulekit::download::Pin,
    refused: &dyn Fn(String) -> Error,
) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    std::io::Seek::rewind(file)
        .and_then(|()| std::io::Read::read_to_end(file, &mut bytes))
        .map_err(|error| refused(atomos_error::said(&error)))?;
    let found = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes));
    if bytes.len() as u64 != pin.size || found != pin.sha256 {
        return Err(refused(format!(
            "{} bytes with the SHA-256 {found}, where it is pinned at {} bytes with {}",
            bytes.len(),
            pin.size,
            pin.sha256
        )));
    }
    Ok(bytes)
}

/// Each of [`ALTERNATIVES`] whose program `tree` holds, made in it as
/// `update-alternatives` makes it: the name a link to the link in
/// `/etc/alternatives`, and that link to the program.
///
/// # Errors
///
/// [`Error::Alternative`]: a link cannot be made where the tree holds
/// something else.
fn alternatives(tree: &mut Rootfs) -> Result<(), Error> {
    for (name, alternative, program) in ALTERNATIVES {
        if tree.exists(program) {
            tree.link(name, alternative).map_err(Error::Alternative)?;
            tree.link(alternative, program)
                .map_err(Error::Alternative)?;
        }
    }
    Ok(())
}

/// The name of the directory the list `text` is laid out in with the
/// image's `own` files: the digest of the list, of what pins those
/// ([`Own::named`]), of decision 0026's tables, which the accounts written
/// beside its packages are made by, and of atomos's own accounts written
/// after them ([`accounts`]) -- a changed table or file of the image's own
/// is a new directory, as a changed list is.
fn named(text: &str, own: &[Own]) -> String {
    let owned: String = own.iter().map(Own::named).collect();
    let tables = [
        text,
        &owned,
        atomos_config::accounts::PASSWD,
        atomos_config::accounts::GROUP,
        atomos_config::accounts::PACKAGED,
        &own_accounts(),
    ];
    atomos_hexadecimal::encode(
        &atomos_cryptography::digest::content(tables.concat().as_bytes())[..8],
    )
}

/// The names of the accounts atomos makes for itself
/// ([`atomos_config::accounts::ATOMOS`]), a line each: what [`accounts`]
/// writes after the packages', and [`named`] names the directory by.
fn own_accounts() -> String {
    atomos_config::accounts::ATOMOS
        .iter()
        .map(|own| [own.name, "\n"].concat())
        .collect()
}

/// The accounts and the groups the packages named `pinned` make, by
/// decision 0026's second table ([`atomos_config::accounts::packaged`]):
/// what an image that installs them has besides base-passwd's, which every
/// Debian machine has already -- Unbound's account, which the router's
/// ruleset names, among them. Their maintainer scripts would make them, and
/// none runs here; so they are written beneath [`ACCOUNTS`] as lines of
/// `/etc/passwd` and `/etc/group`, for the tests to add to the machine's.
/// After them, every account atomos makes for itself
/// ([`atomos_config::accounts::ATOMOS`]), each with a group of its own: the
/// resolver front's, which the router's ruleset names by `meta skuid`,
/// among them.
///
/// Their ids are given as `adduser --system` gives a package's: each the
/// first free from 100 on, past base-passwd's, an account's own group the
/// same, and `nogroup` an account's that has none. They are given in the
/// order of the names, where an image gives them in the order it installs:
/// the names are the image's, the ids the environment's own.
///
/// # Errors
///
/// [`Error::Accounts`]: a file cannot be written where the tree holds
/// something else.
fn accounts(tree: &mut Rootfs, pinned: &[&str]) -> Result<(), Error> {
    use atomos_config::accounts::{Kind, SERVICES, fixed, packaged};
    let made = |kind| -> BTreeSet<&'static str> {
        packaged(kind)
            .filter(|(_, makers)| makers.split(',').any(|maker| pinned.contains(&maker)))
            .map(|(name, _)| name)
            .collect()
    };
    let (users, groups) = (made(Kind::User), made(Kind::Group));
    let mut taken: BTreeSet<u32> = fixed(Kind::User)
        .chain(fixed(Kind::Group))
        .map(|(_, id)| id)
        .collect();
    let mut next = SERVICES.start;
    let (mut passwd, mut group) = (Vec::new(), Vec::new());
    for name in users.union(&groups) {
        while taken.contains(&next) {
            next += 1;
        }
        taken.insert(next);
        let own = groups.contains(name);
        if own {
            group.push(format!("{name}:x:{next}:\n"));
        }
        if users.contains(name) {
            let of = if own { next } else { NOGROUP };
            passwd.push(format!(
                "{name}:x:{next}:{of}::/nonexistent:/usr/sbin/nologin\n"
            ));
        }
    }
    for name in atomos_config::accounts::ATOMOS.iter().map(|own| own.name) {
        while taken.contains(&next) {
            next += 1;
        }
        taken.insert(next);
        group.push(format!("{name}:x:{next}:\n"));
        passwd.push(format!(
            "{name}:x:{next}:{next}::/nonexistent:/usr/sbin/nologin\n"
        ));
    }
    for (file, lines) in [("passwd", passwd), ("group", group)] {
        tree.write(
            &format!("{ACCOUNTS}/{file}"),
            lines.concat().as_bytes(),
            0o644,
        )
        .map_err(Error::Accounts)?;
    }
    Ok(())
}

/// Every tree beneath `into` taken away whole ([`atomos_removal::taken_away`]):
/// one whose removal stops part of the way is out of its name, never
/// answered as laid out should its list come back; what such a removal
/// left is removed first (CONTRIBUTING.md §5d rule 41).
///
/// # Errors
///
/// [`Error::File`]: `into` cannot be listed; [`Error::Removed`]: a tree, or
/// what was left of one, cannot be taken away.
fn removed_aside(into: &Path) -> Result<(), Error> {
    let names = std::fs::read_dir(into)
        .map_err(file("reading", into))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(file("reading", into))?;
    let listing = atomos_removal::sorted_out(names);
    for left in &listing.left {
        atomos_removal::absent(&into.join(left)).map_err(Error::Removed)?;
    }
    for laid in &listing.rest {
        atomos_removal::taken_away(&into.join(laid)).map_err(Error::Removed)?;
    }
    Ok(())
}

/// `package`, held to its size and SHA-256: from the archive, at the places
/// `reach`'s mirrors name, or where the archive has it no more, from
/// snapshot.debian.org at the state `lock` names -- found once, the first
/// time one is needed.
fn fetched(
    package: &Pinned,
    lock: &Lock,
    snapshot: &mut Option<Snapshot>,
    (download, mirrors): Reach<'_>,
) -> Result<Vec<u8>, Error> {
    let refused = |why: String| Error::Package {
        name: package.name.clone(),
        version: package.version.clone(),
        path: package.path.clone(),
        why,
    };
    let digest = Digest::read(&format!("sha256:{}", package.sha256))
        .map_err(|error| refused(atomos_error::said(&error)))?;
    let sized = |url: &str| download(url, package.size);
    let deb = match mirrors.fetched(&package.path, &sized, &|_| Ok(())) {
        Ok((deb, _)) => deb,
        Err(archive) => {
            let located = if let Some(located) = snapshot.take() {
                located
            } else {
                let listed = |url: &str| download(url, LISTED_AT_MOST);
                Snapshot::locate(lock.releases(), &listed, &Patience::default()).map_err(
                    |error| {
                        refused(format!(
                            "{}; and snapshot.debian.org cannot be asked: {}",
                            atomos_error::said(&archive),
                            atomos_error::said(&error)
                        ))
                    },
                )?
            };
            let deb = located.fetch(&package.path, &sized).map_err(|error| {
                refused(format!(
                    "{}; and from snapshot.debian.org: {}",
                    atomos_error::said(&archive),
                    atomos_error::said(&error)
                ))
            });
            *snapshot = Some(located);
            deb?
        }
    };
    if u64::try_from(deb.len()).ok() != Some(package.size) {
        return Err(refused(format!(
            "{} bytes, where the lock list pins {}",
            deb.len(),
            package.size
        )));
    }
    verified(&digest, deb).map_err(|error| refused(atomos_error::said(&error)))
}

/// Write `tree` into `root`, as whoever runs this: every file with its
/// permissions and none of its owners, which only root could give. Nothing
/// is set-user-ID, and every directory stays the runner's to remove.
#[expect(
    clippy::disallowed_methods,
    reason = "the image's tree: each unpacked path gets its mode as it is laid out"
)]
fn written(tree: &Rootfs, root: &Path) -> Result<(), Error> {
    let at = |path: &str| root.join(path);
    let mut directories = Vec::new();
    let mut links = Vec::new();
    std::fs::create_dir_all(root).map_err(file("making", root))?;
    for (path, entry) in tree.entries() {
        let place = at(path);
        match &entry.content {
            Content::Directory => {
                std::fs::create_dir_all(&place).map_err(file("making", &place))?;
                directories.push((place, entry.mode));
            }
            Content::File(contents) => {
                std::fs::write(&place, contents).map_err(file("writing", &place))?;
                std::fs::set_permissions(&place, mode(entry.mode & 0o777))
                    .map_err(file("setting the mode of", &place))?;
            }
            Content::Symlink(to) => {
                std::os::unix::fs::symlink(to, &place).map_err(file("linking", &place))?;
            }
            Content::HardLink(to) => links.push((place, at(to))),
        }
    }
    for (place, to) in links {
        #[expect(
            clippy::disallowed_methods,
            reason = "an oracle's tree's hard links laid as data, as its archive holds them (§5d rule 52)"
        )]
        std::fs::hard_link(&to, &place).map_err(file("linking", &place))?;
    }
    // Deepest first, so that a directory made read-only does not refuse
    // what goes on beneath it.
    for (place, permissions) in directories.into_iter().rev() {
        std::fs::set_permissions(&place, mode(permissions & 0o777 | 0o700))
            .map_err(file("setting the mode of", &place))?;
    }
    Ok(())
}

/// Permissions of this mode.
fn mode(bits: u32) -> std::fs::Permissions {
    std::fs::Permissions::from_mode(bits)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use atomos_engine::lock::{Lock, Pinned};
    use atomos_engine::upstream::Unfetched;
    use atomos_modulekit::module::Module;
    use atomos_modulekit::registry::Registry;
    use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
    use atomos_modulekit::upstream::{Archive, Release, Upstream};

    use super::{
        ACCOUNTS, Digest, Error, IMAGE, LOCK, Mirrors, NOGROUP, Own, Owned, PACKAGES, accounts,
        alternatives, fetched, images_own, lay, names, object_had, pin, read_back, written,
    };

    /// The test archive of these tests, signed by a key of its own (made
    /// by its `make-fixtures.sh`).
    const ARCHIVE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/archive");

    /// Where the module of these tests says the archive is: Debian's own
    /// address, so that snapshot.debian.org keeps its history.
    const ROOT: &str = "http://deb.debian.org/debian/";

    /// Its release file, below the root of Debian's archives.
    const RELEASE: &str = "debian/dists/trixie/InRelease";

    /// snapshot.debian.org's import of it, the first after its release file
    /// was signed.
    const IMPORT: &str = "https://snapshot.debian.org/archive/debian/20261007T090000Z/";

    /// Where snapshot.debian.org answers what it holds, machine-readably.
    const MACHINE_READABLE: &str = "https://snapshot.debian.org/mr/";

    /// Where it lists the imports of Debian's archive.
    const IMPORTS_ASKED: &str = "https://snapshot.debian.org/mr/timestamp/?archive=debian&";

    /// snapshot.debian.org's list of Debian's imports, two of them.
    const IMPORTS: &[u8] = b"{\"result\":{\"debian\":[\"20260912T093000Z\",\"20261007T090000Z\"]}}";

    /// A moment after the test archive's release file was signed: 8 October
    /// 2026, 09:00 UTC.
    pub(crate) fn then() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_hours(497_625)
    }

    /// A module that installs from the test archive, as the apt module does
    /// from Debian's -- or, `asking` nothing, from no archive at all.
    pub(crate) struct Installing {
        pub(crate) asking: bool,
    }

    impl Module for Installing {
        fn id(&self) -> atomos_modulekit::module::ModuleId {
            atomos_modulekit::module::ModuleId::new("installing")
        }
        fn upstream(&self) -> Option<Upstream> {
            self.asking.then(|| Upstream {
                source: "the test archive".to_owned(),
                asking: Ok(Archive {
                    keyring: std::fs::read(Path::new(ARCHIVE).join("signer.pgp"))
                        .expect("the test archive's key"),
                    releases: vec![Release {
                        path: RELEASE.to_owned(),
                        indexes: vec!["main/binary-amd64/Packages".to_owned()],
                    }],
                }),
            })
        }
    }

    /// A registry of that one module.
    pub(crate) fn registry(asking: bool) -> Registry {
        Registry::new(vec![Box::new(Installing { asking })], |_| {
            atomos_modulekit::registry::Derived::new([1; 32], true)
        })
        .expect("registers")
    }

    /// What a server that does not have `url` answers.
    pub(crate) fn refused(url: &str) -> Unfetched {
        Unfetched::from(atomos_oci::fetch::Error::Refused {
            url: url.to_owned(),
            status: 404,
        })
    }

    /// The test archive as it is now: every file of it, by its address.
    pub(crate) fn archive(url: &str, _: u64) -> Result<Vec<u8>, Unfetched> {
        url.strip_prefix(ROOT)
            .and_then(|path| std::fs::read(Path::new(ARCHIVE).join(path)).ok())
            .ok_or_else(|| refused(url))
    }

    /// A directory of the test's own, removed when the test ends.
    pub(crate) fn directory() -> tempfile::TempDir {
        tempfile::tempdir().expect("a directory of the test's own")
    }

    /// A workspace whose list of packages says `list`.
    pub(crate) fn workspace(list: &str) -> tempfile::TempDir {
        let workspace = directory();
        let listed = workspace.path().join(PACKAGES);
        std::fs::create_dir_all(listed.parent().expect("its directory")).expect("made");
        std::fs::write(listed, list).expect("written");
        workspace
    }

    /// No file of the image's own, and nothing fetched into `place`.
    fn none(place: &Path) -> Owned<'_> {
        Owned {
            files: &[],
            fetcher: &unfetched,
            place,
        }
    }

    /// What has nothing: [`none`]'s fetcher.
    fn unfetched(url: &str, _: u64) -> Result<Vec<u8>, Unfetched> {
        Err(Unfetched::Unkept {
            url: url.to_owned(),
            why: std::io::Error::other("the environment holds no file of the image's own"),
        })
    }

    /// The lock list of `greeting`, pinned from the test archive into a
    /// workspace of its own: the workspace, and the list.
    fn pinned() -> (tempfile::TempDir, Lock) {
        let workspace = workspace("greeting\n");
        let lock = pin(
            workspace.path(),
            &registry(true),
            (&archive, &Mirrors::network()),
            then(),
            none(workspace.path()),
        )
        .expect("pinned");
        (workspace, lock)
    }

    #[test]
    fn the_list_names_a_package_a_line_and_refuses_what_names_none() {
        assert_eq!(
            names("# what the oracles ask\n\n  unbound  \nkea-dhcp4-server\nlibstdc++6\n")
                .expect("names"),
            ["unbound", "kea-dhcp4-server", "libstdc++6"]
        );
        // Too short, a capital, a leading `-`, a character no name has, and
        // two names on a line -- each refused by its line.
        for (list, line, written) in [
            ("a\n", 1, "a"),
            ("ok\nUnbound\n", 2, "Unbound"),
            ("# x\n\n-kea\n", 3, "-kea"),
            ("kea_dhcp4\n", 1, "kea_dhcp4"),
            ("unbound kea\n", 1, "unbound kea"),
        ] {
            let Err(Error::Name {
                line: at,
                written: said,
            }) = names(list)
            else {
                panic!("{list:?}: refused");
            };
            assert_eq!((at, said.as_str()), (line, written), "{list:?}");
        }
        assert_eq!(
            Error::Name {
                line: 2,
                written: "Unbound".to_owned()
            }
            .to_string(),
            "ci/oracles/packages, line 2: \"Unbound\" is not the name of a Debian package"
        );
    }

    #[test]
    fn the_packages_are_pinned_with_debian_s_root_from_the_archive_s_signed_indexes() {
        let (workspace, lock) = pinned();
        let names: Vec<&str> = lock
            .packages()
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["base", "greeting", "helpers"],
            "the root's essential and required packages, and the one named with what it needs"
        );
        assert!(
            lock.packages()
                .iter()
                .all(|package| package.images == [IMAGE.to_owned()].into()
                    && package.path.starts_with("debian/pool/")),
            "{lock:?}"
        );
        assert_eq!(
            lock.releases()
                .iter()
                .map(|release| release.path.as_str())
                .collect::<Vec<_>>(),
            [RELEASE]
        );
        let written = std::fs::read_to_string(workspace.path().join(LOCK)).expect("written");
        assert_eq!(written, lock.text());
        assert_eq!(atomos_engine::lock::read(&written).expect("it reads"), lock);
    }

    #[test]
    fn nothing_is_pinned_that_is_not_had_as_it_is_named() {
        // No list.
        let empty = directory();
        let Err(Error::File { doing, path, .. }) = pin(
            empty.path(),
            &registry(true),
            (&archive, &Mirrors::network()),
            then(),
            none(empty.path()),
        ) else {
            panic!("no list: refused");
        };
        assert_eq!((doing, path), ("reading", empty.path().join(PACKAGES)));

        // A line that names no package, before anything is asked.
        let named = workspace("greeting\nNot A Package\n");
        let nothing =
            |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> { panic!("asked for {url}") };
        assert!(matches!(
            pin(
                named.path(),
                &registry(true),
                (&nothing, &Mirrors::network()),
                then(),
                none(named.path())
            ),
            Err(Error::Name { line: 2, .. })
        ));

        // An archive that does not answer, and none to ask.
        let listed = workspace("greeting\n");
        let silent = |url: &str, _: u64| Err(refused(url));
        let Err(Error::Unasked(why)) = pin(
            listed.path(),
            &registry(true),
            (&silent, &Mirrors::network()),
            then(),
            none(listed.path()),
        ) else {
            panic!("unanswered: refused");
        };
        assert!(why.contains(RELEASE), "{why}");
        let Err(Error::Unasked(why)) = pin(
            listed.path(),
            &registry(false),
            (&archive, &Mirrors::network()),
            then(),
            none(listed.path()),
        ) else {
            panic!("no archive: refused");
        };
        assert_eq!(
            why,
            "no module of atomos's names an archive to install from"
        );

        // A release file that answers, and an index that does not.
        let unindexed = |url: &str, most: u64| {
            if url.contains("/binary-amd64/") {
                Err(refused(url))
            } else {
                archive(url, most)
            }
        };
        assert!(matches!(
            pin(
                listed.path(),
                &registry(true),
                (&unindexed, &Mirrors::network()),
                then(),
                none(listed.path())
            ),
            Err(Error::Indexes(_))
        ));

        // A package no index names.
        let absent = workspace("unbound\n");
        let Err(error @ Error::Unresolved(_)) = pin(
            absent.path(),
            &registry(true),
            (&archive, &Mirrors::network()),
            then(),
            none(absent.path()),
        ) else {
            panic!("unresolved: refused");
        };
        assert_eq!(
            error.to_string(),
            "the packages ci/oracles/packages names do not resolve"
        );
        // And nothing written of any of it.
        for workspace in [&named, &listed, &absent] {
            assert!(!workspace.path().join(LOCK).exists());
        }
    }

    /// The lock list `lock` written into `directory`, and its path.
    fn kept(directory: &Path, lock: &Lock) -> PathBuf {
        let path = directory.join("packages.lock");
        std::fs::write(&path, lock.text()).expect("written");
        path
    }

    #[test]
    fn the_packages_are_laid_out_once_under_the_digest_of_their_list() {
        let (workspace, lock) = pinned();
        let into = directory();
        // A list laid out before, which this one replaces.
        let earlier = into.path().join("an-earlier-list");
        std::fs::create_dir_all(earlier.join("usr")).expect("made");

        let asked = std::sync::Mutex::new(Vec::new());
        let counted = |url: &str, most: u64| {
            asked.lock().expect("held by nobody").push(url.to_owned());
            archive(url, most)
        };
        let listed = workspace.path().join(LOCK);
        let laid = lay(
            &listed,
            into.path(),
            (&counted, &Mirrors::network()),
            none(into.path()),
        )
        .expect("laid out");
        let text = std::fs::read(&listed).expect("read");
        // Named by the list and the tables the accounts are made by: a
        // changed table, or a lay step that newly writes them, is a new
        // directory, never the one laid out without them.
        let tables = [
            text.as_slice(),
            atomos_config::accounts::PASSWD.as_bytes(),
            atomos_config::accounts::GROUP.as_bytes(),
            atomos_config::accounts::PACKAGED.as_bytes(),
            super::own_accounts().as_bytes(),
        ]
        .concat();
        assert_eq!(
            laid,
            into.path().join(atomos_hexadecimal::encode(
                &atomos_cryptography::digest::content(&tables)[..8]
            ))
        );
        // The test archive's packages make no account: the files are there,
        // and hold atomos's own alone.
        for file in ["passwd", "group"] {
            let written =
                std::fs::read_to_string(laid.join(ACCOUNTS.trim_start_matches('/')).join(file))
                    .expect("written");
            assert_eq!(
                written.lines().count(),
                atomos_config::accounts::ATOMOS.len(),
                "{written}"
            );
        }
        assert_eq!(
            asked.lock().expect("held by nobody").len(),
            lock.packages().len(),
            "each package once"
        );
        assert!(!earlier.exists(), "the list laid out before is gone");
        assert_eq!(
            std::fs::read_dir(into.path()).expect("read").count(),
            1,
            "nothing aside"
        );

        let program = laid.join("usr/bin/base");
        assert_eq!(
            std::fs::metadata(&program)
                .expect("there")
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            std::fs::read_link(laid.join("usr/bin/again")).expect("a link"),
            Path::new("base")
        );
        assert_eq!(
            std::fs::metadata(laid.join("usr/share/greeting/hello"))
                .expect("unpacked")
                .len(),
            13,
            "the package named, whole"
        );
        assert!(laid.join("usr/sbin/helper").is_file());

        // Laid out already: answered as it is, nothing fetched.
        assert_eq!(
            lay(
                &listed,
                into.path(),
                (&counted, &Mirrors::network()),
                none(into.path())
            )
            .expect("laid out"),
            laid
        );
        assert_eq!(
            asked.lock().expect("held by nobody").len(),
            lock.packages().len()
        );
    }

    #[test]
    fn a_tree_whose_removal_stops_part_of_the_way_is_never_answered_as_laid_out() {
        let (workspace, _) = pinned();
        let listed = workspace.path().join(LOCK);
        let into = directory();
        let entries = || {
            let mut names: Vec<String> = std::fs::read_dir(into.path())
                .expect("read")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .into_string()
                        .expect("UTF-8")
                })
                .collect();
            names.sort();
            names
        };
        let set = |path: &Path, bits| {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test locks and unlocks its own laid-out tree"
            )]
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).expect("set");
        };
        let refused = |laid: Result<PathBuf, Error>| match laid {
            Err(Error::Removed(refused)) => refused,
            other => panic!("refused: {other:?}"),
        };
        // An earlier list's tree, a directory in it nothing may be removed
        // from: whichever of its files the removal meets first, the tree is
        // out of its name.
        let earlier = into.path().join("0011223344556677");
        let locked = earlier.join("locked");
        std::fs::create_dir_all(&locked).expect("made");
        for file in ["usr", "etc"] {
            std::fs::write(earlier.join(file), file).expect("written");
        }
        std::fs::write(locked.join("held"), "").expect("written");
        set(&locked, 0o500);
        let gone = into.path().join("0011223344556677.gone");
        let held = refused(lay(
            &listed,
            into.path(),
            (&archive, &Mirrors::network()),
            none(into.path()),
        ));
        assert!(
            matches!(&held, atomos_removal::Error::Removed { path, .. } if *path == gone),
            "{held:?}"
        );
        assert_eq!(entries(), ["0011223344556677.gone"]);
        // What was left is removed first, said where it cannot be.
        let still = refused(lay(
            &listed,
            into.path(),
            (&archive, &Mirrors::network()),
            none(into.path()),
        ));
        assert!(
            matches!(&still, atomos_removal::Error::Removed { path, .. } if *path == gone),
            "{still:?}"
        );
        set(&gone.join("locked"), 0o700);
        // And a file left under such a name goes as well.
        std::fs::write(into.path().join("notes.gone"), "left").expect("written");
        let laid = lay(
            &listed,
            into.path(),
            (&archive, &Mirrors::network()),
            none(into.path()),
        )
        .expect("laid out");
        assert_eq!(
            entries(),
            [laid.file_name().expect("named").to_string_lossy()]
        );
        std::fs::remove_dir_all(&laid).expect("removed");
        // A tree that cannot be moved aside is said, and stays as it was.
        let earlier = into.path().join("8899aabbccddeeff");
        std::fs::create_dir(&earlier).expect("made");
        set(into.path(), 0o500);
        let unmoved = refused(lay(
            &listed,
            into.path(),
            (&archive, &Mirrors::network()),
            none(into.path()),
        ));
        set(into.path(), 0o700);
        assert!(
            matches!(&unmoved, atomos_removal::Error::Moved { path, .. } if *path == earlier),
            "{unmoved:?}"
        );
        assert_eq!(entries(), ["8899aabbccddeeff"]);
        // The error says what it could not do, and why.
        let said = atomos_error::said(&Error::Removed(unmoved));
        assert!(
            said.starts_with(&format!(
                "an earlier list's tree could not be taken away: moving {} aside: ",
                earlier.display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_package_the_archive_has_no_more_is_had_from_its_import_at_snapshot_debian_org() {
        let (workspace, lock) = pinned();
        let into = directory();
        let listed = std::sync::Mutex::new(0);
        // The archive as it is now has moved on: none of the packages.
        let moved = |url: &str, most: u64| {
            if url.starts_with(IMPORTS_ASKED) {
                *listed.lock().expect("held by nobody") += 1;
                return Ok(IMPORTS.to_vec());
            }
            if url.starts_with(ROOT) {
                return Err(refused(url));
            }
            url.strip_prefix(IMPORT).map_or_else(
                || Err(refused(url)),
                |path| archive(&format!("{ROOT}{path}"), most),
            )
        };
        let laid = lay(
            &workspace.path().join(LOCK),
            into.path(),
            (&moved, &Mirrors::network()),
            none(into.path()),
        )
        .expect("laid out");
        assert!(laid.join("usr/share/greeting/hello").is_file());
        assert_eq!(
            *listed.lock().expect("held by nobody"),
            1,
            "its imports asked for once, for {} packages",
            lock.packages().len()
        );

        // Nor at snapshot.debian.org: the archive's answer and its, each said
        // -- for a directory nothing is laid out in yet.
        let into = directory();
        let gone = |url: &str, _: u64| Err(refused(url));
        let Err(Error::Package { why, .. }) = lay(
            &workspace.path().join(LOCK),
            into.path(),
            (&gone, &Mirrors::network()),
            none(into.path()),
        ) else {
            panic!("had nowhere: refused");
        };
        assert!(
            why.contains("; and snapshot.debian.org cannot be asked: "),
            "{why}"
        );
        let unimported = |url: &str, most: u64| {
            if url.starts_with(MACHINE_READABLE) {
                moved(url, most)
            } else {
                Err(refused(url))
            }
        };
        let Err(Error::Package { why, .. }) = lay(
            &workspace.path().join(LOCK),
            into.path(),
            (&unimported, &Mirrors::network()),
            none(into.path()),
        ) else {
            panic!("in no import: refused");
        };
        assert!(why.contains("; and from snapshot.debian.org: "), "{why}");
    }

    #[test]
    fn a_package_is_held_to_the_size_and_digest_its_list_pins() {
        let (_workspace, lock) = pinned();
        let into = directory();
        let altered = |change: &dyn Fn(&mut Pinned)| {
            let mut packages = lock.packages().to_vec();
            change(&mut packages[0]);
            Lock::of(lock.releases().to_vec(), packages)
        };
        let larger = altered(&|package| package.size += 1);
        let Err(Error::Package { name, why, .. }) = lay(
            &kept(into.path(), &larger),
            into.path(),
            (&archive, &Mirrors::network()),
            none(into.path()),
        ) else {
            panic!("another size: refused");
        };
        let first = &lock.packages()[0];
        assert_eq!(name, first.name);
        assert_eq!(
            why,
            format!(
                "{} bytes, where the lock list pins {}",
                first.size,
                first.size + 1
            )
        );
        let forged = altered(&|package| package.sha256 = "0".repeat(64));
        let Err(error @ Error::Package { .. }) = lay(
            &kept(into.path(), &forged),
            into.path(),
            (&archive, &Mirrors::network()),
            none(into.path()),
        ) else {
            panic!("another digest: refused");
        };
        assert!(
            error.to_string().starts_with(&format!(
                "{} {}, at {}: ",
                first.name, first.version, first.path
            )),
            "{}",
            atomos_error::said(&error)
        );
        // A digest no list could read, given to it all the same.
        let mut unread = first.clone();
        unread.sha256 = "not a digest".to_owned();
        assert!(matches!(
            fetched(&unread, &lock, &mut None, (&archive, &Mirrors::network())),
            Err(Error::Package { .. })
        ));
        assert_eq!(
            std::fs::read_dir(into.path()).expect("read").count(),
            1,
            "nothing laid out but the list"
        );
    }

    #[test]
    fn a_list_that_is_not_there_or_does_not_read_lays_nothing_out() {
        let into = directory();
        let missing = into.path().join("missing.lock");
        assert!(matches!(
            lay(
                &missing,
                into.path(),
                (&archive, &Mirrors::network()),
                none(into.path())
            ),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
        let garbled = into.path().join("garbled.lock");
        std::fs::write(&garbled, "package what\n").expect("written");
        let Err(error @ Error::Lock(..)) = lay(
            &garbled,
            into.path(),
            (&archive, &Mirrors::network()),
            none(into.path()),
        ) else {
            panic!("garbled: refused");
        };
        assert!(
            error
                .to_string()
                .starts_with(&format!("{} does not read", garbled.display())),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn awk_is_the_environment_s_mawk_as_mawk_s_script_makes_it_and_nothing_else_is_made() {
        // Verifies: decision 0077 (the alternatives a test runs by name).
        // Technique: equivalence classes -- the program there, absent, and
        // something else at the name.
        let mut tree = Rootfs::new();
        tree.write("/usr/bin/mawk", b"mawk", 0o755)
            .expect("written");
        alternatives(&mut tree).expect("made");
        let link = |tree: &Rootfs, path: &str| match tree.entry(path).map(|entry| &entry.content) {
            Some(Content::Symlink(target)) => Some(target.clone()),
            _ => None,
        };
        assert_eq!(
            link(&tree, "/usr/bin/awk").as_deref(),
            Some("/etc/alternatives/awk")
        );
        assert_eq!(
            link(&tree, "/etc/alternatives/awk").as_deref(),
            Some("/usr/bin/mawk")
        );
        // Made again over a tree that has them: the same.
        alternatives(&mut tree).expect("made again");
        assert_eq!(
            link(&tree, "/etc/alternatives/awk").as_deref(),
            Some("/usr/bin/mawk")
        );

        let mut without = Rootfs::new();
        alternatives(&mut without).expect("nothing to make");
        assert!(without.is_empty(), "no program, no alternative");

        let mut occupied = Rootfs::new();
        occupied
            .write("/usr/bin/mawk", b"mawk", 0o755)
            .expect("written");
        occupied
            .write("/usr/bin/awk", b"another awk", 0o755)
            .expect("written");
        assert!(matches!(
            alternatives(&mut occupied),
            Err(Error::Alternative(_))
        ));
    }

    /// Verifies: decision 0077, amended 2026-12-27 (the accounts the
    /// packages make). Technique: partition -- an account with a group of
    /// its own, an account without one, a group without an account, a
    /// package that makes none, a maker the list does not pin, and atomos's
    /// own accounts after them. Oracle: specification (decision 0026's
    /// table, `atomos_config::accounts::ATOMOS`, and the ids `adduser
    /// --system` gives).
    #[test]
    fn the_accounts_the_pinned_packages_make_are_written_beside_them_with_ids_of_their_own() {
        let mut tree = Rootfs::new();
        accounts(
            &mut tree,
            &["unbound", "openssh-server", "openssh-client", "coreutils"],
        )
        .expect("written");
        let read = |file: &str| {
            String::from_utf8(
                tree.read(&format!("{ACCOUNTS}/{file}"))
                    .expect("written")
                    .to_vec(),
            )
            .expect("text")
        };
        // The names in order, each the first id from 100 on that neither
        // base-passwd's accounts nor its groups hold (`users` is 100):
        // openssh-client's group `_ssh`, which has no account, then
        // openssh-server's account `sshd`, which has no group.
        let own = atomos_config::accounts::ATOMOS;
        let (passwd, group) = (read("passwd"), read("group"));
        assert!(
            passwd.starts_with(&format!(
                "sshd:x:102:{NOGROUP}::/nonexistent:/usr/sbin/nologin\n\
                 unbound:x:103:103::/nonexistent:/usr/sbin/nologin\n"
            )),
            "{passwd}"
        );
        assert!(
            group.starts_with("_ssh:x:101:\nunbound:x:103:\n"),
            "{group}"
        );
        // Then atomos's own, each with a group of its own, from the next
        // free id on: the resolver front's, which the router's ruleset
        // names, among them.
        assert_eq!(passwd.lines().count(), 2 + own.len(), "{passwd}");
        assert_eq!(group.lines().count(), 2 + own.len(), "{group}");
        let first = own.first().expect("atomos makes accounts").name;
        assert!(
            passwd.contains(&format!(
                "\n{first}:x:104:104::/nonexistent:/usr/sbin/nologin\n"
            )),
            "{passwd}"
        );
        assert!(group.contains(&format!("\n{first}:x:104:\n")), "{group}");
        assert!(
            passwd.contains(&format!(
                "\n{}:x:",
                atomos_config::accounts::RESOLVER_FRONT.name
            )),
            "{passwd}"
        );
        // The router's resolver account, by the name its ruleset says.
        assert!(read("passwd").contains(&format!(
            "\n{}:x:103:103:",
            atomos_config::filtering::RESOLVER_ACCOUNT
        )));
        assert_eq!(
            atomos_config::accounts::fixed(atomos_config::accounts::Kind::Group)
                .find(|(name, _)| *name == "nogroup"),
            Some(("nogroup", NOGROUP))
        );

        // No package that makes one: atomos's own alone, from 101 on.
        let mut none = Rootfs::new();
        accounts(&mut none, &["coreutils"]).expect("written");
        let alone = String::from_utf8(
            none.read(&format!("{ACCOUNTS}/passwd"))
                .expect("written")
                .to_vec(),
        )
        .expect("text");
        assert_eq!(alone.lines().count(), own.len(), "{alone}");
        assert!(
            alone.starts_with(&format!(
                "{first}:x:101:101::/nonexistent:/usr/sbin/nologin\n"
            )),
            "{alone}"
        );

        // Where the tests add them from.
        assert_eq!(
            ACCOUNTS.trim_start_matches('/'),
            atomos_testkit::oracle::ACCOUNTS
        );

        // Where the tree holds a directory at the file's name: refused.
        let mut occupied = Rootfs::new();
        occupied
            .directory(&format!("{ACCOUNTS}/passwd"), 0o755, Owner::ROOT)
            .expect("made");
        assert!(matches!(
            accounts(&mut occupied, &["unbound"]),
            Err(Error::Accounts(_))
        ));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_tree_is_written_with_its_permissions_its_links_and_none_of_its_owners() {
        let entries = BTreeMap::from([
            ("etc".to_owned(), Entry::directory(0o755)),
            // Read-only, with what is beneath it written all the same.
            ("etc/kept".to_owned(), Entry::directory(0o500)),
            (
                "etc/kept/program".to_owned(),
                Entry::file("#!/bin/sh\n", 0o4755).owned_by(Owner {
                    uid: 1000,
                    gid: 1000,
                }),
            ),
            (
                "etc/kept/again".to_owned(),
                Entry {
                    content: Content::HardLink("etc/kept/program".to_owned()),
                    ..Entry::file("", 0o644)
                },
            ),
            (
                "etc/link".to_owned(),
                Entry {
                    content: Content::Symlink("kept/program".to_owned()),
                    ..Entry::file("", 0o777)
                },
            ),
        ]);
        let tree = Rootfs::seeded(entries).expect("a tree");
        let directory = directory();
        let root = directory.path().join("root");
        written(&tree, &root).expect("written");
        let mode = |path: &str| {
            std::fs::symlink_metadata(root.join(path))
                .expect("there")
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("etc/kept"), 0o700, "the runner's to remove");
        assert_eq!(mode("etc/kept/program"), 0o755, "never set-user-ID");
        assert_eq!(
            std::fs::read(root.join("etc/kept/again")).expect("linked"),
            b"#!/bin/sh\n"
        );
        assert_eq!(
            std::os::unix::fs::MetadataExt::nlink(
                &std::fs::metadata(root.join("etc/kept/program")).expect("there")
            ),
            2
        );
        assert_eq!(
            std::fs::read_link(root.join("etc/link")).expect("a link"),
            Path::new("kept/program")
        );

        // Where it cannot be written: a file stands where the root would be.
        let blocked = directory.path().join("blocked");
        std::fs::write(&blocked, "").expect("written");
        assert!(matches!(
            written(&tree, &blocked),
            Err(Error::File {
                doing: "making",
                ..
            })
        ));
    }

    /// A face, as its project publishes it.
    const FACE: &[u8] = b"a face, as its project publishes it";

    /// [`FACE`]'s SHA-256, as `sha256sum` says it.
    const FACE_SHA256: &str = "9f434735fcc45c74db146a93b370360749b8b05e3be2c0a9003b5419c243d1df";

    /// The face as its file in its release's archive.
    const ENTRY: atomos_modulekit::download::Entry = atomos_modulekit::download::Entry {
        name: "AFace/unhinted/a-face.ttf",
        size: 35,
        sha256: FACE_SHA256,
    };

    /// A release's ZIP holding `face` as [`ENTRY`]'s name, beside its
    /// licence: its bytes, and its pin as its module writes it.
    fn released(face: &[u8]) -> (Vec<u8>, atomos_modulekit::download::Wanted) {
        use atomos_archive::zip::{Header, Writer};
        let mut writer = Writer::new(std::io::Cursor::new(Vec::new())).expect("a writer");
        for (name, data) in [(ENTRY.name, face), ("AFace/OFL.txt", &b"the licence"[..])] {
            writer
                .put(
                    &Header::file(name),
                    &mut &data[..],
                    u64::try_from(data.len()).expect("small"),
                )
                .expect("written");
        }
        let bytes = writer.finish().expect("finished").into_inner();
        let sha256 =
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)).leak();
        let wanted = atomos_modulekit::download::Wanted {
            name: "a-face",
            template: "https://faces.example/AFace-v1.zip",
            most: u64::try_from(bytes.len()).expect("small"),
            sha256: Some(sha256),
            git: None,
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        (bytes, wanted)
    }

    #[test]
    fn the_image_s_own_files_are_laid_beside_the_packages_held_to_their_pins() {
        // Requirement: the list pins the archives of the image's own files,
        // each as its module pins it, and the environment holds each file
        // of one where the image has it, with the written files as they
        // are; a list that pins none lays none, and what pins them names the
        // directory; an archive that is not what it pins is neither pinned
        // nor laid. Technique: partition. Oracle: specification (decision
        // 0077; roadmap M22.462; the coordinator's ruling of 2026-12-30).
        assert_eq!(
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(FACE)),
            FACE_SHA256
        );
        let (zip, wanted) = released(FACE);
        let own = [
            Own::Fetched("/usr/share/fonts/noto/a-face.ttf".to_owned(), wanted, ENTRY),
            Own::Written(
                "/etc/fonts/conf.d/56-order.conf".to_owned(),
                b"<order/>\n".to_vec(),
            ),
        ];
        let served = |url: &str, most: u64| {
            if url == wanted.template {
                Ok(zip.clone())
            } else {
                archive(url, most)
            }
        };
        let listing = workspace("greeting\n");
        let owned = Owned {
            files: &own,
            fetcher: &served,
            place: listing.path(),
        };
        let lock = pin(
            listing.path(),
            &registry(true),
            (&served, &Mirrors::network()),
            then(),
            owned,
        )
        .expect("pinned");
        let face_pin = lock.download("a-face").expect("the download pinned");
        assert_eq!(
            (
                face_pin.pin.url.as_str(),
                face_pin.pin.sha256.as_str(),
                face_pin.pin.size
            ),
            (wanted.template, wanted.sha256.expect("pinned"), wanted.most)
        );
        let listed = listing.path().join(LOCK);
        let into = directory();
        let laid =
            lay(&listed, into.path(), (&served, &Mirrors::network()), owned).expect("laid out");
        assert_eq!(
            std::fs::read(laid.join("usr/share/fonts/noto/a-face.ttf")).expect("laid"),
            FACE
        );
        assert_eq!(
            std::fs::read(laid.join("etc/fonts/conf.d/56-order.conf")).expect("laid"),
            b"<order/>\n"
        );
        assert!(
            !laid.join("AFace").exists() && !laid.join("usr/share/fonts/noto/OFL.txt").exists(),
            "the archive's other files are not laid"
        );
        let bare = directory();
        let without = lay(
            &listed,
            bare.path(),
            (&served, &Mirrors::network()),
            none(bare.path()),
        )
        .expect("laid out");
        assert_ne!(
            laid.file_name(),
            without.file_name(),
            "what pins the image's own names the directory"
        );
        // A list that pins no download of the image's own: none is laid
        // and none fetched, the written file still is.
        let (unpinned, _) = pinned();
        let elsewhere = directory();
        let laid = lay(
            &unpinned.path().join(LOCK),
            elsewhere.path(),
            (&archive, &Mirrors::network()),
            Owned {
                files: &own,
                fetcher: &archive,
                place: listing.path(),
            },
        )
        .expect("laid out");
        assert!(!laid.join("usr/share/fonts/noto/a-face.ttf").exists());
        assert!(laid.join("etc/fonts/conf.d/56-order.conf").is_file());
        neither_laid_nor_pinned_forged(&listed, wanted.template, &own);
    }

    /// The image's `own`, one of them a file of an archive fetched from
    /// `template` as other bytes than it pins -- another archive, and one
    /// of the same digest's name holding another face: the list at `listed`
    /// lays none of it, and a list pinned anew pins none of it.
    fn neither_laid_nor_pinned_forged(listed: &Path, template: &str, own: &[Own]) {
        let (other, _) = released(b"another face, as somebody else made it");
        let place = directory();
        let forged = |url: &str, most: u64| {
            if url == template {
                Ok(other.clone())
            } else {
                archive(url, most)
            }
        };
        let refused = directory();
        let Err(Error::Own { path, .. }) = lay(
            listed,
            refused.path(),
            (&forged, &Mirrors::network()),
            Owned {
                files: own,
                fetcher: &forged,
                place: place.path(),
            },
        ) else {
            panic!("an archive that is not what it pins: refused");
        };
        assert_eq!(path, "/usr/share/fonts/noto/a-face.ttf");
        assert_eq!(
            std::fs::read_dir(refused.path()).expect("read").count(),
            0,
            "nothing laid"
        );
        let forging = workspace("greeting\n");
        let Err(Error::Own { path, .. }) = pin(
            forging.path(),
            &registry(true),
            (&forged, &Mirrors::network()),
            then(),
            Owned {
                files: own,
                fetcher: &forged,
                place: place.path(),
            },
        ) else {
            panic!("an archive that is not what it pins: not pinned");
        };
        assert_eq!(path, "/usr/share/fonts/noto/a-face.ttf");
        // The archive it pins, but another file wanted of it: refused by
        // the file's own SHA-256, though the archive is the one pinned.
        let (zip, wanted) = released(FACE);
        let served = |url: &str, most: u64| {
            if url == wanted.template {
                Ok(zip.clone())
            } else {
                archive(url, most)
            }
        };
        let elsewhere = [Own::Fetched(
            "/usr/share/fonts/noto/a-face.ttf".to_owned(),
            wanted,
            atomos_modulekit::download::Entry {
                sha256: "0000000000000000000000000000000000000000000000000000000000000000",
                ..ENTRY
            },
        )];
        let Err(Error::Own { why, .. }) = pin(
            workspace("greeting\n").path(),
            &registry(true),
            (&served, &Mirrors::network()),
            then(),
            Owned {
                files: &elsewhere,
                fetcher: &served,
                place: place.path(),
            },
        ) else {
            panic!("a file that is not what its module pins: not pinned");
        };
        assert!(why.contains(FACE_SHA256), "{why}");
    }

    #[test]
    fn an_own_download_without_its_sha256_or_a_file_that_cannot_be_laid_is_refused() {
        // Requirement: the list pins none of the image's own downloads it
        // cannot hold to a SHA-256, and the environment lays none of its
        // own files over what is in their way -- each refused naming the
        // file. Technique: error guessing. Oracle: specification (decision
        // 0077; roadmap M22.462).
        let wanted = atomos_modulekit::download::Wanted {
            name: "a-face",
            template: "https://faces.example/AFace-v1.zip",
            most: 64,
            sha256: None,
            git: None,
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let unheld = [Own::Fetched(
            "/usr/share/fonts/noto/a-face.ttf".to_owned(),
            wanted,
            ENTRY,
        )];
        // Every address asked: one without the SHA-256 to hold it to is
        // refused before it is fetched.
        let asked = std::sync::Mutex::new(Vec::new());
        let recorded = |url: &str, most: u64| {
            asked.lock().expect("the addresses").push(url.to_owned());
            archive(url, most)
        };
        let listing = workspace("greeting\n");
        let Err(Error::Own { path, url, .. }) = pin(
            listing.path(),
            &registry(true),
            (&recorded, &Mirrors::network()),
            then(),
            Owned {
                files: &unheld,
                fetcher: &recorded,
                place: listing.path(),
            },
        ) else {
            panic!("a download without its SHA-256: not pinned");
        };
        assert_eq!(
            (path.as_str(), url.as_str()),
            ("/usr/share/fonts/noto/a-face.ttf", wanted.template)
        );
        assert_eq!(
            asked
                .lock()
                .expect("the addresses")
                .iter()
                .filter(|asked| asked.as_str() == wanted.template)
                .count(),
            0,
            "never fetched"
        );
        let (listed, _) = pinned();
        let blocked = [
            Own::Written("/etc/fonts/order".to_owned(), b"<order/>\n".to_vec()),
            Own::Written(
                "/etc/fonts/order/56.conf".to_owned(),
                b"<order/>\n".to_vec(),
            ),
        ];
        let into = directory();
        let Err(Error::Own { path, .. }) = lay(
            &listed.path().join(LOCK),
            into.path(),
            (&archive, &Mirrors::network()),
            Owned {
                files: &blocked,
                fetcher: &archive,
                place: listing.path(),
            },
        ) else {
            panic!("a file beneath a file: not laid");
        };
        assert_eq!(path, "/etc/fonts/order/56.conf");
        assert_eq!(
            std::fs::read_dir(into.path()).expect("read").count(),
            0,
            "nothing laid"
        );
    }

    #[test]
    fn the_image_s_own_are_the_desktop_s_faces_and_its_order() {
        // Requirement: the environment's own files are every face a
        // desktop lays, each by its pin, and the order the image writes.
        // Technique: example. Oracle: the fonts library's own lists.
        let own = images_own();
        let faces = atomos_modules::fonts::Shown::ScreenAndDocuments
            .faces()
            .count();
        assert_eq!(own.len(), faces + 1);
        assert!(own.contains(&Own::Written(
            atomos_modules::fonts::ORDER.to_owned(),
            atomos_modules::fonts::order().into_bytes()
        )));
        assert!(own.iter().all(|file| match file {
            Own::Fetched(path, wanted, entry) =>
                path.starts_with(atomos_modules::fonts::DIRECTORY)
                    && wanted.sha256.is_some()
                    && path.ends_with(&format!("/{}", entry.name.rsplit('/').next().unwrap_or(""))),
            Own::Object(path, wanted) =>
                path.starts_with(atomos_modules::fonts::DIRECTORY)
                    && wanted.sha256.is_some()
                    && wanted.git.is_some_and(|object| path.ends_with(&format!(
                        "/{}",
                        object.path.rsplit('/').next().unwrap_or("")
                    ))),
            Own::Written(..) => true,
        }));
        assert!(
            own.iter()
                .any(|file| matches!(file, Own::Object(_, wanted) if *wanted == atomos_modules::fonts::EMOJI.download)),
            "the emoji's face, one object of its repository"
        );
    }

    /// A pkt-line of `data`, as Git's protocol frames one.
    fn packet(data: &[u8]) -> Vec<u8> {
        let mut framed = format!("{:04x}", data.len() + 4).into_bytes();
        framed.extend_from_slice(data);
        framed
    }

    /// A repository on a Git host, as the build's fetcher reaches it by
    /// Git's protocol version 2, serving one blob by its name `named`: the
    /// bytes `served`, which may be another blob's.
    struct Repository {
        named: String,
        served: Vec<u8>,
    }

    impl atomos_engine::pool::Fetcher for Repository {
        fn ahead(&self, _: Vec<atomos_oci::fetch::Wanted>) {}

        fn have(&self, wanted: &atomos_oci::fetch::Wanted) -> Result<std::fs::File, Unfetched> {
            panic!("{} was asked of the pool", wanted.into.display())
        }

        fn exchange(
            &self,
            exchange: &atomos_oci::fetch::Exchange<'_>,
            read: &mut dyn FnMut(&mut dyn std::io::Read) -> Result<(), std::io::Error>,
        ) -> Result<(), Unfetched> {
            let answer = match exchange.body {
                None => [
                    packet(b"version 2\n"),
                    packet(b"ls-refs=unborn\n"),
                    packet(b"fetch=shallow wait-for-done filter\n"),
                    b"0000".to_vec(),
                ]
                .concat(),
                Some((_, body)) => {
                    let want = format!("want {}", self.named);
                    assert!(
                        body.windows(want.len()).any(|line| line == want.as_bytes()),
                        "{want} asked"
                    );
                    let size = u8::try_from(self.served.len()).expect("small");
                    // A blob's header: its kind, 3, and its size in two
                    // bytes of seven and four bits.
                    let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
                    pack.extend_from_slice(&[0xb0 | (size & 0x0f), size >> 4]);
                    pack.extend(
                        atomos_archive_encoder::compressed(
                            atomos_archive_methods::Zlib(6),
                            &self.served,
                        )
                        .expect("zlib"),
                    );
                    let mut trailer = atomos_cryptography::digest::GitHashing::pack();
                    trailer.update(&pack);
                    pack.extend_from_slice(&trailer.finish());
                    [
                        packet(b"packfile\n"),
                        packet(&[&[1][..], &pack].concat()),
                        b"0000".to_vec(),
                    ]
                    .concat()
                }
            };
            read(&mut answer.as_slice()).map_err(|error| {
                Unfetched::Archive(atomos_oci::fetch::Error::NotNamed {
                    url: exchange.url.to_owned(),
                    why: atomos_error::said(&error),
                })
            })
        }
    }

    /// A fetched object's file whose rewinding fails where `rewound` is
    /// false, and whose every read fails.
    struct Unreadable {
        rewound: bool,
    }

    impl std::io::Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the disk went away"))
        }
    }

    impl std::io::Seek for Unreadable {
        fn seek(&mut self, _: std::io::SeekFrom) -> std::io::Result<u64> {
            if self.rewound {
                Ok(0)
            } else {
                Err(std::io::Error::other("no rewinding"))
            }
        }
    }

    /// Verifies: REQ-BUILD-796. Technique: fault-injection. Oracle: specification.
    ///
    /// The object's file read back after its fetch: refused, saying why,
    /// where it cannot be rewound or read; held to the pin where it can.
    #[test]
    fn an_object_s_file_that_cannot_be_read_back_is_refused_saying_why() {
        let pin = atomos_modulekit::download::Pin {
            url: "https://github.com/faces/emoji.git".to_owned(),
            sha256: FACE_SHA256.to_owned(),
            size: u64::try_from(FACE.len()).expect("small"),
        };
        let refused = |why: String| Error::Own {
            path: "/emoji.ttf".to_owned(),
            url: pin.url.clone(),
            why,
        };
        for (rewound, said) in [(false, "no rewinding"), (true, "the disk went away")] {
            let error =
                read_back(&mut Unreadable { rewound }, &pin, &refused).expect_err("not read back");
            assert_eq!(
                atomos_error::said(&error),
                format!("/emoji.ttf, the image's own, at {}: {said}", pin.url)
            );
        }
        let whole = read_back(&mut std::io::Cursor::new(FACE.to_vec()), &pin, &refused);
        assert_eq!(whole.expect("read back"), FACE);
        let other = read_back(
            &mut std::io::Cursor::new(b"another face".to_vec()),
            &pin,
            &refused,
        )
        .expect_err("not the pinned file");
        assert!(
            atomos_error::said(&other).contains("12 bytes with the SHA-256 "),
            "{}",
            atomos_error::said(&other)
        );
    }

    /// Verifies: REQ-BUILD-796. Technique: fault-injection. Oracle: specification.
    ///
    /// The file the emoji's face is fetched into a folder already: refused,
    /// naming why, and the folder as it was.
    #[test]
    fn a_file_that_cannot_be_fetched_into_is_refused_and_left_as_it_was() {
        let mut named = format!("blob {}\0", FACE.len()).into_bytes();
        named.extend_from_slice(FACE);
        let named =
            atomos_hexadecimal::encode(atomos_cryptography::digest::git_object_name(&named));
        let wanted = atomos_modulekit::download::Wanted {
            name: "an-emoji-face",
            template: "https://github.com/faces/emoji.git",
            most: u64::try_from(FACE.len()).expect("small"),
            sha256: Some(FACE_SHA256),
            git: Some(atomos_modulekit::download::GitObject {
                tag: "v1",
                commit: "0123456789abcdef0123456789abcdef01234567",
                path: "fonts/emoji.ttf",
                object: named.clone().leak(),
            }),
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let own = [Own::Object(
            "/usr/share/fonts/noto/emoji.ttf".to_owned(),
            wanted,
        )];
        let host = Repository {
            named,
            served: FACE.to_vec(),
        };
        let listing = workspace("greeting\n");
        let owned = Owned {
            files: &own,
            fetcher: &host,
            place: listing.path(),
        };
        let pinned = atomos_modulekit::download::Pin {
            url: wanted.template.to_owned(),
            sha256: FACE_SHA256.to_owned(),
            size: wanted.most,
        };
        let place = listing
            .path()
            .join(format!("fetching-{}", std::process::id()));
        let blocked = place.join(
            Digest::read(&format!("sha256:{FACE_SHA256}"))
                .expect("a digest")
                .encoded(),
        );
        std::fs::create_dir_all(&blocked).expect("a folder in the file's place");
        let Err(Error::Own { why, .. }) = object_had("/emoji.ttf", (&wanted, &pinned), owned)
        else {
            panic!("a file that cannot be opened is refused");
        };
        assert!(why.contains("directory"), "{why}");
        assert!(blocked.is_dir(), "the folder as it was");
        std::fs::remove_dir(&blocked).expect("the folder removed");
        std::fs::remove_dir(&place).expect("the place removed");
    }

    /// Whether a fetch left a folder of its own in `place`.
    fn fetching_left(place: &Path) -> bool {
        std::fs::read_dir(place).expect("the place").any(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .starts_with("fetching-")
        })
    }

    /// Verifies: REQ-BUILD-796. Technique: partition. Oracle: specification.
    ///
    /// The emoji's face, one object of noto-emoji's repository, is pinned
    /// and laid as its module pins it, fetched by its name alone; another
    /// object under its name, or one of another SHA-256, is neither.
    #[test]
    fn a_file_that_is_one_object_of_a_repository_is_pinned_and_laid_held_to_its_pin() {
        let mut named = format!("blob {}\0", FACE.len()).into_bytes();
        named.extend_from_slice(FACE);
        let named =
            atomos_hexadecimal::encode(atomos_cryptography::digest::git_object_name(&named));
        let wanted = atomos_modulekit::download::Wanted {
            name: "an-emoji-face",
            template: "https://github.com/faces/emoji.git",
            most: u64::try_from(FACE.len()).expect("small"),
            sha256: Some(FACE_SHA256),
            git: Some(atomos_modulekit::download::GitObject {
                tag: "v1",
                commit: "0123456789abcdef0123456789abcdef01234567",
                path: "fonts/emoji.ttf",
                object: named.clone().leak(),
            }),
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        let own = [Own::Object(
            "/usr/share/fonts/noto/emoji.ttf".to_owned(),
            wanted,
        )];
        let host = Repository {
            named: named.clone(),
            served: FACE.to_vec(),
        };
        let listing = workspace("greeting\n");
        let owned = Owned {
            files: &own,
            fetcher: &host,
            place: listing.path(),
        };
        let lock = pin(
            listing.path(),
            &registry(true),
            (&archive, &Mirrors::network()),
            then(),
            owned,
        )
        .expect("pinned");
        let emoji = lock.download("an-emoji-face").expect("the download pinned");
        assert_eq!(
            (
                emoji.pin.url.as_str(),
                emoji.pin.sha256.as_str(),
                emoji.pin.size
            ),
            (wanted.template, FACE_SHA256, wanted.most)
        );
        let listed = listing.path().join(LOCK);
        let into = directory();
        let laid =
            lay(&listed, into.path(), (&archive, &Mirrors::network()), owned).expect("laid out");
        assert_eq!(
            std::fs::read(laid.join("usr/share/fonts/noto/emoji.ttf")).expect("laid"),
            FACE
        );
        assert!(!fetching_left(listing.path()), "nothing of the fetch left");
        // Another blob served under its name: refused by its name.
        let lying = Repository {
            named,
            served: b"a face, as somebody else drew it!!!".to_vec(),
        };
        let refused = directory();
        let Err(Error::Own { path, why, .. }) = lay(
            &listed,
            refused.path(),
            (&archive, &Mirrors::network()),
            Owned {
                files: &own,
                fetcher: &lying,
                place: listing.path(),
            },
        ) else {
            panic!("another object is refused");
        };
        assert_eq!(path, "/usr/share/fonts/noto/emoji.ttf");
        assert!(why.contains("where") && why.contains("was wanted"), "{why}");
        // The object as served, pinned with another SHA-256, or with none.
        for (sha256, said) in [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                format!(
                    "35 bytes with the SHA-256 {FACE_SHA256}, where it is pinned at 35 bytes \
                     with 0000000000000000000000000000000000000000000000000000000000000000"
                ),
            ),
            ("", "a digest".to_owned()),
        ] {
            let pinned = atomos_modulekit::download::Pin {
                url: wanted.template.to_owned(),
                sha256: sha256.to_owned(),
                size: wanted.most,
            };
            let Err(Error::Own { why, .. }) = object_had("/emoji.ttf", (&wanted, &pinned), owned)
            else {
                panic!("{sha256:?} is not the object's");
            };
            assert!(why.contains(&said), "{why}");
        }
    }
}
