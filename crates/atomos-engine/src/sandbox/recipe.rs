// SPDX-License-Identifier: Apache-2.0

//! A recipe's sandbox (roadmap M24.6): one id, a read-only root, one
//! output directory.
//!
//! What a recipe runs is a project's own build system over its official
//! release: `configure`, `make`, `make install DESTDIR=/out`. It builds; it
//! gives nothing away, and owners and modes are data the recipe declares, as
//! Buildroot's `_PERMISSIONS` tables and Nix's normalised outputs have them.
//! So the shape is the established one of hermetic builders -- Nix's sandbox,
//! Bazel's `linux-sandbox`, Guix's daemon:
//!
//! ```text
//!   /          the recipe's root (the toolchain), the builder's own,
//!              read-only, nothing set-ID honoured
//!   /build     its sources, writable, gone once the programs are
//!   /out       empty, writable: what is here afterwards is the result
//!   /tmp       writable, gone with the build
//!   /proc, /dev, /sys   the sandbox's own, as the package path's
//! ```
//!
//! in a user namespace that maps the builder alone ([`super::own`]). Every
//! file the programs make is root's in there and the builder's out here, so
//! a program's `chown` to anybody else is refused by the kernel (`EINVAL`),
//! by construction; and the build reads the result, and takes everything
//! away, with no namespace of its own and no helper.
//!
//! What comes back is read inside, by the first process of the namespace,
//! whose root may read what a program closed to its owner; and held to the
//! recipe's declarations out here ([`declared`]): a set-ID bit or a file
//! capability nobody declared refuses the build, so that a privilege enters
//! a result only as the recipe's own data.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_modulekit::facility::{BUILD_DIRECTORY, Declared, OUTPUT_DIRECTORY, Recipe, Source};
use atomos_modulekit::rootfs::{Content, Entry, Owner};

use super::{Error, MERGED, OrUnavailable as _, RESULT, tree};
use crate::unprivileged::SET_ID;

/// Where in the sandbox's directory a recipe's build is laid: the
/// builder's alone, cleared from out here.
pub(super) const PLACE: &str = "recipe";

/// The recipe's root on disk, in [`PLACE`].
const ROOT: &str = "root";

/// The directories the programs may write, in [`PLACE`], each where it is
/// bound in their root, and its mode there: the build directory, the output
/// directory and `/tmp`, which every compiler writes to.
const WRITABLE: [(&str, &str, u32); 3] = [
    ("build", BUILD_DIRECTORY, 0o755),
    ("out", OUTPUT_DIRECTORY, 0o755),
    ("tmp", "/tmp", 0o1777),
];

/// What the sandbox mounts in a recipe's root besides [`WRITABLE`]: made in
/// it, where missing, before it becomes read-only.
const MOUNTED: [&str; 3] = ["proc", "sys", "dev"];

/// Lay `recipe` down in `place`, as the builder: its root, every mode as it
/// says and every path the builder's own, with the places the sandbox mounts
/// on made in it; its sources in the build directory, each `0644` under
/// the builder's umask; the output directory and `/tmp` empty.
///
/// # Errors
///
/// What could not be written, naming it -- and a place to mount on that the
/// root has as something other than a directory, a link above all, which
/// would put the mount wherever it led.
pub(super) fn laid(place: &Path, recipe: &Recipe<'_>) -> Result<(), std::io::Error> {
    let root = place.join(ROOT);
    let manifest = tree::materialise(recipe.root, &root)?;
    tree::give_modes(&root, &manifest)?;
    for (directory, inside, mode) in WRITABLE {
        let path = place.join(directory);
        std::fs::create_dir(&path)?;
        if directory == "build" {
            sources_laid(&path, recipe.sources)?;
        }
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        mount_point(&root, inside.trim_start_matches('/'))?;
    }
    for inside in MOUNTED {
        mount_point(&root, inside)?;
    }
    std::fs::create_dir(place.join(MERGED))
}

/// Each of `sources` written in `directory` by its one name, mode `0644`
/// whatever the builder's umask -- a recipe that copies a source into its
/// output makes the same image on every machine: refused where a name is
/// not one, or two are the same, which would leave the first unread and the
/// build none the wiser.
fn sources_laid(directory: &Path, sources: &[Source<'_>]) -> Result<(), std::io::Error> {
    let mut named = BTreeSet::new();
    for source in sources {
        let name = one_name(source.name)?;
        if !named.insert(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("two sources are named {name:?}, and one directory holds one of them"),
            ));
        }
        let path = directory.join(name);
        std::fs::write(&path, source.contents)?;
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    }
    Ok(())
}

/// `name`, where it is one name of a file in a directory: no slash, not
/// empty, and neither `.` nor `..`, which would lay a source somewhere else.
fn one_name(name: &str) -> Result<&str, std::io::Error> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("a source is named {name:?}, which is not one name of a file"),
        ));
    }
    Ok(name)
}

/// A directory to mount on at `relative` in `root`, made where missing:
/// [`super::place`]'s refusal of a way there that is not a directory, said
/// as an error of the tree on the way in.
fn mount_point(root: &Path, relative: &str) -> Result<(), std::io::Error> {
    super::place(root, relative)
        .map(drop)
        .map_err(|error| std::io::Error::other(atomos_error::said(&error)))
}

/// The first process of a recipe's namespace: lays the root read-only with
/// the writable directories bound into it, runs the programs, and hands the
/// output directory back through the pipe the build reads.
///
/// # Errors
///
/// [`Error`]: the sandbox could not be laid, a program failed -- and then
/// nothing is read back -- or the output holds what an image cannot carry.
pub(super) fn first_process(work: &Path, commands: &[u8]) -> Result<(), Error> {
    let at = |source| Error::Io {
        path: work.display().to_string(),
        source,
    };
    // What the programs make, as every image's: the builder's umask is not
    // the recipe's.
    let _previous_mask =
        atomos_syscall::process::umask(atomos_syscall::fs::Mode::from_raw_mode(0o022));
    let place = work.join(PLACE);
    let result = std::fs::File::create(work.join(RESULT)).map_err(at)?;
    let merged = mount(&place)?;
    let ran = super::run_the_programs(work, commands);
    #[cfg(coverage)]
    super::coverage::copied_out(
        &merged.join("dev"),
        std::env::var_os(super::PROFILE).as_deref(),
    );
    #[cfg(not(coverage))]
    let _ = merged;
    ran?;
    // Read where it is on disk, never through the root the programs had:
    // every one of them has ended with their namespace, and nothing of
    // theirs is mounted there.
    let output = tree::read_output(&place.join("out")).map_err(at)?;
    super::hand_back(&result, &output, &[]).map_err(at)
}

/// The programs' root in `place`: the recipe's root bound read-only, the
/// writable directories bound into it, and the sandbox's own `/sys` and
/// `/dev`, as the package path lays them. Answers where it is.
fn mount(place: &Path) -> Result<PathBuf, Error> {
    use atomos_syscall::mount::{MountFlags, MountPropagationFlags};

    // Nothing mounted from here on reaches back out to the build machine's
    // mount table.
    atomos_syscall::mount::mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .or_unavailable("the sandbox's mounts could not be made its own")?;
    let merged = place.join(MERGED);
    bound(
        &place.join(ROOT),
        &merged,
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
    )?;
    for (directory, inside, _) in WRITABLE {
        bound(
            &place.join(directory),
            &merged.join(inside.trim_start_matches('/')),
            MountFlags::NOSUID | MountFlags::NODEV,
        )?;
    }
    super::system::a_sys_of_its_own(&merged.join("sys"))?;
    let dev = merged.join("dev");
    super::a_dev_of_its_own(&dev)?;
    #[cfg(coverage)]
    super::coverage::mounted_in(&dev)?;
    Ok(merged)
}

/// `source` bound at `target`, then made `flags` there besides what the
/// mount it came from has and a namespace may not take away (`mount(2)`,
/// "locked" flags): a bind takes none of them by itself.
fn bound(
    source: &Path,
    target: &Path,
    flags: atomos_syscall::mount::MountFlags,
) -> Result<(), Error> {
    let what = |doing: &str| {
        format!(
            "{} could not be {doing} {}",
            source.display(),
            target.display()
        )
    };
    atomos_syscall::mount::mount_bind(source, target).or_unavailable(what("bound at"))?;
    let carried = atomos_syscall::fs::statvfs(target)
        .or_unavailable(what("asked how it is mounted at"))?
        .f_flag;
    atomos_syscall::mount::mount_remount_bind(target, flags | carried).or_unavailable(what(
        "made read-only, or without set-ID files and devices, at",
    ))
}

/// `output`, what the programs left by path, every path root's, given the
/// owners and modes `declared` says, by path: refused where a file is
/// set-ID or anything carries a file capability without a declaration, or a
/// declaration names a path the programs did not make.
///
/// A file of more than one name is declared by its first name, the one the
/// result holds it at, and its other names say what was declared of it: they
/// are one file. A set-group-ID directory is no privilege -- only which
/// group what is made in it is given, and every group in a result is root's
/// unless declared.
///
/// # Errors
///
/// [`Error::Unmade`] for a declaration of nothing, [`Error::DeclaredTwice`]
/// for a path declared twice, [`Error::DeclaredLink`] for one of another
/// name of a file, [`Error::DeclaredSetId`] for a file declared set-ID --
/// no file of an image raises a privilege, a recipe's no more than a
/// package's (decision 0325), and a set-ID bit a program set itself is gone
/// before this, said path by path -- and [`Error::Capability`] for a file
/// capability.
pub(super) fn declared(
    mut output: Vec<(String, Entry)>,
    declared: &BTreeMap<String, Declared>,
) -> Result<Vec<(String, Entry)>, Error> {
    let mut by_path: BTreeMap<&str, Declared> = BTreeMap::new();
    for (path, one) in declared {
        let path = path.trim_start_matches('/');
        if by_path.insert(path, *one).is_some() {
            return Err(Error::DeclaredTwice {
                path: path.to_owned(),
            });
        }
    }
    let mut declared = by_path;
    for (path, entry) in &mut output {
        if entry.xattrs.contains_key(CAPABILITY) {
            return Err(Error::Capability { path: path.clone() });
        }
        match (&entry.content, declared.remove(path.as_str())) {
            (Content::HardLink(first), Some(_)) => {
                return Err(Error::DeclaredLink {
                    path: path.clone(),
                    first: first.clone(),
                });
            }
            (content, Some(Declared { mode, .. }))
                if !matches!(content, Content::Directory) && mode & SET_ID != 0 =>
            {
                return Err(Error::DeclaredSetId {
                    path: path.clone(),
                    what: set_id_bits(mode),
                });
            }
            (_, Some(Declared { owner, mode })) => {
                entry.owner = owner;
                entry.mode = mode & 0o7777;
            }
            (_, None) => {}
        }
    }
    if let Some(path) = declared.into_keys().next() {
        return Err(Error::Unmade {
            path: path.to_owned(),
        });
    }
    let files: BTreeMap<String, (Owner, u32)> = output
        .iter()
        .filter(|(_, entry)| matches!(entry.content, Content::File(_)))
        .map(|(path, entry)| (path.clone(), (entry.owner, entry.mode)))
        .collect();
    for (_, entry) in &mut output {
        if let Content::HardLink(first) = &entry.content
            && let Some(&(owner, mode)) = files.get(first)
        {
            entry.owner = owner;
            entry.mode = mode;
        }
    }
    Ok(output)
}

/// The attribute a file's capabilities are kept in (`capabilities(7)`).
const CAPABILITY: &str = "security.capability";

/// The set-ID bits of `mode`, in words.
const fn set_id_bits(mode: u32) -> &'static str {
    match mode & SET_ID {
        0o4000 => "set-user-ID",
        0o2000 => "set-group-ID",
        _ => "set-user-ID and set-group-ID",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::facility::{Declared, Source};
    use atomos_modulekit::rootfs::{Content, Entry, Owner};

    use super::{Error, declared};

    /// A source is laid by one name in the build directory, and a name that
    /// would lay it elsewhere is refused (requirement M24.6, one build
    /// directory; technique: boundary values of a path's parts; oracle:
    /// `path_resolution(7)`'s `.`, `..` and `/`).
    #[test]
    fn a_source_is_one_name_in_the_build_directory() {
        assert_eq!(
            super::one_name("zfs-2.4.5.tar.gz").expect("one name"),
            "zfs-2.4.5.tar.gz"
        );
        for refused in ["", ".", "..", "../out/x", "sub/file"] {
            let error = super::one_name(refused).expect_err(refused);
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidInput,
                "{refused:?}"
            );
            assert!(
                atomos_error::said(&error).contains("not one name of a file"),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    /// Sources are laid each by its name, and two of one name refuse the
    /// build rather than one quietly replacing the other (technique: error
    /// guessing; oracle: the contents on disk, and the name said).
    #[test]
    fn two_sources_of_one_name_are_refused() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-sources-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let source = |name, contents| Source { name, contents };
        super::sources_laid(at, &[source("a.c", b"a"), source("b.c", b"b")]).expect("laid");
        let refused = super::sources_laid(at, &[source("c.c", b"c"), source("c.c", b"other")])
            .expect_err("two of one name");
        assert_eq!(std::fs::read(at.join("a.c")).expect("laid"), b"a");
        assert_eq!(std::fs::read(at.join("c.c")).expect("the first"), b"c");
        assert_eq!(
            refused.to_string(),
            "two sources are named \"c.c\", and one directory holds one of them"
        );
        let refused = super::sources_laid(at, &[source("../x", b"x")]).expect_err("not one name");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        let mode = std::fs::metadata(at.join("a.c"))
            .map(|found| std::os::unix::fs::PermissionsExt::mode(&found.permissions()) & 0o7777);
        assert_eq!(mode.expect("laid"), 0o644, "the mode, not the umask's");
    }

    /// What a recipe's programs leave: a program, and a file at
    /// `usr/bin/elevates` of `mode`.
    fn made(mode: u32) -> Vec<(String, Entry)> {
        vec![
            ("usr/bin/elevates".to_owned(), Entry::file("ELF", mode)),
            ("usr/bin/tool".to_owned(), Entry::file("ELF", 0o755)),
        ]
    }

    /// One declaration, of `path`.
    fn declaring(path: &str, owner: Owner, mode: u32) -> BTreeMap<String, Declared> {
        BTreeMap::from([(path.to_owned(), Declared { owner, mode })])
    }

    /// A declaration gives the path its owner and mode, and nothing else
    /// changes (requirement M24.6, owners and modes as data; technique:
    /// example; oracle: the declaration itself).
    #[test]
    fn a_declared_owner_and_mode_are_what_the_result_says() {
        let result = declared(
            made(0o755),
            &declaring("/usr/bin/elevates", Owner::user(0, 42), 0o101_750),
        )
        .expect("declared");
        assert_eq!(result[0].1.owner, Owner::user(0, 42));
        assert_eq!(result[0].1.mode, 0o1750, "permission and sticky bits alone");
        assert_eq!((result[1].1.owner, result[1].1.mode), (Owner::ROOT, 0o755));
    }

    /// A file declared set-user-ID or set-group-ID refuses the build, as
    /// no file of an image raises a privilege (decision 0325); a directory
    /// declared set-group-ID or sticky keeps its bits, which raise nothing --
    /// the group is handed on to what is made in it. Technique: equivalence
    /// classes of the bits and the kind. Oracle: decision 0325 and its
    /// `laid`, which keeps a directory's mode whole.
    #[test]
    fn a_file_declared_set_id_is_refused_and_a_directory_keeps_its_bits() {
        for (mode, what) in [
            (0o4755, "set-user-ID"),
            (0o2755, "set-group-ID"),
            (0o6755, "set-user-ID and set-group-ID"),
        ] {
            let refused = declared(
                made(0o755),
                &declaring("usr/bin/elevates", Owner::ROOT, mode),
            )
            .expect_err("declared set-ID");
            assert!(
                matches!(&refused, Error::DeclaredSetId { path, what: said }
                    if path == "usr/bin/elevates" && *said == what),
                "{refused:?}"
            );
            let said = atomos_error::said(&refused);
            assert!(
                said.contains("no file of an image raises a privilege"),
                "{said}"
            );
        }
        let directories = vec![
            ("var/mail".to_owned(), Entry::directory(0o755)),
            ("var/tmp".to_owned(), Entry::directory(0o1777)),
        ];
        let mut declarations = declaring("var/mail", Owner::user(0, 8), 0o2775);
        declarations.extend(declaring("var/tmp", Owner::ROOT, 0o1777));
        let kept = declared(directories, &declarations).expect("no privilege");
        assert_eq!((kept[0].1.mode, kept[1].1.mode), (0o2775, 0o1777));
        assert_eq!(kept[0].1.owner, Owner::user(0, 8));
    }

    /// A file of two names is declared by its first, and its other name
    /// says what was declared; a declaration of the other name is refused,
    /// and a set-ID bit declared for the file is judged at the file (requirement M24.6;
    /// technique: equivalence classes of a hard link's two names; oracle:
    /// one inode has one owner and one mode, `link(2)`).
    #[test]
    fn a_file_of_two_names_is_declared_by_its_first() {
        let named_twice = |mode| {
            vec![
                ("usr/bin/elevates".to_owned(), Entry::file("ELF", mode)),
                (
                    "usr/bin/elevates-too".to_owned(),
                    Entry {
                        content: Content::HardLink("usr/bin/elevates".to_owned()),
                        ..Entry::file("", mode)
                    },
                ),
            ]
        };
        let result = declared(
            named_twice(0o755),
            &declaring("/usr/bin/elevates", Owner::user(0, 42), 0o750),
        )
        .expect("declared by its first name");
        assert_eq!(
            (result[0].1.owner, result[0].1.mode),
            (Owner::user(0, 42), 0o750)
        );
        assert_eq!(
            (result[1].1.owner, result[1].1.mode),
            (Owner::user(0, 42), 0o750)
        );

        let refused = declared(
            named_twice(0o755),
            &declaring("/usr/bin/elevates", Owner::ROOT, 0o4750),
        )
        .expect_err("declared set-ID");
        assert!(
            matches!(&refused, Error::DeclaredSetId { path, .. } if path == "usr/bin/elevates"),
            "judged at the file: {refused:?}"
        );
        let refused = declared(
            named_twice(0o755),
            &declaring("usr/bin/elevates-too", Owner::ROOT, 0o755),
        )
        .expect_err("the other name");
        assert_eq!(
            refused.to_string(),
            "the recipe declares an owner and mode for /usr/bin/elevates-too, which is another \
             name of /usr/bin/elevates: one file has one owner and one mode, declared by its \
             first name"
        );
    }

    /// A file capability is refused whether or not its path is declared: a
    /// declaration carries an owner and a mode, never a capability
    /// (requirement M24.6; technique: example; oracle: [`Declared`]'s two
    /// fields).
    #[test]
    fn a_file_capability_is_refused_declared_or_not() {
        let pinger = vec![(
            "usr/bin/pinger".to_owned(),
            Entry::file("ELF", 0o755).with_xattr("security.capability", [1, 0, 0, 2]),
        )];
        let refused = declared(pinger, &declaring("/usr/bin/pinger", Owner::ROOT, 0o755))
            .expect_err("a capability");
        assert!(
            matches!(&refused, Error::Capability { path } if path == "usr/bin/pinger"),
            "{refused:?}"
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains("which a recipe cannot declare"), "{said}");
    }

    /// One path declared twice, with and without its leading slash, refuses
    /// the build rather than one declaration quietly winning (requirement
    /// M24.6; technique: equivalence of two spellings; oracle: the path
    /// said).
    #[test]
    fn a_path_declared_twice_is_refused() {
        let mut twice = declaring("/usr/bin/elevates", Owner::ROOT, 0o755);
        twice.insert(
            "usr/bin/elevates".to_owned(),
            Declared {
                owner: Owner::ROOT,
                mode: 0o4755,
            },
        );
        let refused = declared(made(0o755), &twice).expect_err("declared twice");
        assert_eq!(
            refused.to_string(),
            "the recipe declares /usr/bin/elevates twice, and a path has one owner and one mode"
        );
    }

    /// A declaration of a path the programs did not make refuses the build,
    /// naming it (requirement M24.6; technique: error guessing; oracle: the
    /// path declared).
    #[test]
    fn a_declaration_of_nothing_is_refused() {
        let refused = declared(
            made(0o755),
            &declaring("/usr/bin/missing", Owner::ROOT, 0o755),
        )
        .expect_err("nothing there");
        assert_eq!(
            refused.to_string(),
            "the recipe declares an owner and mode for /usr/bin/missing, and its programs made \
             nothing there"
        );
    }
}
