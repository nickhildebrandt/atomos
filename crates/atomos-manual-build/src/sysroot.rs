// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask sysroot`: atomos's sysroot, laid from the build facility's
//! own results and pinned by them (`atomos-sysroot`, roadmap M24.8).
//!
//! - **Laid** (`cargo xtask sysroot lay`, which `cargo xtask setup`, every run
//!   of the CI's driver and every release build run before they compile, where
//!   the program `atomos-sysroot-check` found the sysroot not its pins): a
//!   sysroot that is every component's pin already is left as it is, and that
//!   costs a read of its files and nothing else. Otherwise a component laid as
//!   its pin is carried over from it, and each other component's recipe is
//!   asked of the facility -- OpenZFS's userland from
//!   `atomos_modules::zfs::userland`, the step an image's build runs -- its
//!   result taken from the step store where an earlier build kept it under its
//!   key, and built otherwise, in an environment held to the lock list
//!   [`LOCK`]. What it made of the sysroot's paths
//!   (`atomos_sysroot::is_development`) is held to the pin, and the sysroot
//!   laid whole; other bytes than the pin's are refused, under another step
//!   key than the pin's as a pin of an older recipe, under its own as a
//!   build that is not reproducible (`atomos_sysroot::laid::lay`). The
//!   bytes decide and the key only explains, because the bytes compared are
//!   always those of the step key of the tree at hand: the store is asked
//!   under the key the recipe computes, never under the pin's, so a recipe
//!   that changed is built once under its own key and compared, and the
//!   pin's bytes kept under the pin's key never stand in for it. What is
//!   not asked of the facility at all is a component already laid as its
//!   pin: the sysroot's own files, carried over or left as they are.
//! - **Pinned** (`cargo xtask sysroot pin`): every component built against
//!   the lock list's state of the archive -- the archive as it is now where
//!   the list has none, or a component no environment of it -- and the lock
//!   list and every component's pin written from what was laid and made,
//!   the pin with the step key it was built under: their diff is the
//!   review. The pins it replaces are not read, so that a pin of a format
//!   or recipe of before is made anew.
//!
//! Each component has its own recipe, pin, key and environment, named
//! `sysroot-<component>` in the lock list: a component added builds that
//! component alone, and every other is carried over as it is laid.
//!
//! The store, the packages and the sandboxes are the ones `atomos build`
//! uses (`atomos_engine::store::under`): a result kept by an image's build
//! on this machine serves the sysroot, and the sysroot's an image's, where
//! their keys are one -- where the image's lock list gives the environment
//! the packages [`LOCK`] gives it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::standalone::{self, Means};
use atomos_modulekit::facility::Kept;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_output::Output;
use atomos_sysroot::laid::{self, Made};
use atomos_sysroot::pin::Pin;

/// The lock list the components' environments are held to, beneath the
/// workspace.
pub(crate) const LOCK: &str = "ci/sysroot.lock";

/// What the lock list names the environments, where a project's names an
/// image.
pub(crate) const IMAGE: &str = "sysroot";

/// Where the components' pins are, beneath the workspace: the crate that
/// checks them carries them.
pub(crate) const PINS: &str = "crates/atomos-sysroot/data";

/// Why the sysroot was not laid or pinned.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The sysroot is named by no variable.
    #[error(
        "{} is not set: `.cargo/config.toml` names the sysroot, and cargo sets it for what it runs",
        atomos_sysroot::VARIABLE
    )]
    Unnamed,
    /// A pin does not read.
    #[error(transparent)]
    Pins(#[from] atomos_sysroot::Unlinkable),
    /// A pin names a component this program builds none of.
    #[error("the pin of {0} names a component this program has no recipe for")]
    Unbuilt(String),
    /// A pin names another release than the recipe builds.
    #[error(
        "the pin of {component} is of {pinned}, and its recipe builds {built}: `cargo xtask \
         sysroot pin` pins what it builds"
    )]
    Release {
        /// The component.
        component: String,
        /// The release the pin names.
        pinned: String,
        /// The release the recipe builds.
        built: &'static str,
    },
    /// A file of the workspace could not be read or written.
    #[error("{doing} {}", path.display())]
    File {
        /// What was being done.
        doing: &'static str,
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The lock list does not read.
    #[error("{LOCK}")]
    Lock(#[source] atomos_engine::lock::Error),
    /// Where this user's store is, nothing says.
    #[error("neither XDG_CACHE_HOME nor HOME says where this user's store of build results is")]
    Homeless,
    /// The store could not be opened.
    #[error("the store at {}: {why}", path.display())]
    Store {
        /// Where.
        path: PathBuf,
        /// What it said.
        why: String,
    },
    /// The build sandbox could not be made.
    #[error("the build sandbox")]
    Sandbox(#[source] atomos_engine::sandbox::Error),
    /// The facility could not build the component.
    #[error("building the sysroot's {component}")]
    Built {
        /// The component.
        component: &'static str,
        /// What the facility said.
        #[source]
        source: standalone::Error,
    },
    /// What the facility made is a path the sysroot cannot hold.
    #[error("the facility's {component} made {path}, which is no file or link of a sysroot")]
    Unholdable {
        /// The component.
        component: &'static str,
        /// The path.
        path: String,
    },
    /// The sysroot could not be laid.
    #[error(transparent)]
    Laid(#[from] laid::Unlaid),
}

/// A recipe, as the facility is asked for it: the step whose tree an image
/// installs -- OpenZFS's userland, `atomos_modules::zfs::userland`, first.
pub(crate) type Recipe<'a> = &'a (
        dyn Fn(
    &dyn atomos_modulekit::facility::Facility,
) -> Result<Kept, atomos_modulekit::module::Error>
            + Sync
    );

/// A component of the sysroot as this program lays it: its name, which its
/// pin and its environment in the lock list are named by, the release its
/// recipe builds, and the recipe. A further library is a further component:
/// its own recipe, pin and key, and nothing laid before is built again.
#[derive(Clone, Copy)]
pub(crate) struct Component<'a> {
    /// Its name.
    pub name: &'static str,
    /// The release its recipe builds.
    pub release: &'static str,
    /// The recipe.
    pub recipe: Recipe<'a>,
    /// How much its recipe's programs may write (Q-308): the room of the
    /// step that builds it in an image.
    pub room: atomos_modulekit::room::Room,
}

/// What a laying or a pinning runs with: the modules, the store's root, how
/// files are fetched, and the components.
#[derive(Clone, Copy)]
pub(crate) struct With<'a> {
    /// The modules, whose package module says which archive environments are
    /// laid from.
    pub registry: &'a atomos_modulekit::registry::Registry,
    /// Where this user's store, packages and sandboxes are: none where
    /// nothing says, which only a component that has to be built needs.
    pub store: Option<&'a Path>,
    /// Fetching a file of at most so many bytes.
    pub download: &'a atomos_engine::run::Download<'a>,
    /// Where the build machine reaches Debian's archives
    /// ([`crate::oracles::mirrors`]).
    pub mirrors: &'a atomos_engine::mirror::Mirrors,
    /// What has a file of a known hash.
    pub files: &'a dyn atomos_engine::pool::Fetcher,
    /// The components, in the order they are built.
    pub components: &'a [Component<'a>],
}

/// The sysroot `ATOMOS_SYSROOT` names, as `.cargo/config.toml` sets it for
/// every program cargo runs.
pub(crate) fn named() -> Result<PathBuf, Error> {
    std::env::var_os(atomos_sysroot::VARIABLE)
        .filter(|named| !named.is_empty())
        .map(PathBuf::from)
        .ok_or(Error::Unnamed)
}

/// The sysroot at `root` laid for the workspace at `workspace`, unless it
/// is every one of `pins` already -- `atomos_sysroot::components`, the
/// pins it carries: whether it was laid now. A component laid as its pin is
/// carried over as it is; only the others are asked of the facility.
///
/// # Errors
///
/// [`Error`]: a pin of no component or of another release, the lock list,
/// the store, the sandbox, a build, or a result other than pinned.
pub(crate) fn lay(
    (workspace, root): (&Path, &Path),
    pins: &[Pin],
    with: &With<'_>,
    output: &Output,
) -> Result<bool, Error> {
    let components = released(pins, with.components)?;
    let stale: Vec<Option<laid::Stale>> = pins
        .iter()
        .map(|pin| laid::check(root, pin).err())
        .collect();
    if stale.iter().all(Option::is_none) {
        output.note(&format!(
            "the sysroot at {} is every component's pin",
            root.display()
        ));
        return Ok(false);
    }
    let lock = read_lock(workspace)?;
    // Each component's result, with the step key it was made under: one
    // carried over is the pin's own, laid under its key.
    let mut made = Vec::with_capacity(components.len());
    for ((component, pin), stale) in components.into_iter().zip(pins).zip(stale) {
        let Some(stale) = stale else {
            output.note(&format!(
                "{} {}: carried over as it is laid",
                component.name, component.release
            ));
            made.push((
                laid::taken(root, pin).map_err(laid::Unlaid::from)?,
                pin.step_address,
            ));
            continue;
        };
        output.note(&format!(
            "laying {}: {}",
            component.name,
            atomos_error::said(&stale)
        ));
        let locking = Locking {
            lock: lock.clone(),
            at: Some(workspace.join(LOCK)),
            image: image(component),
            mode: Mode::Held,
        };
        let built = built(&locking, component, with)?;
        said(component, &built.made, output);
        made.push((
            development(component.name, &built.made.tree)?,
            built.made.address,
        ));
    }
    let laying: Vec<Made<'_>> = pins
        .iter()
        .zip(&made)
        .map(|(pin, (made, key))| Made {
            pin,
            made,
            step_address: *key,
        })
        .collect();
    laid::lay(root, &laying)?;
    output.note(&format!("laid the sysroot at {}", root.display()));
    Ok(true)
}

/// Every component built against the lock list's state of the archive --
/// the archive as it is now, where the list has none -- and laid at `root`:
/// the lock list and every component's pin written in the workspace at
/// `workspace`.
///
/// # Errors
///
/// As [`lay`]; a pin the reader would refuse; a file of the workspace not
/// written.
pub(crate) fn pin(
    workspace: &Path,
    root: &Path,
    with: &With<'_>,
    output: &Output,
) -> Result<(), Error> {
    let mut lock = match std::fs::read_to_string(workspace.join(LOCK)) {
        Ok(text) => atomos_engine::lock::read(&text).map_err(Error::Lock)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Lock::default(),
        Err(source) => {
            return Err(Error::File {
                doing: "reading",
                path: workspace.join(LOCK),
                source,
            });
        }
    };
    let mut pins = Vec::with_capacity(with.components.len());
    let mut made = Vec::with_capacity(with.components.len());
    for component in with.components {
        let locking = Locking {
            lock: lock.clone(),
            at: Some(workspace.join(LOCK)),
            image: image(component),
            mode: Mode::Kept,
        };
        let built = built(&locking, component, with)?;
        said(component, &built.made, output);
        // A build that keeps its lock list hands back the list it held its
        // environment to.
        lock = built.lock.unwrap_or(lock);
        let tree = development(component.name, &built.made.tree)?;
        let entries = tree
            .iter()
            .map(|(path, content)| (path.clone(), content.entry()))
            .collect();
        let pin = Pin::new(
            component.name,
            component.release,
            built.made.address,
            entries,
        );
        // What every build script reads back: a pin past the reader's
        // bounds would stop them all.
        atomos_sysroot::pin::read(&pin.text()).map_err(|source| {
            atomos_sysroot::Unlinkable::Pin {
                component: component.name,
                source,
            }
        })?;
        pins.push(pin);
        made.push(tree);
    }
    let laying: Vec<Made<'_>> = pins
        .iter()
        .zip(&made)
        .map(|(pin, made)| Made {
            pin,
            made,
            step_address: pin.step_address,
        })
        .collect();
    laid::lay(root, &laying)?;
    for pin in &pins {
        written(
            &workspace.join(PINS).join(format!("{}.pin", pin.component)),
            &pin.text(),
        )?;
        output.note(&format!(
            "pinned {} {} under {}: {} paths",
            pin.component,
            pin.version,
            atomos_hexadecimal::encode(pin.step_address),
            pin.entries.len()
        ));
    }
    written(&workspace.join(LOCK), &lock.text())
}

/// The component of each of `pins`, in their order, each pin of the release
/// its recipe builds.
fn released<'a>(
    pins: &[Pin],
    components: &'a [Component<'a>],
) -> Result<Vec<&'a Component<'a>>, Error> {
    pins.iter()
        .map(|pin| {
            let component = components
                .iter()
                .find(|component| component.name == pin.component)
                .ok_or_else(|| Error::Unbuilt(pin.component.clone()))?;
            if pin.version == component.release {
                Ok(component)
            } else {
                Err(Error::Release {
                    component: pin.component.clone(),
                    pinned: pin.version.clone(),
                    built: component.release,
                })
            }
        })
        .collect()
}

/// What the lock list names `component`'s environment, as a project's names
/// an image.
fn image(component: &Component<'_>) -> String {
    format!("{IMAGE}-{}", component.name)
}

/// Where `component`'s result came from, said.
fn said(component: &Component<'_>, made: &Kept, output: &Output) {
    output.note(&format!(
        "{} {}: {} under {}",
        component.name,
        component.release,
        made.origin(),
        atomos_hexadecimal::encode(made.address)
    ));
}

/// The lock list of the workspace at `workspace`.
fn read_lock(workspace: &Path) -> Result<Lock, Error> {
    let path = workspace.join(LOCK);
    let text = std::fs::read_to_string(&path).map_err(|source| Error::File {
        doing: "reading",
        path,
        source,
    })?;
    atomos_engine::lock::read(&text).map_err(Error::Lock)
}

/// `text` written at `path`.
fn written(path: &Path, text: &str) -> Result<(), Error> {
    std::fs::write(path, text).map_err(|source| Error::File {
        doing: "writing",
        path: path.to_owned(),
        source,
    })
}

/// `component`, from the facility as `locking` takes the archive.
fn built(
    locking: &Locking,
    component: &Component<'_>,
    with: &With<'_>,
) -> Result<standalone::Made<Kept>, Error> {
    let store = with.store.ok_or(Error::Homeless)?;
    let cache = atomos_engine::store::Cache::at(store).map_err(|error| Error::Store {
        path: store.to_owned(),
        why: atomos_error::said(&error),
    })?;
    let sandbox =
        atomos_engine::sandbox::Sandbox::new(store.join("sandbox"), store.join("packages"))
            .map_err(Error::Sandbox)?;
    let means = Means {
        registry: with.registry,
        cache: &cache,
        sandbox: &sandbox,
        download: with.download,
        mirrors: with.mirrors,
        files: with.files,
        room: component.room,
    };
    standalone::build(locking, &means, |facility| (component.recipe)(facility)).map_err(|source| {
        Error::Built {
            component: component.name,
            source,
        }
    })
}

/// What of `tree`, `component`'s result, the sysroot holds, by path: its
/// headers, libraries and pkg-config files.
fn development(
    component: &'static str,
    tree: &Rootfs,
) -> Result<BTreeMap<String, laid::Content>, Error> {
    let mut made = BTreeMap::new();
    for (path, entry) in tree.entries() {
        if !atomos_sysroot::is_development(path) {
            continue;
        }
        let content = match &entry.content {
            Content::Directory => continue,
            Content::File(bytes) => laid::Content::File {
                bytes: bytes.clone(),
                mode: entry.mode,
            },
            Content::Symlink(target) if !target.contains('/') => {
                laid::Content::Link(target.clone())
            }
            Content::Symlink(_) | Content::HardLink(_) => {
                return Err(Error::Unholdable {
                    component,
                    path: path.clone(),
                });
            }
        };
        made.insert(path.clone(), content);
    }
    Ok(made)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use atomos_modulekit::build::Build;
    use atomos_modulekit::facility::{Facility, Kept, Made};
    use atomos_modulekit::module::{Error as Refused, ModuleId};
    use atomos_modulekit::packages::Variant;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_output::Output;
    use atomos_sysroot::laid;
    use atomos_sysroot::pin::Pin;

    use super::{Component, Error, LOCK, PINS, Recipe, With, development, lay, pin, released};
    use crate::oracles::tests::{archive, registry};

    /// Debian's network, which the test archive answers for.
    static NETWORK: std::sync::LazyLock<atomos_engine::mirror::Mirrors> =
        std::sync::LazyLock::new(atomos_engine::mirror::Mirrors::network);

    /// What the stand-in OpenZFS makes: a library, its link and a header,
    /// and a program the sysroot does not take.
    fn zfs(library: &[u8]) -> Rootfs {
        let mut tree = Rootfs::new();
        tree.write("/usr/include/libzfs/libzfs.h", b"/* h */", 0o644)
            .expect("written");
        tree.write("/usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0", library, 0o755)
            .expect("written");
        tree.link("/usr/lib/x86_64-linux-gnu/libzfs.so", "libzfs.so.7.0.0")
            .expect("linked");
        tree.write("/usr/sbin/zpool", b"\x7fELF", 0o755)
            .expect("written");
        tree
    }

    /// The module the stand-in recipe's refusals name.
    const RECIPE: ModuleId = ModuleId::new("recipe");

    /// The step key the stand-in recipes make their results under.
    const KEY: [u8; 32] = [1; 32];

    /// The stand-in recipe: its environment, the test archive's root, said
    /// installed by dpkg's database and held to; and `tree`, under [`KEY`].
    fn recipe(facility: &dyn Facility, tree: Rootfs) -> Result<Kept, Refused> {
        keyed(facility, tree, KEY)
    }

    /// The stand-in recipe, making `tree` under the step key `address`.
    fn keyed(facility: &dyn Facility, tree: Rootfs, address: [u8; 32]) -> Result<Kept, Refused> {
        environment(facility)?;
        Ok(Kept {
            tree,
            address,
            made: Made::Built,
        })
    }

    /// The stand-in recipe's environment, the test archive's root, said
    /// installed by dpkg's database and held to.
    fn environment(facility: &dyn Facility) -> Result<(), Refused> {
        let refused = |refusal| Refused::sandboxed(RECIPE, "laying", refusal);
        let packages = facility.packages(&[]).map_err(refused)?;
        let status = packages
            .iter()
            .map(|package| {
                format!(
                    "Package: {}\nStatus: install ok installed\nArchitecture: {}\nVersion: {}\n\n",
                    package.name, package.architecture, package.version
                )
            })
            .collect::<Vec<_>>()
            .concat();
        let laying = |into: &mut Build<'_>, _: Variant, _: &[String]| {
            into.image
                .write("/var/lib/dpkg/status", status.as_bytes(), 0o644)
                .map_err(|source| Refused::tree(RECIPE, "the environment", source))
        };
        facility.kept_environment((&[], &[(RECIPE, [1; 32])]), &laying)?;
        Ok(())
    }

    /// The stand-in OpenZFS asked of the facility's own store under `key`,
    /// as `atomos_modules::zfs` asks it: the result kept there under `key`,
    /// or else built -- its library `library` -- and kept; where `library`
    /// is none, a build that refuses, so that only a kept result serves.
    fn stored(
        facility: &dyn Facility,
        key: [u8; 32],
        library: Option<&'static [u8]>,
    ) -> Result<Kept, Refused> {
        environment(facility)?;
        let (tree, made) = facility.recipe(("the stand-in OpenZFS", &key), &mut || {
            library.map(zfs).ok_or_else(|| Refused::Unsupported {
                module: RECIPE,
                problem: "the compiler is gone".to_owned(),
            })
        })?;
        Ok(Kept {
            tree,
            address: key,
            made,
        })
    }

    /// The step key the stored stand-in is pinned under.
    const PINNED: [u8; 32] = [3; 32];

    /// The step key of the stored stand-in's changed recipe.
    const CHANGED: [u8; 32] = [4; 32];

    /// The stored stand-in as pinned: built under [`PINNED`] and kept.
    fn stored_pinned(facility: &dyn Facility) -> Result<Kept, Refused> {
        stored(facility, PINNED, Some(b"\x7fELF libzfs".as_slice()))
    }

    /// The stored stand-in that cannot build, under [`PINNED`].
    fn served_pinned(facility: &dyn Facility) -> Result<Kept, Refused> {
        stored(facility, PINNED, None)
    }

    /// The stored stand-in's recipe changed: other bytes, under
    /// [`CHANGED`].
    fn stored_changed(facility: &dyn Facility) -> Result<Kept, Refused> {
        stored(facility, CHANGED, Some(b"\x7fELF changed".as_slice()))
    }

    /// The stored stand-in that cannot build, under [`CHANGED`].
    fn served_changed(facility: &dyn Facility) -> Result<Kept, Refused> {
        stored(facility, CHANGED, None)
    }

    /// OpenZFS making the library `b"\x7fELF libzfs"`.
    fn made(facility: &dyn Facility) -> Result<Kept, Refused> {
        recipe(facility, zfs(b"\x7fELF libzfs"))
    }

    /// OpenZFS making another build of it under the same key.
    fn another(facility: &dyn Facility) -> Result<Kept, Refused> {
        recipe(facility, zfs(b"\x7fELF another"))
    }

    /// OpenZFS made by a newer recipe: other bytes, under another key.
    fn newer(facility: &dyn Facility) -> Result<Kept, Refused> {
        keyed(facility, zfs(b"\x7fELF newer"), [2; 32])
    }

    /// OpenZFS made under another key, as a moved epoch makes it: the
    /// pinned bytes.
    fn moved(facility: &dyn Facility) -> Result<Kept, Refused> {
        keyed(facility, zfs(b"\x7fELF libzfs"), [2; 32])
    }

    /// A second component, a library of its own.
    fn extra(facility: &dyn Facility) -> Result<Kept, Refused> {
        let mut tree = Rootfs::new();
        tree.write("/usr/lib/x86_64-linux-gnu/libextra.so.1", b"\x7fELF", 0o755)
            .expect("written");
        tree.link("/usr/lib/x86_64-linux-gnu/libextra.so", "libextra.so.1")
            .expect("linked");
        recipe(facility, tree)
    }

    /// A recipe refusing.
    fn refusing(_: &dyn Facility) -> Result<Kept, Refused> {
        Err(Refused::Unsupported {
            module: RECIPE,
            problem: "the compiler is gone".to_owned(),
        })
    }

    /// OpenZFS's component, of the release its module builds, by `recipe`.
    fn openzfs(recipe: Recipe<'_>) -> Component<'_> {
        Component {
            name: "openzfs",
            release: atomos_modules::zfs::VERSION,
            recipe,
            room: atomos_modules::zfs::ROOM,
        }
    }

    /// What a laying runs with, its store in `store`, with `components`,
    /// every file had from the test archive.
    fn with<'a>(
        store: &'a Path,
        registry: &'a atomos_modulekit::registry::Registry,
        components: &'a [Component<'a>],
    ) -> With<'a> {
        With {
            registry,
            store: Some(store),
            download: &archive,
            mirrors: &NETWORK,
            files: &archive,
            components,
        }
    }

    /// The two components a laying is tested with: OpenZFS, and one of its
    /// own, whose recipe is `extra`.
    fn two(extra: Recipe<'_>) -> [Component<'_>; 2] {
        [
            openzfs(&made),
            Component {
                name: "extra",
                release: "1.0",
                recipe: extra,
                room: atomos_modulekit::room::Room::mebibytes(64, 4096),
            },
        ]
    }

    /// [`two`] pinned and laid in `directory` over the test archive, with
    /// `registry`: the workspace, the sysroot, the store and the pins.
    fn pinned(
        directory: &Path,
        registry: &atomos_modulekit::registry::Registry,
    ) -> (PathBuf, PathBuf, PathBuf, [Pin; 2]) {
        let (workspace, root, store) = (
            directory.join("workspace"),
            directory.join("sysroot"),
            directory.join("store"),
        );
        std::fs::create_dir_all(workspace.join(PINS)).expect("made");
        std::fs::create_dir_all(workspace.join("ci")).expect("made");
        let components = two(&extra);
        pin(
            &workspace,
            &root,
            &with(&store, registry, &components),
            &Output::new(false),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let read = |name: &str| {
            atomos_sysroot::pin::read(
                &std::fs::read_to_string(workspace.join(PINS).join(format!("{name}.pin")))
                    .expect("written"),
            )
            .expect("a pin")
        };
        let pins = [read("openzfs"), read("extra")];
        (workspace, root, store, pins)
    }

    /// Whether the sysroot at `root` is every one of `pins`.
    fn as_pinned(root: &Path, pins: &[Pin]) {
        for pin in pins {
            laid::check(root, pin).unwrap_or_else(|stale| panic!("{}", atomos_error::said(&stale)));
        }
    }

    #[test]
    fn a_sysroot_is_pinned_from_the_facility_and_laid_again_from_its_pins() {
        // Requirement: the sysroot is laid by the one setup step from the
        // facility's own results, by content key, verified (zfssysroot, item
        // 1); further libraries are further components (item 4). Technique:
        // two components pinned, then laid from nothing, then found laid,
        // over the test archive. Oracle: the pins and lock list as written,
        // and the files as laid.
        let directory = tempfile::tempdir().expect("a directory");
        let (registry, output) = (registry(true), Output::new(false));
        let (workspace, root, store, pins) = pinned(directory.path(), &registry);
        let [zfs, own] = &pins;
        assert_eq!(
            (
                zfs.component.as_str(),
                zfs.version.as_str(),
                zfs.step_address
            ),
            ("openzfs", atomos_modules::zfs::VERSION, KEY),
            "the pin names the step key its result was made under"
        );
        assert_eq!(
            zfs.entries.keys().collect::<Vec<_>>(),
            [
                "usr/include/libzfs/libzfs.h",
                "usr/lib/x86_64-linux-gnu/libzfs.so",
                "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0"
            ],
            "the development files, and no program"
        );
        assert_eq!((own.version.as_str(), own.entries.len()), ("1.0", 2));
        let lock = atomos_engine::lock::read(
            &std::fs::read_to_string(workspace.join(LOCK)).expect("written"),
        )
        .expect("a lock list");
        assert!(lock.state().is_some());
        for image in ["sysroot-openzfs", "sysroot-extra"] {
            assert!(lock.pinned_for(image).next().is_some(), "{image}");
        }
        as_pinned(&root, &pins);

        // From nothing, held to the lock list: laid, then found laid -- with
        // no store named, which a sysroot laid needs none of.
        let components = two(&extra);
        let making = with(&store, &registry, &components);
        std::fs::remove_dir_all(&root).expect("taken away");
        assert!(
            lay((&workspace, &root), &pins, &making, &output)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        );
        let homeless = With {
            store: None,
            ..making
        };
        assert!(!lay((&workspace, &root), &pins, &homeless, &output).expect("found laid"));
        as_pinned(&root, &pins);
    }

    #[test]
    fn a_component_laid_as_its_pin_is_carried_over_and_only_the_others_are_built() {
        // Requirement: a further component builds nothing already laid
        // (zfssysroot, item 4), and only a component to build needs a
        // store; a result other than the pin is refused for its cause
        // (roadmap M24.8). Technique: one byte of OpenZFS changed, and the
        // other component's recipe refusing; then faults of the facility:
        // other bytes under the pin's step key and under another, a
        // refusing recipe, and the pin's bytes under another key. Oracle:
        // the pins, and the error's kind.
        let directory = tempfile::tempdir().expect("a directory");
        let (registry, output) = (registry(true), Output::new(false));
        let (workspace, root, store, pins) = pinned(directory.path(), &registry);
        let components = two(&refusing);
        std::fs::write(
            root.join("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0"),
            b"\x7fELF libzfX",
        )
        .expect("changed");
        let carrying = with(&store, &registry, &components);
        assert!(matches!(
            lay(
                (&workspace, &root),
                &pins,
                &With {
                    store: None,
                    ..carrying
                },
                &output
            ),
            Err(Error::Homeless)
        ));
        assert!(
            lay((&workspace, &root), &pins, &carrying, &output)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        );
        as_pinned(&root, &pins);

        // Another build than the pinned one is never laid: under the pin's
        // key, not reproducible; under another, of a newer recipe -- and the
        // pinned bytes under another key are laid (below).
        std::fs::remove_dir_all(&root).expect("taken away");
        let extra_s = Component {
            recipe: &extra,
            ..components[1]
        };
        let others = [openzfs(&another), extra_s];
        assert!(matches!(
            lay(
                (&workspace, &root),
                &pins,
                &with(&store, &registry, &others),
                &output
            ),
            Err(Error::Laid(laid::Unlaid::Differs { .. }))
        ));
        let renewed = [openzfs(&newer), extra_s];
        assert!(matches!(
            lay(
                (&workspace, &root),
                &pins,
                &with(&store, &registry, &renewed),
                &output
            ),
            Err(Error::Laid(laid::Unlaid::Recipe {
                pinned: KEY,
                built: [2, ..],
                ..
            }))
        ));
        // A recipe's refusal, said as the component's.
        let refusals = [openzfs(&refusing), extra_s];
        let said = atomos_error::said(
            &lay(
                (&workspace, &root),
                &pins,
                &with(&store, &registry, &refusals),
                &output,
            )
            .expect_err("refused"),
        );
        assert!(
            said.contains("building the sysroot's openzfs")
                && said.contains("the compiler is gone"),
            "{said}"
        );
        let epoch = [openzfs(&moved), extra_s];
        assert!(
            lay(
                (&workspace, &root),
                &pins,
                &with(&store, &registry, &epoch),
                &output
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        );
        as_pinned(&root, &pins);
    }

    #[test]
    fn a_changed_recipe_is_built_under_its_own_key_and_never_served_the_pin_s_bytes() {
        // Requirement: the bytes decide and the key only explains: a laying
        // compares the bytes built under the step key of the tree at hand,
        // and never takes the pin's bytes from the store under the pin's key
        // (roadmap M24.8). Technique: the pin's result kept in the step
        // store by the facility itself, under the pin's key; then the recipe
        // changed to make other bytes under another key; each fact asked of
        // a recipe that cannot build, which only the store can serve.
        // Oracle: the pin, the store's answers, and the error's kind and
        // both keys.
        let directory = tempfile::tempdir().expect("a directory");
        let (registry, output) = (registry(true), Output::new(false));
        let (workspace, root, store) = (
            directory.path().join("workspace"),
            directory.path().join("sysroot"),
            directory.path().join("store"),
        );
        std::fs::create_dir_all(workspace.join(PINS)).expect("made");
        std::fs::create_dir_all(workspace.join("ci")).expect("made");
        let laying = |recipe: Recipe<'_>| {
            if root.exists() {
                std::fs::remove_dir_all(&root).expect("taken away");
            }
            let components = [openzfs(recipe)];
            lay(
                (&workspace, &root),
                std::slice::from_ref(&read_pin(&workspace)),
                &with(&store, &registry, &components),
                &output,
            )
        };
        let components = [openzfs(&stored_pinned)];
        pin(
            &workspace,
            &root,
            &with(&store, &registry, &components),
            &output,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read_pin(&workspace).step_address, PINNED);

        // The pin's bytes are in the store under the pin's key: a recipe
        // that cannot build is served them, and they are laid.
        assert!(
            laying(&served_pinned).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        );
        as_pinned(&root, &[read_pin(&workspace)]);

        // The recipe changed: asked under its own key, which the store does
        // not hold, it is built, and its other bytes are refused as a pin of
        // an older recipe -- the pin's bytes kept under the pin's key are
        // never taken for it.
        assert!(matches!(
            laying(&stored_changed),
            Err(Error::Laid(laid::Unlaid::Recipe {
                pinned: PINNED,
                built: CHANGED,
                ..
            }))
        ));
        // Built once and kept under its own key: served from there now, and
        // refused the same.
        assert!(matches!(
            laying(&served_changed),
            Err(Error::Laid(laid::Unlaid::Recipe {
                pinned: PINNED,
                built: CHANGED,
                ..
            }))
        ));
    }

    /// The pin of OpenZFS the workspace at `workspace` holds.
    fn read_pin(workspace: &Path) -> Pin {
        atomos_sysroot::pin::read(
            &std::fs::read_to_string(workspace.join(PINS).join("openzfs.pin")).expect("written"),
        )
        .expect("a pin")
    }

    #[test]
    fn what_cannot_be_had_is_refused_by_what_it_is() {
        // Requirement: every failure says where. Technique: one fault each.
        // Oracle: the error's kind and its path.
        let directory = tempfile::tempdir().expect("a directory");
        let (workspace, root) = (
            directory.path().join("workspace"),
            directory.path().join("sysroot"),
        );
        let (registry, output) = (registry(true), Output::new(false));
        let store = directory.path().join("store");
        let components = [openzfs(&made)];
        let making = with(&store, &registry, &components);
        let pins = [Pin::new(
            "openzfs",
            atomos_modules::zfs::VERSION,
            KEY,
            BTreeMap::new(),
        )];
        // No lock list to be held to.
        assert!(matches!(
            lay((&workspace, &root), &pins, &making, &output),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
        // A lock list that does not read, for a laying and a pinning.
        std::fs::create_dir_all(workspace.join("ci")).expect("made");
        std::fs::write(workspace.join(LOCK), "nonsense\n").expect("written");
        assert!(matches!(
            lay((&workspace, &root), &pins, &making, &output),
            Err(Error::Lock(_))
        ));
        assert!(matches!(
            pin(&workspace, &root, &making, &output),
            Err(Error::Lock(_))
        ));
        // A lock list that is a directory.
        std::fs::remove_file(workspace.join(LOCK)).expect("removed");
        std::fs::create_dir(workspace.join(LOCK)).expect("a directory");
        assert!(matches!(
            pin(&workspace, &root, &making, &output),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
        std::fs::remove_dir(workspace.join(LOCK)).expect("removed");
        // No place for the pins: built and laid, and the pin not written.
        assert!(matches!(
            pin(&workspace, &root, &making, &output),
            Err(Error::File {
                doing: "writing",
                ..
            })
        ));
        // A store, and a sandbox, where a file is.
        std::fs::write(directory.path().join("file"), b"").expect("written");
        let nowhere = directory.path().join("file/store");
        assert!(matches!(
            pin(
                &workspace,
                &root,
                &with(&nowhere, &registry, &components),
                &output
            ),
            Err(Error::Store { .. })
        ));
        let crowded = directory.path().join("crowded");
        std::fs::create_dir_all(&crowded).expect("made");
        std::fs::write(crowded.join("sandbox"), b"").expect("a file in the way");
        assert!(matches!(
            pin(
                &workspace,
                &root,
                &with(&crowded, &registry, &components),
                &output
            ),
            Err(Error::Sandbox(_))
        ));
        // A result whose pin the reader would refuse: a path that leads out.
        let outside = |facility: &dyn Facility| {
            let mut tree = Rootfs::new();
            tree.write("/usr/include/a\nfile x", b"", 0o644)
                .expect("written");
            recipe(facility, tree)
        };
        let unreadable = [openzfs(&outside)];
        assert!(matches!(
            pin(
                &workspace,
                &root,
                &with(&store, &registry, &unreadable),
                &output
            ),
            Err(Error::Pins(atomos_sysroot::Unlinkable::Pin {
                component: "openzfs",
                ..
            }))
        ));
        // A pin of another release.
        let older = [Pin::new("openzfs", "2.4.4", KEY, BTreeMap::new())];
        assert!(matches!(
            lay((&workspace, &root), &older, &making, &output),
            Err(Error::Release { .. })
        ));
    }

    #[test]
    fn every_pin_is_of_the_release_its_recipe_builds() {
        // Requirement: what is linked against is the release an image ships
        // (zfssysroot, item 2). Technique: the shipped pins read. Oracle:
        // the recipe's own pin of its release, `atomos_modules::zfs`.
        let pins = atomos_sysroot::components().expect("the pins read");
        let components = [openzfs(&made)];
        assert_eq!(
            released(&pins, &components)
                .expect("of the release built")
                .len(),
            pins.len()
        );
        let mut other = pins[0].clone();
        other.version = "2.4.4".to_owned();
        assert!(matches!(
            released(&[other], &components),
            Err(Error::Release { pinned, .. }) if pinned == "2.4.4"
        ));
        // A pin of a component this program builds none of.
        let mut unbuilt = pins[0].clone();
        unbuilt.component = "extra".to_owned();
        assert!(matches!(
            released(&[unbuilt], &components),
            Err(Error::Unbuilt(component)) if component == "extra"
        ));
    }

    #[test]
    fn the_sysroot_takes_of_a_result_its_headers_libraries_and_pkg_config_files() {
        // Requirement: headers, `.so` and pkg-config files (zfssysroot,
        // item 1). Technique: a result of every kind of path. Oracle:
        // `atomos_sysroot::is_development`, and the facility's own modes.
        let mut tree = Rootfs::new();
        tree.write("/usr/include/libzfs/libzfs.h", b"/* h */", 0o644)
            .expect("written");
        tree.write(
            "/usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0",
            b"\x7fELF",
            0o755,
        )
        .expect("written");
        tree.link("/usr/lib/x86_64-linux-gnu/libzfs.so", "libzfs.so.7.0.0")
            .expect("linked");
        tree.write("/usr/sbin/zpool", b"\x7fELF", 0o755)
            .expect("written");
        tree.write("/usr/lib/x86_64-linux-gnu/libzfs.a", b"!<arch>", 0o644)
            .expect("written");
        let made = development("openzfs", &tree).expect("taken");
        assert_eq!(
            made,
            BTreeMap::from([
                (
                    "usr/include/libzfs/libzfs.h".to_owned(),
                    laid::Content::File {
                        bytes: b"/* h */".to_vec(),
                        mode: 0o644
                    }
                ),
                (
                    "usr/lib/x86_64-linux-gnu/libzfs.so".to_owned(),
                    laid::Content::Link("libzfs.so.7.0.0".to_owned())
                ),
                (
                    "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0".to_owned(),
                    laid::Content::File {
                        bytes: b"\x7fELF".to_vec(),
                        mode: 0o755
                    }
                ),
            ])
        );
        tree.link(
            "/usr/lib/x86_64-linux-gnu/libnvpair.so",
            "/usr/lib/libnvpair.so.3",
        )
        .expect("linked");
        assert!(matches!(
            development("openzfs", &tree),
            Err(Error::Unholdable { path, .. }) if path == "usr/lib/x86_64-linux-gnu/libnvpair.so"
        ));
    }

    /// The packages whose version is the GCC's own -- `gcc-14` and `cpp-14`,
    /// what the toolchain's leak check reads in `.comment` -- of every
    /// version `lock` pins that no line of `records` states as compared
    /// ([`compared`]): what the comparison at the pin's update has not
    /// recorded.
    fn uncompared(lock: &atomos_engine::lock::Lock, records: &str) -> Vec<String> {
        let mut versions: Vec<String> = (lock.packages().iter())
            .filter(|package| ["gcc-14", "cpp-14"].contains(&package.name.as_str()))
            .map(|package| package.version.clone())
            .collect();
        versions.sort();
        versions.dedup();
        versions
            .into_iter()
            .filter(|version| {
                let stated = compared(version);
                !records.lines().any(|line| line.trim() == stated)
            })
            .collect()
    }

    /// The line a measurement states the comparison of gcc-14 at `version`
    /// with, `cargo xtask compilers <clean> <archive>` having ended 0
    /// (docs/build/toolchain.md, "The update of the pin").
    fn compared(version: &str) -> String {
        format!("The pin's comparison: gcc-14 {version}, `cargo xtask compilers` ended 0.")
    }

    /// Verifies: REQ-BUILD-786. Technique: partition (no GCC pinned, one
    /// version recorded, one not, a record of another version, a record
    /// within a line). Oracle: specification -- a version is compared only
    /// by its own line, whole.
    #[test]
    fn a_gcc_version_is_compared_only_by_its_own_recorded_line() {
        let lock = |packages: &[(&str, &str)]| {
            atomos_engine::lock::Lock::of(
                Vec::new(),
                (packages.iter())
                    .map(|(name, version)| atomos_engine::lock::Pinned {
                        name: (*name).to_owned(),
                        version: (*version).to_owned(),
                        architecture: "amd64".to_owned(),
                        sha256: "ab".repeat(32),
                        size: 1,
                        path: format!("debian/pool/main/g/gcc-14/{name}.deb"),
                        images: std::collections::BTreeSet::from(["sysroot-openzfs".to_owned()]),
                    })
                    .collect(),
            )
        };
        assert_eq!(
            uncompared(&lock(&[("make", "4.4.1-2")]), ""),
            Vec::<String>::new()
        );
        let pinned = lock(&[("cpp-14", "14.2.0-19"), ("gcc-14", "14.2.0-19")]);
        assert_eq!(uncompared(&pinned, ""), ["14.2.0-19"]);
        assert_eq!(
            uncompared(&pinned, &format!("intro\n{}\n", compared("14.2.0-19"))),
            Vec::<String>::new()
        );
        assert_eq!(
            uncompared(&pinned, &compared("14.2.0-20")),
            ["14.2.0-19"],
            "another version's record"
        );
        assert_eq!(
            uncompared(&pinned, &format!("not {}", compared("14.2.0-19"))),
            ["14.2.0-19"],
            "a record within a line"
        );
        let moved = lock(&[("cpp-14", "14.2.0-19"), ("gcc-14", "14.2.0-20")]);
        assert_eq!(
            uncompared(&moved, &compared("14.2.0-19")),
            ["14.2.0-20"],
            "one of the two moved"
        );
    }

    /// Verifies: REQ-BUILD-786. Technique: the tree's own state. Oracle:
    /// specification -- every version of the GCC `ci/sysroot.lock` pins, the
    /// one lock whose gcc-14 builds what ships (OpenZFS), has its comparison
    /// with a clean compiler recorded in a measurement, ended 0; whoever
    /// moves the pin brings the record in the same landing.
    /// `ci/oracles/packages.lock` builds only what tests compare with and is
    /// not held; the environment's own lock joins this test when the
    /// facility writes it (roadmap M24.4).
    #[test]
    fn every_gcc_the_sysroot_lock_pins_was_compared_with_a_clean_one() {
        let crate_ = Path::new(env!("CARGO_MANIFEST_DIR"));
        let lock = std::fs::read_to_string(crate_.join("../../ci/sysroot.lock"))
            .expect("the sysroot's lock list");
        let lock = atomos_engine::lock::read(&lock).expect("a lock list");
        let measurements = crate_.join("../../docs/measurements");
        let mut records = String::new();
        for entry in std::fs::read_dir(&measurements).expect("the measurements") {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|extension| extension == "md") {
                records.push_str(&std::fs::read_to_string(&path).expect("a measurement"));
                records.push('\n');
            }
        }
        let missing = uncompared(&lock, &records);
        assert!(
            missing.is_empty(),
            "ci/sysroot.lock pins gcc-14 {}, whose comparison with a clean compiler no \
             measurement records: run `cargo xtask compilers <clean> <archive>` as \
             docs/build/toolchain.md's \"The update of the pin\" says, and record its 0 by the \
             line \"{}\" in the landing that moves the pin",
            missing.join(", "),
            compared(&missing[0])
        );
    }
}
