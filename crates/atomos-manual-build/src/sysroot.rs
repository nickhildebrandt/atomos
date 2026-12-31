// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build sysroot` and `cargo xtask sysroot update`: atomos's
//! sysroot, laid from the build facility's own results and pinned by them
//! (`atomos-sysroot`, roadmap M24.8).
//!
//! - **Laid** (`cargo xtask build sysroot`, which `cargo xtask setup`, every run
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
//!   (`atomos_sysroot::holds`) is held to the pin, and the sysroot
//!   laid whole; other bytes than the pin's are refused, under another step
//!   key than the pin's as a pin of an older recipe, under its own as a
//!   build that is not reproducible (`atomos_sysroot::laid::lay`), and a
//!   result built now that is refused is taken out of the step store again
//!   (`atomos_engine::store::Cache::refuse_recipe_result`), so that the next
//!   laying builds it anew rather than being served it and refusing it until
//!   the key moves. The
//!   bytes decide and the key only explains, because the bytes compared are
//!   always those of the step key of the tree at hand: the store is asked
//!   under the key the recipe computes, never under the pin's, so a recipe
//!   that changed is built once under its own key and compared, and the
//!   pin's bytes kept under the pin's key never stand in for it. What is
//!   not asked of the facility at all is a component already laid as its
//!   pin: the sysroot's own files, carried over or left as they are.
//! - **Pinned** (`cargo xtask sysroot update`): every component built against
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

use atomos_engine::facility::Carried;
use atomos_engine::line;
use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::standalone::{self, Means};
use atomos_modulekit::facility::{Facility, Kept};
use atomos_modulekit::module::Error as Refused;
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
         sysroot update` pins what it builds"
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
    /// The base line's recipes do not read.
    #[error("the base line's recipes")]
    Recipes(#[source] atomos_recipe::Refused),
    /// A recipe of the base line a component is made of was not made.
    #[error("building the sysroot's {component} from the base line's recipes")]
    Line {
        /// The component.
        component: &'static str,
        /// What the line's run said.
        #[source]
        source: line::Failure,
    },
    /// A component's environment holds no one release of LLVM.
    #[error(
        "the environment of the sysroot's {component} holds {} where it is to hold one \
         directory usr/lib/llvm-<major>, its Clang's and its tools'",
        if found.is_empty() { "none".to_owned() } else { found.join(" and ") }
    )]
    Llvm {
        /// The component.
        component: &'static str,
        /// The directories of LLVM's it holds.
        found: Vec<String>,
    },
    /// A component's environment's LLVM is no tree of its own.
    #[error("the LLVM of the environment of the sysroot's {component}, taken alone")]
    LlvmTree {
        /// The component.
        component: &'static str,
        /// What the tree said: a hard link to a file outside it.
        #[source]
        source: atomos_modulekit::rootfs::Error,
    },
    /// A component's recipes' destinations are no tree together.
    #[error("the sysroot's {component}, its recipes' destinations together")]
    Joined {
        /// The component.
        component: &'static str,
        /// What the tree said.
        #[source]
        source: line::Unjoined,
    },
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
    /// How it is made.
    pub making: Making<'a>,
    /// How much its recipe's programs may write (Q-308): the room of the
    /// step that builds it in an image.
    pub room: atomos_modulekit::room::Room,
}

/// How a component is made.
#[derive(Clone, Copy)]
pub(crate) enum Making<'a> {
    /// By a recipe the facility is asked for, the step whose tree an image
    /// installs: OpenZFS's userland, `atomos_modules::zfs::userland`.
    Facility(Recipe<'a>),
    /// By recipes of the base line (`atomos-base-line`): `names` and every
    /// recipe they read, each by its own plan, key and hold, in a Debian
    /// environment of `packages` whose own Clang and Rust compile them
    /// (`atomos_engine::line::part`) -- FFmpeg and the libraries it links --
    /// while the line itself cannot yet run (roadmap M24.4, its grounds'
    /// assembly).
    Line {
        /// The recipes asked for, each built after what it reads.
        names: &'a [&'a str],
        /// The environment's packages: the tools the recipes' builds run.
        packages: &'a [&'a str],
        /// How the environment is had: Debian's, with the packages
        /// installed, from the facility (`atomos_modules::apt`).
        environment: Environment,
    },
}

/// How a component's environment is had of the facility: the tree of the
/// packages named, and whether it was kept or laid.
pub(crate) type Environment =
    fn(&dyn Facility, &[String]) -> Result<(Rootfs, atomos_modulekit::facility::Made), Refused>;

/// FFmpeg's component: the base line's recipe `ffmpeg` -- FFmpeg 9.1's one
/// build, every codec of atomos Media's playback in it (D-20261229-1147-10,
/// D-20261230-0011-2), libavcodec, libavformat, libavutil, libswresample
/// and libavfilter -- and every recipe it reads, the libraries it links:
/// dav1d, opus, libvorbis with libogg, LAME, libvpx, SVT-AV1, libva with
/// libdrm and zlib-rs (decision 0399 point 4). What `atomos-media-codec`
/// links and its binding is generated from (decision 0399 point 5; the
/// coordinator's order of 2026-12-30 16:10 to the block mediacodec).
pub(crate) const FFMPEG: Component<'static> = Component {
    name: "ffmpeg",
    release: "9.1",
    making: Making::Line {
        names: &["ffmpeg"],
        packages: FFMPEG_ENVIRONMENT,
        environment: atomos_modules::apt::kept_environment,
    },
    room: atomos_modulekit::room::Room::large(
        4096,
        262_144,
        "an environment of its own to build FFmpeg and the libraries it links in: Clang, Rust \
         and the build systems installed over Debian's root",
    ),
};

/// The tools the builds of [`FFMPEG`]'s recipes run, as their recipes and
/// FFmpeg's evidence build name them (the recipes' comments; ffmpegrecipe's
/// lab, 2026-12-29), each Debian 13's: Clang, the C and C++ compiler every
/// recipe names, and LLVM's tools, `llvm-objcopy` among them, which
/// separates every build's debug information -- the environment's own LLVM,
/// laid where the line lays the official release; Rust's compiler and cargo
/// for zlib-rs; meson and ninja for dav1d, opus, libdrm and libva; `CMake` for
/// SVT-AV1; NASM, the assembler of dav1d, SVT-AV1, libvpx and FFmpeg; make
/// for the autotools builds, libvpx's and FFmpeg's; pkgconf, by which
/// FFmpeg's configure finds what it links; Python, meson's own; and file,
/// which libtool's configure asks of a library.
const FFMPEG_ENVIRONMENT: &[&str] = &[
    "cargo",
    "clang",
    "cmake",
    "file",
    "llvm",
    "make",
    "meson",
    "nasm",
    "ninja-build",
    "pkgconf",
    "python3",
    "rustc",
];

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
    /// Where the build host reaches Debian's archives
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
                false,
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
            held(component.name, &built.made.tree)?,
            built.made.address,
            true,
        ));
    }
    let laying: Vec<Made<'_>> = pins
        .iter()
        .zip(&made)
        .map(|(pin, (made, key, _))| Made {
            pin,
            made,
            step_address: *key,
        })
        .collect();
    // A result built now that is not its pin is not kept: kept, every
    // laying after this one would be served it and refuse it again until
    // the step key moved.
    for (component, (_, _, built)) in laying.iter().zip(&made) {
        if *built && laid::agrees(component).is_err() {
            cache(with)?.0.refuse_recipe_result(&component.step_address);
        }
    }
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
        let tree = held(component.name, &built.made.tree)?;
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

/// The step store `with` names, opened, and where it is.
///
/// # Errors
///
/// [`Error::Homeless`] where it names none, [`Error::Store`] where it
/// cannot be opened.
fn cache<'a>(with: &With<'a>) -> Result<(atomos_engine::store::Cache, &'a Path), Error> {
    let store = with.store.ok_or(Error::Homeless)?;
    let cache = atomos_engine::store::Cache::at(store).map_err(|error| Error::Store {
        path: store.to_owned(),
        why: atomos_error::said(&error),
    })?;
    Ok((cache, store))
}

/// `component`, from the facility as `locking` takes the archive.
fn built(
    locking: &Locking,
    component: &Component<'_>,
    with: &With<'_>,
) -> Result<standalone::Made<Kept>, Error> {
    let (cache, store) = cache(with)?;
    let beside = store.join("sandbox");
    let sandbox = atomos_engine::sandbox::Sandbox::new(&beside, store.join("packages"))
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
    let unbuilt = |source| Error::Built {
        component: component.name,
        source,
    };
    match component.making {
        Making::Facility(recipe) => {
            standalone::build(locking, &means, |facility| recipe(facility)).map_err(unbuilt)
        }
        Making::Line {
            names,
            packages,
            environment,
        } => {
            let releases = |recipe: &atomos_recipe::Recipe| {
                atomos_engine::facility::releases(
                    &cache,
                    (with.download, with.files),
                    recipe,
                    CARRIED,
                    std::time::SystemTime::now(),
                )
                .map_err(line::Unmade::Releases)
            };
            // The run's one job server, beside the sandboxes, every recipe's
            // build taking its jobs from it.
            let pool = atomos_engine::jobs::of_the_run(&beside)
                .map_err(|error| Error::Sandbox(error.into()))?;
            standalone::build(locking, &means, |facility| {
                let named: Vec<String> = packages.iter().map(|name| (*name).to_owned()).collect();
                let (root, _) = environment(facility, &named)?;
                Ok(line_part(
                    component.name,
                    (&root, names),
                    (&cache, &pool),
                    (&releases, &sandbox),
                ))
            })
            .map_err(unbuilt)
            .and_then(flattened)
        }
    }
}

/// A build whose recipe answered a component or why it is none: the
/// component, or that why.
fn flattened(made: standalone::Made<Result<Kept, Error>>) -> Result<standalone::Made<Kept>, Error> {
    let standalone::Made {
        made,
        lock,
        warnings,
    } = made;
    made.map(|made| standalone::Made {
        made,
        lock,
        warnings,
    })
}

/// The keys and tag objects the base line's recipes are verified by, and
/// the files of differences to a release's second holder.
const CARRIED: Carried = Carried {
    keys: atomos_base_line::key,
    tags: atomos_base_line::tag,
    holders: atomos_base_line::holder,
};

/// What a recipe's build is handed of its releases, as [`line::part`] asks
/// for them.
type Releasing<'a> =
    &'a (dyn Fn(&atomos_recipe::Recipe) -> Result<line::Releases, line::Unmade> + Sync);

/// What the base line's recipes `names` and every recipe they read make,
/// built in `environment` ([`Making::Line`]) on `cache`, each on a token
/// of `pool`, their releases had and their plans carried out as `releases`
/// and `realise` do: every recipe's destination as one tree, under an
/// address of every recipe's own key.
fn line_part(
    component: &'static str,
    (environment, names): (&Rootfs, &[&str]),
    (cache, pool): (&atomos_engine::store::Cache, &atomos_engine::jobs::Pool),
    (releases, realise): (Releasing<'_>, &dyn line::Realiser),
) -> Result<Kept, Error> {
    let recipes = atomos_base_line::recipes().map_err(Error::Recipes)?;
    let toolchain_recipes = atomos_base_line::toolchain_recipes().map_err(Error::Recipes)?;
    let toolchain = atomos_base_line::toolchain().map_err(Error::Recipes)?;
    let definition = line::Definition {
        line: &atomos_recipe::BASE,
        toolchain: &toolchain,
        toolchain_recipes: &toolchain_recipes,
        recipes: &recipes,
        // No kernel is built for the sysroot.
        configurations: &[],
        // Nor is a library proved: a part builds recipes alone.
        proofs: &[],
    };
    // The environment is told by its content: no probe of the line's reads
    // it yet (its grounds' assembly), so its content stands for its
    // description too, and for its compilers, which it holds.
    let output = line::artefact_of(environment).digests().output;
    let (llvm, llvm_at) = llvm_of(component, environment)?;
    let alone = line::Alone {
        environment,
        llvm: &llvm,
        llvm_at: &llvm_at,
        runtime: ENVIRONMENT_RUNTIME,
        digests: atomos_recipe::key::Environment {
            output,
            description: output,
        },
        compiler: output,
        pool,
    };
    let built = line::part(definition, names, &alone, cache, releases, realise)
        .map_err(|source| Error::Line { component, source })?;
    joined(component, &built)
}

/// The environment's own LLVM, as [`line::Alone`] takes it: the one
/// directory `usr/lib/llvm-<major>` of `environment` -- Debian's place for
/// a release of LLVM, its Clang and its tools in `bin` -- as a tree of its
/// own, read below that directory alone, and that directory, below the
/// environment's root. A link stays as it is: one out of the directory
/// names the environment's file, which the build's root has.
fn llvm_of(component: &'static str, environment: &Rootfs) -> Result<(Rootfs, String), Error> {
    let found: Vec<&str> = (environment.under("usr/lib").into_iter())
        .filter(|(_, entry)| matches!(entry.content, Content::Directory))
        .filter_map(|(path, _)| path.strip_prefix("usr/lib/"))
        .filter(|name| name.starts_with("llvm-") && !name.contains('/'))
        .collect();
    let [release] = found[..] else {
        return Err(Error::Llvm {
            component,
            found: found.iter().map(|name| format!("usr/lib/{name}")).collect(),
        });
    };
    let directory = format!("usr/lib/{release}");
    let below = format!("{directory}/");
    let mut tree = Rootfs::new();
    for (path, entry) in environment.under(&directory) {
        let mut entry = entry.clone();
        if let Content::HardLink(target) = &entry.content {
            entry.content =
                Content::HardLink(target.strip_prefix(&below).unwrap_or(target).to_owned());
        }
        let within = path.strip_prefix(&below).unwrap_or(path);
        tree.put(&format!("/{within}"), entry)
            .map_err(|source| Error::LlvmTree { component, source })?;
    }
    Ok((tree, directory))
}

/// The libraries a Debian environment's Clang links a program with of its
/// own runtime that the line's root ships under other names
/// ([`line::Alone::runtime`]): GCC's C++ library, `libstdc++.so.6`
/// (Debian's `libstdc++6`), which Debian's Clang links a C++ program with
/// where the line's links LLVM's `libc++.so.1` -- as `OpenH264`'s library
/// needs it (the sweep of oneinputroot's fix round 1, 2026-12-31). Exact
/// names, each with its reason; every result built with them records it,
/// and neither the line's root nor an image takes one (the coordinator's
/// ruling of 2026-12-31). It goes when a part builds in the line's own
/// root (01-buildpath3's cold run).
const ENVIRONMENT_RUNTIME: &[&str] = &["libstdc++.so.6"];

/// The destinations of `built`, `component`'s recipes, as one tree
/// ([`line::destinations`]), under the digest of every recipe's key in
/// their order; built if any of them was.
fn joined(component: &'static str, built: &line::Built) -> Result<Kept, Error> {
    let tree = line::destinations(built).map_err(|source| Error::Joined { component, source })?;
    let keys: Vec<&[u8]> = built.values().map(|made| made.under.as_slice()).collect();
    let made = if (built.values()).any(|made| made.made == atomos_modulekit::facility::Made::Built)
    {
        atomos_modulekit::facility::Made::Built
    } else {
        atomos_modulekit::facility::Made::Kept
    };
    Ok(Kept {
        tree,
        address: atomos_cryptography::digest::framed("atomos sysroot line part", &keys),
        made,
    })
}

/// What of `tree`, `component`'s result, the sysroot holds, by path
/// (`atomos_sysroot::holds`): its headers, libraries and pkg-config files,
/// and its firmware.
fn held(component: &'static str, tree: &Rootfs) -> Result<BTreeMap<String, laid::Content>, Error> {
    let mut made = BTreeMap::new();
    for (path, entry) in tree.entries() {
        if !atomos_sysroot::holds(path) {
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

    use super::{Component, Error, LOCK, Making, PINS, Recipe, With, held, lay, pin, released};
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
        let status = status(facility)?;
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
            making: Making::Facility(recipe),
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
                making: Making::Facility(extra),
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
            making: Making::Facility(&extra),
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
        // both keys; and a refused result not served again.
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
        // Refused, so not kept under its own key: a recipe that cannot build
        // is served nothing, and says so -- the store does not refuse it
        // again on every laying until the key moves (ovmfsipi fix round 2).
        let unserved = laying(&served_changed).expect_err("nothing kept to serve");
        assert!(
            matches!(
                &unserved,
                Error::Built {
                    component: "openzfs",
                    ..
                }
            ),
            "{}",
            atomos_error::said(&unserved)
        );
        // The pin's own bytes under the pin's own key stay kept.
        assert!(
            laying(&served_pinned).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        );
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
        // (zfssysroot, item 2), and the firmware a machine starts on the
        // commit its module builds (ovmfsipi). Technique: the shipped pins
        // read. Oracle: each recipe's own pin of its release,
        // `atomos_modules::zfs` and `atomos_modules::ovmf`, FFmpeg's
        // recipe's version (brief 00-oneinputroot, item 5), and the release
        // of Debian's packages of libpq the component takes.
        let pins = atomos_sysroot::components().expect("the pins read");
        let components = [
            super::FFMPEG,
            openzfs(&made),
            Component {
                name: crate::packaged::LIBPQ.what,
                release: crate::packaged::LIBPQ.release,
                making: Making::Facility(&made),
                room: crate::packaged::ROOM,
            },
            Component {
                name: "ovmf",
                release: atomos_modules::ovmf::VERSION,
                making: Making::Facility(&made),
                room: atomos_modules::ovmf::ROOM,
            },
        ];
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
        // `atomos_sysroot::holds`, and the facility's own modes.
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
        let made = held("openzfs", &tree).expect("taken");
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
            held("openzfs", &tree),
            Err(Error::Unholdable { path, .. }) if path == "usr/lib/x86_64-linux-gnu/libnvpair.so"
        ));
    }

    /// The test archive's packages, said installed by dpkg's database.
    fn status(facility: &dyn Facility) -> Result<String, Refused> {
        let refused = |refusal| Refused::sandboxed(RECIPE, "laying", refusal);
        let packages = facility.packages(&[]).map_err(refused)?;
        Ok(packages
            .iter()
            .map(|package| {
                format!(
                    "Package: {}\nStatus: install ok installed\nArchitecture: {}\nVersion: {}\n\n",
                    package.name, package.architecture, package.version
                )
            })
            .collect::<Vec<_>>()
            .concat())
    }

    /// A stand-in for Debian's environment of a component of the line: the
    /// test archive's root, said installed, with an LLVM of its own.
    fn with_llvm(facility: &dyn Facility, _: &[String]) -> Result<(Rootfs, Made), Refused> {
        let status = status(facility)?;
        let laying = |into: &mut Build<'_>, _: Variant, _: &[String]| {
            into.image
                .write("/var/lib/dpkg/status", status.as_bytes(), 0o644)
                .and_then(|()| {
                    into.image
                        .write("/usr/lib/llvm-19/bin/clang", b"clang", 0o755)
                })
                .map_err(|source| Refused::tree(RECIPE, "the environment", source))
        };
        facility.kept_environment((&[], &[(RECIPE, [2; 32])]), &laying)
    }

    #[test]
    fn a_component_of_the_line_is_built_in_its_environment_and_its_releases_fetched() {
        // Requirement: a component of the line's recipes is built in the
        // environment the facility lays for it, each recipe's releases
        // fetched as the sysroot fetches (roadmap M24.8). Technique: the
        // whole pinning, its environment a stand-in with an LLVM, its
        // fetches the test archive's, which holds no release. Oracle: the
        // first recipe's releases refused, by the recipe and the cause.
        let directory = tempfile::tempdir().expect("a directory");
        let (workspace, root) = (
            directory.path().join("workspace"),
            directory.path().join("sysroot"),
        );
        let (registry, output) = (registry(true), Output::new(false));
        let store = directory.path().join("store");
        let components = [Component {
            making: Making::Line {
                names: &["ffmpeg"],
                packages: &[],
                environment: with_llvm,
            },
            ..super::FFMPEG
        }];
        let making = with(&store, &registry, &components);
        match pin(&workspace, &root, &making, &output) {
            Err(Error::Line {
                component: "ffmpeg",
                source:
                    atomos_engine::line::Failure::Unmade {
                        item: atomos_engine::line::Item::Recipe(recipe),
                        cause,
                    },
            }) => {
                // The line's own ninja, a run input of every meson recipe
                // since de99f3dfbeb (roadmap M15.122), is made before
                // dav1d, the first meson recipe of FFmpeg's line.
                assert_eq!(recipe, "ninja");
                assert!(
                    matches!(*cause, atomos_engine::line::Unmade::Releases(_)),
                    "{cause:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        // An environment without its LLVM: refused before a recipe is
        // asked for.
        let without = [Component {
            making: Making::Line {
                names: &["ffmpeg"],
                packages: &[],
                environment: |facility, _| {
                    environment(facility)?;
                    facility.kept_environment(
                        (&[], &[(RECIPE, [1; 32])]),
                        &|_: &mut Build<'_>, _: Variant, _: &[String]| Ok(()),
                    )
                },
            },
            ..super::FFMPEG
        }];
        assert!(matches!(
            pin(
                &workspace,
                &root,
                &with(&store, &registry, &without),
                &output
            ),
            Err(Error::Llvm {
                component: "ffmpeg",
                ..
            })
        ));
    }

    #[test]
    fn a_build_answers_its_component_or_why_it_is_none() {
        // Requirement: what the facility's build of a component of the line
        // hands back keeps its lock list and warnings beside the component
        // (`flattened`). Technique: one of each answer. Oracle: the fields
        // given.
        let kept = || Kept {
            tree: Rootfs::new(),
            address: KEY,
            made: Made::Kept,
        };
        let made = super::flattened(atomos_engine::standalone::Made {
            made: Ok(kept()),
            lock: Some(atomos_engine::lock::Lock::default()),
            warnings: Vec::new(),
        })
        .expect("a component");
        assert_eq!(made.made.address, KEY);
        assert!(made.lock.is_some());
        assert!(matches!(
            super::flattened(atomos_engine::standalone::Made {
                made: Err(Error::Llvm {
                    component: "ffmpeg",
                    found: Vec::new(),
                }),
                lock: None,
                warnings: Vec::new(),
            }),
            Err(Error::Llvm {
                component: "ffmpeg",
                ..
            })
        ));
    }

    /// What `recipe`'s build would install: each declared output as
    /// declared -- a file holding its path, a directory holding one header
    /// -- and each path left out.
    fn as_declared(recipe: &atomos_recipe::Recipe) -> Rootfs {
        use atomos_recipe::outputs::Kind;
        let mut tree = Rootfs::new();
        for output in recipe.outputs.all() {
            let path = output.path.to_string();
            match &output.kind {
                Kind::File { .. } => tree.write(&path, path.as_bytes(), 0o644).expect("a file"),
                Kind::Link { target } => tree.link(&path, target.as_str()).expect("a link"),
                Kind::Directory => tree
                    .write(&format!("{path}/one.h"), b"h", 0o644)
                    .expect("a header"),
            }
        }
        for left in &recipe.outputs.left_out {
            let path = left.path.to_string();
            tree.write(&path, path.as_bytes(), 0o644)
                .expect("a file left out");
        }
        tree
    }

    /// A recipe's result, as the line hands it back: `destination` under
    /// `under`, `made` so.
    /// A recipe's releases where it has none: no file, nothing held to a tag.
    fn nothing_released() -> atomos_engine::line::Releases {
        atomos_engine::line::Releases {
            files: Vec::new(),
            tagged: Vec::new(),
        }
    }

    fn made_of(destination: Rootfs, under: [u8; 32], made: Made) -> atomos_engine::line::Made {
        atomos_engine::line::Made {
            under,
            digests: atomos_engine::line::artefact_of(&destination).digests(),
            made,
            unmarked: Vec::new(),
            realised: std::sync::Arc::new(atomos_engine::sandbox::Realised {
                destination,
                debug: Rootfs::new(),
                effective: None,
            }),
            tagged: String::new(),
            environment_runtime: Vec::new(),
        }
    }

    #[test]
    fn a_component_of_the_line_s_recipes_is_every_recipe_s_destination_in_one_tree() {
        // Requirement: FFmpeg's component is FFmpeg and every library it
        // links, built by the base line's own recipes, each after what it
        // reads, and kept: a second laying builds nothing (roadmap M24.8,
        // the coordinator's order of 2026-12-30). Technique: the line's
        // real recipes, a stand-in sandbox that makes what each declares,
        // and the part asked for twice on one store. Oracle: the recipes'
        // own outputs and inputs, and the address of every key in order.
        let recipes = atomos_base_line::recipes().expect("the recipes read");
        let directory = tempfile::tempdir().expect("a directory");
        let cache = atomos_engine::store::Cache::at(directory.path()).expect("a store");
        let mut environment = Rootfs::new();
        environment
            .write("/usr/lib/llvm-19/bin/clang", b"\x7fELF", 0o755)
            .expect("written");
        let asked = std::sync::Mutex::new(Vec::new());
        let realise = |realisation: &atomos_engine::sandbox::Realisation<'_>| {
            asked
                .lock()
                .expect("the record")
                .push(realisation.recipe.to_owned());
            let recipe = (recipes.iter())
                .find(|recipe| recipe.name.as_str() == realisation.recipe)
                .expect("a recipe of the line");
            Ok(atomos_engine::sandbox::Realised {
                destination: as_declared(recipe),
                debug: Rootfs::new(),
                effective: None,
            })
        };
        let names = ["ffmpeg"];
        let tokens = tempfile::tempdir().expect("a directory");
        let pool = atomos_engine::jobs::Pool::own(tokens.path(), 1).expect("a job server");
        let made = super::line_part(
            "ffmpeg",
            (&environment, &names),
            (&cache, &pool),
            (&|_| Ok(nothing_released()), &realise),
        )
        .expect("built");
        let built = asked.lock().expect("the record").clone();
        assert_eq!(built.last().map(String::as_str), Some("ffmpeg"));
        for name in [
            "dav1d",
            "opus",
            "libogg",
            "libvorbis",
            "lame",
            "libvpx",
            "svt-av1",
            "libva",
            "libdrm",
            "zlib-rs",
        ] {
            assert!(built.iter().any(|title| title == name), "{name}: {built:?}");
        }
        assert_eq!(made.made, Made::Built);
        for name in &built {
            let recipe = (recipes.iter())
                .find(|recipe| recipe.name.as_str() == name)
                .expect("a recipe");
            for output in recipe.outputs.all() {
                let path = output.path.to_string();
                assert!(made.tree.exists(&path), "{name}'s {path}");
            }
        }
        // Again on the same store: every recipe kept, nothing built, the
        // same address.
        asked.lock().expect("the record").clear();
        let again = super::line_part(
            "ffmpeg",
            (&environment, &names),
            (&cache, &pool),
            (&|_| Ok(nothing_released()), &realise),
        )
        .expect("kept");
        assert!(asked.lock().expect("the record").is_empty());
        assert_eq!(again.made, Made::Kept);
        assert_eq!(again.address, made.address);
        assert_eq!(again.tree.entries(), made.tree.entries());
        // A name of no recipe of the line.
        assert!(matches!(
            super::line_part(
                "ffmpeg",
                (&environment, &["no-such-recipe"]),
                (&cache, &pool),
                (&|_| Ok(nothing_released()), &realise),
            ),
            Err(Error::Line { component: "ffmpeg", source: atomos_engine::line::Failure::Unknown(name) })
                if name == "no-such-recipe"
        ));
        // An environment without its LLVM.
        assert!(matches!(
            super::line_part(
                "ffmpeg",
                (&Rootfs::new(), &names),
                (&cache, &pool),
                (&|_| Ok(nothing_released()), &realise),
            ),
            Err(Error::Llvm {
                component: "ffmpeg",
                ..
            })
        ));
    }

    #[test]
    fn the_environment_s_llvm_is_its_one_release_s_directory_as_a_tree() {
        // Requirement: the line's runner finds Clang and LLVM's tools at
        // /opt/llvm/bin, where the environment's own release is laid
        // (`line::Alone`). Technique: environments of one release, of two,
        // of none, and one whose LLVM links a file outside it. Oracle: the
        // paths written below usr/lib/llvm-19.
        let release = || {
            let mut environment = Rootfs::new();
            environment
                .write("/usr/lib/llvm-19/bin/clang", b"clang", 0o755)
                .expect("written");
            environment
                .write("/usr/lib/llvm-19/lib/libLLVM.so.19.1", b"llvm", 0o644)
                .expect("written");
            environment
                .write("/usr/lib/x86_64-linux-gnu/libc.so.6", b"libc", 0o755)
                .expect("written");
            environment
                .write("/usr/lib/llvm-tools.txt", b"not a release", 0o644)
                .expect("written");
            environment
        };
        let mut environment = release();
        environment
            .put(
                "/usr/lib/llvm-19/bin/clang-19",
                atomos_modulekit::rootfs::Entry {
                    content: atomos_modulekit::rootfs::Content::HardLink(
                        "usr/lib/llvm-19/bin/clang".to_owned(),
                    ),
                    ..atomos_modulekit::rootfs::Entry::file(Vec::new(), 0o755)
                },
            )
            .expect("a hard link");
        // A link out of the release's directory, as Debian lays some of
        // its libraries: kept as it is.
        environment
            .link(
                "/usr/lib/llvm-19/lib/libclang-cpp.so.19",
                "../../x86_64-linux-gnu/libclang-cpp.so.19",
            )
            .expect("a link");
        let (llvm, at) = super::llvm_of("ffmpeg", &environment).expect("one release");
        assert_eq!(at, "usr/lib/llvm-19");
        assert!(matches!(
            llvm.entry("/lib/libclang-cpp.so.19").map(|entry| &entry.content),
            Some(atomos_modulekit::rootfs::Content::Symlink(target))
                if target == "../../x86_64-linux-gnu/libclang-cpp.so.19"
        ));
        assert_eq!(llvm.read("/bin/clang"), Some(&b"clang"[..]));
        assert_eq!(llvm.read("/lib/libLLVM.so.19.1"), Some(&b"llvm"[..]));
        assert!(matches!(
            llvm.entry("/bin/clang-19").map(|entry| &entry.content),
            Some(atomos_modulekit::rootfs::Content::HardLink(target)) if target == "bin/clang"
        ));
        assert!(!llvm.exists("/x86_64-linux-gnu"));
        assert!(!llvm.exists("/libc.so.6"));
        // Two releases: which the recipes are built by is no choice of
        // this program's.
        let mut two = release();
        two.write("/usr/lib/llvm-18/bin/clang", b"clang", 0o755)
            .expect("written");
        match super::llvm_of("ffmpeg", &two) {
            Err(error @ Error::Llvm { .. }) => assert_eq!(
                error.to_string(),
                "the environment of the sysroot's ffmpeg holds usr/lib/llvm-18 and \
                 usr/lib/llvm-19 where it is to hold one directory usr/lib/llvm-<major>, its \
                 Clang's and its tools'"
            ),
            other => panic!("{other:?}"),
        }
        // None, and no usr/lib at all.
        let mut none = Rootfs::new();
        none.write("/usr/lib/x86_64-linux-gnu/libc.so.6", b"libc", 0o755)
            .expect("written");
        assert!(matches!(
            super::llvm_of("ffmpeg", &none),
            Err(Error::Llvm {
                component: "ffmpeg",
                ..
            })
        ));
        assert!(matches!(
            super::llvm_of("ffmpeg", &Rootfs::new()),
            Err(Error::Llvm {
                component: "ffmpeg",
                found,
            }) if found.is_empty()
        ));
        // A file of the release linked from elsewhere: no tree alone.
        let mut crossing = Rootfs::new();
        crossing
            .write("/usr/bin/clang-19", b"clang", 0o755)
            .expect("written");
        crossing
            .put(
                "/usr/lib/llvm-19/bin/clang",
                atomos_modulekit::rootfs::Entry {
                    content: atomos_modulekit::rootfs::Content::HardLink(
                        "usr/bin/clang-19".to_owned(),
                    ),
                    ..atomos_modulekit::rootfs::Entry::file(Vec::new(), 0o755)
                },
            )
            .expect("a hard link");
        assert!(matches!(
            super::llvm_of("ffmpeg", &crossing),
            Err(Error::LlvmTree {
                component: "ffmpeg",
                ..
            })
        ));
    }

    #[test]
    fn a_component_s_recipes_are_joined_under_every_key_and_a_path_laid_twice_is_refused() {
        // Requirement: the component's tree is every recipe's destination,
        // its address every recipe's key, so that another recipe's build
        // is another pin; one recipe never hides another's file. Technique:
        // two results sharing a directory, then a file. Oracle: the framed
        // digest of the keys, computed here.
        let one = || {
            let mut tree = Rootfs::new();
            tree.write("/usr/include/opus/opus.h", b"opus", 0o644)
                .expect("written");
            tree
        };
        let mut two = Rootfs::new();
        two.write("/usr/include/vorbis/codec.h", b"vorbis", 0o644)
            .expect("written");
        let built = atomos_engine::line::Built::from([
            (
                atomos_engine::line::Item::Recipe("libvorbis".to_owned()),
                made_of(two, [2; 32], Made::Kept),
            ),
            (
                atomos_engine::line::Item::Recipe("opus".to_owned()),
                made_of(one(), [1; 32], Made::Kept),
            ),
        ]);
        let joined = super::joined("ffmpeg", &built).expect("joined");
        assert_eq!(
            joined.tree.read("/usr/include/opus/opus.h"),
            Some(&b"opus"[..])
        );
        assert_eq!(
            joined.tree.read("/usr/include/vorbis/codec.h"),
            Some(&b"vorbis"[..])
        );
        assert_eq!(joined.made, Made::Kept);
        assert_eq!(
            joined.address,
            atomos_cryptography::digest::framed("atomos sysroot line part", &[&[2; 32], &[1; 32]])
        );
        // One built: the part is.
        let mut fresh = built.clone();
        fresh.insert(
            atomos_engine::line::Item::Recipe("opus".to_owned()),
            made_of(one(), [3; 32], Made::Built),
        );
        let rebuilt = super::joined("ffmpeg", &fresh).expect("joined");
        assert_eq!(rebuilt.made, Made::Built);
        assert_ne!(rebuilt.address, joined.address);
        // A file two lay.
        let mut clash = Rootfs::new();
        clash
            .write("/usr/include/opus/opus.h", b"another", 0o644)
            .expect("written");
        let mut twice = built;
        twice.insert(
            atomos_engine::line::Item::Recipe("libogg".to_owned()),
            made_of(clash, [4; 32], Made::Kept),
        );
        assert!(matches!(
            super::joined("ffmpeg", &twice),
            Err(Error::Joined {
                component: "ffmpeg",
                source: atomos_engine::line::Unjoined::Twice { path, first, second },
            }) if path == "usr/include/opus/opus.h" && first == "libogg" && second == "opus"
        ));
    }

    #[test]
    fn ffmpeg_s_component_is_the_line_s_recipe_built_in_its_own_environment() {
        // Requirement: the sysroot's FFmpeg is the base line's recipe
        // `ffmpeg` of the release atomos-media-codec binds, its environment
        // naming every build system its closure runs and Clang's LLVM
        // (decision 0399 point 5; the coordinator's order of 2026-12-30).
        // Technique: the constant read against the recipe. Oracle: the
        // recipe's own version and the recipes' build systems.
        let recipes = atomos_base_line::recipes().expect("the recipes read");
        let ffmpeg = (recipes.iter())
            .find(|recipe| recipe.name.as_str() == "ffmpeg")
            .expect("the line's FFmpeg");
        assert_eq!(super::FFMPEG.name, "ffmpeg");
        assert_eq!(ffmpeg.version.to_string(), super::FFMPEG.release);
        let Making::Line {
            names,
            packages: environment,
            ..
        } = super::FFMPEG.making
        else {
            panic!("FFmpeg is the line's");
        };
        assert_eq!(names, ["ffmpeg"]);
        for tool in [
            "clang",
            "llvm",
            "cargo",
            "rustc",
            "meson",
            "ninja-build",
            "cmake",
            "nasm",
        ] {
            assert!(environment.contains(&tool), "{tool}");
        }
        let mut sorted = environment.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, environment, "sorted, each once");
    }

    #[test]
    fn the_sysroot_takes_of_ovmf_s_result_its_flash_images_and_their_record() {
        // Requirement: the firmware a test machine starts on is laid as a
        // component of the sysroot, by the same path OpenZFS's libraries
        // take (ovmfsipi addendum R128-6 (1)). Technique: OVMF's result, its
        // files and a directory. Oracle: `atomos_sysroot::holds`, the
        // firmware's one directory.
        let mut tree = Rootfs::new();
        for (path, bytes) in [
            (
                "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
                b"code".as_slice(),
            ),
            ("/usr/share/OVMF/OVMF_VARS_4M.fd", b"variables"),
            ("/usr/share/OVMF/OVMF_CODE_4M.secboot.record", b"record"),
        ] {
            tree.write(path, bytes, 0o644).expect("written");
        }
        let made = held("ovmf", &tree).expect("taken");
        assert_eq!(
            made.keys().collect::<Vec<_>>(),
            [
                "usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
                "usr/share/OVMF/OVMF_CODE_4M.secboot.record",
                "usr/share/OVMF/OVMF_VARS_4M.fd"
            ]
        );
        assert_eq!(
            made.get("usr/share/OVMF/OVMF_VARS_4M.fd"),
            Some(&laid::Content::File {
                bytes: b"variables".to_vec(),
                mode: 0o644
            })
        );
    }
}
