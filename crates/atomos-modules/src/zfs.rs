// SPDX-License-Identifier: Apache-2.0

//! `zfs` -- **SPIKE, roadmap M19.1, not production code.** OpenZFS built in
//! the build sandbox against the image's own kernel ([decision 0054]).
//!
//! What it shows, and what it measures
//! ([measurement 0086](../../../docs/measurements/0086-openzfs-built-in-the-sandbox.md)):
//! that today's sandbox -- one id, the owners emulation -- installs a
//! compiler, the kernel's headers and OpenZFS's build dependencies, and
//! compiles `zfs.ko`, `spl.ko` and the userland of the same release; how
//! long that takes, cold and from the cache.
//!
//! What it is not, and what M15.24 and M19.2 replace:
//!
//! - **Not the facility of [decision 0056].** The environment is a copy of
//!   the image as the kernel step left it, with the build dependencies
//!   installed into the copy through [`crate::apt`]: the image never sees
//!   the compiler, but the environment is not yet one made only of the
//!   packages a recipe names, and it is not cached apart from the step.
//! - **The source is not fetched.** The release tarball lies beside the
//!   configuration and is held here to the SHA-256 its signed checksum file
//!   names; the engine's own fetch and OpenPGP check against the release
//!   key's fingerprint are M19.2's.
//! - **Nothing is signed or packaged.** The modules and the userland are
//!   written into the image as files, where M19.2 signs the modules outside
//!   the sandbox and installs the result as a `.deb`.
//! - **The kernel's headers come by the metapackage**, `linux-headers-amd64`,
//!   which names the same ABI as `linux-image-amd64` at one state of the
//!   archive; the step refuses when the two disagree rather than build
//!   against another kernel.
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::schema::{Config, Target};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sources::{Need, Source};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// The name the configuration and the build log use.
pub const ID: &str = "zfs";

/// The OpenZFS release this spike builds: the current stable series.
const VERSION: &str = "2.4.5";

/// Its release tarball, beside the configuration.
const TARBALL: &str = "zfs-2.4.5.tar.gz";

/// The SHA-256 `zfs-2.4.5.sha256.asc` names, signed by the release key
/// `4F3B A9AB 6D1F 8D68 3DC2 DFB5 6AD8 60EE D459 8027`.
const SHA256: &str = "d67b9492c4457e0825fe9265e5a5fd4d7563b0d0a75ca91e5bcf9674f1d3dfec";

/// What the build needs, and the image never gets: the compiler Debian's
/// kernel was built with, the headers of the kernel the image carries, the
/// autotools, and the libraries OpenZFS's userland links -- Debian's, as
/// §3 asks of every C library.
const PACKAGES: &[&str] = &[
    "linux-headers-amd64",
    "build-essential",
    "autoconf",
    "automake",
    "libtool",
    "pkgconf",
    "uuid-dev",
    "libblkid-dev",
    "libudev-dev",
    "libtirpc-dev",
    "libssl-dev",
    "zlib1g-dev",
    "libaio-dev",
    "libcurl4-openssl-dev",
    "libpam0g-dev",
    "libelf-dev",
    "python3",
];

/// Where the build happens in the environment.
const WORK: &str = "/usr/src/atomos-zfs";

/// Where `make install` puts what was built, in the environment.
const OUT: &str = "/usr/src/atomos-zfs/out";

/// How long the step may take: the build dependencies' install and the
/// compile. A spike's bound, not a measured one.
const LIMIT: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::minutes(30);

/// What of `make install` goes into the image: the modules and the
/// programs and libraries a machine runs. Not the units, `udev` rules and
/// presets: a module may not write where a package's units live (§12a), and
/// they come with the `.deb` M19.2 installs; nor anything a compiler reads.
fn shipped(path: &str) -> bool {
    const TAKEN: &[&str] = &[
        "usr/lib/modules/",
        "usr/sbin/",
        "usr/bin/",
        "usr/lib/x86_64-linux-gnu/",
        "usr/libexec/zfs/",
        "etc/zfs/",
    ];
    TAKEN
        .iter()
        .any(|prefix| path.starts_with(prefix) || prefix.trim_end_matches('/') == path)
        && !std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "a" || extension == "la")
        && !path.contains("/pkgconfig/")
}

/// The module.
#[derive(Debug)]
pub struct Zfs;

impl Module for Zfs {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // After the kernel, whose ABI it builds against.
        &[apt::ID, crate::kernel::ID]
    }

    /// One step, on a machine with pools of its own (decision 0054: an
    /// image that needs no local pool gets no ZFS).
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        if config.storage.is_none() || config.target_or_default() == Target::NetworkBoot {
            return Ok(Vec::new());
        }
        Ok(vec![
            Step::new(ID, format!("Build OpenZFS {VERSION} (spike)"), LIMIT)
                .writes_anything()
                .installs(PACKAGES.iter().copied())
                .reading(Need::file(TARBALL))
                .with("version", VERSION)
                .with("sha256", SHA256),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let started = std::time::Instant::now();
        let kernel = kernel_of(build.image)?;
        let tarball = verified(build)?;

        // The environment: the image as the kernel step left it, and the
        // build dependencies installed into it -- never into the image.
        let mut environment = Rootfs::seeded(build.image.entries().clone())
            .map_err(|source| Error::tree(ID, "copying the image as the environment", source))?;
        {
            let mut beside = Build {
                image: &mut environment,
                sources: build.sources,
                sandbox: build.sandbox,
                written: build.written,
            };
            apt::install(
                &mut beside,
                &Request {
                    packages: PACKAGES.iter().map(|name| (*name).to_owned()).collect(),
                },
            )?;
        }
        let installed = started.elapsed();
        let (common, object) = headers(&environment, &kernel)?;
        environment
            .write(&format!("{WORK}/{TARBALL}"), &tarball, 0o644)
            .map_err(|source| Error::tree(ID, "laying the source down", source))?;

        build
            .sandbox
            .run(
                &mut environment,
                &commands(&common, &object),
                &environment_variables(),
            )
            .map_err(|refusal| {
                Error::sandboxed(ID, format!("building OpenZFS {VERSION}"), refusal)
            })?;
        let compiled = started.elapsed();

        let (files, bytes) = take_out(&environment, build.image, &kernel)?;
        tracing::info!(
            "zfs (spike): OpenZFS {VERSION} for {kernel}: build dependencies {:.1} s, compiled \
             {:.1} s, {files} files ({bytes} bytes) into the image",
            installed.as_secs_f64(),
            compiled.saturating_sub(installed).as_secs_f64(),
        );
        Ok(())
    }
}

/// The one kernel the image carries, by its release: the directory under
/// `usr/lib/modules`.
fn kernel_of(image: &Rootfs) -> Result<String, Error> {
    let kernels: BTreeSet<&str> = image
        .entries()
        .keys()
        .filter_map(|path| path.strip_prefix("usr/lib/modules/"))
        .filter_map(|rest| rest.split('/').next())
        .filter(|name| !name.is_empty())
        .collect();
    let mut each = kernels.iter();
    match (each.next(), each.next()) {
        (Some(kernel), None) => Ok((*kernel).to_owned()),
        _ => Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the image carries {} kernels ({}); OpenZFS is built against exactly one",
                kernels.len(),
                kernels.iter().copied().collect::<Vec<_>>().join(", ")
            ),
        }),
    }
}

/// The release tarball beside the configuration, held to [`SHA256`].
fn verified(build: &Build<'_>) -> Result<Vec<u8>, Error> {
    let source = build
        .sources
        .read(TARBALL)
        .map_err(|source| Error::source(ID, format!("reading {TARBALL}"), source))?;
    let Source::File { contents, .. } = source else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("{TARBALL} is not a file"),
        });
    };
    let found = hex(&openssl::sha::sha256(&contents));
    if found != SHA256 {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{TARBALL} has the SHA-256 {found}, and its signed checksum file names {SHA256}"
            ),
        });
    }
    Ok(contents)
}

/// Lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The kernel's two header trees in the environment -- the common sources and
/// the architecture's build objects -- refused unless they are `kernel`'s.
fn headers(environment: &Rootfs, kernel: &str) -> Result<(String, String), Error> {
    let object = format!("usr/src/linux-headers-{kernel}");
    let common = format!(
        "usr/src/linux-headers-{}-common",
        kernel.strip_suffix("-amd64").unwrap_or(kernel)
    );
    for tree in [&object, &common] {
        if !environment.exists(&format!("/{tree}")) {
            let present: Vec<&str> = environment
                .entries()
                .keys()
                .filter_map(|path| path.strip_prefix("usr/src/"))
                .filter(|rest| rest.starts_with("linux-headers-") && !rest.contains('/'))
                .collect();
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "the image's kernel is {kernel}, and the headers installed are {}: the \
                     metapackages named two ABIs",
                    present.join(", ")
                ),
            });
        }
    }
    Ok((format!("/{common}"), format!("/{object}")))
}

/// The recipe's fixed commands: unpack, configure, compile, install into
/// [`OUT`], and take the build tree away so that only what was built comes
/// back out of the sandbox.
fn commands(common: &str, object: &str) -> Vec<Vec<String>> {
    let source = format!("{WORK}/zfs-{VERSION}");
    let jobs = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let owned = |command: &[&str]| command.iter().map(|part| (*part).to_owned()).collect();
    let mut configure: Vec<String> = owned(&["env", "-C", &source, "./configure"]);
    configure.extend(
        [
            "--prefix=/usr",
            "--sysconfdir=/etc",
            "--localstatedir=/var",
            "--bindir=/usr/bin",
            "--sbindir=/usr/sbin",
            "--libdir=/usr/lib/x86_64-linux-gnu",
            "--with-config=all",
            &format!("--with-linux={common}"),
            &format!("--with-linux-obj={object}"),
            "--with-udevdir=/usr/lib/udev",
            "--with-mounthelperdir=/usr/sbin",
            "--with-systemdunitdir=/usr/lib/systemd/system",
            "--with-systemdpresetdir=/usr/lib/systemd/system-preset",
            "--with-systemdgeneratordir=/usr/lib/systemd/system-generators",
            "--with-systemdmodulesloaddir=/usr/lib/modules-load.d",
            "--enable-systemd",
            "--disable-sysvinit",
            "--disable-pyzfs",
        ]
        .iter()
        .map(|flag| (*flag).to_owned()),
    );
    vec![
        owned(&[
            "tar",
            "--no-same-owner",
            "-xzf",
            &format!("{WORK}/{TARBALL}"),
            "-C",
            WORK,
        ]),
        configure,
        owned(&["make", "-s", "-C", &source, &format!("-j{jobs}")]),
        owned(&[
            "make",
            "-s",
            "-C",
            &source,
            "install",
            &format!("DESTDIR={OUT}"),
        ]),
        owned(&["rm", "-rf", &source, &format!("{WORK}/{TARBALL}")]),
    ]
}

/// The environment the recipe's commands run in: fixed, whatever the
/// builder's own.
fn environment_variables() -> BTreeMap<String, String> {
    [
        ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        ("LC_ALL", "C.UTF-8"),
        ("LANG", "C.UTF-8"),
        ("KBUILD_BUILD_USER", "atomos"),
        ("KBUILD_BUILD_HOST", "atomos"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

/// Copy what was built from the environment into the image: the modules to
/// the kernel's tree (`lib/modules` under [`OUT`] is `usr/lib/modules` on a
/// merged `/usr`), the rest where `make install` put it. How many files, and
/// their bytes.
fn take_out(environment: &Rootfs, image: &mut Rootfs, kernel: &str) -> Result<(usize, u64), Error> {
    let out = OUT.trim_start_matches('/');
    let mut built: Vec<(String, &Entry)> = Vec::new();
    for (path, entry) in environment.entries() {
        let Some(rest) = path
            .strip_prefix(out)
            .and_then(|rest| rest.strip_prefix('/'))
        else {
            continue;
        };
        // `lib` is a link to `usr/lib` in the image, and a write through it is
        // refused: the modules' tree is placed under `usr/lib`, and `lib`
        // and `lib/modules` themselves are the image's already.
        let rest = match rest.strip_prefix("lib/modules/") {
            Some(modules) => format!("usr/lib/modules/{modules}"),
            None if rest == "lib" || rest.starts_with("lib/") => continue,
            None => rest.to_owned(),
        };
        if shipped(&rest) {
            built.push((rest, entry));
        }
    }
    if !built.iter().any(|(path, _)| {
        path.starts_with(&format!("usr/lib/modules/{kernel}/")) && path.contains("/zfs.ko")
    }) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the build installed no zfs.ko for {kernel}"),
        });
    }
    let (mut files, mut bytes) = (0, 0);
    for (path, entry) in built {
        let entry = match &entry.content {
            Content::Directory => {
                if image.exists(&format!("/{path}")) {
                    continue;
                }
                entry.clone()
            }
            Content::File(contents) => {
                files += 1;
                bytes += contents.len() as u64;
                entry.clone()
            }
            Content::Symlink(_) => entry.clone(),
            Content::HardLink(target) => {
                let Some(contents) = environment.read(&format!("/{target}")) else {
                    continue;
                };
                files += 1;
                bytes += contents.len() as u64;
                Entry::file(contents.to_vec(), entry.mode)
            }
        };
        image
            .put(&format!("/{path}"), entry)
            .map_err(|source| Error::tree(ID, format!("placing {path}"), source))?;
    }
    Ok((files, bytes))
}
