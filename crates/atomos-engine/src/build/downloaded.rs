// SPDX-License-Identifier: Apache-2.0

//! What the build downloaded and laid into the image as it is, for the
//! record and the bill of materials (decision 0047's "in the SBOM, scanned";
//! decision 0162's inventory, "Go components and loose binaries"; roadmap
//! M4.82, M15.69): each download a step lays by the one call that lays one
//! (`atomos_modulekit::build::Build::lay`), named from the plan -- the place
//! and the mode its step planned, the pin the build resolved -- so that a
//! step taken from the cache is named as one that ran. A file a step lays
//! of a downloaded archive (`atomos_modulekit::build::Build::lay_entry`) is
//! named the same way, as the file it is -- its own SHA-256, which its
//! module pins, its place, and the archive it came from, the package its
//! package URL names it a file of -- never as the archive, which no
//! machine carries. A file a module's declared action makes of a
//! download's bytes, which its realiser lays at the file's place (roadmap
//! M15.79), is named the same way, of the declaration's place and the
//! lock's pin.
//!
//! The finished tree is held to the plan: the bytes at the place are the
//! bytes pinned -- the download's, or the file's of it laid -- read once
//! every step has run, or the build stops -- a later
//! step that wrote over a download would leave the bill naming a file the
//! image does not carry. A download that is a program, an ELF file, is read
//! for the Go modules its own build information names
//! ([`atomos_elf::go_build`]), the one reader of ELF; a program whose
//! information does not read stops the build rather than leaving its
//! modules out unsaid. What the program carries and unpacks itself is not
//! opened here: its module says it ([`atomos_modulekit::download::Wanted::carried`]),
//! and the bill says it beside the program.

use atomos_modulekit::download::{Download, Laying};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::manifest::{Downloaded, GoModule, GoProgram, GoReplacement, digest};

atomos_error::error! {
    /// Why a download laid into the image cannot be named as it is.
    #[derive(Debug)]
    pub enum Error {
        /// A download a step lays, or lays a file of, was pinned to no file: a
        /// build pins every download before it keys a step.
        #[error("the download {name} a step lays at {path} is pinned to no file")]
        Unpinned {
            /// The download, by its name.
            name: String,
            /// Where its step lays it.
            path: String,
        },
        /// The finished tree holds no file where a step laid a download: a later
        /// step took it out.
        #[error("the download {name} was laid at {path}, and the finished tree holds no file there")]
        Gone {
            /// The download, by its name.
            name: String,
            /// Where its step laid it.
            path: String,
        },
        /// The finished tree holds other bytes where a step laid a download
        /// than the file pinned: a later step wrote over it.
        #[error(
            "the download {name} was laid at {path} as sha256:{pinned}, and the finished tree holds \
             sha256:{held} there: a later step wrote over it"
        )]
        Replaced {
            /// The download, by its name.
            name: String,
            /// Where its step laid it.
            path: String,
            /// The SHA-256 it was pinned to.
            pinned: String,
            /// The SHA-256 of what the tree holds there.
            held: String,
        },
        /// A downloaded program's own build information does not read.
        #[error("the Go build information of the download {name}, laid at {path}, does not read")]
        Unread {
            /// The download, by its name.
            name: String,
            /// Where its step laid it.
            path: String,
            /// What the reader of ELF said.
            #[source]
            source: Box<atomos_elf::Error>,
        },
        /// A download its module names the Go program of a main module is no
        /// such program: its build information names another main module, or
        /// none.
        #[error(
            "the download {name}, laid at {path}, is named the Go program of {module}, and its own \
             build information names {}",
            main.as_deref().map_or_else(|| "no main module".to_owned(), |main| format!("{main} instead"))
        )]
        Module {
            /// The download, by its name.
            name: String,
            /// Where its step laid it.
            path: String,
            /// The main module its module names ([`atomos_modulekit::download::Wanted::module`]).
            module: String,
            /// The main module its build information names, where it names one.
            main: Option<String>,
        },
    }
}

/// How every version of a Go module begins (Go's module reference,
/// "Versions": a semantic version and a `v` before it); what its build
/// information says of a main module built outside its version control,
/// `(devel)`, names none.
const VERSIONED: char = 'v';

/// The first bytes of an ELF file (the System V ABI's `ELFMAG`): what a
/// downloaded program begins with.
const ELF: &[u8] = b"\x7fELF";

/// Every download `steps` lay into the image, and every file of one they
/// lay, in their order, as the finished tree `rootfs` holds it: what a
/// module lays ([`Step::downloads`]), and each file a declared action's
/// realiser makes of a download's bytes ([`Step::realised_files`]), named
/// the same way.
///
/// # Errors
///
/// [`Error`], for a download pinned to nothing, one the tree no longer
/// holds as pinned, and a program whose Go build information does not read.
pub fn downloaded<'a>(
    rootfs: &Rootfs,
    steps: impl IntoIterator<Item = &'a Step>,
) -> Result<Vec<Downloaded>, Error> {
    steps
        .into_iter()
        .flat_map(|step| {
            let laid = step.downloads.iter().flat_map(|download| {
                download
                    .layings
                    .iter()
                    .map(move |laying| held(rootfs, download, laying))
            });
            let realised = step
                .realised_files()
                .map(move |(name, file)| realised(rootfs, step, name, file.path.text()));
            laid.chain(realised)
        })
        .collect()
}

/// The file at `path` a realiser of `step` made of the bytes of its
/// download `name`, as the finished tree `rootfs` holds it: named as a
/// download a module lays whole is, of the declaration's address and the
/// lock's pin -- no module wants it, so it says no package URL, module or
/// carried part of its own, and its version is none.
fn realised(rootfs: &Rootfs, step: &Step, name: &str, path: &str) -> Result<Downloaded, Error> {
    let (owned, path) = (name.to_owned(), path.to_owned());
    let Some(pin) = step.pinned(name) else {
        return Err(Error::Unpinned { name: owned, path });
    };
    let template = step
        .realised_downloads()
        .find(|download| download.name.text() == name)
        .map_or_else(
            || pin.url.clone(),
            |download| download.url.text().to_owned(),
        );
    let (sha256, program, go) = read(rootfs, (name, &path), &pin.sha256)?;
    Ok(Downloaded {
        purl: generic(name, None, &sha256, &pin.url),
        name: owned,
        path,
        entry: None,
        sha256,
        url: pin.url.clone(),
        template,
        version: None,
        program,
        carried: None,
        go,
    })
}

/// The file at `path` the download `name` was laid as, read from the
/// finished tree `rootfs` and held to `pinned`: its SHA-256, whether it is
/// a program, and a program's Go build information, where it has some.
fn read(
    rootfs: &Rootfs,
    (name, path): (&str, &str),
    pinned: &str,
) -> Result<(String, bool, Option<GoProgram>), Error> {
    let Some(bytes) = rootfs.read(path) else {
        return Err(Error::Gone {
            name: name.to_owned(),
            path: path.to_owned(),
        });
    };
    let sha256 = digest(bytes);
    if sha256 != pinned {
        return Err(Error::Replaced {
            name: name.to_owned(),
            path: path.to_owned(),
            pinned: pinned.to_owned(),
            held: sha256,
        });
    }
    let program = bytes.starts_with(ELF);
    let go = if program {
        atomos_elf::go_build(bytes)
            .map_err(|source| Error::Unread {
                name: name.to_owned(),
                path: path.to_owned(),
                source: Box::new(source),
            })?
            .map(recorded)
    } else {
        None
    };
    Ok((sha256, program, go))
}

/// `download`, or the file of it `laying` lays, as the finished tree
/// `rootfs` holds it where its step lays it.
fn held(rootfs: &Rootfs, download: &Download, laying: &Laying) -> Result<Downloaded, Error> {
    let wanted = &download.wanted;
    let (name, path) = (wanted.name.to_owned(), laying.path.clone());
    let Some(pin) = &download.pin else {
        return Err(Error::Unpinned { name, path });
    };
    let pinned = laying
        .entry
        .map_or(pin.sha256.as_str(), |entry| entry.sha256);
    let (sha256, program, go) = read(rootfs, (&name, &path), pinned)?;
    let version = wanted.version_at(&pin.url).map(str::to_owned);
    let go = named(go, wanted.module, version.as_deref()).map_err(|main| Error::Module {
        name: name.clone(),
        path: path.clone(),
        module: wanted.module.unwrap_or_default().to_owned(),
        main,
    })?;
    let package = match (wanted.purl, &version) {
        (Some(purl), Some(version)) => format!("{purl}@{}", crate::sbom::encoded(version)),
        _ => generic(&name, version.as_deref(), &pin.sha256, &pin.url),
    };
    let entry = laying.entry.map(|entry| entry.name.to_owned());
    let purl = match &entry {
        None => package,
        Some(entry) => format!("{package}#{}", subpath(entry)),
    };
    Ok(Downloaded {
        name,
        path,
        entry,
        sha256,
        url: pin.url.clone(),
        template: wanted.template.to_owned(),
        version,
        purl,
        program,
        carried: wanted.carried.map(str::to_owned),
        go,
    })
}

/// `entry`, a file's name in an archive, as a package URL's subpath names a
/// file of its package: each of its segments percent-encoded as every
/// component of a package URL the bill writes is, `/` between them
/// (purl-spec, "subpath").
fn subpath(entry: &str) -> String {
    entry
        .split('/')
        .map(crate::sbom::encoded)
        .collect::<Vec<_>>()
        .join("/")
}

/// The package URL of a file its publisher publishes in no kind of package:
/// purl-spec's `generic` type, of its name and version, with the qualifiers
/// it names for such a file -- its checksum and where it is downloaded from
/// -- each value percent-encoded as every component of a package URL the
/// bill writes is.
fn generic(name: &str, version: Option<&str>, sha256: &str, url: &str) -> String {
    let encoded = crate::sbom::encoded;
    let version = version.map_or_else(String::new, |version| format!("@{}", encoded(version)));
    format!(
        "pkg:generic/{}{version}?checksum={}&download_url={}",
        encoded(name),
        encoded(&format!("sha256:{sha256}")),
        encoded(url)
    )
}

/// `go`, the build information of a download its module names the Go
/// program of `module`, where it names one, its main module named at the
/// download's `release` where it says no version of its own (`(devel)`):
/// the main module its build information names instead, or none, where it
/// is not `module`.
fn named(
    go: Option<GoProgram>,
    module: Option<&str>,
    release: Option<&str>,
) -> Result<Option<GoProgram>, Option<String>> {
    let Some(module) = module else {
        return Ok(go);
    };
    let mut go = go.ok_or(None)?;
    let main = go.main.as_mut().ok_or(None)?;
    if main.path != module {
        return Err(Some(main.path.clone()));
    }
    if let Some(release) = release
        && !main.version.starts_with(VERSIONED)
    {
        release.clone_into(&mut main.version);
    }
    Ok(Some(go))
}

/// A Go program's build information as the record keeps it.
fn recorded(build: atomos_elf::go::Build) -> GoProgram {
    let module = |module: atomos_elf::go::Module| GoModule {
        path: module.path,
        version: module.version,
        replaced_by: module.replacement.map(|replacement| GoReplacement {
            path: replacement.path,
            version: replacement.version,
        }),
    };
    GoProgram {
        go: build.go,
        main: build.main.map(module),
        modules: build.modules.into_iter().map(module).collect(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! What the build downloaded and laid, named from the plan and held to
    //! the finished tree.

    use atomos_modulekit::download::{Entry, Pin, Wanted};
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::step::Step;

    use super::{Error, downloaded, named};
    use crate::manifest::{Downloaded, GoModule, GoProgram, GoReplacement, digest};

    /// A release a module pins, as k3s's module names its own.
    pub(crate) const RELEASE: Wanted = Wanted {
        name: "k3s",
        template: "https://github.com/k3s-io/k3s/releases/download/v1.37.4+k3s1/k3s",
        most: 1 << 30,
        sha256: None,
        git: None,
        version: Some("v1.37.4+k3s1"),
        purl: Some("pkg:github/k3s-io/k3s"),
        carried: Some("runc: carried, not inventoried (M24.74)"),
        module: None,
    };

    /// [`RELEASE`] named the Go program of its main module, as k3s's module
    /// names its own.
    pub(crate) const GO_RELEASE: Wanted = Wanted {
        module: Some("example.org/k3s"),
        ..RELEASE
    };

    /// A list its publisher posts each month.
    const MONTHLY: Wanted = Wanted {
        name: "dbip-country-lite",
        template: "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz",
        most: 1 << 26,
        sha256: None,
        git: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    };

    /// A Go program of Go 1.26.12, linked statically as Go links one,
    /// whose build information names `modules`, as the one writer of a
    /// test's ELF files writes it.
    pub(crate) fn go_program(modules: &str) -> Vec<u8> {
        let mut program = atomos_testkit::elf::Builder::new();
        program
            .statically_linked()
            .go_build_information("go1.26.12", modules);
        program.bytes()
    }

    /// The module information of [`go_program`] in the tests: a main
    /// module of no version, containerd's fork in containerd's place, and a
    /// module replaced by a directory.
    pub(crate) const MODULES: &str = "path\texample.org/k3s/cmd/server\n\
        mod\texample.org/k3s\t(devel)\t\n\
        dep\tgithub.com/containerd/containerd/v2\tv2.4.2\n\
        =>\tgithub.com/k3s-io/containerd/v2\tv2.3.8-k3s1\th1:eY0fJSKCCaGO24zc1d+UPOjWM9rUezIA7b16X8PSva4=\n\
        dep\tgithub.com/containerd/go-runc\tv1.1.0\th1:OX4f+/i2y5sUT7LhmcJH7GYrjjhHa1QI4e8yO0gGleA=\n\
        dep\texample.org/local\tv0.0.0\n\
        =>\t../local\t\t\n\
        build\tCGO_ENABLED=1\n";

    /// `bytes` pinned as `wanted` at `url`.
    fn pin(url: &str, bytes: &[u8]) -> Pin {
        Pin {
            url: url.to_owned(),
            sha256: digest(bytes),
            size: bytes.len() as u64,
        }
    }

    /// What the record says of each file it names: its place, its file of
    /// an archive where it is one, and its SHA-256.
    fn said(named: &[Downloaded]) -> Vec<(&str, Option<&str>, &str)> {
        named
            .iter()
            .map(|file| {
                (
                    file.path.as_str(),
                    file.entry.as_deref(),
                    file.sha256.as_str(),
                )
            })
            .collect()
    }

    /// A step that lays `wanted` at `path`, pinned to `bytes` at `url`.
    fn laying(wanted: Wanted, path: &str, (url, bytes): (&str, &[u8])) -> Step {
        let mut step = Step::new(
            ModuleId::new("k3s"),
            "lay",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .laying(wanted, path, 0o755);
        assert!(step.pin(wanted.name, &pin(url, bytes)));
        step
    }

    #[test]
    fn a_downloaded_go_program_is_named_with_its_release_and_its_modules() {
        // Requirement: a download laid into the image is named in the
        // record by its place, the SHA-256 the tree holds, its release and
        // package URL, and a Go program by the modules its build
        // information names, a replacement's version for the module it
        // replaces (REQ-SEC-281). Technique: example, a program laid as
        // k3s's module lays its own, its main module of no version named
        // at the release. Oracle: the plan's place and pin, and the build
        // information written as Go's linker writes it.
        let program = go_program(MODULES);
        let step = laying(GO_RELEASE, "/usr/bin/k3s", (RELEASE.template, &program));
        let mut rootfs = Rootfs::new();
        rootfs.write("/usr/bin/k3s", &program, 0o755).expect("laid");
        let named = downloaded(&rootfs, [&step]).expect("named");
        assert_eq!(named.len(), 1);
        let k3s = &named[0];
        assert_eq!(
            (k3s.name.as_str(), k3s.path.as_str(), k3s.sha256.as_str()),
            ("k3s", "/usr/bin/k3s", digest(&program).as_str())
        );
        assert_eq!(k3s.version.as_deref(), Some("v1.37.4+k3s1"));
        assert_eq!(k3s.purl, "pkg:github/k3s-io/k3s@v1.37.4%2Bk3s1");
        assert!(k3s.program);
        assert_eq!(
            k3s.carried.as_deref(),
            Some("runc: carried, not inventoried (M24.74)")
        );
        let go = k3s.go.as_ref().expect("a Go program");
        assert_eq!(go.go, "go1.26.12");
        assert_eq!(
            go.main,
            Some(GoModule {
                path: "example.org/k3s".to_owned(),
                version: "v1.37.4+k3s1".to_owned(),
                replaced_by: None,
            })
        );
        let linked: Vec<(&str, (&str, Option<&str>))> = go
            .modules
            .iter()
            .map(|module| (module.path.as_str(), module.linked()))
            .collect();
        assert_eq!(
            linked,
            [
                (
                    "github.com/containerd/containerd/v2",
                    ("github.com/k3s-io/containerd/v2", Some("v2.3.8-k3s1"))
                ),
                (
                    "github.com/containerd/go-runc",
                    ("github.com/containerd/go-runc", Some("v1.1.0"))
                ),
                ("example.org/local", ("../local", None)),
            ]
        );
        assert_eq!(
            go.modules[2].replaced_by,
            Some(GoReplacement {
                path: "../local".to_owned(),
                version: None
            })
        );
    }

    #[test]
    fn a_main_module_is_named_at_the_release_only_where_it_names_no_version() {
        // Requirement: the main module of a downloaded Go program is named
        // at the download's release where its build information says no
        // version of its own (`(devel)`), and keeps the version it names
        // (REQ-SEC-281). Technique: partition -- a main module of no
        // version, one of its own, and no release to name. Oracle: Go's
        // module reference, every version a `v` and a semantic version.
        let program = |version: &str| GoProgram {
            go: "go1.26.12".to_owned(),
            main: Some(GoModule {
                path: "example.org/k3s".to_owned(),
                version: version.to_owned(),
                replaced_by: None,
            }),
            modules: Vec::new(),
        };
        let main = |version: &str, release: Option<&str>| {
            named(Some(program(version)), Some("example.org/k3s"), release)
                .expect("named")
                .and_then(|go| go.main)
                .map(|main| main.version)
        };
        assert_eq!(
            main("(devel)", Some("v1.37.4+k3s1")).as_deref(),
            Some("v1.37.4+k3s1")
        );
        assert_eq!(
            main("v1.37.3+k3s1", Some("v1.37.4+k3s1")).as_deref(),
            Some("v1.37.3+k3s1"),
            "the version the program names is kept"
        );
        assert_eq!(main("(devel)", None).as_deref(), Some("(devel)"));
    }

    #[test]
    fn a_downloaded_list_is_data_named_by_its_month_as_a_generic_package() {
        // Requirement: a download its publisher names in no kind of package
        // is named as a generic package of its name, the month its pin
        // names, its SHA-256 and its address (REQ-SEC-281). Technique:
        // example, DB-IP's list as the threats module lays it. Oracle:
        // purl-spec's generic type and its qualifiers `checksum` and
        // `download_url`, percent-encoded by RFC 3986.
        let bytes = b"\x1f\x8b packed";
        let url = MONTHLY.address("2026-11");
        let step = laying(
            MONTHLY,
            "/usr/share/atomos-feeds/countries.gz",
            (&url, bytes),
        );
        let mut rootfs = Rootfs::new();
        rootfs
            .write("/usr/share/atomos-feeds/countries.gz", bytes, 0o644)
            .expect("laid");
        let named = downloaded(&rootfs, [&step]).expect("named");
        let list = &named[0];
        assert!(!list.program);
        assert_eq!((list.go.as_ref(), list.carried.as_ref()), (None, None));
        assert_eq!(list.version.as_deref(), Some("2026-11"));
        assert_eq!(list.template, MONTHLY.template);
        assert_eq!(list.url, url);
        assert_eq!(
            list.purl,
            format!(
                "pkg:generic/dbip-country-lite@2026-11?checksum=sha256%3A{}&download_url=\
                 https%3A%2F%2Fdownload.db-ip.com%2Ffree%2Fdbip-country-lite-2026-11.csv.gz",
                digest(bytes)
            )
        );
    }

    #[test]
    fn a_file_of_an_archive_is_named_as_the_file_laid_a_file_of_its_archive_s_package() {
        // Requirement: a file a step lays of a downloaded archive is named
        // in the record as the file it is -- its place, its own SHA-256, its
        // name in the archive -- and its package URL names the archive's
        // package, by the archive's checksum and address, the file its
        // subpath; and the build stops where the tree holds other bytes
        // there than the file's, the archive's among them (REQ-SEC-281).
        // Technique: example, a face and the licence beside it laid of one
        // release's archive as the fonts library lays them, and breakers.
        // Oracle: purl-spec's generic type, its qualifiers and its subpath,
        // each segment percent-encoded by RFC 3986.
        let archive = b"PK\x03\x04 an archive";
        let (face_bytes, licence_bytes) = (&b"a face"[..], &b"a licence"[..]);
        let wanted = Wanted {
            name: "a-face",
            template: "https://example.org/AFace/releases/download/v1/AFace-v1.zip",
            most: 1 << 20,
            sha256: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            git: None,
            version: Some("v1"),
            purl: None,
            carried: None,
            module: None,
        };
        let entry = |name, bytes: &[u8]| Entry {
            name,
            size: bytes.len() as u64,
            sha256: String::leak(digest(bytes)),
        };
        let (face, licence) = (
            entry("AFace/unhinted/AFace[wght].ttf", face_bytes),
            entry("LICENSE", licence_bytes),
        );
        let mut step = Step::new(
            ModuleId::new("faces"),
            "lay",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .laying_entry(wanted, face, "/usr/share/fonts/AFace.ttf", 0o644)
        .laying_entry(wanted, licence, "/usr/share/doc/a-face/LICENSE", 0o644);
        assert!(step.pin(wanted.name, &pin(wanted.template, archive)));
        let mut rootfs = Rootfs::new();
        rootfs
            .write("/usr/share/fonts/AFace.ttf", face_bytes, 0o644)
            .expect("laid");
        rootfs
            .write("/usr/share/doc/a-face/LICENSE", licence_bytes, 0o644)
            .expect("laid");
        let named = downloaded(&rootfs, [&step]).expect("named");
        assert_eq!(
            said(&named),
            [
                (
                    "/usr/share/fonts/AFace.ttf",
                    Some(face.name),
                    digest(face_bytes).as_str()
                ),
                (
                    "/usr/share/doc/a-face/LICENSE",
                    Some(licence.name),
                    digest(licence_bytes).as_str()
                ),
            ]
        );
        let face_named = &named[0];
        assert_eq!(
            (face_named.name.as_str(), face_named.url.as_str()),
            ("a-face", wanted.template)
        );
        assert_eq!(face_named.version.as_deref(), Some("v1"));
        assert!(!face_named.program && face_named.go.is_none());
        assert_eq!(
            face_named.purl,
            format!(
                "pkg:generic/a-face@v1?checksum=sha256%3A{}&download_url=https%3A%2F%2F\
                 example.org%2FAFace%2Freleases%2Fdownload%2Fv1%2FAFace-v1.zip\
                 #AFace/unhinted/AFace%5Bwght%5D.ttf",
                digest(archive)
            )
        );
        // The archive's bytes where the face is laid: not the face.
        rootfs
            .write("/usr/share/fonts/AFace.ttf", archive, 0o644)
            .expect("written over");
        let replaced = downloaded(&rootfs, [&step]).expect_err("not the face");
        assert!(
            matches!(&replaced, Error::Replaced { pinned, .. } if pinned == face.sha256),
            "{}",
            atomos_error::said(&replaced)
        );
        // A publisher's own package URL keeps the file as its subpath.
        let published = Wanted {
            purl: Some("pkg:github/example/a-face"),
            ..wanted
        };
        let mut step = Step::new(
            ModuleId::new("faces"),
            "lay",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .laying_entry(published, licence, "/usr/share/doc/a-face/LICENSE", 0o644);
        assert!(step.pin(wanted.name, &pin(wanted.template, archive)));
        let named = downloaded(&rootfs, [&step]).expect("named");
        assert_eq!(named[0].purl, "pkg:github/example/a-face@v1#LICENSE");
    }

    #[test]
    fn a_download_the_tree_lost_or_pinned_to_nothing_stops_the_build() {
        // Requirement: the record names a download as the finished tree
        // holds it, and the build stops where the tree holds other bytes
        // there, none, or a program whose build information does not read
        // (REQ-SEC-281). Technique: breakers, one for each. Oracle: the
        // plan's pin.
        let bytes = b"k3s";
        let mut rootfs = Rootfs::new();
        rootfs.write("/usr/bin/k3s", bytes, 0o755).expect("laid");
        // Pinned to nothing.
        let unpinned = Step::new(
            ModuleId::new("k3s"),
            "lay",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .laying(RELEASE, "/usr/bin/k3s", 0o755);
        assert!(matches!(
            downloaded(&rootfs, [&unpinned]),
            Err(Error::Unpinned { .. })
        ));
        // Taken out, and written over.
        let gone = laying(RELEASE, "/usr/bin/gone", (RELEASE.template, bytes));
        assert!(matches!(
            downloaded(&rootfs, [&gone]),
            Err(Error::Gone { .. })
        ));
        let over = laying(RELEASE, "/usr/bin/k3s", (RELEASE.template, b"other"));
        let replaced = downloaded(&rootfs, [&over]).expect_err("written over");
        assert!(
            matches!(replaced, Error::Replaced { .. }),
            "{}",
            atomos_error::said(&replaced)
        );
        // A program whose build information is cut short.
        let mut cut = atomos_testkit::elf::Builder::new();
        cut.statically_linked()
            .section(".go.buildinfo", 1, b"\xff Go buildinf:");
        let cut = cut.bytes();
        rootfs.write("/usr/bin/cut", &cut, 0o755).expect("laid");
        let unread = laying(RELEASE, "/usr/bin/cut", (RELEASE.template, &cut));
        assert!(matches!(
            downloaded(&rootfs, [&unread]),
            Err(Error::Unread { .. })
        ));
        // Named the Go program of a main module it is not, or of a Go it
        // has none of.
        let another =
            go_program(&MODULES.replace("mod\texample.org/k3s\t", "mod\texample.org/x\t"));
        rootfs
            .write("/usr/bin/another", &another, 0o755)
            .expect("laid");
        for (path, bytes, main) in [
            ("/usr/bin/another", &another[..], Some("example.org/x")),
            ("/usr/bin/k3s", &bytes[..], None),
        ] {
            let misnamed = laying(GO_RELEASE, path, (RELEASE.template, bytes));
            let refused = downloaded(&rootfs, [&misnamed]).expect_err("no such program");
            assert!(
                matches!(&refused, Error::Module { main: named, .. } if named.as_deref() == main),
                "{}",
                atomos_error::said(&refused)
            );
        }
        // A program of no Go: named, with no modules.
        let mut other = atomos_testkit::elf::Builder::new();
        other.statically_linked();
        let other = other.bytes();
        rootfs.write("/usr/bin/other", &other, 0o755).expect("laid");
        let plain = laying(RELEASE, "/usr/bin/other", (RELEASE.template, &other));
        let named = downloaded(&rootfs, [&plain]).expect("named");
        assert!(named[0].program && named[0].go.is_none());
    }

    /// A file a declared action makes of the bytes of the download `name`
    /// pinned to `bytes` at `url`, at `path`, beside the download's own
    /// declaration.
    fn realising(name: &str, path: &str, (url, bytes): (&str, &[u8])) -> Step {
        let named = |text: &str| atomos_objects::Name::read(text).expect("a name");
        let resources = vec![
            atomos_composition::Resource::File(atomos_composition::resource::File {
                path: atomos_objects::NormalPath::read(path).expect("a path"),
                content: atomos_composition::resource::Content::Download(named(name)),
                mode: atomos_composition::resource::Mode::new(0o644).expect("a mode"),
                owner: atomos_composition::resource::Owner {
                    user: named("root"),
                    group: named("root"),
                },
                replaces: false,
            }),
            atomos_composition::Resource::Download(atomos_composition::resource::Download {
                name: named(name),
                url: atomos_objects::HttpsUrl::read(url).expect("an address"),
                reviewed: atomos_composition::resource::Reviewed::Unreviewed,
            }),
        ];
        let mut step = Step::realising(ModuleId::new("faces"), resources);
        assert!(step.pin(name, &pin(url, bytes)));
        step
    }

    #[test]
    fn a_file_a_realiser_makes_of_a_download_is_named_as_one_a_module_lays() {
        // Requirement: every download the image holds is named in the
        // record, a file a declared action's realiser makes of a
        // download's bytes as one a module lays -- by its place, the
        // SHA-256 the tree holds, its address and a generic package URL
        // -- and held to the pin in the finished tree (REQ-SEC-281,
        // roadmap M15.79). Technique: example, a face declared as a file
        // of its download, laid as pinned and then written over. Oracle:
        // the declaration's place and the lock's pin.
        const URL: &str = "https://example.org/Test.ttf";
        const PATH: &str = "/usr/share/fonts/test/Test.ttf";
        let face = b"a face of the test's own";
        let step = realising("test-face", PATH, (URL, face));
        assert!(
            atomos_modulekit::download::Laid::realised(&step, "test-face").is_some()
                && atomos_modulekit::download::Laid::realised(&step, "other").is_none(),
            "its realisers are given the bytes of the download they lay alone"
        );
        let mut rootfs = Rootfs::new();
        rootfs.write(PATH, face, 0o644).expect("laid");
        let named = downloaded(&rootfs, [&step]).expect("named");
        assert_eq!(named.len(), 1);
        let laid = &named[0];
        assert_eq!(
            (
                laid.name.as_str(),
                laid.path.as_str(),
                laid.sha256.as_str(),
                laid.url.as_str(),
                laid.template.as_str()
            ),
            ("test-face", PATH, digest(face).as_str(), URL, URL)
        );
        let address = "https%3A%2F%2Fexample.org%2FTest.ttf";
        assert_eq!(
            laid.purl,
            format!(
                "pkg:generic/test-face?checksum=sha256%3A{}&download_url={address}",
                digest(face)
            )
        );
        assert!(!laid.program && laid.go.is_none() && laid.version.is_none());
        rootfs
            .write(PATH, b"another face", 0o644)
            .expect("written over");
        assert!(matches!(
            downloaded(&rootfs, [&step]),
            Err(Error::Replaced { .. })
        ));
        let legacy = laying(RELEASE, "/usr/bin/k3s", (RELEASE.template, face));
        assert!(
            atomos_modulekit::download::Laid::realised(&legacy, "k3s").is_none(),
            "a module's own step lays its download by the build alone"
        );
    }
}
