// SPDX-License-Identifier: Apache-2.0

//! What a run of the base line stands on, assembled (buildpath's
//! hand-over 2 item 2; roadmap M24.2): what no recipe of the line builds,
//! each laid or fetched by the one way atomos has for it, and handed to a
//! run as its [`Grounds`].
//!
//! - **The build environment**: Debian stable with the toolchain's
//!   `environment.packages` beside the required set, laid by the one
//!   bootstrapper of Debian environments ([`crate::environment::laid`]),
//!   then held to what the toolchain's releases ask of it
//!   ([`crate::requirement::unmet`]) before anything is built in it.
//! - **Its two digests**: the digest of what it holds, and of its
//!   description -- what a probe inside the sandbox reads of the machine a
//!   plan's steps see on it, in the shape every plan of the line runs in
//!   ([`crate::sandbox::Sandbox::describe_plans`]).
//! - **The official LLVM**: its archive, the toolchain's `compiler`, held
//!   to its pin and verified by the one verifier of releases
//!   ([`crate::facility::compiler`]), unpacked into a tree laid at
//!   [`atomos_recipe::toolchain::LLVM`]; its SHA-256 the `clang` identity
//!   every key holds of it.
//!
//! The official Rust release is no part of it yet: the line's Rust
//! toolchain lays it (01-linerust), and a run refuses a cargo recipe before
//! it (01-buildpath3).

use atomos_modulekit::rootfs::Rootfs;
use atomos_recipe::key::{self, Digest};
use atomos_recipe::toolchain::Toolchain;

use crate::line::{CertificateFile, Grounds};

/// What a run of the line stands on, assembled: owned, and lent to a run
/// as its [`Grounds`] ([`Assembled::grounds`]).
#[derive(Debug)]
pub struct Assembled {
    /// The build environment, as laid.
    pub environment: crate::environment::Environment,
    /// Its two digests: of what it holds, and of its description.
    pub digests: key::Environment,
    /// The official LLVM, unpacked.
    pub llvm: Rootfs,
    /// Its identity: its archive's SHA-256.
    pub clang: Digest,
}

/// What the grounds are assembled with.
#[derive(Clone, Copy)]
pub struct Means<'a> {
    /// What the environment is laid with.
    pub environment: &'a crate::environment::Means<'a>,
    /// Its lock list, and how it is taken.
    pub locking: &'a crate::lock::Locking,
    /// What is told of the environment's stages.
    pub progress: &'a dyn crate::progress::Progress,
    /// The sandbox whose probe describes the machine a build sees.
    pub sandbox: &'a crate::sandbox::Sandbox,
    /// The run's job server, bound in the probe as in every plan.
    pub pool: &'a crate::jobs::Pool,
    /// Fetching a file, and what has a release in the pool.
    pub fetching: (&'a crate::run::Download<'a>, &'a dyn crate::pool::Fetcher),
    /// The keys and tag objects the line carries.
    pub carried: crate::facility::Carried,
    /// The moment the release's keys are judged at.
    pub now: std::time::SystemTime,
}

impl std::fmt::Debug for Means<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Means").finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// Why the grounds could not be assembled.
    #[derive(Debug)]
    pub enum Unassembled {
        /// The environment could not be laid.
        #[error("the build environment could not be laid")]
        Environment(#[source] crate::environment::Error),
        /// The environment lays a tool below what a release of the toolchain
        /// asks.
        #[error("the build environment does not meet what the toolchain's releases ask: {}", said(.0))]
        Unmet(Vec<crate::requirement::Unmet>),
        /// The probe could not describe the machine a build sees on it.
        #[error("the machine a build sees could not be described")]
        Undescribed(#[source] crate::sandbox::Error),
        /// The official LLVM's archive could not be had or does not hold.
        #[error("the official LLVM could not be had: {}", .0.0)]
        Compiler(atomos_modulekit::sandbox::Refusal),
        /// Its archive does not unpack into a tree.
        #[error("the official LLVM's archive {file} does not unpack")]
        Unpacked {
            /// The archive's file.
            file: String,
            /// Why.
            #[source]
            why: crate::programs::Unpacked,
        },
        /// What it unpacks to is no tree.
        #[error("the official LLVM's archive {file} unpacks to no tree")]
        Untreed {
            /// The archive's file.
            file: String,
            /// Why.
            #[source]
            why: atomos_modulekit::rootfs::Error,
        },
    }
}

/// Each requirement not met, said one after another.
fn said(unmet: &[crate::requirement::Unmet]) -> String {
    (unmet.iter())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// The most the official LLVM's archive holds unpacked: the release of
/// 23.1.8 is 1,196,156,092 bytes packed; a bound well past what it unpacks
/// to, refused, never cut, beyond it.
const LARGEST_COMPILER: u64 = 32 << 30;

/// The grounds of a run of `toolchain`'s line, assembled by `means`: the
/// environment laid and held to the toolchain's requirements, described by
/// the sandbox's probe, and the official LLVM had and unpacked.
///
/// # Errors
///
/// [`Unassembled`], naming the part that could not be had.
pub fn assembled(toolchain: &Toolchain, means: &Means<'_>) -> Result<Assembled, Unassembled> {
    let names: Vec<String> = (toolchain.environment.packages.iter())
        .map(ToString::to_string)
        .collect();
    let environment = crate::environment::laid(
        &crate::environment::Wanted {
            variant: atomos_modulekit::packages::Variant::Required,
            names: &names,
            locking: means.locking,
        },
        means.environment,
        means.progress,
    )
    .map_err(Unassembled::Environment)?;
    met(toolchain, &environment)?;
    let description = means
        .sandbox
        .describe_plans(&environment.root, means.pool)
        .map_err(Unassembled::Undescribed)?;
    let (download, files) = means.fetching;
    let (file, bytes) = crate::facility::compiler(
        means.environment.cache,
        (download, files),
        toolchain,
        means.carried,
        means.now,
    )
    .map_err(Unassembled::Compiler)?;
    let llvm = unpacked(&file, &bytes)?;
    Ok(Assembled {
        digests: key::Environment {
            output: crate::line::artefact_of(&environment.root).digests().output,
            description: description.digest,
        },
        environment,
        llvm,
        clang: *atomos_recipe::value::Sha256::of(&bytes).bytes(),
    })
}

/// Whether `environment` meets what `toolchain`'s releases ask of it: each
/// requirement held to the version of its package as laid.
///
/// # Errors
///
/// [`Unassembled::Unmet`], with every requirement not met.
pub fn met(
    toolchain: &Toolchain,
    environment: &crate::environment::Environment,
) -> Result<(), Unassembled> {
    let unmet = crate::requirement::unmet(toolchain, &laid(environment));
    if unmet.is_empty() {
        Ok(())
    } else {
        Err(Unassembled::Unmet(unmet))
    }
}

/// Each package of `environment` by its name and Debian version.
fn laid(environment: &crate::environment::Environment) -> Vec<(&str, &str)> {
    (environment.packages.iter())
        .map(|package| (package.name.as_str(), package.version.as_str()))
        .collect()
}

/// The official LLVM's archive `file`, `bytes`, unpacked into a tree: its
/// one top directory, which a release names as its file, taken away, as
/// it is laid at [`atomos_recipe::toolchain::LLVM`].
///
/// # Errors
///
/// [`Unassembled::Unpacked`]: an archive of no compression atomos reads,
/// one that does not read as a tarball under its top directory, or one
/// past `LARGEST_COMPILER`.
pub fn unpacked(file: &str, bytes: &[u8]) -> Result<Rootfs, Unassembled> {
    use atomos_archive_decoder::{Bounds, Decoder, Encoding, PRESET_MEMORY};
    let failed = |why| Unassembled::Unpacked {
        file: file.to_owned(),
        why,
    };
    let top = file.split_once(".tar.").map_or(file, |(top, _)| top);
    let encoding = Encoding::of(bytes).unwrap_or(Encoding::Plain);
    let mut left = LARGEST_COMPILER;
    let decoded = Decoder::new(
        encoding,
        bytes,
        Bounds {
            // The tar's own records besides what its members hold.
            expanded_bytes: LARGEST_COMPILER.saturating_add(1 << 20),
            memory_bytes: PRESET_MEMORY,
        },
    );
    let members = crate::programs::tarball(decoded, top, &mut left).map_err(failed)?;
    // Each member put as the checked writer puts it, in the archive's order.
    let mut tree = Rootfs::new();
    for (path, entry) in members {
        tree.put(&format!("/{path}"), entry)
            .map_err(|why| Unassembled::Untreed {
                file: file.to_owned(),
                why,
            })?;
    }
    Ok(tree)
}

impl Assembled {
    /// Each package of its environment by its name and Debian version, as
    /// a run's grounds name them ([`Grounds::packages`]).
    #[must_use]
    pub fn packages(&self) -> Vec<(&str, &str)> {
        laid(&self.environment)
    }

    /// The grounds it lends a run: its environment, its digests, its
    /// `packages` ([`Assembled::packages`]) and its LLVM, with the run's own
    /// `protocol`, job server and the certificate a kernel's modules are
    /// trusted by. No Rust release: no run holds the official one yet
    /// (01-linerust), and a cargo recipe is refused unkeyed, naming it.
    #[must_use]
    pub fn grounds<'a>(
        &'a self,
        packages: &'a [(&'a str, &'a str)],
        protocol: Digest,
        pool: &'a crate::jobs::Pool,
        module_certificate: Option<CertificateFile<'a>>,
    ) -> Grounds<'a> {
        Grounds {
            environment: &self.environment.root,
            digests: self.digests,
            packages,
            clang: self.clang,
            rust: None,
            llvm: &self.llvm,
            own_llvm: None,
            protocol,
            pool,
            module_certificate,
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_archive::tar::{Format, Header, Writer};
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Zstd;
    use atomos_modulekit::rootfs::Content;

    use super::{Unassembled, unpacked};

    /// What a member of the archive is: a directory, a file with its bytes,
    /// or a link to its target.
    enum Member<'a> {
        Directory,
        File(&'a [u8], u32),
        Link(&'a str),
    }

    /// A Zstandard-compressed tar of `members` below the one top directory
    /// `top`, as the official LLVM's archive is.
    fn archived(top: &str, members: &[(&str, Member<'_>)]) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        let mut put = |name: &str, header: Header<'_>, mut data: &[u8]| {
            let header = Header {
                name: name.as_bytes(),
                ..header
            };
            writer.put(&header, &mut data).expect("a member");
        };
        put(&format!("{top}/"), Header::directory(b""), b"");
        for (name, member) in members {
            let name = format!("{top}/{name}");
            match member {
                Member::Directory => put(&name, Header::directory(b""), b""),
                Member::File(bytes, mode) => put(
                    &name,
                    Header {
                        mode: *mode,
                        ..Header::file(b"", bytes.len() as u64)
                    },
                    bytes,
                ),
                Member::Link(target) => put(&name, Header::symlink(b"", target.as_bytes()), b""),
            }
        }
        let tar = writer.finish().expect("the tar");
        let mut zstd = Encoder::new(Encoding::Zstd(Zstd(3)), Vec::new()).expect("an encoder");
        std::io::Write::write_all(&mut zstd, &tar).expect("compressed");
        zstd.finish().expect("the stream")
    }

    /// Verifies: buildpath's hand-over 2 item 2. Technique: the
    /// requirement's own scenario, an archive laid out as the official
    /// LLVM's. Oracle: the tree, path by path, with each mode and link.
    ///
    /// The official LLVM's archive is unpacked into the tree laid at
    /// `/opt/llvm`: its one top directory, the release's file's name, taken
    /// away; every program, mode and link as the archive holds it.
    #[test]
    fn the_official_llvm_is_unpacked_below_its_top_directory() {
        let archive = archived(
            "LLVM-23.1.8-Linux-X64",
            &[
                ("bin/", Member::Directory),
                ("bin/clang-23", Member::File(b"a compiler", 0o755)),
                ("bin/clang", Member::Link("clang-23")),
                ("lib/", Member::Directory),
                ("lib/clang/", Member::Directory),
                ("lib/clang/23/", Member::Directory),
                ("lib/clang/23/include/", Member::Directory),
                (
                    "lib/clang/23/include/stddef.h",
                    Member::File(b"a header", 0o644),
                ),
            ],
        );
        let tree = unpacked("LLVM-23.1.8-Linux-X64.tar.zst", &archive).expect("unpacked");
        let entry = |path: &str| {
            tree.entry(path)
                .map(|entry| (entry.mode, entry.content.clone()))
        };
        assert_eq!(
            entry("/bin/clang-23"),
            Some((0o755, Content::File(b"a compiler".to_vec())))
        );
        assert_eq!(
            entry("/bin/clang").map(|(_, content)| content),
            Some(Content::Symlink("clang-23".to_owned()))
        );
        assert_eq!(
            tree.read("/lib/clang/23/include/stddef.h"),
            Some(&b"a header"[..])
        );
        assert!(
            tree.entry("/LLVM-23.1.8-Linux-X64").is_none(),
            "its top directory taken away"
        );
    }

    /// Verifies: buildpath's hand-over 2 item 2. Technique: error guessing
    /// -- a member outside the top directory its file names, bytes of no
    /// archive, and a member below a file. Oracle: the refusal names the
    /// file, and which way it does not hold.
    #[test]
    fn an_archive_that_is_not_the_release_s_is_refused_by_its_file() {
        let file = "LLVM-23.1.8-Linux-X64.tar.zst";
        let elsewhere = archived(
            "LLVM-22.1.0-Linux-X64",
            &[("clang", Member::File(b"x", 0o755))],
        );
        let below_a_file = archived(
            "LLVM-23.1.8-Linux-X64",
            &[
                ("bin", Member::File(b"x", 0o755)),
                ("bin/clang", Member::File(b"x", 0o755)),
            ],
        );
        for (case, bytes, unpacks) in [
            ("another top directory", elsewhere.as_slice(), false),
            ("no archive", b"not an archive".as_slice(), false),
            ("below a file", below_a_file.as_slice(), true),
        ] {
            let refused = unpacked(file, bytes).map(drop).expect_err(case);
            let said = atomos_error::said(&refused);
            assert!(
                said.starts_with(&format!("the official LLVM's archive {file}")),
                "{case}: {said}"
            );
            assert_eq!(
                matches!(refused, Unassembled::Untreed { .. }),
                unpacks,
                "{case}: {said}"
            );
        }
    }
}
