// SPDX-License-Identifier: Apache-2.0

//! The addresses below which the build's own code fetches, whatever the
//! project names: Debian's archive and its history on snapshot.debian.org,
//! and crates.io's crates. Each is a constant here, which the code that
//! fetches below it names and the threat protection reads
//! (`atomos_config::threats`): a base the build moves to another host is
//! passed by the same edit, never refused by a feed that lists it (decision
//! 0089, roadmap M5.53). The archive fetcher asks each
//! under the archive's policy (`atomos_http_agent::policy::ARCHIVE`), which
//! reaches any host: the project's sources and recipes name the rest.

/// snapshot.debian.org, which keeps every state of Debian's archives a
/// lock list pins.
pub const DEBIAN_SNAPSHOT: &str = "https://snapshot.debian.org";

/// Debian's archive over HTTPS, whose history [`DEBIAN_SNAPSHOT`] keeps.
pub const DEBIAN_ARCHIVE: &str = "https://deb.debian.org/";

/// Debian's archive over plain HTTP, as apt asks it: [`DEBIAN_ARCHIVE`]'s
/// host.
pub const DEBIAN_ARCHIVE_PLAIN: &str = "http://deb.debian.org/";

/// The Rust project's releases: a toolchain and its signature, below which
/// the reader of a Rust release (`atomos_engine::programs::toolchain`)
/// holds a release's components to be. Not in [`ALL`]: no build fetches
/// below it since decision 0045's builder went (2026-12-26) --
/// `atomos-manual-build`'s `rust verify` reads the files it is handed -- so
/// the threat protection passes its host no more.
pub const RUST_RELEASES: &str = "https://static.rust-lang.org/dist";

/// Where crates.io serves every crate's `.crate`, by name and version.
pub const CRATES: &str = "https://static.crates.io/crates";

/// Every base, with what is fetched below it: what the threat protection
/// passes, each base's host never refused.
pub const ALL: &[(&str, &str)] = &[
    (DEBIAN_ARCHIVE, "Debian's archive, which atomos builds from"),
    (
        DEBIAN_ARCHIVE_PLAIN,
        "Debian's archive, which atomos builds from",
    ),
    (
        DEBIAN_SNAPSHOT,
        "Debian's archive as it was, which a lock list pins",
    ),
    (
        CRATES,
        "crates.io's crates, which the image programs are compiled from",
    ),
];

#[cfg(test)]
mod tests {
    use super::ALL;

    /// Every base is an absolute address of HTTP's with a host, each once.
    /// Technique: the whole of the table. Oracle: specification -- the
    /// threat protection reads a host from each (RFC 3986 section 3).
    #[test]
    fn every_base_is_an_address_with_a_host_each_once() {
        for (base, what) in ALL {
            let address = atomos_http_agent::Address::read(base);
            assert!(
                address.is_some_and(|address| !address.host().is_empty()),
                "{base}"
            );
            assert!(!what.is_empty(), "{base}");
            assert_eq!(
                ALL.iter().filter(|(other, _)| other == base).count(),
                1,
                "{base}"
            );
        }
    }
}
