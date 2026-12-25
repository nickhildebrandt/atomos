// SPDX-License-Identifier: Apache-2.0

//! `INSTALL.txt`: how a person checks a release and installs it, for that
//! release -- its package's name, its commit, and the release key's two
//! fingerprints, each command ready to type.
//!
//! **Two readers hold it.** A person, who types each command after `$ `;
//! and `ci/release-install.sh`, which runs every line that begins with
//! four spaces and `$ ` -- a line ending in `\` joined to the next -- as
//! written, on a new Debian 13 machine given the download and the keys
//! alone, then holds the output to the two fingerprints the guide shows on
//! lines of their own and to OpenSSL's `Signature Verified Successfully`
//! said twice: every command here is one it can run, and those outputs are
//! the ones it reads (`docs/releases.md`, "Checking a release").
//!
//! **Its keys are the repository's.** The fingerprints are those of the
//! public halves in `docs/`, held to the ones `docs/releases.md` publishes
//! before a line is written (the website's download page holds them so
//! too), so that a guide cannot name a key the project does not.

use std::fmt::Write as _;

use atomos_release_record::checks::{CHECKS, SUMS};

use crate::site::release::Half;

/// The release a guide is written for.
#[derive(Debug)]
pub(crate) struct Release<'a> {
    /// Its version.
    pub(crate) version: &'a str,
    /// The commit it was built from.
    pub(crate) commit: &'a str,
    /// Its commit's time, in RFC 3339 at UTC.
    pub(crate) built: &'a str,
    /// The release key's public halves, as the repository publishes them.
    pub(crate) halves: &'a [Half],
}

/// The column the files' descriptions start in.
const COLUMN: usize = 24;

/// The width no line of the guide passes.
const WIDTH: usize = 80;

/// A file of the release and what it is: its description in a column of
/// its own, wrapped at [`WIDTH`], beside its name where the name leaves
/// room and beneath it where it does not.
fn listed(name: &str, what: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for word in what.split(' ') {
        match lines.last_mut() {
            Some(line) if COLUMN + line.len() + 1 + word.len() <= WIDTH => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.to_owned()),
        }
    }
    let mut text = if name.len() < COLUMN - 1 {
        format!("{name:<COLUMN$}")
    } else {
        format!("{name}\n{:COLUMN$}", "")
    };
    text.push_str(&lines.join(&format!("\n{:COLUMN$}", "")));
    text.push('\n');
    text
}

/// The guide of `release`.
#[must_use]
pub(crate) fn written(release: &Release<'_>) -> String {
    let package = super::package_file(release.version);
    let mut text = heading(release);
    text.push_str(&files(release, &package));
    text.push_str(&checks(release));
    text.push_str(&installation(&package));
    text
}

/// The guide's title, and which release it is: a nightly where its version
/// is a pre-release (semver.org 2.0.0, a hyphen after the three numbers).
fn heading(release: &Release<'_>) -> String {
    let title = format!("atomos {}", release.version);
    let kind = if release.version.contains('-') {
        "A nightly release"
    } else {
        "A release"
    };
    let day = release.built.split('T').next().unwrap_or_default();
    format!(
        "{title}\n{rule}\n\n\
         {kind} of atomos of {day}, built from commit\n\
         {commit}.\n\n\
         For Debian 13 (trixie), amd64: until 1.0, the one system atomos supports.\n\n",
        rule = "=".repeat(title.len()),
        commit = release.commit,
    )
}

/// What the release holds, a file a line.
fn files(release: &Release<'_>, package: &str) -> String {
    let mut text = "What is in it\n-------------\n".to_owned();
    for (name, what) in [
        (
            package,
            "the Debian package: the command line, and beside it the programs it lays into \
             the images it builds, the atomos Manual and the atomos Desktop",
        ),
        (
            super::bill(release.version).as_str(),
            "its bill of materials (CycloneDX 1.7): every program in it, with the crates \
             each is built from",
        ),
        (super::GUIDE, "this guide"),
        (SUMS, "the SHA-256 of every file above"),
        (
            CHECKS,
            "what the signature attests: the commit, both builders, each one's statement by \
             its SHA-256, and the list of sums",
        ),
        (
            "provenance.<host>.json",
            "how each builder built it (SLSA provenance v1), which CHECKS.txt names by its \
             SHA-256",
        ),
    ] {
        text.push_str(&listed(name, what));
    }
    for signed in [SUMS, CHECKS] {
        for half in release.halves {
            text.push_str(&listed(
                &half.signature_of(signed),
                &format!("{signed} signed with the release key's {} half", half.name),
            ));
        }
    }
    text
}

/// How a person checks the release against the release key: the halves'
/// fingerprints, both signatures of the list of sums, and every sum.
fn checks(release: &Release<'_>) -> String {
    let mut text = "\nCheck it before you use it\n\
         --------------------------\n\
         The page is plain HTTP, so check what you downloaded against the release\n\
         key: a hybrid pair, and both signatures must verify. Its public halves\n\
         are on the page and in atomos's repository under docs/:\n\n"
        .to_owned();
    for half in release.halves {
        let _ = writeln!(text, "    {}", half.file);
    }
    text.push_str(
        "\nTake them from the repository. This needs OpenSSL 3.5 or newer (Debian 13\n\
         has it). Each command below starts with \"$ \"; type what follows it.\n\n\
         1. Check that the public halves are the release key's:\n\n",
    );
    for half in release.halves {
        let _ = writeln!(
            text,
            "    $ openssl pkey -pubin -in {} -outform DER | sha256sum",
            half.file
        );
    }
    text.push_str("\n   They must say, in turn:\n\n");
    for half in release.halves {
        let _ = writeln!(text, "    {}  -", half.fingerprint);
    }
    text.push_str("\n2. Check both signatures of the list of sums:\n\n");
    for half in release.halves {
        let _ = writeln!(
            text,
            "    $ openssl pkeyutl -verify -rawin -pubin -inkey {} \\\n        -in {sums} \
             -sigfile {signature}",
            half.file,
            sums = SUMS,
            signature = half.signature_of(SUMS),
        );
    }
    text.push_str(
        "\n   Each must say: Signature Verified Successfully. If either does not,\n   \
         or either signature is missing, it is not a release: do not use it.\n\n\
         3. Check every file against the list:\n\n    \
         $ sha256sum -c SHA256SUMS\n\n   \
         Every line must say OK.\n",
    );
    text
}

/// How a person installs the release's `package`.
fn installation(package: &str) -> String {
    format!(
        "\nInstall it\n\
         ----------\n\
         On Debian 13 (trixie), amd64; apt brings the libraries it needs:\n\n    \
         $ sudo apt update\n    \
         $ sudo apt install -y ./{package}\n    \
         $ atomos --version\n\n\
         A newer release installs over this one the same way; `sudo apt purge\n\
         atomos` removes it and nothing else.\n"
    )
}

#[cfg(test)]
mod tests {
    use super::{Release, written};
    use crate::site::release::Half;

    /// The two halves, with fingerprints of their own.
    fn halves() -> Vec<Half> {
        vec![
            Half {
                name: "Ed25519",
                file: "release-key-ed25519.pem",
                fingerprint: "a".repeat(64),
                pem: Vec::new(),
            },
            Half {
                name: "ML-DSA-87",
                file: "release-key-mldsa87.pem",
                fingerprint: "b".repeat(64),
                pem: Vec::new(),
            },
        ]
    }

    /// The commands a guide shows, joined where a line ends in `\`, as
    /// `ci/release-install.sh` reads them.
    fn commands(guide: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut lines = guide.lines();
        while let Some(line) = lines.next() {
            if let Some(command) = line.strip_prefix("    $ ") {
                let mut command = command.to_owned();
                while command.ends_with('\\') {
                    let next = lines.next().unwrap_or_default();
                    command = format!(
                        "{} {}",
                        command[..command.len() - 1].trim_end(),
                        next.trim()
                    );
                }
                out.push(command);
            }
        }
        out
    }

    /// Requirement: the guide shows a person, and the install check, the
    /// commands that check a release against the release key and install
    /// it, for that release (docs/releases.md, "Checking a release").
    /// Technique: one release, its commands read as `ci/release-install.sh`
    /// reads them. Oracle: OpenSSL's and coreutils' command lines as
    /// `docs/releases.md` writes them, by hand.
    #[test]
    fn the_guide_shows_each_check_and_the_installation_for_its_release() {
        let halves = halves();
        let guide = written(&Release {
            version: "0.1.0-nightly.20261213",
            commit: &"c".repeat(40),
            built: "2026-12-13T10:00:00Z",
            halves: &halves,
        });
        assert!(
            guide.starts_with("atomos 0.1.0-nightly.20261213\n=============================\n"),
            "{guide}"
        );
        assert!(
            guide.contains(&format!(
                "A nightly release of atomos of 2026-12-13, built from commit\n{}.\n",
                "c".repeat(40)
            )),
            "{guide}"
        );
        assert_eq!(
            commands(&guide),
            [
                "openssl pkey -pubin -in release-key-ed25519.pem -outform DER | sha256sum",
                "openssl pkey -pubin -in release-key-mldsa87.pem -outform DER | sha256sum",
                "openssl pkeyutl -verify -rawin -pubin -inkey release-key-ed25519.pem -in \
                 SHA256SUMS -sigfile SHA256SUMS.ed25519.sig",
                "openssl pkeyutl -verify -rawin -pubin -inkey release-key-mldsa87.pem -in \
                 SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig",
                "sha256sum -c SHA256SUMS",
                "sudo apt update",
                "sudo apt install -y ./atomos_0.1.0~nightly.20261213-1_amd64.deb",
                "atomos --version",
            ]
        );
        // The fingerprints on lines of their own, as sha256sum prints a
        // digest of its standard input, in the halves' order.
        let shown: Vec<&str> = guide
            .lines()
            .filter_map(|line| line.strip_prefix("    ")?.strip_suffix("  -"))
            .collect();
        assert_eq!(shown, ["a".repeat(64), "b".repeat(64)]);
        // Every file of the release named, a long name with its
        // description beneath it.
        for file in [
            "atomos_0.1.0~nightly.20261213-1_amd64.deb\n",
            "atomos-0.1.0-nightly.20261213.cdx.json\n",
            "INSTALL.txt             this guide\n",
            "SHA256SUMS              the SHA-256",
            "SHA256SUMS.ed25519.sig  SHA256SUMS signed with the release key's Ed25519 half\n",
            "SHA256SUMS.mldsa87.sig  SHA256SUMS signed with the release key's ML-DSA-87 half\n",
            "CHECKS.txt              what the signature attests",
            "CHECKS.txt.ed25519.sig  CHECKS.txt signed with the release key's Ed25519 half\n",
            "CHECKS.txt.mldsa87.sig  CHECKS.txt signed with the release key's ML-DSA-87 half\n",
        ] {
            assert!(guide.contains(file), "{file:?} in {guide}");
        }
        assert!(guide.is_ascii(), "{guide}");
        assert!(guide.lines().all(|line| line.len() <= 80), "{guide}");
    }

    /// Requirement: a guide calls a release nightly only when it is one, a
    /// pre-release of the nightly line (docs/releases.md, "What a release holds").
    /// Technique: a release of three numbers alone, and its package.
    /// Oracle: the heading and the package's name, written by hand.
    #[test]
    fn a_release_of_three_numbers_is_not_called_nightly() {
        let halves = halves();
        let guide = written(&Release {
            version: "1.0.0",
            commit: &"c".repeat(40),
            built: "2027-03-01T08:00:00Z",
            halves: &halves,
        });
        assert!(
            guide.starts_with(&format!(
                "atomos 1.0.0\n============\n\n\
                 A release of atomos of 2027-03-01, built from commit\n{}.\n",
                "c".repeat(40)
            )),
            "{guide}"
        );
        assert!(!guide.contains("nightly"), "{guide}");
        assert!(
            commands(&guide).contains(&"sudo apt install -y ./atomos_1.0.0-1_amd64.deb".to_owned()),
            "{guide}"
        );
    }
}
