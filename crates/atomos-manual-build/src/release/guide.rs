// SPDX-License-Identifier: Apache-2.0

//! `INSTALL.txt`: how a person checks a release and installs it, for that
//! release -- its package's name and its commit -- each command ready to
//! type.
//!
//! **Two readers hold it.** A person, who types each command after `$ `;
//! and `ci/release-install.sh`, which runs every line that begins with
//! four spaces and `$ ` as written, on a new Debian 13 machine given the
//! download alone: every such command is one it can run there.
//!
//! **The key is not in it.** The release key's signature of `SHA256SUMS`
//! and of `CHECKS.txt` is Q-410's composite (decision 0353), which
//! OpenSSL's command does not check; atomos's own verifier does, in a
//! checkout of the release's commit (`cargo xtask release verify`). The
//! guide names the public half, `docs/release-key.pem`, and the page that
//! publishes its fingerprint, and no fingerprint itself: a fingerprint
//! inside the files the key signs would vouch for the key by the key, so
//! the one a person compares comes from the repository.

use atomos_release_record::checks::CHECKS;
use atomos_release_record::exchange::signature;
use atomos_release_record::sums::SUMS;

/// The release a guide is written for.
#[derive(Debug)]
pub(crate) struct Release<'a> {
    /// Its version.
    pub(crate) version: &'a str,
    /// The commit it was built from.
    pub(crate) commit: &'a str,
    /// Its commit's time, in RFC 3339 at UTC.
    pub(crate) built: &'a str,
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
    text.push_str(&checks());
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

/// What the release holds, a file a line: its artefacts, the list, what
/// the signature attests, the build's statement, and the two signatures.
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
            "what the signature attests: the commit, the build and the stage-3 run that \
             tested it, its statement by its SHA-256, and the list of sums",
        ),
        (
            "provenance.<host>.json",
            "how the build built it (SLSA provenance v1), which CHECKS.txt names by its \
             SHA-256",
        ),
        (
            signature(SUMS).as_str(),
            "SHA256SUMS signed with the release key",
        ),
        (
            signature(CHECKS).as_str(),
            "CHECKS.txt signed with the release key",
        ),
    ] {
        text.push_str(&listed(name, what));
    }
    text
}

/// How a person checks the release: every sum, the statement's against
/// `CHECKS.txt`, and both signatures by atomos's own verifier.
fn checks() -> String {
    format!(
        "\nCheck it before you use it\n\
         --------------------------\n\
         The page is plain HTTP, so check what you downloaded. Each command below\n\
         starts with \"$ \"; type what follows it.\n\n\
         1. Check every file against the list:\n\n    \
         $ sha256sum -c {SUMS}\n\n   \
         Every line must say OK.\n\n\
         2. Check the build's statement against what the signature attests:\n\n    \
         $ sha256sum provenance.*.json\n\n   \
         Its SHA-256 must be the one {CHECKS} names for it.\n\n\
         3. Check both signatures, of {SUMS} and of {CHECKS}, with the release\n   \
         key: a composite of ML-DSA-87 and ECDSA P-384, both halves of each\n   \
         signature must verify. Its public half is docs/release-key.pem in\n   \
         atomos's repository, its fingerprint in docs/releases.md there. In a\n   \
         checkout of the commit above,\n   \
         \"cargo xtask release verify <this directory>\" checks every file and\n   \
         both signatures. If it refuses, or a signature is missing, it is not a\n   \
         release: do not use it.\n"
    )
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

    /// The commands a guide shows, as `ci/release-install.sh` reads them:
    /// each line that begins with four spaces and `$ `.
    fn commands(guide: &str) -> Vec<&str> {
        guide
            .lines()
            .filter_map(|line| line.strip_prefix("    $ "))
            .collect()
    }

    /// Verifies: REQ-SIGN-136, REQ-RELEASE-113. Technique: syntax.
    /// Oracle: coreutils' and apt's command lines as docs/releases.md
    /// writes them, the release's files as it lists them, and the
    /// coordinator's ruling of 2026-12-25 (the signature files listed).
    #[test]
    fn the_guide_shows_each_check_and_the_installation_for_its_release() {
        let guide = written(&Release {
            version: "0.1.0-nightly.20261213",
            commit: &"c".repeat(40),
            built: "2026-12-13T10:00:00Z",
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
                "sha256sum -c SHA256SUMS",
                "sha256sum provenance.*.json",
                "sudo apt update",
                "sudo apt install -y ./atomos_0.1.0~nightly.20261213-1_amd64.deb",
                "atomos --version",
            ]
        );
        // The verifier named for the checkout of the release's commit, as
        // no command the install check runs: it has no checkout.
        assert!(
            guide.contains(
                "checkout of the commit above,\n   \"cargo xtask release verify <this directory>\""
            ),
            "{guide}"
        );
        // Every file of the release named, a long name with its
        // description beneath it, the signatures among them.
        for file in [
            "atomos_0.1.0~nightly.20261213-1_amd64.deb\n",
            "atomos-0.1.0-nightly.20261213.cdx.json\n",
            "INSTALL.txt             this guide\n",
            "SHA256SUMS              the SHA-256",
            "CHECKS.txt              what the signature attests",
            "provenance.<host>.json  how the build built it",
            "SHA256SUMS.sig          SHA256SUMS signed with the release key\n",
            "CHECKS.txt.sig          CHECKS.txt signed with the release key\n",
        ] {
            assert!(guide.contains(file), "{file:?} in {guide}");
        }
        assert!(guide.is_ascii(), "{guide}");
        assert!(guide.lines().all(|line| line.len() <= 80), "{guide}");
    }

    /// Verifies: REQ-RELEASE-113. Technique: partition. Oracle: semver.org
    /// 2.0.0 -- a pre-release has a hyphen after the three numbers -- and
    /// the package's name as docs/releases.md makes it.
    #[test]
    fn a_release_of_three_numbers_is_not_called_nightly() {
        let guide = written(&Release {
            version: "1.0.0",
            commit: &"c".repeat(40),
            built: "2027-03-01T08:00:00Z",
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
            commands(&guide).contains(&"sudo apt install -y ./atomos_1.0.0-1_amd64.deb"),
            "{guide}"
        );
    }
}
