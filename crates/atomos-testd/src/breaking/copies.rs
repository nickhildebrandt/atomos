// SPDX-License-Identifier: Apache-2.0

//! How the claims of what a machine copies are broken on it (roadmap
//! M3.227): a copied file's bytes or its mode changed, as a file's claims
//! are broken; a link, which may neither be written through nor has a mode
//! of its own, pointed elsewhere or moved aside. A copied tree is moved
//! aside as any path is, since a tree may hold more than its source and
//! every entry of it is the source's to say.

use std::path::PathBuf;

use super::{BROKEN, ByItsKind};

/// How the claim `kind` -- `file-matches-source` or `mode-from-source` --
/// of the copy at `path` is broken.
pub(super) fn by_kind(kind: &str, path: &str) -> ByItsKind {
    let link = std::fs::symlink_metadata(path).is_ok_and(|found| found.is_symlink());
    match (kind, link) {
        ("file-matches-source", false) => ByItsKind::Replaced(PathBuf::from(path), BROKEN),
        ("file-matches-source", true) => {
            ByItsKind::Relinked(PathBuf::from(path), PathBuf::from("/atomos-broken"))
        }
        (_, false) => ByItsKind::Flipped(PathBuf::from(path)),
        (_, true) => ByItsKind::MovedAside(PathBuf::from(path)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    use super::super::tests::{QUICK, by_its_kind, claim, scratch, unasked};
    use super::super::{Broken, ByItsKind, broken};
    use crate::answer::{Answer, Asking, Outcome};
    use crate::systemd::tests::stand_in::Manager;
    use atomos_test_world::claim::Claim;

    /// Verifies: REQ-TEST-862. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_copy_s_claims_fail_while_the_copy_is_broken_and_hold_again_once_mended() {
        // Roadmap M3.227: each claim of a copy held to the record of its
        // source, broken as its kind says -- the file's bytes, its mode, the
        // tree moved aside -- failing while broken, the copy put
        // back as it was after.
        use atomos_test_world::sources::{Content, Laid, written};
        let temporary = scratch("copies");
        let at = temporary.path();
        let motd = at.join("motd");
        std::fs::write(&motd, "Welcome.\n").expect("the copy");
        // Its source's mode: the one it was made with, whatever the umask.
        let mode = std::fs::metadata(&motd)
            .expect("its mode")
            .permissions()
            .mode()
            & 0o7777;
        let site = at.join("site");
        std::fs::create_dir(&site).expect("the tree");
        let (motd, site) = (motd.display().to_string(), site.display().to_string());
        let record = at.join("sources");
        let laid = [
            Laid {
                copy: motd.clone(),
                relative: String::new(),
                content: Content::File {
                    sha256: atomos_cryptography::digest::content(b"Welcome.\n"),
                    mode,
                },
            },
            Laid {
                copy: site.clone(),
                relative: String::new(),
                content: Content::Directory,
            },
        ];
        std::fs::write(&record, laid.iter().map(written).collect::<String>()).expect("recorded");
        let ask = |claim: &Claim, _: &Asking| {
            let (kind, fields) = crate::sources::words(&claim.check);
            crate::sources::held_to(kind, &fields, &record).expect("a copy's claim")
        };
        let manager = Manager::forgetting();
        for (claim, why) in [
            (
                claim("file-matches-source", &[&motd, "./motd"]),
                format!("{motd} holds other bytes than its source"),
            ),
            (
                claim("mode-from-source", &[&motd, "./motd"]),
                format!(
                    "{motd} is {:o}, where its source gives it {mode:o}",
                    mode ^ 0o001
                ),
            ),
            (
                claim("tree-matches-source", &[&site, "./site", "no-dotfiles"]),
                format!("{site} is not there"),
            ),
        ] {
            assert_eq!(
                broken((&claim, None), QUICK, (manager.machine(), unasked), &ask),
                Broken::Failed(why),
                "{}",
                claim.check.word()
            );
            assert!(
                matches!(ask(&claim, &Asking::default()), Answer::Ok(_)),
                "{} mended",
                claim.check.word()
            );
        }
    }

    /// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
    #[test]
    fn a_copied_link_is_pointed_elsewhere_or_moved_aside_never_written_through() {
        let temporary = scratch("copied-link");
        let link = temporary.path().join("current");
        std::os::unix::fs::symlink("releases/7", &link).expect("a link");
        let path = link.display().to_string();
        assert_eq!(
            by_its_kind("file-matches-source", &[&path, "./current"]),
            Ok((
                ByItsKind::Relinked(link.clone(), PathBuf::from("/atomos-broken")),
                Outcome::Otherwise
            ))
        );
        assert_eq!(
            by_its_kind("mode-from-source", &[&path, "./current"]),
            Ok((ByItsKind::MovedAside(link), Outcome::Otherwise))
        );
        assert_eq!(
            by_its_kind("tree-matches-source", &["/srv/www", "./site", "dotfiles"]),
            Ok((
                ByItsKind::MovedAside(PathBuf::from("/srv/www")),
                Outcome::Otherwise
            ))
        );
    }
}
