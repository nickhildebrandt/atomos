// SPDX-License-Identifier: Apache-2.0

//! A mount: the filesystem it names, mounted where it says and confined. It
//! holds no person's home, which is refused (`coherence::mounts`); a home a
//! dataset holds is asked among the storage claims
//! (`storage::a_person_s_home_a_dataset_holds_claims_the_home_is_hers_and_closed`).

use atomos_test_world::answer::Outcome;

use super::{built, decides};

#[test]
fn a_mount_claims_the_filesystem_it_names_mounted_where_it_says_and_confined() {
    let config = built(
        "target: vm\nmounts:\n  - path: /srv/cache\n    uuid: \
         0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b\n  - path: /var/lib/builds\n    label: scratch\n    \
         subvolume: data/builds\n",
    );
    let claims = atomos_config::expectations::derive(&config);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"))
    };
    for (id, field, says) in [
        ("mounts:mounted/srv/cache", "mounts.path", "TARGET"),
        (
            "mounts:filesystem/srv/cache",
            "mounts.uuid",
            "0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b",
        ),
        (
            "mounts:filesystem/var/lib/builds",
            "mounts.label",
            "scratch",
        ),
        (
            "mounts:subvolume/var/lib/builds",
            "mounts.subvolume",
            "/data/builds",
        ),
        ("mounts:confined/srv/cache", "mounts.path", "nosuid"),
    ] {
        let found = claim(id);
        assert_eq!(found.origin.field(), field, "{id}");
        assert!(
            format!("{:?}", found.check).contains(says),
            "{id}: {:?}",
            found.check
        );
    }
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id == "mounts:subvolume/srv/cache"),
        "a filesystem's top is no subvolume"
    );
    // Each the whole of what `findmnt` answers, at both ends.
    let label = &claim("mounts:filesystem/var/lib/builds").check;
    assert!(decides(label, "findmnt", "scratch"));
    assert!(!decides(label, "findmnt", "myscratch"));
    assert!(!decides(label, "findmnt", "scratch2"));
    let subvolume = &claim("mounts:subvolume/var/lib/builds").check;
    assert!(decides(subvolume, "findmnt", "/data/builds"));
    assert!(!decides(subvolume, "findmnt", "/old/data/builds"));
    // Broken by its unit, as systemd names it, held stopped while the
    // claim is asked -- taken away lazily from under whatever holds a file
    // in it, which a stop of the unit refuses.
    for (path, unit) in [
        ("/srv/cache", "srv-cache.mount"),
        ("/var/lib/builds", "var-lib-builds.mount"),
    ] {
        assert_eq!(
            claim(&format!("mounts:mounted{path}")).breaker,
            atomos_config::expectations::Breaker::Stopped(
                atomos_config::expectations::Stopped::units([unit], Outcome::Otherwise)
                    .stopped_by(format!("umount --lazy '{path}'"))
            ),
            "{path}"
        );
    }
}
