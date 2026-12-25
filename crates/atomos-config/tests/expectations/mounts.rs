// SPDX-License-Identifier: Apache-2.0

//! A mount: the filesystem it names, mounted where it says and confined,
//! and a person's home where it holds one.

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
        assert_eq!(found.origin.field, field, "{id}");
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
}

/// Verifies: REQ-PERM-183. Technique: partition. Oracle: specification.
#[test]
fn a_mount_that_holds_a_person_s_home_claims_the_home_is_theirs_and_closed() {
    let config = built(
        "target: vm\nusers:\n  - name: ada\n    shell: /bin/bash\n    service: false\n  - \
         name: svc\n    service: true\nmounts:\n  - path: /home/ada\n    label: work\n    \
         subvolume: home-ada\n  - path: /home/svc\n    label: other\n  - path: /srv/home/ada\n    \
         label: third\n",
    );
    let claims = atomos_config::expectations::derive(&config);
    let homes: Vec<_> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("mounts:home"))
        .collect();
    // The person's home alone: a service account has none, and another
    // path is no home.
    assert_eq!(
        homes
            .iter()
            .map(|claim| claim.id.as_str())
            .collect::<Vec<_>>(),
        ["mounts:home/home/ada"]
    );
    let home = homes[0];
    assert_eq!(home.origin.field, "mounts.path");
    assert!(decides(&home.check, "stat", "ada:ada 700"));
    assert!(!decides(&home.check, "stat", "root:root 755"));
    // A top another's -- an id another account had -- is no home of hers.
    assert!(!decides(&home.check, "stat", "aabdo:aabdo 700"));
    assert!(!decides(&home.check, "stat", "ada:ada 755"));
    let atomos_config::expectations::Breaker::Commands { breaks, mends } = &home.breaker else {
        panic!("{:?}", home.breaker);
    };
    assert_eq!(
        breaks,
        "chown root:root '/home/ada' && chmod 0755 '/home/ada'"
    );
    // Mended by giving it back as its maker made it: no rule of the
    // machine's gives a home's top at a start (§11e).
    assert_eq!(mends, "chown ada:ada '/home/ada' && chmod 0700 '/home/ada'");
}
