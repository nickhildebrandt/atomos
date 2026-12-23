// SPDX-License-Identifier: Apache-2.0

//! Every machine's mounts: held to the machine's table of mounts. What
//! outlives a start is a pool's dataset, asked among the storage claims
//! (`storage::a_person_s_home_a_dataset_holds_claims_the_home_is_hers_and_closed`);
//! `mounts` is no key any more (D-20261229-1348).

use atomos_config::expectations::{Breaker, Held, MACHINE_MOUNTS};
use atomos_mounts::Reach;
use atomos_test_world::claim::Check;

use super::built;

/// Verifies: REQ-STORAGE-350, REQ-STORAGE-351. Technique: partition. Oracle: specification.
/// Every machine holds each of its mounts to the machine's table, tries
/// every place the table tries -- and the first home a dataset holds --
/// and, where a person has a home, binds that home read-only in a
/// namespace of the person's own, each claim with its breaker: a machine
/// with persons, one with a home dataset, one with neither.
#[test]
fn every_machine_holds_its_mounts_to_the_table_and_tries_each_place_it_names() {
    let with =
        built("users:\n  - name: ada\n    service: false\n  - name: bob\n    service: false\n");
    let without = built("target: vm\n");
    let places = ["/dev/shm", "/home", "/run"];
    for config in [&with, &without] {
        let claims = atomos_config::expectations::derive(config);
        let held = claims
            .iter()
            .find(|claim| claim.id == "mounts:held")
            .expect("the table's claim");
        assert_eq!(
            held.check,
            Check::MountsHeld {
                rows: MACHINE_MOUNTS.iter().map(Held::claimed).collect()
            }
        );
        assert_eq!(held.breaker, Breaker::OfItsKind);
        let tried: Vec<_> = claims
            .iter()
            .filter_map(|claim| match &claim.check {
                Check::NothingRaised { place } => {
                    assert_eq!(claim.id, format!("mounts:nothing_raised{place}"));
                    assert_eq!(claim.breaker, Breaker::OfItsKind);
                    Some(place.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(tried, places);
    }
    let dataset = built(
        "users:\n  - name: ada\n    service: false\npools:\n  - name: data\n    disks: 1\n    \
         datasets:\n      - name: ada\n        path: /home/ada\n",
    );
    let tried: Vec<_> = atomos_config::expectations::derive(&dataset)
        .into_iter()
        .filter_map(|claim| match claim.check {
            Check::NothingRaised { place } => Some(place),
            _ => None,
        })
        .collect();
    assert_eq!(tried[..places.len()], places);
    assert_eq!(tried[places.len()..], ["/home/ada"]);
    let namespaced = |config| {
        atomos_config::expectations::derive(config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("mounts:own_namespace/"))
            .collect::<Vec<_>>()
    };
    assert_eq!(namespaced(&without), []);
    let own = namespaced(&with);
    assert_eq!(own.len(), 1, "the first person's alone");
    assert_eq!(own[0].id, "mounts:own_namespace/ada");
    let Check::CommandSucceeds { argv } = &own[0].check else {
        panic!("a command: {:?}", own[0].check);
    };
    assert_eq!(
        argv.join(" "),
        "setpriv --reuid=ada --regid=ada --init-groups -- unshare --user --map-root-user \
         --mount -- mount --bind -o ro /home/ada /home/ada"
    );
    let Breaker::Commands { breaks, mends, .. } = &own[0].breaker else {
        panic!("a script's breaker: {:?}", own[0].breaker);
    };
    assert!(breaks.ends_with("echo 0 > /proc/sys/user/max_user_namespaces"));
    assert!(mends.starts_with("cat /run/atomos-broken-namespaces > /proc/sys/user/"));
}

/// The row a mount at `point` of `kind` is held to: the first that holds
/// for it, as the daemon judges.
fn row_of(point: &str, kind: &str) -> Option<&'static Held> {
    let line = format!("22 1 0:5 / {point} rw - {kind} x rw\n");
    let mount = &atomos_mounts::read(line.as_bytes()).expect("a mount")[0];
    MACHINE_MOUNTS
        .iter()
        .find(|row| mount.held_by(std::path::Path::new(row.place), row.reach, row.kind))
}

/// Verifies: REQ-STORAGE-350. Technique: partition. Oracle: specification.
/// The table holds every mount of its own a person or a service writes to
/// `nosuid` and `nodev` -- `/home` and the homes, `/srv`, `/var`, `/tmp`,
/// `/dev/shm`, `/run` and anything else mounted -- while the kernel's
/// device nodes keep theirs, by place, and the root overlay both, as the
/// coordinator ruled (decision 0325, amended 2026-12-30).
#[test]
fn every_place_a_person_or_a_service_writes_is_held_to_nosuid_and_nodev() {
    let written = [
        ("/home", "overlay"),
        ("/home", "zfs"),
        ("/home/ada", "zfs"),
        ("/srv", "ext4"),
        ("/var/log/journal", "zfs"),
        ("/var/lib/atomos-keyring/vault", "zfs"),
        ("/tmp", "tmpfs"),
        ("/run", "tmpfs"),
        ("/run/user/1000", "tmpfs"),
        ("/run/media/ada/STICK", "vfat"),
        ("/dev/shm", "tmpfs"),
        ("/dev/shm/x", "tmpfs"),
        ("/mnt/data", "btrfs"),
    ];
    for (point, kind) in written {
        let row = row_of(point, kind).unwrap_or_else(|| panic!("{point}: no row"));
        for option in ["nosuid", "nodev"] {
            assert!(row.options.contains(&option), "{point}: {row:?}");
        }
    }
    assert_eq!(row_of("/", "overlay").map(|row| row.options), Some(&[][..]));
    assert_eq!(
        row_of("/dev", "devtmpfs").map(|row| row.options),
        Some(&["nosuid"][..])
    );
    assert_eq!(
        row_of("/dev/pts", "devpts").map(|row| row.options),
        Some(&["nosuid", "noexec"][..])
    );
    // A trigger holds nothing, wherever it is.
    assert_eq!(
        row_of("/proc/sys/fs/binfmt_misc", "autofs").map(|row| row.options),
        Some(&[][..])
    );
    for row in MACHINE_MOUNTS {
        assert!(!row.why.is_empty(), "{row:?}");
        if let Some(tried) = row.tried {
            assert!(
                std::path::Path::new(tried).starts_with(row.place) && row.reach == Reach::Beneath,
                "{row:?}: tried outside its place"
            );
        }
    }
}

/// Verifies: REQ-STORAGE-350. Technique: partition. Oracle: specification.
/// A cluster member's container roots, its pods' network namespaces and
/// its pods' volumes of memory, as k3s mounts them, each held to a row of
/// its own place, which asks of it what k3s gives it -- nothing (the
/// coordinator, 2026-12-30 23:34) -- while a mount beside them, or of
/// another type at their place, is held as the rest of `/run` and `/var`.
#[test]
fn a_cluster_member_s_pod_mounts_are_held_to_rows_of_their_own_places() {
    for (point, kind, place) in [
        (
            "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/0a1b2c/rootfs",
            "overlay",
            "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io",
        ),
        ("/run/netns/cni-1c2d3e4f", "nsfs", "/run/netns"),
        (
            "/var/lib/kubelet/pods/3e4f/volumes/kubernetes.io~projected/kube-api-access-x",
            "tmpfs",
            "/var/lib/kubelet/pods",
        ),
    ] {
        let row = row_of(point, kind).unwrap_or_else(|| panic!("{point}: no row"));
        assert_eq!((row.place, row.options), (place, &[][..]), "{point}");
        assert!(row.why.contains("k3s"), "{row:?}");
    }
    for (point, kind) in [
        (
            "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/5a6b/shm",
            "tmpfs",
        ),
        ("/run/netns/cni-1c2d3e4f", "tmpfs"),
        ("/var/lib/kubelet/pods/3e4f", "ext4"),
        ("/var/lib/kubelet/plugins", "tmpfs"),
    ] {
        let row = row_of(point, kind).unwrap_or_else(|| panic!("{point}: no row"));
        assert_eq!(row.options, ["nosuid", "nodev"], "{point}: {row:?}");
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-STORAGE-350. Technique: property. Oracle: invariant.
    /// No mount is unaccounted for, and beneath the root only a device's, a
    /// trigger's or a cluster member's pod's goes without `nosuid`: the
    /// table's last row holds for any.
    #[test]
    fn every_mount_has_its_row_and_only_devices_and_triggers_honour_set_id(
        point in "/[a-z]{1,6}(/[a-z]{1,6}){0,3}",
        kind in "[a-z]{2,9}",
    ) {
        let row = row_of(&point, &kind).expect("a row for every mount");
        proptest::prop_assert!(
            row.options.contains(&"nosuid")
                || kind == "autofs"
                || ["/run/netns", "/var/lib/kubelet/pods"].contains(&row.place),
            "{point} {kind}: {row:?}"
        );
    }
}

/// The storage module's page, whose table of the machine's mounts is
/// this one's.
const STORAGE_PAGE: &str = include_str!("../../../../docs/modules/storage.md");

/// Verifies: REQ-STORAGE-350. Technique: exhaustive. Oracle: reference.
/// The page says the machine's table row for row as the claims hold it --
/// one table, said once and shown, equal as a whole to `MACHINE_MOUNTS`.
#[test]
fn the_storage_page_shows_the_machine_s_table_row_for_row() {
    let shown: Vec<String> = STORAGE_PAGE
        .lines()
        .skip_while(|line| !line.starts_with("| Place | Reach | Type | Options | Tried at | Why |"))
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .map(|line| line.replace('`', ""))
        .collect();
    let held: Vec<String> = MACHINE_MOUNTS
        .iter()
        .map(|row| {
            format!(
                "| {} | {} | {} | {} | {}| {} |",
                row.place,
                row.reach.word(),
                row.kind.unwrap_or("any"),
                if row.options.is_empty() {
                    "none".to_owned()
                } else {
                    row.options.join(",")
                },
                row.tried
                    .map_or_else(String::new, |place| format!("{place} ")),
                row.why
            )
        })
        .collect();
    assert_eq!(shown, held);
}
