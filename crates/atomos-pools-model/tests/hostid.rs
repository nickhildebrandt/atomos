// SPDX-License-Identifier: Apache-2.0

//! The host ID `atomos-pools hostid` writes to `/etc/hostid` (decision 0054), read
//! back by the C library -- `gethostid(3)`, through coreutils' `hostid`, the
//! image's, Debian's pinned (decision 0077), in a namespace of the test's own
//! whose `/etc` holds the file and nothing else.
//! OpenZFS reads the same four bytes in the same order.

/// Verifies: REQ-BOOT-205. Technique: differential, partition. Oracle: reference.
///
/// The machine IDs stand for the partitions of the rule: the last group
/// taken, a group of digits throughout, a last group of noughts that hands
/// over to the one before, and a group whose highest bit is set, which the C
/// library's `long` widens with its sign.
#[test]
#[ignore = "an oracle: needs the pinned hostid, and unshare and mount, and the mechanism stage runs it"]
fn the_c_library_reads_back_the_host_id_atomos_pools_writes() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-pools-hostid-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let machine_id = directory.path().join("machine-id");
    let file = directory.path().join("hostid");
    for (id, hostid) in [
        ("4f1c2a9be07d4c56a1b2c3d4e5f60718", "e5f60718"),
        ("0123456789abcdef0123456789abcdef", "89abcdef"),
        ("4f1c2a9be07d4c56a1b2c3d400000000", "a1b2c3d4"),
        ("ffffffffffffffffffffffff80000001", "80000001"),
    ] {
        std::fs::write(&machine_id, format!("{id}\n")).expect("written");
        let given = atomos_pools_model::hostid::given(&machine_id, &file)
            .unwrap_or_else(|error| panic!("{id}: {}", atomos_error::said(&error)));
        assert_eq!(format!("{:08x}", given.0), hostid, "{id}");
        let read = atomos_testkit::run::command("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "sh",
                "-c",
                &format!(
                    "{}; mount -t tmpfs none /etc && cp \"$1\" /etc/hostid && hostid",
                    atomos_testkit::oracle::laid_over()
                ),
                "sh",
            ])
            .arg(&file)
            .output()
            .expect("unshare runs");
        assert!(
            read.status.success(),
            "{id}: {}",
            String::from_utf8_lossy(&read.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&read.stdout),
            format!("{hostid}\n"),
            "{id}"
        );
    }
}
