// SPDX-License-Identifier: Apache-2.0

//! The host ID `atomos-init` writes to `/etc/hostid` (decision 0054), read
//! back by the C library -- `gethostid(3)`, through coreutils' `hostid`, the
//! image's, Debian's pinned (decision 0077), in a namespace of the test's own
//! whose `/etc` holds the file and nothing else.
//! OpenZFS reads the same four bytes in the same order.

/// Verifies: REQ-BOOT-79. Technique: partition. Oracle: reference (`gethostid(3)` through
/// coreutils' `hostid`).
#[test]
#[ignore = "an oracle: needs the pinned hostid, and unshare and mount, and the mechanism stage runs it"]
fn the_c_library_reads_back_the_host_id_atomos_init_writes() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-init-hostid-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    for id in [
        "4f1c2a9be07d4c56a1b2c3d4e5f60718",
        "0123456789abcdef0123456789abcdef",
        "4f1c2a9be07d4c56a1b2c3d400000000",
        "ffffffffffffffffffffffff80000001",
    ] {
        let hostid = atomos_init::host::hostid(id).expect("a host ID");
        let file = directory.path().join("hostid");
        std::fs::write(&file, atomos_init::host::hostid_file(hostid)).expect("written");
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
            format!("{hostid:08x}\n"),
            "{id}"
        );
    }
}
