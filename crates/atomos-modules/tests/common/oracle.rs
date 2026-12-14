// SPDX-License-Identifier: Apache-2.0

//! What an oracle test of the resolver and the DHCP server needs: the files
//! a build wrote laid out where the oracle reads them, a script run in
//! namespaces of its own with Debian's programs laid over the machine's
//! (decision 0077), and a test's own directory.

use atomos_modulekit::rootfs::Rootfs;

/// Every file of `image` under each of `prefixes`, written beneath `root`
/// at its own path with its own mode; how many.
pub(crate) fn laid_out(image: &Rootfs, prefixes: &[&str], root: &std::path::Path) -> usize {
    let mut written = 0;
    for path in image.entries().keys() {
        if !prefixes.iter().any(|prefix| path.starts_with(prefix)) {
            continue;
        }
        let Some(contents) = image.read(&format!("/{path}")) else {
            continue;
        };
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("beneath the root")).expect("a directory");
        let mode = image.entry(&format!("/{path}")).expect("there").mode & 0o777;
        // A program the oracle starts is written apart (rule 36).
        if mode & 0o111 == 0 {
            std::fs::write(&at, contents).expect("written");
            std::fs::set_permissions(
                &at,
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(mode),
            )
            .expect("its mode");
        } else {
            atomos_testkit::executable::write(&at, contents, mode);
        }
        written += 1;
    }
    written
}

/// `script`, run by `sh` as root of a user, mount, network and process
/// namespace of its own, `layers` -- the topmost first -- and Debian's
/// programs the oracles ask laid over the machine's in one overlay a
/// directory (decision 0077): what it said, and whether it ended well.
pub(crate) fn contained(layers: &[&std::path::Path], script: &str) -> (bool, String) {
    let out = std::process::Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            "120",
            "sh",
            "-c",
        ])
        .arg(format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; set -e; {}; {script}",
            atomos_testkit::oracle::laid_over_with(layers)
        ))
        .output()
        .expect("unshare runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A test's own directory, in the target directory.
pub(crate) fn scratch(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}
