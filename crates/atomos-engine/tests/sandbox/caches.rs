// SPDX-License-Identifier: Apache-2.0

//! The image's cache builders through their step, `Cache::made`, in the
//! build sandbox (CONTRIBUTING §15.18, Q-664, D-20261227-1526-2): the times
//! they see, the arguments their type fixes, no network, and a refusal said
//! with what the program said.

use std::path::Path;

use atomos_modulekit::rootfs::Owner;
use atomos_modulekit::sandbox::Cache;

use super::{Ran as _, path_only, sandbox_in, shell, with_a_shell};

/// `ldconfig` as the cache builders' step runs it, standing in: what times
/// it sees of a directory, a file and a link the run leaves alone, and the
/// moment it was given -- into the linker's cache, the one path `ldconfig`
/// declares.
const SAYS_ITS_TIMES: &str = "#!/usr/bin/busybox sh
/usr/bin/busybox stat -c '%Y %n' /usr/bin /etc/hostname /bin/sh > /etc/ld.so.cache
echo \"$SOURCE_DATE_EPOCH\" >> /etc/ld.so.cache
";

/// The cache builders' programs see the tree at the times the image ships
/// with -- every path's modification at 0, a link's own too, as the
/// packer stamps them -- dated with the moment they are given; a grant
/// that is not theirs sees the files as they were laid out (CONTRIBUTING
/// §15.18).
#[expect(
    clippy::disallowed_methods,
    reason = "the test runs the cache builders' step through the sandbox behind the trait (§7a rule 17)"
)]
pub(super) fn at_the_times_it_ships_with(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut image = with_a_shell();
    image
        .write("/usr/sbin/ldconfig", SAYS_ITS_TIMES.as_bytes(), 0o755)
        .expect("written");
    image.write("/etc/ld.so.conf", b"", 0o644).expect("written");
    // Where the sandbox mounts its own, there as in every image: a mount
    // point it had to make would be a change none of the builders declares.
    for mounted in ["/dev", "/proc", "/sys"] {
        image
            .directory(mounted, 0o755, Owner::ROOT)
            .expect("a directory");
    }
    let ran = Cache::made(&sandbox, &mut image, Some(1_796_774_400))
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(ran, [Cache::Libraries]);
    let seen =
        String::from_utf8_lossy(image.read("/etc/ld.so.cache").unwrap_or_default()).into_owned();
    assert_eq!(seen, "0 /usr/bin\n0 /etc/hostname\n0 /bin/sh\n1796774400\n");

    let laid = sandbox
        .ran(
            with_a_shell(),
            &shell("busybox stat -c %Y /etc/hostname > /seen"),
            &path_only(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let seen = String::from_utf8_lossy(laid.read("/seen").unwrap_or_default()).into_owned();
    assert_ne!(
        seen.trim(),
        "0",
        "a grant not the builders' saw the shipped times"
    );
}

/// A cache builder as the cache builders' step runs it, standing in: what
/// it was given, and what it sees of networks, `/proc/net/dev` -- into
/// `out`, the one path it declares.
fn says_its_arguments(out: &str) -> String {
    format!(
        "#!/usr/bin/busybox sh\necho \"$0 $*\" > {out}\n/usr/bin/busybox cat /proc/net/dev >> {out}\n"
    )
}

/// D-20261227-1526-2 and CONTRIBUTING §15.18: systemd's two cache builders,
/// `systemd-hwdb` and `journalctl`, run through the cache builders' step
/// in the build sandbox with the arguments their type fixes, and see no
/// network but the loopback a network namespace of their own has; what
/// each writes, the one path it declares, comes back.
#[expect(
    clippy::disallowed_methods,
    reason = "the test runs the cache builders' step through the sandbox behind the trait (§7a rule 17)"
)]
pub(super) fn systemd_s_builders_reach_no_network(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut image = with_a_shell();
    let builders = [
        (
            Cache::HardwareDatabase,
            "/usr/lib/udev/hwdb.bin",
            "/usr/bin/systemd-hwdb --usr --strict update",
        ),
        (
            Cache::JournalCatalogue,
            "/var/lib/systemd/catalog/database",
            "/usr/bin/journalctl --update-catalog",
        ),
    ];
    for (cache, out, _) in builders {
        image
            .write(cache.program(), says_its_arguments(out).as_bytes(), 0o755)
            .expect("written");
        image
            .write(&format!("{}/a", cache.source()), b"a source", 0o644)
            .expect("written");
    }
    // Where the sandbox mounts its own, and the catalogue's directory, as
    // systemd's maintainer script leaves it.
    for made in ["/var/lib/systemd/catalog", "/dev", "/proc", "/sys"] {
        image
            .directory(made, 0o755, Owner::ROOT)
            .expect("a directory");
    }
    let ran = Cache::made(&sandbox, &mut image, Some(1_796_774_400))
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(ran, [Cache::HardwareDatabase, Cache::JournalCatalogue]);
    for (_, out, given) in builders {
        let said = String::from_utf8_lossy(image.read(out).unwrap_or_default()).into_owned();
        let mut lines = said.lines();
        assert_eq!(lines.next(), Some(given), "{out}: {said}");
        // Two lines of headings, then one per interface: `lo: 0 0 ...`.
        let interfaces: Vec<&str> = lines
            .skip(2)
            .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
            .collect();
        assert_eq!(interfaces, ["lo"], "{out}: {said}");
    }
}

/// `journalctl` refusing a catalogue file, standing in: what systemd 257's
/// says of text before an entry's identifier (`catalog_import_file`, the
/// oracle `journalctl_refuses_a_malformed_catalogue_naming_its_file_and_line`
/// of atomos-journal holds the real one to it), and its failure.
const REFUSES_A_CATALOGUE: &str = "#!/usr/bin/busybox sh
echo '[/usr/lib/systemd/catalog/malformed.catalog:3] Got payload before ID.' >&2
exit 1
";

/// D-20261227-1526-2: a catalogue file `journalctl` refuses stops the phase
/// that makes the image's caches before a stamp is laid, and the refusal
/// says what `journalctl` said of it -- the file and the line -- among the
/// last the programs said.
pub(super) fn a_refused_catalogue_stops_the_caches(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut image = with_a_shell();
    image
        .write(
            Cache::JournalCatalogue.program(),
            REFUSES_A_CATALOGUE.as_bytes(),
            0o755,
        )
        .expect("written");
    image
        .write(
            "/usr/lib/systemd/catalog/malformed.catalog",
            b"# A comment.\n\nSubject: no entry\n",
            0o644,
        )
        .expect("written");
    for made in ["/dev", "/proc", "/sys"] {
        image
            .directory(made, 0o755, Owner::ROOT)
            .expect("a directory");
    }
    let Err(refused) = atomos_engine::image_caches::built(&mut image, &sandbox, None) else {
        panic!("the image's caches were made over a catalogue journalctl refused");
    };
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("/usr/bin/journalctl")
            && said
                .contains("[/usr/lib/systemd/catalog/malformed.catalog:3] Got payload before ID."),
        "{said}"
    );
    assert!(!image.exists("/etc/.updated"), "a stamp laid: {said}");
}
