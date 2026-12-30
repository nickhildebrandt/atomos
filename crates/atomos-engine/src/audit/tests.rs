// SPDX-License-Identifier: Apache-2.0

//! What a unit file or a drop-in systemd refuses a line of comes to.

use atomos_modulekit::rootfs::Rootfs;

use super::{Carries, starts_what_the_image_has};

/// Verifies: a unit file or a drop-in systemd refuses a line of is
/// said, naming it, and what a drop-in says before the line is judged,
/// as systemd 257 reads it (measured 2026-12-28: a drop-in keeps its
/// lines before a refused header, a unit's own file loads nothing).
/// Technique: partition by the file's kind. Oracle: the measurement.
#[test]
fn a_unit_systemd_refuses_a_line_of_is_refused_naming_it() {
    let image = Rootfs::new();
    let broken = b"[Service]\nExecStartPre=/usr/bin/busybox\n[Broken\nType=simple\n";
    let drop_in = "etc/systemd/system/ssh.service.d/atomos.conf";
    // A drop-in: what it starts before the refused line is judged first.
    let judged = starts_what_the_image_has(&image, drop_in, broken);
    assert!(
        matches!(
            &judged,
            Err(Carries::Unstartable { unit, program, .. })
                if unit == "/etc/systemd/system/ssh.service.d/atomos.conf"
                    && program == "/usr/bin/busybox"
        ),
        "{judged:?}"
    );
    // A unit's own file starts nothing; a drop-in that starts nothing
    // before it: the line is said, with its place.
    for (path, text) in [
        ("etc/systemd/system/site.service", &broken[..]),
        (drop_in, &b"[Service]\nType=simple\n[Broken\n"[..]),
    ] {
        let refused = starts_what_the_image_has(&image, path, text);
        assert!(
            matches!(&refused, Err(Carries::RefusedUnit { .. })),
            "{path}: {refused:?}"
        );
        let said = refused.err().map(|refused| atomos_error::said(&refused));
        assert_eq!(
            said,
            Some(format!(
                "\"/{path}\" in the finished image holds a line systemd refuses, so systemd \
                 reads nothing of it past that line -- of a unit's own file, nothing at all \
                 -- and nothing said there is started. A unit comes from a package in \
                 `packages`, whose file it is to mend, or from a module, which writes none \
                 systemd refuses: 3:1: the section header \"[Broken\" does not end in `]`"
            ))
        );
    }
}
