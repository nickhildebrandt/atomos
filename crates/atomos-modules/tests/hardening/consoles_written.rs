// SPDX-License-Identifier: Apache-2.0

//! What the consoles of an image are written with, as the claims
//! `hardening:consoles/*` hold it to: no login on any console
//! (D-20261226-1715), and no key on one ending the machine's run
//! (D-20261229-2358-3).

use atomos_modulekit::rootfs::Rootfs;

use super::common::files::text;

/// What a claim `hardening:consoles/*` -- `rest` past `hardening:` -- holds
/// `image` to: no key ending the run, or no login.
pub(super) fn consoles_are_written_as_claimed(image: &Rootfs, rest: &str) {
    if rest.starts_with("consoles/ctrl-alt-del-") {
        ctrl_alt_del_is_written_to_do_nothing(image, rest);
    } else {
        logind_is_written_to_start_no_login(image, rest);
    }
}

/// No login on any console (D-20261226-1715): logind's file is what both
/// claims `hardening:consoles/*` hold the machine to -- the one read as the
/// machine has it, the other from logind, which reads it -- so `image` has
/// it as the claims say.
fn logind_is_written_to_start_no_login(image: &Rootfs, rest: &str) {
    let written = text(image, atomos_config::expectations::CONSOLES_LOGIND);
    assert!(
        written.ends_with(atomos_config::expectations::CONSOLES_LOGIND_SAYS),
        "hardening:{rest} claims logind's file, and the image says:\n{written}"
    );
}

/// No key on a console ends the machine's run (D-20261229-2358-3): the
/// manager's drop-in is what both claims `hardening:consoles/ctrl-alt-del-*`
/// hold the machine to -- the one read as the machine has it, the other
/// from the manager, which reads it -- so `image` has it as the claims say;
/// and the target the chord starts is masked, which its own claim
/// (`hardening:unit_masked/ctrl-alt-del.target`) asks.
fn ctrl_alt_del_is_written_to_do_nothing(image: &Rootfs, rest: &str) {
    let written = text(image, atomos_config::expectations::CTRL_ALT_DEL_MANAGER);
    assert!(
        written.ends_with(atomos_config::expectations::CTRL_ALT_DEL_MANAGER_SAYS),
        "hardening:{rest} claims the manager's file, and the image says:\n{written}"
    );
    assert_eq!(
        image
            .entry("/etc/systemd/system/ctrl-alt-del.target")
            .map(|entry| entry.content.clone()),
        Some(atomos_modulekit::rootfs::Content::Symlink(
            "/dev/null".to_owned()
        )),
        "hardening:{rest}: Ctrl-Alt-Del's target is not masked"
    );
}
