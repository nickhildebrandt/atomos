// SPDX-License-Identifier: Apache-2.0

//! A desktop machine that a unit's failure halts (decision 0269 point 3, as
//! amended 2026-12-28): its kernel line keeps the consoles off the screen,
//! so that the firmware's logo stays there until the compositor takes it;
//! a unit whose failure stops the machine (`FailureAction=halt`) starts the
//! unit that puts them back (`OnFailure=atomos-consoles-halted.service`), and
//! they are on the screen, their text on them, before the machine stops --
//! which of their lines stand there at the halt is the console lines' own
//! matter, not this claim's. The unit failed here
//! is the early key's (Q-399), handed a passphrase that does not open the
//! vault the image carries: at the first start it makes no early key, and
//! fails.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};

use atomos_qemu::machine;
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{Machine, booted_from, credential, plain};
use atomos_testkit::screen::{Picture, Region};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::building::{
    built_answering, enrolled_firmware, its_raw_disk, laying, signing_keys, started_from,
};
use super::desktop::{SLACK, a_desktop_built, first_screen_that, its_hardware};
use super::kept::{kept_in_its_project, with_ssh_forwarded};
use super::vaulted::PASSPHRASE;
use crate::common::fixtures::{kept_encrypted, session_acknowledged};

/// How a test watches the machine it halts beside the halt: what it
/// provokes ([`Machine::provoking`]).
pub(crate) type Watched<'a> = &'a dyn Fn(&mut Machine);

/// What Linux says last when the machine halts.
pub(crate) const HALTED: &str = "reboot: System halted";

/// What systemd's shutdown program says as it asks the kernel to halt the
/// machine: from then on the kernel's halt shuts its devices down, a DRM
/// driver turning the display off (`device_shutdown`), before it says it
/// halted ([`HALTED`]) -- a picture taken after this line may show a
/// display turned off rather than what the machine left on it.
const HALTING: &str = "systemd-shutdown[1]: Halting system.";

/// The unit whose failure halts the machine here: the early key's.
const EARLY_UNIT: &str = atomos_config::schema::vault::EARLY_UNIT;

/// The unit that puts the consoles back on the screen as a unit whose
/// failure halts the machine fails.
const CONSOLES_UNIT: &str = atomos_config::schema::desktop::CONSOLES_HALTED_UNIT;

/// The credential the hypervisor hands the vault's passphrase over as.
const VAULT_CREDENTIAL: &str = "atomos.vault";

/// What the machine is handed for its vault's passphrase: not the one that
/// opens the vault its image carries.
const NOT_THE_PASSPHRASE: &str = "not the passphrase of this machine's vault";

/// The least share of the screen the consoles' text lights, two full lines
/// of it at the least: a line, a hundred and sixty characters of eight by
/// sixteen pixels across the 1280x800 screen the console sets here, is 2 %
/// of the screen, about a quarter of it lit; the journal the test image
/// forwards to the first virtual console fills the screen with lines
/// ([`screen_is_its_console`]), and the console's cursor alone lights 16
/// of its million pixels.
const TEXT: f64 = 0.01;

/// The firmware's logo, as the first picture that is not black shows it:
/// the picture, the smallest part of the screen that holds it, and what
/// that part shows. The firmware and the kernel's EFI stub write their
/// lines beside it later, never over it.
pub(crate) struct Logo {
    /// The first picture that is not black.
    pub(crate) picture: Picture,
    /// The smallest part of the screen that holds the logo.
    pub(crate) region: Region,
    /// What that part of the screen shows.
    pub(crate) part: Picture,
}

impl Logo {
    /// The logo `picture` shows.
    fn of(picture: Picture) -> Self {
        let black = Picture {
            width: picture.width,
            height: picture.height,
            pixels: vec![[0, 0, 0]; picture.pixels.len()],
        };
        let (_, region) = picture
            .changed(&black)
            .expect("a picture that is not black differs from black");
        let part = picture.part(region);
        Self {
            picture,
            region,
            part,
        }
    }

    /// Whether `picture` still shows the logo where it was, each pixel
    /// within [`SLACK`].
    fn kept_in(&self, picture: &Picture) -> bool {
        picture.part(self.region).differing(&self.part, SLACK) == Some(0)
    }

    /// Whether `picture` shows the consoles: the framebuffer console took
    /// the screen, which it clears, so that most of what was the logo is
    /// gone -- or the screen is another size, a mode the console set --,
    /// and most of it is black, with their text on it ([`TEXT`]): never a
    /// screen all black, which a display turned off shows as well, nor one
    /// with the console's cursor alone.
    fn gone_for_the_consoles_in(&self, picture: &Picture) -> bool {
        let black = picture.share_of([0, 0, 0], 0);
        picture
            .part(self.region)
            .differing(&self.part, SLACK)
            .is_none_or(|differing| differing * 2 > self.part.pixels.len())
            && black > 0.5
            && 1.0 - black >= TEXT
    }
}

/// What a start of the machine showed: the firmware's logo, the first
/// picture after it that shows the consoles or the machine halted, whether
/// that picture shows the consoles and was taken before the kernel's halt
/// began ([`HALTING`]), the last picture taken before it began, the screen
/// once the kernel said it halted, and all the serial line said.
pub(crate) struct Halted {
    /// The firmware's logo.
    pub(crate) logo: Logo,
    /// The first picture after it that shows the consoles, or the first
    /// once the machine halted.
    pub(crate) shown: Picture,
    /// Whether [`Halted::shown`] shows the consoles and was taken before
    /// the kernel's halt began.
    pub(crate) consoles_before_the_halt: bool,
    /// The last picture taken before the kernel's halt began.
    pub(crate) last_before_the_halt: Picture,
    /// The screen once the machine halted.
    pub(crate) after: Picture,
    /// Everything the serial line said, up to the halt.
    pub(crate) said: String,
}

/// The kept fixture with its pool encrypted (the early key) and a desktop
/// session for `ada` on its screen -- its project admitted with the choices
/// recommended for it, whom a desktop asks where it is among them -- built
/// in `at`: the configuration's file.
pub(crate) fn a_desktop_on_an_encrypted_pool(at: &Path) -> PathBuf {
    let configuration = kept_in_its_project(at, |fixture| {
        format!("{}desktop:\n  users: [ada]\n", kept_encrypted(&fixture))
    });
    session_acknowledged(at, "kept.atomos.yaml");
    signing_keys(&at.join("keys"));
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    its_raw_disk(at);
    configuration
}

/// The machine of [`a_desktop_on_an_encrypted_pool`] built in `at` from
/// `configuration`, its test image laying `laid` beside
/// [`screen_is_its_console`], started in a workspace `name` of its own
/// under `at`, handed a passphrase that does not open its vault, `watched`
/// as the test says -- what it provokes, how it is judged -- and watched
/// until it halts.
pub(crate) fn halted_by_its_early_key(
    at: &Path,
    configuration: &Path,
    (laid, watched): (&[Laid], Watched<'_>),
    name: &str,
) -> Halted {
    halted_by(
        at,
        (configuration, laid, watched),
        name,
        &[credential(VAULT_CREDENTIAL, NOT_THE_PASSPHRASE)],
        EARLY_UNIT,
    )
}

/// A desktop machine that seals its SSH host key to its TPM -- SSH on, no
/// pool (decision 0065) -- so that its SSH step lays decision 0065's
/// barrier, atomos's drop-in over [`BARRIER_UNIT`], whose failure halts
/// it: [`a_desktop_built`]'s, built in `at`, its
/// configuration's file.
pub(crate) fn a_desktop_sealing_its_host_key(at: &Path) -> PathBuf {
    a_desktop_built(at);
    let configuration = at.join(
        Path::new(super::login::BOUNDED_CONFIGURATION)
            .file_name()
            .expect("the bounded fixture's file"),
    );
    let read = std::fs::read_to_string(&configuration).expect("its configuration");
    assert!(
        read.contains("\nssh:\n") && !read.contains("pools:"),
        "the bounded desktop seals its host key: SSH on, no pool:\n{read}"
    );
    configuration
}

/// The machine of [`a_desktop_sealing_its_host_key`] built in `at` from
/// `configuration`, its test image laying [`the_barrier_fails`] and `laid`
/// beside [`screen_is_its_console`], started in a workspace `name` of its
/// own under `at`, and watched until it halts.
pub(crate) fn halted_by_its_barrier(
    at: &Path,
    configuration: &Path,
    laid: &[Laid],
    name: &str,
) -> Halted {
    let laid: Vec<Laid> = std::iter::once(the_barrier_fails())
        .chain(laid.iter().cloned())
        .collect();
    halted_by(at, (configuration, &laid, &|_| ()), name, &[], BARRIER_UNIT)
}

/// The unit of decision 0065's barrier, which systemd ships and atomos's
/// drop-in makes halt the machine where it fails.
const BARRIER_UNIT: &str = "systemd-pcrphase-sysinit.service";

/// The drop-in over [`BARRIER_UNIT`] that makes it fail where a machine
/// without a TPM would skip it: its conditions emptied (an empty
/// assignment empties a list, systemd.unit(5)) and its one command one
/// that fails -- the barrier's failure as a TPM that does not answer makes
/// it, laid by the test image at boot.
fn the_barrier_fails() -> Laid {
    let path = format!("/etc/systemd/system/{BARRIER_UNIT}.d/96-atomos-test-fails.conf");
    Laid::file(
        &path,
        0o644,
        b"[Unit]\nConditionSecurity=\nConditionPathExists=\n\n[Service]\nExecStart=\nExecStart=/usr/bin/false\n"
            .to_vec(),
    )
    .unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// The machine built in `at` from `configuration`, its test image laying
/// `laid` beside [`screen_is_its_console`], started in a workspace `name`
/// of its own under `at`, handed `credentials`, `watched` as the test says,
/// and watched until `failed` fails and halts it.
fn halted_by(
    at: &Path,
    (configuration, laid, watched): (&Path, &[Laid], Watched<'_>),
    name: &str,
    credentials: &[machine::Credential],
    failed: &str,
) -> Halted {
    let laid: Vec<Laid> = std::iter::once(screen_is_its_console())
        .chain(laid.iter().cloned())
        .collect();
    laying(at, configuration, &laid);
    let workspace = at.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the machine");
    let (mut machine, _) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &workspace),
            &workspace,
            &machine::Machine {
                disks: vec![booted_from(&started_from(at))],
                credentials: credentials.to_vec(),
                ..its_hardware(&workspace, network)
            },
        )
    });
    watched(&mut machine);
    let logo = Logo::of(first_screen_that(
        &machine,
        "the firmware's logo",
        |picture| picture.width > 640 && picture.share_of([0, 0, 0], 0) < 1.0,
    ));
    let shown = first_screen_that(
        &machine,
        "the consoles on the screen, or the machine halted",
        |picture| logo.gone_for_the_consoles_in(picture) || has_halted(&machine),
    );
    // Read after the picture was taken: where systemd's shutdown program
    // has not said it halts the machine by then, the picture is of the
    // machine before the kernel's halt began.
    let consoles_before_the_halt = logo.gone_for_the_consoles_in(&shown) && !halting(&machine);
    // Every picture from then on to the kernel's halt, the last kept: what
    // the screen showed as the machine stopped, before the halt turned the
    // display off.
    let last_before_the_halt = std::cell::RefCell::new(shown.clone());
    first_screen_that(&machine, "the machine halted", |picture| {
        if !halting(&machine) {
            picture.clone_into(&mut last_before_the_halt.borrow_mut());
        }
        has_halted(&machine)
    });
    let last_before_the_halt = last_before_the_halt.into_inner();
    let said = plain(&machine.until(&[HALTED], Timeout::Boot.duration()));
    let after = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    for (picture, kept) in [
        (&logo.picture, "logo.ppm"),
        (&shown, "shown.ppm"),
        (&last_before_the_halt, "last-before-the-halt.ppm"),
        (&after, "after-the-halt.ppm"),
    ] {
        let file = machine
            .keep(picture, kept)
            .unwrap_or_else(|error| panic!("{kept}: {}", atomos_error::said(&error)));
        println!(
            "{name}: {kept}, {}x{}, mostly {:?}: {}",
            picture.width,
            picture.height,
            picture.commonest(),
            file.display()
        );
    }
    machine
        .quit(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    // systemd's status line names the unit cut short to the console's width;
    // the line after it names it whole.
    let failed = format!("See 'systemctl status {failed}' for details.");
    let systemd_s = rejoined(&said);
    assert!(systemd_s.contains(&failed), "{failed}:\n{}", tail(&said));
    println!(
        "{name}: the serial line from the unit's failure to the halt:\n{}",
        systemd_s
            .split_once(&failed)
            .map_or(systemd_s.as_str(), |(_, after)| after)
    );
    Halted {
        logo,
        shown,
        consoles_before_the_halt,
        last_before_the_halt,
        after,
        said,
    }
}

impl Halted {
    /// The consoles were put on the screen before the machine halted and
    /// stayed there to it: a picture of them taken before the kernel said
    /// it halted, as the last such picture is, and the unit that puts them
    /// there run to its end before the halt, after the one loader of the
    /// enforced profiles -- systemd's status lines of both, their names cut
    /// short to the console's width.
    pub(crate) fn the_consoles_shown_before_the_halt(&self) {
        assert!(
            self.consoles_before_the_halt,
            "the consoles were not on the screen before the machine halted: the screen was mostly \
             {:?}\n{}",
            self.shown.commonest(),
            tail(&self.said)
        );
        assert!(
            self.logo
                .gone_for_the_consoles_in(&self.last_before_the_halt),
            "the consoles left the screen before the machine halted: it was mostly {:?}\n{}",
            self.last_before_the_halt.commonest(),
            tail(&self.said)
        );
        let said = rejoined(&self.said);
        let lines: Vec<&str> = said.lines().collect();
        let halted = lines.iter().position(|line| line.contains(HALTED));
        let finished = consoles_finished(&lines);
        assert!(
            finished.is_some() && finished < halted,
            "{CONSOLES_UNIT} finished before {HALTED}:\n{}",
            tail(&self.said)
        );
        // Its profile loaded by the one loader of the enforced profiles
        // first, whose start the halt waited for rather than cancelled
        // (decision 0152 point 2 as amended 2026-12-30, the coordinator's
        // ruling of 2026-12-30 14:45).
        let loaded = lines
            .iter()
            .position(|line| line.contains(&format!("Finished {PROFILES_LOADER_SAID}")));
        assert!(
            loaded.is_some() && loaded < finished,
            "{} finished before {CONSOLES_UNIT}:\n{}",
            atomos_config::expectations::profiles_loader_unit(),
            tail(&self.said)
        );
    }

    /// The consoles were never put on the screen: the firmware's logo stood
    /// where it was to the halt, and the unit that puts them there never
    /// ran to its end.
    pub(crate) fn the_logo_kept_to_the_halt(&self) {
        assert!(!self.consoles_before_the_halt, "{}", tail(&self.said));
        assert!(
            self.logo.kept_in(&self.after),
            "the firmware's logo is on the screen after the halt: it is mostly {:?}\n{}",
            self.after.commonest(),
            tail(&self.said)
        );
        let said = rejoined(&self.said);
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(consoles_finished(&lines), None, "{}", tail(&self.said));
    }
}

/// Which of `lines` is systemd's status line of the consoles' unit run to
/// its end, if any: the unit's name right after the word, never the line of
/// its profile's loader, which names it only after its own name, cut short.
fn consoles_finished(lines: &[&str]) -> Option<usize> {
    lines
        .iter()
        .position(|line| line.contains(&format!("Finished {CONSOLES_SAID}")))
}

/// How much of the consoles' unit's name systemd's status line keeps, cut
/// short to the console's width.
pub(crate) const CONSOLES_SAID: &str = "atomos-consol";

/// How much of the name of the one loader of the enforced profiles,
/// `atomos-apparmor-profiles.service`, systemd's status line keeps, cut
/// short as [`CONSOLES_SAID`] is: no other unit's name begins so.
const PROFILES_LOADER_SAID: &str = "atomos-appar";

/// `said`, a serial line, with every line of the kernel's that began
/// inside another line taken out, and the line it cut in two whole again:
/// the kernel and systemd write to the one console, and a line of the
/// kernel's that comes while systemd writes one lands in its middle
/// (`See 'systemctl s[    8.152898] bochs-drm ...` and, on the next line,
/// `tatus ...` -- 2026-12-30). A line of the kernel's that begins a line
/// of its own is kept, `reboot: System halted` among them.
fn rejoined(said: &str) -> String {
    let mut whole = String::with_capacity(said.len());
    let mut rest = said;
    while let Some((before, after)) = rest.split_once('[') {
        whole.push_str(before);
        let inside_a_line = !(whole.is_empty() || whole.ends_with('\n'));
        if inside_a_line && begins_a_kernel_s_line(after) {
            rest = after.split_once('\n').map_or("", |(_, next)| next);
        } else {
            whole.push('[');
            rest = after;
        }
    }
    whole.push_str(rest);
    whole
}

/// Whether `after`, what follows a `[`, goes on as a line of the kernel's
/// does: its time -- seconds since its start, padded to the left with
/// spaces --, `] ` and its words.
fn begins_a_kernel_s_line(after: &str) -> bool {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    after
        .trim_start_matches(' ')
        .split_once("] ")
        .and_then(|(time, _)| time.split_once('.'))
        .is_some_and(|(seconds, fraction)| digits(seconds) && digits(fraction))
}

/// Whether `machine`'s kernel said it halted.
fn has_halted(machine: &Machine) -> bool {
    plain(&machine.said()).contains(HALTED)
}

/// Whether systemd's shutdown program on `machine` said it halts it
/// ([`HALTING`]), or its kernel said it halted.
fn halting(machine: &Machine) -> bool {
    let said = plain(&machine.said());
    said.contains(HALTING) || said.contains(HALTED)
}

/// The drop-in over journald that writes what it forwards to the console
/// on the first virtual console, the screen's, rather than on
/// `/dev/console`: a test image's console is the serial line alone
/// (`atomos_test_image::fitting::Fitting::Console`), where a machine
/// without one names none and its console is the screen. So what a unit
/// says to the console (`StandardError=journal+console`) -- the failed
/// unit's reason -- is on the first virtual console, as it is on such a
/// machine, beside every line of the journal, which the test image
/// forwards to the console as well.
fn screen_is_its_console() -> Laid {
    let path = "/etc/systemd/journald.conf.d/96-atomos-test-screen.conf";
    Laid::file(path, 0o644, b"[Journal]\nTTYPath=/dev/tty1\n".to_vec())
        .unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// The breaker: a drop-in over the consoles' unit with a condition no
/// machine meets (the root not there, `ConditionPathExists=!/`,
/// systemd.unit(5)), so that every start of it is skipped -- the halt
/// without the consoles put on the screen. Not a drop-in over the failing
/// unit's `OnFailure=`: the units that need it start the consoles as well,
/// a start that fails for a dependency being a failure to systemd too
/// (`job_finish_and_invalidate`, `src/core/job.c` of systemd 257).
pub(crate) fn without_the_consoles() -> Laid {
    let path = format!("/etc/systemd/system/{CONSOLES_UNIT}.d/96-atomos-test-no-consoles.conf");
    Laid::file(&path, 0o644, b"[Unit]\nConditionPathExists=!/\n".to_vec())
        .unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// The `AppArmor` profile of [`CONSOLES_UNIT`], enforced (roadmap M4.9),
/// named as its unit is.
pub(crate) fn consoles_profile() -> &'static str {
    CONSOLES_UNIT.trim_end_matches(".service")
}

/// Where the image lays [`consoles_profile`]: where `AppArmor`'s parser
/// reads it from.
fn consoles_profile_path() -> String {
    format!("{PROFILES}/{}", consoles_profile())
}

/// Where the profiles lie, in the image.
const PROFILES: &str = "/etc/apparmor.d";

/// The breaker of [`consoles_profile`], enforced: the profile the build in
/// `at` laid in its image, read out of its squashfs, with the one path its
/// unit needs most taken out -- the first framebuffer's, which the consoles
/// are put on -- laid in its place, every other rule as built.
pub(crate) fn without_the_screen_in_its_profile(at: &Path) -> Laid {
    let path = consoles_profile_path();
    let built =
        String::from_utf8_lossy(&super::building::read_out_of_the_system(at, &path)).into_owned();
    // The rule, a path and its access: not the comment above it that says
    // the unit's line it comes from.
    let kept: Vec<&str> = built
        .lines()
        .filter(|line| {
            let rule = line.trim_start();
            !(rule.starts_with(&format!("{FRAMEBUFFER} "))
                || rule.starts_with(&format!("\"{FRAMEBUFFER}\" ")))
        })
        .collect();
    assert_eq!(
        built.lines().count() - kept.len(),
        1,
        "{path} names the framebuffer in one rule:\n{built}"
    );
    let mut spoiled = kept.join("\n");
    spoiled.push('\n');
    Laid::file(&path, 0o644, spoiled.into_bytes()).unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// The first framebuffer's device, which the consoles are put on.
const FRAMEBUFFER: &str = "/dev/fb0";

impl Halted {
    /// The consoles were never put on the screen because their profile
    /// refused them the framebuffer: the logo kept to the halt
    /// ([`Halted::the_logo_kept_to_the_halt`]), and systemd's word that the
    /// unit failed -- on the serial line, where its program's own word goes
    /// to the first virtual console with the journal's
    /// ([`screen_is_its_console`]); the kernel's refusal the test provokes
    /// is the machine's to want.
    pub(crate) fn the_screen_refused_by_the_profile(&self) {
        self.the_logo_kept_to_the_halt();
        let failed = format!("See 'systemctl status {CONSOLES_UNIT}' for details.");
        assert!(
            rejoined(&self.said).contains(&failed),
            "{failed}:\n{}",
            tail(&self.said)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{HALTED, rejoined};

    #[test]
    fn a_line_of_systemd_s_the_kernel_cut_in_two_is_read_whole_and_the_kernel_s_own_lines_kept() {
        // Oracle: the serial line of 2026-12-30's barrier machine, where
        // bochs-drm's line came in the middle of systemd's.
        let said = "[FAILED] Failed to start systemd-pcrphase-s…- TPM PCR Barrier (Initialization).\n\
                    See 'systemctl s[    8.152898] bochs-drm 0000:00:01.0: [drm] fb0: bochs-drmdrmfb frame buffer device\n\
                    tatus systemd-pcrphase-sysinit.service' for details.\n\
                    [  OK  ] Finished atomos-consoles-halted.se…t every console back on the screen.\n\
                    [   10.943214] systemd-shutdown[1]: Halting system.\n\
                    [   11.586522] reboot: System halted\n";
        assert_eq!(
            rejoined(said),
            "[FAILED] Failed to start systemd-pcrphase-s…- TPM PCR Barrier (Initialization).\n\
             See 'systemctl status systemd-pcrphase-sysinit.service' for details.\n\
             [  OK  ] Finished atomos-consoles-halted.se…t every console back on the screen.\n\
             [   10.943214] systemd-shutdown[1]: Halting system.\n\
             [   11.586522] reboot: System halted\n"
        );
        assert!(rejoined(said).contains(HALTED));
    }

    #[test]
    fn a_bracket_inside_a_line_that_is_no_time_of_the_kernel_s_is_kept() {
        // Breaker: a reader that took out whatever follows a `[` inside a
        // line would cut these.
        for said in [
            "a [drm] fb0 line\n",
            "a [12] count\n",
            "a [1.5x] scale\n",
            "a [ 3.] half\n",
            "an end [",
        ] {
            assert_eq!(rejoined(said), said);
        }
    }
}
