// SPDX-License-Identifier: Apache-2.0

//! `keyboard` — what the keys mean.
//!
//! One file under two names, because a Linux system has two keyboards: the
//! text console has a keymap and everything else uses an X11 layout. Debian
//! settles that by making `/etc/vconsole.conf`, which systemd reads, a link to
//! `/etc/default/keyboard`, which console-setup reads — so both spellings live
//! in one file and there is one thing to change.
//!
//! **That link is not ours to disagree with.** This module used to write a
//! *file* at `/etc/vconsole.conf`, and Debian's
//! `/usr/lib/tmpfiles.d/debian.conf` carries
//! `L+ /etc/vconsole.conf - - - - default/keyboard` — an `L+` removes whatever
//! is there first, and `systemd-tmpfiles --create` runs on every package
//! install through a dpkg trigger. So the file survived until the next package
//! and then quietly became a link, and the keymap written in it was gone.
//! Found by looking at a built image, and the same shape as
//! [Q-044](../../../docs/QUESTIONS.md).
//!
//! Now the module writes what Debian points *at*, and writes the link itself
//! so that our tree and the trigger agree byte for byte: the same arrangement
//! [`crate::locale`] already had for `/etc/default/locale`.
//!
//! ## What applies it, and why that is a package
//!
//! Writing the layout down and applying it are two things.
//! `systemd-vconsole-setup.service` is **not** in Debian's systemd package —
//! Debian leaves the console keymap to `console-setup` — and without it the
//! console keeps the kernel's built-in layout whatever this file says. A
//! person standing at the machine then types with the wrong keyboard, which is
//! the one situation this setting exists for.
//!
//! So this module installs `console-setup`, and that is the justification the
//! package discipline asks for: **it is the path the distribution takes.** A
//! unit of our own running `loadkeys` would be two megabytes instead of ten
//! and would need a capability grant and a supplementary group to reach
//! `/dev/tty0` — but a great deal of other software is built on top of
//! console-setup, and following the standard path buys fewer surprises later
//! than a smaller thing that is ours to keep working.
//!
//! It brings debconf into an image that has nothing else interactive. Nothing
//! asks a question: the environment every package is installed under is
//! non-interactive and marks every question as seen ([`crate::apt`]), and this
//! file is written **before** the package arrives, so `keyboard-configuration`
//! preseeds itself from the layout that is already there rather than from a
//! default.
//!
//! [§11c]: ../../../CONTRIBUTING.md

use atomos_config::expectations::CONSOLE_STOPPED_WITH_THE_MACHINE;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile, SystemLink};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("keyboard");

/// The one file, which console-setup and `localectl` read.
const KEYBOARD: &str = "/etc/default/keyboard";

/// And the name systemd reads it under.
const VCONSOLE: &str = "/etc/vconsole.conf";

/// What actually loads the keymap on the console, which on Debian is this and
/// nothing else.
const APPLIES_IT: &str = "console-setup";

/// console-setup's unit that loads the keymap early, before the first login,
/// enabled for `sysinit.target` as its script enables it: the unit builder's
/// one name of what loads the console's keymap, which every unit that takes
/// what is typed at a console starts after ([`systemd::KEYMAP_LOADED`]).
const KEYMAP_EARLY: &str = systemd::KEYMAP_LOADED;

/// And the one that sets the console's font and layout once the system is
/// up, for `multi-user.target`: the unit builder's one name of it, which
/// every unit that hangs up a console starts after.
const CONSOLE: &str = systemd::CONSOLES_SET_UP;

/// What console-setup compiled at build time to set the font and UTF-8 on
/// every console: `setupcon --save-only`, which console-setup's script runs
/// as it is installed, writes it beside the compiled keymap.
const CACHED_FONT: &str = "/etc/console-setup/cached_setup_font.sh";

/// The units this module decides (Q-398).
const APPLYING: &[&str] = &[KEYMAP_EARLY, CONSOLE];

/// The module.
#[derive(Debug)]
pub struct Keyboard;

impl Module for Keyboard {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    /// console-setup's units, which apply the keymap and which this module
    /// enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        APPLYING
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Keyboard {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let layout = config.keyboard.value.as_str();

        let step = apt::installing(
            Step::new(
                ID,
                format!("Set keyboard layout: {layout}"),
                crate::limits::INSTALLS,
            ),
            [APPLIES_IT],
        )
        .declared("keyboard", at(&config.keyboard))
        .with("keyboard", layout);
        Ok(vec![
            CONSOLE_STOPPED_WITH_THE_MACHINE
                .iter()
                .fold(step, |step, unit| {
                    step.writes(systemd::stopping_with_the_machine(unit))
                }),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(layout) = step.inputs.get("keyboard") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no keyboard in it, which the planner does not produce"
                    .to_owned(),
            });
        };

        // The quotes are part of the format: console-setup sources this file
        // as a shell fragment. BACKSPACE=guess is what Debian's own installer
        // writes and what makes the key do what the terminal expects. KEYMAP
        // is systemd's spelling of the same fact, and it is in this file
        // because this is the file systemd is pointed at.
        systemfile::install(
            build.image,
            &SystemFile {
                path: KEYBOARD.to_owned(),
                contents: format!(
                    "XKBMODEL=\"pc105\"\nXKBLAYOUT=\"{layout}\"\nXKBVARIANT=\"\"\n\
                     XKBOPTIONS=\"\"\nBACKSPACE=\"guess\"\nKEYMAP={layout}\n"
                ),
                because: "keyboard".to_owned(),
            },
        )?;

        // Relative and in the same directory, which is exactly what Debian's
        // own tmpfiles rule writes: agreeing with it means nothing has to win.
        systemfile::link(
            build.image,
            &SystemLink {
                path: VCONSOLE.to_owned(),
                target: "default/keyboard".to_owned(),
                because: "keyboard, under the name systemd reads it".to_owned(),
            },
        )?;

        // Last, and after the file: `keyboard-configuration` preseeds itself
        // from a layout that is already there, so installing it second is what
        // makes the answer ours rather than a default.
        apt::install(build, &Request::of([APPLIES_IT])?)?;

        // What applies it at every boot, enabled here as console-setup's
        // script enables it: a service runs only through a module, and the
        // package facility took back what the script enabled (Q-398).
        systemd::presets::enable(
            build.image,
            ID,
            KEYMAP_EARLY,
            "a password asked on the console early in the start is typed in the layout of the \
             machine's keyboard",
        )?;
        systemd::presets::enable(
            build.image,
            ID,
            CONSOLE,
            "every console shows the machine's font and takes its keyboard's layout once the \
             system is up",
        )?;
        // Both start early, without systemd's default dependencies, and a
        // reboot asked while the first start still ran made the console's,
        // queued before the stop, with the machine half stopped and its
        // font refused (shutdownjudged, 2026-12-29).
        for unit in CONSOLE_STOPPED_WITH_THE_MACHINE {
            systemd::stopped_with_the_machine(
                build.image,
                unit,
                &[
                    "Stopped by the machine's stop, its start cancelled where it is still to come",
                    "(keyboard; docs/boot/testd.md, \"Its stops\").",
                ],
            )?;
        }
        compiled_once(build.image)
    }
}

/// The console's font and layout from what the build compiled, at every
/// boot, and never compiled again (M15.31).
///
/// `console-setup.service` runs `console-setup.sh`, which calls
/// `setupcon --save` -- and with it `ckbcomp`, a Perl program -- unless the
/// cached `cached_setup_terminal.sh` is newer than `/etc/default/keyboard`.
/// Every time stamp in an image is 0, so it never is, and every boot
/// compiled the keymap again and wrote the caches over the build's in the
/// writable layer (measurement 0090). The caches are the build's own:
/// console-setup's script made them from this module's file, which is there
/// before the package is.
///
/// So the drop-in runs the cached font script in place of the package's,
/// which is what `setupcon` applies from them: the font and UTF-8 on every
/// console. The keymap is `keyboard-setup.service`'s, which loads the cached
/// one already, and the font of a console that comes later is the udev
/// rule's, from the same cache. The package's unit and script stay as they
/// were shipped (§12a).
fn compiled_once(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    systemd::change(
        image,
        &systemd::Changed {
            out_of_memory: None,
            unit: CONSOLE,
            layer: None,
            name: "20-atomos-cached",
            because: &[
                "The console's font and layout from what the build compiled (keyboard, M15.31):",
                "console-setup.sh compiles the keymap again with ckbcomp at every boot, since",
                "every time stamp in the image is 0 and its cache never looks newer than its",
                "configuration. The keymap is keyboard-setup.service's, from the same cache.",
            ],
            description: None,
            requires: &[],
            after: &[],
            start: &[CACHED_FONT],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            stop: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
    )
}
