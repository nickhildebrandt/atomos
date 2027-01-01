// SPDX-License-Identifier: Apache-2.0

//! `locale` — what language the machine speaks.
//!
//! `/etc/locale.conf` is the one place the locale is written, because it is
//! what systemd reads and therefore what every service inherits.
//!
//! Debian has a second place: `/etc/default/locale`, which the PAM stacks
//! Debian ships read at a session's start (`login`'s, polkit's). A machine
//! with only one of the two has a locale for its services and none for those
//! sessions, or the other way round — and a machine with two files has one to
//! change and one to forget. So the second is made a **link to the first**
//! ([§11c]): one place, two names, and the formats happen to be the same one.
//!
//! **A command-line session speaks English** whatever the machine's
//! language, its messages and its formats alike (decision 0413 point 6;
//! D-20261227-1936-3, D-20261229-2100-4): `LANG` the command line's locale,
//! `C.UTF-8`, and no `LC_*` and no `LANGUAGE`. It is set once, where each
//! such session arises, by the facility's own means. For an SSH login and
//! `run0`'s session that is PAM: this module writes, on every image,
//! `pam_env`'s file of the command line's locale
//! ([`atomos_config::schema::COMMAND_LINE_LOCALE`]), and `run0`'s stack,
//! whose last session line reads it -- after `pam_systemd`, which sets `LANG`
//! from a person's record, and after the environment the service manager
//! hands the session, the machine's locale in it. Debian ships no stack of
//! `run0`'s own, so its sessions took `other`'s: the same includes, and the
//! line after them. sshd's stack, which ends with the same line, is the ssh
//! module's; the shell the Console starts is given the same environment by
//! its host. The services keep the machine's language (Q-055, Q-519).
//!
//! `/etc/locale.gen` is written as well, and it is a different kind of thing:
//! not where the setting is, but the declaration that this locale is one the
//! image should have compiled. Compiling it is `locale-gen`'s work, and that is
//! a program this module may not run ([Q-031](../../../docs/QUESTIONS.md)) —
//! but the `locales` package runs it from its own maintainer script, for what
//! `/etc/locale.gen` lists, when the package module installs it. So a locale
//! other than `C.UTF-8`, which every image carries compiled, is a package.
//!
//! [§11c]: ../../../CONTRIBUTING.md

use atomos_config::schema::{
    COMMAND_LINE_LOCALE, Config, at, command_line_locale, command_line_session,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile, SystemLink};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("locale");

/// What systemd reads, and therefore what every service gets.
const LOCALE_CONF: &str = "/etc/locale.conf";

/// What the PAM stacks Debian ships read at a session's start.
const DEFAULT_LOCALE: &str = "/etc/default/locale";

/// The PAM stack of `run0`'s sessions (`systemd-run0`), which systemd 257
/// as Debian ships it leaves to `other`.
const RUN0_STACK: &str = "/etc/pam.d/systemd-run0";

/// Where a package would ship `run0`'s stack, which systemd 257.13 in Debian
/// 13 does not, `other` serving it instead: a stack packaged in either is
/// one atomos's in [`RUN0_STACK`] would replace or hide without a word, and
/// the build is refused. atomos's own base line lays one: its systemd
/// recipe (`crates/atomos-base-line/data/recipes/systemd.yaml`) declares
/// upstream's `/usr/lib/pam.d/systemd-run0` among its runtime outputs, which
/// `atomos_engine::base::lay` lays into layer zero (decision 0300, M24.3).
/// So the first image whose root is laid from the recipes meets this
/// refusal on every machine, whatever its locale, until upstream's lines
/// are taken into atomos's stack before its last line (told to
/// 06-firstimageboot, 2026-12-31).
const PACKAGED_RUN0_STACKS: [&str; 2] = [RUN0_STACK, "/usr/lib/pam.d/systemd-run0"];

/// Which locales the image should have compiled.
const LOCALE_GEN: &str = "/etc/locale.gen";

/// The package that compiles them, from its maintainer script.
const PACKAGE: &str = "locales";

/// The locale every image carries compiled with its C library -- Debian's
/// `libc-bin`, the base line's glibc recipe -- which nothing compiles here.
const BUILT_IN: &str = "C.UTF-8";

/// The module.
#[derive(Debug)]
pub struct Locale;

impl Module for Locale {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, apt::ID]
    }

    fn replaceable(&self) -> &'static [&'static str] {
        // The `locales` package's maintainer script rewrites the file with
        // what it compiled -- the same locales, in its own layout. That is the
        // package doing what it was installed for, not taking a file of ours.
        &["etc/locale.gen"]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Locale {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let locale = config.locale.value.as_str();

        // A locale other than the one the C library carries is a package to
        // install, and so a program run; the one it carries is two files.
        let step = Step::new(
            ID,
            format!("Set system locale: {locale}"),
            crate::limits::WRITES,
        );
        let step = if locale == BUILT_IN {
            PACKAGED_RUN0_STACKS
                .into_iter()
                .fold(step.reads_nothing(), |step, path| {
                    step.reads(Place::path(path))
                })
                .writes(Place::path(LOCALE_CONF))
                .writes(Place::path(DEFAULT_LOCALE))
                .writes(Place::path(COMMAND_LINE_LOCALE))
                .writes(Place::path(RUN0_STACK))
        } else {
            apt::installing(step.limited(crate::limits::INSTALLS), [PACKAGE])
        };
        Ok(vec![
            step.with("locale", locale)
                .declared("locale", at(&config.locale)),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let rootfs = &mut *build.image;

        let Some(locale) = step.inputs.get("locale") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no locale in it, which the planner does not produce"
                    .to_owned(),
            });
        };

        systemfile::install(
            rootfs,
            &SystemFile {
                path: LOCALE_CONF.to_owned(),
                contents: format!("LANG={locale}"),
                because: "locale".to_owned(),
            },
        )?;

        // `C.UTF-8` comes compiled with the C library, not built into it;
        // asking for it in locale.gen would compile a second copy into the
        // archive and install the package that compiles it for nothing.
        if locale != BUILT_IN {
            systemfile::install(
                rootfs,
                &SystemFile {
                    path: LOCALE_GEN.to_owned(),
                    // The file wants the locale and its charset separately --
                    // `de_DE.UTF-8 UTF-8` -- and the schema has already
                    // refused anything that is not UTF-8, so the second half
                    // is known rather than read off the first.
                    contents: format!("{locale} UTF-8"),
                    because: "locale".to_owned(),
                },
            )?;
        }

        // Relative, and one component up: the link and its target are both in
        // /etc, so this is the same file under both names however the tree is
        // mounted.
        systemfile::link(
            rootfs,
            &SystemLink {
                path: DEFAULT_LOCALE.to_owned(),
                target: "../locale.conf".to_owned(),
                because: "locale, where PAM looks for it".to_owned(),
            },
        )?;

        // The command line's locale, the same whatever the machine's, and
        // run0's sessions, which take it last.
        systemfile::install(
            rootfs,
            &SystemFile {
                path: COMMAND_LINE_LOCALE.to_owned(),
                contents: command_line_locale(),
                because: "the command line's locale, English whatever the machine's (decision \
                          0413 point 6)"
                    .to_owned(),
            },
        )?;
        let stack = SystemFile {
            path: RUN0_STACK.to_owned(),
            contents: run0_stack(),
            because: "run0's sessions, which speak the command line's locale (decision 0413 point \
                      6)"
            .to_owned(),
        };
        nothing_packaged_for_run0(rootfs, &stack)?;
        systemfile::install(rootfs, &stack)?;

        // Last, because its maintainer script compiles what /etc/locale.gen
        // lists: a locale that is written down and not compiled is one the
        // machine falls back from, quietly, to C.
        if locale != BUILT_IN {
            apt::install(build, &Request::of([PACKAGE])?)?;
        }
        Ok(())
    }
}

/// Refuses the build where a package ships a stack of `run0`'s own: atomos's
/// is written because Debian ships none, and written over one a package
/// brought, or in front of one in `/usr/lib/pam.d`, it would drop the
/// package's lines unseen. A stack that is already atomos's own is no
/// package's: `ours` as [`systemfile::install`] writes it, its header
/// included.
fn nothing_packaged_for_run0(image: &Rootfs, ours: &SystemFile) -> Result<(), Error> {
    let ours = systemfile::headed(ours);
    let Some(packaged) = PACKAGED_RUN0_STACKS
        .into_iter()
        .find(|path| image.exists(path) && image.read(path) != Some(ours.as_bytes()))
    else {
        return Ok(());
    };
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "a package ships run0's own PAM stack, {packaged}, which atomos's {RUN0_STACK} \
             would replace or hide: read the package's lines and take them into atomos's \
             stack before its last line, the command line's locale (decision 0413 point 6)"
        ),
    })
}

/// `run0`'s PAM stack: Debian's includes, as `other` gave them to `run0`
/// before -- `auth` for the credentials the service manager establishes,
/// the account's checks, Debian's sessions with `pam_systemd`'s --, and then
/// the command line's locale, the last line that writes the session's
/// environment. No `password` line: the service manager changes no password.
fn run0_stack() -> String {
    format!(
        "# run0's sessions, which the service manager opens for its command: Debian's\n\
         # includes, then the command line's locale, after every other writer of the\n\
         # session's environment.\n\
         @include common-auth\n\
         @include common-account\n\
         @include common-session\n\
         {}\n",
        command_line_session()
    )
}
