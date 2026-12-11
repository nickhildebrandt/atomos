// SPDX-License-Identifier: Apache-2.0

//! `locale` — what language the machine speaks.
//!
//! `/etc/locale.conf` is the one place the locale is written, because it is
//! what systemd reads and therefore what every service inherits.
//!
//! Debian has a second place: `/etc/default/locale`, which PAM reads when
//! somebody logs in. A machine with only one of the two has a locale for its
//! services and none for its people, or the other way round — and a machine
//! with two files has one to change and one to forget. So the second is made a
//! **link to the first** ([§11c]): one place, two names, and the formats
//! happen to be the same one.
//!
//! `/etc/locale.gen` is written as well, and it is a different kind of thing:
//! not where the setting is, but the declaration that this locale is one the
//! image should have compiled. Compiling it is `locale-gen`'s work, and that is
//! a program this module may not run ([Q-031](../../../docs/QUESTIONS.md)) —
//! but the `locales` package runs it from its own maintainer script, for what
//! `/etc/locale.gen` lists, when the package module installs it. So a locale
//! other than `C.UTF-8`, which the C library carries built in, is a package.
//!
//! [§11c]: ../../../CONTRIBUTING.md

use atomos_config::schema::{Config, System, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile, SystemLink};

/// The name the configuration and the build log use.
pub const ID: &str = "locale";

/// What systemd reads, and therefore what every service gets.
const LOCALE_CONF: &str = "/etc/locale.conf";

/// What PAM reads when somebody logs in.
const DEFAULT_LOCALE: &str = "/etc/default/locale";

/// Which locales the image should have compiled.
const LOCALE_GEN: &str = "/etc/locale.gen";

/// The package that compiles them, from its maintainer script.
const PACKAGE: &str = "locales";

/// The module.
#[derive(Debug)]
pub struct Locale;

impl Module for Locale {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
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

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let default = System::default();
        let locale = config
            .system
            .as_ref()
            .unwrap_or(&default)
            .locale_or_default();

        // A locale other than the one the C library carries is a package to
        // install, and so a program run; the one it carries is two files.
        let step = Step::new(
            ID,
            format!("Set system locale: {locale}"),
            crate::limits::WRITES,
        );
        let step = if locale == atomos_config::schema::DEFAULT_LOCALE {
            step.reads_nothing()
                .writes(Place::path(LOCALE_CONF))
                .writes(Place::path(DEFAULT_LOCALE))
        } else {
            apt::installing(step.limited(crate::limits::INSTALLS), [PACKAGE])
        };
        Ok(vec![
            step.with("locale", locale).declared(
                "system.locale",
                config
                    .system
                    .as_ref()
                    .and_then(|system| system.locale.as_ref())
                    .map(at),
            ),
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
                because: "system.locale".to_owned(),
            },
        )?;

        // `C.UTF-8` is built into the C library and has nothing to generate;
        // asking for it in locale.gen is asking for a locale that is not in
        // the list of ones that can be built.
        if locale != atomos_config::schema::DEFAULT_LOCALE {
            systemfile::install(
                rootfs,
                &SystemFile {
                    path: LOCALE_GEN.to_owned(),
                    // The file wants the locale and its charset separately --
                    // `de_DE.UTF-8 UTF-8` -- and the schema has already
                    // refused anything that is not UTF-8, so the second half
                    // is known rather than read off the first.
                    contents: format!("{locale} UTF-8"),
                    because: "system.locale".to_owned(),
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
                because: "system.locale, where PAM looks for it".to_owned(),
            },
        )?;

        // Last, because its maintainer script compiles what /etc/locale.gen
        // lists: a locale that is written down and not compiled is one the
        // machine falls back from, quietly, to C.
        if locale != atomos_config::schema::DEFAULT_LOCALE {
            apt::install(
                build,
                &Request {
                    packages: vec![PACKAGE.to_owned()],
                },
            )?;
        }
        Ok(())
    }
}
