// SPDX-License-Identifier: Apache-2.0

//! What the build facility runs ([decision 0056], CONTRIBUTING §15.11): a
//! closed list of recipes, [`Recipe`], and the one question it asks of an
//! environment, [`Question`] -- each with its commands written here, and
//! nowhere else.
//!
//! The facility's doors into its sandbox are this crate's
//! ([`crate::facility`]), and only this module calls them. So a module runs
//! no command of its own: it names one of these recipes, gives it what is
//! its module's to give -- the names of its files, the headers it builds
//! against, the toolchain's place -- and the recipe runs the commands
//! written here: OpenZFS and the XDP program as a build over a
//! [`facility::Recipe`]'s root, read-only, their sources in
//! [`SOURCE_DIRECTORY`] and their answer what [`DESTINATION_DIRECTORY`] holds
//! (roadmap M24.6); the image programs in an [`Environment`], a type the
//! image is not (a granted file could still swap the two trees; review
//! holds that). Each program a recipe runs,
//! and each option, is written here -- the XDP compile's are the ones the
//! ingress program pins its object with ([decision 0086]) -- and the image
//! programs' cargo is the one of the toolchain the build verified. What a
//! recipe is given is refused unless each place is an absolute path with no
//! `.` or `..` in it and each name a file's name alone, so that neither is
//! read as an option, nor reaches out of the place it is in.
//!
//! Who runs a recipe is held by the compiler, by file: each recipe's door
//! ([`OpenZfs::build`], [`XdpIngress::build`], [`ImagePrograms::run`]) and
//! [`Question::asked`] is refused by its path, as the owner table
//! `ci/owners.tsv` writes into Clippy's `disallowed-methods` (§7a rule 17),
//! in every file but its own module's -- OpenZFS's, the ingress module's,
//! the engine's build of the image programs -- and its tests'. A recipe
//! more is a change to this list, to §15.11, which grants it, and a row of
//! the owner table.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md
//! [decision 0086]: ../../../docs/decisions/0086-xdp-and-the-dhcp-limit.md

use std::collections::BTreeMap;

use crate::facility::{self, DESTINATION_DIRECTORY, Environment, Facility, SOURCE_DIRECTORY};
use crate::packages::PATH;
use crate::rootfs::Rootfs;
use crate::sandbox::Refusal;

/// The locale every recipe's programs speak, whatever the builder's.
const LOCALE: &str = "C.UTF-8";

/// A recipe the build facility runs, one of a closed list (§15.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recipe<'a> {
    /// OpenZFS, built from its release for one kernel ([decision 0054]).
    ///
    /// [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
    OpenZfs(OpenZfs<'a>),
    /// The XDP ingress program, one compile of atomos's own sources
    /// ([decision 0086]).
    ///
    /// [decision 0086]: ../../../docs/decisions/0086-xdp-and-the-dhcp-limit.md
    XdpIngress(XdpIngress<'a>),
    /// atomos's own image programs, built by cargo from the workspace
    /// ([decision 0045]).
    ///
    /// [decision 0045]: ../../../docs/decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md
    ImagePrograms(ImagePrograms<'a>),
}

impl Recipe<'_> {
    /// Its commands, in order, each a program by its path and its
    /// arguments: what its `run` runs, and nothing else.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a place that is no absolute path of its own, a name
    /// that is more than a file's, and a compiler that is no clang
    /// ([`XdpIngress`]).
    pub fn commands(&self) -> Result<Vec<Vec<String>>, Refusal> {
        match self {
            Self::OpenZfs(recipe) => recipe.commands(),
            Self::XdpIngress(recipe) => recipe.commands(),
            Self::ImagePrograms(recipe) => recipe.commands(),
        }
    }

    /// The variables its programs run with, and no others.
    #[must_use]
    pub fn variables(&self) -> BTreeMap<String, String> {
        match self {
            Self::OpenZfs(recipe) => recipe.variables(),
            Self::XdpIngress(_) => owned(&[("PATH", PATH), ("LC_ALL", LOCALE), ("LANG", LOCALE)]),
            Self::ImagePrograms(recipe) => recipe.variables(),
        }
    }

    /// Run it in `environment`, in `facility`'s sandbox, under the build
    /// facility's grant: the environment is what its commands left. The
    /// image programs' `run` calls it, so that the owner table grants the
    /// recipe to its files by a row of its own (§7a rule 17).
    ///
    /// # Errors
    ///
    /// As [`Recipe::commands`], before anything runs; and what the sandbox
    /// refused, or the first command that failed.
    fn run(&self, facility: &dyn Facility, environment: &mut Environment) -> Result<(), Refusal> {
        let commands = self.commands()?;
        facility.run(environment, &commands, &self.variables())
    }

    /// Build it over `over`, in `facility`'s sandbox, under the build
    /// facility's grant ([`Facility`]'s build door): the answer is what
    /// [`DESTINATION_DIRECTORY`] holds afterwards. OpenZFS's and the XDP
    /// program's `build` call it, so that the owner table grants each
    /// recipe to its module's files by a row of its own (§7a rule 17).
    ///
    /// # Errors
    ///
    /// As [`Recipe::commands`], before anything runs; and what the sandbox
    /// refused, the first command that failed, or a declaration that
    /// cannot hold.
    fn build(
        &self,
        facility: &dyn Facility,
        over: &facility::Recipe<'_>,
    ) -> Result<Rootfs, Refusal> {
        let commands = self.commands()?;
        facility.build(over, &commands, &self.variables())
    }
}

impl OpenZfs<'_> {
    /// Build it over `over` -- the environment its module laid, the
    /// release among its sources -- in `facility`'s sandbox, under the
    /// build facility's grant: the OpenZFS module's alone, as the owner
    /// table grants it (§7a rule 17).
    ///
    /// # Errors
    ///
    /// As [`Recipe::commands`], before anything runs; and what the sandbox
    /// refused, or the first command that failed.
    pub fn build(
        &self,
        facility: &dyn Facility,
        over: &facility::Recipe<'_>,
    ) -> Result<Rootfs, Refusal> {
        Recipe::OpenZfs(*self).build(facility, over)
    }
}

impl XdpIngress<'_> {
    /// Build it over `over` -- the environment its module laid, the
    /// program's sources among its sources -- in `facility`'s sandbox,
    /// under the build facility's grant: the ingress module's alone, as the
    /// owner table grants it (§7a rule 17).
    ///
    /// # Errors
    ///
    /// As [`Recipe::commands`], before anything runs; and what the sandbox
    /// refused, or the first command that failed.
    pub fn build(
        &self,
        facility: &dyn Facility,
        over: &facility::Recipe<'_>,
    ) -> Result<Rootfs, Refusal> {
        Recipe::XdpIngress(*self).build(facility, over)
    }
}

impl ImagePrograms<'_> {
    /// Run it in `environment`, in `facility`'s sandbox, under the build
    /// facility's grant: the engine's build of the image programs alone, as
    /// the owner table grants it (§7a rule 17).
    ///
    /// # Errors
    ///
    /// As [`Recipe::commands`], before anything runs; and what the sandbox
    /// refused, or the first command that failed.
    pub fn run(
        &self,
        facility: &dyn Facility,
        environment: &mut Environment,
    ) -> Result<(), Refusal> {
        Recipe::ImagePrograms(*self).run(facility, environment)
    }
}

/// OpenZFS from its release, as [`Recipe::OpenZfs`] builds it, one of the
/// two halves its build system parts it in (`--with-config`): unpacked in
/// [`SOURCE_DIRECTORY`], configured for its half -- the userland, or the
/// kernel modules for one kernel's two header trees ([`OpenZfs::headers`]),
/// every other switch the same for both, so that the two are one build
/// parted --, compiled, installed stripped into [`DESTINATION_DIRECTORY`], and
/// for the modules' half its kernel modules stripped of what they carry for
/// a debugger and put beside them in [`OpenZfs::aside`] there. The source
/// directory is the sandbox's own and gone once the build is done, so only
/// the results come back out of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenZfs<'a> {
    /// The release's file in [`SOURCE_DIRECTORY`], a gzip'd tar: one of the
    /// recipe's sources.
    pub tarball: &'a str,
    /// The directory the release unpacks to in [`SOURCE_DIRECTORY`].
    pub unpacked: &'a str,
    /// The directory below [`DESTINATION_DIRECTORY`] the kernel modules are put
    /// in, in the modules' half.
    pub aside: &'a str,
    /// The kernel modules the modules' half builds, by their names: `spl`,
    /// `zfs`.
    pub kernel_modules: &'a [&'a str],
    /// The half it builds: `None` the userland (`--with-config=user`), the
    /// same for every kernel; the kernel modules (`--with-config=kernel`)
    /// for the kernel whose common header tree and architecture's build
    /// objects, as the environment holds them, these are.
    pub headers: Option<(&'a str, &'a str)>,
    /// The directory below `/run` the event daemon keeps its state in.
    pub runtime: &'a str,
    /// The release's moment, in seconds since 1970: what its programs
    /// stamp what they make with, rather than the archive's state.
    pub released: u64,
}

impl OpenZfs<'_> {
    /// Its commands: unpack, configure its half, compile, install it
    /// stripped, and for the modules' half strip the kernel modules and put
    /// them aside.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a place or a name it is given that is none.
    fn commands(&self) -> Result<Vec<Vec<String>>, Refusal> {
        if let Some((common, object)) = self.headers {
            for path in [common, object] {
                place(path)?;
            }
        }
        for file in [self.tarball, self.unpacked, self.aside, self.runtime] {
            name(file)?;
        }
        for module in self.kernel_modules {
            name(module)?;
        }
        let source = format!("{SOURCE_DIRECTORY}/{}", self.unpacked);
        let tarball = format!("{SOURCE_DIRECTORY}/{}", self.tarball);
        let jobs = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let mut configure = owned_words(&["env", "-C", &source, "./configure"]);
        configure.extend(owned_words(&[
            "--prefix=/usr",
            "--sysconfdir=/etc",
            "--localstatedir=/var",
            &format!("--runstatedir=/run/{}", self.runtime),
            "--bindir=/usr/bin",
            "--sbindir=/usr/sbin",
            "--libdir=/usr/lib/x86_64-linux-gnu",
            "--with-udevdir=/usr/lib/udev",
            "--with-mounthelperdir=/usr/sbin",
            "--with-systemdunitdir=/usr/lib/systemd/system",
            "--with-systemdpresetdir=/usr/lib/systemd/system-preset",
            "--with-systemdgeneratordir=/usr/lib/systemd/system-generators",
            "--with-systemdmodulesloaddir=/usr/lib/modules-load.d",
            "--enable-systemd",
            "--disable-sysvinit",
            "--disable-pyzfs",
        ]));
        match self.headers {
            None => configure.push("--with-config=user".to_owned()),
            Some((common, object)) => configure.extend([
                "--with-config=kernel".to_owned(),
                format!("--with-linux={common}"),
                format!("--with-linux-obj={object}"),
            ]),
        }
        let mut run = vec![
            owned_words(&[
                "tar",
                "--no-same-owner",
                "-xzf",
                &tarball,
                "-C",
                SOURCE_DIRECTORY,
            ]),
            configure,
            owned_words(&["make", "-s", "-C", &source, &format!("-j{jobs}")]),
            owned_words(&[
                "make",
                "-s",
                "-C",
                &source,
                "install-strip",
                &format!("DESTDIR={DESTINATION_DIRECTORY}"),
            ]),
        ];
        if self.headers.is_some() {
            let modules: Vec<String> = self
                .kernel_modules
                .iter()
                .map(|name| format!("{source}/module/{name}.ko"))
                .collect();
            let mut strip = owned_words(&["strip", "--strip-debug"]);
            strip.extend(modules.iter().cloned());
            let mut put = owned_words(&[
                "install",
                "-D",
                "-m",
                "0644",
                "-t",
                &format!("{DESTINATION_DIRECTORY}/{}", self.aside),
            ]);
            put.extend(modules);
            run.extend([strip, put]);
        }
        Ok(run)
    }

    /// Its variables: fixed, whatever the builder's own, the kernel's
    /// build told who and where without asking the machine, and dated by
    /// the release rather than by the archive.
    fn variables(&self) -> BTreeMap<String, String> {
        let mut variables = owned(&[
            ("PATH", PATH),
            ("LC_ALL", LOCALE),
            ("LANG", LOCALE),
            ("KBUILD_BUILD_USER", "atomos"),
            ("KBUILD_BUILD_HOST", "atomos"),
        ]);
        variables.insert(
            crate::sandbox::SOURCE_DATE_EPOCH.to_owned(),
            self.released.to_string(),
        );
        variables
    }
}

/// The XDP ingress program, as [`Recipe::XdpIngress`] compiles it: one
/// compile, by clang, in [`SOURCE_DIRECTORY`], where its sources are, so that
/// the object names its source by its name alone, whatever the directory
/// is, into [`DESTINATION_DIRECTORY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpIngress<'a> {
    /// The compiler, by the name Debian's package gives it: `clang-<n>`,
    /// and no other program.
    pub compiler: &'a str,
    /// The source compiled, in [`SOURCE_DIRECTORY`].
    pub source: &'a str,
    /// The object it writes, in [`DESTINATION_DIRECTORY`].
    pub object: &'a str,
}

impl XdpIngress<'_> {
    /// What clang is told, before the source: never given -- the very
    /// options `atomos-ingress` pins its object with, from their one place.
    pub const OPTIONS: &'static [&'static str] =
        atomos_ingress_definition::layout::COMPILER_ARGUMENTS;

    /// Its one command.
    ///
    /// # Errors
    ///
    /// [`Refusal`], for a compiler that is no clang of Debian's, and a
    /// name it is given that is none.
    fn commands(&self) -> Result<Vec<Vec<String>>, Refusal> {
        name(self.source)?;
        name(self.object)?;
        let clang = self
            .compiler
            .strip_prefix("clang-")
            .is_some_and(|major| !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit()));
        if !clang {
            return Err(Refusal(format!(
                "the XDP program is compiled by clang, as Debian names one, clang-<version>, and \
                 {:?} is none",
                self.compiler
            )));
        }
        let object = format!("{DESTINATION_DIRECTORY}/{}", self.object);
        Ok(vec![
            ["env", "-C", SOURCE_DIRECTORY, self.compiler]
                .iter()
                .chain(Self::OPTIONS)
                .chain(&[self.source, "-o", object.as_str()])
                .map(|word| (*word).to_owned())
                .collect(),
        ])
    }
}

/// atomos's own image programs, as [`Recipe::ImagePrograms`] builds them:
/// cargo of the toolchain at [`ImagePrograms::toolchain`] once for every
/// package, locked and offline, each program copied out into
/// [`ImagePrograms::out`], and everything the compile was given and made
/// but them taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImagePrograms<'a> {
    /// The toolchain's directory, as rustup lays one: its `bin/cargo` is
    /// what runs.
    pub toolchain: &'a str,
    /// The workspace's place: its `Cargo.toml`, and its `target/`.
    pub checkout: &'a str,
    /// cargo's home: its configuration, and the crates.
    pub cargo_home: &'a str,
    /// rustup's home, below which the toolchain is.
    pub rustup_home: &'a str,
    /// Where the programs are put, and nothing else.
    pub out: &'a str,
    /// The programs, by their packages' names: each its crate's one.
    pub packages: &'a [&'a str],
    /// The revision the workspace is, `(commit, date)`, as the tooling
    /// states it; none where none was stated.
    pub revision: Option<(&'a str, &'a str)>,
    /// The moment of the archive's state the environment was laid at, in
    /// seconds since 1970, where that state has one: what every program
    /// the sandbox runs is dated by (Q-277).
    pub epoch: Option<u64>,
}

impl ImagePrograms<'_> {
    /// Where cargo compiles to: the workspace's `target/`, as on a build
    /// machine.
    fn target(&self) -> String {
        format!("{}/target", self.checkout)
    }

    /// Its commands: cargo once for every program, each copied out, and
    /// the trees taken away.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a place or a name it is given that is none.
    fn commands(&self) -> Result<Vec<Vec<String>>, Refusal> {
        for path in [
            self.toolchain,
            self.checkout,
            self.cargo_home,
            self.rustup_home,
            self.out,
        ] {
            place(path)?;
        }
        for package in self.packages {
            name(package)?;
        }
        let mut cargo = owned_words(&[
            &format!("{}/bin/cargo", self.toolchain),
            "build",
            "--release",
            "--locked",
            "--offline",
            "--manifest-path",
            &format!("{}/Cargo.toml", self.checkout),
        ]);
        for package in self.packages {
            cargo.extend(owned_words(&["--package", package]));
        }
        let mut install = owned_words(&["/usr/bin/install", "-D", "-m", "0755", "-t", self.out]);
        install.extend(
            self.packages
                .iter()
                .map(|package| format!("{}/release/{package}", self.target())),
        );
        Ok(vec![
            cargo,
            install,
            owned_words(&[
                "/usr/bin/rm",
                "-rf",
                self.checkout,
                self.cargo_home,
                self.rustup_home,
            ]),
        ])
    }

    /// Its variables, fixed whatever the builder's own: the toolchain
    /// first on the path, cargo's home and target, one locale, nothing that
    /// colours or animates, and the revision as it was stated, where it
    /// was, for `atomos-version`'s build script to hold to its form and
    /// every program to say (decision 0068). `SOURCE_DATE_EPOCH` is the
    /// archive's state's (Q-277), [`ImagePrograms::epoch`], where it has
    /// one, as a grant the build passes on dates every program it runs.
    fn variables(&self) -> BTreeMap<String, String> {
        let mut variables = owned(&[
            ("HOME", "/root"),
            ("CARGO_HOME", self.cargo_home),
            ("CARGO_TERM_COLOR", "never"),
            ("CARGO_TERM_PROGRESS_WHEN", "never"),
            ("LC_ALL", LOCALE),
            ("LANG", LOCALE),
        ]);
        variables.insert(
            "PATH".to_owned(),
            format!("{}/bin:/usr/bin", self.toolchain),
        );
        variables.insert("CARGO_TARGET_DIR".to_owned(), self.target());
        if let Some((commit, date)) = self.revision {
            variables.insert("ATOMOS_COMMIT".to_owned(), commit.to_owned());
            variables.insert("ATOMOS_COMMIT_DATE".to_owned(), date.to_owned());
        }
        if let Some(epoch) = self.epoch {
            variables.insert(
                crate::sandbox::SOURCE_DATE_EPOCH.to_owned(),
                epoch.to_string(),
            );
        }
        variables
    }
}

/// The one question the build facility asks of an environment: which ids
/// its namespace maps, as the kernel says it (`user_namespaces(7)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    /// `/proc/self/uid_map`.
    UserIds,
    /// `/proc/self/gid_map`.
    GroupIds,
}

impl Question {
    /// The map asked for, as the kernel names its file.
    #[must_use]
    pub fn map(self) -> &'static str {
        match self {
            Self::UserIds => "uid_map",
            Self::GroupIds => "gid_map",
        }
    }

    /// Its one command: the environment's `cat`, of the map.
    fn command(self) -> Vec<String> {
        owned_words(&["/usr/bin/cat", &format!("/proc/self/{}", self.map())])
    }

    /// Ask it in `environment`, in `facility`'s sandbox, under the build
    /// facility's grant: what the map says. The owner table grants who
    /// calls it (§7a rule 17).
    ///
    /// # Errors
    ///
    /// What the sandbox refused, or the program's failure.
    pub fn asked(
        self,
        facility: &dyn Facility,
        environment: &mut Environment,
    ) -> Result<Vec<u8>, Refusal> {
        facility.ask(
            environment,
            &self.command(),
            &owned(&[("PATH", PATH), ("LC_ALL", LOCALE)]),
        )
    }
}

/// Whether `path` is a place a recipe is given: absolute, and each of its
/// words a name -- no `.` or `..`, nothing empty -- so that it reaches out
/// of nowhere and is never read as an option.
fn place(path: &str) -> Result<(), Refusal> {
    let named = |word: &str| !word.is_empty() && word != "." && word != "..";
    let absolute = path
        .strip_prefix('/')
        .is_some_and(|rest| rest.split('/').all(named));
    if absolute && !path.contains('\0') {
        Ok(())
    } else {
        Err(Refusal(format!(
            "a recipe is given a place by its absolute path, with no `.` or `..` in it, and \
             {path:?} is none"
        )))
    }
}

/// Whether `file` is a name a recipe is given: one file's name alone,
/// which is no option and leaves the place it is in for none.
fn name(file: &str) -> Result<(), Refusal> {
    let alone = !file.is_empty()
        && !file.contains(['/', '\0'])
        && !file.starts_with('-')
        && !file.starts_with('.');
    if alone {
        Ok(())
    } else {
        Err(Refusal(format!(
            "a recipe is given a file by its name alone, and {file:?} is none"
        )))
    }
}

/// `words`, owned.
fn owned_words(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// `pairs`, as variables.
fn owned(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the recipes' own tests run them and ask the question, of a facility that records what it is asked (§7a rule 17)"
)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use proptest::prelude::*;

    use super::{ImagePrograms, OpenZfs, Question, Recipe, XdpIngress};
    use crate::facility::{self, Environment, Facility, Lay, Made, Package, Pinned};
    use crate::rootfs::Rootfs;
    use crate::sandbox::{Grant, Holder, Refusal, SOURCE_DATE_EPOCH, Sandbox};

    /// OpenZFS's recipe over `unpacked` and `kernel_modules`, the rest as
    /// a module gives it.
    fn open_zfs<'a>(unpacked: &'a str, kernel_modules: &'a [&'a str]) -> OpenZfs<'a> {
        OpenZfs {
            tarball: "zfs-2.4.5.tar.gz",
            unpacked,
            aside: "modules",
            kernel_modules,
            headers: Some((
                "/usr/src/linux-headers-7-common",
                "/usr/src/linux-headers-7-amd64",
            )),
            runtime: "zfs-zed",
            released: 1_796_256_000,
        }
    }

    /// The XDP program's recipe, compiled by `compiler`.
    fn xdp_ingress(compiler: &str) -> XdpIngress<'_> {
        XdpIngress {
            compiler,
            source: "ingress.c",
            object: "ingress.o",
        }
    }

    /// The image programs' recipe over `toolchain`, saying `revision`.
    fn image_programs<'a>(
        toolchain: &'a str,
        packages: &'a [&'a str],
        revision: Option<(&'a str, &'a str)>,
    ) -> ImagePrograms<'a> {
        ImagePrograms {
            toolchain,
            checkout: "/atomos",
            cargo_home: "/cargo",
            rustup_home: "/rustup",
            out: "/usr/src/atomos-programs",
            packages,
            revision,
            epoch: None,
        }
    }

    /// What a build runs over: an empty root, no source, nothing declared.
    fn over(root: &Rootfs) -> facility::Recipe<'_> {
        facility::Recipe {
            root,
            sources: &[],
            declared: &EMPTY,
        }
    }

    /// No declaration.
    static EMPTY: BTreeMap<String, facility::Declared> = BTreeMap::new();

    /// `recipe` through its door into `facility`: OpenZFS and the XDP
    /// program built over an empty root, the image programs run in an empty
    /// environment.
    fn through(recipe: Recipe<'_>, facility: &dyn Facility) -> Result<(), Refusal> {
        let root = Rootfs::new();
        match recipe {
            Recipe::OpenZfs(zfs) => zfs.build(facility, &over(&root)).map(drop),
            Recipe::XdpIngress(xdp) => xdp.build(facility, &over(&root)).map(drop),
            Recipe::ImagePrograms(programs) => programs.run(facility, &mut Environment::new()),
        }
    }

    /// The program each command runs, in order.
    fn programs(recipe: Recipe<'_>) -> Vec<String> {
        recipe
            .commands()
            .expect("its commands")
            .into_iter()
            .map(|command| command[0].clone())
            .collect()
    }

    /// What the environment ran: under whose grant, the commands, the
    /// variables.
    type Granted = (Holder, Vec<Vec<String>>, BTreeMap<String, String>);

    /// A facility whose environment records what it ran and was asked,
    /// under whose grant, with which variables, and answers a map of ids
    /// -- or, `refusing`, refuses everything and records nothing.
    #[derive(Default)]
    struct Facilitating {
        refusing: bool,
        ran: Mutex<Vec<Granted>>,
    }

    impl Sandbox for Facilitating {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            if self.refusing {
                return Err(Refusal(format!("refused under {grant}")));
            }
            self.ran.lock().expect("nothing else holds it").push((
                grant.holder(),
                grant.commands().to_vec(),
                grant.variables().clone(),
            ));
            Ok(())
        }

        fn ask(&self, image: &mut Rootfs, grant: &Grant) -> Result<Vec<u8>, Refusal> {
            self.run(image, grant)?;
            Ok(b"0 100000 65536\n".to_vec())
        }

        fn build(&self, _: &facility::Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
            self.run(&mut Rootfs::new(), grant)?;
            Ok(Rootfs::new())
        }
    }

    impl Facility for Facilitating {
        fn packages(&self, _: &[String]) -> Result<Vec<Package>, Refusal> {
            Ok(Vec::new())
        }

        fn kept_environment(
            &self,
            _: (&[String], &[(crate::module::ModuleId, [u8; 32])]),
            _: &Lay<'_>,
        ) -> Result<(Rootfs, Made), crate::module::Error> {
            Ok((Rootfs::new(), Made::Built))
        }

        fn source(&self, _: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
            Ok(Vec::new())
        }

        fn recipe(
            &self,
            _: (&str, &[u8; 32]),
            build: &mut dyn FnMut() -> Result<Rootfs, crate::module::Error>,
        ) -> Result<(Rootfs, Made), crate::module::Error> {
            build().map(|result| (result, Made::Built))
        }

        fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
            Ok(module.to_vec())
        }

        fn environment(&self) -> &dyn Sandbox {
            self
        }
    }

    /// Verifies: OpenZFS's recipe unpacks the release in the build
    /// directory, configures it for the kernel's two header trees,
    /// compiles, installs the programs stripped into the output directory,
    /// and strips the kernel modules and puts them aside there -- dated by
    /// the release. Technique: specification-based. Oracle: OpenZFS
    /// 2.4.5's `configure --help` and its install targets (§15.11; roadmap
    /// M24.6: what the output directory holds is the answer).
    #[test]
    fn open_zfs_is_unpacked_configured_compiled_installed_and_stripped_into_the_output() {
        let recipe = Recipe::OpenZfs(open_zfs("zfs-2.4.5", &["spl", "zfs"]));
        let run = recipe.commands().expect("its commands");
        assert_eq!(
            programs(recipe),
            ["tar", "env", "make", "make", "strip", "install"]
        );
        assert_eq!(
            run[0],
            [
                "tar",
                "--no-same-owner",
                "-xzf",
                "/source/zfs-2.4.5.tar.gz",
                "-C",
                "/source"
            ]
        );
        assert_eq!(
            run[1][..4],
            ["env", "-C", "/source/zfs-2.4.5", "./configure"]
        );
        for switch in [
            "--with-config=kernel",
            "--with-linux=/usr/src/linux-headers-7-common",
            "--with-linux-obj=/usr/src/linux-headers-7-amd64",
            "--runstatedir=/run/zfs-zed",
            "--disable-pyzfs",
        ] {
            assert!(run[1].contains(&switch.to_owned()), "{switch}");
        }
        let jobs = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        assert_eq!(run[2][4], format!("-j{jobs}"));
        assert_eq!(run[3][4..], ["install-strip", "DESTDIR=/destination"]);
        let modules = [
            "/source/zfs-2.4.5/module/spl.ko",
            "/source/zfs-2.4.5/module/zfs.ko",
        ];
        assert_eq!(run[4][2..], modules);
        assert_eq!(run[5][5], "/destination/modules");
        assert_eq!(run[5][6..], modules);
        let variables = recipe.variables();
        assert_eq!(variables[SOURCE_DATE_EPOCH], "1796256000");
        assert_eq!(variables["KBUILD_BUILD_HOST"], "atomos");
        assert_eq!(variables["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin");
    }

    /// Verifies: OpenZFS's userland half is the same build but for its
    /// half: configured `--with-config=user`, against no kernel, and no
    /// module stripped or put aside. Technique: specification-based, the
    /// two halves side by side. Oracle: OpenZFS 2.4.5's `configure --help`,
    /// whose `--with-config` parts the build into `user` and `kernel`.
    #[test]
    fn open_zfs_s_userland_half_is_the_same_build_against_no_kernel() {
        let modules = ["spl", "zfs"];
        let kernel = Recipe::OpenZfs(open_zfs("zfs-2.4.5", &modules));
        let user = Recipe::OpenZfs(OpenZfs {
            headers: None,
            ..open_zfs("zfs-2.4.5", &modules)
        });
        assert_eq!(programs(user), ["tar", "env", "make", "make"]);
        let (user, kernel) = (
            user.commands().expect("its commands"),
            kernel.commands().expect("its commands"),
        );
        let switches = |run: &[Vec<String>]| -> Vec<String> {
            run[1]
                .iter()
                .filter(|word| {
                    !word.starts_with("--with-config=") && !word.starts_with("--with-linux")
                })
                .cloned()
                .collect()
        };
        assert_eq!(switches(&user), switches(&kernel));
        assert!(user[1].contains(&"--with-config=user".to_owned()));
        assert!(!user[1].iter().any(|word| word.starts_with("--with-linux")));
        assert_eq!(
            [&user[0], &user[2], &user[3]],
            [&kernel[0], &kernel[2], &kernel[3]]
        );
    }

    /// Verifies: the XDP program is one compile, by Debian's clang, in its
    /// sources' directory; a compiler that is no clang of Debian's is
    /// refused, and nothing runs. Technique: equivalence classes and error
    /// guessing -- a shell, a version with no number. Oracle: Debian's
    /// `clang-<n>` package's program.
    #[test]
    fn the_xdp_program_is_one_compile_by_clang_and_no_other_compiler_runs() {
        let recipe = Recipe::XdpIngress(xdp_ingress("clang-19"));
        assert_eq!(
            recipe.commands().expect("its compile"),
            [[
                "env",
                "-C",
                "/source",
                "clang-19",
                "-target",
                "bpf",
                "-mcpu=v3",
                "-O2",
                "-nostdinc",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-mllvm",
                "-no-stack-slot-sharing",
                "-c",
                "ingress.c",
                "-o",
                "/destination/ingress.o"
            ]]
        );
        assert_eq!(
            recipe.variables(),
            BTreeMap::from(
                [
                    ("LANG", "C.UTF-8"),
                    ("LC_ALL", "C.UTF-8"),
                    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                ]
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
            )
        );
        for compiler in ["/bin/sh", "clang", "clang-", "clang-1x", "gcc-14"] {
            let recording = Facilitating::default();
            let refused = through(Recipe::XdpIngress(xdp_ingress(compiler)), &recording)
                .expect_err("refused");
            assert!(
                refused.0.contains(&format!("{compiler:?} is none")),
                "{}",
                refused.0
            );
            assert_eq!(
                recording.ran.into_inner().expect("nothing else holds it"),
                Vec::<Granted>::new()
            );
        }
    }

    /// Verifies: the image programs are one cargo of the toolchain given,
    /// locked and offline, for every package, each copied out, the trees
    /// taken away, and the revision said where it was stated. Technique:
    /// specification-based, with and without a revision. Oracle: decision
    /// 0045 and decision 0068.
    #[test]
    fn the_image_programs_are_one_locked_offline_cargo_each_copied_out_and_the_trees_taken() {
        let packages = ["atomos-init", "atomos-testd"];
        let toolchain = "/rustup/toolchains/1.101.0-x86_64-unknown-linux-gnu";
        let recipe = Recipe::ImagePrograms(image_programs(toolchain, &packages, None));
        let run = recipe.commands().expect("its commands");
        assert_eq!(
            run[0],
            [
                &format!("{toolchain}/bin/cargo"),
                "build",
                "--release",
                "--locked",
                "--offline",
                "--manifest-path",
                "/atomos/Cargo.toml",
                "--package",
                "atomos-init",
                "--package",
                "atomos-testd"
            ]
        );
        assert_eq!(
            run[1],
            [
                "/usr/bin/install",
                "-D",
                "-m",
                "0755",
                "-t",
                "/usr/src/atomos-programs",
                "/atomos/target/release/atomos-init",
                "/atomos/target/release/atomos-testd"
            ]
        );
        assert_eq!(
            run[2],
            ["/usr/bin/rm", "-rf", "/atomos", "/cargo", "/rustup"]
        );
        let variables = recipe.variables();
        assert_eq!(variables["PATH"], format!("{toolchain}/bin:/usr/bin"));
        assert_eq!(variables["CARGO_TARGET_DIR"], "/atomos/target");
        assert_eq!(variables.len(), 8);
        let stated = Recipe::ImagePrograms(image_programs(
            toolchain,
            &packages,
            Some(("7d6ca9a5fb", "2026-12-24")),
        ))
        .variables();
        assert_eq!(stated["ATOMOS_COMMIT"], "7d6ca9a5fb");
        assert_eq!(stated["ATOMOS_COMMIT_DATE"], "2026-12-24");
        assert_eq!(stated.len(), 10);
        // The archive's state's moment, where the environment has one, as
        // every program in the sandbox is given it (Q-277).
        let dated = Recipe::ImagePrograms(ImagePrograms {
            epoch: Some(1_790_812_800),
            ..image_programs(toolchain, &packages, None)
        })
        .variables();
        assert_eq!(dated[SOURCE_DATE_EPOCH], "1790812800");
        assert_eq!(dated.len(), variables.len() + 1);
    }

    /// Verifies: a recipe is built over its root, or runs in its
    /// environment, through the facility's sandbox, under the build
    /// facility's grant, its commands and its variables; the question is
    /// the environment's `cat` of the map, answered as it was said.
    /// Technique: specification-based. Oracle: §15.11, roadmap M24.6, and
    /// `user_namespaces(7)` for the maps' files.
    #[test]
    fn a_recipe_and_the_question_run_through_the_facility_s_doors_under_its_grant() {
        let recording = Facilitating::default();
        let mut environment = Environment::new();
        let root = Rootfs::new();
        let packages = ["atomos-init"];
        let (zfs, xdp, programs) = (
            open_zfs("zfs-2.4.5", &["spl", "zfs"]),
            xdp_ingress("clang-19"),
            image_programs("/rustup/toolchains/1", &packages, None),
        );
        zfs.build(&recording, &over(&root)).expect("built");
        xdp.build(&recording, &over(&root)).expect("built");
        programs.run(&recording, &mut environment).expect("ran");
        for (question, map) in [
            (Question::UserIds, "uid_map"),
            (Question::GroupIds, "gid_map"),
        ] {
            assert_eq!(question.map(), map);
            assert_eq!(
                question
                    .asked(&recording, &mut environment)
                    .expect("answered"),
                b"0 100000 65536\n"
            );
        }
        let ran = recording.ran.into_inner().expect("nothing else holds it");
        let path = || {
            BTreeMap::from(
                [
                    ("LC_ALL", "C.UTF-8"),
                    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
                ]
                .map(|(name, value)| (name.to_owned(), value.to_owned())),
            )
        };
        let recipe = |recipe: Recipe<'_>| {
            (
                Holder::BuildFacility,
                recipe.commands().expect("its commands"),
                recipe.variables(),
            )
        };
        assert_eq!(
            ran,
            [
                recipe(Recipe::OpenZfs(zfs)),
                recipe(Recipe::XdpIngress(xdp)),
                recipe(Recipe::ImagePrograms(programs)),
                (
                    Holder::BuildFacility,
                    vec![vec![
                        "/usr/bin/cat".to_owned(),
                        "/proc/self/uid_map".to_owned()
                    ]],
                    path()
                ),
                (
                    Holder::BuildFacility,
                    vec![vec![
                        "/usr/bin/cat".to_owned(),
                        "/proc/self/gid_map".to_owned()
                    ]],
                    path()
                ),
            ]
        );
    }

    /// Verifies: what the facility's sandbox refuses -- a recipe's run,
    /// the question asked -- is passed on as it said it, each recipe and
    /// each question alike. Technique: fault injection. Oracle:
    /// CONTRIBUTING §7a rule 11, every failure's error.
    #[test]
    fn what_the_facility_refuses_is_passed_on_for_every_recipe_and_question() {
        let refusing = Facilitating {
            refusing: true,
            ..Facilitating::default()
        };
        let mut environment = Environment::new();
        let packages = ["atomos-init"];
        let refusals = [
            through(Recipe::OpenZfs(open_zfs("zfs-2.4.5", &["zfs"])), &refusing),
            through(Recipe::XdpIngress(xdp_ingress("clang-19")), &refusing),
            through(
                Recipe::ImagePrograms(image_programs("/rustup/toolchains/1", &packages, None)),
                &refusing,
            ),
            Question::UserIds
                .asked(&refusing, &mut environment)
                .map(drop),
            Question::GroupIds
                .asked(&refusing, &mut environment)
                .map(drop),
        ];
        for refused in refusals {
            let Err(Refusal(why)) = refused else {
                panic!("a refused facility ran");
            };
            assert!(why.starts_with("refused under "), "{why}");
        }
        assert_eq!(
            refusing.ran.into_inner().expect("nothing else holds it"),
            Vec::<Granted>::new()
        );
    }

    /// Verifies: a place that is no absolute path of its own and a name
    /// that is more than a file's are refused, in every recipe, and
    /// nothing runs. Technique: error guessing -- an option, a way out, a
    /// relative path, nothing. Oracle: the commands' own lines, on which
    /// `-` begins an option.
    #[test]
    fn a_place_or_a_name_that_is_none_is_refused_and_nothing_runs() {
        for refused in [
            "-rf", "relative", "/a/../b", "/a/./b", "/a//b", "/", "", "/a\0b",
        ] {
            let modules = ["zfs"];
            let packages = ["atomos-init"];
            for recipe in [
                Recipe::OpenZfs(OpenZfs {
                    headers: Some((refused, "/usr/src/linux-headers-7-amd64")),
                    ..open_zfs("zfs-2.4.5", &modules)
                }),
                Recipe::ImagePrograms(image_programs(refused, &packages, None)),
            ] {
                let recording = Facilitating::default();
                let Err(Refusal(why)) = through(recipe, &recording) else {
                    panic!("{refused:?} was taken for a place");
                };
                assert!(why.contains(&format!("{refused:?} is none")), "{why}");
                assert_eq!(
                    recording.ran.into_inner().expect("nothing else holds it"),
                    Vec::<Granted>::new()
                );
            }
        }
        for refused in ["--pre-invoke=x", "../x", ".hidden", "a/b", "", "a\0b"] {
            let modules = [refused];
            let packages = [refused];
            for recipe in [
                Recipe::OpenZfs(open_zfs("zfs-2.4.5", &modules)),
                Recipe::OpenZfs(open_zfs(refused, &["zfs"])),
                Recipe::XdpIngress(XdpIngress {
                    object: refused,
                    ..xdp_ingress("clang-19")
                }),
                Recipe::ImagePrograms(image_programs("/t", &packages, None)),
            ] {
                let Err(Refusal(why)) = recipe.commands() else {
                    panic!("{refused:?} was taken for a name");
                };
                assert!(why.contains("by its name alone"), "{why}");
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: what a recipe is given never takes a program's place
        /// nor an option's: whatever the module's places and names, a
        /// recipe is refused, or each command runs the program the recipe
        /// writes and each place given is absolute and each name no
        /// option. Technique: property-based, any strings for the fields a
        /// module gives, and ones shaped as places. Oracle: §15.11, "the
        /// commands are the recipe's, fixed in the code".
        #[test]
        fn what_a_recipe_is_given_never_takes_a_program_s_place(
            work in prop_oneof![".*", "(/[a-z.-]{1,4}){1,3}"],
            unpacked in prop_oneof![".*", "[a-z.-]{1,6}"],
            module in prop_oneof![".*", "[a-z.-]{1,6}"],
            toolchain in prop_oneof![".*", "(/[a-z.-]{1,4}){1,3}"],
        ) {
            // The oracle is std's reading of a path: absolute, and no step up.
            let inside = |path: &str| {
                let path = std::path::Path::new(path);
                path.is_absolute()
                    && path
                        .components()
                        .all(|part| part != std::path::Component::ParentDir)
            };
            let given = |accepted: bool| {
                prop_assert!(!accepted || inside(&work));
                prop_assert!(!accepted || !(unpacked.starts_with('-') || unpacked.contains('/')));
                Ok(())
            };
            let modules = [module.as_str()];
            let zfs = Recipe::OpenZfs(OpenZfs {
                headers: Some((&work, "/usr/src/linux-headers-7-amd64")),
                ..open_zfs(&unpacked, &modules)
            });
            given(zfs.commands().is_ok())?;
            if zfs.commands().is_ok() {
                prop_assert_eq!(programs(zfs), ["tar", "env", "make", "make", "strip", "install"]);
                prop_assert!(!module.starts_with('-'));
            }
            let ingress = Recipe::XdpIngress(XdpIngress {
                source: &unpacked,
                object: &module,
                ..xdp_ingress("clang-19")
            });
            if let Ok(compile) = ingress.commands() {
                prop_assert_eq!(&compile[0][..4], ["env", "-C", "/source", "clang-19"]);
                prop_assert!(!(unpacked.starts_with('-') || unpacked.contains('/')));
                prop_assert!(!(module.starts_with('-') || module.contains('/')));
            }
            let packages = [unpacked.as_str()];
            let image = Recipe::ImagePrograms(image_programs(&toolchain, &packages, None));
            if image.commands().is_ok() {
                let programs = programs(image);
                prop_assert_eq!(&programs[1..], ["/usr/bin/install", "/usr/bin/rm"]);
                prop_assert_eq!(&programs[0], &format!("{toolchain}/bin/cargo"));
                prop_assert!(inside(&toolchain));
                prop_assert!(!unpacked.starts_with('-'));
            }
        }
    }
}
