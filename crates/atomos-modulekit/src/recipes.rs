// SPDX-License-Identifier: Apache-2.0

//! What the build facility runs ([decision 0056], CONTRIBUTING §15.11): a
//! closed list of recipes, [`Recipe`], each with its commands written here,
//! and nowhere else.
//!
//! The facility's door into its sandbox is this crate's
//! ([`crate::facility`]), and only this module calls it. So a module runs
//! no command of its own: it names one of these recipes, gives it what is
//! its module's to give -- the names of its files, the headers it builds
//! against -- and the recipe runs the commands written here, as a build
//! over a [`facility::Recipe`]'s root, read-only, its sources in
//! [`SOURCE_DIRECTORY`] and its answer what [`DESTINATION_DIRECTORY`] holds
//! (roadmap M24.6). Each program a recipe runs, and each option, is
//! written here -- the XDP compile's are the ones the ingress program pins
//! its object with ([decision 0086]). What a recipe is given is refused
//! unless each place is an absolute path with no `.` or `..` in it and each
//! name a file's name alone, so that neither is read as an option, nor
//! reaches out of the place it is in.
//!
//! Who runs a recipe is held by the compiler, by file: each recipe's door
//! ([`OpenZfs::build`], [`XdpIngress::build`]) is refused by its path, as
//! the owner table `ci/owners.tsv` writes into Clippy's `disallowed-methods`
//! (§7a rule 17), in every file but its own module's -- OpenZFS's, the
//! ingress module's -- and its tests'. A recipe more is a change to this
//! list, to §15.11, which grants it, and a row of the owner table.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md
//! [decision 0086]: ../../../docs/decisions/0086-xdp-and-the-dhcp-limit.md

use std::collections::BTreeMap;

use crate::facility::{self, DESTINATION_DIRECTORY, Facility, SOURCE_DIRECTORY};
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
}

impl Recipe<'_> {
    /// Its commands, in order, each a program by its path and its
    /// arguments: what its `build` runs, and nothing else.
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
        }
    }

    /// The variables its programs run with, and no others.
    #[must_use]
    pub fn variables(&self) -> BTreeMap<String, String> {
        match self {
            Self::OpenZfs(recipe) => recipe.variables(),
            Self::XdpIngress(_) => owned(&[("PATH", PATH), ("LC_ALL", LOCALE), ("LANG", LOCALE)]),
        }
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

/// OpenZFS from its release, as [`Recipe::OpenZfs`] builds it, one of the
/// two halves its build system parts it in (`--with-config`): unpacked in
/// [`SOURCE_DIRECTORY`], configured for its half -- the userland, or the
/// kernel modules for one kernel's two header trees ([`OpenZfs::headers`]),
/// every other switch the same for both, so that the two are one build
/// parted --, compiled -- configure's kernel-interface checks at the build
/// machine's count of processors, `make`'s jobs from the run's job server,
/// which its sandbox names in `MAKEFLAGS` --, installed stripped into
/// [`DESTINATION_DIRECTORY`], and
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
        // OpenZFS's configure compiles its kernel-interface checks with
        // `TEST_JOBS` jobs, and counts the processors for it where it is not
        // given (`config/zfs-build.m4:317-321@zfs-2.4.5`,
        // `config/kernel.m4:720@zfs-2.4.5`): the sandbox answers one, so the
        // build machine's count is given to it, among configure's
        // arguments, where this recipe writes every setting of configure --
        // its compile's `make` takes its jobs from the run's job server,
        // with no count of its own. No byte of either half moves with it
        // (measurement 0547).
        configure.push(format!("TEST_JOBS={jobs}"));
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
            // Its jobs from the run's job server, which the sandbox names
            // in `MAKEFLAGS` (roadmap M15.122): no count of its own.
            owned_words(&["make", "-s", "-C", &source]),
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
    reason = "the recipes' own tests build them, of a facility that records what it is asked (§7a rule 17)"
)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use proptest::prelude::*;

    use super::{OpenZfs, Recipe, XdpIngress};
    use crate::facility::{self, Facility, Lay, Made, Package};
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

    /// `recipe` through its door into `facility`: built over an empty root.
    fn through(recipe: Recipe<'_>, facility: &dyn Facility) -> Result<(), Refusal> {
        let root = Rootfs::new();
        match recipe {
            Recipe::OpenZfs(zfs) => zfs.build(facility, &over(&root)).map(drop),
            Recipe::XdpIngress(xdp) => xdp.build(facility, &over(&root)).map(drop),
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

    /// A facility whose environment records what it built, under whose
    /// grant, with which variables -- or, `refusing`, refuses everything and
    /// records nothing.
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
            Mutex::lock(&self.ran)
                .expect("nothing else holds it")
                .push((
                    grant.holder(),
                    grant.commands().to_vec(),
                    grant.variables().clone(),
                ));
            Ok(())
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

        fn source(
            &self,
            _: &atomos_recipe::source::Source,
            _: (&str, &atomos_recipe::value::Moment),
        ) -> Result<Vec<u8>, Refusal> {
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
        assert_eq!(
            run[2],
            ["make", "-s", "-C", "/source/zfs-2.4.5"],
            "its jobs the job server's, no count of its own"
        );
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

    /// The one count of jobs OpenZFS's commands `run` compile with: the
    /// `TEST_JOBS` on its configure's command line, said once, where its
    /// compile's `make` is given no count of its own, taking its jobs from
    /// the run's job server -- `None` where not.
    fn one_count(run: &[Vec<String>]) -> Option<usize> {
        let counts = |words: &[String], prefix: &str| -> Vec<String> {
            words
                .iter()
                .filter_map(|word| word.strip_prefix(prefix))
                .map(str::to_owned)
                .collect()
        };
        match (
            counts(&run[1], "TEST_JOBS=").as_slice(),
            counts(&run[2], "-j").as_slice(),
        ) {
            ([configured], []) => configured.parse().ok(),
            _ => None,
        }
    }

    /// Verifies: REQ-BUILD-773. Technique: partition. Oracle: specification.
    ///
    /// OpenZFS's configure is told, by `TEST_JOBS` on its command line, the
    /// build machine's count of processors, in both halves -- so that its
    /// kernel-interface checks are not compiled one at a time by the one
    /// processor the sandbox answers its own count with -- while its
    /// compile's `make` is given no count, its jobs the run's job server's.
    /// The classes refused, each a breaker of the oracle: a configure left
    /// to count for itself, one told another count than the machine's, and
    /// a compile given a count of its own. The specification: OpenZFS
    /// 2.4.5's `config/kernel.m4:720@zfs-2.4.5`,
    /// whose checks compile with `TEST_JOBS` jobs, and
    /// `config/zfs-build.m4:317-321@zfs-2.4.5`, which counts the processors
    /// for it only where configure is not given it.
    #[test]
    fn open_zfs_s_configure_checks_with_the_jobs_its_compile_has() {
        let jobs = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let modules = ["spl", "zfs"];
        let kernel = open_zfs("zfs-2.4.5", &modules);
        for headers in [None, kernel.headers] {
            let run = Recipe::OpenZfs(OpenZfs { headers, ..kernel })
                .commands()
                .expect("its commands");
            assert_eq!(run[1][3], "./configure");
            assert_eq!(one_count(&run), Some(jobs));
            let mut counting = run.clone();
            counting[1].retain(|word| !word.starts_with("TEST_JOBS="));
            let mut other = run.clone();
            for word in &mut other[1] {
                if word.starts_with("TEST_JOBS=") {
                    *word = format!("TEST_JOBS={}", jobs + 1);
                }
            }
            let mut counted = run.clone();
            counted[2].push(format!("-j{jobs}"));
            assert_eq!(
                [one_count(&counting), one_count(&other), one_count(&counted)],
                [None, Some(jobs + 1), None]
            );
        }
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

    /// Verifies: a recipe is built over its root through the facility's
    /// sandbox, under the build facility's grant, its commands and its
    /// variables. Technique: specification-based. Oracle: §15.11 and
    /// roadmap M24.6.
    #[test]
    fn a_recipe_is_built_through_the_facility_s_door_under_its_grant() {
        let recording = Facilitating::default();
        let root = Rootfs::new();
        let (zfs, xdp) = (
            open_zfs("zfs-2.4.5", &["spl", "zfs"]),
            xdp_ingress("clang-19"),
        );
        zfs.build(&recording, &over(&root)).expect("built");
        xdp.build(&recording, &over(&root)).expect("built");
        let ran = recording.ran.into_inner().expect("nothing else holds it");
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
            ]
        );
    }

    /// Verifies: what the facility's sandbox refuses -- a recipe's build
    /// -- is passed on as it said it, each recipe alike. Technique: fault
    /// injection. Oracle: CONTRIBUTING §7a rule 11, every failure's error.
    #[test]
    fn what_the_facility_refuses_is_passed_on_for_every_recipe() {
        let refusing = Facilitating {
            refusing: true,
            ..Facilitating::default()
        };
        let refusals = [
            through(Recipe::OpenZfs(open_zfs("zfs-2.4.5", &["zfs"])), &refusing),
            through(Recipe::XdpIngress(xdp_ingress("clang-19")), &refusing),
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

    /// Verifies: a place that is no absolute path of its own -- the one
    /// place a recipe takes, OpenZFS's kernel headers -- and a name that
    /// is more than a file's, in every recipe, are refused, and nothing
    /// runs. Technique: error guessing -- an option, a way out, a
    /// relative path, nothing. Oracle: the commands' own lines, on which
    /// `-` begins an option.
    #[test]
    fn a_place_or_a_name_that_is_none_is_refused_and_nothing_runs() {
        for refused in [
            "-rf", "relative", "/a/../b", "/a/./b", "/a//b", "/", "", "/a\0b",
        ] {
            let modules = ["zfs"];
            let recipe = Recipe::OpenZfs(OpenZfs {
                headers: Some((refused, "/usr/src/linux-headers-7-amd64")),
                ..open_zfs("zfs-2.4.5", &modules)
            });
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
        for refused in ["--pre-invoke=x", "../x", ".hidden", "a/b", "", "a\0b"] {
            let modules = [refused];
            for recipe in [
                Recipe::OpenZfs(open_zfs("zfs-2.4.5", &modules)),
                Recipe::OpenZfs(open_zfs(refused, &["zfs"])),
                Recipe::XdpIngress(XdpIngress {
                    object: refused,
                    ..xdp_ingress("clang-19")
                }),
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
        }
    }
}
