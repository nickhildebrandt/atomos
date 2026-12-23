// SPDX-License-Identifier: Apache-2.0

//! The toolchain of the base line: GNU binutils, GCC and the GNU C library,
//! built from their releases by a stage 0 that the line pins, so that every
//! recipe of the line is compiled by a compiler atomos built and linked
//! against a C library atomos built (decision 0300; roadmap M24.5).
//!
//! The toolchain is a recipe of its own kind: `data/toolchain.yaml` names
//! its stage 0 -- a finished compiler and the build tools beside it, pinned
//! -- and its passes, each a recipe of the line built in one of three
//! places. Its [`Toolchain::key`] is every other recipe's environment
//! ([`super::Inputs::environment`]), so that a changed stage 0, pass,
//! switch, source, baseline or profile rebuilds the whole line, and nothing
//! else does.
//!
//! ## The bootstrap
//!
//! The passes are the GNU toolchain's own cross bootstrap, as GCC's
//! installation manual describes it (`--with-sysroot`, `--with-newlib`,
//! `--without-headers`, `--with-build-sysroot`; `gcc/doc/install.texi`):
//!
//! 1. **The tools** ([`Place::Tools`], under [`TOOLS`]): binutils and GCC
//!    built by the stage 0 for the build machine as a cross toolchain for
//!    [`TARGET`], first a GCC without a C library, then -- once the C
//!    library is in the sysroot -- the whole GCC with the switches of the
//!    final one.
//! 2. **The sysroot** ([`Place::Sysroot`], under [`SYSROOT`]): the kernel's
//!    headers and the C library, built by the tools, which every later pass
//!    compiles and links against.
//! 3. **The destination** ([`Place::Destination`], under
//!    [`super::plan::DESTINATION`]): the headers, the C library, binutils
//!    and GCC the line ships and builds with, built by the tools against
//!    the sysroot.
//!
//! The build machine is named [`BUILD`], never by the host's own name. The
//! tools run on it and make code for [`TARGET`]; everything for the sysroot
//! and the destination is built for [`TARGET`] as its host, so configure
//! never runs a program it built for the line, and a cross compiler searches
//! only its sysroot (`--with-sysroot`): no header, library or program of
//! the host reaches what the line ships. The host lends the sandbox its
//! kernel and nothing else, since the stage 0 is the sandbox's root: its
//! compiler builds the three passes for the tools, and its build tools
//! (make, the shell, Python, Perl, bison) run every pass. That the host does
//! not matter is measured, not argued: two builds on two distributions with
//! two stage 0s -- a diverse double compilation -- give the same bytes for
//! GCC's runtime libraries, glibc, binutils and Linux's headers; GCC's own
//! programs differ, since its generators follow the stage 0's C library
//! (measurement 0229, roadmap M24.65).
//!
//! The toolchain sets no processor level and no build profile of its own:
//! GCC's default level is the line's `baseline`, taken by the option its
//! recipe names ([`super::system::LevelOption`]), and the
//! sysroot's and the destination's passes take the line's compile line, as
//! every recipe does.

use serde::Deserialize;

use super::plan::{self, Machines, Placement, Plan};
use super::system::{Build, Switch, Targets, Unbuildable};
use super::value::{Https, Name, Sha256, Word};
use super::{Framed, Inputs, Line, Recipe, Refused};

/// The machine the line's code runs on, by its GNU name: the toolchain's
/// target, and the host of everything the destination's passes make.
pub const TARGET: &str = "x86_64-pc-linux-gnu";

/// The build machine's GNU name in every pass: a name of no distribution,
/// so that no pass is native and none takes the host's own files.
pub const BUILD: &str = "x86_64-build-linux-gnu";

/// Where the cross tools are installed, outside every image.
pub const TOOLS: &str = "/tools";

/// Where the target's headers and C library are laid for the passes that
/// build against them.
pub const SYSROOT: &str = "/sysroot";

/// The programs every pass runs: the cross tools first, then the stage 0's.
pub const PATH: &str = "/tools/bin:/usr/bin:/bin";

/// The sysroot's links, laid before any pass: the line's one library
/// directory under the names the C library's merged layout and x86-64's ABI
/// give it -- `/lib`, and the loader at `/lib64/ld-linux-x86-64.so.2`
/// (`gcc/config/i386/linux64.h:31`).
pub const SYSROOT_LINKS: [(&str, &str); 2] =
    [("/sysroot/lib", "usr/lib"), ("/sysroot/lib64", "usr/lib")];

/// The links laid in the destination before each pass for it: the line's
/// merged layout, where a release names a directory its build files give no
/// switch for. GCC puts its runtime libraries in `$libdir/../lib64`,
/// x86-64's multilib directory, even without multilib
/// (`gcc/config/i386/t-linux64:36`, `libstdc++-v3/acinclude.m4:810-813`),
/// and its top-level Makefile hands no variable of make's command line on
/// (`Makefile.in:70190`); glibc puts `ldconfig` in `/sbin` whatever its
/// switches say (`sysdeps/gnu/configure.ac:24`). Through the links they lie
/// in `/usr/lib` and `/usr/sbin`, and the line's image lays the same links.
pub const DESTINATION_LINKS: [(&str, &str); 2] = [
    ("/destination/sbin", "usr/sbin"),
    ("/destination/usr/lib64", "lib"),
];

/// The toolchain `text`, held to `recipes`: every pass names one of them,
/// of a kind a pass builds, with switches its build spells.
///
/// # Errors
///
/// [`Refused::Read`] where the text is no toolchain, at its line and
/// column; [`Refused::Toolchain`] where a pass cannot be planned.
pub fn read(text: &str, recipes: &[Recipe]) -> Result<Toolchain, Refused> {
    let toolchain: Toolchain = atomos_yaml::read(text).map_err(|cause| Refused::Read {
        name: "toolchain".to_owned(),
        cause: Box::new(cause),
    })?;
    toolchain.passes(recipes).map_err(Refused::Toolchain)?;
    Ok(toolchain)
}

/// The toolchain: its stage 0 and its passes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    /// What builds the first pass.
    pub stage0: Stage0,
    /// The passes, in the order they are built.
    pub passes: Vec<Pass>,
}

/// The stage 0: a finished compiler and the build tools beside it, as a
/// root the bootstrap runs in -- container images of a distribution,
/// pinned by their manifests' digests.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage0 {
    /// The distribution's name.
    pub name: Name,
    /// Its release the images are of.
    pub release: Word,
    /// Where its images are, an OCI registry's repository prefix.
    pub registry: Https,
    /// Its images, laid one over another into the root, in this order.
    pub images: Vec<Image>,
    /// Its C and C++ compilers, as the root's programs.
    pub compilers: Compilers,
    /// Why the pin is atomos's own: how the distribution vouches for its
    /// images, and what of it is checked.
    pub authentication: String,
}

/// One image of the stage 0.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Image {
    /// Its name in the registry.
    pub name: Name,
    /// The SHA-256 of its manifest.
    pub digest: Sha256,
}

/// The stage 0's compilers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compilers {
    /// The C compiler.
    pub c: Word,
    /// The C++ compiler.
    pub cxx: Word,
    /// The Rust compiler, which the line's cargo recipes are built with: in
    /// the key, so that another rustc rebuilds them.
    pub rust: Word,
}

/// Where a pass installs what it builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    /// The cross tools, for the build machine, under [`TOOLS`].
    Tools,
    /// The target's headers and C library, under [`SYSROOT`].
    Sysroot,
    /// What the line ships and builds with, into the destination.
    Destination,
}

/// One pass: a recipe of the line built for a place.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pass {
    /// The recipe.
    pub recipe: Name,
    /// Where it goes.
    pub place: Place,
    /// Whether the recipe's own switches are passed (a first GCC, built
    /// before any C library, takes its own set).
    #[serde(default = "own")]
    pub own: bool,
    /// The pass's switches, after the recipe's own.
    #[serde(default)]
    pub switches: Vec<Switch>,
    /// The targets it makes, where they are not the Makefile's default.
    #[serde(default)]
    pub make: Option<Targets>,
    /// The targets it installs by, where they are not `install`.
    #[serde(default)]
    pub install: Option<Targets>,
}

fn own() -> bool {
    true
}

/// Why the toolchain cannot be planned with the line's recipes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unplanned {
    /// A pass names no recipe of the line.
    #[error("pass {pass} builds {recipe}, which is no recipe of the line")]
    Unknown {
        /// The pass's place in the order, from 1.
        pass: usize,
        /// The name it gives.
        recipe: String,
    },
    /// A pass of a recipe that no pass of the toolchain can build: only the
    /// GNU build and the kernel's headers are bootstrapped.
    #[error(
        "pass {pass} builds {recipe}, a {build} build: a pass is an autotools or headers build"
    )]
    Kind {
        /// The pass's place in the order, from 1.
        pass: usize,
        /// The recipe.
        recipe: String,
        /// Its build's kind.
        build: &'static str,
    },
    /// A pass of the kernel's headers that names targets, leaves its
    /// recipe's own out, or is for the tools.
    #[error(
        "pass {pass} installs the kernel's headers, which take no targets, are built whole, and \
         are for the sysroot or the destination"
    )]
    Headers {
        /// The pass's place in the order, from 1.
        pass: usize,
    },
    /// A switch of the pass that its recipe's build does not spell.
    #[error("pass {pass} has a switch its recipe's build does not take")]
    Switch {
        /// The pass's place in the order, from 1.
        pass: usize,
        /// What the build says of it.
        #[source]
        cause: Unbuildable,
    },
    /// No pass places what the line ships.
    #[error("no pass builds into the destination: the toolchain makes nothing the line ships")]
    NothingShipped,
}

impl Toolchain {
    /// Each pass with its recipe from `recipes`, held to what a pass can
    /// be.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], for the first pass that names no recipe of `recipes`,
    /// one of a kind no pass builds, or a switch its build does not spell;
    /// or when none builds into the destination.
    pub fn passes<'a>(
        &'a self,
        recipes: &'a [Recipe],
    ) -> Result<Vec<(&'a Pass, &'a Recipe)>, Unplanned> {
        let mut passes = Vec::with_capacity(self.passes.len());
        for (index, pass) in self.passes.iter().enumerate() {
            let number = index + 1;
            let recipe = recipes
                .iter()
                .find(|recipe| recipe.name == pass.recipe)
                .ok_or_else(|| Unplanned::Unknown {
                    pass: number,
                    recipe: pass.recipe.to_string(),
                })?;
            if !matches!(recipe.build, Build::Autotools(_) | Build::Headers(_)) {
                return Err(Unplanned::Kind {
                    pass: number,
                    recipe: recipe.name.to_string(),
                    build: recipe.build.kind(),
                });
            }
            // The kernel's headers are installed, never configured or made:
            // a pass of them names no targets, keeps its recipe whole, and
            // is for the sysroot or the destination, never the tools.
            if matches!(recipe.build, Build::Headers(_))
                && (pass.make.is_some()
                    || pass.install.is_some()
                    || !pass.own
                    || pass.place == Place::Tools)
            {
                return Err(Unplanned::Headers { pass: number });
            }
            for switch in &pass.switches {
                recipe
                    .build
                    .spelled(&switch.toggle)
                    .map_err(|cause| Unplanned::Switch {
                        pass: number,
                        cause,
                    })?;
            }
            passes.push((pass, recipe));
        }
        if !self
            .passes
            .iter()
            .any(|pass| pass.place == Place::Destination)
        {
            return Err(Unplanned::NothingShipped);
        }
        Ok(passes)
    }

    /// Every pass's plan, in order, each with its title (`binutils,
    /// tools`), after the sysroot's links ([`SYSROOT_LINKS`]).
    ///
    /// # Errors
    ///
    /// [`Unplanned`], as [`Toolchain::passes`] says.
    pub fn plan(&self, recipes: &[Recipe], line: &Line) -> Result<Vec<(String, Plan)>, Unplanned> {
        let links = Plan {
            environment: Vec::new(),
            steps: linked(&SYSROOT_LINKS).collect(),
            outputs: Vec::new(),
        };
        let tools = [
            ("PATH", PATH),
            ("CC", self.stage0.compilers.c.as_str()),
            ("CXX", self.stage0.compilers.cxx.as_str()),
        ];
        let target = [("PATH", PATH)];
        let passes = self.passes(recipes)?.into_iter().map(|(pass, recipe)| {
            let (prefix, destination, machines, environment): (_, _, _, &[(&str, &str)]) =
                match pass.place {
                    Place::Tools => (
                        TOOLS,
                        None,
                        Machines {
                            build: BUILD,
                            host: BUILD,
                            target: TARGET,
                        },
                        &tools,
                    ),
                    Place::Sysroot => ("", Some(SYSROOT), cross(), &target),
                    Place::Destination => ("", Some(plan::DESTINATION), cross(), &target),
                };
            let placement = Placement {
                prefix,
                destination,
                machines: Some(machines),
                own: pass.own,
                switches: &pass.switches,
                make: pass.make.as_ref(),
                install: pass.install.as_ref(),
                profile: pass.place != Place::Tools,
                environment,
            };
            let title = format!("{}, {}", recipe.name, pass.place.word());
            let mut planned = plan::placed(recipe, line, &placement);
            if pass.place == Place::Destination {
                planned.steps.splice(0..0, linked(&DESTINATION_LINKS));
            }
            (title, planned)
        });
        Ok(std::iter::once(("sysroot".to_owned(), links))
            .chain(passes)
            .collect())
    }

    /// The toolchain's key: what every other recipe of the line is built
    /// with ([`super::Inputs::environment`]). It is made of the stage 0's
    /// images, and of each pass's plan and its recipe's key -- every source
    /// and switch, the baseline and the profile -- and the engine's
    /// `epoch`.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], as [`Toolchain::passes`] says.
    pub fn key(
        &self,
        recipes: &[Recipe],
        line: &Line,
        epoch: &[u8],
    ) -> Result<[u8; 32], Unplanned> {
        let mut stage0 = Framed::new("atomos toolchain stage 0");
        stage0
            .field(self.stage0.name.as_str().as_bytes())
            .field(self.stage0.release.as_str().as_bytes())
            .field(self.stage0.compilers.c.as_str().as_bytes())
            .field(self.stage0.compilers.cxx.as_str().as_bytes())
            .field(self.stage0.compilers.rust.as_str().as_bytes());
        for image in &self.stage0.images {
            stage0
                .field(image.name.as_str().as_bytes())
                .field(image.digest.bytes());
        }
        let stage0 = stage0.finish();
        let mut framed = Framed::new("atomos toolchain");
        framed.field(&stage0);
        let plans = self.plan(recipes, line)?;
        // The first plan is the sysroot's links, which no recipe makes.
        let (links, plans) = plans.split_at(1);
        framed.field(links[0].1.to_string().as_bytes());
        for ((_, recipe), (title, planned)) in self.passes(recipes)?.into_iter().zip(plans) {
            let inputs = Inputs {
                environment: &stage0,
                epoch,
            };
            framed
                .field(title.as_bytes())
                .field(planned.to_string().as_bytes())
                .field(&recipe.keyed(line, inputs, planned));
        }
        framed.field(epoch);
        Ok(framed.finish())
    }
}

impl Place {
    /// Its word, as the toolchain's file writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tools => "tools",
            Self::Sysroot => "sysroot",
            Self::Destination => "destination",
        }
    }
}

/// The steps that lay these links.
fn linked(links: &'static [(&str, &str)]) -> impl Iterator<Item = plan::Step> {
    links.iter().map(|(path, target)| plan::Step::Link {
        path: (*path).to_owned(),
        target: (*target).to_owned(),
    })
}

/// The machines of a pass that builds for the target with the tools.
fn cross() -> Machines {
    Machines {
        build: BUILD,
        host: TARGET,
        target: TARGET,
    }
}

#[cfg(test)]
mod tests {
    use super::{Place, Toolchain, Unplanned};
    use crate::line;

    fn toolchain(text: &str) -> Toolchain {
        atomos_yaml::read(text).expect("a toolchain")
    }

    const LINE: &str = include_str!("../data/toolchain.yaml");

    /// Requirement: a pass is a recipe of the line, of a kind the bootstrap
    /// builds, with switches its build spells, and some pass builds what the
    /// line ships (brief M24.5). Technique: decision table, one breaker per
    /// refusal. Oracle: the refusal named, with the pass's place in the
    /// order.
    #[test]
    fn a_pass_is_a_recipe_of_the_line_a_bootstrap_builds() {
        // The image recipes too, so that one of another kind can be named.
        let mut recipes = line::toolchain_recipes().expect("the toolchain's recipes");
        recipes.extend(line::recipes().expect("the line's recipes"));
        let first = "  - recipe: binutils\n    place: tools\n";
        let refused = |text: String| toolchain(&text).passes(&recipes).expect_err(&text);
        let kind = refused(LINE.replacen(first, "  - recipe: openssl\n    place: tools\n", 1));
        assert_eq!(
            kind,
            Unplanned::Kind {
                pass: 1,
                recipe: "openssl".to_owned(),
                build: "make",
            }
        );
        assert_eq!(
            atomos_error::said(&kind),
            "pass 1 builds openssl, a make build: a pass is an autotools or headers build"
        );
        let switched = refused(LINE.replacen(
            "  - recipe: linux-headers\n    place: sysroot\n",
            "  - recipe: linux-headers\n    place: sysroot\n    switches:\n      - enable: x\n        verified_in: [Makefile:1]\n",
            1,
        ));
        assert!(
            matches!(&switched, Unplanned::Switch { pass: 3, .. }),
            "{switched:?}"
        );
        assert!(
            atomos_error::said(&switched).contains("no switch a headers build spells"),
            "{}",
            atomos_error::said(&switched)
        );
        let headers = "  - recipe: linux-headers\n    place: sysroot\n";
        for written in [
            "    make:\n      targets: [all]\n      verified_in: [Makefile:1]\n",
            "    install:\n      targets: [all]\n      verified_in: [Makefile:1]\n",
            "    own: false\n",
        ] {
            let wrong = refused(LINE.replacen(headers, &format!("{headers}{written}"), 1));
            assert_eq!(wrong, Unplanned::Headers { pass: 3 }, "{written}");
        }
        let in_the_tools =
            refused(LINE.replacen(headers, "  - recipe: linux-headers\n    place: tools\n", 1));
        assert!(
            atomos_error::said(&in_the_tools).contains("pass 3 installs the kernel's headers"),
            "{}",
            atomos_error::said(&in_the_tools)
        );
        let tools_only = LINE.replace("place: destination", "place: sysroot");
        let unshipped = refused(tools_only);
        assert_eq!(unshipped, Unplanned::NothingShipped);
        assert!(
            atomos_error::said(&unshipped).contains("destination"),
            "{}",
            atomos_error::said(&unshipped)
        );
        let line = toolchain(LINE);
        assert_eq!(line.passes(&recipes).map(|passes| passes.len()), Ok(10));
        assert_eq!(
            [Place::Tools, Place::Sysroot, Place::Destination].map(Place::word),
            ["tools", "sysroot", "destination"]
        );
    }
}
