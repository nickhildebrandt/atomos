// SPDX-License-Identifier: Apache-2.0

//! The base's GNU part: Linux's headers, GNU binutils, GCC and the GNU C
//! library, built from their releases in the Debian build environment, as
//! the root every other recipe of the line is compiled against (decision
//! 0300; roadmap M24.5; the owner, D-20261224-0205).
//!
//! The toolchain is a recipe of its own kind: `data/toolchain.yaml` names
//! its environment -- the Debian stable packages it runs on, and what of
//! them its releases ask for at least -- the compiler that builds its tools,
//! the official LLVM release fetched finished (D-20261224-0014), and its
//! passes, each a recipe of the line built in one of three places. Its
//! [`Toolchain::key`] is made to be every other recipe's environment
//! ([`super::key::Environment`]) once the build facility runs the passes
//! (M24.4) -- nothing takes it yet: a changed environment, compiler, pass,
//! switch, source, baseline or profile is to rebuild the whole line, and
//! nothing else.
//!
//! ## The passes
//!
//! The environment gives tools and nothing else: no header, library or
//! start file of it reaches what the line ships. So the passes build for a
//! root of their own, as GCC's installation manual and glibc's own
//! `scripts/build-many-glibcs.py` build a C library and the compiler that
//! needs it:
//!
//! 1. **The tools** ([`Place::Tools`], under [`TOOLS`]): binutils, then a
//!    GCC without a C library, then -- once the C library is in the
//!    sysroot -- the whole GCC, each built by the official Clang for the
//!    build machine as a cross toolchain for [`TARGET`].
//! 2. **The sysroot** ([`Place::Sysroot`], under [`SYSROOT`]): the kernel's
//!    headers and a first C library, built by the first GCC, which the
//!    whole GCC's runtime libraries are compiled and linked against.
//! 3. **The destination** ([`Place::Destination`], under
//!    [`super::plan::DESTINATION`]): the headers, the C library built again
//!    by the whole GCC, as glibc's own tooling builds the C library it tests,
//!    with its suite run, and GCC's runtime libraries -- what the line ships
//!    and every later recipe is compiled against (`--sysroot`). No image
//!    carries a compiler: GCC's programs stay tools.
//!
//! The build machine is named [`BUILD`], never by the host's own name. The
//! tools run on it and make code for [`TARGET`]; everything for the sysroot
//! and the destination is built for [`TARGET`] as its host, so configure
//! never runs a program it built for the line, and a cross compiler searches
//! only its sysroot (`--with-sysroot`): no header, library or program of the
//! environment reaches what the line ships. The one program of the line
//! that runs during the passes is the C library's own suite, under the
//! loader it built (`run-built-tests=yes`).
//!
//! A configuration of GCC for the root it runs in is what GCC's own
//! three-stage bootstrap needs; this one targets the line's root, which
//! the environment is not, and GCC's manual builds such a compiler without
//! a bootstrap (`gcc/doc/install.texi`, "Building a cross compiler").
//!
//! The toolchain sets no processor level and no build profile of its own:
//! GCC's default level is the line's `baseline`, taken by the option its
//! recipe names ([`super::system::LevelOption`]), and the sysroot's and the
//! destination's passes take the line's compile line, as every recipe does.

use atomos_cryptography::digest::Framed;
use serde::Deserialize;

use super::key::{self, Digest};
use super::outputs::Outputs;
use super::plan::{self, Machines, Placement, Plan, Step};
use super::source::Source;
use super::system::{Build, Switch, Targets, Unbuildable, Written};
use super::value::{Citations, Name, Version, Word};
use super::{Line, Recipe, Refused};

/// The machine the line's code runs on, by its GNU name: the toolchain's
/// target, and the host of everything the sysroot's and the destination's
/// passes make.
pub const TARGET: &str = "x86_64-pc-linux-gnu";

/// The build machine's GNU name in every pass: a name of no distribution,
/// so that no pass is native and none takes the environment's own files.
pub const BUILD: &str = "x86_64-build-linux-gnu";

/// Where the tools are installed, outside every image.
pub const TOOLS: &str = "/tools";

/// Where the first C library and the kernel's headers are laid for the
/// passes that build against them.
pub const SYSROOT: &str = "/sysroot";

/// Where the official LLVM release is laid in every pass.
pub const LLVM: &str = "/opt/llvm";

/// The programs every pass runs: the tools first, then LLVM's, then the
/// environment's.
pub const PATH: &str = "/tools/bin:/opt/llvm/bin:/usr/bin";

/// The sysroot's links, laid before any pass: the line's one library
/// directory under the names the C library's merged layout and x86-64's ABI
/// give it -- `/lib`, and the loader at `/lib64/ld-linux-x86-64.so.2`
/// (`gcc/config/i386/linux64.h:31`).
pub const SYSROOT_LINKS: [(&str, &str); 2] =
    [("/sysroot/lib", "usr/lib"), ("/sysroot/lib64", "usr/lib")];

/// The destination's links, laid before its passes: the merged layout, and
/// the line's one library directory where a release names one its build
/// files give no switch for. GCC puts its runtime libraries in
/// `$libdir/../lib64`, x86-64's multilib directory, even without multilib
/// (`gcc/config/i386/t-linux64:36`, `libstdc++-v3/acinclude.m4:810-813`),
/// and its top-level Makefile hands no variable of make's command line on
/// (`Makefile.in:70190`); glibc puts `ldconfig` in `/sbin` whatever its
/// switches say (`sysdeps/gnu/configure.ac:24`). Through the links they lie
/// in `/usr/lib` and `/usr/sbin`, and the line's image lays the same links.
pub const DESTINATION_LINKS: [(&str, &str); 4] = [
    ("/destination/lib", "usr/lib"),
    ("/destination/lib64", "usr/lib"),
    ("/destination/sbin", "usr/sbin"),
    ("/destination/usr/lib64", "lib"),
];

/// The proof that the destination is a root a program is built against and
/// runs in: a C and a C++ program, each built by the official Clang against
/// the destination alone and run under the destination's loader.
const PROBES: [(&str, &str, &str); 2] = [
    ("probe.c", "clang", include_str!("../data/probe/probe.c")),
    (
        "probe.cpp",
        "clang++",
        include_str!("../data/probe/probe.cpp"),
    ),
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

/// The toolchain: its environment, its compiler and its passes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    /// What every pass runs on.
    pub environment: Environment,
    /// What builds its tools.
    pub compiler: Compiler,
    /// The passes, in the order they are built.
    pub passes: Vec<Pass>,
}

/// The Debian stable environment the passes run on (D-20261224-0205): the
/// packages it is laid with, by the bootstrapper of Debian environments,
/// and what the releases ask of them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    /// The packages laid besides Debian's required set: tools, and the
    /// development files the official Clang compiles the tools against --
    /// never against the line's root.
    pub packages: Vec<Word>,
    /// The packages of Debian's required set a release names: every
    /// environment is laid with that set, so a requirement may name one.
    pub required: Vec<Word>,
    /// What each release's own installation notes ask of a tool at least.
    pub requires: Vec<Requirement>,
}

/// A tool a release asks for at least a version of, and the environment's
/// package that brings it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    /// The tool, as the release names it.
    pub tool: Word,
    /// The environment's package that brings it.
    pub package: Word,
    /// The least version the release asks for.
    pub at_least: Word,
    /// The recipe whose release asks it.
    pub recipe: Name,
    /// Where the release's installation notes say it.
    pub verified_in: Citations,
}

/// The compiler that builds the tools: a release fetched finished.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compiler {
    /// Its project.
    pub name: Name,
    /// Its release.
    pub version: Version,
    /// Its archive, pinned and authenticated, unpacked into [`LLVM`].
    pub source: Source,
}

/// Where a pass installs what it builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    /// The tools, for the build machine, under [`TOOLS`].
    Tools,
    /// The first C library and the kernel's headers, under [`SYSROOT`].
    Sysroot,
    /// What the line ships and builds against, into the destination.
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
    /// Why the pass is needed: what of the line would lack without it.
    pub because: String,
    /// Whether the recipe's own switches are passed (a first GCC, built
    /// before any C library, takes its own set).
    #[serde(default = "own")]
    pub own: bool,
    /// The pass's switches, after the recipe's own: spelled and held by
    /// its recipe's build ([`Toolchain::passes`]).
    #[serde(default)]
    pub switches: Vec<Written>,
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
    /// A pass whose recipe declares inputs: a pass is built from the
    /// passes before it and the environment, and the toolchain's key holds
    /// no input's artefact.
    #[error(
        "pass {pass} builds {recipe}, which declares inputs: a pass is built from the passes \
         before it, never from another recipe's artefact"
    )]
    Inputs {
        /// The pass's place in the order, from 1.
        pass: usize,
        /// The recipe named.
        recipe: String,
    },
    /// A switch of the pass that its recipe's build does not take.
    #[error("pass {pass} has a switch its recipe's build does not take")]
    Switch {
        /// The pass's place in the order, from 1.
        pass: usize,
        /// What the build says of it.
        #[source]
        cause: Unbuildable,
    },
    /// A pass that says no reason.
    #[error("pass {pass} says no reason: why it is needed is part of the toolchain")]
    Unreasoned {
        /// The pass's place in the order, from 1.
        pass: usize,
    },
    /// A requirement of the environment on a recipe the toolchain builds
    /// in no pass.
    #[error("{tool} is required by {recipe}, which no pass builds")]
    Unrequired {
        /// The tool.
        tool: String,
        /// The recipe named.
        recipe: String,
    },
    /// A requirement on a package the environment is not laid with.
    #[error(
        "{tool} is required in the package {package}, which is neither of the environment's \
         packages nor of Debian's required set it names"
    )]
    Unlaid {
        /// The tool.
        tool: String,
        /// The package named.
        package: String,
    },
    /// No pass places what the line ships.
    #[error("no pass builds into the destination: the toolchain makes nothing the line ships")]
    NothingShipped,
}

impl Toolchain {
    /// Each pass with its recipe from `recipes`, held to what a pass can
    /// be, and the environment's requirements held to the passes and the
    /// packages.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], for the first pass that names no recipe of `recipes`,
    /// one of a kind no pass builds, one whose recipe declares inputs, or
    /// one without its reason; a
    /// requirement of a recipe no pass builds or of a package the
    /// environment lacks; or when none builds into the destination.
    pub fn passes<'a>(&'a self, recipes: &'a [Recipe]) -> Result<Vec<Planned<'a>>, Unplanned> {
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
            if recipe.inputs.iter().next().is_some() {
                return Err(Unplanned::Inputs {
                    pass: number,
                    recipe: recipe.name.to_string(),
                });
            }
            // The kernel's headers are installed, never configured or made:
            // a pass of them names no targets, keeps its recipe whole, and
            // is for the sysroot or the destination, never the tools.
            if matches!(recipe.build, Build::Headers(_))
                && (pass.make.is_some()
                    || pass.install.is_some()
                    || !pass.own
                    || !pass.switches.is_empty()
                    || pass.place == Place::Tools)
            {
                return Err(Unplanned::Headers { pass: number });
            }
            if pass.because.trim().is_empty() {
                return Err(Unplanned::Unreasoned { pass: number });
            }
            let mut switches = Vec::with_capacity(pass.switches.len());
            for written in &pass.switches {
                switches.push(recipe.build.planned(written.clone()).map_err(|cause| {
                    Unplanned::Switch {
                        pass: number,
                        cause,
                    }
                })?);
            }
            passes.push(Planned {
                pass,
                recipe,
                switches,
            });
        }
        for requirement in &self.environment.requires {
            if !self
                .passes
                .iter()
                .any(|pass| pass.recipe == requirement.recipe)
            {
                return Err(Unplanned::Unrequired {
                    tool: requirement.tool.to_string(),
                    recipe: requirement.recipe.to_string(),
                });
            }
            if !(self.environment.packages.contains(&requirement.package)
                || self.environment.required.contains(&requirement.package))
            {
                return Err(Unplanned::Unlaid {
                    tool: requirement.tool.to_string(),
                    package: requirement.package.to_string(),
                });
            }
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

    /// Every pass's plan, in order, each with its title (`binutils, tools:
    /// <why>`), after the sysroot's links ([`SYSROOT_LINKS`]) and before the
    /// proof that the destination is a root: a C and a C++ program built by
    /// the official Clang against it and run under its loader.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], as [`Toolchain::passes`] says.
    pub fn plan(&self, recipes: &[Recipe], line: &Line) -> Result<Vec<(String, Plan)>, Unplanned> {
        let passes = self.passes(recipes)?;
        let mut plans = vec![("sysroot".to_owned(), sysroot())];
        for (planned, plan) in passes.iter().zip(placed(&passes, line)) {
            let Planned { pass, recipe, .. } = planned;
            plans.push((
                format!("{}, {}: {}", recipe.name, pass.place.word(), pass.because),
                plan,
            ));
        }
        plans.push(("probe".to_owned(), probed()));
        Ok(plans)
    }

    /// The toolchain's key: what every other recipe of the line is to be
    /// built with ([`super::key::Environment`]) once the build facility
    /// runs the passes (M24.4); nothing calls it yet. It is made of the
    /// Debian environment its packages are laid in (`environment`, the
    /// bootstrapper's: its output digest and its description's), the
    /// compiler's pin, the sysroot's links, every pass's recipe and place,
    /// its plan's build ([`Plan::build_text`]) and check, and the `source`
    /// part of its recipe's key ([`super::key`]) -- every source and switch
    /// -- the `line` part once, the baseline and the profile, the proof, and
    /// the `protocol`, the epoch of the code that carries a plan out; and
    /// nothing that does not make its bytes: no pass's reason, no
    /// requirement's citation, no output's owner or licence. A pass's
    /// recipe is keyed by these parts and not by its whole key, which names
    /// the compilers the line is built with: the toolchain makes them.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], as [`Toolchain::passes`] says.
    pub fn key(
        &self,
        recipes: &[Recipe],
        line: &Line,
        (environment, protocol): (&key::Environment, &Digest),
    ) -> Result<[u8; 32], Unplanned> {
        let passes = self.passes(recipes)?;
        let mut framed = Framed::new("atomos toolchain");
        framed
            .field(&environment.output)
            .field(&environment.description)
            .field(self.compiler.name.as_str().as_bytes());
        self.compiler.source.pin.keyed(&mut framed);
        framed.field(sysroot().to_string().as_bytes());
        for (planned, plan) in passes.iter().zip(placed(&passes, line)) {
            let checked = plan.check_text();
            framed
                .field(planned.recipe.name.as_str().as_bytes())
                .field(planned.pass.place.word().as_bytes())
                .field(plan.build_text().as_bytes())
                .field(checked.as_bytes())
                .field(&key::source(planned.recipe).digest);
        }
        framed
            .field(&key::line_part(line).digest)
            .field(probed().to_string().as_bytes())
            .field(protocol);
        Ok(framed.finish())
    }
}

/// A pass with its recipe and its own switches, spelled and held by the
/// recipe's build.
#[derive(Debug, Clone)]
pub struct Planned<'a> {
    /// The pass.
    pub pass: &'a Pass,
    /// Its recipe.
    pub recipe: &'a Recipe,
    /// Its own switches.
    pub switches: Vec<Switch>,
}

/// Each pass's plan, in order: the destination's links laid before the
/// first pass into it.
fn placed(passes: &[Planned<'_>], line: &Line) -> Vec<Plan> {
    let environment = [("PATH", PATH)];
    let mut laid = false;
    let mut plans = Vec::with_capacity(passes.len());
    for Planned {
        pass,
        recipe,
        switches,
    } in passes
    {
        let (prefix, destination, host) = match pass.place {
            Place::Tools => (TOOLS, None, BUILD),
            Place::Sysroot => ("", Some(SYSROOT), TARGET),
            Place::Destination => ("", Some(plan::DESTINATION), TARGET),
        };
        let placement = Placement {
            prefix,
            destination,
            machines: Some(Machines {
                build: BUILD,
                host,
                target: TARGET,
            }),
            own: pass.own,
            switches,
            make: pass.make.as_ref(),
            install: pass.install.as_ref(),
            profile: pass.place != Place::Tools,
            compiler: pass.place == Place::Tools,
            environment: &environment,
        };
        let mut planned = plan::placed(recipe, line, &placement);
        if pass.place == Place::Destination && !laid {
            planned.steps.splice(0..0, linked(&DESTINATION_LINKS));
            laid = true;
        }
        plans.push(planned);
    }
    plans
}

/// The sysroot's links, which no recipe makes.
fn sysroot() -> Plan {
    Plan {
        environment: Vec::new(),
        steps: linked(&SYSROOT_LINKS).collect(),
        outputs: Outputs::default(),
        effective: None,
        check: Vec::new(),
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
fn linked(links: &'static [(&str, &str)]) -> impl Iterator<Item = Step> {
    links.iter().map(|(path, target)| Step::Link {
        path: (*path).to_owned(),
        target: (*target).to_owned(),
    })
}

/// The proof's plan: each probe written into the build directory, built by
/// the official Clang against the destination alone, and run under the
/// destination's loader with the destination's libraries -- so that a
/// program of the line is built and runs with nothing of the environment.
fn probed() -> Plan {
    let destination = plan::DESTINATION;
    let mut steps = Vec::new();
    for (file, compiler, text) in PROBES {
        let program = format!("{}/{}", plan::BUILD, file.replace('.', "-"));
        steps.push(Step::Write {
            path: format!("{}/{file}", plan::BUILD),
            lines: text.lines().map(str::to_owned).collect(),
        });
        steps.push(Step::Run {
            directory: plan::BUILD.to_owned(),
            command: vec![
                compiler.to_owned(),
                format!("--sysroot={destination}"),
                "-fuse-ld=lld".to_owned(),
                "-O2".to_owned(),
                "-o".to_owned(),
                program.clone(),
                format!("{}/{file}", plan::BUILD),
            ],
        });
        steps.push(Step::Run {
            directory: plan::BUILD.to_owned(),
            command: vec![
                format!("{destination}/usr/lib/ld-linux-x86-64.so.2"),
                "--library-path".to_owned(),
                format!("{destination}/usr/lib"),
                program,
            ],
        });
    }
    Plan {
        environment: vec![("PATH".to_owned(), PATH.to_owned())],
        steps,
        outputs: Outputs::default(),
        effective: None,
        check: Vec::new(),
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

    /// The line's toolchain with `old`, which it holds, replaced by `new`.
    fn changed(old: &str, new: &str) -> String {
        assert!(LINE.contains(old), "{old}");
        LINE.replacen(old, new, 1)
    }

    /// Requirement: a pass is a recipe of the line, of a kind the passes
    /// build, with switches its build spells and a reason it is needed; and
    /// some pass builds what the line ships (brief gnupart, items 1 and 2). Technique: decision table, one
    /// breaker per refusal. Oracle: the refusal named, with the pass's
    /// place in the order.
    #[test]
    fn a_pass_is_a_recipe_of_the_line_with_its_reason() {
        // The image recipes too, so that one of another kind can be named.
        let mut recipes = line::toolchain_recipes().expect("the toolchain's recipes");
        recipes.extend(line::recipes().expect("the line's recipes"));
        let refused = |text: String| toolchain(&text).passes(&recipes).expect_err(&text);
        let first = "  - recipe: linux-headers\n    place: sysroot\n";
        let unknown = refused(changed(first, "  - recipe: bash\n    place: sysroot\n"));
        assert_eq!(
            atomos_error::said(&unknown),
            "pass 1 builds bash, which is no recipe of the line"
        );
        let kind = refused(changed(first, "  - recipe: openssl\n    place: sysroot\n"));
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
        for written in [
            "    make:\n      targets: [all]\n      verified_in: [Makefile:1]\n",
            "    install:\n      targets: [all]\n      verified_in: [Makefile:1]\n",
            "    own: false\n",
            "    switches:\n      - enable: x\n        verified_in: [Makefile:1]\n        reason: {row: M24.5}\n",
        ] {
            let wrong = refused(changed(first, &format!("{first}{written}")));
            assert_eq!(wrong, Unplanned::Headers { pass: 1 }, "{written}");
        }
        let in_the_tools = refused(changed(
            first,
            "  - recipe: linux-headers\n    place: tools\n",
        ));
        assert!(
            atomos_error::said(&in_the_tools).contains("pass 1 installs the kernel's headers"),
            "{}",
            atomos_error::said(&in_the_tools)
        );
        let unreasoned = refused(changed(
            "    because: \"the first C library is compiled against the kernel's interface\"\n",
            "    because: \" \"\n",
        ));
        assert_eq!(unreasoned, Unplanned::Unreasoned { pass: 1 });
        // A switch no build spells is refused as the file is read.
        let switched = atomos_yaml::read::<Toolchain>(&changed(
            "      - with: build-sysroot\n",
            "      - variable: build-sysroot\n",
        ))
        .expect_err("a variable's name is a letter or _");
        assert!(
            atomos_error::said(&switched).contains("a variable's name is a letter or _"),
            "{}",
            atomos_error::said(&switched)
        );
        // One its recipe's build cannot hold is refused with its pass.
        let symbol = refused(changed(
            "      - with: build-sysroot\n        value: /sysroot\n",
            "      - enable: build-sysroot\n        define: X\n",
        ));
        assert!(
            matches!(&symbol, Unplanned::Switch { pass: 8, .. }),
            "{symbol:?}"
        );
        assert!(
            atomos_error::said(&symbol).contains("the build's record is unread"),
            "{}",
            atomos_error::said(&symbol)
        );
        // Nor may a switch be held to a Go module's entry, which a go
        // build's set alone is.
        let module = refused(changed(
            "      - with: build-sysroot\n        value: /sysroot\n",
            "      - set: build-sysroot\n        value: /sysroot\n        module: {version: example.org/m}\n",
        ));
        assert!(
            matches!(&module, Unplanned::Switch { pass: 8, .. }),
            "{module:?}"
        );
        assert!(
            atomos_error::said(&module)
                .contains("build-sysroot: a module's version or replacement"),
            "{}",
            atomos_error::said(&module)
        );
        let unshipped = refused(LINE.replace("place: destination", "place: sysroot"));
        assert_eq!(unshipped, Unplanned::NothingShipped);
        assert!(atomos_error::said(&unshipped).contains("destination"));
        assert_eq!(
            [Place::Tools, Place::Sysroot, Place::Destination].map(Place::word),
            ["tools", "sysroot", "destination"]
        );
    }

    /// Requirement: no pass builds a recipe with an input, which the
    /// toolchain's key would not hold. Technique: one breaker, binutils
    /// given an input. Oracle: the refusal named, with the recipe.
    #[test]
    fn a_pass_s_recipe_with_an_input_is_refused() {
        let mut inputs = line::toolchain_recipes().expect("the toolchain's recipes");
        let binutils = inputs
            .iter()
            .position(|recipe| recipe.name.as_str() == "binutils")
            .expect("binutils");
        let text = format!(
            "{}inputs:\n  - link: zlib-rs\n    verified_in: [configure.ac:1]\n",
            include_str!("../data/recipes/binutils.yaml")
        );
        inputs[binutils] = crate::read("binutils", &text).expect("binutils with an input");
        let fed = toolchain(LINE)
            .passes(&inputs)
            .expect_err("a pass with an input");
        assert!(
            matches!(&fed, Unplanned::Inputs { recipe, .. } if recipe == "binutils"),
            "{fed:?}"
        );
        assert!(
            atomos_error::said(&fed).contains("which declares inputs"),
            "{}",
            atomos_error::said(&fed)
        );
    }

    /// Requirement: what the environment is asked is of a recipe a pass
    /// builds and a package it is laid with or of Debian's required set it
    /// names (brief gnupart, item 4; review of gnupart, finding 10).
    /// Technique: decision table, one breaker per refusal. Oracle: the
    /// refusal named.
    #[test]
    fn a_requirement_is_of_a_pass_and_of_a_package_laid() {
        let recipes = line::toolchain_recipes().expect("the toolchain's recipes");
        let refused = |text: String| toolchain(&text).passes(&recipes).expect_err(&text);
        let unrequired = refused(changed(
            "      recipe: glibc\n      verified_in",
            "      recipe: zlib-rs\n      verified_in",
        ));
        assert_eq!(
            atomos_error::said(&unrequired),
            "make is required by zlib-rs, which no pass builds"
        );
        let unlaid = refused(changed("    - make\n", ""));
        assert_eq!(
            atomos_error::said(&unlaid),
            "make is required in the package make, which is neither of the environment's \
             packages nor of Debian's required set it names"
        );
        // A package of the required set may be required (GNU sed, which
        // glibc's INSTALL asks for), but only one the file names.
        assert!(
            toolchain(LINE)
                .environment
                .requires
                .iter()
                .any(|requirement| requirement.package.as_str() == "sed")
        );
        let unnamed = refused(changed("  required:\n    - sed\n", "  required:\n"));
        assert_eq!(
            unnamed,
            Unplanned::Unlaid {
                tool: "sed".to_owned(),
                package: "sed".to_owned(),
            }
        );
    }
}
