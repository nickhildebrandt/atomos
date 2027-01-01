// SPDX-License-Identifier: Apache-2.0

//! A configure script of FFmpeg's design ([`super::Build::Configure`]):
//! FFmpeg's own, and libvpx's, which is "based in part on the FFmpeg
//! configure script" (`build/make/configure.sh:5@v1.17.0`). Not GNU's: it
//! is a shell script of the project's own, which takes `--enable-N[=V]`,
//! `--disable-N` and `--N=V`, refuses an option it does not know
//! (FFmpeg's `die_unknown`, `configure:4724@n9.1`; libvpx's
//! `die_unknown`, `build/make/configure.sh:239`), runs from a directory
//! apart from its source, and writes what it decided into headers and make
//! fragments of that directory -- `#define CONFIG_X 1` or `0` for every
//! option it took, on or off (FFmpeg's `print_config`,
//! `configure:890-915`; libvpx's `print_config_h`,
//! `build/make/configure.sh:423-441`), which are its record
//! ([`crate::effective::Format::Configure`]).
//!
//! What it names besides its switches:
//!
//! - **`records`**: the files of the build directory that record what it
//!   took, headers (`.h`) and make fragments (`.mak`, `.mk`);
//! - **`compiler`**: that the script is given the recipe's compilers as its
//!   own options (`--cc`, `--cxx`), where it reads no `CC` of the
//!   environment (FFmpeg's, `configure:401-403`, `4393`, `5052@n9.1`),
//!   with where it says so: its make fragment's `CC` and `CXX` held to them
//!   ([`Configure::compilers`]);
//! - **`licence`**: the definition its header records the licence of the
//!   build in, with the value it must keep (FFmpeg's `FFMPEG_LICENSE`,
//!   `configure:8623`): held, so that a component under another licence --
//!   GPL's, which turns the licence to GPL (`configure:4835`) -- fails the
//!   build;
//! - **`components`**: the component list and the build of it whose
//!   components it builds, one by one, after turning every one off
//!   (`disable: everything`; [`crate::components`]): each a switch of the
//!   build, resolved as the recipe is read with its list
//!   ([`crate::read_with`]), and the whole set held to the record.

use serde::Deserialize;

use super::{Owner, ReleasePath, Said, Switch, Unbuildable, Written};
use crate::components::ComponentList;
use crate::effective::{Requested, Unheld};
use crate::value::{Citations, Word};

/// The switch that turns every component off before the list's are turned
/// on: FFmpeg's `--disable-everything` (`configure:4698-4700@n9.1`).
pub const EVERYTHING: &str = "everything";

/// A configure build of FFmpeg's design. Its switches, in the order passed,
/// are [`super::Build::switches`]: those written, then its components',
/// once its recipe is read with its list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configure {
    pub(super) records: Vec<ReleasePath>,
    pub(super) compiler: Option<Citations>,
    pub(super) licence: Option<Licence>,
    pub(super) components: Option<Listed>,
    pub(super) switches: Vec<Switch>,
}

impl Configure {
    /// The files of the build directory that record what it took, in the
    /// order read.
    #[must_use]
    pub fn records(&self) -> &[ReleasePath] {
        &self.records
    }

    /// Where the release says its script takes the compilers as its own
    /// options; none where it reads them from the environment.
    #[must_use]
    pub fn compiler(&self) -> Option<&Citations> {
        self.compiler.as_ref()
    }

    /// What its make fragment keeps of the compilers `c` and `cxx` given it
    /// as its options, `--cc` and `--cxx`: `CC` and `CXX`, held to them
    /// (FFmpeg's `ffbuild/config.mak`, `configure:8452`, `8476-8477@n9.1`),
    /// so that a script that took another compiler fails the build; none
    /// where it is given none.
    #[must_use]
    pub fn compilers(&self, c: &str, cxx: &str) -> Vec<Requested> {
        if self.compiler.is_none() {
            return Vec::new();
        }
        [("cc", "CC", c), ("cxx", "CXX", cxx)]
            .into_iter()
            .map(|(option, variable, value)| Requested {
                switch: format!("--{option}={value}"),
                key: format!("output {variable}"),
                value: Some(value.to_owned()),
            })
            .collect()
    }

    /// The licence its header records, where it records one.
    #[must_use]
    pub fn licence(&self) -> Option<&Licence> {
        self.licence.as_ref()
    }

    /// The component list and its build, where it builds components.
    #[must_use]
    pub fn components(&self) -> Option<&Listed> {
        self.components.as_ref()
    }
}

/// The definition a configure's header records its build's licence in, and
/// the value it must keep there, as the header writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Licence {
    /// The definition: `FFMPEG_LICENSE`.
    pub define: Word,
    /// Its value, as the header writes it: `"LGPL version 2.1 or later"`.
    pub records: super::Recorded,
    /// Where the release's configure writes it.
    pub verified_in: Citations,
}

impl Licence {
    /// The entry of the record it is held to, as a plan's hold asks it.
    #[must_use]
    pub fn requested(&self) -> Requested {
        Requested {
            switch: "licence".to_owned(),
            key: format!("define {}", self.define),
            value: Some(self.records.as_str().to_owned()),
        }
    }
}

/// The component list a build's components are of, and the build of it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    /// The list, by its file's name.
    pub list: Word,
    /// The build of it.
    pub build: Word,
    /// Whether its components are the build's switches yet: false until the
    /// recipe is read with its list.
    #[serde(skip)]
    pub resolved: bool,
}

/// A configure build as the recipe writes it, before its switches are
/// spelled and held: the build's reader in `system` takes it apart into
/// [`Configure`], so it is visible there.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawConfigure {
    pub(super) records: Vec<ReleasePath>,
    #[serde(default)]
    pub(super) compiler: Option<Said>,
    #[serde(default)]
    pub(super) licence: Option<Licence>,
    #[serde(default)]
    pub(super) components: Option<Listed>,
    #[serde(default)]
    pub(super) switches: Vec<super::Written>,
}

impl Configure {
    /// Whether its records are some, each a header or a make fragment, and
    /// its components and `disable: everything` come together: the list is
    /// the build's whole only where every other component is off, and
    /// turning every one off without a list would build none; and a build
    /// of components holds its licence.
    pub(super) fn sound(&self) -> Result<(), Unbuildable> {
        if self.records.is_empty() {
            return Err(Unbuildable::Unrecorded);
        }
        if let Some(record) = self
            .records
            .iter()
            .find(|record| crate::effective::recorded(record.as_str()).is_none())
        {
            return Err(Unbuildable::RecordKind(record.to_string()));
        }
        let everything = self
            .switches
            .iter()
            .filter(|switch| switch.toggle.name().as_str() == EVERYTHING)
            .count();
        let disabled = self
            .switches
            .iter()
            .any(|switch| switch.toggle.name().as_str() == EVERYTHING && !switch.toggle.turns_on());
        if (self.components.is_some()) != (everything == 1 && disabled) {
            return Err(Unbuildable::Everything);
        }
        // A build of components one by one holds its licence too: one
        // component of another licence would change the whole library's.
        if self.components.is_some() && self.licence.is_none() {
            return Err(Unbuildable::Unlicensed);
        }
        Ok(())
    }

    /// Its components of `list`, each a switch after those written, and
    /// `disable: everything` held to the build's whole set.
    pub(super) fn resolve(&mut self, list: &ComponentList) -> Result<(), Unbuildable> {
        let Some(listed) = self.components.as_mut() else {
            return Ok(());
        };
        if listed.resolved {
            return Err(Unbuildable::Resolved(listed.list.to_string()));
        }
        let build = listed.build.as_str();
        let (Some(carried), Some(whole)) = (list.carried(build), list.effective(build)) else {
            return Err(Unbuildable::ComponentBuild(build.to_owned()));
        };
        for switch in &mut self.switches {
            if switch.toggle.name().as_str() == EVERYTHING {
                switch.held = Ok(Requested {
                    switch: switch.spelled.clone(),
                    key: COMPONENTS.to_owned(),
                    value: Some(whole.clone()),
                });
            }
        }
        // A selected component is not passed: configure turns it on itself,
        // and the whole set holds it. A class's word is always a word.
        let passed = carried
            .into_iter()
            .filter(|component| !component.selected)
            .filter_map(|component| {
                let class = Word::try_from(component.class.word().to_owned()).ok()?;
                let spelled = format!("--enable-{class}={}", component.name);
                let definition = component.class.definition(component.name.as_str());
                Some(Switch {
                    toggle: super::Toggle::Enable(class, Some(component.name.clone())),
                    verified_in: component.verified_in.clone(),
                    reason: component.reason.clone(),
                    held: Ok(Requested {
                        switch: spelled.clone(),
                        key: format!("define {definition}"),
                        value: Some("1".to_owned()),
                    }),
                    spelled,
                    derived: None,
                    module: None,
                })
            });
        self.switches.extend(passed.collect::<Vec<_>>());
        listed.resolved = true;
        Ok(())
    }
}

/// The entry of a configure's record that says every component its build
/// carries ([`crate::effective::Format::Components`]).
pub const COMPONENTS: &str = "components";

/// What `disable: everything` is held to until its recipe is read with its
/// list: nothing the record holds, said so.
pub(super) fn unlisted() -> Result<Requested, Unheld> {
    Err(Unheld::Unlisted)
}

/// The definition of a configure's header that records `name`'s option:
/// `CONFIG_` and its name in capitals, each `-` an `_` (FFmpeg's
/// `print_config`, `toupper` of the option's name, `configure:897`;
/// libvpx's, `build/make/configure.sh:430`) -- none where the name holds
/// what no C identifier does.
fn definition(name: &str) -> Option<String> {
    let symbol = format!("CONFIG_{}", name.to_ascii_uppercase().replace('-', "_"));
    crate::effective::identifier(&symbol).then_some(symbol)
}

/// What a configure switch spelled `spelled` asks of its record: the
/// definition of its own name, `1` where it turns something on and `0`
/// where off -- or the definition or the make fragment's variable it names,
/// with the value it says that keeps (`symbol`).
pub(super) fn held(
    spelled: &str,
    toggle: &super::Toggle,
    symbol: Option<super::Symbol>,
) -> Result<Requested, Unbuildable> {
    let name = || toggle.name().to_string();
    let on_or_off = || if toggle.turns_on() { "1" } else { "0" }.to_owned();
    let (key, value) = match symbol {
        None if toggle.value().is_some() => return Err(Unbuildable::ConfigureValue(name())),
        None => {
            let symbol = definition(toggle.name().as_str())
                .ok_or_else(|| Unbuildable::ConfigureSymbol(name()))?;
            (format!("define {symbol}"), on_or_off())
        }
        Some(super::Symbol::Define(define, Some(value))) => {
            (format!("define {define}"), value.as_str().to_owned())
        }
        Some(super::Symbol::Define(define, None)) => (format!("define {define}"), on_or_off()),
        Some(super::Symbol::Output(variable, value)) => {
            let value = value
                .map(|value| value.as_str().to_owned())
                .or_else(|| toggle.value().map(str::to_owned))
                .ok_or_else(|| Unbuildable::ConfigureValue(name()))?;
            (format!("output {variable}"), value)
        }
        Some(_) => return Err(Unbuildable::ConfigureSymbol(name())),
    };
    Ok(Requested {
        switch: spelled.to_owned(),
        key,
        value: Some(value),
    })
}

/// A configure's options of the build system's own: its tools, its
/// machine, its environment and the flags it adds (FFmpeg's
/// `configure:369-440@n9.1`, libvpx's
/// `build/make/configure.sh:63-110@v1.17.0`).
const OWNED: [&str; 36] = [
    "ar",
    "arch",
    "as",
    "cpu",
    "cross-prefix",
    "dep-cc",
    "env",
    "glslc",
    "glslcflags",
    "host-cc",
    "host-cflags",
    "host-cppflags",
    "host-extralibs",
    "host-ld",
    "host-ldflags",
    "host-os",
    "ld",
    "metalcc",
    "metallib",
    "nm",
    "nvcc",
    "nvccflags",
    "objcc",
    "pkg-config",
    "pkg-config-flags",
    "ranlib",
    "stdc",
    "stdcxx",
    "strip",
    "sysinclude",
    "sysroot",
    "target",
    "target-os",
    "toolchain",
    "windres",
    "x86asmexe",
];

/// Who owns `option` of a configure of FFmpeg's design: the line's
/// directories and the compilers are the plan's, its toolchain and flags
/// the profile's, its optimisation and debugging the release's own.
pub(super) fn owner(option: &str) -> Option<Owner> {
    match option {
        // Its directories follow --prefix and --libdir
        // (`configure:84-92@n9.1`): one layout.
        "prefix" | "libdir" | "bindir" | "datadir" | "docdir" | "shlibdir" | "incdir"
        | "mandir" | "pkgconfigdir" | "install-name-dir" => Some(Owner::Plan {
            passed: "--prefix and --libdir, the line's layout",
            instead: "the line's layout is one for every recipe",
        }),
        "cc" | "cxx" => Some(Owner::Plan {
            passed: "the recipe's compilers, as its compiler field says",
            instead: "a recipe names its compiler, and its configure takes it as the \
                      compiler field says",
        }),
        "optimizations" | "optflags" | "lto" | "small" | "debug" => Some(Owner::Release),
        _ if OWNED.contains(&option) || option.starts_with("extra-") => Some(Owner::BuildSystem),
        _ => None,
    }
}

/// `written`, spelled `spelled`, as a configure build of FFmpeg's design
/// takes it: held to the definition or make variable of its record it
/// decides, and `disable: everything` to the build's whole set once the
/// recipe is read with its component list.
pub(super) fn planned(written: Written, spelled: String) -> Result<Switch, Unbuildable> {
    if written.module.is_some() {
        return Err(Unbuildable::Module(written.toggle.name().to_string()));
    }
    let held = if written.toggle.name().as_str() == EVERYTHING && written.symbol.is_none() {
        unlisted()
    } else {
        Ok(held(&spelled, &written.toggle, written.symbol)?)
    };
    Ok(Switch {
        toggle: written.toggle,
        verified_in: written.verified_in,
        reason: written.reason,
        spelled,
        held,
        derived: written.derived,
        module: None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Build, Toggle};
    use crate::components;
    use crate::effective::{self, Format, Requested, Unheld};
    use crate::profile::Release;

    fn build(text: &str) -> Result<Build, atomos_yaml::Error> {
        atomos_yaml::read(text)
    }

    fn built(text: &str) -> Build {
        build(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn refused(text: &str) -> String {
        atomos_error::said(&build(text).expect_err("refused"))
    }

    /// A configure build with `more` of its fields and `switches`, each
    /// cited and reasoned.
    fn configure(more: &str, switches: &[&str]) -> String {
        let mut text = format!("configure:\n  records: [config.h, ffbuild/config.mak]\n{more}");
        text.push_str("  switches:\n");
        for switch in switches {
            text.push_str("    - ");
            text.push_str(&switch.replace('\n', "\n      "));
            text.push_str("\n      verified_in: [configure:1]\n      reason: {row: M24.23}\n");
        }
        text
    }

    fn held(build: &Build) -> Vec<(String, Result<Requested, Unheld>)> {
        build
            .switches()
            .iter()
            .map(|switch| {
                (
                    switch.spelled().to_owned(),
                    switch.held().cloned().map_err(Clone::clone),
                )
            })
            .collect()
    }

    fn asked(switch: &str, key: &str, value: &str) -> (String, Result<Requested, Unheld>) {
        (
            switch.to_owned(),
            Ok(Requested {
                switch: switch.to_owned(),
                key: key.to_owned(),
                value: Some(value.to_owned()),
            }),
        )
    }

    /// Requirement: a configure switch is spelled as FFmpeg's and libvpx's
    /// scripts take it and held to the definition their header writes for
    /// the option -- `CONFIG_<NAME>`, 1 on and 0 off, `-` an `_` -- or to the
    /// definition or make variable it names with the value it records, a
    /// `set` with its own value (FFmpeg's `print_config`,
    /// `configure:890-915@n9.1`; its `BUILDSUF`, `STRIPTYPE`). Technique:
    /// one switch of each form. Oracle: the evidence build's `config.h` and
    /// `ffbuild/config.mak`.
    #[test]
    fn a_configure_switch_is_held_to_what_its_header_writes_for_it() {
        let build = built(&configure(
            "",
            &[
                "enable: shared",
                "disable: static",
                "enable: vp9-highbitdepth",
                "disable: stripping\noutput: STRIPTYPE\nrecords: nostrip",
                "set: build-suffix\nvalue: _corpus\ndefine: BUILDSUF\nrecords: '\"_corpus\"'",
                "set: pkg-config-name\nvalue: x\noutput: PKGCONF",
                "enable: libdav1d\ndefine: CONFIG_LIBDAV1D",
            ],
        ));
        assert_eq!(
            held(&build),
            [
                asked("--enable-shared", "define CONFIG_SHARED", "1"),
                asked("--disable-static", "define CONFIG_STATIC", "0"),
                asked(
                    "--enable-vp9-highbitdepth",
                    "define CONFIG_VP9_HIGHBITDEPTH",
                    "1"
                ),
                asked("--disable-stripping", "output STRIPTYPE", "nostrip"),
                asked("--build-suffix=_corpus", "define BUILDSUF", "\"_corpus\""),
                asked("--pkg-config-name=x", "output PKGCONF", "x"),
                asked("--enable-libdav1d", "define CONFIG_LIBDAV1D", "1"),
            ]
        );
        assert_eq!(build.kind(), "configure");
        assert!(matches!(build.release(), Release::Option { .. }));
        assert_eq!(Format::of(&build), Some(Format::Configure));
        let Build::Configure(own) = &build else {
            panic!("a configure build");
        };
        assert_eq!(own.records().len(), 2);
        assert!(own.compiler().is_none() && own.licence().is_none());
        assert_eq!(own.compilers("clang", "clang++"), Vec::<Requested>::new());
        assert!(own.components().is_none() && build.unlisted().is_none());
    }

    /// Requirement: a configure build refuses what its record could not
    /// hold or its plan and profile decide: a name that makes no definition,
    /// a value held to nothing, a symbol of autoconf's, a record that is
    /// neither header nor make fragment, none, components without turning
    /// every other one off and that without them, components without a
    /// licence held, and the options of the
    /// plan, the build system and the release (decision 0399's prototype;
    /// M24.55). Technique: one breaker per refusal. Oracle: the refusals'
    /// sentences.
    #[test]
    fn a_configure_build_refuses_what_its_record_cannot_hold() {
        for (switch, says) in [
            ("enable: a.b", "is held to the definition CONFIG_<NAME>"),
            ("enable: a\nconditional: A", "a conditional, a summary line"),
            (
                "set: a\nvalue: b",
                "names the define or the make fragment's output",
            ),
            (
                "enable: a\nvalue: b",
                "names the define or the make fragment's output",
            ),
            (
                "enable: a\noutput: A",
                "names the define or the make fragment's output",
            ),
            (
                "set: a\nvalue: b\nmodule: {version: x}",
                "a module's version",
            ),
            ("set: prefix\nvalue: /opt", "the line's layout"),
            ("set: bindir\nvalue: /opt/bin", "the line's layout"),
            (
                "set: env\nvalue: CFLAGS=-O0",
                "a setting of the build system's own",
            ),
            ("set: cc\nvalue: gcc", "the recipe's compilers"),
            (
                "set: optflags\nvalue: -O2",
                "departs from its project's release",
            ),
            (
                "set: cpu\nvalue: znver4",
                "a setting of the build system's own",
            ),
            (
                "set: extra-cflags\nvalue: -O2",
                "a setting of the build system's own",
            ),
            ("set: enable-a\nvalue: b", "switches of those kinds"),
            ("with: a", "is no switch a configure build spells"),
            (
                "disable: everything",
                "exactly where it turns every other one off",
            ),
        ] {
            assert!(
                refused(&configure("", &[switch])).contains(says),
                "{switch}"
            );
        }
        let listed = "  components: {list: ffmpeg, build: image}\n";
        assert!(
            refused(&configure(listed, &["disable: static"]))
                .contains("exactly where it turns every other one off")
        );
        assert!(
            refused(&configure(listed, &["enable: everything"]))
                .contains("exactly where it turns every other one off")
        );
        assert!(
            refused(&configure(listed, &["disable: everything"]))
                .contains("holds the licence its header records")
        );
        assert!(
            refused("configure:\n  records: []\n")
                .contains("names the files of its build directory")
        );
        assert!(
            refused("configure:\n  records: [config.log]\n")
                .contains("config.log: a configure's record is a C header")
        );
        assert!(
            refused("configure:\n  records: [config.h]\n  meson: {}\n").contains("unknown field")
        );
    }

    const LIST: &str = "builds: [image, corpus]\ncomponents:\n  - decoder: vp9\n    from: \
                        image\n    purpose: VP9 playback\n    reason: {decision: \"0399\"}\n    \
                        verified_in: [a:1]\n  - bsf: vp9_superframe_split\n    from: image\n    \
                        selected: true\n    purpose: the VP9 decoder needs it\n    reason: {upstream: \
                        [configure:3313]}\n    verified_in: [configure:3313]\n  - encoder: rawvideo\n    \
                        from: corpus\n    purpose: raw references\n    reason: {decision: \"0399\"}\n    \
                        verified_in: [a:2]\n";

    /// Requirement: a build's components are its switches only once its
    /// recipe is read with its list, each passed but a selected one, and
    /// `disable: everything` is then held to the build's whole set; before,
    /// it is held to nothing and says so, and a hold of its record fails
    /// rather than passes it over (review of 2026-12-29, finding 7); a
    /// build the list does not name,
    /// or a second resolution, is refused (decision 0399, points 4 and 9;
    /// the brief's "one list, read by both"). Technique: state transition
    /// unlisted, listed, listed again. Oracle: the list's lines.
    #[test]
    fn a_build_s_components_are_its_list_s_once_it_is_read_with_it() {
        let list = components::read("ffmpeg", LIST).expect("a list");
        let text = configure(
            "  compiler: {verified_in: [configure:1]}\n  licence: {define: FFMPEG_LICENSE, \
             records: '\"LGPL version 2.1 or later\"', verified_in: [configure:8623]}\n  \
             components: {list: ffmpeg, build: corpus}\n",
            &["disable: everything"],
        );
        let mut build = built(&text);
        assert_eq!(Format::of(&build), Some(Format::Components));
        assert_eq!(
            build.unlisted().map(|listed| listed.list.as_str()),
            Some("ffmpeg")
        );
        assert_eq!(held(&build)[0].1, Err(Unheld::Unlisted));
        assert!(Unheld::Unlisted.to_string().contains("component list says"));
        let unresolved = effective::Requested::all(&build, &crate::LAYOUT);
        let refused = effective::held(&build, &unresolved, RECORD)
            .expect_err("a set no list says")
            .to_string();
        assert!(
            refused.contains(
                "--disable-everything: requested unknown until the recipe is read with its \
                 component list, effective decoder vp9, parser ac3"
            ),
            "{refused}"
        );
        build.listed(&list).expect("listed");
        assert!(build.unlisted().is_none());
        assert_eq!(
            held(&build),
            [
                asked(
                    "--disable-everything",
                    "components",
                    "bsf vp9_superframe_split, decoder vp9, encoder rawvideo"
                ),
                asked("--enable-decoder=vp9", "define CONFIG_VP9_DECODER", "1"),
                asked(
                    "--enable-encoder=rawvideo",
                    "define CONFIG_RAWVIDEO_ENCODER",
                    "1"
                ),
            ]
        );
        assert!(
            matches!(build.switches()[1].toggle(), Toggle::Enable(class, Some(_)) if class.as_str() == "decoder")
        );
        let Build::Configure(own) = &build else {
            panic!("a configure build");
        };
        assert!(own.compiler().is_some());
        assert_eq!(
            own.compilers("clang", "clang++"),
            [
                Requested {
                    switch: "--cc=clang".to_owned(),
                    key: "output CC".to_owned(),
                    value: Some("clang".to_owned()),
                },
                Requested {
                    switch: "--cxx=clang++".to_owned(),
                    key: "output CXX".to_owned(),
                    value: Some("clang++".to_owned()),
                },
            ]
        );
        let licence = own.licence().expect("a licence").requested();
        assert_eq!(licence.key, "define FFMPEG_LICENSE");
        let all = effective::Requested::all(&build, &crate::LAYOUT);
        assert_eq!(all[0], licence);
        assert!(
            build
                .listed(&list)
                .expect_err("twice")
                .to_string()
                .contains("already")
        );
        let mut pool = built(&text.replace("build: corpus", "build: pool"));
        assert!(
            pool.listed(&list)
                .expect_err("unlisted build")
                .to_string()
                .contains("pool: no build")
        );
        let mut meson = built("meson: {}\n");
        assert!(meson.unlisted().is_none() && meson.listed(&list).is_ok());
        let mut alone = built(&configure("", &["enable: a"]));
        assert!(alone.unlisted().is_none() && alone.listed(&list).is_ok());
    }

    const RECORD: &str = "==> config.h <==\n/* Automatically generated */\n#ifndef FFMPEG_CONFIG_H\n\
                          #define FFMPEG_CONFIG_H\n#define FFMPEG_LICENSE \"LGPL version 2.1 or \
                          later\"\n#define CONFIG_SHARED 1\n#define CONFIG_STATIC 0\n#define \
                          CONFIG_FRAME_THREAD_ENCODER 1\n/* a comment\n   \
                          of two lines */\n#define F(x) x\n#endif /* FFMPEG_CONFIG_H */\n\n==> \
                          config_components.h <==\n#ifndef FFMPEG_CONFIG_COMPONENTS_H\n#define \
                          CONFIG_VP9_DECODER 1\n#define CONFIG_H264_DECODER 0\n#define \
                          CONFIG_AC3_PARSER 1\n#define CONFIG_V4L2_INDEV 0\n#endif\n\n==> ffbuild/config.mak <==\n# \
                          Automatically \
                          generated\nifndef FFMPEG_CONFIG_MAK\nSTRIPTYPE=nostrip\n!CONFIG_SWSCALE=yes\n\
                          CFLAGS-ffplay=\nSRC_PATH:=x\nendif # FFMPEG_CONFIG_MAK\n\n==> config.mk <==\n\
                          ALL_TARGETS += libs\nALL_TARGETS += examples\nEMPTY=\nEMPTY += a\n\
                          TOOLCHAIN := x\nDIST_DIR?=y\n";

    /// Requirement: a configure's record is read as its files say it --
    /// every definition of a header, every plain assignment of a make
    /// fragment, and with a component list the set of every component its
    /// header of components defines as 1 (one of a class no list names, an
    /// `indev`, by its definition), not an option named like one
    /// (`CONFIG_FRAME_THREAD_ENCODER`) -- and a line a header cannot hold as one value,
    /// a line before any file, or a file of neither kind is refused at its
    /// line. Technique: one record of every line's kind; one breaker per
    /// refusal. Oracle: the evidence build's `config.h`,
    /// `config_components.h` and `ffbuild/config.mak`, abridged.
    #[test]
    fn a_configure_s_record_is_read_as_its_headers_and_fragments_say_it() {
        let read = Format::Configure.read(RECORD).expect("read");
        let entry = |key: &str| read.entries.get(key).map(String::as_str);
        assert_eq!(entry("define FFMPEG_CONFIG_H"), Some(""));
        assert_eq!(
            entry("define FFMPEG_LICENSE"),
            Some("\"LGPL version 2.1 or later\"")
        );
        assert_eq!(entry("define CONFIG_STATIC"), Some("0"));
        assert_eq!(entry("define F(x)"), Some("x"));
        assert_eq!(entry("output STRIPTYPE"), Some("nostrip"));
        assert_eq!(entry("output !CONFIG_SWSCALE"), Some("yes"));
        assert_eq!(entry("output CFLAGS-ffplay"), None);
        assert_eq!(entry("output ALL_TARGETS"), Some("libs examples"));
        assert_eq!(entry("output EMPTY"), Some("a"));
        assert_eq!(entry("output TOOLCHAIN"), None);
        assert_eq!(entry("output DIST_DIR"), None);
        assert_eq!(entry("components"), None);
        let listed = Format::Components.read(RECORD).expect("read");
        assert_eq!(
            listed.entries.get("components").map(String::as_str),
            Some("decoder vp9, parser ac3")
        );
        let device = RECORD.replace("CONFIG_V4L2_INDEV 0", "CONFIG_V4L2_INDEV 1");
        let listed = Format::Components.read(&device).expect("read");
        assert_eq!(
            listed.entries.get("components").map(String::as_str),
            Some("decoder vp9, parser ac3, CONFIG_V4L2_INDEV")
        );
        let alone = "==> config_components.h <==\n#define CONFIG_V4L2_INDEV 1\n";
        let listed = Format::Components.read(alone).expect("read");
        assert_eq!(
            listed.entries.get("components").map(String::as_str),
            Some("CONFIG_V4L2_INDEV")
        );
        for (record, line, says) in [
            ("#define A 1\n", 1, "before the first file's heading"),
            (
                "==> config.log <==\n",
                1,
                "a C header (.h) or a make fragment",
            ),
            (
                "==> config.h <==\n#if A\n",
                2,
                "a header's line is a comment",
            ),
            (
                "==> config.h <==\n#ifndef A-B\n",
                2,
                "a header's line is a comment",
            ),
            (
                "==> config.h <==\n#define 1A\n",
                2,
                "a header's line is a comment",
            ),
        ] {
            let refused = Format::Configure.read(record).expect_err("refused");
            assert_eq!(refused.line, line, "{record}");
            assert!(refused.to_string().contains(says), "{record}");
        }
        assert_eq!(
            Format::Configure.to_string(),
            "configure's headers and make fragments"
        );
        assert!(
            Format::Components
                .to_string()
                .ends_with("with its components")
        );
        let differ = effective::held_to(
            Format::Configure,
            &[
                Requested {
                    switch: "--enable-a".to_owned(),
                    key: "define CONFIG_A".to_owned(),
                    value: Some("1".to_owned()),
                },
                Requested {
                    switch: "--disable-b".to_owned(),
                    key: "define FFMPEG_CONFIG_H".to_owned(),
                    value: None,
                },
            ],
            RECORD,
        )
        .expect_err("differs")
        .to_string();
        assert!(
            differ.contains("--enable-a: requested 1, effective not defined"),
            "{differ}"
        );
        assert!(
            differ.contains("--disable-b: requested not defined, effective defined as nothing"),
            "{differ}"
        );
    }
}
