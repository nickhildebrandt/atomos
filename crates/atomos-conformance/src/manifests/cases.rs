// SPDX-License-Identifier: Apache-2.0

//! The cases of the rule over a manifest's shape ([`super::MANIFEST_SHAPE`]):
//! the trees it must find, each with the findings it must make of it, and
//! the trees it must pass.

use super::CONTRIBUTING;
use crate::{Breaker, Case, Cases, Expected};

/// A member manifest of the shape §5d rule 2 asks, its description its row's.
pub(super) const SHAPED: (&str, &str) = (
    "crates/atomos-a/Cargo.toml",
    "[package]\nname = \"atomos-a\"\npublish.workspace = true\ndescription = \"One\"\n\n[[bin]]\nname = \"a\"\n\n[dependencies]\nalpha = { workspace = true }\nbeta = { workspace = true }\n\n[lints]\nworkspace = true\n",
);

/// The book whose table holds atomos-a's sentence.
pub(super) const SENTENCE: (&str, &str) = (
    CONTRIBUTING,
    "# Contributing\n\n## §5 Workspace\n\n| `atomos-a` | One |\n",
);

/// The trees [`super::MANIFEST_SHAPE`] must find.
pub(super) const SHAPE_BREAKERS: &[Breaker] = &[
    Breaker {
        name: "a description that is not the table's sentence",
        files: &[
            SENTENCE,
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\ndescription = \"Another\"\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "the description \"Another\" is not the sentence of the table of",
        }]),
    },
    Breaker {
        name: "no description where the table has a sentence",
        files: &[
            SENTENCE,
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "the description \"\" is not the sentence of the table of",
        }]),
    },
    Breaker {
        name: "publish not inherited",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish = false\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "publish is not inherited from [workspace.package]",
        }]),
    },
    Breaker {
        name: "dependencies out of order",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[dependencies]\nbeta = { workspace = true }\nalpha = { workspace = true }\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "[dependencies] lists alpha after beta, out of order",
        }]),
    },
    Breaker {
        name: "a section §5d rule 2 does not name",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[badges]\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 5,
            says: "[badges] is not one of the sections",
        }]),
    },
    Breaker {
        name: "the Debian package's section in another crate",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.deb]\nassets = []\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 5,
            says: "is the Debian package, and that is atomos-cli alone",
        }]),
    },
    Breaker {
        name: "a program an image carries without atomos-version",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\nalpha = { workspace = true }\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        }]),
    },
    Breaker {
        name: "a command line installed without atomos-version",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nhost = \"command-line\"\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        }]),
    },
    Breaker {
        name: "a program linking the kit whose main is its own",
        files: &[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn main() {\n    println!(\"a\");\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        }]),
    },
    Breaker {
        name: "a program linking the kit whose application is another module's",
        files: &[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
            ),
            (
                "crates/atomos-a/src/application.rs",
                "use other::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    PROGRAM.run(application)\n}\n\nfn application() -> adw::Application {\n    program::application(&PROGRAM, flags())\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        }]),
    },
    Breaker {
        name: "a program run by the kit's Program whose application is its own",
        files: &[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
            ),
            (
                "crates/atomos-a/src/application.rs",
                "use atomos_desktop_kit::program::Program;\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    PROGRAM.run(application)\n}\n\nfn application() -> adw::Application {\n    adw::Application::builder().build()\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        }]),
    },
    Breaker {
        name: "a program whose kit's application is made in a function its start never calls",
        files: &[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
            ),
            (
                "crates/atomos-a/src/application.rs",
                "use atomos_desktop_kit::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    PROGRAM.run(|| adw::Application::builder().build())\n}\n\nfn application() -> adw::Application {\n    program::application(&PROGRAM, flags())\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        }]),
    },
    Breaker {
        name: "a program whose start reaches the kit's application past the calls the rule follows",
        files: &[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
            ),
            (
                "crates/atomos-a/src/application.rs",
                "use atomos_desktop_kit::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    first()\n}\n\nfn first() -> glib::ExitCode {\n    second()\n}\n\nfn second() -> glib::ExitCode {\n    third()\n}\n\nfn third() -> glib::ExitCode {\n    fourth()\n}\n\nfn fourth() -> glib::ExitCode {\n    application().run()\n}\n\nfn application() -> adw::Application {\n    program::application(&PROGRAM, flags())\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 0,
            says: "atomos-a builds a program an image carries or a command line installed and does not depend on atomos-version; its start was followed through 4 functions of its own without reaching the kit's program::application, and calls more",
        }]),
    },
    Breaker {
        name: "the program's facts after its dependencies",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[dependencies]\natomos-version = { workspace = true }\n\n[package.metadata.atomos]\nrole = \"app\"\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 8,
            says: "[package.metadata.atomos] comes after [dependencies]",
        }]),
    },
    Breaker {
        name: "the domain's declaration after the Debian package",
        files: &[(
            "crates/atomos-cli/Cargo.toml",
            "[package]\nname = \"atomos-cli\"\npublish.workspace = true\n\n[package.metadata.deb]\nassets = []\n\n[package.metadata.atomos]\ndomain = \"cli\"\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-cli/Cargo.toml",
            line: 8,
            says: "[package.metadata.atomos] comes after [package.metadata.deb]",
        }]),
    },
    Breaker {
        name: "sections out of order",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 8,
            says: "[dependencies] comes after [lints]",
        }]),
    },
];

/// The trees [`super::MANIFEST_SHAPE`] must pass.
pub(super) const SHAPE_PASSERS: &[Case] = &[
    Case {
        name: "a manifest of the shape, its description the table's",
        files: &[SENTENCE, SHAPED],
        links: &[],
    },
    Case {
        name: "a program an image carries, its facts first, linking atomos-version",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[[bin]]\nname = \"a\"\n\n[dependencies]\natomos-version = { workspace = true }\n",
        )],
        links: &[],
    },
    Case {
        name: "a command line linking atomos-version renamed",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nhost = \"command-line\"\n\n[dependencies]\nversion = { package = \"atomos-version\", workspace = true }\n",
        )],
        links: &[],
    },
    Case {
        name: "a program linking the kit, run by its Program, its application the kit's",
        files: &[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
            ),
            (
                "crates/atomos-a/src/application.rs",
                "use atomos_desktop_kit::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    run_with(&READER)\n}\n\npub fn run_with(reader: &Reader) -> glib::ExitCode {\n    let code = PROGRAM.run(|| application(reader));\n    code\n}\n\nfn application(reader: &Reader) -> adw::Application {\n    let application = program::application(&PROGRAM, flags());\n    application\n}\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a program linking the kit whose Program runs the function it is handed by name",
        files: &[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
            ),
            (
                "crates/atomos-a/src/application.rs",
                "use atomos_desktop_kit::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    PROGRAM.run(application)\n}\n\npub fn application() -> adw::Application {\n    made(flags())\n}\n\nfn made(flags: gio::ApplicationFlags) -> adw::Application {\n    program::application(&PROGRAM, flags)\n}\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a program linking the kit that runs the kit's application with its own arguments",
        files: &[
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
            ),
            (
                "crates/atomos-a/src/application.rs",
                "use atomos_desktop_kit::program::Program;\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    match arguments() {\n        Ok(given) => application().run_with_args(&given),\n        Err(_) => glib::ExitCode::FAILURE,\n    }\n}\n\nfn application() -> adw::Application {\n    atomos_desktop_kit::program::application(&PROGRAM, flags())\n}\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a tool of the workspace's own, which need not link atomos-version",
        files: &[(
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nhost = \"tool\"\n",
        )],
        links: &[],
    },
    Case {
        name: "atomos-cli with its domain and its Debian package",
        files: &[(
            "crates/atomos-cli/Cargo.toml",
            "[package]\nname = \"atomos-cli\"\npublish.workspace = true\n\n[package.metadata.atomos]\ndomain = \"cli\"\n\n[package.metadata.deb]\nassets = []\n\n[[test]]\nname = \"t\"\n\n[features]\n",
        )],
        links: &[],
    },
];
