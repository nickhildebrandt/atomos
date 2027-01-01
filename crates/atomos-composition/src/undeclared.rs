// SPDX-License-Identifier: Apache-2.0

//! The loads no metadata declares, written once with their causes: the
//! derivation `undeclared` of decision 0264's grammar (roadmap M15.63).
//!
//! A library that opens another by `dlopen` and says so nowhere -- in no
//! `DT_NEEDED`, no `.note.dlopen`, no registry -- is a need no reader finds.
//! Each such load the base's libraries make is a row of [`UNDECLARED`]: the
//! library that loads, by its soname or, where it has none, its file below
//! the libraries' directory; what it loads, likewise; whether it bears the
//! absence; and the cause, with the upstream lines it is read from, as the
//! edge's evidence. A row is a fact of an upstream's source at the release
//! its cause names, current on 2026-12-25, and is held to the base's
//! recipe of that upstream when one pins it (roadmap M15.63's waits).

use atomos_graph::{Relation, Strength};
use atomos_objects::{NormalPath, Unspelled};

use crate::node::{File, Interface, Node};
use crate::reason::{Derivation, Reason};
use crate::record::Builder;

/// A library a row names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Library {
    /// By its soname (`DT_SONAME`), as `dlopen` is handed it.
    Soname(&'static str),
    /// By its file below the libraries' directory: a plugin with no
    /// soname, or a file `dlopen` is handed by its path.
    Below(&'static str),
}

/// One load no metadata declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Load {
    /// The library that loads.
    pub loader: Library,
    /// What it loads.
    pub loads: Library,
    /// `Hard` where the loader fails without it, `Soft` where it goes on.
    pub strength: Strength,
    /// Why, with the upstream's lines.
    pub cause: &'static str,
}

/// Every load of the base's libraries no metadata declares.
pub const UNDECLARED: [Load; 7] = [
    Load {
        loader: Library::Soname("libtss2-tctildr.so.0"),
        loads: Library::Soname("libtss2-tcti-device.so.0"),
        strength: Strength::Soft,
        cause: "tpm2-tss 4.2.3: given no TCTI, the loader tries its default list by dlopen -- \
                default, tabrmd, device on /dev/tpmrm0, swtpm, mssim -- and atomos reaches \
                the TPM through the kernel's resource manager, the device TCTI \
                (src/tss2-tcti/tctildr-dl.c:27-63, :241-251)",
    },
    Load {
        loader: Library::Soname("libtss2-esys.so.0"),
        loads: Library::Soname("libtss2-tcti-device.so.0"),
        strength: Strength::Soft,
        cause: "tpm2-tss 4.2.3: ESYS is built with the TCTI loader's own default list, which \
                Esys_Initialize without a TCTI tries (Makefile.am:626-636, \
                src/tss2-esys/esys_context.c:71-74, src/tss2-tcti/tctildr-dl.c:27-63)",
    },
    Load {
        loader: Library::Below("gstreamer-1.0/libgstsoup.so"),
        loads: Library::Soname("libsoup-3.0.so.0"),
        strength: Strength::Soft,
        cause: "gst-plugins-good 1.28.10: the soup plugin opens libsoup 3 by dlopen, and \
                registers no element without it (ext/soup/gstsouploader.c:45-46, :216-342; \
                gstsoupelement.c:59-63)",
    },
    Load {
        loader: Library::Below("gstreamer-1.0/libgstadaptivedemux2.so"),
        loads: Library::Soname("libsoup-3.0.so.0"),
        strength: Strength::Soft,
        cause: "gst-plugins-good 1.28.10: adaptivedemux2 is built with the soup plugin's \
                loader, which opens libsoup 3 by dlopen (ext/soup/gstsouploader.c:26-32, \
                :216-342)",
    },
    Load {
        loader: Library::Soname("libpipewire-0.3.so.0"),
        loads: Library::Below("spa-0.2/support/libspa-support.so"),
        strength: Strength::Hard,
        cause: "PipeWire 1.6.12: every loop and the system's support plugins are made by \
                SPA's support library, which pw_init opens by dlopen, and no context is \
                made without it (src/pipewire/pipewire.c:532-535, src/pipewire/loop.c:61-95)",
    },
    Load {
        loader: Library::Soname("libpipewire-0.3.so.0"),
        loads: Library::Below("spa-0.2/support/libspa-dbus.so"),
        strength: Strength::Soft,
        cause: "PipeWire 1.6.12: a context opens SPA's D-Bus support unless support.dbus is \
                false, and only warns where it cannot (src/pipewire/context.c:534-552)",
    },
    Load {
        loader: Library::Soname("libpipewire-0.3.so.0"),
        loads: Library::Below("spa-0.2/support/libspa-journal.so"),
        strength: Strength::Soft,
        cause: "PipeWire 1.6.12: pw_init opens SPA's journal logger where the log goes to \
                the journal, and logs to the standard error without it \
                (src/pipewire/pipewire.c:446-470)",
    },
];

impl Library {
    /// Whether it is the library a file is: by `soname`, the file's own,
    /// or by `below`, its path below the libraries' directory.
    #[must_use]
    pub fn is(self, soname: Option<&str>, below: Option<&str>) -> bool {
        match self {
            Self::Soname(name) => soname == Some(name),
            Self::Below(path) => below == Some(path),
        }
    }

    /// The interface it is, below `libraries`, the libraries' directory.
    fn interface(self, libraries: &str) -> Result<Interface, Unnamed> {
        match self {
            Self::Soname(name) => Ok(Interface::Soname(name.to_owned())),
            Self::Below(path) => {
                let text = format!("{libraries}/{path}");
                NormalPath::read(&text)
                    .map(Interface::Path)
                    .map_err(|cause| Unnamed { text, cause })
            }
        }
    }
}

atomos_error::error! {
    /// A row's file below the libraries' directory that makes no path of the
    /// tree: the text it makes, and why it is none.
    #[error("{text:?} makes no path of the tree")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unnamed {
        /// The text the libraries' directory and the row's file make.
        pub text: String,
        /// Why it is no path.
        #[source]
        pub cause: Unspelled,
    }
}

/// Draws the loads of `file` -- whose own soname is `soname` and whose path
/// below `libraries`, the libraries' directory, is `below` -- that no
/// metadata declares into `builder`: one edge for each row it loads by,
/// with the row's cause as its evidence. The number of edges drawn.
///
/// # Errors
///
/// [`Unnamed`] where `libraries` and a row's file make no path.
pub fn draw(
    file: &File,
    soname: Option<&str>,
    below: Option<&str>,
    libraries: &str,
    builder: &mut Builder,
) -> Result<usize, Unnamed> {
    let mut drawn = 0;
    for load in UNDECLARED
        .iter()
        .filter(|load| load.loader.is(soname, below))
    {
        let from = Node::File(file.clone());
        let to = Node::Interface(load.loads.interface(libraries)?);
        builder.node(from.clone()).node(to.clone()).edge(
            from,
            Relation::Requires(load.strength),
            to,
            Reason {
                derivation: Derivation::Undeclared,
                evidence: load.cause.to_owned(),
            },
        );
        drawn += 1;
    }
    Ok(drawn)
}

#[cfg(test)]
mod tests {
    use atomos_graph::{Relation, Strength};
    use atomos_objects::TreePath;

    use super::{Library, UNDECLARED, draw};
    use crate::node::{Component, File, Node, Package, Tree};
    use crate::reason::{Derivation, Reason};
    use crate::record::Builder;

    /// A file of the system tree, which a package lists.
    fn file(path: &str, builder: &mut Builder) -> File {
        let file = File {
            tree: Tree::System,
            path: TreePath::read(path).expect("a path"),
        };
        let package = Node::Component(Component::Debian(Package {
            name: "base".to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
        }));
        builder
            .node(package.clone())
            .node(Node::File(file.clone()))
            .edge(
                package,
                Relation::Contains,
                Node::File(file.clone()),
                Reason {
                    derivation: Derivation::Listed,
                    evidence: String::new(),
                },
            );
        file
    }

    /// Verifies: REQ-IMAGE-335. Technique: partition. Oracle: specification.
    /// Every row draws, from the library that loads, the edge the grammar
    /// admits for `undeclared` -- to a soname or to a path below the
    /// libraries' directory, at the row's strength --, with its cause as the
    /// evidence the derivation needs; a library no row names draws none.
    /// Held to: decision 0264's row `undeclared`, the upstream lines each
    /// cause cites.
    #[test]
    fn every_undeclared_load_is_drawn_with_its_cause() {
        let mut builder = Builder::new();
        let drawn = [
            (
                "/usr/lib/libtss2-tctildr.so.0.0.0",
                Some("libtss2-tctildr.so.0"),
                None,
            ),
            (
                "/usr/lib/libtss2-esys.so.0.0.0",
                Some("libtss2-esys.so.0"),
                None,
            ),
            (
                "/usr/lib/gstreamer-1.0/libgstsoup.so",
                None,
                Some("gstreamer-1.0/libgstsoup.so"),
            ),
            (
                "/usr/lib/gstreamer-1.0/libgstadaptivedemux2.so",
                None,
                Some("gstreamer-1.0/libgstadaptivedemux2.so"),
            ),
            (
                "/usr/lib/libpipewire-0.3.so.0.1612.0",
                Some("libpipewire-0.3.so.0"),
                None,
            ),
            ("/usr/lib/libc.so.6", Some("libc.so.6"), None),
        ]
        .map(|(path, soname, below)| {
            let file = file(path, &mut builder);
            draw(&file, soname, below, "/usr/lib", &mut builder).expect("spelled")
        });
        assert_eq!(drawn, [1, 1, 1, 1, 3, 0]);
        let composition = builder.build().expect("the grammar admits every row");
        let graph = composition.graph();
        let edges: Vec<String> = graph
            .nodes()
            .flat_map(|at| {
                graph
                    .dependencies(at)
                    .map(|step| format!("{} {} {}", step.from, step.relation, step.to))
                    .collect::<Vec<_>>()
            })
            .collect();
        for edge in [
            "file:system:/usr/lib/libtss2-tctildr.so.0.0.0 wants interface:soname:libtss2-tcti-device.so.0",
            "file:system:/usr/lib/gstreamer-1.0/libgstsoup.so wants interface:soname:libsoup-3.0.so.0",
            "file:system:/usr/lib/libpipewire-0.3.so.0.1612.0 requires \
             interface:path:/usr/lib/spa-0.2/support/libspa-support.so",
            "file:system:/usr/lib/libpipewire-0.3.so.0.1612.0 wants \
             interface:path:/usr/lib/spa-0.2/support/libspa-journal.so",
        ] {
            assert!(
                edges.iter().any(|drawn| drawn == edge),
                "{edge}\nin\n{edges:#?}"
            );
        }
        assert!(UNDECLARED.iter().all(|load| !load.cause.is_empty()));
        assert!(Library::Soname("a.so.1").is(Some("a.so.1"), None));
        assert!(!Library::Below("a.so").is(Some("a.so"), None));
        assert_eq!(
            UNDECLARED
                .iter()
                .filter(|load| load.strength == Strength::Hard)
                .count(),
            1
        );
    }
}
