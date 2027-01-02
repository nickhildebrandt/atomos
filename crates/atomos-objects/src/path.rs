// SPDX-License-Identifier: Apache-2.0

//! A path inside an artefact's tree, in its one spelling.

use std::fmt;

/// An absolute path inside a tree, in its one spelling: it starts with
/// `/`, and no component of it is empty, `.` or `..` -- no `//`, no trailing
/// `/` but the root's own. It holds no control character, so that a line
/// of text holds it whole.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreePath(String);

atomos_error::error! {
    /// Why a text is no [`TreePath`]: what is wrong with it, never the text,
    /// which may be a secret written in the wrong place (C-SECRET-1): the
    /// reader that read it says where.
    #[error("the text is no absolute path in its one spelling: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unspelled {
        /// What is wrong with it.
        pub why: &'static str,
    }
}

impl TreePath {
    /// The path `text` spells.
    ///
    /// # Errors
    ///
    /// [`Unspelled`] for a text that is not absolute, has an empty, `.` or
    /// `..` component or a trailing `/`, or holds a control character.
    pub fn read(text: &str) -> Result<Self, Unspelled> {
        let refused = |why| Unspelled { why };
        let Some(rest) = text.strip_prefix('/') else {
            return Err(refused("it does not start with /"));
        };
        if text.chars().any(char::is_control) {
            return Err(refused("it holds a control character"));
        }
        if !rest.is_empty()
            && rest
                .split('/')
                .any(|component| matches!(component, "" | "." | ".."))
        {
            return Err(refused("a component is empty, . or .."));
        }
        Ok(Self(text.to_owned()))
    }

    /// The path's text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// The path a caller built of parts each of which holds no `/`, is
    /// neither empty, `.` nor `..` and holds no control character, joined
    /// below an absolute path in its one spelling: a path in its one
    /// spelling by construction, which the composition builds a link's or
    /// a drop-in's path of from names the vocabulary validated. A text
    /// [`TreePath::read`] would refuse breaks that contract, and a test
    /// build says so at once.
    #[must_use]
    pub fn built(text: String) -> Self {
        debug_assert!(
            Self::read(&text).is_ok(),
            "{text} is no path in its one spelling"
        );
        Self(text)
    }
}

impl fmt::Display for TreePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A link of the root ([`ROOT_LINKS`]): where it lies, and the target it
/// holds, relative to the directory that holds it, as the link is laid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootLink {
    /// Where it lies, from the root: `/lib64`.
    pub path: &'static str,
    /// What it holds: `usr/lib`.
    pub target: &'static str,
}

impl RootLink {
    /// The directory it leads to, from the root: its target read from the
    /// directory that holds it (`/usr/lib64` holds `lib`, and leads to
    /// `/usr/lib`).
    #[must_use]
    pub fn directory(&self) -> String {
        let holder = self.path.rsplit_once('/').map_or("", |(holder, _)| holder);
        format!("{holder}/{}", self.target)
    }
}

/// The root's links, the one table of them (study systemdfirst, row 16;
/// decision 0300): the image laid from the line's recipes lays them
/// (`atomos_engine::base::lay`), the toolchain's destination is laid with
/// them under its place (`atomos_recipe::toolchain`), and a path of the
/// system tree is keyed through them ([`NormalPath`]). Debian's merged
/// `/usr` (DEP 17) -- `/bin`, `/sbin` and `/lib` into `/usr` -- and the
/// line's one library directory under the names x86-64's ABI gives it:
/// `/lib64`, where every dynamic program names its loader
/// (`/lib64/ld-linux-x86-64.so.2`), and `/usr/lib64`, where Clang's driver
/// looks for the C library's start files and GCC's runtime libraries lie
/// (glibc's recipe: "Its libraries in /usr/lib, one directory, not
/// x86-64's /lib64"). Of systemd's table of a root's links
/// (`base_filesystem_create`, v263 `src/shared/base-filesystem.c:39-85`),
/// which it lays only in its own switch-root, nspawn and `RootDirectory=`
/// and atomos-init does not (decision 0009), its rows `bin`, `lib`, `sbin`
/// and x86-64's `lib64` lead where these do -- held by the test of the
/// laid base that reads that table from the systemd recipe's source.
pub const ROOT_LINKS: [RootLink; 5] = [
    RootLink {
        path: "/bin",
        target: "usr/bin",
    },
    RootLink {
        path: "/sbin",
        target: "usr/sbin",
    },
    RootLink {
        path: "/lib",
        target: "usr/lib",
    },
    RootLink {
        path: "/lib64",
        target: "usr/lib",
    },
    RootLink {
        path: "/usr/lib64",
        target: "lib",
    },
];

/// The link of [`ROOT_LINKS`] `text` lies below, with what lies below it
/// there: `/lib64/x` is `x` below `/lib64`.
fn below_a_link(text: &str) -> Option<(&'static RootLink, &str)> {
    ROOT_LINKS.iter().find_map(|link| {
        text.strip_prefix(link.path)
            .and_then(|rest| rest.strip_prefix('/'))
            .map(|rest| (link, rest))
    })
}

/// A path of the system tree as an object or an interface is keyed by: a
/// [`TreePath`] in the one spelling the root's links give it, so that
/// two spellings of one file are one key (the review's finding D2). A path
/// below a link of [`ROOT_LINKS`] is held below the directory it leads to
/// (`/lib/x` is `/usr/lib/x`, `/lib64/x` and `/usr/lib64/x` are
/// `/usr/lib/x`); the links themselves stay what they are, each an entry
/// of its own. No link's directory lies below another link, so one step
/// is the whole of it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormalPath(TreePath);

impl NormalPath {
    /// The path `text` spells, in its normal form.
    ///
    /// # Errors
    ///
    /// [`Unspelled`] for a text that is no [`TreePath`].
    pub fn read(text: &str) -> Result<Self, Unspelled> {
        TreePath::read(text).map(Self::from)
    }

    /// The path.
    #[must_use]
    pub fn path(&self) -> &TreePath {
        &self.0
    }

    /// The path's text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.0.text()
    }

    /// The link of [`ROOT_LINKS`] this path is, where it is one.
    #[must_use]
    pub fn link(&self) -> Option<&'static RootLink> {
        ROOT_LINKS.iter().find(|link| link.path == self.text())
    }

    /// The directory this path leads to: a link of [`ROOT_LINKS`] the
    /// directory it leads to (`/lib64` leads to `/usr/lib`), any other path
    /// itself. What lies below a link lies below its directory, so two
    /// subtrees meet where the directories they lead to do.
    #[must_use]
    pub fn led_to(&self) -> Self {
        match self.link() {
            Some(link) => Self(TreePath::built(link.directory())),
            None => self.clone(),
        }
    }

    /// Whether this path is `prefix` or lies below it, component by
    /// component: `/etc/x` lies below `/etc`, `/etcetera` does not; below a
    /// link of [`ROOT_LINKS`], where every path is held below the
    /// directory it leads to, `/usr/lib/x` lies below `/lib` and below
    /// `/lib64`.
    #[must_use]
    pub fn within(&self, prefix: &Self) -> bool {
        let text = self.text();
        let below = |prefix: &str| {
            prefix == "/"
                || text == prefix
                || text
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        below(prefix.text()) || prefix.link().is_some_and(|link| below(&link.directory()))
    }
}

impl From<TreePath> for NormalPath {
    fn from(path: TreePath) -> Self {
        match below_a_link(path.text()) {
            Some((link, rest)) => Self(TreePath::built(format!("{}/{rest}", link.directory()))),
            None => Self(path),
        }
    }
}

impl fmt::Display for NormalPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::{NormalPath, TreePath, Unspelled};

    fn normal(text: &str) -> NormalPath {
        NormalPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-RESOURCE-1. Technique: metamorphic -- a path and its
    /// merged-`/usr` spelling. Oracle: relation (one path).
    #[test]
    fn a_path_below_a_link_of_the_merged_usr_is_held_below_usr() {
        // Metamorphic: `/lib/x` and `/usr/lib/x` are one file in a merged
        // `/usr` (DEP 17), and so are `/lib64/x`, `/usr/lib64/x` and
        // `/usr/lib/x` in the root's one library directory, so one key; the
        // links themselves, and a name that merely starts like one, stay.
        // Oracle: the root's links.
        for (text, held) in [
            ("/lib/x", "/usr/lib/x"),
            ("/usr/lib/x", "/usr/lib/x"),
            ("/bin/sh", "/usr/bin/sh"),
            ("/sbin/init", "/usr/sbin/init"),
            (
                "/lib64/ld-linux-x86-64.so.2",
                "/usr/lib/ld-linux-x86-64.so.2",
            ),
            (
                "/usr/lib64/ld-linux-x86-64.so.2",
                "/usr/lib/ld-linux-x86-64.so.2",
            ),
            ("/lib", "/lib"),
            ("/bin", "/bin"),
            ("/lib64", "/lib64"),
            ("/usr/lib64", "/usr/lib64"),
            ("/library/x", "/library/x"),
            ("/lib64x/y", "/lib64x/y"),
            ("/usr/lib64x/y", "/usr/lib64x/y"),
            ("/etc/lib/x", "/etc/lib/x"),
            ("/", "/"),
        ] {
            let path = normal(text);
            assert_eq!(
                (path.text(), path.to_string().as_str(), path.path().text()),
                (held, held, held),
                "{text}"
            );
        }
        assert_eq!(
            NormalPath::read("lib/x"),
            Err(Unspelled {
                why: "it does not start with /"
            })
        );
    }

    /// Verifies: REQ-RESOURCE-15. Technique: partition: the prefix itself,
    /// below it, a sibling sharing its first characters, above it, the
    /// root, and a link of the root and what it leads to. Oracle:
    /// specification (a path's components; the root's links).
    #[test]
    fn a_path_lies_within_a_prefix_by_its_components() {
        let etc = normal("/etc");
        for (text, within) in [
            ("/etc", true),
            ("/etc/x", true),
            ("/etc/x/y", true),
            ("/etcetera", false),
            ("/", false),
            ("/usr/etc", false),
        ] {
            assert_eq!(normal(text).within(&etc), within, "{text}");
        }
        assert!(normal("/x").within(&normal("/")));
        assert!(normal("/").within(&normal("/")));
        // Below a link of the root: what it leads to, by component.
        for prefix in ["/lib", "/lib64", "/usr/lib64"] {
            let link = normal(prefix);
            for (text, within) in [
                ("/lib/x", true),
                ("/lib64/x", true),
                ("/usr/lib", true),
                ("/usr/lib/x/y", true),
                ("/usr/lib64/x", true),
                ("/usr/libexec", false),
                ("/usr", false),
                ("/bin/x", false),
            ] {
                assert_eq!(normal(text).within(&link), within, "{text} in {prefix}");
            }
            assert!(normal(prefix).within(&link), "{prefix}");
        }
        assert!(!normal("/lib").within(&normal("/usr/lib")));
        assert!(!normal("/lib").within(&normal("/lib64")));
        assert!(normal("/usr/bin/x").within(&normal("/bin")));
        assert!(!normal("/usr/bin/x").within(&normal("/sbin")));
    }

    /// Verifies: REQ-RESOURCE-1 (study systemdfirst, row 16). Technique:
    /// exhaustive over the table. Oracle: specification (a link's target is
    /// read from the directory that holds it, `path_resolution(7)`).
    #[test]
    fn each_link_of_the_root_leads_to_a_directory_below_no_link() {
        let directories: Vec<(&str, String)> = super::ROOT_LINKS
            .iter()
            .map(|link| (link.path, link.directory()))
            .collect();
        assert_eq!(
            directories,
            [
                ("/bin", "/usr/bin".to_owned()),
                ("/sbin", "/usr/sbin".to_owned()),
                ("/lib", "/usr/lib".to_owned()),
                ("/lib64", "/usr/lib".to_owned()),
                ("/usr/lib64", "/usr/lib".to_owned()),
            ]
        );
        // One step is the normal form: each directory is its own normal
        // form, and each link is one, lying at no ancestor of the
        // directory it leads to (which composition's judgement relies on).
        for (path, directory) in &directories {
            assert_eq!(normal(directory).text(), directory);
            assert!(!directory.starts_with(&format!("{path}/")), "{path}");
            assert_eq!(normal(path).link().map(|link| link.path), Some(*path));
        }
        assert_eq!(normal("/usr/lib").link(), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-RESOURCE-1 (study systemdfirst, row 16: "a path
        /// below a link maps to the path it resolves to"). Technique:
        /// property over generated paths below each link of the root.
        /// Oracle: the path resolved component by component through the
        /// link, as `path_resolution(7)` walks it: the link's holder, then
        /// its target, then the rest.
        #[test]
        fn a_path_below_a_link_of_the_root_is_keyed_as_the_path_it_resolves_to(
            at in 0..super::ROOT_LINKS.len(),
            rest in proptest::collection::vec("[a-z0-9_-][a-z0-9._-]{0,7}", 1..4),
        ) {
            let link = super::ROOT_LINKS[at];
            let spelled = format!("{}/{}", link.path, rest.join("/"));
            let mut resolved: Vec<&str> = link.path.split('/').filter(|part| !part.is_empty()).collect();
            resolved.pop();
            resolved.extend(link.target.split('/'));
            resolved.extend(rest.iter().map(String::as_str));
            let resolved = format!("/{}", resolved.join("/"));
            let (keyed, again) = (normal(&spelled), normal(&resolved));
            proptest::prop_assert_eq!(keyed.text(), resolved.as_str());
            proptest::prop_assert_eq!(again.text(), resolved.as_str());
            proptest::prop_assert!(keyed.within(&normal(link.path)));
        }
    }

    #[test]
    fn an_absolute_path_in_its_one_spelling_is_read() {
        // Partition: the root, a deep path, and characters a line of text
        // holds that a shell would not.
        for text in [
            "/",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/a b/#c:d",
            "/.hidden",
        ] {
            let path = TreePath::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!((path.text(), path.to_string().as_str()), (text, text));
        }
    }

    #[test]
    fn a_second_spelling_or_a_relative_path_is_refused_saying_why() {
        let cases = [
            ("", "it does not start with /"),
            ("usr/bin", "it does not start with /"),
            ("/usr/bin/", "a component is empty, . or .."),
            ("//usr", "a component is empty, . or .."),
            ("/usr/./bin", "a component is empty, . or .."),
            ("/usr/../etc", "a component is empty, . or .."),
            ("/usr/bin\n", "it holds a control character"),
            ("/a\tb", "it holds a control character"),
        ];
        for (text, why) in cases {
            assert_eq!(TreePath::read(text), Err(Unspelled { why }), "{text:?}");
        }
        assert_eq!(
            TreePath::read("x").map_err(|error| error.to_string()),
            Err(
                "the text is no absolute path in its one spelling: it does not start with /"
                    .to_owned()
            )
        );
    }
}
