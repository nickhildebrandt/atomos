// SPDX-License-Identifier: Apache-2.0

//! The tests of the base laid from the recipes: what each recipe lays, the
//! root's links, the accounts the declarations make, and systemd's own
//! table of a root's links read as the oracle of ours.

#![cfg(test)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;

use atomos_base_line::recipes;
use atomos_modulekit::rootfs::{Content, Entry, LastComponent, Owner, Rootfs};
use atomos_objects::ROOT_LINKS;
use atomos_recipe::Recipe;
use atomos_recipe::outputs::{Kind, Output};
use atomos_recipe::source::Pin;
use atomos_testkit::elf::{Taken, interface};
use proptest::prelude::*;

use super::{Built, By, Error, Fixed, Laid, Placed, Tree, lay};

/// The image's date the tests lay with: 2025-12-17, day 20439.
pub(crate) const EPOCH: u64 = 1_766_000_000;

/// The sysusers.d(5) files systemd's build installs, as the line's
/// recipe built them (`tests/fixtures/systemd/README.md`).
const SYSTEMD_SYSUSERS: [(&str, &str); 3] = [
    (
        "/usr/lib/sysusers.d/basic.conf",
        include_str!("../../tests/fixtures/systemd/sysusers.d/basic.conf"),
    ),
    (
        "/usr/lib/sysusers.d/systemd-journal.conf",
        include_str!("../../tests/fixtures/systemd/sysusers.d/systemd-journal.conf"),
    ),
    (
        "/usr/lib/sysusers.d/systemd-resolve.conf",
        include_str!("../../tests/fixtures/systemd/sysusers.d/systemd-resolve.conf"),
    ),
];

/// What a build installs at `path`: systemd's sysusers.d(5) files as
/// they are, any other file its own path.
fn content(path: &str) -> Vec<u8> {
    SYSTEMD_SYSUSERS
        .iter()
        .find(|(file, _)| *file == path)
        .map_or_else(
            || path.as_bytes().to_vec(),
            |(_, text)| text.as_bytes().to_vec(),
        )
}

/// What a build installs as `output`, a file: one declared to open no
/// libraries a library that takes nothing from another object, as the
/// build makes it, any other its [`content`].
pub(crate) fn made(output: &Output) -> Vec<u8> {
    let path = output.path.to_string();
    match &output.kind {
        Kind::File {
            opens_no_libraries: Some(_),
            ..
        } => library(&path, &[]),
        _ => content(&path),
    }
}

/// A library named by `path`'s file name that takes `symbols` from the
/// C library at the version glibc 2.34 gives `dlopen`.
fn library(path: &str, symbols: &[&str]) -> Vec<u8> {
    let taken: Vec<Taken<'_>> = symbols
        .iter()
        .map(|&symbol| Taken {
            symbol,
            library: "libc.so.6",
            version: Some("GLIBC_2.34"),
            weak: false,
            copied: false,
        })
        .collect();
    interface(path.rsplit('/').next(), None, &["libc.so.6"], &[], &taken).bytes()
}

/// The line's recipe `name`.
fn recipe(name: &str) -> Recipe {
    recipes()
        .expect("the line's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == name)
        .expect("the recipe")
}

/// An output, as a recipe writes it.
fn output(text: &str) -> Output {
    atomos_yaml::read(text).expect("an output")
}

/// What `recipe`'s build would install: each declared output as
/// declared, a file holding its path and installed with `mode` (what
/// the release's install left, which the declaration overrides), a
/// directory installed whole holding one header, and each path left
/// out a file holding its path.
#[expect(
    clippy::disallowed_methods,
    reason = "a recipe's destination is a package's own tree, holding its units as a package does (ci/owners.tsv)"
)]
pub(crate) fn destination(recipe: &Recipe, mode: u32) -> Rootfs {
    let mut tree = Rootfs::payload();
    for output in recipe.outputs.all() {
        let path = output.path.to_string();
        match &output.kind {
            Kind::File { .. } => tree
                .put(&path, Entry::file(made(output), mode))
                .expect("a file"),
            Kind::Link { target } => tree.link(&path, target.as_str()).expect("a link"),
            Kind::Directory => {
                tree.put(&path, Entry::directory(0o700))
                    .expect("a directory");
                tree.put(&format!("{path}/one.h"), Entry::file(b"h".to_vec(), 0o644))
                    .expect("a header");
            }
        }
    }
    for left in &recipe.outputs.left_out {
        let path = left.path.to_string();
        tree.put(&path, Entry::file(path.as_bytes().to_vec(), 0o644))
            .expect("a file left out");
    }
    tree
}

/// The line's recipes laid ([`every_kind`], each as [`destination`]
/// installs it): the image, and the lay's record of it, taken out of
/// it. What the account check holds such an image to
/// (`crate::derived`'s tests).
pub(crate) fn line_laid() -> (Rootfs, Laid) {
    let recipes = every_kind();
    let trees: Vec<Rootfs> = recipes
        .iter()
        .map(|recipe| destination(recipe, 0o644))
        .collect();
    let built: Vec<Built<'_>> = recipes
        .iter()
        .zip(&trees)
        .map(|(recipe, destination)| Built {
            recipe,
            destination,
        })
        .collect();
    let mut image = Rootfs::new();
    let record = image.recorded();
    lay(&mut image, &built, EPOCH).expect("laid");
    let laid = record
        .take_base(&mut image)
        .expect("in the record's custody")
        .expect("the lay notes its base");
    (image, laid)
}

/// `built` laid into an empty image.
fn laid(built: &[Built<'_>]) -> Result<Rootfs, Error> {
    let mut image = Rootfs::new();
    lay(&mut image, built, EPOCH)?;
    Ok(image)
}

/// The line's own files, which no recipe lays.
const LINE: [&str; 4] = ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"];

/// Whether `entry` at `path` is a link of the root, as the table holds
/// it, root's.
fn a_root_link(path: &str, entry: &Entry) -> bool {
    ROOT_LINKS.iter().any(|link| {
        link.path.trim_start_matches('/') == path && *entry == super::symlink(link.target)
    })
}

/// What the laid tree holds of the recipes': every entry `declared`
/// names. Everything else must be the line's own files, a link of the
/// root, or a directory above them, `0755` and root's, which the tree
/// makes for a path: the first entry that is none of them is the
/// answer's error.
fn recipes_part(
    image: &Rootfs,
    declared: &BTreeMap<String, Entry>,
) -> Result<BTreeMap<String, Entry>, String> {
    let mut part = BTreeMap::new();
    for (path, entry) in image.entries() {
        if declared.contains_key(path) {
            part.insert(path.clone(), entry.clone());
        } else if !LINE.contains(&format!("/{path}").as_str())
            && !a_root_link(path, entry)
            && *entry != Entry::directory(0o755)
        {
            return Err(format!("/{path} is laid and declared by nobody"));
        }
    }
    Ok(part)
}

/// What the recipes declare for the image, as [`destination`] builds
/// it: every runtime output, a file with its declared mode, a link with
/// its target, a directory installed whole `0755` with its header.
fn declared(recipes: &[Recipe]) -> BTreeMap<String, Entry> {
    let mut declared = BTreeMap::new();
    for output in recipes.iter().flat_map(|recipe| &recipe.outputs.runtime) {
        let path = output.path.to_string();
        let key = path.trim_start_matches('/').to_owned();
        let entry = match &output.kind {
            Kind::File { mode, .. } => Entry::file(made(output), mode.bits()),
            Kind::Link { target } => Entry {
                content: Content::Symlink(target.as_str().to_owned()),
                mode: 0o777,
                owner: Owner::ROOT,
                xattrs: BTreeMap::new(),
            },
            Kind::Directory => {
                declared.insert(format!("{key}/one.h"), Entry::file(b"h".to_vec(), 0o644));
                Entry::directory(0o755)
            }
        };
        declared.insert(key, entry);
    }
    declared
}

/// The line's recipes, OpenSSL's with a runtime directory installed
/// whole besides, so that every kind of output is laid.
pub(crate) fn every_kind() -> Vec<Recipe> {
    let mut recipes = recipes().expect("the line's recipes");
    for recipe in &mut recipes {
        if recipe.name.as_str() == "openssl" {
            recipe
                .outputs
                .runtime
                .push(output("directory: /usr/share/openssl\n"));
        }
    }
    recipes
}

/// Requirement: the line's accounts are one set of fixed accounts --
/// what systemd's build declares, every group's id fixed by the
/// recipe's `<group>-gid` switch (decision 0026 as amended), the
/// journal's group and the resolver's account by Q-125's derivation --
/// and every owner and group a recipe's output names is one of them
/// (brief baselayer: "the fixed accounts are one table"; brief
/// systemdrecipe). Technique: the line's own data, every output, every
/// id switch. Oracle: sysusers.d(5) as `atomos_accounts::sysusers` reads
/// the files systemd's build installed, and Q-125's digest.
#[test]
fn the_line_s_accounts_are_fixed_and_hold_every_owner_a_recipe_names() {
    let mut declarations = Vec::new();
    for (path, text) in SYSTEMD_SYSUSERS {
        declarations.extend(atomos_accounts::sysusers::read(text).expect(path));
    }
    let accounts = atomos_accounts::sysusers::Accounts::resolve(&declarations).expect("one set");
    assert_eq!(accounts.uid("root"), Some(0));
    assert_eq!(accounts.gid("root"), Some(0));
    assert_eq!(accounts.uid("nobody"), Some(65_534));
    assert_eq!(accounts.gid("nobody"), Some(65_534));
    // Each id the systemd recipe fixes is the id its build declared.
    let systemd = recipe("systemd");
    let mut fixed = 0;
    for switch in systemd.build.switches() {
        let atomos_recipe::system::Toggle::Set(name, value) = switch.toggle() else {
            continue;
        };
        let id: u32 = value.as_str().parse().unwrap_or(u32::MAX);
        if let Some(group) = name.as_str().strip_suffix("-gid") {
            assert_eq!(accounts.gid(group), Some(id), "{group}");
            fixed += 1;
        } else if let Some(user) = name.as_str().strip_suffix("-uid") {
            assert_eq!(accounts.uid(user), Some(id), "{user}");
            fixed += 1;
        }
    }
    assert_eq!(
        fixed, 21,
        "basic.conf's groups but root and nobody, the journal's and the resolver's"
    );
    // The two ids the line adds to systemd's own are the ones Q-125
    // derives from their names.
    for (user, id) in [
        ("systemd-journal", accounts.gid("systemd-journal")),
        ("systemd-resolve", accounts.uid("systemd-resolve")),
    ] {
        assert_eq!(
            id,
            Some(atomos_config::accounts::derived(
                user,
                atomos_config::accounts::SERVICES
            )),
            "{user}"
        );
    }
    for recipe in recipes().expect("the recipes") {
        for output in recipe.outputs.all() {
            if let Some((owner, group)) = &output.owner {
                assert!(accounts.uid(owner.as_str()).is_some(), "{owner}");
                assert!(accounts.gid(group.as_str()).is_some(), "{group}");
            }
        }
    }
}

/// Requirement: the base is laid from the recipes' declared outputs as
/// data, the account databases from the sysusers.d(5) declarations
/// (brief baselayer). Technique: a worked example over the line's own
/// recipes. Oracle: the recipes' declarations, and the databases
/// systemd-sysusers writes from systemd's sysusers.d(5) files.
#[test]
fn the_line_s_recipes_lay_their_runtime_outputs_and_the_accounts_they_declare() {
    let recipes = every_kind();
    let trees: Vec<Rootfs> = recipes
        .iter()
        .map(|recipe| destination(recipe, 0o755))
        .collect();
    let built: Vec<Built<'_>> = recipes
        .iter()
        .zip(&trees)
        .map(|(recipe, destination)| Built {
            recipe,
            destination,
        })
        .collect();
    let mut image = Rootfs::new();
    let paths = lay(&mut image, &built, EPOCH).expect("laid");
    let want = declared(&recipes);
    assert_eq!(recipes_part(&image, &want), Ok(want.clone()));
    assert!(want.contains_key("usr/share/openssl/one.h"));
    // An entry laid that nobody declares is found.
    let mut more = Rootfs::new();
    lay(&mut more, &built, EPOCH).expect("laid");
    more.write("/usr/share/stray", b"x", 0o644)
        .expect("written");
    assert_eq!(
        recipes_part(&more, &want),
        Err("/usr/share/stray is laid and declared by nobody".to_owned())
    );
    // The library is data, not a program, whatever the install left.
    assert_eq!(
        image.entry("/usr/lib/libz.so.1").map(|entry| entry.mode),
        Some(0o644)
    );
    assert_eq!(
        image.entry("/usr/bin/openssl").map(|entry| entry.mode),
        Some(0o755)
    );
    // What other recipes build against is not laid.
    for development in [
        "/usr/include/zlib.h",
        "/usr/lib/libz.so",
        "/usr/include/openssl",
    ] {
        assert!(!image.exists(development), "{development}");
    }
    // The accounts are systemd's: its basic.conf is laid as its build
    // installed it, and the databases are written from its files.
    assert_eq!(
        image.read("/usr/lib/sysusers.d/basic.conf"),
        Some(SYSTEMD_SYSUSERS[0].1.as_bytes())
    );
    let passwd =
        String::from_utf8(image.read("/etc/passwd").expect("passwd").to_vec()).expect("text");
    assert_eq!(
        passwd,
        "root:x:0:0:Super User:/root:/bin/sh\n\
             nobody:x:65534:65534:Kernel Overflow User:/:/usr/sbin/nologin\n\
             systemd-resolve:x:127:127:systemd Resolver:/:/usr/sbin/nologin\n"
    );
    let group = String::from_utf8(image.read("/etc/group").expect("group").to_vec()).expect("text");
    assert!(
        group.starts_with("root:x:0:\nnobody:x:65534:\nadm:x:4:\n"),
        "{group}"
    );
    assert!(group.contains("\nsystemd-journal:x:921:\n"), "{group}");
    assert_eq!(
        image.read("/etc/shadow"),
        Some(
            &b"root:!unprovisioned:20439::::::\nnobody:!*:20439:::::1:\n\
                   systemd-resolve:!*:20439:::::1:\n"[..]
        )
    );
    assert_eq!(image.entry("/etc/shadow").map(|entry| entry.mode), Some(0));
    assert_eq!(image.entry("/etc/gshadow").map(|entry| entry.mode), Some(0));
    assert_eq!(
        image.entry("/etc/group").map(|entry| entry.mode),
        Some(0o644)
    );
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted);
    assert!(paths.contains(&"usr/lib/libz.so.1".to_owned()));
}

/// Requirement: the lay notes the build's record of the base it laid
/// in the image, as a step that lays a base notes it -- laid from the
/// recipes, which recipes, and every account and group their
/// sysusers.d(5) files fix, with its id and the recipe and file that
/// declare it -- so that what the base fixes is read from the record,
/// never from the image (the brief recipeaccounts, step 1; the
/// coordinator's ruling of 2026-12-25; the review's finding 3).
/// Technique: a worked example over the line's own recipes, systemd's
/// three files among them. Oracle: those files as sysusers.d(5) reads
/// them -- a `g` line's group, a `u` line's account and, where no `g`
/// line names it, its own group at its uid -- and each recipe's own
/// version.
#[test]
fn the_lay_records_the_recipes_and_each_fixed_account_with_its_declaration() {
    let (_, laid) = line_laid();
    let Laid::Recipes(base) = laid else {
        panic!("{laid:?}");
    };
    let recipes = recipes().expect("the line's recipes");
    let versions: BTreeMap<String, String> = recipes
        .iter()
        .map(|recipe| (recipe.name.to_string(), recipe.version.to_string()))
        .collect();
    let laid: BTreeMap<String, String> = (base.recipes.iter())
        .map(|(name, version)| (name.to_string(), version.to_string()))
        .collect();
    assert_eq!(laid, versions);
    let systemd = (recipes.iter())
        .find(|recipe| recipe.name.as_str() == "systemd")
        .expect("the line's systemd");
    let fixed = |id, file: &str| Fixed {
        id,
        recipe: systemd.name.recipe_name().clone(),
        version: systemd.version.recipe_version().clone(),
        file: format!("/usr/lib/sysusers.d/{file}"),
    };
    assert_eq!(
        base.accounts,
        BTreeMap::from([
            ("root".to_owned(), fixed(0, "basic.conf")),
            ("nobody".to_owned(), fixed(65_534, "basic.conf")),
            (
                "systemd-resolve".to_owned(),
                fixed(127, "systemd-resolve.conf")
            ),
        ])
    );
    // basic.conf's 21 groups, the journal's, and the resolver's own
    // group, which its `u` line makes at its uid.
    assert_eq!(base.groups.len(), 23, "{:?}", base.groups.keys());
    for (group, id, file) in [
        ("root", 0, "basic.conf"),
        ("nobody", 65_534, "basic.conf"),
        ("kvm", 18, "basic.conf"),
        ("users", 100, "basic.conf"),
        ("systemd-journal", 921, "systemd-journal.conf"),
        ("systemd-resolve", 127, "systemd-resolve.conf"),
    ] {
        assert_eq!(base.groups.get(group), Some(&fixed(id, file)), "{group}");
    }
}

/// Verifies: REQ-BUILD-809, M24.3. Technique: exhaustive. Oracle:
/// specification. Every link of the root's one table is laid, root's,
/// at the target the table gives, and the loader every dynamic program
/// names, `/lib64/ld-linux-x86-64.so.2`, and its spellings through
/// `/usr/lib64` and `/lib` reach the file glibc's recipe lays below
/// `/usr/lib` (study systemdfirst, row 16), as `path_resolution(7)`
/// reads the tree.
#[test]
fn the_lay_lays_every_link_of_the_root() {
    let (image, laid) = with_the_c_library();
    for link in &ROOT_LINKS {
        let at = link.path.trim_start_matches('/');
        assert_eq!(
            image.entries().get(at),
            Some(&super::symlink(link.target)),
            "{}",
            link.path
        );
        assert!(laid.iter().any(|path| path == at), "{}", link.path);
        let reached = image
            .resolve(link.path, LastComponent::Follow)
            .expect("resolved");
        assert_eq!(
            format!("/{}", reached.key),
            link.directory(),
            "{}",
            link.path
        );
    }
    for (spelled, lies) in [
        (
            crate::contamination::INTERPRETER,
            "usr/lib/ld-linux-x86-64.so.2",
        ),
        (
            "/usr/lib64/ld-linux-x86-64.so.2",
            "usr/lib/ld-linux-x86-64.so.2",
        ),
        ("/lib/ld-linux-x86-64.so.2", "usr/lib/ld-linux-x86-64.so.2"),
    ] {
        let reached = image
            .resolve(spelled, LastComponent::Follow)
            .expect("resolved");
        assert_eq!(reached.key, lies, "{spelled}");
        assert!(
            matches!(
                image
                    .entries()
                    .get(&reached.key)
                    .map(|entry| &entry.content),
                Some(Content::File(_))
            ),
            "{spelled}"
        );
    }
}

/// The line's recipes ([`every_kind`]) and the C library's, a recipe of
/// the toolchain's, whose loader every dynamic program names, laid, each
/// as [`destination`] installs it: the image, and every path laid.
fn with_the_c_library() -> (Rootfs, Vec<String>) {
    let mut recipes = every_kind();
    recipes.extend(
        atomos_base_line::toolchain_recipes()
            .expect("the toolchain's recipes")
            .into_iter()
            .filter(|recipe| recipe.name.as_str() == "glibc"),
    );
    let trees: Vec<Rootfs> = recipes
        .iter()
        .map(|recipe| destination(recipe, 0o644))
        .collect();
    let built: Vec<Built<'_>> = recipes
        .iter()
        .zip(&trees)
        .map(|(recipe, destination)| Built {
            recipe,
            destination,
        })
        .collect();
    let mut image = Rootfs::new();
    let laid = super::lay(&mut image, &built, EPOCH).expect("laid");
    (image, laid)
}

/// Verifies: REQ-BUILD-809. Technique: partition. Oracle: specification.
/// A recipe that lays a link of the root, or a path below one -- a
/// second spelling of a path below the directory it leads to -- is
/// refused naming both: zlib-rs laying `/lib64`, its library declared
/// below `/lib64`, `/usr/lib64` and `/bin`, and below `/lib64x`, no
/// link, laid.
#[test]
fn a_recipe_that_lays_a_link_of_the_root_or_below_one_is_refused() {
    let systemd = recipe("systemd");
    let systemd_tree = destination(&systemd, 0o644);
    let refused = |zlib: &Recipe| {
        let tree = destination(zlib, 0o644);
        laid(&[
            Built {
                recipe: zlib,
                destination: &tree,
            },
            Built {
                recipe: &systemd,
                destination: &systemd_tree,
            },
        ])
        .expect_err("refused")
        .to_string()
    };
    let mut linking = recipe("zlib-rs");
    linking
        .outputs
        .runtime
        .push(output("link: /lib64\ntarget: usr/lib\n"));
    assert_eq!(
        refused(&linking),
        "/lib64 is laid by zlib-rs and by the line: a path is laid by one"
    );
    for (below, link) in [
        ("/lib64/libz.so.9", "/lib64"),
        ("/usr/lib64/libz.so.9", "/usr/lib64"),
        ("/bin/zlib", "/bin"),
    ] {
        let mut beneath = recipe("zlib-rs");
        beneath
            .outputs
            .runtime
            .push(output(&format!("file: {below}\nmode: \"0644\"\n")));
        let directory = ROOT_LINKS
            .iter()
            .find(|root| root.path == link)
            .map(atomos_objects::RootLink::directory)
            .expect("a link of the root");
        assert_eq!(
            refused(&beneath),
            format!(
                "zlib-rs: {below} is declared below {link}, a link of the root to \
                     {directory}: a path is declared where it lies"
            )
        );
    }
    // A name that merely starts like a link is no path below one.
    let mut beside = recipe("zlib-rs");
    beside
        .outputs
        .runtime
        .push(output("file: /lib64x/libz.so.9\nmode: \"0644\"\n"));
    let tree = destination(&beside, 0o644);
    laid(&[
        Built {
            recipe: &beside,
            destination: &tree,
        },
        Built {
            recipe: &systemd,
            destination: &systemd_tree,
        },
    ])
    .expect("laid");
}

/// The fixture of systemd's table of a root's links: its first line
/// names the source it was read from, the rest is the table as that
/// source holds it (`tests/fixtures/systemd/README.md`).
const SYSTEMD_TABLE: &str = include_str!("../../tests/fixtures/systemd/base-filesystem-table.txt");

/// Where the table is in systemd's source, below its top directory.
const SYSTEMD_TABLE_FILE: &str = "src/shared/base-filesystem.c";

/// The first line of the fixture of systemd's table read from the
/// release at `url`, pinned by `sha256`.
fn systemd_table_header(url: &str, sha256: &str) -> String {
    format!("// {SYSTEMD_TABLE_FILE} of {url} (sha256 {sha256}), its table")
}

/// The header the systemd recipe's source gives the fixture.
fn systemd_recipe_s_header() -> String {
    let systemd = recipe("systemd");
    let Pin::File { sha256, .. } = &systemd.source.pin else {
        panic!("systemd's release is a file");
    };
    systemd_table_header(&systemd.source.url.to_string(), &sha256.to_string())
}

/// A row of systemd's table of a root's links that lays a link: the
/// link's name below the root, the targets it takes, the first that
/// holds `holding` where a row names a file, and that file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SystemdLink {
    name: String,
    targets: Vec<String>,
    holding: Option<String>,
}

/// `text` without its C comments, a string's bytes kept as they are.
fn uncommented(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        match (in_string, c, chars.peek()) {
            (true, '\\', Some(_)) => {
                out.push(c);
                out.extend(chars.next());
            }
            (true, '"', _) => {
                in_string = false;
                out.push(c);
            }
            (false, '"', _) => {
                in_string = true;
                out.push(c);
            }
            (false, '/', Some('*')) => {
                chars.next();
                let mut last = ' ';
                for inner in chars.by_ref() {
                    if last == '*' && inner == '/' {
                        break;
                    }
                    // A line a comment spans stays a line.
                    if inner == '\n' {
                        out.push('\n');
                    }
                    last = inner;
                }
            }
            (false, '/', Some('/')) => {
                for inner in chars.by_ref() {
                    if inner == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// The text of `table` a compiler for x86-64 reads: each preprocessor
/// conditional's branch taken where its condition names
/// `defined(__x86_64__)`, as `#if defined(__i386__) ||
/// defined(__x86_64__)` does, the first such branch alone, and `#else`
/// where none was; `#ifdef` and `#ifndef` never taken, and refused
/// where they name `__x86_64__`; any other directive left out.
fn for_x86_64(table: &str) -> String {
    struct Branch {
        outer: bool,
        taken: bool,
        active: bool,
    }
    let mut branches: Vec<Branch> = Vec::new();
    let mut read = String::new();
    for line in uncommented(table).lines() {
        let active = branches.last().is_none_or(|branch| branch.active);
        let Some(directive) = line.trim_start().strip_prefix('#') else {
            if active {
                read.push_str(line);
                read.push('\n');
            }
            continue;
        };
        let directive = directive.trim_start();
        let (word, condition) = directive
            .split_once(char::is_whitespace)
            .unwrap_or((directive, ""));
        let unread = condition.contains('!')
            || (matches!(word, "ifdef" | "ifndef") && condition.contains("__x86_64__"));
        assert!(!unread, "a condition this reader does not evaluate: {line}");
        let x86_64 = condition.contains("defined(__x86_64__)");
        match word {
            "if" | "ifdef" | "ifndef" => {
                let hit = active && word == "if" && x86_64;
                branches.push(Branch {
                    outer: active,
                    taken: hit,
                    active: hit,
                });
            }
            "elif" | "else" => {
                let branch = branches.last_mut().expect("a branch open");
                let hit = branch.outer && !branch.taken && (word == "else" || x86_64);
                branch.active = hit;
                branch.taken |= hit;
            }
            "endif" => {
                branches.pop().expect("a branch open");
            }
            _ => {}
        }
    }
    assert!(branches.is_empty(), "every branch closed");
    read
}

/// The fields of a row, `{ ... }`, split at the commas outside its
/// strings.
fn fields(row: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut in_string = false;
    let mut escaped = false;
    for c in row.chars() {
        match (in_string, escaped, c) {
            (true, false, '\\') => escaped = true,
            (true, true, _) => escaped = false,
            (_, _, '"') => in_string = !in_string,
            (false, _, ',') => {
                fields.push(String::new());
                continue;
            }
            _ => {}
        }
        if let Some(field) = fields.last_mut() {
            field.push(c);
        }
    }
    fields
        .into_iter()
        .map(|field| field.trim().to_owned())
        .collect()
}

/// The strings a field holds, its literals joined as C joins them and
/// split at each `\0`: `"usr/lib64\0" "usr/lib\0"` holds two. None for
/// `NULL`.
fn strings(field: &str) -> Option<Vec<String>> {
    if field == "NULL" {
        return None;
    }
    let joined: String = field.split('"').skip(1).step_by(2).collect();
    Some(
        joined
            .split("\\0")
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

/// Each row of systemd's table of a root's links `table` that lays a
/// link on x86-64, in the table's order.
fn systemd_links(table: &str) -> Vec<SystemdLink> {
    let read = for_x86_64(table);
    let (_, rows) = read.split_once("table[] = {").expect("the table's opening");
    let mut links = Vec::new();
    for row in rows.split('{').skip(1) {
        let (row, _) = row.split_once('}').expect("a row's end");
        let fields = fields(row);
        let name = strings(&fields[0])
            .and_then(|mut names| names.pop())
            .expect("a name");
        if let Some(targets) = fields.get(2).and_then(|field| strings(field)) {
            links.push(SystemdLink {
                name,
                targets,
                holding: fields
                    .get(3)
                    .and_then(|field| strings(field))
                    .and_then(|mut files| files.pop()),
            });
        }
    }
    links
}

/// Verifies: REQ-BUILD-809, M24.3. Technique: differential. Oracle:
/// reference. Each link of the root systemd's own table of a root's
/// links names (`base_filesystem_create`, read from the systemd
/// recipe's source, held to be that source's by its first line) leads
/// where that table's row leads in the image laid from the line's
/// recipes -- its rows `bin`, `lib`, `sbin`, and x86-64's `lib64`, the
/// first of `usr/lib64` and `usr/lib` that holds
/// `ld-linux-x86-64.so.2` -- the directory resolved, never the text.
#[test]
fn each_link_of_the_root_leads_where_systemd_s_table_of_a_root_leads() {
    let (header, table) = SYSTEMD_TABLE.split_once('\n').expect("its first line");
    assert_eq!(
        header,
        systemd_recipe_s_header(),
        "the fixture is read from another release than the systemd recipe's: read it again \
             (`systemd_s_table_of_a_root_s_links_is_the_recipe_s_source_s`)"
    );
    let links = systemd_links(table);
    assert_eq!(
        links
            .iter()
            .map(|link| link.name.as_str())
            .collect::<Vec<_>>(),
        ["bin", "lib", "sbin", "lib64"]
    );
    let (image, _) = with_the_c_library();
    let directory = |path: &str| {
        image
            .resolve(path, LastComponent::Follow)
            .ok()
            .filter(|reached| {
                matches!(
                    image
                        .entries()
                        .get(&reached.key)
                        .map(|entry| &entry.content),
                    Some(Content::Directory)
                )
            })
            .map(|reached| reached.key)
    };
    let holds = |directory: &str, file: &str| {
        image
            .resolve(&format!("/{directory}/{file}"), LastComponent::Follow)
            .is_ok_and(|reached| image.entries().contains_key(&reached.key))
    };
    for link in &links {
        let chosen = link
            .targets
            .iter()
            .filter_map(|target| directory(&format!("/{target}")))
            .find(|reached| {
                link.holding
                    .as_ref()
                    .is_none_or(|file| holds(reached, file))
            })
            .unwrap_or_else(|| panic!("{}: no target of systemd's row in the image", link.name));
        let ours = ROOT_LINKS
            .iter()
            .find(|root| root.path.trim_start_matches('/') == link.name)
            .unwrap_or_else(|| panic!("/{} is no link of the root", link.name));
        assert_eq!(
            directory(ours.path),
            Some(chosen),
            "{} leads elsewhere than systemd's row",
            ours.path
        );
    }
    // x86-64's row takes the first of its targets that holds the
    // loader: with `/usr/lib64` laid, that is `/usr/lib64`, which is
    // `/usr/lib`.
    let lib64 = links
        .iter()
        .find(|link| link.name == "lib64")
        .expect("x86-64's row");
    assert_eq!(lib64.targets, ["usr/lib64", "usr/lib"]);
    assert_eq!(lib64.holding.as_deref(), Some("ld-linux-x86-64.so.2"));
}

/// Verifies: REQ-BUILD-809. Technique: syntax. Oracle: specification.
/// The reader of systemd's table takes x86-64's branch of its
/// conditionals alone, as C17 6.10.1 reads `#if`, `#elif`, `#else` and
/// `#endif`: a nested conditional, an `#else`, an `#ifdef`, a comment
/// over lines and at a line's end, a row with no link.
#[test]
fn the_reader_of_systemd_s_table_takes_x86_64_s_rows_alone() {
    let table = "static const BaseFilesystem table[] = {\n\
            { \"bin\", 0, \"usr/bin\\0\", NULL, MARK }, // the merged layout\n\
            { \"usr\", 0755, NULL, NULL },\n\
            /* a comment { \"no\", 0, \"x\\0\", NULL }\n   over lines */\n\
            #if defined(__aarch64__)\n\
            { \"lib64\", 0, \"usr/lib64\\0\", \"arm\" },\n\
            #  if defined(__x86_64__)\n\
            { \"nested\", 0, \"x\\0\", NULL },\n\
            #  endif\n\
            #elif defined(__i386__) || defined(__x86_64__)\n\
            { \"lib64\", 0, \"usr/lib64\\0\"\n  \"usr/lib\\0\", \"ld-linux-x86-64.so.2\" },\n\
            #  define KNOW 1\n\
            #elif defined(__x86_64__)\n\
            { \"second\", 0, \"x\\0\", NULL },\n\
            #else\n\
            { \"other\", 0, \"x\\0\", NULL },\n\
            #endif\n\
            #ifdef __s390__\n\
            { \"s390\", 0, \"x\\0\", NULL },\n\
            #else\n\
            { \"sbin\", 0, \"usr/sbin\\0\", NULL },\n\
            #endif\n\
            };\n";
    let link = |name: &str, targets: &[&str], holding: Option<&str>| SystemdLink {
        name: name.to_owned(),
        targets: targets.iter().map(|target| (*target).to_owned()).collect(),
        holding: holding.map(str::to_owned),
    };
    assert_eq!(
        systemd_links(table),
        [
            link("bin", &["usr/bin"], None),
            link(
                "lib64",
                &["usr/lib64", "usr/lib"],
                Some("ld-linux-x86-64.so.2")
            ),
            link("sbin", &["usr/sbin"], None),
        ]
    );
}

/// Where the measurement below finds the files the line's recipes
/// fetch, each under the SHA-256 of its address, in lower-case
/// hexadecimal (as the engine's `tests/release.rs` names them).
const LINE_FILES: &str = "ATOMOS_LINE_FILES";

/// Verifies: REQ-BUILD-809. Technique: differential. Oracle: reference.
/// The fixture of systemd's table of a root's links is the table as the
/// systemd recipe's release holds it -- the release held to the SHA-256
/// the recipe pins, unpacked, its table taken whole -- never written by
/// hand; `ATOMOS_BLESS=1` writes it anew, the one way it is written.
/// Nothing where [`LINE_FILES`] names no directory.
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_LINE_FILES names a directory of \
                the files the line's recipes fetch; ATOMOS_BLESS=1 writes the fixture of \
                systemd's table"]
fn systemd_s_table_of_a_root_s_links_is_the_recipe_s_source_s() {
    let Some(place) = std::env::var_os(LINE_FILES) else {
        return;
    };
    let systemd = recipe("systemd");
    let Pin::File { sha256, .. } = &systemd.source.pin else {
        panic!("systemd's release is a file");
    };
    let url = systemd.source.url.to_string();
    let under = atomos_recipe::value::Sha256::of(url.as_bytes()).to_string();
    let file = std::fs::read(std::path::Path::new(&place).join(under)).expect("the release");
    assert_eq!(
        &atomos_recipe::value::Sha256::of(&file),
        sha256,
        "the release the recipe pins"
    );
    let bounds = atomos_archive_decoder::Bounds {
        expanded_bytes: 1 << 30,
        memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
    };
    let encoding = atomos_archive_decoder::Encoding::of(&file).expect("a compressed archive");
    let tar = atomos_archive_decoder::decode(encoding, &file, bounds).expect("decompressed");
    let mut members = atomos_archive_read::tar::Reader::new(tar.as_slice());
    let wanted = format!("/{SYSTEMD_TABLE_FILE}");
    let mut text = None;
    while let Some(member) = members.next_member().expect("a tar archive") {
        let name = String::from_utf8_lossy(&member.name).into_owned();
        // Below the archive's one top directory.
        if name
            .split_once('/')
            .is_some_and(|(_, below)| format!("/{below}") == wanted)
        {
            text = Some(members.contents(1 << 20).expect("its bytes"));
            break;
        }
    }
    let text = String::from_utf8(text.expect("the file in the release")).expect("text");
    let start = text
        .find("static const BaseFilesystem table[] = {")
        .expect("the table");
    let end = start + text[start..].find("\n};\n").expect("its end") + "\n};\n".len();
    let header = systemd_table_header(&url, &sha256.to_string());
    let fixture = format!("{header}\n{}", &text[start..end]);
    atomos_testkit::golden::held(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/systemd/base-filesystem-table.txt"
        ),
        fixture,
    );
}

/// Requirement: a path two lay is refused naming both -- a recipe and
/// the line, whose account databases no recipe lays (§11c's one
/// writer). Technique: error guessing -- a recipe's `/etc/passwd`, then
/// the line's. Oracle: the refusal said.
#[test]
fn a_path_a_recipe_and_the_line_lay_is_refused_naming_both() {
    let recipes = every_kind();
    let placed = || Placed {
        entry: Entry::file("root:x:0:0::/root:/bin/sh\n", 0o644),
        owner: None,
    };
    let mut tree = Tree::new();
    let path = || "etc/passwd".to_owned();
    super::claim(&mut tree, path(), By::Recipe(&recipes[0]), placed()).expect("the first");
    let twice = super::claim(&mut tree, path(), By::Line, placed()).expect_err("a second");
    assert_eq!(
        twice.to_string(),
        format!(
            "/etc/passwd is laid by {} and by the line: a path is laid by one",
            recipes[0].name
        )
    );
}

/// Requirement: each name is fixed by the declaration
/// `systemd-sysusers` makes it by, as the one resolution of the
/// declarations names it (the review of recipeaccounts, finding 2): a
/// `g` line's group over a user's own group of that name wherever it
/// stands, of two files that declare one name alike the first in the
/// order of names, no group of its own for a user whose id names its
/// group, and nothing of a file the line itself lays, which lays only
/// the databases. Technique: error guessing over the order of
/// declarations, the three forms of a `u` line's id and who lays a
/// file. Oracle: sysusers.d(5), whose `g` lines are made before its `u`
/// lines, and the recipe that lays each file.
#[test]
fn a_name_is_fixed_by_the_declaration_that_makes_it() {
    let recipes = every_kind();
    let (one, two) = (&recipes[0], &recipes[1]);
    let placed = |text: &str| Placed {
        entry: Entry::file(text, 0o644),
        owner: None,
    };
    let file = |name: &str| format!("usr/lib/sysusers.d/{name}");
    let tree: Tree<'_> = [
        (
            file("a.conf"),
            (
                By::Recipe(one),
                placed("u ada 1000\nu bob 1001\nu carl 1002:1000\nu dora 1003:ada\n"),
            ),
        ),
        (
            file("b.conf"),
            (By::Recipe(two), placed("g ada 1000\nu bob 1001\n")),
        ),
        (file("c.conf"), (By::Line, placed("u eve 1004\n"))),
    ]
    .into();
    let (_, base) = super::accounts(&tree).expect("one set");
    let at = |id, recipe: &Recipe, name: &str| Fixed {
        id,
        recipe: recipe.name.recipe_name().clone(),
        version: recipe.version.recipe_version().clone(),
        file: format!("/{}", file(name)),
    };
    assert_eq!(base.accounts["ada"], at(1000, one, "a.conf"));
    assert_eq!(base.accounts["bob"], at(1001, one, "a.conf"));
    assert_eq!(base.groups["ada"], at(1000, two, "b.conf"));
    assert_eq!(base.groups["bob"], at(1001, one, "a.conf"));
    // A user whose id names its group, by number or by name, makes
    // none of its own.
    assert_eq!(base.accounts["carl"], at(1002, one, "a.conf"));
    assert_eq!(base.accounts["dora"], at(1003, one, "a.conf"));
    assert_eq!(
        base.groups.keys().collect::<Vec<_>>(),
        ["ada", "bob"],
        "{:?}",
        base.groups
    );
    assert_eq!(
        base.accounts.keys().collect::<Vec<_>>(),
        ["ada", "bob", "carl", "dora"],
        "the line's own file declares nothing"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: the laid tree equals the recipes' declared outputs,
    /// and two lays of the same inputs are bit for bit the same, in
    /// whatever order the recipes come (brief baselayer, "two builds
    /// bit-identical", the lay's part: the whole image's is M24.19's;
    /// §13). Technique: property over the modes the
    /// release's install leaves and the recipes' order; metamorphic
    /// (order). Oracle: the declarations, and the first lay's packed
    /// filesystem tree.
    #[test]
    fn the_laid_tree_is_the_declared_outputs_whatever_the_install_left_and_the_order(
        mode in prop::sample::select(vec![0o600_u32, 0o644, 0o664, 0o700, 0o755, 0o777]),
        order in prop::collection::vec(any::<u64>(), 1..64),
    ) {
        let recipes = every_kind();
        let trees: Vec<Rootfs> =
            recipes.iter().map(|recipe| destination(recipe, mode)).collect();
        let built: Vec<Built<'_>> = recipes
            .iter()
            .zip(&trees)
            .map(|(recipe, destination)| Built { recipe, destination })
            .collect();
        let first = laid(&built).expect("laid");
        let want = declared(&recipes);
        prop_assert_eq!(recipes_part(&first, &want), Ok(want.clone()));
        // Every recipe given a random key, the order its keys sort in.
        let mut keyed: Vec<(u64, Built<'_>)> = built
            .iter()
            .enumerate()
            .map(|(at, each)| (order[at % order.len()], *each))
            .collect();
        keyed.sort_by_key(|(key, _)| *key);
        let shuffled: Vec<Built<'_>> = keyed.into_iter().map(|(_, each)| each).collect();
        let second = laid(&shuffled).expect("laid again");
        prop_assert_eq!(first.entries(), second.entries());
        let packed = |image: &Rootfs| {
            let tree = crate::bootstrap::tree(image, 0).expect("a tree");
            let mut bytes = std::io::Cursor::new(Vec::new());
            atomos_image::squashfs::write(&tree, &mut bytes, &atomos_image::squashfs::Zstd::default())
                .expect("packed");
            bytes.into_inner()
        };
        prop_assert_eq!(packed(&first), packed(&second));
    }
}

/// Requirement: what a build installed is held to its recipe before
/// anything is laid (the plan's outputs: "what an action's result is
/// held to"). Technique: one case per refusal. Oracle: the recipe's
/// declaration.
#[test]
fn a_destination_that_is_not_what_its_recipe_declares_is_refused() {
    let zlib = recipe("zlib-rs");
    let refused = |destination: &Rootfs| {
        laid(&[Built {
            recipe: &zlib,
            destination,
        }])
        .expect_err("refused")
        .to_string()
    };
    let mut more = destination(&zlib, 0o644);
    more.write("/usr/share/doc/zlib/README", b"x", 0o644)
        .expect("written");
    assert_eq!(
        refused(&more),
        "zlib-rs: its build installed /usr/share, which the recipe does not declare"
    );
    let mut less = destination(&zlib, 0o644);
    less.remove("/usr/include/zconf.h").expect("removed");
    assert_eq!(
        refused(&less),
        "zlib-rs: the recipe declares /usr/include/zconf.h, which its build did not install"
    );
    let mut linked = destination(&zlib, 0o644);
    linked.remove("/usr/lib/libz.so.1").expect("removed");
    linked
        .link("/usr/lib/libz.so.1", "libz.so.1.3")
        .expect("linked");
    assert_eq!(
        refused(&linked),
        "zlib-rs: the recipe declares /usr/lib/libz.so.1 a file, and its build installed a link"
    );
    let mut elsewhere = destination(&zlib, 0o644);
    elsewhere
        .link("/usr/lib/libz.so", "libz.so.1.3")
        .expect("linked");
    assert_eq!(
        refused(&elsewhere),
        "zlib-rs: the recipe declares the link /usr/lib/libz.so to libz.so.1, and its build \
             made it to libz.so.1.3"
    );
    let mut filed = destination(&zlib, 0o644);
    filed.remove("/usr/lib/libz.so").expect("removed");
    filed
        .write("/usr/lib/libz.so", b"x", 0o644)
        .expect("written");
    assert!(refused(&filed).contains("declares /usr/lib/libz.so a link"));
    let mut directory = destination(&zlib, 0o644);
    directory.remove("/usr/include/zlib.h").expect("removed");
    directory
        .put("/usr/include/zlib.h", Entry::directory(0o755))
        .expect("made");
    assert!(refused(&directory).ends_with("a file, and its build installed a directory"));
    let mut hard = destination(&zlib, 0o644);
    hard.remove("/usr/include/zconf.h").expect("removed");
    hard.put(
        "/usr/include/zconf.h",
        Entry {
            content: Content::HardLink("usr/include/zlib.h".to_owned()),
            ..Entry::file(Vec::new(), 0o644)
        },
    )
    .expect("linked");
    assert!(refused(&hard).ends_with("a file, and its build installed a hard link"));
    let openssl = recipe("openssl");
    let mut whole = destination(&openssl, 0o644);
    whole
        .write("/usr/include/openssl/secret.h", b"x", 0o600)
        .expect("written");
    assert_eq!(
        laid(&[Built {
            recipe: &openssl,
            destination: &whole,
        }])
        .expect_err("refused")
        .to_string(),
        "openssl: /usr/include/openssl/secret.h is installed with mode 0600 below a directory \
             installed whole, whose files are 0644 or 0755: it is declared as a file of its own"
    );
    let mut made = destination(&openssl, 0o644);
    made.remove("/usr/include/openssl").expect("removed");
    made.write("/usr/include/openssl", b"x", 0o644)
        .expect("written");
    assert!(
        laid(&[Built {
            recipe: &openssl,
            destination: &made,
        }])
        .expect_err("refused")
        .to_string()
        .contains("declares /usr/include/openssl a directory, and its build installed a file")
    );
}

/// Requirement: a file declared to open no libraries is held to what
/// the build made of it, so that giac's library, whose loading of
/// shared objects is off by its build's switch alone, is refused where
/// the switch went; and a program the recipe does not declare,
/// `KhiCAS`'s (off by `--disable-khicas`), is refused (the
/// coordinator's ruling of 2026-12-31 on giac's -1 to -7: "red if a
/// flag goes"). Technique: fault injection -- giac's destination as
/// declared, its library taking `dlopen`, taking `dlmopen`, no object,
/// and `/usr/bin/khicas` installed. Oracle: `dlopen(3)`, `dlmopen` the
/// other entry that loads a library; the recipe's declaration.
#[test]
fn a_file_declared_to_open_no_libraries_is_refused_where_it_does() {
    let giac = recipe("giac");
    let held = |destination: &Rootfs| {
        super::hold(&Built {
            recipe: &giac,
            destination,
        })
        .map_err(|refused| atomos_error::said(&refused))
    };
    assert_eq!(held(&destination(&giac, 0o644)), Ok(()));
    let path = "/usr/lib/libgiac.so.0.0.0";
    let with = |bytes: &[u8]| {
        let mut made = destination(&giac, 0o644);
        made.remove(path).expect("removed");
        made.write(path, bytes, 0o755).expect("written");
        held(&made)
    };
    assert_eq!(with(&library(path, &["memcpy"])), Ok(()));
    for opening in ["dlopen", "dlmopen"] {
        assert_eq!(
            with(&library(path, &["memcpy", opening])),
            Err(
                "giac: /usr/lib/libgiac.so.0.0.0 is declared to open no libraries (decision \
                     0204), and its build made it take dlopen or dlmopen from another object"
                    .to_owned()
            ),
            "{opening}"
        );
    }
    assert!(matches!(
        with(b"no object"),
        Err(said) if said.starts_with(
            "giac: /usr/lib/libgiac.so.0.0.0 is declared to open no libraries, and what its \
             build installed there is no object whose symbols can be read"
        )
    ));
    let mut khicas = destination(&giac, 0o644);
    khicas
        .write("/usr/bin/khicas", b"khicas", 0o755)
        .expect("written");
    assert_eq!(
        held(&khicas),
        Err(
            "giac: its build installed /usr/bin/khicas, which the recipe does not declare"
                .to_owned()
        )
    );
}

/// Requirement: a directory installed whole is laid with what the build
/// put in it, its files' modes kept, its directories 0755. Technique: a
/// worked example. Oracle: outputs.rs's `Kind::Directory`.
#[test]
fn a_directory_installed_whole_is_laid_with_its_contents() {
    let mut openssl = recipe("openssl");
    openssl
        .outputs
        .runtime
        .push(output("directory: /usr/share/openssl\n"));
    let mut tree = destination(&openssl, 0o644);
    tree.put("/usr/share/openssl/misc", Entry::directory(0o700))
        .expect("made");
    tree.write("/usr/share/openssl/misc/tsget", b"x", 0o755)
        .expect("written");
    tree.link("/usr/share/openssl/misc/latest", "tsget")
        .expect("linked");
    let systemd = recipe("systemd");
    let systemd_tree = destination(&systemd, 0o644);
    let image = laid(&[
        Built {
            recipe: &openssl,
            destination: &tree,
        },
        Built {
            recipe: &systemd,
            destination: &systemd_tree,
        },
    ])
    .expect("laid");
    let mode = |path: &str| image.entry(path).map(|entry| entry.mode);
    assert_eq!(mode("/usr/share/openssl"), Some(0o755));
    assert_eq!(mode("/usr/share/openssl/misc"), Some(0o755));
    assert_eq!(mode("/usr/share/openssl/misc/tsget"), Some(0o755));
    assert_eq!(mode("/usr/share/openssl/one.h"), Some(0o644));
    assert_eq!(
        image
            .entry("/usr/share/openssl/misc/latest")
            .map(|entry| &entry.content),
        Some(&Content::Symlink("tsget".to_owned()))
    );
    let mut hard = destination(&openssl, 0o644);
    hard.put(
        "/usr/share/openssl/two.h",
        Entry {
            content: Content::HardLink("usr/share/openssl/one.h".to_owned()),
            ..Entry::file(Vec::new(), 0o644)
        },
    )
    .expect("linked");
    assert_eq!(
        laid(&[Built {
            recipe: &openssl,
            destination: &hard,
        }])
        .expect_err("refused")
        .to_string(),
        "openssl: its build installed /usr/share/openssl/two.h as a second name of a file, \
             and a recipe declares no hard link"
    );
}

/// Requirement: which declaration a path is laid by never depends on
/// the order of a recipe's lines, and nothing the build gives a file
/// beyond what is declared reaches the image (review of baselayer, 1
/// and 10). Technique: one case per overlap and per undeclarable
/// property. Oracle: the refusal names the path.
#[test]
fn a_recipe_that_declares_a_path_twice_or_more_than_it_can_is_refused() {
    let refused = |recipe: &Recipe, tree: &Rootfs| {
        laid(&[Built {
            recipe,
            destination: tree,
        }])
        .expect_err("refused")
        .to_string()
    };
    let mut twice = recipe("zlib-rs");
    twice.outputs.runtime.push(output(
        "file: /usr/lib/libz.so.1\nmode: \"0755\"\nfrom: again\n",
    ));
    let tree = destination(&recipe("zlib-rs"), 0o644);
    assert_eq!(
        refused(&twice, &tree),
        "zlib-rs: /usr/lib/libz.so.1 is declared twice"
    );
    let mut both = recipe("zlib-rs");
    both.outputs.runtime.push(output(
        "file: /usr/include/zlib.h\nmode: \"0644\"\nfrom: include/zlib.h\n",
    ));
    assert_eq!(
        refused(&both, &tree),
        "zlib-rs: /usr/include/zlib.h is declared twice"
    );
    let mut within = recipe("openssl");
    within
        .outputs
        .development
        .push(output("file: /usr/include/openssl/one.h\nmode: \"0600\"\n"));
    let tree = destination(&recipe("openssl"), 0o644);
    assert_eq!(
        refused(&within, &tree),
        "openssl: /usr/include/openssl/one.h is declared twice, once below \
             /usr/include/openssl, installed whole"
    );
    let zlib = recipe("zlib-rs");
    let mut attributed = destination(&zlib, 0o644);
    attributed
        .put(
            "/usr/lib/libz.so.1",
            Entry::file(b"x".to_vec(), 0o644).with_xattr("security.capability", vec![1]),
        )
        .expect("written");
    assert!(
        refused(&zlib, &attributed)
            .starts_with("zlib-rs: its build gave /usr/lib/libz.so.1 an extended attribute")
    );
    let mut owned = zlib.clone();
    if let Some(link) = owned.outputs.development.first_mut() {
        *link = output("link: /usr/lib/libz.so\ntarget: libz.so.1\nowner: root\ngroup: tty\n");
    }
    assert_eq!(
        refused(&owned, &destination(&zlib, 0o644)),
        "zlib-rs: the link /usr/lib/libz.so is declared with an owner: a link is root's"
    );
}

/// Requirement: what a recipe leaves out is installed by its build and
/// never laid, with all below it, below a directory installed whole
/// too; systemd's factory `pam.d` and `nsswitch.conf` are never laid,
/// so that `systemd-tmpfiles` has nothing to copy into an empty `/etc`
/// (the coordinator's ruling of 2026-12-25 on systemdrecipe's review,
/// decision 2). Technique: a worked example over the line's systemd
/// recipe; one case per refusal -- a path left out the build did not
/// install, one declared as well. Oracle: the recipe's declaration, and
/// v263's install (the factory files, the daemons below
/// `/usr/lib/systemd`).
#[test]
fn what_a_recipe_leaves_out_is_held_and_never_laid() {
    let systemd = recipe("systemd");
    let left: Vec<String> = systemd
        .outputs
        .left_out
        .iter()
        .map(|left| left.path.to_string())
        .collect();
    for path in [
        "/usr/share/factory/etc/pam.d",
        "/usr/share/factory/etc/nsswitch.conf",
        "/usr/lib/systemd/systemd-mountfsd",
        "/usr/lib/systemd/systemd-nsresourced",
    ] {
        assert!(left.contains(&path.to_owned()), "{path}");
    }
    let mut tree = destination(&systemd, 0o644);
    tree.remove("/usr/share/factory/etc/pam.d")
        .expect("removed");
    tree.put("/usr/share/factory/etc/pam.d", Entry::directory(0o755))
        .expect("made");
    tree.write(
        "/usr/share/factory/etc/pam.d/other",
        b"auth include system-auth\n",
        0o644,
    )
    .expect("written");
    let built = [Built {
        recipe: &systemd,
        destination: &tree,
    }];
    let image = laid(&built).expect("laid");
    for path in left
        .iter()
        .map(String::as_str)
        .chain(["/usr/share/factory/etc/pam.d/other"])
    {
        assert!(!image.exists(path), "{path}");
    }
    assert!(image.exists("/usr/lib/systemd/one.h"));
    assert!(image.exists("/usr/share/factory/etc/locale.conf"));
    // A path left out the build did not install.
    let mut less = destination(&systemd, 0o644);
    less.remove("/usr/share/factory/etc/nsswitch.conf")
        .expect("removed");
    assert_eq!(
        laid(&[Built {
            recipe: &systemd,
            destination: &less,
        }])
        .expect_err("refused")
        .to_string(),
        "systemd: the recipe declares /usr/share/factory/etc/nsswitch.conf, which its build \
             did not install"
    );
    // A path declared and left out, or declared below one.
    let mut both = systemd.clone();
    both.outputs.runtime.push(output(
        "file: /usr/share/factory/etc/pam.d/other\nmode: \"0644\"\n",
    ));
    // Refused before the tree is read: the systemd tree does.
    let tree = destination(&systemd, 0o644);
    assert_eq!(
        laid(&[Built {
            recipe: &both,
            destination: &tree,
        }])
        .expect_err("refused")
        .to_string(),
        "systemd: /usr/share/factory/etc/pam.d/other is declared and left out \
             (/usr/share/factory/etc/pam.d): a path is laid or left out, never both"
    );
}

/// Requirement: a unit a recipe installs where systemd reads is laid
/// as the root's unpacking lays a package's, since the tree's writers
/// keep systemd's directories to the unit builder (`Rootfs::admits`):
/// with the bytes and the mode its build installed. Technique:
/// partition -- a unit in the directory the systemd recipe installs
/// whole, `/usr/lib/systemd`, beside its other files. Oracle: the
/// unit's file as the build installed it.
#[test]
fn a_unit_a_recipe_installs_is_laid_where_systemd_reads_it() {
    let systemd = recipe("systemd");
    let unit = "/usr/lib/systemd/system/atomos-laid.service";
    let mut tree = destination(&systemd, 0o644);
    tree.write(unit, b"[Unit]\n", 0o644).expect("written");
    let image = laid(&[Built {
        recipe: &systemd,
        destination: &tree,
    }])
    .expect("laid");
    assert_eq!(
        image.entries().get(&unit[1..]),
        Some(&Entry::file(b"[Unit]\n".to_vec(), 0o644))
    );
    assert!(image.exists("/usr/lib/systemd/one.h"));
}

/// Requirement: no base lays mountfsd or nsresourced before atomos's
/// authority answers their actions for the session in front alone
/// (the coordinator's ruling of 2026-12-25 on systemdrecipe's review,
/// decision 3). Technique: error guessing -- the systemd recipe with
/// mountfsd no longer left out. Oracle: v263's install below
/// `/usr/lib/systemd`.
#[test]
fn a_base_that_lays_mountfsd_or_nsresourced_is_refused() {
    let systemd = recipe("systemd");
    let mut answered = systemd.clone();
    answered
        .outputs
        .left_out
        .retain(|left| !left.path.to_string().contains("mountfsd"));
    let mut tree = destination(&answered, 0o644);
    tree.write("/usr/lib/systemd/systemd-mountfsd", b"x", 0o755)
        .expect("written");
    tree.write("/usr/lib/systemd/systemd-mountwork", b"x", 0o755)
        .expect("written");
    tree.write(
        "/usr/lib/systemd/system/systemd-mountfsd.service",
        b"x",
        0o644,
    )
    .expect("written");
    tree.write(
        "/usr/lib/systemd/system/systemd-mountfsd.socket",
        b"x",
        0o644,
    )
    .expect("written");
    assert!(
        laid(&[Built {
            recipe: &answered,
            destination: &tree,
        }])
        .expect_err("refused")
        .to_string()
        .starts_with(
            "systemd: /usr/lib/systemd/systemd-mountfsd is laid, a daemon whose actions every \
                 local user is allowed while no authority answers them"
        )
    );
}

/// Requirement: every base has root 0 and nobody 65534 -- a base
/// composed without systemd's recipe, whose `basic.conf` declares them,
/// is refused rather than laid with an empty `/etc/passwd` (review of
/// systemdrecipe, 5). Technique: error guessing -- a base of zlib-rs
/// alone, and one whose declarations give root another id. Oracle: the
/// two fixed ids.
#[test]
fn a_base_without_root_and_nobody_at_their_ids_is_refused() {
    let zlib = recipe("zlib-rs");
    let tree = destination(&zlib, 0o644);
    assert_eq!(
        laid(&[Built {
            recipe: &zlib,
            destination: &tree,
        }])
        .expect_err("refused")
        .to_string(),
        "the base declares no root with the user and group id 0: every base has root 0 and \
             nobody 65534, which systemd's basic.conf declares"
    );
    let mut rooted = zlib.clone();
    rooted.outputs.runtime.push(output(
        "file: /usr/lib/sysusers.d/basic.conf\nmode: \"0644\"\nfrom: basic.conf\n",
    ));
    let mut tree = destination(&rooted, 0o644);
    tree.write("/usr/lib/sysusers.d/basic.conf", b"u root 0\n", 0o644)
        .expect("written");
    assert_eq!(
        laid(&[Built {
            recipe: &rooted,
            destination: &tree,
        }])
        .expect_err("refused")
        .to_string(),
        "the base declares no nobody with the user and group id 65534: every base has root 0 \
             and nobody 65534, which systemd's basic.conf declares"
    );
}

/// Requirement: owners are the accounts the base declares, by name, and
/// a recipe's own sysusers.d(5) file declares accounts beside
/// systemd's (brief baselayer: "accounts from sysusers files"). Technique:
/// partitioning: a declared owner, an undeclared one, a file that is
/// no declaration, declarations that conflict. Oracle: sysusers.d(5).
#[test]
fn owners_are_resolved_through_the_accounts_the_base_declares() {
    let mut zlib = recipe("zlib-rs");
    zlib.outputs.runtime.push(output(
        "file: /usr/lib/sysusers.d/zlib.conf\nmode: \"0644\"\nfrom: zlib.conf\n",
    ));
    zlib.outputs.runtime.push(output(
        "file: /var/lib/zlib/state\nmode: \"0640\"\nfrom: state\nowner: zlib\ngroup: tty\n",
    ));
    let with = |declared: &[u8]| {
        let mut tree = destination(&zlib, 0o644);
        tree.write("/usr/lib/sysusers.d/zlib.conf", declared, 0o644)
            .expect("written");
        tree
    };
    // The group `tty` is systemd's, whose files the base lays too.
    let systemd = recipe("systemd");
    let systemd_tree = destination(&systemd, 0o644);
    let with_systemd = |recipe: &Recipe, tree: &Rootfs| {
        laid(&[
            Built {
                recipe,
                destination: tree,
            },
            Built {
                recipe: &systemd,
                destination: &systemd_tree,
            },
        ])
    };
    let tree = with(b"u zlib 200 \"Compression\" /var/lib/zlib\n");
    let image = with_systemd(&zlib, &tree).expect("laid");
    assert_eq!(
        image
            .entry("/var/lib/zlib/state")
            .map(|entry| (entry.owner, entry.mode)),
        Some((Owner::user(200, 5), 0o640))
    );
    let passwd = image.read("/etc/passwd").expect("passwd");
    assert!(passwd.ends_with(b"zlib:x:200:200:Compression:/var/lib/zlib:/usr/sbin/nologin\n"));
    let refused = |declared: &[u8]| {
        let tree = with(declared);
        let error = with_systemd(&zlib, &tree).expect_err("refused");
        atomos_error::said(&error)
    };
    assert!(refused(b"u other 200\n").starts_with(
        "zlib-rs: /var/lib/zlib/state belongs to zlib, which no sysusers.d(5) file of \
                 the base declares"
    ));
    assert!(refused(b"u zlib -\n").starts_with("/usr/lib/sysusers.d/zlib.conf"));
    assert!(refused(b"u zlib 0\n").starts_with("the base's accounts"));
    assert_eq!(
        refused(b"u zlib 200 \xff\n"),
        "/usr/lib/sysusers.d/zlib.conf is a sysusers.d(5) file that is no UTF-8 text"
    );
    // What systemd does not read is laid and not read: a name without
    // `.conf`, a file in a directory below.
    let mut beside = zlib.clone();
    beside.outputs.runtime.push(output(
        "file: /usr/lib/sysusers.d/README\nmode: \"0644\"\nfrom: README\n",
    ));
    beside.outputs.runtime.push(output(
        "file: /usr/lib/sysusers.d/old/zlib.conf\nmode: \"0644\"\nfrom: old.conf\n",
    ));
    let mut tree = with(b"u zlib 200\n");
    tree.write("/usr/lib/sysusers.d/README", b"u zlib -\n", 0o644)
        .expect("written");
    tree.write("/usr/lib/sysusers.d/old/zlib.conf", b"u zlib -\n", 0o644)
        .expect("written");
    let image = with_systemd(&beside, &tree).expect("laid");
    assert!(image.exists("/usr/lib/sysusers.d/README"));
    let mut masking = zlib.clone();
    masking.outputs.runtime.push(output(
        "link: /usr/lib/sysusers.d/mask.conf\ntarget: /dev/null\n",
    ));
    let mut tree = with(b"u zlib 200\n");
    tree.link("/usr/lib/sysusers.d/mask.conf", "/dev/null")
        .expect("linked");
    assert_eq!(
        with_systemd(&masking, &tree)
            .expect_err("refused")
            .to_string(),
        "/usr/lib/sysusers.d/mask.conf is a sysusers.d(5) name laid as a link or a \
             directory: the base lays each declaration as a file, never a mask or a second name"
    );
    let mut groupless = zlib.clone();
    if let Some(last) = groupless.outputs.runtime.last_mut() {
        *last = output(
            "file: /var/lib/zlib/state\nmode: \"0640\"\nfrom: state\nowner: zlib\ngroup: none\n",
        );
    }
    let tree = with(b"u zlib 200\n");
    assert!(
        with_systemd(&groupless, &tree)
            .expect_err("refused")
            .to_string()
            .ends_with("belongs to none, which no sysusers.d(5) file of the base declares")
    );
}

/// Requirement: a path is laid by one recipe, or by the line; no lay
/// decides between two (decision 0300 point 13: one base, never two
/// mixed). Technique: error guessing: the same recipe twice, a recipe
/// that installs systemd's `basic.conf`, a lay into an image that holds what
/// is laid. Oracle: the refusal names both.
#[test]
fn a_path_two_lay_is_refused_naming_both() {
    let zlib = recipe("zlib-rs");
    let tree = destination(&zlib, 0o644);
    let twice = Built {
        recipe: &zlib,
        destination: &tree,
    };
    assert_eq!(
        laid(&[twice, twice]).expect_err("refused").to_string(),
        "/usr/lib/libz.so.1 is laid by zlib-rs and by zlib-rs: a path is laid by one"
    );
    let mut taking = zlib.clone();
    taking.outputs.runtime.push(output(
        "file: /usr/lib/sysusers.d/basic.conf\nmode: \"0644\"\nfrom: basic.conf\n",
    ));
    let tree = destination(&taking, 0o644);
    let systemd = recipe("systemd");
    let systemd_tree = destination(&systemd, 0o644);
    assert_eq!(
        laid(&[
            Built {
                recipe: &taking,
                destination: &tree,
            },
            Built {
                recipe: &systemd,
                destination: &systemd_tree,
            },
        ])
        .expect_err("refused")
        .to_string(),
        "/usr/lib/sysusers.d/basic.conf is laid by systemd and by zlib-rs: a path is laid by one"
    );
    let mut image = Rootfs::new();
    image
        .write("/etc/debian_version", b"13\n", 0o644)
        .expect("written");
    let tree = destination(&zlib, 0o644);
    let built = [Built {
        recipe: &zlib,
        destination: &tree,
    }];
    assert_eq!(
        lay(&mut image, &built, EPOCH)
            .expect_err("refused")
            .to_string(),
        "the image holds 2 paths already: layer zero is laid into an empty image, never \
             over another base"
    );
    // A path below another recipe's file: each recipe's own tree holds,
    // and the image cannot.
    let mut below = recipe("openssl");
    below
        .outputs
        .runtime
        .push(output("file: /usr/lib/libz.so.1/inner\nmode: \"0644\"\n"));
    let below_tree = destination(&below, 0o644);
    let error = laid(&[
        Built {
            recipe: &zlib,
            destination: &tree,
        },
        Built {
            recipe: &below,
            destination: &below_tree,
        },
        Built {
            recipe: &systemd,
            destination: &systemd_tree,
        },
    ])
    .expect_err("refused");
    assert!(
        matches!(&error, Error::Unlaid { path, .. } if path == "usr/lib/libz.so.1/inner"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).starts_with("/usr/lib/libz.so.1/inner"));
}

/// Requirement: the base's accounts are what systemd-sysusers reads,
/// and it reads them from /usr/lib/sysusers.d alone (review of
/// baselayer, 2). Technique: one case per other place. Oracle:
/// sysusers.d(5)'s list of directories.
#[test]
fn a_sysusers_file_elsewhere_than_usr_lib_is_refused() {
    for place in [
        "/etc/sysusers.d",
        "/run/sysusers.d",
        "/usr/local/lib/sysusers.d",
    ] {
        let mut zlib = recipe("zlib-rs");
        zlib.outputs.runtime.push(output(&format!(
            "file: {place}/basic.conf\nmode: \"0644\"\nfrom: basic.conf\n"
        )));
        let mut tree = destination(&zlib, 0o644);
        tree.write(&format!("{place}/basic.conf"), b"u root 0\n", 0o644)
            .expect("written");
        assert_eq!(
            laid(&[Built {
                recipe: &zlib,
                destination: &tree,
            }])
            .expect_err("refused")
            .to_string(),
            format!(
                "{place}/basic.conf is a sysusers.d(5) file outside /usr/lib/sysusers.d: the \
                     base declares its accounts there alone, where nothing overrides them"
            )
        );
    }
}

/// The base laid from systemd's sysusers.d(5) files and `declared`, the file a
/// recipe installs as `/usr/lib/sysusers.d/zlib.conf`, held to what
/// `systemd-sysusers --root` writes from the same two files into an
/// empty tree with `SOURCE_DATE_EPOCH` the image's date: each of the
/// four databases, its text and its mode.
fn as_systemd_sysusers_writes(declared: &str) -> Result<(), TestCaseError> {
    let mut zlib = recipe("zlib-rs");
    zlib.outputs.runtime.push(output(
        "file: /usr/lib/sysusers.d/zlib.conf\nmode: \"0644\"\nfrom: zlib.conf\n",
    ));
    let mut tree = destination(&zlib, 0o644);
    tree.write("/usr/lib/sysusers.d/zlib.conf", declared.as_bytes(), 0o644)
        .expect("written");
    let systemd = recipe("systemd");
    let systemd_tree = destination(&systemd, 0o644);
    let image = laid(&[
        Built {
            recipe: &zlib,
            destination: &tree,
        },
        Built {
            recipe: &systemd,
            destination: &systemd_tree,
        },
    ])
    .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
    let root = tempfile::tempdir().expect("a directory");
    let configuration = root.path().join("sysusers.d");
    std::fs::create_dir_all(root.path().join("tree/etc")).expect("made");
    std::fs::create_dir_all(&configuration).expect("made");
    let mut command = atomos_testkit::run::command("systemd-sysusers");
    command.arg(format!("--root={}", root.path().join("tree").display()));
    // In the order of their names, as systemd reads one directory.
    for (path, text) in SYSTEMD_SYSUSERS {
        let name = path.rsplit('/').next().expect("a name");
        std::fs::write(configuration.join(name), text).expect("written");
        command.arg(configuration.join(name));
    }
    std::fs::write(configuration.join("zlib.conf"), declared).expect("written");
    let ran = command
        .arg(configuration.join("zlib.conf"))
        .env("SOURCE_DATE_EPOCH", EPOCH.to_string())
        .output()
        .expect("systemd-sysusers ran");
    prop_assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    for file in ["passwd", "group", "shadow", "gshadow"] {
        let path = root.path().join("tree/etc").join(file);
        // The shadow files are written readable by root alone: their
        // mode is held, then opened to this test's own user.
        let mode = std::fs::metadata(&path).expect(file).permissions().mode() & 0o7777;
        prop_assert_eq!(
            image.entry(&format!("/etc/{file}")).map(|entry| entry.mode),
            Some(mode),
            "{}",
            file
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens a file its own sysusers run wrote"
        )]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("opened");
        let written = std::fs::read(&path).expect(file);
        prop_assert_eq!(
            image
                .read(&format!("/etc/{file}"))
                .map(String::from_utf8_lossy),
            Some(String::from_utf8_lossy(&written)),
            "{}\n{}",
            file,
            declared
        );
    }
    Ok(())
}

/// Requirement: the image's `/etc/passwd`, `/etc/group`, `/etc/shadow`
/// and `/etc/gshadow` are what `systemd-sysusers --root` writes from
/// the base's sysusers.d(5) files (brief baselayer). Technique:
/// differential, systemd's files and a recipe's file with a locked
/// user, a quoted GECOS, a membership and an own group. Oracle:
/// systemd-sysusers into an empty tree, `SOURCE_DATE_EPOCH` the
/// image's date.
#[test]
#[ignore = "an oracle: needs systemd-sysusers, and the mechanism stage runs it"]
fn the_account_databases_are_what_systemd_sysusers_writes_from_the_base() {
    as_systemd_sysusers_writes(
        "u! zlib 200 \"Compression, \\\"quoted\\\"\" /var/lib/zlib\n\
             u helper 201:tty - - /usr/bin/false\nm helper wheel\nm zlib wheel\n\
             m root users\n",
    )
    .expect("as systemd-sysusers writes");
}

/// One user a generated file declares: its primary group (0 its own,
/// 1 a group's id, 2 a group's name), whether it is locked, and
/// whether it sets its GECOS, home and shell.
type Declared = (u8, bool, bool, bool, bool);

/// The file of `groups` `g` lines, `users` and `members` memberships,
/// its lines in the order of `order`'s keys: a `g` line may come after
/// the user that names it, an `m` line before the user or the group it
/// joins.
fn declaration_file(
    groups: usize,
    users: &[Declared],
    members: &[(usize, usize)],
    order: &[u64],
) -> String {
    let group = |at: usize| {
        (
            format!("group{at}"),
            200 + 7 * u32::try_from(at).expect("few"),
        )
    };
    let mut lines: Vec<String> = (0..groups)
        .map(|at| {
            let (name, gid) = group(at);
            format!("g {name} {gid}")
        })
        .collect();
    // Members join a declared group, one of the table's, or a user's
    // own group; the table's root joins as well.
    let mut joined: Vec<String> = (0..groups).map(|at| group(at).0).collect();
    joined.extend(["wheel".to_owned(), "users".to_owned()]);
    let mut joining = vec!["root".to_owned()];
    for (at, &(primary, locked, gecos, home, shell)) in users.iter().enumerate() {
        let name = format!("user{at}");
        let uid = 300 + 11 * u32::try_from(at).expect("few");
        let (chosen, gid) = group(at % groups.max(1));
        let primary = match (primary, groups) {
            (0, _) => {
                joined.push(name.clone());
                String::new()
            }
            (1, 0) => ":100".to_owned(),
            (1, _) => format!(":{gid}"),
            (_, 0) => ":users".to_owned(),
            (_, _) => format!(":{chosen}"),
        };
        let field = |set: bool, value: &str| {
            if set {
                value.to_owned()
            } else {
                "-".to_owned()
            }
        };
        lines.push(format!(
            "u{} {name} {uid}{primary} {} {} {}",
            if locked { "!" } else { "" },
            field(gecos, &format!("\"User {at}\"")),
            field(home, &format!("/var/lib/{name}")),
            field(shell, "/usr/bin/false"),
        ));
        joining.push(name);
    }
    let mut pairs = std::collections::BTreeSet::new();
    for &(user, group) in members {
        let user = &joining[user % joining.len()];
        let group = &joined[group % joined.len()];
        if pairs.insert((user.clone(), group.clone())) {
            lines.push(format!("m {user} {group}"));
        }
    }
    let mut keyed: Vec<(u64, String)> = lines
        .into_iter()
        .enumerate()
        .map(|(at, line)| (order.get(at).copied().unwrap_or_default(), line))
        .collect();
    keyed.sort();
    keyed.into_iter().map(|(_, line)| line + "\n").collect()
}

proptest! {
    // Each case starts systemd-sysusers once: 24 hold the oracle stage
    // to about a second and still reach every shape the strategy has
    // (three primaries, locks, fields, memberships, orders).
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    /// Requirement: the image's account databases are what
    /// `systemd-sysusers --root` writes from the base's sysusers.d(5)
    /// files, whatever they declare (review of baselayer, 2).
    /// Technique: bounded property over generated files: own, numeric
    /// and named primary groups, locked users, set and unset fields,
    /// memberships to declared, the table's and own groups, the lines
    /// in any order. Oracle: systemd-sysusers into an empty tree.
    #[test]
    #[ignore = "an oracle: needs systemd-sysusers, and the mechanism stage runs it"]
    fn the_account_databases_are_what_systemd_sysusers_writes_from_the_base_whatever_is_declared(
        groups in 0_usize..4,
        users in prop::collection::vec(
            (0_u8..3, any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
            1..5,
        ),
        members in prop::collection::vec((0_usize..8, 0_usize..10), 0..8),
        order in prop::collection::vec(any::<u64>(), 24),
    ) {
        as_systemd_sysusers_writes(&declaration_file(groups, &users, &members, &order))?;
    }
}
