// SPDX-License-Identifier: Apache-2.0

//! What names each kind of result the engine keeps: the epoch of the code
//! that makes it, derived by the build script (§13, decision 0159).
//!
//! Two oracles. The architecture review's finding F2 (2026-12-22) names the
//! code that decides a kept result: a step's by the sandbox, the
//! environment its programs see, the resolver with the index and Debian's
//! version order it reads, the essential packages laid and the tar reader;
//! a recipe's by the facility and its sandbox; a block's by the compressor.
//! A kept test image is named by `atomos-test-image`'s own epoch, the code
//! that fits it (its `tests/epoch.rs`).
//! And an independent reading of the engine's source by `syn`'s parser,
//! whose closure of `crate::` and `super::` paths every derived epoch must
//! hold -- a module a result's code uses, left out, fails here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::visit::Visit;

/// The generated file: each epoch with what went into it.
const GENERATED: &str = include_str!(concat!(env!("OUT_DIR"), "/epoch.rs"));

/// The kinds of kept results, by the constant their epoch is, and the
/// modules whose code makes each (the build script's own entries).
const ENTRIES: [(&str, &str); 10] = [
    ("STEPS", "run"),
    ("BLOCKS", "store"),
    ("INDEX", "index"),
    ("RECIPES", "facility"),
    ("CONTAINERS", "containers"),
    ("CACHES", "image_caches"),
    ("CACHES", "layer"),
    ("SANDBOX", "sandbox"),
    ("PACK", "packing"),
    ("ASSEMBLY", "deliver"),
];

/// What the generated file says went into `constant`'s epoch under
/// `part`: `modules` or `crates`.
fn made_of(constant: &str, part: &str) -> BTreeSet<String> {
    let prefix = format!("// {constant} {part}: ");
    GENERATED
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no {part} of {constant} in:\n{GENERATED}"))
        .split(", ")
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn each_kind_of_kept_result_is_named_by_the_code_the_review_found_deciding_it() {
    // Technique: requirement-based; oracle: finding F2 of the architecture
    // review, round 2 -- the code each kind of result depends on.
    let contains = |constant: &str, part: &str, wanted: &[&str]| {
        let found = made_of(constant, part);
        for name in wanted {
            assert!(
                found.contains(*name),
                "{constant} lacks {part} {name}: {found:?}"
            );
        }
    };
    contains(
        "STEPS",
        "modules",
        &[
            "run",
            "sandbox",
            "layer",
            "resolve",
            "index",
            "bootstrap",
            "deb",
            "pool",
        ],
    );
    contains(
        "STEPS",
        "crates",
        &[
            "atomos-archive",
            "atomos-modulekit",
            "atomos-config",
            "atomos-debian",
        ],
    );
    contains(
        "RECIPES",
        "modules",
        &["facility", "sandbox", "layer", "resolve"],
    );
    contains("BLOCKS", "crates", &["atomos-image"]);
    contains("INDEX", "modules", &["index", "manifest"]);
    contains("INDEX", "crates", &["atomos-debian"]);
    contains("CONTAINERS", "modules", &["containers"]);
    contains("CONTAINERS", "crates", &["atomos-oci", "atomos-archive"]);
    // The image's kept actions (roadmap M15.79): the caches by the code that
    // makes them and writes down what they changed, the builders' confining
    // sandbox apart; the pack by the packing and the image's filesystem and
    // verity writers; the assembly by the code that lays a UKI out.
    contains("CACHES", "modules", &["image_caches", "layer", "audit"]);
    contains("CACHES", "crates", &["atomos-modulekit"]);
    contains("SANDBOX", "modules", &["sandbox"]);
    contains("PACK", "modules", &["packing", "store", "bootstrap"]);
    contains("PACK", "crates", &["atomos-image"]);
    contains("ASSEMBLY", "modules", &["deliver", "pcr_policy"]);
    contains("ASSEMBLY", "crates", &["atomos-image"]);
    // Each number is a literal of its own: the nine kinds never share a
    // name by sharing an epoch's line.
    let numbers: BTreeSet<&str> = GENERATED
        .lines()
        .filter_map(|line| line.split_once(": [u8; 32] = "))
        .map(|(_, number)| number)
        .collect();
    let kinds: BTreeSet<&str> = ENTRIES.iter().map(|(constant, _)| *constant).collect();
    assert_eq!(numbers.len(), kinds.len(), "{GENERATED}");
}

/// What `syn` reads of one module of the engine: the top-level names its
/// paths go through.
#[derive(Default)]
struct Paths {
    /// How deep the item being read is below the crate's root.
    depth: usize,
    /// Whether the file is the root.
    root: bool,
    /// The names found.
    found: BTreeSet<String>,
}

impl Paths {
    /// A path's segments, from the top level where it goes through it.
    fn segments(&mut self, names: &[String]) {
        let supers = names.iter().take_while(|name| *name == "super").count();
        let after = match names.first().map(String::as_str) {
            Some("crate") => names.get(1),
            Some("self") if self.depth == 0 => names.get(1),
            Some("super") if supers == self.depth => names.get(supers),
            Some(_) if self.depth == 0 && self.root && names.len() > 1 => names.first(),
            _ => None,
        };
        if let Some(name) = after {
            self.found.insert(name.clone());
        }
    }

    /// A `use` tree's paths, `prefix` the segments before it.
    fn tree(&mut self, prefix: &mut Vec<String>, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.tree(prefix, &path.tree);
                prefix.pop();
            }
            syn::UseTree::Name(name) => {
                prefix.push(name.ident.to_string());
                self.segments(prefix);
                prefix.pop();
            }
            syn::UseTree::Rename(rename) => {
                prefix.push(rename.ident.to_string());
                self.segments(prefix);
                prefix.pop();
            }
            syn::UseTree::Glob(_) => {
                prefix.push("*".to_owned());
                self.segments(prefix);
                prefix.pop();
            }
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.tree(prefix, item);
                }
            }
        }
    }
}

/// Whether an item is compiled only for tests.
fn for_tests(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

impl<'ast> Visit<'ast> for Paths {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attributes: &[syn::Attribute] = match item {
            syn::Item::Fn(function) => &function.attrs,
            syn::Item::Mod(module) => &module.attrs,
            syn::Item::Use(import) => &import.attrs,
            syn::Item::Impl(implementation) => &implementation.attrs,
            syn::Item::Const(constant) => &constant.attrs,
            _ => &[],
        };
        if !for_tests(attributes) {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if module.content.is_some() {
            self.depth += 1;
            syn::visit::visit_item_mod(self, module);
            self.depth -= 1;
        }
    }

    fn visit_item_use(&mut self, import: &'ast syn::ItemUse) {
        self.tree(&mut Vec::new(), &import.tree);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let names: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        self.segments(&names);
        syn::visit::visit_path(self, path);
    }
}

/// The module a file of `source` is of, and how deep it is.
fn module_of(source: &Path, file: &Path) -> (String, usize) {
    let relative = file.strip_prefix(source).expect("under the source");
    let parts: Vec<String> = relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts == ["lib.rs"] {
        return ("crate".to_owned(), 0);
    }
    let depth = parts.len() - usize::from(parts.last().is_some_and(|last| last == "mod.rs"));
    (parts[0].trim_end_matches(".rs").to_owned(), depth)
}

/// Every `.rs` file under `directory`.
fn rust_files(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).expect("listed") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            found.extend(rust_files(&path));
        } else if path.extension().is_some_and(|kind| kind == "rs") {
            found.push(path);
        }
    }
    found
}

#[test]
fn every_module_syn_finds_an_entry_reaching_is_in_its_epoch() {
    // Technique: differential testing; oracle: `syn`'s parse of the
    // engine's source, an implementation independent of the epoch's lexer --
    // the closure of `crate::`, `super::` and the root's paths, test items
    // left out, from each kind's entry. The derived epoch may hold more (an
    // `impl` reaching back, a path inside a macro); never less.
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut reaches: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in rust_files(&source) {
        let (module, depth) = module_of(&source, &file);
        let text = std::fs::read_to_string(&file).expect("read");
        let parsed = syn::parse_file(&text)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
        let mut paths = Paths {
            depth,
            root: depth == 0,
            ..Paths::default()
        };
        paths.visit_file(&parsed);
        reaches.entry(module).or_default().extend(paths.found);
    }
    let modules: BTreeSet<String> = reaches.keys().cloned().collect();
    for (constant, entry) in ENTRIES {
        let mut closure = BTreeSet::new();
        let mut left = vec![entry.to_owned()];
        while let Some(module) = left.pop() {
            if !closure.insert(module.clone()) {
                continue;
            }
            for reached in reaches.get(&module).into_iter().flatten() {
                if reached == "*" {
                    left.extend(modules.iter().cloned());
                } else if modules.contains(reached) {
                    left.push(reached.clone());
                }
            }
        }
        let derived = made_of(constant, "modules");
        let missing: Vec<&String> = closure.difference(&derived).collect();
        assert!(
            missing.is_empty(),
            "{constant}: syn finds {entry} reaching {missing:?}, which its epoch leaves out"
        );
    }
}
