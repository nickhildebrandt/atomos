// SPDX-License-Identifier: Apache-2.0

//! The part of the finished tree an image cache is made from, and nothing
//! else of it (roadmap M15.102).
//!
//! A cache is a function of its input files alone: the same files give the
//! same bytes, and a file it does not read cannot change it. So it is never
//! handed the tree. It is handed a [`View`]: the files and directories it
//! names, each found as the kernel finds it -- every directory on the way
//! and every link followed held in the view with it, so that a path the
//! cache asks for leads where it leads in the image -- and each named
//! directory's entries with what their links lead to. What the view does
//! not hold, the cache cannot see; two trees that give two equal views give
//! one cache. That is the key an action of the build's graph is named by
//! (roadmap M15.79), and the reason a change to one cache's inputs makes
//! that cache again and no other.

use std::collections::BTreeMap;

use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

use crate::deliver::walked;

/// The entries of the finished tree a cache is made from, by their keys:
/// each path without its leading `/`, borrowed from the tree rather than
/// copied.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct View<'a> {
    entries: BTreeMap<String, &'a Entry>,
}

impl<'a> View<'a> {
    /// The view of `tree` that holds each of `files` and each of
    /// `directories` with its entries, every one found as the kernel finds
    /// it. A path the tree does not hold is not in the view, as it is not in
    /// the image.
    #[must_use]
    pub(crate) fn of(tree: &'a Rootfs, files: &[String], directories: &[String]) -> Self {
        let mut view = Self::default();
        for path in files {
            view.hold(tree, path);
        }
        for path in directories {
            let Some(key) = view.hold(tree, path) else {
                continue;
            };
            let Some((_, Content::Directory, _)) = walked(tree.entries(), &key) else {
                continue;
            };
            let inside = format!("{key}/");
            let children: Vec<String> = tree
                .entries()
                .range(inside.clone()..)
                .take_while(|(child, _)| child.starts_with(&inside))
                .filter(|(child, _)| !child[inside.len()..].contains('/'))
                .map(|(child, _)| format!("/{child}"))
                .collect();
            for child in children {
                view.hold(tree, &child);
            }
        }
        view
    }

    /// `path` of `tree` held in the view: the entry it leads to, every
    /// directory on the way and every link followed, and a hard link's file.
    /// The key it leads to, or `None` where it leads nowhere.
    fn hold(&mut self, tree: &'a Rootfs, path: &str) -> Option<String> {
        let entries = tree.entries();
        // The link itself where it leads nowhere: what the image holds there.
        self.with_ancestors(entries, path.trim_start_matches('/'));
        let (key, content, links) = walked(entries, path)?;
        for (link, _) in &links {
            self.with_ancestors(entries, link);
        }
        self.with_ancestors(entries, &key);
        if let Content::HardLink(target) = content {
            self.with_ancestors(entries, target);
        }
        Some(key)
    }

    /// The entry at `key` and every directory above it, each that the tree
    /// holds.
    fn with_ancestors(&mut self, entries: &'a BTreeMap<String, Entry>, key: &str) {
        let on_the_way = std::iter::successors(Some(key), |above| {
            above.rsplit_once('/').map(|(parent, _)| parent)
        });
        for (at, entry) in on_the_way.filter_map(|at| entries.get(at).map(|entry| (at, entry))) {
            self.entries.entry(at.to_owned()).or_insert(entry);
        }
    }

    /// The file `path` leads to, followed through every link on the way: its
    /// key and its bytes.
    #[must_use]
    pub(crate) fn file(&self, path: &str) -> Option<(String, &[u8])> {
        crate::deliver::followed(&self.entries, path).map(|(key, bytes, _)| (key, bytes))
    }

    /// The bytes of the file `path` leads to.
    #[must_use]
    pub(crate) fn read(&self, path: &str) -> Option<&[u8]> {
        self.file(path).map(|(_, bytes)| bytes)
    }

    /// The key of the directory `path` leads to.
    #[must_use]
    pub(crate) fn directory(&self, path: &str) -> Option<String> {
        crate::deliver::directory(&self.entries, path)
    }

    /// The entries the view holds directly in the directory `key`, by name,
    /// in the order of their names' bytes.
    pub(crate) fn children<'b>(
        &'b self,
        key: &str,
    ) -> impl Iterator<Item = (&'b str, &'a Entry)> + 'b {
        let inside = if key.is_empty() {
            String::new()
        } else {
            format!("{key}/")
        };
        let length = inside.len();
        self.entries
            .range(inside.clone()..)
            .take_while(move |(child, _)| child.starts_with(&inside))
            .filter_map(move |(child, entry)| {
                let name = &child[length..];
                (!name.is_empty() && !name.contains('/')).then_some((name, *entry))
            })
    }

    /// What `path` is, followed through every link on the way: a file, a
    /// directory, or nothing the image holds.
    #[must_use]
    pub(crate) fn is(&self, path: &str) -> Is {
        match walked(&self.entries, path) {
            Some((_, Content::Directory, _)) => Is::Directory,
            Some((_, Content::File(_) | Content::HardLink(_), _)) => Is::File,
            Some((_, Content::Symlink(_), _)) | None => Is::Nothing,
        }
    }
}

/// What a path leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Is {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// Nothing: no entry, or a link that leads nowhere.
    Nothing,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

    use super::{Is, View};

    /// A merged `/usr`'s tree: `/lib` a link to `usr/lib`, a library and
    /// the link that names it by its soname, and a file the view is not
    /// asked for.
    fn tree() -> Rootfs {
        let mut tree = Rootfs::new();
        tree.directory("/usr/lib", 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("made");
        tree.link("/lib", "usr/lib").expect("linked");
        tree.write("/usr/lib/libz.so.1.3", b"z", 0o644)
            .expect("written");
        tree.link("/usr/lib/libz.so.1", "libz.so.1.3")
            .expect("linked");
        tree.write("/etc/unrelated", b"x", 0o644).expect("written");
        tree
    }

    /// Verifies: REQ-BUILD-714. Technique: partition. Oracle: specification.
    #[test]
    fn a_view_holds_what_it_names_and_the_way_there_and_nothing_else() {
        let tree = tree();
        let view = View::of(&tree, &[], &["/lib".to_owned()]);
        let keys: Vec<&str> = view.entries.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "lib",
                "usr",
                "usr/lib",
                "usr/lib/libz.so.1",
                "usr/lib/libz.so.1.3"
            ]
        );
        assert_eq!(view.directory("/lib").as_deref(), Some("usr/lib"));
        assert_eq!(
            view.file("/lib/libz.so.1"),
            Some(("usr/lib/libz.so.1.3".to_owned(), &b"z"[..]))
        );
        assert_eq!(view.read("/etc/unrelated"), None);
        assert_eq!(view.is("/lib"), Is::Directory);
        assert_eq!(view.is("/lib/libz.so.1"), Is::File);
        assert_eq!(view.is("/lib/libz.so.2"), Is::Nothing);
        let names: Vec<&str> = view.children("usr/lib").map(|(name, _)| name).collect();
        assert_eq!(names, ["libz.so.1", "libz.so.1.3"]);
        let top: Vec<&str> = view.children("").map(|(name, _)| name).collect();
        assert_eq!(top, ["lib", "usr"]);
    }

    /// Verifies: REQ-BUILD-714. Technique: partition. Oracle: specification.
    #[test]
    fn a_directory_asked_for_that_is_a_file_is_held_without_children() {
        let tree = tree();
        let view = View::of(&tree, &[], &["/usr/lib/libz.so.1".to_owned()]);
        let keys: Vec<&str> = view.entries.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["usr", "usr/lib", "usr/lib/libz.so.1", "usr/lib/libz.so.1.3"]
        );
        assert_eq!(view.directory("/usr/lib/libz.so.1"), None);
        assert_eq!(view.is("/usr/lib/libz.so.1"), Is::File);
    }

    /// Verifies: REQ-BUILD-714. Technique: metamorphic. Oracle: relation.
    #[test]
    fn a_change_outside_a_view_leaves_it_as_it_was_and_one_inside_changes_it() {
        let named = ["/etc/named".to_owned()];
        let mut tree = tree();
        tree.write("/etc/named", b"one", 0o644).expect("written");
        let held = |tree: &Rootfs| -> BTreeMap<String, Entry> {
            View::of(tree, &named, &["/lib".to_owned()])
                .entries
                .into_iter()
                .map(|(key, entry)| (key, entry.clone()))
                .collect()
        };
        let before = held(&tree);
        tree.write("/etc/unrelated", b"y", 0o644).expect("written");
        assert_eq!(held(&tree), before);
        tree.write("/etc/named", b"two", 0o644).expect("written");
        let after = View::of(&tree, &named, &["/lib".to_owned()]);
        assert_eq!(after.read("/etc/named"), Some(&b"two"[..]));
    }

    /// Verifies: REQ-BUILD-714. Technique: partition. Oracle: specification.
    #[test]
    fn a_link_that_leads_nowhere_is_held_as_the_image_holds_it() {
        let mut tree = Rootfs::new();
        tree.link("/etc/dangling", "/nowhere").expect("linked");
        let view = View::of(&tree, &["/etc/dangling".to_owned()], &[]);
        assert!(view.entries.contains_key("etc/dangling"));
        assert_eq!(view.is("/etc/dangling"), Is::Nothing);
        assert_eq!(
            View::of(&tree, &["/nowhere".to_owned()], &[]),
            View::default()
        );
    }

    /// Verifies: REQ-BUILD-714. Technique: partition. Oracle: specification.
    #[test]
    fn a_hard_link_is_held_with_the_file_it_names() {
        let mut tree = Rootfs::new();
        tree.write("/usr/bin/first", b"program", 0o755)
            .expect("written");
        let mut second = Entry::file("", 0o755);
        second.content = Content::HardLink("usr/bin/first".to_owned());
        tree.put("/usr/sbin/second", second).expect("written");
        let view = View::of(&tree, &["/usr/sbin/second".to_owned()], &[]);
        assert_eq!(view.read("/usr/sbin/second"), Some(&b"program"[..]));
        assert_eq!(view.is("/usr/sbin/second"), Is::File);
    }
}
