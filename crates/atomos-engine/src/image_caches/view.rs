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

use std::borrow::Borrow;
use std::collections::BTreeMap;

use atomos_modulekit::rootfs::{
    Content, Entry, LastComponent, Resolved, Rootfs, Unresolvable, resolve_entries,
};

/// What the tree's root is, which it holds no entry for.
static ROOT: Content = Content::Directory;

/// What `path` leads to in `entries`, every link on the way and its last
/// component followed, by the image's one walk of its links
/// ([`resolve_entries`]): where it leads and what is there, or `None` where
/// it names nothing.
///
/// # Errors
///
/// [`Unresolvable`] where the walk goes round the links, a fault of what
/// laid them, which the build says rather than answers for.
fn reached<'e, E: Borrow<Entry>>(
    entries: &'e BTreeMap<String, E>,
    path: &str,
) -> Result<Option<(Resolved, &'e Content)>, Unresolvable> {
    let resolved = match resolve_entries(entries, path, LastComponent::Follow) {
        Ok(resolved) => resolved,
        Err(unresolvable) if unresolvable.names_nothing() => return Ok(None),
        Err(unresolvable) => return Err(unresolvable),
    };
    let content = if resolved.key.is_empty() {
        &ROOT
    } else {
        match entries.get(&resolved.key) {
            Some(entry) => &entry.borrow().content,
            None => return Ok(None),
        }
    };
    Ok(Some((resolved, content)))
}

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
    ///
    /// # Errors
    ///
    /// [`Unresolvable`] where a path goes round the tree's links.
    pub(crate) fn of(
        tree: &'a Rootfs,
        files: &[String],
        directories: &[String],
    ) -> Result<Self, Unresolvable> {
        let mut view = Self::default();
        for path in files {
            view.hold(tree, path)?;
        }
        for path in directories {
            let Some(key) = view.hold(tree, path)? else {
                continue;
            };
            let Some((_, Content::Directory)) = reached(tree.entries(), &key)? else {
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
                view.hold(tree, &child)?;
            }
        }
        Ok(view)
    }

    /// `path` of `tree` held in the view: the entry it leads to, every
    /// directory on the way and every link followed, and a hard link's file.
    /// The key it leads to, or `None` where it leads nowhere.
    ///
    /// # Errors
    ///
    /// [`Unresolvable`] where `path` goes round the tree's links.
    fn hold(&mut self, tree: &'a Rootfs, path: &str) -> Result<Option<String>, Unresolvable> {
        let entries = tree.entries();
        // The link itself where it leads nowhere: what the image holds there.
        self.with_ancestors(entries, path.trim_start_matches('/'));
        let Some((resolved, _)) = reached(entries, path)? else {
            return Ok(None);
        };
        for (link, _) in &resolved.links {
            self.with_ancestors(entries, link);
        }
        self.with_ancestors(entries, &resolved.key);
        if let Some(file) = &resolved.file {
            self.with_ancestors(entries, file);
        }
        Ok(Some(resolved.key))
    }

    /// What `path` leads to in the view. Every link the view holds was
    /// followed without going round when it was held, so a walk of the view
    /// that goes round its links is one of a path it was not asked for,
    /// which leads nowhere in it.
    fn reached(&self, path: &str) -> Option<(Resolved, &Content)> {
        reached(&self.entries, path).ok().flatten()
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
        let (resolved, _) = self.reached(path)?;
        match &self.entries.get(resolved.holder())?.content {
            Content::File(bytes) => Some((resolved.key, bytes.as_slice())),
            _ => None,
        }
    }

    /// The bytes of the file `path` leads to.
    #[must_use]
    pub(crate) fn read(&self, path: &str) -> Option<&[u8]> {
        self.file(path).map(|(_, bytes)| bytes)
    }

    /// The key of the directory `path` leads to.
    #[must_use]
    pub(crate) fn directory(&self, path: &str) -> Option<String> {
        match self.reached(path)? {
            (resolved, Content::Directory) => Some(resolved.key),
            _ => None,
        }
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
        match self.reached(path) {
            Some((_, Content::Directory)) => Is::Directory,
            Some((_, Content::File(_) | Content::HardLink(_))) => Is::File,
            Some((_, Content::Symlink(_))) | None => Is::Nothing,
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays a tree as the package manager does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn tree() -> Rootfs {
        let mut tree = Rootfs::payload();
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
        let view = View::of(&tree, &[], &["/lib".to_owned()]).expect("resolves");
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

    /// Verifies: REQ-BUILD-714. Technique: boundary, the root, which
    /// the tree holds no entry for, and a directory asked for as a file.
    /// Oracle: specification.
    #[test]
    fn the_root_is_a_directory_and_a_directory_is_no_file() {
        let tree = tree();
        let view = View::of(&tree, &[], &["/lib".to_owned()]).expect("resolves");
        assert_eq!(view.is("/"), Is::Directory);
        assert_eq!(view.directory("/").as_deref(), Some(""));
        assert_eq!(view.file("/lib"), None);
        assert_eq!(view.read("/usr/lib"), None);
    }

    /// Verifies: REQ-BUILD-714. Technique: partition. Oracle: specification.
    #[test]
    fn a_directory_asked_for_that_is_a_file_is_held_without_children() {
        let tree = tree();
        let view = View::of(&tree, &[], &["/usr/lib/libz.so.1".to_owned()]).expect("resolves");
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
                .expect("resolves")
                .entries
                .into_iter()
                .map(|(key, entry)| (key, entry.clone()))
                .collect()
        };
        let before = held(&tree);
        tree.write("/etc/unrelated", b"y", 0o644).expect("written");
        assert_eq!(held(&tree), before);
        tree.write("/etc/named", b"two", 0o644).expect("written");
        let after = View::of(&tree, &named, &["/lib".to_owned()]).expect("resolves");
        assert_eq!(after.read("/etc/named"), Some(&b"two"[..]));
    }

    /// Verifies: REQ-BUILD-714. Technique: partition. Oracle: specification.
    #[test]
    fn a_link_that_leads_nowhere_is_held_as_the_image_holds_it() {
        let mut tree = Rootfs::new();
        tree.link("/etc/dangling", "/nowhere").expect("linked");
        let view = View::of(&tree, &["/etc/dangling".to_owned()], &[]).expect("resolves");
        assert!(view.entries.contains_key("etc/dangling"));
        assert_eq!(view.is("/etc/dangling"), Is::Nothing);
        assert_eq!(
            View::of(&tree, &["/nowhere".to_owned()], &[]).expect("resolves"),
            View::default()
        );
    }

    /// Verifies: REQ-BUILD-714. Technique: partition, a path through links
    /// that go round or one beside them. Oracle: specification (the one
    /// walk's `ELOOP`).
    #[test]
    fn a_path_that_goes_round_the_links_is_refused() {
        let mut tree = Rootfs::new();
        tree.link("/etc/one", "two").expect("linked");
        tree.link("/etc/two", "one").expect("linked");
        tree.write("/etc/beside", b"x", 0o644).expect("written");
        assert!(matches!(
            View::of(&tree, &["/etc/one".to_owned()], &[]),
            Err(atomos_modulekit::rootfs::Unresolvable::Loop { .. })
        ));
        assert!(matches!(
            View::of(&tree, &[], &["/etc".to_owned()]),
            Err(atomos_modulekit::rootfs::Unresolvable::Loop { .. })
        ));
        let view = View::of(&tree, &["/etc/beside".to_owned()], &[]).expect("resolves");
        assert_eq!(view.read("/etc/beside"), Some(&b"x"[..]));
        assert_eq!(view.is("/etc/one"), Is::Nothing);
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
        let view = View::of(&tree, &["/usr/sbin/second".to_owned()], &[]).expect("resolves");
        assert_eq!(view.read("/usr/sbin/second"), Some(&b"program"[..]));
        assert_eq!(view.is("/usr/sbin/second"), Is::File);
    }
}
