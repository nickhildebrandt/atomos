// SPDX-License-Identifier: Apache-2.0

//! Where a link inside a project leads, as the kernel resolves it
//! (`path_resolution(7)`): a name at a time from the link's directory, each
//! link on the way replaced by its target and a `..` climbing from where the
//! links before it led -- never by the text of the target alone, which a
//! chain of links each harmless by its words can lead out by (decision 0375).
//!
//! One rule for every place that asks: the check step, which refuses a link
//! the build would copy as a link that leads out of the project
//! ([`crate::inputs::check`]), the version of the project, which holds no
//! such link, and the checkout, which writes none -- each looking up the
//! names where it reads them: the disk ([`on_disk`]), or a version's tree.

use std::collections::VecDeque;
use std::path::Path;

/// The most links a resolution follows, as the kernel's `ELOOP` bound
/// (`path_resolution(7)`): past it a path resolves to nothing.
pub const MOST_LINKS: usize = 40;

/// What a name in the project is, as a resolution meets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// A directory, which the resolution goes into.
    Directory,
    /// A link, to its target, which the resolution follows.
    Link(String),
    /// Anything else: a file, a device.
    Other,
    /// Nothing: what follows is resolved by its words alone.
    Missing,
}

/// Where a link leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leads {
    /// To a place inside the project, or its directory itself.
    Inside,
    /// Out of the project: by an absolute target, or by a `..` above its
    /// directory.
    Outside,
    /// Nowhere: through more than [`MOST_LINKS`] links, which the kernel
    /// refuses to follow.
    Nowhere,
}

/// Where the link at `link` -- its path in the project's directory -- whose
/// target is `target` leads, each name on the way looked up by `look` by its
/// path in the project's directory. The link's own directory is taken as it
/// is: a path the caller reached by names alone.
///
/// # Errors
///
/// What `look` answered.
pub fn leads<E>(
    link: &str,
    target: &str,
    mut look: impl FnMut(&str) -> Result<Found, E>,
) -> Result<Leads, E> {
    let mut at: Vec<&str> = names(link).collect();
    at.pop();
    let mut at: Vec<String> = at.into_iter().map(str::to_owned).collect();
    let mut pending: VecDeque<String> = VecDeque::new();
    let mut followed = 0;
    let mut next = target.to_owned();
    loop {
        if next.starts_with('/') {
            return Ok(Leads::Outside);
        }
        for name in names(&next).rev() {
            pending.push_front(name.to_owned());
        }
        let Some(link) = walked(&mut at, &mut pending, &mut look)? else {
            return Ok(if at.is_empty() && climbed_out(&pending) {
                Leads::Outside
            } else {
                Leads::Inside
            });
        };
        followed += 1;
        if followed >= MOST_LINKS {
            return Ok(Leads::Nowhere);
        }
        next = link;
    }
}

/// The names of `path`, but for empty ones and `.`.
fn names(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/')
        .filter(|name| !name.is_empty() && *name != ".")
}

/// Whether the walk stopped at a `..` above the project's directory: what
/// [`walked`] leaves at the front of `pending` when it does.
fn climbed_out(pending: &VecDeque<String>) -> bool {
    pending.front().is_some_and(|name| name == "..")
}

/// `pending` walked from `at` a name at a time: the target of the first
/// link met, taken out of `pending`, or none where the walk ends -- every
/// name walked, or a `..` above the project's directory left at its front.
fn walked<E>(
    at: &mut Vec<String>,
    pending: &mut VecDeque<String>,
    look: &mut impl FnMut(&str) -> Result<Found, E>,
) -> Result<Option<String>, E> {
    while let Some(name) = pending.pop_front() {
        if name == ".." {
            if at.pop().is_none() {
                pending.push_front(name);
                return Ok(None);
            }
            continue;
        }
        let here = if at.is_empty() {
            name.clone()
        } else {
            format!("{}/{name}", at.join("/"))
        };
        match look(&here)? {
            Found::Link(target) => return Ok(Some(target)),
            Found::Directory | Found::Other | Found::Missing => at.push(name),
        }
    }
    Ok(None)
}

/// A look-up of names on the disk below the project's directory `root`,
/// never through a link: what [`leads`] asks of a project as it lies.
pub fn on_disk(root: &Path) -> impl FnMut(&str) -> Result<Found, std::io::Error> + '_ {
    move |path| {
        let place = root.join(path);
        match std::fs::symlink_metadata(&place) {
            Ok(metadata) if metadata.is_symlink() => Ok(Found::Link(
                std::fs::read_link(&place)?.to_string_lossy().into_owned(),
            )),
            Ok(metadata) if metadata.is_dir() => Ok(Found::Directory),
            Ok(_) => Ok(Found::Other),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(Found::Missing)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::convert::Infallible;

    use super::{Found, Leads, MOST_LINKS, leads, on_disk};

    /// A look-up over `things`, by path: each a link to its target, or a
    /// directory where it is `None`; anything else missing.
    fn over(
        things: &BTreeMap<&str, Option<&str>>,
    ) -> impl FnMut(&str) -> Result<Found, Infallible> {
        move |path| {
            Ok(match things.get(path) {
                Some(Some(target)) => Found::Link((*target).to_owned()),
                Some(None) => Found::Directory,
                None => Found::Missing,
            })
        }
    }

    fn led(things: &[(&str, Option<&str>)], link: &str, target: &str) -> Leads {
        let things: BTreeMap<&str, Option<&str>> = things.iter().copied().collect();
        match leads(link, target, over(&things)) {
            Ok(leads) => leads,
            Err(never) => match never {},
        }
    }

    #[test]
    fn a_target_leads_where_its_words_lead_where_no_link_is_on_the_way() {
        // Technique: partition over a target's words -- beside, above
        // within, the project's directory itself, absolute, climbing out,
        // through a name that is not there; oracle: path_resolution(7).
        let things = [("etc", None)];
        assert_eq!(led(&things, "etc/issue", "motd"), Leads::Inside);
        assert_eq!(led(&things, "etc/issue", "../etc/./motd"), Leads::Inside);
        assert_eq!(led(&things, "etc/issue", ".."), Leads::Inside);
        assert_eq!(led(&things, "etc/issue", "/etc/passwd"), Leads::Outside);
        assert_eq!(led(&things, "etc/issue", "../../passwd"), Leads::Outside);
        assert_eq!(led(&things, "issue", "gone/../.."), Leads::Outside);
        assert_eq!(led(&things, "issue", "gone/x/.."), Leads::Inside);
    }

    #[test]
    fn a_chain_of_links_each_inside_by_its_words_is_followed_out() {
        // Technique: state transition through links -- the review's chain
        // `p/q/a -> b/../../..`, `p/q/b -> ../../z`, each inside by its
        // words, out through the link on the way; an absolute link on the
        // way; a link above that climbs back in; oracle: path_resolution(7),
        // a `..` climbs from where the link before it led.
        let things = [
            ("z", None),
            ("p", None),
            ("p/q", None),
            ("p/q/b", Some("../../z")),
            ("p/q/away", Some("/etc")),
            ("p/q/up", Some("..")),
        ];
        assert_eq!(led(&things, "p/q/a", "b/../../.."), Leads::Outside);
        assert_eq!(led(&things, "p/q/a", "b/.."), Leads::Inside);
        assert_eq!(led(&things, "p/q/a", "away/x"), Leads::Outside);
        assert_eq!(led(&things, "p/q/a", "up/q/b"), Leads::Inside);
    }

    #[test]
    fn a_loop_leads_nowhere_after_the_kernel_s_bound() {
        // Technique: boundary -- a link to itself, and a chain one short
        // of the bound; oracle: path_resolution(7), ELOOP after 40 links.
        assert_eq!(led(&[("loop", Some("loop"))], "a", "loop"), Leads::Nowhere);
        let chain: Vec<(String, Option<String>)> = (0..MOST_LINKS - 2)
            .map(|step| (format!("l{step}"), Some(format!("l{}", step + 1))))
            .collect();
        let things: Vec<(&str, Option<&str>)> = chain
            .iter()
            .map(|(name, target)| (name.as_str(), target.as_deref()))
            .collect();
        assert_eq!(led(&things, "a", "l0"), Leads::Inside);
    }

    #[test]
    fn the_disk_is_looked_up_as_it_lies_never_through_a_link() {
        // Technique: equivalence partitions over what lies at a name -- a
        // directory, a file, a link (not followed), nothing, a name below a
        // file; oracle: lstat(2), ENOENT and ENOTDIR both nothing there.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        std::fs::create_dir(root.join("etc")).expect("a directory");
        std::fs::write(root.join("motd"), "hi\n").expect("a file");
        std::os::unix::fs::symlink("etc", root.join("alias")).expect("a link");
        let mut look = on_disk(root);
        for (path, found) in [
            ("etc", Found::Directory),
            ("motd", Found::Other),
            ("alias", Found::Link("etc".to_owned())),
            ("gone", Found::Missing),
            ("motd/below", Found::Missing),
        ] {
            assert_eq!(look(path).expect("looked up"), found, "{path}");
        }
    }
}
