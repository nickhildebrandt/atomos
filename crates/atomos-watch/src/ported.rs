// SPDX-License-Identifier: Apache-2.0

//! The ported kind of the upstream watch (desktop rule R19.3; roadmap
//! M22.34 as amended 2026-12-29): what a port's upstream changed after the
//! point the port follows, read for its security fixes.
//!
//! A port is read from its manifest -- the upstream, its repository and
//! the point followed, a tag or a commit -- and from its `ATTRIBUTION.md`,
//! whose `## Files` names the upstream files it follows; the crates of one
//! app that follow one upstream at one point are read once
//! (C-ORIGIN-1 holds an app to one point). Read are the commits after the
//! point up to the default branch's newest and to each newer stable tag
//! that change a file followed, each classified by upstream's own markers
//! ([`classification`](super::classification)):
//!
//! - a **security fix** is a work item of its own, urgent, its deadline
//!   two days after the day it is first found -- security fixes never
//!   wait (the owner, 2026-12-22 21:40) and are ordinary updates of
//!   atomos (22:37) -- open until the port follows a point past it, when
//!   the upstream, read, no longer asks it and it closes;
//! - **the rest** -- the other changes and the newer tags -- is one item of
//!   upkeep with no deadline, which roadmap M22.34 counts from 1.0.
//!
//! A file the record names that the upstream does not hold at the point
//! followed is an urgent item at once: the record is wrong, and a change to
//! the file it meant would go unread.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_cargo_workspace::origin::{self, Kind, Source};
use atomos_conformance::origin::Mapped;
use jiff::civil::Date;

use super::Error;
use super::answers::{self, Answers, Asked};
use super::classification::{Class, classify};
use super::feeds::{Change, Tag, is_commit};
use super::items::{Found, Key, Urgency};
use super::survey::{Surveyed, release_of, tag_in_development};
use super::upstreams::{Unread, Upstreams};

/// How Git names the default branch's newest commit in the watch's clone.
pub const DEFAULT_BRANCH: &str = "refs/remotes/origin/HEAD";

/// How many subjects of upkeep an item names.
const SUBJECTS: usize = 5;

/// An upstream a port follows, and the crates that follow it at one point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// The directories of the crates, joined by ` and `.
    pub directory: String,
    /// The upstream's name.
    pub name: String,
    /// Its repository.
    pub url: String,
    /// The point followed: a tag or a commit.
    pub follows: String,
    /// The upstream files the crates' records name, each once.
    pub files: BTreeSet<String>,
}

impl Port {
    /// Its item of `release`: a commit, or the point followed.
    fn key(&self, release: &str) -> Key {
        Key::new(&self.directory, &self.name, release)
    }

    /// Its source, as the watch names it in the days it was read.
    #[must_use]
    pub fn source_name(&self) -> String {
        format!("git {}", self.url)
    }

    /// Whether the crate at `directory` is one of its crates.
    #[must_use]
    pub fn holds(&self, directory: &str) -> bool {
        self.directory.split(" and ").any(|part| part == directory)
    }
}

/// What makes one port read once: the upstream, its repository and the
/// point followed.
type Group = (String, String, String);

/// Every port of the checkout at `root`: each upstream of a ported crate,
/// once for the crates that follow it at one point, with the upstream
/// files their records name.
///
/// # Errors
///
/// [`Error`]: a manifest or a record that cannot be read, or a port that
/// follows no repository.
pub fn ports(root: &Path) -> Result<Vec<Port>, Error> {
    let manifests = atomos_ci::adopted::manifests(root).map_err(Error::Manifests)?;
    let mut grouped: BTreeMap<Group, (Vec<String>, BTreeSet<String>)> = BTreeMap::new();
    for (manifest, text) in &manifests {
        let origin = origin::read(text).map_err(|error| Error::Undeclared {
            manifest: manifest.clone(),
            error,
        })?;
        if origin.kind() != Kind::Ported {
            continue;
        }
        let directory = manifest.strip_suffix("/Cargo.toml").unwrap_or(manifest);
        let record = super::read(root, &format!("{directory}/ATTRIBUTION.md"))?;
        for upstream in origin.upstreams() {
            let Source::Git(url) = upstream.source() else {
                return Err(Error::Record {
                    file: manifest.clone(),
                    why: format!(
                        "ported code follows a repository, and {} is a crates.io release",
                        upstream.name()
                    ),
                });
            };
            let follows = upstream.follows().unwrap_or(upstream.version()).to_owned();
            let (directories, files) = grouped
                .entry((upstream.name().to_owned(), url.clone(), follows))
                .or_default();
            directories.push(directory.to_owned());
            let mut mapped = Mapped::default();
            mapped.add(directory, &record, upstream.name());
            files.extend(mapped.files.into_keys());
        }
    }
    Ok(grouped
        .into_iter()
        .map(|((name, url, follows), (directories, files))| Port {
            directory: directories.join(" and "),
            name,
            url,
            follows,
            files,
        })
        .collect())
}

/// The newer stable tags of `listed` after the tag `follows`, oldest first.
fn newer_tags<'a>(listed: &'a [Tag], follows: &str) -> Vec<&'a Tag> {
    let Some(pinned) = release_of(follows) else {
        return Vec::new();
    };
    let mut newer: Vec<(_, &Tag)> = listed
        .iter()
        .filter_map(|tag| Some((release_of(&tag.name)?, tag)))
        .filter(|(version, _)| *version > pinned && !tag_in_development(version))
        .collect();
    newer.sort_by(|one, other| one.0.cmp(&other.0));
    newer.into_iter().map(|(_, tag)| tag).collect()
}

/// What `port`'s upstream asks, read through `upstreams` on `today`, the
/// forges' answers taken from `previous` while fresh and those of this
/// reading written into `kept` ([`super::answers`]). A port's lag is not
/// counted ([`super::lag`] reads releases, and a port follows a point of
/// its upstream's history): its items say what it is behind.
pub fn survey(
    port: &Port,
    upstreams: &dyn Upstreams,
    (previous, kept): (&Answers, &mut Answers),
    today: Date,
) -> Surveyed {
    match read(port, upstreams, (previous, kept), today) {
        Ok(found) => Surveyed {
            found,
            lag: None,
            unread: None,
        },
        Err((found, unread)) => Surveyed {
            found,
            lag: None,
            unread: Some(unread),
        },
    }
}

/// What a read that stopped returns: what it found before, and why it
/// stopped.
type Stopped = (Vec<Found>, Unread);

/// An urgent item due today, of `what` -- the point followed, or a file
/// the record names: `port`'s record says what its upstream does not bear
/// out, `problem`. Keyed by what is wrong, it closes once the record is
/// mended, whether or not the port follows another point.
fn wrong_record(port: &Port, what: &str, problem: &str, today: Date) -> Found {
    Found::version(
        port.key(what),
        Urgency::Urgent,
        today,
        format!(
            "{} follows {} {}, and {problem}: correct the record (the manifests, and \
             ATTRIBUTION.md's `## Files`), so that the watch reads the files the port follows",
            port.directory, port.name, port.follows,
        ),
    )
}

/// `port`'s upstream read: its items, or what was found before it stopped
/// and why.
fn read(
    port: &Port,
    upstreams: &dyn Upstreams,
    (previous, kept): (&Answers, &mut Answers),
    today: Date,
) -> Result<Vec<Found>, Stopped> {
    let mut found = Vec::new();
    let listed = upstreams
        .tags(&port.url)
        .map_err(|unread| (Vec::new(), unread))?;
    let tagged = listed.iter().any(|tag| tag.name == port.follows);
    if !tagged && !is_commit(&port.follows) {
        found.push(wrong_record(
            port,
            &format!("no tag {}", port.follows),
            &format!("{} is no tag of {}", port.follows, port.url),
            today,
        ));
        return Err((
            found,
            Unread::new(&port.url, format!("no tag {}", port.follows)),
        ));
    }
    let wanted: Vec<String> = port.files.iter().cloned().collect();
    let base = upstreams
        .tree(&port.url, &port.follows, &wanted)
        .map_err(|unread| (Vec::new(), unread))?;
    found.extend(
        port.files
            .iter()
            .filter(|path| !base.contains_key(*path))
            .map(|path| wrong_record(port, path, &format!("{path} is no file of it there"), today)),
    );
    let newer = if tagged {
        newer_tags(&listed, &port.follows)
    } else {
        Vec::new()
    };
    let mut tips = vec![DEFAULT_BRANCH.to_owned()];
    tips.extend(newer.iter().map(|tag| tag.name.clone()));
    let history = match upstreams.history(&port.url, &port.follows, &tips) {
        Ok(history) => history,
        Err(unread) => return Err((found, unread)),
    };
    let relevant: Vec<&Change> = history
        .iter()
        .filter(|change| change.paths.iter().any(|path| port.files.contains(path)))
        .collect();
    // A port that follows a commit takes the stable tags its default
    // branch reached after it.
    let newer: Vec<&Tag> = if tagged {
        newer
    } else {
        listed
            .iter()
            .filter(|tag| release_of(&tag.name).is_none_or(|version| !tag_in_development(&version)))
            .filter(|tag| history.iter().any(|change| change.id == tag.commit))
            .collect()
    };
    let mut upkeep: Vec<&Change> = Vec::new();
    // A forge that does not answer for one change leaves the rest read: each
    // classified by its message alone then, and the source said unread once
    // a commit has gone unanswered past its patience.
    let mut unanswered: Option<Unread> = None;
    for change in relevant {
        let message = change.message();
        // The forge is asked only where the message does not say it already.
        let class = match classify(&message, &[]) {
            Class::Upkeep => {
                match answers::ask(previous, kept, upstreams, (&port.url, &change.id), today) {
                    Asked::Requests(requests) => classify(&message, &requests),
                    Asked::Waiting => Class::Upkeep,
                    Asked::Unread(unread) => {
                        unanswered.get_or_insert(unread);
                        Class::Upkeep
                    }
                }
            }
            security @ Class::Security(_) => security,
        };
        match class {
            Class::Security(markers) => found.push(Found::version(
                port.key(&change.id),
                Urgency::Urgent,
                change.published.min(today),
                format!(
                    "{} commit {} of {} ({}) changes {} that {} follows, a security fix: {}; read \
                     it, take it over where it matters, and move `follows` past it (desktop rule \
                     R19.3)",
                    port.name,
                    &change.id[..12],
                    change.published,
                    change.subject,
                    changed_files(change, port),
                    port.directory,
                    markers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
            Class::Upkeep => upkeep.push(change),
        }
    }
    found.extend(upkeep_item(port, &upkeep, &newer, today));
    match unanswered {
        Some(unread) => Err((found, unread)),
        None => Ok(found),
    }
}

/// The files of `port` that `change` changed, joined.
fn changed_files(change: &Change, port: &Port) -> String {
    change
        .paths
        .iter()
        .filter(|path| port.files.contains(*path))
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What the key of a port's item of upkeep begins with, before the point
/// it follows: a key of its own form, never a commit's, so that a fix
/// followed -- the point moved onto its commit -- is never the key of the
/// upkeep after it.
pub const UPKEEP: &str = "after ";

/// Whether `release`, of a port's item's key, is the item of upkeep's.
#[must_use]
pub fn upkeep(release: &str) -> bool {
    release.starts_with(UPKEEP)
}

/// The one item of upkeep of `port`: the changes of no security, `upkeep`,
/// and the newer tags, `newer`; none where there are neither.
fn upkeep_item(port: &Port, upkeep: &[&Change], newer: &[&Tag], today: Date) -> Option<Found> {
    if upkeep.is_empty() && newer.is_empty() {
        return None;
    }
    let due = upkeep
        .iter()
        .map(|change| change.published)
        .chain(newer.iter().map(|tag| tag.published))
        .min()
        .unwrap_or(today)
        .min(today);
    let subjects: Vec<String> = upkeep
        .iter()
        .take(SUBJECTS)
        .map(|change| format!("{} {}", &change.id[..12], change.subject))
        .collect();
    let tags: Vec<&str> = newer.iter().map(|tag| tag.name.as_str()).collect();
    Some(Found::version(
        port.key(&format!("{UPKEEP}{}", port.follows)),
        Urgency::Upkeep,
        due,
        format!(
            "{} commit(s) of {} after {} change a file {} follows ({}{}); newer tags: {}: upkeep, \
             read at the next reading of the port (roadmap M22.34)",
            upkeep.len(),
            port.name,
            port.follows,
            port.directory,
            subjects.join("; "),
            if upkeep.len() > SUBJECTS { "; ..." } else { "" },
            if tags.is_empty() {
                "none".to_owned()
            } else {
                tags.join(", ")
            }
        ),
    ))
}

#[cfg(test)]
mod tests {
    //! The ported kind over a stand-in of the network: a port at a tag and
    //! one at a commit, their changes classified, the record held to the
    //! upstream's files; the oracle is desktop rule R19.3 as the brief
    //! bounds it (a security fix a dated item two days out, the rest
    //! upkeep with no date) and the markers' published forms.

    use std::collections::BTreeMap;

    use jiff::civil::{Date, date};

    use super::{DEFAULT_BRANCH, Error, Port, newer_tags, ports};
    use crate::answers::{Answer, Answers};
    use crate::feeds::{Change, Commit, Entry, Request, Tag};
    use crate::items::Urgency;
    use crate::survey::Surveyed;
    use crate::upstreams::{File, Files, Unread, Upstreams};

    /// `port` read through `upstreams` on `today`, no answer kept before.
    fn survey(port: &Port, upstreams: &dyn Upstreams, today: Date) -> Surveyed {
        super::survey(
            port,
            upstreams,
            (&Answers::new(), &mut Answers::new()),
            today,
        )
    }

    const TODAY: Date = date(2099, 2, 1);

    fn id(digit: char) -> String {
        std::iter::repeat_n(digit, 40).collect()
    }

    /// An upstream of the test's own: tags 50.0 at commit 0 and 50.1 at
    /// commit 3, 51.alpha at commit 4; after 50.0 commit 1 fixes a CVE in
    /// a file followed, commit 2 is brought by a request labelled
    /// security, commit 3 is ordinary, commit 4 changes a file not
    /// followed. A repository named `unreadable` answers nothing; asking
    /// the requests of commit 5 fails.
    struct Upstream {
        files: Vec<&'static str>,
    }

    fn unread(what: &str) -> Unread {
        Unread {
            what: what.to_owned(),
            why: "not served".to_owned(),
        }
    }

    fn change(digit: char, day: i8, subject: &str, path: &str) -> Change {
        Change {
            id: id(digit),
            published: date(2099, 1, day),
            subject: subject.to_owned(),
            body: String::new(),
            paths: vec![path.to_owned()],
        }
    }

    impl Upstreams for Upstream {
        fn index(&self, name: &str) -> Result<Option<Vec<Entry>>, Unread> {
            Err(unread(name))
        }

        fn release(&self, name: &str, _version: &str, _checksum: &str) -> Result<Files, Unread> {
            Err(unread(name))
        }

        fn tags(&self, url: &str) -> Result<Vec<Tag>, Unread> {
            if url.ends_with("unreadable") {
                return Err(unread(url));
            }
            Ok(vec![
                Tag {
                    name: "50.0".to_owned(),
                    commit: id('0'),
                    published: date(2099, 1, 1),
                },
                Tag {
                    name: "50.1".to_owned(),
                    commit: id('3'),
                    published: date(2099, 1, 20),
                },
                Tag {
                    name: "51.alpha".to_owned(),
                    commit: id('4'),
                    published: date(2099, 1, 25),
                },
            ])
        }

        fn commits(&self, url: &str, _since: &str) -> Result<Vec<Commit>, Unread> {
            Err(unread(url))
        }

        fn history(&self, url: &str, since: &str, tips: &[String]) -> Result<Vec<Change>, Unread> {
            assert_eq!(tips[0], DEFAULT_BRANCH);
            if url.ends_with("history-unread") {
                return Err(unread(url));
            }
            let mut changes = vec![
                change('4', 25, "data: a new icon", "data/icon.svg"),
                change('3', 20, "window: Round the corners", "src/window.c"),
                change('2', 15, "agent: Clear the entry", "src/agent.c"),
                Change {
                    body: "Fixes CVE-2099-12345.".to_owned(),
                    ..change('1', 10, "agent: Bound the read", "src/agent.c")
                },
            ];
            if url.ends_with("failing") {
                changes.push(change('5', 5, "agent: once more", "src/agent.c"));
            }
            // A port at commit 2 reads what came after it.
            if since == id('2') {
                changes.retain(|change| change.id == id('3') || change.id == id('4'));
            }
            Ok(changes)
        }

        fn requests(&self, url: &str, commit: &str) -> Result<Vec<Request>, Unread> {
            if commit == id('5') {
                return Err(unread(url));
            }
            Ok(if commit == id('2') {
                vec![Request {
                    number: 4123,
                    labels: vec!["1. Security".to_owned()],
                }]
            } else {
                Vec::new()
            })
        }

        fn tree(&self, url: &str, _revision: &str, _units: &[String]) -> Result<Files, Unread> {
            if url.ends_with("tree-unread") {
                return Err(unread(url));
            }
            Ok(self
                .files
                .iter()
                .map(|path| {
                    (
                        (*path).to_owned(),
                        File {
                            digest: "0".repeat(64),
                            bytes: Vec::new(),
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>())
        }

        fn answers_at(&self, url: &str) -> Result<String, Unread> {
            Ok(url.to_owned())
        }
    }

    fn port(url: &str, follows: &str) -> Port {
        Port {
            directory: "crates/atomos-app and crates/atomos-app-model".to_owned(),
            name: "app".to_owned(),
            url: url.to_owned(),
            follows: follows.to_owned(),
            files: ["src/agent.c".to_owned(), "src/window.c".to_owned()].into(),
        }
    }

    /// An upstream that holds none of the files the port names.
    const HOLDING_NONE: Upstream = Upstream { files: Vec::new() };

    fn upstream() -> Upstream {
        Upstream {
            files: vec!["src/agent.c", "src/window.c", "data/icon.svg"],
        }
    }

    /// Verifies: REQ-DEP-279, REQ-DEP-280.
    /// Technique: partition -- a port at a tag: the change naming a CVE
    /// and the one whose request is labelled security each an urgent item
    /// of its commit, due its day and two days from today at the latest;
    /// the ordinary change and the newer stable tag one item of upkeep; a
    /// change of a file not followed and a development tag, nothing.
    #[test]
    fn a_port_s_security_fixes_are_items_of_their_own_and_the_rest_is_upkeep() {
        let surveyed = survey(&port("https://git.example/app", "50.0"), &upstream(), TODAY);
        assert_eq!(surveyed.unread, None);
        let found: Vec<(String, Urgency, Date)> = surveyed
            .found
            .iter()
            .map(|found| (found.key.release.clone(), found.urgency, found.due))
            .collect();
        assert_eq!(
            found,
            [
                (id('2'), Urgency::Urgent, date(2099, 1, 15)),
                (id('1'), Urgency::Urgent, date(2099, 1, 10)),
                ("after 50.0".to_owned(), Urgency::Upkeep, date(2099, 1, 20)),
            ]
        );
        assert!(
            surveyed.found[0]
                .what
                .contains("request 4123 is labelled \"1. Security\""),
            "{}",
            surveyed.found[0].what
        );
        assert!(
            surveyed.found[1].what.contains("it names CVE-2099-12345")
                && surveyed.found[1]
                    .what
                    .contains("changes src/agent.c that crates/atomos-app"),
            "{}",
            surveyed.found[1].what
        );
        assert!(
            surveyed.found[2].what.starts_with(
                "1 commit(s) of app after 50.0 change a file crates/atomos-app and \
                 crates/atomos-app-model follows (333333333333 window: Round the corners); newer \
                 tags: 50.1: upkeep"
            ),
            "{}",
            surveyed.found[2].what
        );
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: partition -- a port at a commit reads what came after it,
    /// the stable tags its default branch reached named as upkeep, a
    /// development tag not; a port at a commit with nothing after it that
    /// it follows, the tags alone.
    #[test]
    fn a_port_at_a_commit_reads_what_came_after_it() {
        let surveyed = survey(
            &port("https://git.example/app", &id('2')),
            &upstream(),
            TODAY,
        );
        let found: Vec<(String, Urgency)> = surveyed
            .found
            .iter()
            .map(|found| (found.key.release.clone(), found.urgency))
            .collect();
        assert_eq!(found, [(format!("after {}", id('2')), Urgency::Upkeep)]);
        assert!(
            surveyed.found[0].what.contains("newer tags: 50.1: upkeep"),
            "{}",
            surveyed.found[0].what
        );
    }

    /// Verifies: REQ-DEP-279, REQ-DEP-274.
    /// Technique: fault injection -- a point that is no tag of the
    /// repository nor a commit, an urgent item and the source unread; a
    /// file the record names that the upstream does not hold, an urgent
    /// item keyed by it, not by the point; a repository, a tree and a
    /// history not read, each the source unread; a request not answered,
    /// the rest of the history read all the same, its security fixes
    /// urgent, the source unread only once it has gone unanswered for seven
    /// days.
    #[test]
    fn a_record_the_upstream_does_not_bear_out_is_urgent_and_an_unread_source_said() {
        let surveyed = survey(&port("https://git.example/app", "49.0"), &upstream(), TODAY);
        assert_eq!(surveyed.found.len(), 1);
        assert_eq!(
            (surveyed.found[0].urgency, surveyed.found[0].due),
            (Urgency::Urgent, TODAY)
        );
        assert!(surveyed.found[0].what.contains("49.0 is no tag of"));
        assert_eq!(surveyed.found[0].key.release, "no tag 49.0");
        assert_eq!(
            surveyed.unread.map(|unread| unread.why),
            Some("no tag 49.0".to_owned())
        );
        let surveyed = survey(
            &port("https://git.example/app", "50.0"),
            &HOLDING_NONE,
            TODAY,
        );
        // One urgent item for each file the upstream lacks, keyed by it, so
        // that mending the record closes it.
        let wrong: Vec<(&str, Urgency)> = surveyed
            .found
            .iter()
            .take(2)
            .map(|found| (found.key.release.as_str(), found.urgency))
            .collect();
        assert_eq!(
            wrong,
            [
                ("src/agent.c", Urgency::Urgent),
                ("src/window.c", Urgency::Urgent)
            ]
        );
        assert!(
            surveyed.found[0]
                .what
                .contains("and src/agent.c is no file of it there: correct the record"),
            "{}",
            surveyed.found[0].what
        );
        for url in ["unreadable", "tree-unread", "history-unread"] {
            let surveyed = survey(
                &port(&format!("https://git.example/{url}"), "50.0"),
                &upstream(),
                TODAY,
            );
            assert!(surveyed.unread.is_some(), "{url}");
        }
        // A forge silent of one commit: the rest read, the source not unread
        // on the first silent day, and its silence kept.
        let failing = port("https://git.example/failing", "50.0");
        let mut kept = Answers::new();
        let surveyed = super::survey(&failing, &upstream(), (&Answers::new(), &mut kept), TODAY);
        assert_eq!(surveyed.unread, None);
        let urgent: Vec<&str> = surveyed
            .found
            .iter()
            .filter(|found| found.urgency == Urgency::Urgent)
            .map(|found| found.key.release.as_str())
            .collect();
        assert_eq!(urgent, [id('2'), id('1')]);
        let silent = (failing.url.clone(), id('5'));
        assert_eq!(
            kept.get(&silent),
            Some(&Answer::Unanswered { since: TODAY })
        );
        // Silent for seven days: the source unread, the run to fail.
        let week_ago = TODAY.saturating_sub(jiff::Span::new().days(7));
        let previous = Answers::from([(silent, Answer::Unanswered { since: week_ago })]);
        let surveyed = super::survey(
            &failing,
            &upstream(),
            (&previous, &mut Answers::new()),
            TODAY,
        );
        assert!(
            surveyed
                .unread
                .is_some_and(|unread| unread.why.contains(&format!("unanswered since {week_ago}"))),
            "{:?}",
            surveyed.found
        );
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: fault injection -- a ported crate whose upstream is a
    /// crates.io release, and a manifest whose origin cannot be read: each
    /// the reader's error, never a port left out; boundary -- a point that
    /// is no version has no newer tag.
    #[test]
    fn a_port_that_follows_no_repository_is_an_error_not_a_port() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let place = root.join("crates/atomos-app");
        std::fs::create_dir_all(&place).expect("made");
        std::fs::write(
            place.join("Cargo.toml"),
            "[package]\nname = \"atomos-app\"\n\n[package.metadata.atomos.origin]\n\
             kind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\n\
             follows = \"1.0.0\"\nlicence = \"MIT\"\nname = \"app\"\nsource = \"crates.io\"\n\
             version = \"1.0.0\"\n",
        )
        .expect("written");
        std::fs::write(place.join("ATTRIBUTION.md"), "# Attribution\n").expect("written");
        let read = ports(root);
        assert!(
            matches!(&read, Err(Error::Record { why, .. }) if why.contains("app is a crates.io release")),
            "{read:?}"
        );
        std::fs::write(
            place.join("Cargo.toml"),
            "[package]\nname = \"atomos-app\"\n",
        )
        .expect("written");
        let read = ports(root);
        assert!(matches!(&read, Err(Error::Undeclared { .. })), "{read:?}");
        let listed = [Tag {
            name: "50.1".to_owned(),
            commit: id('3'),
            published: TODAY,
        }];
        assert_eq!(newer_tags(&listed, "GNOME_50"), Vec::<&Tag>::new());
        assert_eq!(newer_tags(&listed, "50.0").len(), 1);
    }

    /// Verifies: REQ-DEP-279.
    /// Technique: partition -- a crate of the port and one whose name
    /// begins as one of its does; the source's name.
    #[test]
    fn a_port_holds_its_crates_and_names_its_source() {
        let at = port("https://git.example/app", "50.0");
        assert!(at.holds("crates/atomos-app-model"));
        assert!(!at.holds("crates/atomos-app-mod"));
        assert_eq!(at.source_name(), "git https://git.example/app");
    }
}
