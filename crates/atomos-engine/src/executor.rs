// SPDX-License-Identifier: Apache-2.0

//! The declared actions' executor (decision 0275 points 3, 6 and 7;
//! roadmap M15.79, its first part): what a module declares is realised
//! here, never by the module's code.
//!
//! A declared action is a step whose module declared resources
//! (`atomos_modulekit::step::Step::realising`): the plan orders it beside
//! the legacy steps by its derived footprint ([`crate::plan::derive`]),
//! and the run asks [`realised`] to do it. Each resource is realised by its
//! kind's realiser of `atomos-composition`
//! ([`atomos_composition::realisers::Realisers::built`]), a pure function of
//! the resource and what it reads through its view; every read is held to
//! the resource's footprint there, and a realisation that read beyond it is
//! refused. The view here is the tree as it stood before the action, the
//! project's files, the lock's pins and the downloads' bytes from the one
//! cache, held to their pins on every read (Q-307, roadmap M15.13), and
//! the machine's declared resources for an aggregate's contributions.
//!
//! **All the action's resources are realised before any is laid**: each
//! reads the tree as it was before the action, so that their order cannot
//! change what any of them makes, and two that put an entry at one path are
//! refused (one path, one entry, §11c). The entries are then laid in the
//! paths' order -- a directory before what is in it --, each as the
//! module's own write, which the run holds to every rule a step is held to
//! (`crate::run`).
//!
//! **An entry of a kind a base module lays is laid by it**
//! (`atomos_modulekit::declare::Framing::laid_by`, roadmap M3.325): a
//! unit, which its realiser says typed, is rendered and placed in systemd's
//! directories by the unit module alone (M3.340), and so is an enablement's
//! link there -- the engine renders nothing, and hands each such entry to
//! the layer the registry holds for its resource's kind ([`Given::layer`]).
//! A unit no layer lays is refused, never written.

use std::collections::BTreeMap;

use atomos_composition::realise::{Body, Entry as Made, Identifiers, Patch, Refusal, View};
use atomos_composition::realisers::Realisers;
use atomos_composition::resource::Mode;
use atomos_composition::{Claim, Resource, ResourceKind};
use atomos_cryptography::digest::{content, framed};
use atomos_modulekit::declare::Lay;
use atomos_modulekit::download::Pin;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modulekit::sandbox::Refusal as Unhad;
use atomos_modulekit::sources::{Source, Sources};
use atomos_objects::{Aggregate, Name, NormalPath, ProjectPath, TreePath};

/// How the build hands a download's bytes: by its name and pin, held to
/// the pin.
pub(crate) type Bytes<'a> = dyn Fn(&str, &Pin) -> Result<Vec<u8>, Unhad> + 'a;

/// The lock's pin of a download the action reads, by its name, once the
/// engine pinned it.
pub(crate) type Pins<'a> = dyn Fn(&str) -> Option<&'a Pin> + 'a;

/// What the view of a declared action reads besides the tree.
pub(crate) struct Given<'a> {
    /// The project's files.
    pub sources: &'a Sources,
    /// The lock's pins of the action's downloads, by name.
    pub pins: &'a Pins<'a>,
    /// A download's bytes, by its name and pin, held to the pin.
    pub bytes: &'a Bytes<'a>,
    /// Every resource the machine's modules declared: what an aggregate's
    /// owner composes.
    pub declared: &'a [Resource],
    /// The build's `SOURCE_DATE_EPOCH`, where it has one.
    pub source_date: Option<u64>,
    /// How the base module that owns a kind lays what is realised of it,
    /// where it lays it itself: the registry's
    /// (`atomos_modulekit::registry::Registry::layer`).
    pub layer: &'a dyn Fn(ResourceKind) -> Option<Lay>,
}

/// The view a realiser reads the composition through: the tree before the
/// action and what is [`Given`], and the first reason a read found no
/// answer, which the refusal then says.
struct Tree<'a, 'given> {
    /// The tree.
    image: &'a Rootfs,
    /// What else it reads.
    given: &'a Given<'given>,
    /// Why a read had no answer, each reason once in the order met.
    unanswered: Vec<String>,
}

impl Tree<'_, '_> {
    /// The tree's account databases, read by their one reader; none, with
    /// why, where a line is no entry.
    fn accounts(&mut self) -> Option<atomos_accounts::tables::Tables> {
        self.image
            .accounts()
            .map_err(|unread| self.unanswered(atomos_error::said(&unread)))
            .ok()
    }

    /// Note why a read had no answer.
    fn unanswered(&mut self, why: String) {
        if !self.unanswered.contains(&why) {
            self.unanswered.push(why);
        }
    }
}

impl View for Tree<'_, '_> {
    fn account(&mut self, name: &Name) -> Option<Identifiers> {
        let tables = self.accounts()?;
        tables.user(name.text()).map(|entry| Identifiers {
            uid: entry.uid,
            gid: entry.gid,
        })
    }

    fn group(&mut self, name: &Name) -> Option<u32> {
        let tables = self.accounts()?;
        tables.group(name.text()).map(|entry| entry.gid)
    }

    fn path(&mut self, path: &NormalPath) -> Option<[u8; 32]> {
        Some(match &self.image.entry(path.text())?.content {
            Content::File(bytes) => content(bytes),
            Content::Directory => framed("atomos realised path", &[b"directory"]),
            Content::Symlink(target) => {
                framed("atomos realised path", &[b"link", target.as_bytes()])
            }
            Content::HardLink(target) => {
                framed("atomos realised path", &[b"hard link", target.as_bytes()])
            }
        })
    }

    fn entry(&mut self, path: &NormalPath) -> Option<Made> {
        let entry = self.image.entry(path.text())?;
        let body = match &entry.content {
            Content::File(bytes) => Body::File(bytes.clone()),
            Content::Directory => Body::Directory,
            Content::Symlink(target) => Body::Link(TreePath::built(target.clone())),
            Content::HardLink(target) => {
                self.unanswered(format!("{path} is a hard link to /{target}"));
                return None;
            }
        };
        // Permission bits alone, which a mode of four octal digits holds.
        let Some(mode) = u16::try_from(entry.mode)
            .ok()
            .and_then(|bits| Mode::new(bits).ok())
        else {
            self.unanswered(format!(
                "{path} has the mode {:o}, which no entry has",
                entry.mode
            ));
            return None;
        };
        Some(Made {
            body,
            mode,
            uid: entry.owner.uid,
            gid: entry.owner.gid,
        })
    }

    fn listing(&mut self, path: &NormalPath) -> Option<Vec<String>> {
        if !matches!(self.image.entry(path.text())?.content, Content::Directory) {
            return None;
        }
        let prefix = format!("{}/", path.text().trim_matches('/'));
        Some(
            self.image
                .under(path.text())
                .into_iter()
                .filter_map(|(below, _)| below.strip_prefix(&prefix))
                .filter(|name| !name.contains('/'))
                .map(str::to_owned)
                .collect(),
        )
    }

    fn absent(&mut self, path: &NormalPath) -> bool {
        !self.image.exists(path.text())
    }

    fn project(&mut self, path: &ProjectPath) -> Option<Vec<u8>> {
        match self.given.sources.read(path.text()) {
            Ok(Source::File { contents, .. }) => Some(contents),
            Ok(Source::Directory | Source::Symlink { .. }) => None,
            Err(error) => {
                self.unanswered(atomos_error::said(&error));
                None
            }
        }
    }

    fn contributions(&mut self, aggregate: &Aggregate) -> Vec<Resource> {
        self.given
            .declared
            .iter()
            .filter(|resource| {
                resource
                    .footprint()
                    .claims
                    .iter()
                    .any(|claim| matches!(claim, Claim::Contributes { to, .. } if to == aggregate))
            })
            .cloned()
            .collect()
    }

    fn pin(&mut self, download: &Name) -> Option<[u8; 32]> {
        let pin = (self.given.pins)(download.text())?;
        atomos_hexadecimal::decode(&pin.sha256).ok()
    }

    fn download(&mut self, download: &Name) -> Option<Vec<u8>> {
        let Some(pin) = (self.given.pins)(download.text()) else {
            self.unanswered(format!("the lock pins no download {}", download.text()));
            return None;
        };
        match (self.given.bytes)(download.text(), pin) {
            Ok(bytes) => Some(bytes),
            Err(Unhad(why)) => {
                self.unanswered(why);
                None
            }
        }
    }

    fn source_date(&mut self) -> u64 {
        self.given.source_date.unwrap_or_else(|| {
            self.unanswered("this build has no SOURCE_DATE_EPOCH".to_owned());
            0
        })
    }
}

/// Realise `resources`, the declared action of `module`, into `image`:
/// each through its kind's realiser over a view of the tree as it stood
/// before the action and of `given`, then every entry laid in the paths'
/// order as the module's own write.
///
/// # Errors
///
/// [`Error::Realisation`], naming the resource: its realiser's refusal --
/// a read beyond its footprint, a download not had as pinned, an owner the
/// composition has not, two entries at one path -- with the reason a read
/// had no answer, where one had none; [`Error::Tree`] for an entry the tree
/// cannot take; a base module's layer's own error; and
/// [`Error::Unsupported`] for a unit no layer lays.
pub(crate) fn realised(
    module: ModuleId,
    resources: &[Resource],
    image: &mut Rootfs,
    given: &Given<'_>,
) -> Result<(), Error> {
    let realisers = Realisers::built();
    let mut whole = Patch::new();
    let mut kinds = BTreeMap::new();
    for resource in resources {
        let refused = |refusal: Refusal| Error::Realisation {
            module,
            resource: resource.canonical(),
            source: Box::new(refusal),
        };
        let mut tree = Tree {
            image,
            given,
            unanswered: Vec::new(),
        };
        let realised = realisers
            .realise(resource, &mut tree)
            .map_err(|refusal| match tree.unanswered.as_slice() {
                [] => refusal,
                reasons => Refusal::Unmet(format!(
                    "{}: {}",
                    atomos_error::said(&refusal),
                    reasons.join("; ")
                )),
            })
            .map_err(refused)?;
        for (path, entry) in realised.patch.entries() {
            whole = whole.with(path.clone(), entry.clone()).map_err(refused)?;
            kinds.insert(path.clone(), resource.kind());
        }
    }
    laid(module, (&whole, &kinds), given.layer, image)
}

/// Lay every entry of `patch` into `image`, in the paths' order -- a
/// directory before what is in it --, each as `module`'s own write: an
/// entry of a kind (`kinds`, by its path) whose base module lays it through
/// that module's `layer`, every other as the tree takes it.
///
/// # Errors
///
/// [`Error::Tree`] for an entry the tree cannot take: below a file, say;
/// the layer's own error; [`Error::Unsupported`] for a unit no layer lays.
fn laid(
    module: ModuleId,
    (patch, kinds): (&Patch, &BTreeMap<NormalPath, ResourceKind>),
    layer: &dyn Fn(ResourceKind) -> Option<Lay>,
    image: &mut Rootfs,
) -> Result<(), Error> {
    for (path, entry) in patch.entries() {
        if let Some(lay) = kinds.get(path).and_then(|kind| layer(*kind)) {
            lay(image, module, path, entry)?;
            continue;
        }
        let owner = Owner {
            uid: entry.uid,
            gid: entry.gid,
        };
        let mode = u32::from(entry.mode.bits());
        let at = path.text();
        let put = match &entry.body {
            Body::File(bytes) => image.put(at, Entry::file(bytes.clone(), mode).owned_by(owner)),
            Body::Directory => image.put(at, Entry::directory(mode).owned_by(owner)),
            Body::Link(target) => image.link(at, target.text()),
            Body::Unit(_) => {
                return Err(Error::Unsupported {
                    module,
                    problem: format!(
                        "{at}: a unit, said typed, which only the base module that owns its \
                         kind renders and lays, and none lays it here"
                    ),
                });
            }
        };
        put.map_err(|error| Error::tree(module, format!("laying {at} down"), error))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_composition::realise::{Body, Entry as Made, Identifiers, Patch, View};
    use atomos_composition::resource::{Content, Directory, File, Group, Identifier, Mode, Owner};
    use atomos_composition::{Resource, ResourceKind};
    use atomos_cryptography::digest::{content, framed};
    use atomos_modulekit::declare::Lay;
    use atomos_modulekit::download::Pin;
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::rootfs::{Content as Held, Entry, Rootfs};
    use atomos_modulekit::sandbox::Refusal;
    use atomos_modulekit::sources::Sources;
    use atomos_objects::{Aggregate, Name, NormalPath, ProjectPath, TreePath};

    use super::{Given, Tree, laid, realised};

    const MODULE: ModuleId = ModuleId::new("faces");

    fn name(text: &str) -> Name {
        Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn path(text: &str) -> NormalPath {
        NormalPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn mode(bits: u16) -> Mode {
        Mode::new(bits).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn root() -> Owner {
        Owner {
            user: name("root"),
            group: name("root"),
        }
    }

    /// A tree with accounts, a group, a file, a directory of two, a link
    /// and a hard link.
    fn image() -> Rootfs {
        let mut image = Rootfs::new();
        let write = |image: &mut Rootfs, at: &str, bytes: &[u8]| {
            image
                .write(at, bytes, 0o644)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        };
        write(
            &mut image,
            "/etc/passwd",
            b"root:x:0:0::/root:/bin/sh\nkea:x:100:101::/:/bin/false\n",
        );
        write(&mut image, "/etc/group", b"root:x:0:\nadm:x:4:kea\n");
        write(&mut image, "/srv/a", b"a");
        write(&mut image, "/srv/below/b", b"b");
        image
            .link("/srv/link", "/srv/a")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        image
            .put(
                "/srv/hard",
                Entry {
                    content: Held::HardLink("srv/a".to_owned()),
                    ..Entry::file(Vec::new(), 0o644)
                },
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // A mode beyond the permission bits, which no entry of a patch has.
        image
            .put("/opt/odd", Entry::file(b"odd".to_vec(), 0o100_644))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        image
    }

    /// A pin of `bytes`.
    fn pin_of(bytes: &[u8]) -> Pin {
        Pin {
            url: "https://example.org/face".to_owned(),
            sha256: atomos_hexadecimal::encode(content(bytes)),
            size: bytes.len() as u64,
        }
    }

    /// Bytes as the build gives them: the face's, or a refusal for any
    /// other name.
    fn bytes(name: &str, _: &Pin) -> Result<Vec<u8>, Refusal> {
        if name == "face" {
            Ok(b"face".to_vec())
        } else {
            Err(Refusal(format!("{name} is not had")))
        }
    }

    /// Verifies: REQ-RESOURCE-39. Technique: partition -- a build with
    /// `SOURCE_DATE_EPOCH` and one without. Oracle: `View::source_date`'s
    /// documentation: the build's date, or 0 with the reason kept for the
    /// refusal.
    #[test]
    fn the_view_answers_the_build_s_date_or_keeps_why_it_has_none() {
        let project =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let sources = Sources::new(project.path());
        let image = image();
        for (date, answered) in [(Some(1_700_000_000), 1_700_000_000), (None, 0)] {
            let given = Given {
                sources: &sources,
                pins: &|_: &str| None,
                bytes: &bytes,
                declared: &[],
                source_date: date,
                layer: &|_| None,
            };
            let mut tree = Tree {
                image: &image,
                given: &given,
                unanswered: Vec::new(),
            };
            assert_eq!(tree.source_date(), answered);
            assert_eq!(
                tree.unanswered,
                if date.is_some() {
                    Vec::<String>::new()
                } else {
                    vec!["this build has no SOURCE_DATE_EPOCH".to_owned()]
                }
            );
        }
    }

    /// Verifies: REQ-RESOURCE-39. Technique: partition over each method of
    /// the view and its answers. Oracle: `atomos_composition::realise::View`'s
    /// documentation, method by method: the tree before the action, its
    /// accounts and groups, and the project's files -- with the reason a
    /// read had no answer kept for the refusal.
    #[test]
    fn the_view_answers_each_read_of_the_tree_and_the_project_from_them() {
        let project =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(project.path().join("motd"), b"hello")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::create_dir(project.path().join("files"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let sources = Sources::new(project.path());
        let image = image();
        let given = Given {
            sources: &sources,
            pins: &|_: &str| None,
            bytes: &bytes,
            declared: &[],
            source_date: None,
            layer: &|_| None,
        };
        let mut tree = Tree {
            image: &image,
            given: &given,
            unanswered: Vec::new(),
        };
        assert_eq!(
            tree.account(&name("kea")),
            Some(Identifiers { uid: 100, gid: 101 })
        );
        assert_eq!(tree.account(&name("nobody")), None);
        assert_eq!(tree.group(&name("adm")), Some(4));
        assert_eq!(tree.group(&name("nobody")), None);
        assert_eq!(tree.path(&path("/srv/a")), Some(content(b"a")));
        assert_eq!(
            tree.path(&path("/srv/below")),
            Some(framed("atomos realised path", &[b"directory"]))
        );
        assert_eq!(
            tree.path(&path("/srv/link")),
            Some(framed("atomos realised path", &[b"link", b"/srv/a"]))
        );
        assert_eq!(
            tree.path(&path("/srv/hard")),
            Some(framed("atomos realised path", &[b"hard link", b"srv/a"]))
        );
        assert_eq!(tree.path(&path("/srv/none")), None);
        assert_eq!(
            tree.listing(&path("/srv")),
            Some(vec![
                "a".to_owned(),
                "below".to_owned(),
                "hard".to_owned(),
                "link".to_owned()
            ])
        );
        assert_eq!(tree.listing(&path("/srv/a")), None, "a file");
        assert_eq!(tree.listing(&path("/srv/none")), None);
        assert!(tree.absent(&path("/srv/none")));
        assert!(!tree.absent(&path("/srv/a")));
        // An entry whole: a file, a directory, a link; none where nothing
        // is; and none, with the reason kept, for what no entry is.
        let made = |body: Body, bits: u16| Made {
            body,
            mode: mode(bits),
            uid: 0,
            gid: 0,
        };
        assert_eq!(
            tree.entry(&path("/srv/a")),
            Some(made(Body::File(b"a".to_vec()), 0o644))
        );
        assert_eq!(
            tree.entry(&path("/srv/below")).map(|entry| entry.body),
            Some(Body::Directory)
        );
        assert_eq!(
            tree.entry(&path("/srv/link")).map(|entry| entry.body),
            Some(Body::Link(TreePath::built("/srv/a".to_owned())))
        );
        assert_eq!(tree.entry(&path("/srv/none")), None);
        assert_eq!(tree.unanswered, Vec::<String>::new());
        assert_eq!(tree.entry(&path("/srv/hard")), None);
        assert_eq!(tree.entry(&path("/opt/odd")), None);
        assert_eq!(
            tree.unanswered,
            [
                "/srv/hard is a hard link to /srv/a".to_owned(),
                "/opt/odd has the mode 100644, which no entry has".to_owned()
            ]
        );
        tree.unanswered.clear();
        let project_path = |text: &str| {
            ProjectPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        assert_eq!(tree.project(&project_path("motd")), Some(b"hello".to_vec()));
        assert_eq!(tree.project(&project_path("files")), None, "a directory");
        assert_eq!(tree.unanswered, Vec::<String>::new());
        assert_eq!(tree.project(&project_path("absent")), None);
        assert_eq!(tree.unanswered.len(), 1, "{:?}", tree.unanswered);
    }

    /// Verifies: REQ-RESOURCE-39; REQ-SIGN-30. Technique: partition over the
    /// view's reads of what the build gives: contributions declared and not,
    /// a pin spelled, misspelled and absent, a download had, refused and
    /// unpinned. Oracle: `atomos_composition::realise::View`'s documentation:
    /// the machine's declared contributions, the lock's pins and the
    /// downloads' bytes as the build holds them to the pins -- each reason a
    /// read had no answer kept once, in the order met.
    #[test]
    fn the_view_answers_what_the_build_gives_and_keeps_why_it_did_not() {
        let project =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let sources = Sources::new(project.path());
        let group = Resource::Group(Group {
            name: name("render"),
            gid: Identifier::Fixed(105),
        });
        let declared = vec![
            group.clone(),
            Resource::Directory(Directory {
                path: path("/srv"),
                mode: mode(0o755),
                owner: root(),
                exclusive: false,
            }),
        ];
        let pins = BTreeMap::from([
            ("face".to_owned(), pin_of(b"face")),
            ("other".to_owned(), pin_of(b"other")),
            (
                "unspelled".to_owned(),
                Pin {
                    sha256: "not hexadecimal".to_owned(),
                    ..pin_of(b"x")
                },
            ),
        ]);
        let image = image();
        let given = Given {
            sources: &sources,
            pins: &|name: &str| pins.get(name),
            bytes: &bytes,
            declared: &declared,
            source_date: None,
            layer: &|_| None,
        };
        let mut tree = Tree {
            image: &image,
            given: &given,
            unanswered: Vec::new(),
        };
        assert_eq!(tree.contributions(&Aggregate::Accounts), [group]);
        assert_eq!(tree.contributions(&Aggregate::Firewall), []);
        assert_eq!(tree.pin(&name("face")), Some(content(b"face")));
        assert_eq!(tree.pin(&name("unspelled")), None);
        assert_eq!(tree.pin(&name("unpinned")), None);
        assert_eq!(tree.download(&name("face")), Some(b"face".to_vec()));
        assert_eq!(tree.unanswered, Vec::<String>::new());
        assert_eq!(tree.download(&name("other")), None);
        assert_eq!(tree.download(&name("other")), None);
        assert_eq!(tree.download(&name("unpinned")), None);
        assert_eq!(
            tree.unanswered,
            [
                "other is not had".to_owned(),
                "the lock pins no download unpinned".to_owned()
            ],
            "each reason once, in the order met"
        );
    }

    /// Verifies: REQ-RESOURCE-39. Technique: partition -- a realiser's
    /// refusal with no read of the view unanswered: a file in a place
    /// another kind keeps. Oracle: the refusal as the realiser gives it
    /// through a view of nothing, naming the module and the resource:
    /// nothing is added to it.
    #[test]
    fn a_refusal_with_every_read_answered_is_the_realiser_s_own() {
        let sources = Sources::new("/nonexistent");
        let given = Given {
            sources: &sources,
            pins: &|_: &str| None,
            bytes: &bytes,
            declared: &[],
            source_date: None,
            layer: &|_| None,
        };
        let mut image = Rootfs::new();
        // A file in a directory systemd reads units from, of no lines and
        // root's: its realiser refuses it by its place and reads nothing.
        let kept = Resource::File(File {
            path: path("/etc/systemd/system/p.service"),
            content: Content::Lines(Vec::new()),
            mode: mode(0o644),
            owner: root(),
            replaces: false,
        });
        let own = atomos_composition::realisers::Realisers::built()
            .realise(&kept, &mut atomos_composition::realise::Nothing)
            .map(|_| ())
            .map_err(|refusal| atomos_error::said(&refusal));
        assert!(own.is_err(), "refused by its place");
        assert_eq!(
            realised(MODULE, std::slice::from_ref(&kept), &mut image, &given)
                .map_err(|error| atomos_error::said(&error)),
            own.map_err(|why| format!("faces: realising {}: {why}", kept.canonical())),
            "a refusal of its own, no read unanswered beside it"
        );
        assert!(image.is_empty(), "nothing laid");
    }

    /// Verifies: REQ-RESOURCE-39. Technique: boundary -- two resources of
    /// one action at one path, and an entry below a file. Oracle: §11c (one
    /// path, one entry) and the tree's own refusal: neither is laid.
    #[test]
    fn two_entries_at_one_path_and_an_entry_the_tree_cannot_take_are_refused() {
        let sources = Sources::new("/nonexistent");
        let given = Given {
            sources: &sources,
            pins: &|_: &str| None,
            bytes: &bytes,
            declared: &[],
            source_date: None,
            layer: &|_| None,
        };
        let twice = [
            Resource::File(File {
                path: path("/srv/a"),
                content: Content::Lines(Vec::new()),
                mode: mode(0o644),
                owner: root(),
                replaces: false,
            }),
            Resource::Directory(Directory {
                path: path("/srv/a"),
                mode: mode(0o755),
                owner: root(),
                exclusive: false,
            }),
        ];
        let mut image = Rootfs::new();
        let refused = realised(MODULE, &twice, &mut image, &given)
            .map_err(|error| atomos_error::said(&error));
        assert_eq!(
            refused,
            Err("faces: realising (directory /srv/a 0755 (owner root root) no): the realisation puts \
                 two entries at /srv/a"
                .to_owned())
        );
        assert!(image.is_empty(), "nothing laid");
        let mut below = Patch::new();
        for (at, body) in [
            ("/srv", Body::File(b"a file".to_vec())),
            (
                "/srv/b",
                Body::Link(
                    TreePath::read("/srv/a")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                ),
            ),
        ] {
            below = below
                .with(
                    path(at),
                    Made {
                        body,
                        mode: mode(0o644),
                        uid: 0,
                        gid: 0,
                    },
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let refused = laid(MODULE, (&below, &BTreeMap::new()), &|_| None, &mut image)
            .map_err(|error| atomos_error::said(&error));
        assert!(
            refused
                .as_ref()
                .is_err_and(|said| said.starts_with("faces: laying /srv/b down")),
            "{refused:?}"
        );
        let mut linked = Rootfs::new();
        let link = Patch::new()
            .with(
                path("/srv/b"),
                Made {
                    body: Body::Link(
                        TreePath::read("/srv/a")
                            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    ),
                    mode: mode(0o777),
                    uid: 0,
                    gid: 0,
                },
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        laid(MODULE, (&link, &BTreeMap::new()), &|_| None, &mut linked)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            linked.entry("/srv/b").map(|entry| &entry.content),
            Some(&Held::Symlink("/srv/a".to_owned()))
        );
    }

    /// A layer of the test's own: it notes the entry it is handed beside
    /// its path, as the module's write, and lays nothing else.
    fn noted(
        image: &mut Rootfs,
        module: ModuleId,
        at: &NormalPath,
        made: &Made,
    ) -> Result<(), atomos_modulekit::module::Error> {
        let what = match &made.body {
            Body::Unit(parts) => format!("{} unit of {}", module.word(), parts.len()),
            other => format!("{other:?}"),
        };
        image
            .put(
                &format!("{}.laid", at.text()),
                Entry::file(what.into_bytes(), 0o644),
            )
            .map_err(|error| {
                atomos_modulekit::module::Error::tree(module, "noting".to_owned(), error)
            })?;
        Ok(())
    }

    /// Verifies: REQ-RESOURCE-53. Technique: partition -- a unit's entry
    /// with a layer for its kind, the same with none, and a file's entry
    /// beside it. Oracle: roadmap M3.325 and M3.340 (the base module that
    /// owns a kind lays what is realised of it; no source but the unit
    /// module renders a unit): the layer is handed the unit's entry as the
    /// action's module's, the file is laid as the tree takes it, and with
    /// no layer the unit is refused, never written.
    #[test]
    fn a_unit_is_laid_by_the_base_module_that_owns_its_kind_alone() {
        let unit = path("/srv/x.service");
        let file = path("/srv/a");
        let patch = Patch::new()
            .with(
                unit.clone(),
                Made {
                    body: Body::Unit(vec![atomos_unit_file::written::Part::new("Unit")]),
                    mode: mode(0o644),
                    uid: 0,
                    gid: 0,
                },
            )
            .and_then(|patch| {
                patch.with(
                    file.clone(),
                    Made {
                        body: Body::File(b"a".to_vec()),
                        mode: mode(0o644),
                        uid: 0,
                        gid: 0,
                    },
                )
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let kinds = BTreeMap::from([
            (unit.clone(), ResourceKind::Unit),
            (file, ResourceKind::File),
        ]);
        let layer = |kind: ResourceKind| -> Option<Lay> {
            (kind == ResourceKind::Unit).then_some(noted as Lay)
        };
        let mut image = Rootfs::new();
        laid(MODULE, (&patch, &kinds), &layer, &mut image)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            image.read("/srv/x.service.laid"),
            Some(&b"faces unit of 1"[..])
        );
        assert_eq!(image.read("/srv/a"), Some(&b"a"[..]));
        assert!(!image.exists("/srv/x.service"), "the engine wrote no unit");
        let mut image = Rootfs::new();
        let refused = laid(MODULE, (&patch, &kinds), &|_| None, &mut image)
            .map_err(|error| atomos_error::said(&error));
        assert!(
            refused.as_ref().is_err_and(|said| said.contains(
                "/srv/x.service: a unit, said typed, which only the base module that owns its \
                 kind renders and lays, and none lays it here"
            )),
            "{refused:?}"
        );
        assert!(!image.exists("/srv/x.service"), "nothing of the unit laid");
    }
}
