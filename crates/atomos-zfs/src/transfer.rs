// SPDX-License-Identifier: Apache-2.0

//! A snapshot sent and received (`lzc_send()`, `lzc_receive()`,
//! `<libzfs_core.h>`, OpenZFS 2.4.5), with ZFS's stability rules for an
//! encrypted dataset as the form of the calls (roadmap M19.56; S-5,
//! M19.34) -- each a refusal by construction, no parameter that could ask
//! otherwise:
//!
//! - **Raw alone.** A send has no flags: every one is raw, so that an
//!   encrypted dataset leaves as it lies on disk, still encrypted, its key
//!   never loaded for it, and no stream of atomos's is ever decrypted on
//!   its way.
//! - **An incremental starts from a bookmark where the sender keeps one.**
//!   [`Stream::Incremental`] takes a [`Bookmark`], which a sender keeps of
//!   every snapshot it takes long after the snapshot is thinned.
//!   [`Stream::FromSnapshot`] starts from a snapshot, for one the sender
//!   keeps no bookmark of: a machine restored holds the snapshots it
//!   received, and bookmarks only those it takes itself.
//! - **A receive is never forced**: no receive rolls a dataset back or
//!   destroys what it holds to take a stream; one over a dataset changed
//!   since its newest snapshot is refused.
//! - **The hub's pull and the restore receive without resume** (M10.24):
//!   [`Zfs::receive`] keeps nothing of a stream cut short. A resume is
//!   offered on the inter-site copy path alone (M10.40), through an
//!   [`InterSite`] that no caller outside this crate can make until that
//!   path is built. The copy reads its own kernel's resume token into the
//!   [`Remainder`] it asks ([`Zfs::remainder`]); the sender resumes a send
//!   only from a remainder held to the dataset it serves, and reads no
//!   token at all (D-20261231-0818-4).
//! - **No key is changed to another's.** `lzc_change_key()` is not in the
//!   binding: an encrypted dataset stays its own encryption root, and no
//!   dataset inherits another's key (`zfs change-key -i`).

use std::os::fd::BorrowedFd;

use atomos_zfs_model::bookmarks::Marked;
use atomos_zfs_model::names::{Bookmark, Dataset, Snapshot, UserProperty};
use atomos_zfs_model::nvlist;
use atomos_zfs_model::resume::{self, Remainder};

use crate::raw::ffi;
use crate::snapshots::{kernel_done, user_properties};
use crate::{Error, Zfs, c_string, list};

/// The stream a send writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stream {
    /// A snapshot whole: what a receiver that holds nothing of its dataset
    /// takes.
    Whole(Snapshot),
    /// A snapshot from the bookmark of an earlier one of its dataset's
    /// history, which the receiver holds as a snapshot of the same GUID.
    Incremental {
        /// The bookmark it starts from.
        from: Bookmark,
        /// The snapshot it ends at.
        to: Snapshot,
    },
    /// A snapshot from an earlier snapshot of its dataset's history, of
    /// which the sender keeps no bookmark, and which the receiver holds as
    /// a snapshot of the same GUID.
    FromSnapshot {
        /// The snapshot it starts from.
        from: Snapshot,
        /// The snapshot it ends at.
        to: Snapshot,
    },
}

impl Stream {
    /// The snapshot it ends at.
    #[must_use]
    pub fn snapshot(&self) -> &Snapshot {
        match self {
            Self::Whole(snapshot)
            | Self::Incremental { to: snapshot, .. }
            | Self::FromSnapshot { to: snapshot, .. } => snapshot,
        }
    }

    /// The bookmark or snapshot it starts from, by its whole name, where it
    /// is incremental.
    #[must_use]
    pub fn start(&self) -> Option<&str> {
        match self {
            Self::Whole(_) => None,
            Self::Incremental { from, .. } => Some(from.as_str()),
            Self::FromSnapshot { from, .. } => Some(from.as_str()),
        }
    }
}

/// The inter-site copy path, the one way a receive keeps what a stream cut
/// short brought and a send resumes (roadmap M10.40; M10.24 and
/// replication-review §3.11: the LAN path and the hub stay without it):
/// made only of two sites, the one copied from and the one copied to, that
/// are not one. Its making is this crate's own until the inter-site copy
/// is built (M10.40), which opens it from its plan: until then no caller
/// makes one, so no resumable receive or resumed send is offered outside
/// the crate at all, and the hub's pull and the restore cannot ask for
/// one. This does not compile:
///
/// ```compile_fail
/// let path = atomos_zfs::transfer::InterSite::between("berlin", "hamburg");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterSite {
    /// The site copied from.
    from: String,
    /// The site copied to.
    to: String,
}

impl InterSite {
    /// The path from the site `from` to the site `to`; none where they are
    /// one site, or either is unnamed -- a copy inside a site, the hub's
    /// pull and the restore, never resumes.
    #[must_use]
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the inter-site copy makes it, which M10.40 builds and opens it from; until then only the crate's tests do"
        )
    )]
    pub(crate) fn between(from: &str, to: &str) -> Option<Self> {
        (!from.is_empty() && !to.is_empty() && from != to).then(|| Self {
            from: from.to_owned(),
            to: to.to_owned(),
        })
    }

    /// The site copied from.
    #[must_use]
    pub fn from(&self) -> &str {
        &self.from
    }

    /// The site copied to.
    #[must_use]
    pub fn to(&self) -> &str {
        &self.to
    }
}

impl Zfs {
    /// `send` written raw into `to` (`lzc_send()` with
    /// `LZC_SEND_FLAG_RAW`, `<libzfs_core.h>`): an encrypted dataset still
    /// encrypted, its key not needed.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] -- `EXDEV` for a bookmark or a snapshot to start
    /// from that is not of the snapshot's earlier history, `EPIPE` where
    /// `to` was closed;
    /// [`Error::Nul`].
    #[doc(alias = "lzc_send")]
    pub fn send(&self, send: &Stream, to: BorrowedFd<'_>) -> Result<(), Error> {
        let snapshot = c_string(send.snapshot().as_str())?;
        let start = send.start();
        let from = start.map(c_string).transpose()?;
        let doing = match send.start() {
            Some(from) => format!("sending {} raw from {from}", send.snapshot()),
            None => format!("sending {} raw, whole", send.snapshot()),
        };
        kernel_done(self.library.send(&snapshot, from.as_deref(), to), doing)
    }

    /// The stream read from `from` received as the snapshot `into`, its
    /// dataset made where a whole stream comes, with the received user
    /// properties `properties` (`lzc_receive()`, `<libzfs_core.h>`): never
    /// forced, never resumable, nothing mounted. A raw stream of an
    /// encrypted dataset stays encrypted under its own key, which is not
    /// loaded; the stream's own records say whether it is raw -- the call's
    /// `raw` only picks the newer receive (`ZFS_IOC_RECV_NEW`), and no
    /// reader of atomos's stands in front of a receive (roadmap M10.8):
    /// the sender's [`Zfs::send`] is what sends raw alone.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] -- `ETXTBSY` for a dataset changed since the
    /// snapshot an incremental starts from, or, for a raw one, with a
    /// snapshot after it (`recv_begin_check_existing_impl()`), `ENODEV`
    /// for an incremental whose start the dataset holds no snapshot of,
    /// `EEXIST` for a whole
    /// stream into a dataset that exists; [`Error::Nul`].
    #[doc(alias = "lzc_receive")]
    pub fn receive(
        &self,
        into: &Snapshot,
        properties: &[(&UserProperty, &str)],
        from: BorrowedFd<'_>,
    ) -> Result<(), Error> {
        self.received(into, None, properties, from)
    }

    /// As [`Zfs::receive`], the dataset made a clone of the snapshot
    /// `origin` -- what a copy that diverged is received anew as, from the
    /// newest snapshot it shares with its source.
    ///
    /// # Errors
    ///
    /// As [`Zfs::receive`].
    #[doc(alias = "lzc_receive")]
    pub fn receive_clone(
        &self,
        into: &Snapshot,
        origin: &Snapshot,
        properties: &[(&UserProperty, &str)],
        from: BorrowedFd<'_>,
    ) -> Result<(), Error> {
        self.received(into, Some(origin), properties, from)
    }

    /// The receive of [`Zfs::receive`] and [`Zfs::receive_clone`].
    fn received(
        &self,
        into: &Snapshot,
        origin: Option<&Snapshot>,
        properties: &[(&UserProperty, &str)],
        from: BorrowedFd<'_>,
    ) -> Result<(), Error> {
        let snapshot = c_string(into.as_str())?;
        let origin = origin.map(|origin| c_string(origin.as_str())).transpose()?;
        let properties = list(&user_properties(properties)?)?;
        let code = self
            .library
            .receive(&snapshot, &properties, origin.as_deref(), from);
        kernel_done(code, format!("receiving {into}"))
    }

    /// As [`Zfs::receive`], on the inter-site path `path` alone: what a
    /// stream cut short brought is kept, and the dataset's
    /// `receive_resume_token` says where its sender resumes
    /// (`lzc_receive_resumable()`, `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] -- `ECKSUM` for a stream cut short, kept for a
    /// resume; as [`Zfs::receive`].
    #[doc(alias = "lzc_receive_resumable")]
    pub fn receive_resumable(
        &self,
        path: &InterSite,
        into: &Snapshot,
        properties: &[(&UserProperty, &str)],
        from: BorrowedFd<'_>,
    ) -> Result<(), Error> {
        let snapshot = c_string(into.as_str())?;
        let properties = list(&user_properties(properties)?)?;
        let doing = format!("receiving {into} from the site {}, resumably", path.from());
        kernel_done(
            self.library.receive_resumable(&snapshot, &properties, from),
            doing,
        )
    }

    /// The remainder of the send cut short into `dataset` -- received on
    /// the inter-site path, the one that keeps what a stream cut short
    /// brought ([`Zfs::receive_resumable`]) -- as the machine's own kernel
    /// keeps it in the dataset's `receive_resume_token`: the token's header
    /// held to its bounds before libzfs reads it
    /// (`zfs_send_resume_token_to_nvlist()`, `<libzfs.h>`), its list read,
    /// and of it the snapshot, the GUIDs, the object and the offset the copy
    /// asks its sender for -- never the token itself; none where no receive
    /// into `dataset` was cut short, of which libzfs answers no value
    /// (`zfs_prop_get()`).
    ///
    /// # Errors
    ///
    /// [`Error::Token`], [`Error::Unresumable`], [`Error::Malformed`],
    /// [`Error::Answer`] for a token not read; [`Error::Remainder`] for one
    /// of a send atomos does not resume; [`Error::Library`] for a dataset
    /// not opened; [`Error::Nul`].
    #[doc(alias = "zfs_send_resume_token_to_nvlist")]
    pub fn remainder(&self, dataset: &Dataset) -> Result<Option<Remainder>, Error> {
        let kept = self
            .dataset(dataset.as_str())?
            .property(crate::dataset::Property::ResumeToken);
        let Some(token) = kept else { return Ok(None) };
        resume::header(&token)?;
        let answered = self.library.resume_token(&c_string(&token)?);
        let said = self.library.description();
        let packed = answered.ok_or(Error::Unresumable(said))?;
        let token = resume::read(&nvlist::read(&packed)?)?;
        Ok(Some(Remainder::of(&token)?))
    }

    /// The raw send `remainder` asks the rest of, resumed into `to` on the
    /// inter-site path `path` alone (`lzc_send_resume()`,
    /// `<libzfs_core.h>`): held first to `scope`, the dataset this sender
    /// serves -- a snapshot of it, of the GUID it has, from a bookmark of
    /// it where it is incremental. A remainder is a receiver's word;
    /// nothing it says is sent that the sender would not send, and the
    /// send is raw by the sender's own flags whatever the receiver asks.
    ///
    /// It takes no token's text; this does not compile:
    ///
    /// ```compile_fail,E0308
    /// use std::os::fd::BorrowedFd;
    /// use atomos_zfs::transfer::InterSite;
    /// use atomos_zfs::{Error, Zfs};
    /// use atomos_zfs_model::names::Dataset;
    ///
    /// fn resumed(
    ///     zfs: &Zfs,
    ///     path: &InterSite,
    ///     scope: &Dataset,
    ///     to: BorrowedFd<'_>,
    /// ) -> Result<(), Error> {
    ///     zfs.send_resumed(path, scope, "1-e604ea4bf-e0-789c63", to)
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Scope`], [`Error::Unmarked`] for a remainder refused;
    /// [`Error::Kernel`]; [`Error::Nul`].
    #[doc(alias = "lzc_send_resume")]
    pub fn send_resumed(
        &self,
        path: &InterSite,
        scope: &Dataset,
        remainder: &Remainder,
        to: BorrowedFd<'_>,
    ) -> Result<(), Error> {
        let snapshot = resume::scoped(remainder, scope, |snapshot| {
            self.snapshot_dataset(snapshot)
                .ok()
                .map(|opened| opened.handle().number(ffi::ZFS_PROP_GUID))
        })?;
        let from = start(remainder.from_guid(), &self.bookmarks(scope)?, scope)?;
        let named = c_string(snapshot.as_str())?;
        let marked = from.as_ref();
        let start = marked.map(|from| c_string(from.as_str())).transpose()?;
        let doing = format!(
            "resuming the raw send of {snapshot} to the site {}",
            path.to()
        );
        let code = self.library.send_resumed(
            &named,
            start.as_deref(),
            to,
            remainder.object(),
            remainder.offset(),
        );
        kernel_done(code, doing)
    }
}

/// The bookmark of `scope` a resumed send starts from: none for a whole
/// send; the one of `marked` of the GUID `guid` the remainder names,
/// refused where `scope` holds none.
fn start(guid: Option<u64>, marked: &[Marked], scope: &Dataset) -> Result<Option<Bookmark>, Error> {
    let Some(guid) = guid else { return Ok(None) };
    let unmarked = Error::Unmarked {
        dataset: scope.to_string(),
        guid,
    };
    let found = marked
        .iter()
        .find(|marked| marked.guid == guid)
        .ok_or(unmarked)?;
    Ok(Some(scope.bookmark(&found.short)?))
}

#[cfg(test)]
mod tests {
    use atomos_zfs_model::bookmarks::Marked;
    use atomos_zfs_model::names::{Bookmark, Dataset, Snapshot, UserProperty};
    use atomos_zfs_model::nvlist::{NvList, Value};

    use super::{InterSite, Stream, start, user_properties};
    use crate::Error;

    /// Verifies: REQ-ZFS-15. Technique: partition. Oracle: specification.
    ///
    /// The sends there are: whole, of a snapshot; incremental, from a
    /// bookmark to a snapshot, or from a snapshot to a snapshot -- what each
    /// starts from and ends at.
    #[test]
    fn a_send_is_whole_or_starts_from_a_bookmark() {
        let to = Snapshot::new("data/srv@atomos-2").expect("a snapshot");
        let from = Bookmark::new("data/srv#atomos-1").expect("a bookmark");
        let whole = Stream::Whole(to.clone());
        assert_eq!((whole.snapshot(), whole.start()), (&to, None));
        let incremental = Stream::Incremental {
            from: from.clone(),
            to: to.clone(),
        };
        assert_eq!(
            (incremental.snapshot(), incremental.start()),
            (&to, Some(from.as_str()))
        );
        let first = Snapshot::new("data/srv@atomos-1").expect("a snapshot");
        let from_snapshot = Stream::FromSnapshot {
            from: first.clone(),
            to: to.clone(),
        };
        assert_eq!(
            (from_snapshot.snapshot(), from_snapshot.start()),
            (&to, Some(first.as_str()))
        );
    }

    /// Verifies: REQ-ZFS-15. Technique: partition. Oracle: specification.
    ///
    /// The inter-site path is made only of two named sites that differ:
    /// one site, or an unnamed one, makes none (M10.24, M10.40).
    #[test]
    fn the_inter_site_path_is_made_only_between_two_sites() {
        let path = InterSite::between("berlin", "hamburg").expect("a path");
        assert_eq!((path.from(), path.to()), ("berlin", "hamburg"));
        assert_eq!(InterSite::between("berlin", "berlin"), None);
        assert_eq!(InterSite::between("", "hamburg"), None);
        assert_eq!(InterSite::between("berlin", ""), None);
    }

    /// Verifies: REQ-ZFS-15. Technique: partition. Oracle: specification.
    ///
    /// The text [`InterSite`]'s docs hold not to compile outside the crate
    /// is the same call as this twin, which compiles inside it: so the
    /// doctest fails for the path's making alone, never for a slip in its
    /// text.
    #[test]
    fn the_inter_site_path_is_made_inside_the_crate_by_the_text_refused_outside() {
        // twin: begin
        let path = crate::transfer::InterSite::between("berlin", "hamburg");
        // twin: end
        assert!(path.is_some());
        let source = include_str!("transfer.rs");
        let refused = source
            .split("/// ```compile_fail\n")
            .nth(1)
            .and_then(|after| after.split("\n/// ```").next())
            .expect("the refused text")
            .trim_start_matches("/// ");
        let twin = source
            .split("\n        // twin: begin\n")
            .nth(1)
            .and_then(|after| after.split("\n        // twin: end").next())
            .expect("the twin")
            .trim();
        assert_eq!(refused.replace("atomos_zfs::", "crate::"), twin);
    }

    /// Verifies: REQ-ZFS-15. Technique: partition. Oracle: specification.
    ///
    /// The bookmark a resumed send starts from: none for a whole send; the
    /// served dataset's bookmark of the GUID the remainder names;
    /// refused where it holds none of that GUID.
    #[test]
    fn a_resumed_send_starts_from_the_served_dataset_s_bookmark_of_its_guid() {
        let scope = Dataset::new("pool/data").expect("a dataset");
        let marked = |short: &str, guid| Marked {
            short: short.to_owned(),
            guid,
            createtxg: 1,
            creation: 2,
        };
        let kept = [marked("atomos-1", 7), marked("atomos-2", 9)];
        assert_eq!(start(None, &kept, &scope).expect("whole"), None);
        assert_eq!(
            start(Some(9), &kept, &scope).expect("found"),
            Some(scope.bookmark("atomos-2").expect("a bookmark"))
        );
        assert!(matches!(
            start(Some(8), &kept, &scope),
            Err(Error::Unmarked { dataset, guid: 8 }) if dataset == "pool/data"
        ));
    }

    /// Verifies: REQ-ZFS-15. Technique: partition. Oracle: specification.
    ///
    /// The received properties as `lzc_receive()` takes them, each its
    /// text; none, an empty list; a value of 8191 bytes handed, and one of
    /// 8192 refused before C sees it.
    #[test]
    fn received_properties_are_handed_each_as_its_text() {
        let generation = UserProperty::new("atomos:generation").expect("a property");
        assert_eq!(
            user_properties(&[(&generation, "0.7")]).expect("handed"),
            NvList::new().with("atomos:generation", Value::String("0.7".to_owned()))
        );
        assert_eq!(user_properties(&[]).expect("handed"), NvList::new());
        let longest = "7".repeat(8191);
        assert!(user_properties(&[(&generation, &longest)]).is_ok());
        let longer = "7".repeat(8192);
        assert!(matches!(
            user_properties(&[(&generation, &longer)]),
            Err(Error::Name(_))
        ));
    }
}
