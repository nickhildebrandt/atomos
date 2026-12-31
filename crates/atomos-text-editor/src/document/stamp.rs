// SPDX-License-Identifier: GPL-3.0-or-later

//! The stamps a document keeps of its file: what a file's stamp holds,
//! the identity it names, and the stamp taken after a write of the file
//! failed.

/// The stamp of the file `info` tells of: its entity tag -- a local file's
/// modification time --, its size, and a local file's device and inode,
/// which tell a file another program put in its place -- written beside it
/// and moved over it, as most programs save -- whatever time and size that
/// one was given. `None` where the file system gave no entity tag (a
/// resource's): such a file is not told changed. The tag is read as an
/// attribute, for `g_file_info_get_etag` is a critical where the file
/// system leaves it out of the attributes it answers. A file written again
/// in its own inode, its time set back and its size kept, is not told
/// apart, as GIO's own tag does not tell it.
pub(super) fn stamp_of(info: &gio::FileInfo) -> Option<String> {
    let etag = info.attribute_string(gio::FILE_ATTRIBUTE_ETAG_VALUE)?;
    let size = info.attribute_uint64(gio::FILE_ATTRIBUTE_STANDARD_SIZE);
    Some(match identity_of(info) {
        Some(identity) => format!("{etag} {size} {identity}"),
        None => format!("{etag} {size}"),
    })
}

/// The identity of the file `info` tells of, its device and inode as a
/// stamp writes them (`2049:131`): what a file keeps whatever name it is
/// given within its file system. `None` where the file system tells no
/// inode.
pub(super) fn identity_of(info: &gio::FileInfo) -> Option<String> {
    info.has_attribute(gio::FILE_ATTRIBUTE_UNIX_INODE).then(|| {
        let device = info.attribute_uint32(gio::FILE_ATTRIBUTE_UNIX_DEVICE);
        let inode = info.attribute_uint64(gio::FILE_ATTRIBUTE_UNIX_INODE);
        format!("{device}:{inode}")
    })
}

/// The identity a stamp ([`stamp_of`]) names, where it names one: its
/// third part, after the entity tag and the size. A stamp of a file system
/// that tells no inode has two parts and names none; an entity tag of a
/// local file, its modification time, holds no space.
pub(super) fn identity_in(stamp: &str) -> Option<&str> {
    let mut parts = stamp.rsplitn(3, ' ');
    let identity = parts.next()?;
    let size = parts.next()?;
    let tag = parts.next()?;
    (!tag.is_empty()
        && size.bytes().all(|byte| byte.is_ascii_digit())
        && identity.split_once(':').is_some_and(|(device, inode)| {
            [device, inode]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        }))
    .then_some(identity)
}

/// Whether a write that failed with `error` wrote nothing into its file:
/// one refused before it began -- by the file's permissions, by the person
/// cancelling the administrator's password, or cancelled --, after which
/// the file is as the save found it, or as another program made it since.
/// The administrator's password may be asked for minutes: a change another
/// program makes then is no change of the editor's, and its stamp is not
/// taken ([`super::Document::failed_on_own_file`]).
pub(super) fn wrote_nothing(error: &glib::Error) -> bool {
    error.matches(gio::IOErrorEnum::PermissionDenied)
        || error.matches(gio::IOErrorEnum::Cancelled)
        || error.matches(gio::IOErrorEnum::FailedHandled)
}

/// The stamp a document takes of its own file after a write of it failed
/// ([`super::Document::failed_on_own_file`]), from `before`, the file's stamp as
/// the save found it before it wrote (`None` where it was not there), and
/// `now`, its stamp asked after the failure (`None` where it cannot be read
/// or tells none): `now` where the file is still the one the document wrote
/// into -- the identity of `before` -- or where the write made it; `None`
/// where the document keeps the stamp it kept: the stamp cannot be read,
/// another file stands in the place, or neither stamp tells an identity to
/// hold the file to. What remains is another program writing into the same
/// file while the failed write runs, the window a save that succeeds has as
/// well.
pub(super) fn stamp_after_failure(before: Option<&str>, now: Option<String>) -> Option<String> {
    let now = now?;
    match before {
        None => Some(now),
        Some(before) => {
            let same = identity_in(before).is_some_and(|before| identity_in(&now) == Some(before));
            same.then_some(now)
        }
    }
}
