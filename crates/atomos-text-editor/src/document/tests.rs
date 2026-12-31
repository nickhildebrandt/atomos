// SPDX-License-Identifier: GPL-3.0-or-later

//! The document's helpers tested apart from a window: the stamps and
//! identities a file is known by, what asking GIO of a file finds, and
//! the refusals a read says.

mod stamps {
    use super::super::{identity_in, stamp_after_failure, stamp_of, wrote_nothing};

    /// A file's description as GIO gives it of a local file, of
    /// `inode`, where given.
    fn described(etag: Option<&str>, inode: Option<u64>) -> gio::FileInfo {
        let info = gio::FileInfo::new();
        if let Some(etag) = etag {
            info.set_attribute_string(gio::FILE_ATTRIBUTE_ETAG_VALUE, etag);
        }
        info.set_attribute_uint64(gio::FILE_ATTRIBUTE_STANDARD_SIZE, 42);
        if let Some(inode) = inode {
            info.set_attribute_uint32(gio::FILE_ATTRIBUTE_UNIX_DEVICE, 2049);
            info.set_attribute_uint64(gio::FILE_ATTRIBUTE_UNIX_INODE, inode);
        }
        info
    }

    /// Verifies: roadmap M22.737, a file another program put in the
    /// place of a document's is told changed, whatever time and size it
    /// was given. Technique: equivalence partitioning -- the same file,
    /// another inode, a file system that tells no inode, and one that
    /// tells no entity tag. Oracle: specification -- the stamps differ
    /// where the files do, and none is made without a tag.
    #[test]
    fn a_stamp_tells_another_file_of_the_same_time_and_size() {
        let first = stamp_of(&described(Some("1765000000:0"), Some(131)));
        assert_eq!(first.as_deref(), Some("1765000000:0 42 2049:131"));
        assert_eq!(stamp_of(&described(Some("1765000000:0"), Some(131))), first);
        assert_ne!(stamp_of(&described(Some("1765000000:0"), Some(132))), first);
        assert_eq!(
            stamp_of(&described(Some("\"5f3a\""), None)).as_deref(),
            Some("\"5f3a\" 42")
        );
        assert_eq!(stamp_of(&described(None, Some(131))), None);
    }

    /// Verifies: M22.833. Technique: partition over the stamps
    /// `stamp_of` writes -- with an inode, without, of no tag -- and
    /// forms no stamp takes. Oracle: specification (`stamp_of`'s form:
    /// tag, size, then device and inode).
    ///
    /// A stamp names the identity a renamed file is sought by where
    /// it holds one (clarity round 57, V57-4).
    #[test]
    fn a_stamp_names_its_identity_where_it_holds_one() {
        let local = stamp_of(&described(Some("1765000000:0"), Some(131)));
        assert_eq!(local.as_deref().and_then(identity_in), Some("2049:131"));
        let remote = stamp_of(&described(Some("\"5f3a\""), None));
        assert_eq!(remote.as_deref().and_then(identity_in), None);
        for unstamped in [
            "",
            "2049:131",
            " 42 2049:131",
            "tag 4x2 2049:131",
            "tag 42 2049",
            "tag 42 :131",
            "tag 42 2049:",
            "tag 42 20a9:131",
        ] {
            assert_eq!(identity_in(unstamped), None, "{unstamped:?}");
        }
    }

    /// Verifies: roadmap M22.785 (clarity round 68, V68-2), the stamp a
    /// document takes of its own file after a write of it failed.
    /// Technique: decision table over the stamp before the write (one with
    /// an identity, one without, the file not there) and the stamp read
    /// after the failure (the same file cut, another file in its place, one
    /// without an identity, none). Oracle: specification of
    /// `stamp_after_failure` -- the file the document wrote into is taken
    /// as it stands, anything else leaves the stamp kept.
    #[test]
    fn a_failed_write_takes_the_stamp_of_the_file_it_wrote_into_alone() {
        let before = Some("1765000000:0 204800 2049:131");
        let cut = || Some("1765000060:5 204800 2049:131".to_owned());
        let replaced = || Some("1765000060:5 204800 2049:132".to_owned());
        assert_eq!(stamp_after_failure(before, cut()), cut());
        assert_eq!(stamp_after_failure(before, replaced()), None);
        assert_eq!(stamp_after_failure(before, None), None);
        assert_eq!(
            stamp_after_failure(before, Some("\"5f3a\" 204800".to_owned())),
            None
        );
        assert_eq!(
            stamp_after_failure(Some("\"5f3a\" 42"), Some("\"5f3b\" 42".to_owned())),
            None
        );
        // A file the failed write made: gone, or never there.
        assert_eq!(stamp_after_failure(None, cut()), cut());
        assert_eq!(stamp_after_failure(None, None), None);
    }

    /// Verifies: roadmap M22.785, the failures after which no stamp is
    /// taken. Technique: equivalence partitioning -- refused before the
    /// write (permissions, the administrator's password cancelled, a
    /// cancellation) and failed as it wrote (a full disk, an error of
    /// the device). Oracle: specification of `wrote_nothing`.
    #[test]
    fn a_write_refused_before_it_began_wrote_nothing() {
        let failed = |kind| glib::Error::new(kind, "failed");
        for refused in [
            gio::IOErrorEnum::PermissionDenied,
            gio::IOErrorEnum::Cancelled,
            gio::IOErrorEnum::FailedHandled,
        ] {
            assert!(wrote_nothing(&failed(refused)), "{refused:?}");
        }
        for written in [gio::IOErrorEnum::NoSpace, gio::IOErrorEnum::Failed] {
            assert!(!wrote_nothing(&failed(written)), "{written:?}");
        }
    }
}

mod asking {
    use super::super::{Elsewhere, STAMPED, asked, elsewhere, stamp_of};

    /// `result`'s value, the test failing with its error said whole.
    fn surely<T, E: std::error::Error>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// An error of GIO's of `kind`.
    fn failed(kind: gio::IOErrorEnum) -> glib::Error {
        glib::Error::new(kind, "failed")
    }

    /// Verifies: review of editorsaveguard, finding 1 -- a file whose
    /// file system cannot be asked of it is read without a stamp, and
    /// saved as one unchanged; a file of a stamp asked so is changed.
    /// Technique: a file of a scheme GIO has no backend for, whose
    /// asking answers `NotSupported`, as the read meets it. Oracle:
    /// specification -- the asking answers no description, not an
    /// error, and the answer is compared with the stamp kept.
    #[test]
    fn a_file_system_that_cannot_be_asked_answers_no_stamp() {
        let file = gio::File::for_uri("atomos-nowhere:///notes.txt");
        let answer = glib::MainContext::new().block_on(asked(&file, STAMPED));
        assert!(matches!(answer, Ok(None)), "the asking answered {answer:?}");
        let now = answer.map(|info| info.as_ref().and_then(stamp_of));
        assert!(matches!(
            elsewhere(None, now.clone()),
            Ok(Elsewhere::Unchanged)
        ));
        assert!(matches!(
            elsewhere(Some("1765000000:0 42 2049:131"), now),
            Ok(Elsewhere::Changed)
        ));
    }

    /// Verifies: roadmap M22.737, what another program did to a file
    /// from the stamp kept of it and the file asked now. Technique:
    /// decision table over the stamp kept (one, none) and the answer
    /// (the same stamp, another, none, not there, another error).
    /// Oracle: specification of `Document::save`.
    #[test]
    fn a_file_is_unchanged_changed_or_gone_as_its_stamps_say() {
        let kept = Some("1765000000:0 42 2049:131");
        let same = || Ok(kept.map(str::to_owned));
        assert!(matches!(elsewhere(kept, same()), Ok(Elsewhere::Unchanged)));
        assert!(matches!(
            elsewhere(kept, Ok(Some("1765000001:0 42 2049:131".to_owned()))),
            Ok(Elsewhere::Changed)
        ));
        assert!(matches!(elsewhere(None, same()), Ok(Elsewhere::Changed)));
        assert!(matches!(
            elsewhere(kept, Err(failed(gio::IOErrorEnum::NotFound))),
            Ok(Elsewhere::Gone)
        ));
        assert!(matches!(
            elsewhere(None, Err(failed(gio::IOErrorEnum::NotFound))),
            Ok(Elsewhere::Unchanged)
        ));
        let refused = elsewhere(kept, Err(failed(gio::IOErrorEnum::PermissionDenied)));
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| error.matches(gio::IOErrorEnum::PermissionDenied)),
            "{refused:?}"
        );
    }

    /// A local file is asked with its identity, and one not there is
    /// said so, which the save reads as gone. Technique: a file made and
    /// asked, then removed and asked. Oracle: GIO's local backend.
    #[test]
    fn a_local_file_is_asked_with_its_inode_and_one_not_there_is_not_found() {
        let scratch = surely(tempfile::tempdir());
        let path = scratch.path().join("notes.txt");
        surely(std::fs::write(&path, b"text\n"));
        let file = gio::File::for_path(&path);
        let context = glib::MainContext::new();
        let info = surely(context.block_on(asked(&file, STAMPED)));
        let stamp = info.as_ref().and_then(stamp_of);
        // The entity tag, the size, and the device and inode.
        let parts = stamp.as_deref().map(|stamp| stamp.split(' ').count());
        assert_eq!(parts, Some(3), "{stamp:?}");
        assert_eq!(context.block_on(super::super::stamp(&file)), stamp);
        surely(std::fs::remove_file(&path));
        let gone = context.block_on(asked(&file, STAMPED));
        assert!(
            gone.as_ref()
                .is_err_and(|error| error.matches(gio::IOErrorEnum::NotFound)),
            "{gone:?}"
        );
        assert_eq!(context.block_on(super::super::stamp(&file)), None);
    }
}

mod refusals {
    use super::super::{Refusal, io_error, refused};

    /// Bytes that are not text of a file no type is known for are said so
    /// in the port's words.
    #[test]
    fn a_file_of_no_known_type_is_refused_as_of_an_unknown_type() {
        let error = refused(Refusal::NotText(None));
        assert!(error.matches(gio::IOErrorEnum::InvalidData));
        assert_eq!(error.message(), "This file is not text (unknown type)");
    }

    /// Verifies: M22.833. Technique: decision-table over the refusal (a
    /// zero byte, an archive) and the file's type (text, a type under
    /// text, another, none). Oracle: specification -- a zero byte in a
    /// file of a text type says what it holds; every other refusal
    /// names the type (clarity round 79, SV79-7).
    #[test]
    fn a_zero_byte_in_a_text_is_said_as_such_and_every_other_by_its_type() {
        for kind in ["text/plain", "text/x-csrc"] {
            let error = refused(Refusal::ZeroByte(Some(kind)));
            assert!(error.matches(gio::IOErrorEnum::InvalidData), "{kind}");
            assert!(
                error.message().starts_with("This file holds a zero byte"),
                "{kind}: {}",
                error.message()
            );
            assert!(
                refused(Refusal::NotText(Some(kind)))
                    .message()
                    .starts_with("This file is not text ("),
                "{kind}"
            );
        }
        let picture = refused(Refusal::ZeroByte(Some("image/png")));
        assert_eq!(
            picture.message(),
            format!(
                "This file is not text ({})",
                gio::content_type_get_description("image/png")
            )
        );
        assert_eq!(
            refused(Refusal::ZeroByte(None)).message(),
            "This file is not text (unknown type)"
        );
    }

    /// A look at a file that fails is the GIO error a read gives: a file
    /// gone as not found, which a read takes as new; any other failure as
    /// failed; each with the file's path and the system's words.
    #[test]
    fn a_look_that_fails_is_the_error_a_read_gives() {
        let gone = io_error(
            "/gone.txt",
            &std::io::Error::from(std::io::ErrorKind::NotFound),
        );
        assert!(gone.matches(gio::IOErrorEnum::NotFound));
        assert!(
            gone.message()
                .starts_with("\u{201c}/gone.txt\u{201d} could not be read: "),
            "{}",
            gone.message()
        );
        let looped = io_error("/loop.txt", &std::io::Error::from_raw_os_error(40));
        assert!(looped.matches(gio::IOErrorEnum::Failed));
    }
}
