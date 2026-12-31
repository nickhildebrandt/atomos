// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's policy and its client of the thumbnailer: which files get a
//! thumbnail and at what size, what the client refuses before it starts
//! anything, and -- with programs of the test's in the helper's place --
//! its deadline, its stop and its reading of a helper that ends early or
//! answers what does not read. The protocol is tested by
//! `atomos-files-thumbnailer-interface`'s tests, the helper itself by
//! `atomos-files-thumbnailer`'s.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_confinement::launch;
use atomos_files_model::thumbnail::{
    CONTENT_TYPES, Error, LIMIT, MINIMUM_ICON_SIZE, Stop, decodes, make, shown_at, size_for_scale,
    thumbnailed,
};
use atomos_files_thumbnailer_interface::{
    MAXIMUM_IMAGE_BYTES, MAXIMUM_SIZE, Malformed, Refusal, Thumbnail,
};
use atomos_syscall::process::ChildStatus;
use atomos_syscall_process::process::Signal;
use atomos_testkit::timeout::Timeout;
use tempfile::TempDir;

#[test]
fn png_and_jpeg_files_up_to_the_limit_are_thumbnailed_and_no_others() {
    assert_eq!(CONTENT_TYPES, ["image/png", "image/jpeg"]);
    assert!(decodes("image/png"));
    assert!(decodes("image/jpeg"));
    assert!(!decodes("image/gif"));
    assert!(!decodes("image/svg+xml"));
    assert!(!decodes("IMAGE/PNG"));
    assert_eq!(LIMIT, 50_000_000);
    assert!(thumbnailed("image/png", 0, LIMIT));
    assert!(thumbnailed("image/jpeg", LIMIT, LIMIT));
    assert!(!thumbnailed("image/jpeg", LIMIT + 1, LIMIT));
    assert!(!thumbnailed("text/plain", 10, LIMIT));
    // A limit beyond what the thumbnailer reads is the thumbnailer's.
    assert!(thumbnailed("image/png", MAXIMUM_IMAGE_BYTES, u64::MAX));
    assert!(!thumbnailed("image/png", MAXIMUM_IMAGE_BYTES + 1, u64::MAX));
    assert!(!thumbnailed("image/png", 1, 0));
}

#[test]
fn thumbnails_are_made_at_the_size_of_the_largest_scale_and_shown_from_32_pixels() {
    assert_eq!(
        [0, 1, 2, 3, 4, u32::MAX].map(size_for_scale),
        [256, 256, 512, 1024, 1024, 1024]
    );
    assert_eq!(MINIMUM_ICON_SIZE, 32);
    assert!(!shown_at(16));
    assert!(!shown_at(31));
    assert!(shown_at(32));
    assert!(shown_at(256));
}

#[test]
fn every_error_of_the_client_says_itself() {
    let path = Path::new("/a/b.png").to_path_buf();
    for (error, said) in [
        (
            Error::Size { size: 0 },
            "a thumbnail of 0 pixels was asked for; its longest side is 1 to 1024",
        ),
        (
            Error::File(launch::Input::TooLarge { path, bytes: 9 }),
            "the image could not be handed to the thumbnailer",
        ),
        (
            Error::Channel(std::io::ErrorKind::BrokenPipe.into()),
            "the thumbnailer's channel failed",
        ),
        (
            Error::Start(atomos_confinement::launch::Error::Gone),
            "the thumbnailer could not be started",
        ),
        (
            Error::Deadline {
                within: Duration::ZERO,
            },
            "the thumbnailer had not answered within 0ns, and was ended",
        ),
        (
            Error::Ended {
                status: ChildStatus::Exited(3),
            },
            "the thumbnailer ended before it answered: it exited with 3",
        ),
        (
            Error::Ended {
                status: ChildStatus::Killed(Signal::SYS),
            },
            "the thumbnailer ended before it answered: its filter ended it at a system call off its list (SIGSYS)",
        ),
        (
            Error::Ended {
                status: ChildStatus::Dumped(Signal::from_raw(6)),
            },
            "the thumbnailer ended before it answered: signal 6 ended it, with a dump",
        ),
        (
            Error::Ending(atomos_confinement::launch::Error::Gone),
            "the thumbnailer could not be waited for or ended",
        ),
        (
            Error::Answer(Malformed::Magic),
            "the thumbnailer's answer does not read",
        ),
        (
            Error::Refused {
                refusal: Refusal::Corrupt,
            },
            "the thumbnailer made no thumbnail: the decoder refused the image",
        ),
        (
            Error::Stopped,
            "the thumbnail's asker had gone: no thumbnailer was started",
        ),
        (
            Error::Noted(std::io::ErrorKind::Other.into()),
            "the thumbnailer could not be noted to be ended with its asker",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
}

/// A test's directory.
fn directory() -> TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// An image in `directory` for a program of the test's in the helper's
/// place, which reads none of it.
fn image_in(directory: &TempDir) -> PathBuf {
    let image = directory.path().join("image.png");
    std::fs::write(&image, b"\x89PNG").expect("written");
    image
}

/// What `made` was, for a failure's message: not its pixels.
fn summary(made: &Result<Thumbnail, Error>) -> String {
    match made {
        Ok(thumbnail) => format!(
            "a thumbnail of {} by {}, stride {}, {} bytes",
            thumbnail.width,
            thumbnail.height,
            thumbnail.stride,
            thumbnail.pixels.len()
        ),
        Err(error) => atomos_error::said(error),
    }
}

/// An asker that has gone has no thumbnailer started for it: the helper,
/// which is not there, is never looked for.
#[test]
fn an_asker_that_has_gone_has_no_thumbnailer_started() {
    let directory = directory();
    let image = directory.path().join("image.png");
    std::fs::write(&image, b"\x89PNG").expect("written");
    let stop = Stop::default();
    stop.clone().stop();
    let made = make(
        Path::new("/nonexistent/atomos-files-thumbnailer"),
        &image,
        256,
        Duration::ZERO,
        &stop,
    );
    assert!(matches!(made, Err(Error::Stopped)), "{made:?}");
}

#[test]
fn what_cannot_be_thumbnailed_is_refused_before_a_helper_is_started() {
    let directory = directory();
    let image = directory.path().join("image.png");
    std::fs::write(&image, b"\x89PNG").expect("written");
    // No helper is there: each is refused before one would be started.
    let helper = Path::new("/nonexistent/atomos-files-thumbnailer");
    let within = Duration::ZERO;
    for size in [0, MAXIMUM_SIZE + 1] {
        let refused = make(helper, &image, size, within, &Stop::default());
        assert!(
            matches!(refused, Err(Error::Size { size: refused }) if refused == size),
            "{refused:?}"
        );
    }
    let missing = make(
        helper,
        &directory.path().join("missing"),
        256,
        within,
        &Stop::default(),
    );
    assert!(
        matches!(&missing, Err(Error::File(launch::Input::Open { source, .. })) if source.kind() == std::io::ErrorKind::NotFound),
        "{missing:?}"
    );
    for special in [Path::new("/dev/null"), directory.path()] {
        let refused = make(helper, special, 256, within, &Stop::default());
        assert!(
            matches!(&refused, Err(Error::File(launch::Input::Special { path })) if path == special),
            "{refused:?}"
        );
    }
    let large = directory.path().join("large.png");
    std::fs::File::create(&large)
        .and_then(|file| file.set_len(MAXIMUM_IMAGE_BYTES + 1))
        .expect("a sparse file");
    let refused = make(helper, &large, 256, within, &Stop::default());
    assert!(
        matches!(refused, Err(Error::File(launch::Input::TooLarge { bytes, .. })) if bytes == MAXIMUM_IMAGE_BYTES + 1),
        "{refused:?}"
    );
    // A file of the limit is read; the helper that is not there is said.
    std::fs::File::create(&large)
        .and_then(|file| file.set_len(MAXIMUM_IMAGE_BYTES))
        .expect("a sparse file");
    let missing = make(helper, &large, 256, within, &Stop::default());
    assert!(
        matches!(
            missing,
            Err(Error::Start(
                atomos_confinement::launch::Error::Start { .. }
            ))
        ),
        "{missing:?}"
    );
    let relative = make(
        Path::new("atomos-files-thumbnailer"),
        &image,
        256,
        within,
        &Stop::default(),
    );
    assert!(
        matches!(
            relative,
            Err(Error::Start(
                atomos_confinement::launch::Error::Relative { .. }
            ))
        ),
        "{relative:?}"
    );
}

/// A program of the test's in the helper's place: a shell script of
/// `body`, written by a process of its own (§5d rule 36).
fn script(directory: &TempDir, body: &str) -> PathBuf {
    let path = directory.path().join("helper");
    atomos_testkit_programs::executable::write(&path, format!("#!/bin/sh\n{body}\n"), 0o755);
    path
}

/// Whether a child of this process runs `/bin/sleep` for `seconds`.
fn sleeping(seconds: &str) -> bool {
    let tasks = std::fs::read_dir("/proc/self/task").expect("the threads");
    tasks
        .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("children")).ok())
        .flat_map(|children| {
            children
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter_map(|child| std::fs::read(format!("/proc/{child}/cmdline")).ok())
        .any(|line| line == format!("/bin/sleep\0{seconds}\0").as_bytes())
}

#[test]
fn a_helper_that_has_not_answered_by_the_deadline_is_ended() {
    let directory = directory();
    let helper = script(&directory, "exec /bin/sleep 3601");
    let image = image_in(&directory);
    let made = make(&helper, &image, 256, Duration::ZERO, &Stop::default());
    assert!(
        matches!(
            made,
            Err(Error::Deadline {
                within: Duration::ZERO
            })
        ),
        "{}",
        summary(&made)
    );
    assert!(!sleeping("3601"), "the helper outlived its deadline");
    assert_eq!(
        made.expect_err("refused").to_string(),
        "the thumbnailer had not answered within 0ns, and was ended"
    );
}

/// A helper running as its asker goes -- a window closed -- is ended at
/// once, before its deadline, and its call waits for it: the call ends with
/// the helper's end by `SIGKILL`, which only its reaping tells, never with
/// the deadline's.
#[test]
fn a_helper_running_as_its_asker_goes_is_ended_and_waited_for() {
    let directory = directory();
    let started = directory.path().join("started");
    atomos_testkit_programs::told::pipe(&started);
    let helper = script(
        &directory,
        &format!(
            "echo started > '{}'\nexec /bin/sleep 3604",
            started.display()
        ),
    );
    let image = image_in(&directory);
    let stop = Stop::default();
    let asker = stop.clone();
    // A deadline of its own, an answer's: a stop that ended nothing fails
    // the test as the deadline's end, never as a wait without one.
    let call =
        std::thread::spawn(move || make(&helper, &image, 256, Timeout::Answer.duration(), &asker));
    assert_eq!(
        atomos_testkit_programs::told::told("the helper's start", &started, Timeout::Answer),
        "started\n"
    );
    stop.stop();
    let made = call.join().expect("the call ended");
    assert!(
        matches!(
            made,
            Err(Error::Ended {
                status: ChildStatus::Killed(Signal::KILL)
            })
        ),
        "{}",
        summary(&made)
    );
}

#[test]
fn a_helper_that_ends_before_it_answers_is_said_with_how_it_ended() {
    let directory = directory();
    let image = image_in(&directory);
    let made = make(
        Path::new("/bin/true"),
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            made,
            Err(Error::Ended {
                status: ChildStatus::Exited(0)
            })
        ),
        "{}",
        summary(&made)
    );
    // One that ends with half the request unread, which the kernel says as
    // a reset of the channel.
    let helper = script(&directory, "/usr/bin/head -c 4 <&1 >/dev/null");
    let made = make(
        &helper,
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            made,
            Err(Error::Ended {
                status: ChildStatus::Exited(0)
            })
        ),
        "{}",
        summary(&made)
    );
    // One that reads the request, closes its channel and lives on is
    // ended, and said so.
    let helper = script(
        &directory,
        "/usr/bin/head -c 8 <&1 >/dev/null\nexec 1>&-\nexec /bin/sleep 3602",
    );
    let made = make(
        &helper,
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            made,
            Err(Error::Ended {
                status: ChildStatus::Killed(Signal::KILL)
            })
        ),
        "{}",
        summary(&made)
    );
    assert!(!sleeping("3602"), "the helper outlived its channel");
}

#[test]
fn an_answer_that_does_not_read_or_is_larger_than_asked_for_is_refused() {
    let directory = directory();
    let image = image_in(&directory);
    // A thumbnail of two by one, its eight bytes of pixels.
    let two_by_one = "printf 'ATMT\\000\\002\\000\\000\\000\\001\\000\\000\\000\\010\\000\\000\\000\
                      \\001\\002\\003\\004\\005\\006\\007\\010'\nexec /bin/sleep 3603";
    let helper = script(&directory, two_by_one);
    let made = make(
        &helper,
        &image,
        2,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert_eq!(
        made.as_ref().ok(),
        Some(&Thumbnail {
            width: 2,
            height: 1,
            stride: 8,
            pixels: vec![1, 2, 3, 4, 5, 6, 7, 8],
        }),
        "{}",
        summary(&made)
    );
    let larger = make(
        &helper,
        &image,
        1,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            larger,
            Err(Error::Answer(Malformed::Larger {
                width: 2,
                height: 1,
                size: 1
            }))
        ),
        "{}",
        summary(&larger)
    );
    let helper = script(&directory, "printf 'ATMX'\nexec /bin/sleep 3603");
    let magic = make(
        &helper,
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(magic, Err(Error::Answer(Malformed::Magic))),
        "{}",
        summary(&magic)
    );
    // A refusal, said with the helper's reason; waited for without a
    // deadline, as long as it takes.
    let helper = script(&directory, "printf 'ATMT\\006'\nexec /bin/sleep 3603");
    let refused = make(&helper, &image, 256, Duration::MAX, &Stop::default());
    assert!(
        matches!(
            refused,
            Err(Error::Refused {
                refusal: Refusal::Corrupt
            })
        ),
        "{}",
        summary(&refused)
    );
    // A refusal and a byte after it.
    let helper = script(&directory, "printf 'ATMT\\006!'\nexec /bin/sleep 3603");
    let trailing = make(
        &helper,
        &image,
        256,
        Timeout::Answer.duration(),
        &Stop::default(),
    );
    assert!(
        matches!(
            trailing,
            Err(Error::Answer(Malformed::Length {
                expected: 5,
                length: 6
            }))
        ),
        "{}",
        summary(&trailing)
    );
    assert!(!sleeping("3603"), "a helper outlived its answer");
}
