// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The record and the fitting, by themselves: what a window is given back,
//! and what a record read holds.

use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use proptest::prelude::*;

use super::{
    Arrangement, Claimed, Display, FARTHEST, Fitted, Held, Identity, LONGEST_NAME, Layout,
    MOST_BYTES, MOST_IDENTITIES, MOST_OF_ONE_APPLICATION, MOST_SLOTS, Record, Refused, Scene,
    Shown, fitted,
};

/// A scene of nothing seen, as a record writes it.
const SEEN: &str = "\"scene\":{\"workspace\":0,\"focused\":null,\"open\":[]}";

fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
    Rectangle::new(Point::new(x, y), Size::new(width, height))
}

fn display(connector: &str, make: &str, model: &str) -> Display {
    Display {
        connector: connector.to_owned(),
        make: make.to_owned(),
        model: model.to_owned(),
    }
}

fn laptop() -> Display {
    display("eDP-1", "BOE", "NE135A1M")
}

fn monitor() -> Display {
    display("DP-2", "DEL", "U2723QE")
}

fn layout(x: i32, y: i32, width: i32, height: i32) -> Layout {
    Layout {
        display: laptop(),
        x,
        y,
        width,
        height,
        arrangement: Arrangement::Floating,
        fullscreen: false,
        workspace: 0,
    }
}

fn files() -> Identity {
    Identity::application("de.ts13.atomos.Files", None).expect("kept")
}

#[test]
fn an_identity_is_an_application_s_id_and_tag_or_a_session_s_window() {
    assert_eq!(
        Identity::application("org.example.Mail", Some("composer")),
        Some(Identity::Application {
            app_id: "org.example.Mail".to_owned(),
            tag: Some("composer".to_owned())
        })
    );
    assert_eq!(
        Identity::session("4f1c", "main"),
        Some(Identity::Session {
            session: "4f1c".to_owned(),
            name: "main".to_owned()
        })
    );
    // Nothing empty, nothing longer than a name kept.
    let long = "a".repeat(LONGEST_NAME + 1);
    assert_eq!(Identity::application("", None), None);
    assert_eq!(Identity::application(&long, None), None);
    assert_eq!(Identity::application("org.example.Mail", Some("")), None);
    assert_eq!(Identity::application("org.example.Mail", Some(&long)), None);
    assert_eq!(Identity::session("", "main"), None);
    assert_eq!(Identity::session("4f1c", &long), None);
    assert!(Identity::application(&"a".repeat(LONGEST_NAME), None).is_some());
}

#[test]
fn a_window_opened_again_takes_its_slot_and_its_layout() {
    let mut record = Record::default();
    assert_eq!(
        record.claim(&files(), &[]),
        Some(Claimed {
            slot: 0,
            layout: None
        }),
        "nothing kept: placed as a new window"
    );
    assert!(record.keep(&files(), 0, layout(100, 50, 800, 600)));
    assert_eq!(
        record.claim(&files(), &[]),
        Some(Claimed {
            slot: 0,
            layout: Some(layout(100, 50, 800, 600))
        })
    );
    // The same layout kept again changes nothing.
    assert!(!record.keep(&files(), 0, layout(100, 50, 800, 600)));
    assert!(record.keep(&files(), 0, layout(101, 50, 800, 600)));
}

#[test]
fn several_windows_of_one_identity_each_take_the_first_slot_none_holds() {
    let mut record = Record::default();
    assert!(record.keep(&files(), 0, layout(0, 0, 500, 400)));
    assert!(record.keep(&files(), 1, layout(60, 60, 500, 400)));
    // The second window opens where the second was.
    assert_eq!(
        record.claim(&files(), &[0]).map(|claimed| claimed.layout),
        Some(Some(layout(60, 60, 500, 400)))
    );
    // With the first closed, a window opened beside the second takes the
    // first's place, never the second's.
    assert_eq!(
        record.claim(&files(), &[1]),
        Some(Claimed {
            slot: 0,
            layout: Some(layout(0, 0, 500, 400))
        })
    );
    // A third has none kept, and is placed as a new window.
    assert_eq!(
        record.claim(&files(), &[0, 1]),
        Some(Claimed {
            slot: 2,
            layout: None
        })
    );
    // A slot kept past one never laid out leaves the one between empty.
    assert!(record.keep(&files(), 4, layout(9, 9, 500, 400)));
    assert_eq!(
        record.claim(&files(), &[0, 1, 2]),
        Some(Claimed {
            slot: 3,
            layout: None
        })
    );
    // Every slot held: none is taken, nothing kept.
    let every: Vec<usize> = (0..MOST_SLOTS).collect();
    assert_eq!(record.claim(&files(), &every), None);
    assert!(!record.keep(&files(), MOST_SLOTS, layout(0, 0, 10, 10)));
}

#[test]
fn the_window_closed_last_comes_back_first_behind_those_still_open() {
    let mut record = Record::default();
    for slot in 0..3 {
        let at = i32::try_from(slot).expect("small") * 100;
        assert!(record.keep(&files(), slot, layout(at, 0, 500, 400)));
    }
    let first = |record: &Record, held: &[usize]| {
        record
            .claim(&files(), held)
            .and_then(|claimed| claimed.layout)
    };
    // What the person saw follows its windows.
    let held = |slot: usize| Held {
        identity: files(),
        slot,
    };
    let mail = Identity::application("org.example.Mail", None).expect("kept");
    assert!(record.see(Scene {
        workspace: 0,
        focused: Some(held(1)),
        open: vec![
            held(0),
            held(1),
            held(2),
            Held {
                identity: mail.clone(),
                slot: 1
            }
        ],
    }));
    // The second of three closes first while the others are open: they
    // keep the first slots, it comes next.
    assert_eq!(record.closed(&files(), 1, &[0, 2]), Some(vec![0, 2, 1]));
    assert_eq!(record.scene().focused, Some(held(2)));
    assert_eq!(
        record.scene().open,
        [
            held(0),
            held(2),
            held(1),
            Held {
                identity: mail.clone(),
                slot: 1
            }
        ]
    );
    assert_eq!(first(&record, &[0, 1]), Some(layout(100, 0, 500, 400)));
    // The first closes then, the third still open: the third moves up,
    // the first comes before the second, closed before it.
    assert_eq!(record.closed(&files(), 0, &[1]), Some(vec![1, 0, 2]));
    // The third closes last, nothing open: it comes back first.
    assert_eq!(record.closed(&files(), 0, &[]), None);
    assert_eq!(first(&record, &[]), Some(layout(200, 0, 500, 400)));
    assert_eq!(first(&record, &[0]), Some(layout(0, 0, 500, 400)));
    assert_eq!(first(&record, &[0, 1]), Some(layout(100, 0, 500, 400)));
    // A window in a slot past those kept closes: the slots between are
    // empty behind it.
    assert_eq!(
        record.closed(&files(), 5, &[]),
        Some(vec![1, 2, 3, 4, 5, 0])
    );
    assert_eq!(first(&record, &[]), None);
    assert_eq!(first(&record, &[0]), Some(layout(200, 0, 500, 400)));
    // An identity never kept, or a slot past the bound: nothing moves.
    assert_eq!(record.closed(&mail, 0, &[]), None);
    assert_eq!(record.closed(&files(), MOST_SLOTS, &[0]), None);
}

#[test]
fn an_application_that_tags_without_end_pushes_out_only_its_own() {
    let mut record = Record::default();
    let tagged = |tag: usize| {
        Identity::application("org.example.Noisy", Some(&format!("t{tag}"))).expect("kept")
    };
    assert!(record.keep(&files(), 0, layout(0, 0, 500, 400)));
    for tag in 0..300 {
        assert!(record.keep(&tagged(tag), 0, layout(0, 0, 10, 10)));
    }
    assert_eq!(record.len(), MOST_OF_ONE_APPLICATION + 1);
    assert!(
        record
            .claim(&files(), &[])
            .is_some_and(|claimed| claimed.layout.is_some())
    );
    assert!(
        record
            .claim(&tagged(299), &[])
            .is_some_and(|claimed| claimed.layout.is_some())
    );
    assert!(
        record
            .claim(&tagged(291), &[])
            .is_some_and(|claimed| claimed.layout.is_none())
    );
    // A record holding more of one application is refused as read.
    let many: Vec<String> = (0..=MOST_OF_ONE_APPLICATION)
        .map(|tag| {
            format!(
                "{{\"identity\":{{\"application\":{{\"app_id\":\"org.example.Noisy\",\"tag\":\"t{tag}\"}}}},\"slots\":[null]}}"
            )
        })
        .collect();
    let many = format!("{{\"entries\":[{}],{SEEN}}}", many.join(","));
    let refused = Record::read(many.as_bytes()).expect_err("too many");
    assert_eq!(
        refused.to_string(),
        format!(
            "{} identities of \"org.example.Noisy\", more than the {MOST_OF_ONE_APPLICATION} kept",
            MOST_OF_ONE_APPLICATION + 1
        )
    );
}

#[test]
fn what_the_person_saw_is_kept_with_the_layouts() {
    let mut record = Record::default();
    let held = |slot: usize| Held {
        identity: files(),
        slot,
    };
    let scene = Scene {
        workspace: 2,
        focused: Some(held(1)),
        open: vec![held(0), held(1)],
    };
    assert!(record.see(scene.clone()));
    assert!(!record.see(scene.clone()));
    assert_eq!(record.scene(), &scene);
    assert_eq!(Record::read(&record.write()).expect("read"), record);
    // A window past the bounds is not kept of it.
    assert!(record.see(Scene {
        workspace: 2,
        focused: Some(held(MOST_SLOTS)),
        open: vec![held(0), held(MOST_SLOTS)],
    }));
    assert_eq!(
        record.scene(),
        &Scene {
            workspace: 2,
            focused: None,
            open: vec![held(0)],
        }
    );
    // Nor read: a window past the bounds, or more open than are kept.
    let files = "{\"application\":{\"app_id\":\"de.ts13.atomos.Files\",\"tag\":null}}";
    let refused = |scene: &str| {
        Record::read(format!("{{\"entries\":[],\"scene\":{scene}}}").as_bytes()).expect_err(scene)
    };
    let past = format!(
        "{{\"workspace\":0,\"focused\":{{\"identity\":{files},\"slot\":{MOST_SLOTS}}},\"open\":[]}}"
    );
    assert_eq!(
        refused(&past).to_string(),
        "the scene names a window past its bounds: Application { app_id: \"de.ts13.atomos.Files\", tag: None }"
    );
    let one = format!("{{\"identity\":{files},\"slot\":0}}");
    let open = vec![one.as_str(); MOST_IDENTITIES * MOST_SLOTS + 1].join(",");
    assert_eq!(
        refused(&format!(
            "{{\"workspace\":0,\"focused\":null,\"open\":[{open}]}}"
        ))
        .to_string(),
        format!(
            "the scene names {} windows open, more than the {} kept",
            MOST_IDENTITIES * MOST_SLOTS + 1,
            MOST_IDENTITIES * MOST_SLOTS
        )
    );
}

#[test]
fn the_identity_used_longest_ago_goes_first_past_the_bound() {
    let mut record = Record::default();
    let identity = |number: usize| {
        Identity::application(&format!("org.example.App{number}"), None).expect("kept")
    };
    for number in 0..MOST_IDENTITIES {
        assert!(record.keep(&identity(number), 0, layout(0, 0, 10, 10)));
    }
    // The first opened again: now the second is the oldest. Used again
    // while it is the newest, nothing changes; nor for one never kept.
    assert!(record.used(&identity(0)));
    assert!(!record.used(&identity(0)));
    assert!(!record.used(&identity(MOST_IDENTITIES + 7)));
    // A layout kept again as it is changes nothing, wherever it is.
    assert!(!record.keep(&identity(5), 0, layout(0, 0, 10, 10)));
    assert!(record.keep(&identity(MOST_IDENTITIES), 0, layout(0, 0, 10, 10)));
    assert_eq!(record.len(), MOST_IDENTITIES);
    let kept = |number: usize| {
        record
            .claim(&identity(number), &[])
            .is_some_and(|claimed| claimed.layout.is_some())
    };
    assert!(kept(0));
    assert!(!kept(1), "the one used longest ago went");
    assert!(kept(2));
    assert!(kept(MOST_IDENTITIES));
}

#[test]
fn nothing_past_its_bounds_is_kept() {
    let mut record = Record::default();
    let unkept = Identity::Application {
        app_id: String::new(),
        tag: None,
    };
    assert!(!record.keep(&unkept, 0, layout(0, 0, 10, 10)));
    for past in [
        layout(FARTHEST + 1, 0, 10, 10),
        layout(0, -FARTHEST - 1, 10, 10),
        layout(0, 0, 0, 10),
        layout(0, 0, 10, FARTHEST + 1),
        Layout {
            display: display(&"c".repeat(LONGEST_NAME + 1), "", ""),
            ..layout(0, 0, 10, 10)
        },
        Layout {
            display: display("", "", ""),
            ..layout(0, 0, 10, 10)
        },
        Layout {
            display: display("DP-1", &"m".repeat(LONGEST_NAME + 1), ""),
            ..layout(0, 0, 10, 10)
        },
        Layout {
            display: display("DP-1", "", &"m".repeat(LONGEST_NAME + 1)),
            ..layout(0, 0, 10, 10)
        },
    ] {
        assert!(!record.keep(&files(), 0, past.clone()), "{past:?}");
    }
    assert!(record.is_empty());
}

#[test]
fn a_session_and_an_identity_are_forgotten_whole() {
    let mut record = Record::default();
    let main = Identity::session("4f1c", "main").expect("kept");
    let settings = Identity::session("4f1c", "settings").expect("kept");
    let other = Identity::session("77aa", "main").expect("kept");
    for identity in [&main, &settings, &other, &files()] {
        assert!(record.keep(identity, 0, layout(0, 0, 10, 10)));
    }
    assert!(record.has_session("4f1c"));
    assert!(record.forget_session("4f1c"));
    assert!(!record.has_session("4f1c"));
    assert!(!record.forget_session("4f1c"));
    assert!(record.has_session("77aa"));
    assert!(record.forget(&files()));
    assert!(!record.forget(&files()));
    assert_eq!(record.len(), 1);
}

#[test]
fn a_window_renamed_in_its_session_keeps_its_layout_under_its_new_name() {
    let mut record = Record::default();
    let main = Identity::session("4f1c", "main").expect("kept");
    let first = Identity::session("4f1c", "first").expect("kept");
    assert!(record.keep(&main, 0, layout(10, 10, 500, 400)));
    assert!(record.keep(&first, 0, layout(90, 90, 500, 400)));
    // Renamed over a name kept before: the old name's layout takes its
    // place.
    assert!(record.rename("4f1c", "main", "first"));
    assert_eq!(record.len(), 1);
    assert_eq!(
        record.claim(&first, &[]).and_then(|claimed| claimed.layout),
        Some(layout(10, 10, 500, 400))
    );
    assert_eq!(
        record.claim(&main, &[]).and_then(|claimed| claimed.layout),
        None
    );
    // A name nothing is kept under, or no name at all: nothing changes.
    assert!(!record.rename("4f1c", "main", "second"));
    assert!(!record.rename("4f1c", "first", ""));
    assert!(!record.rename("", "first", "second"));
    assert_eq!(record.len(), 1);
}

#[test]
fn a_record_written_reads_back_the_same() {
    let mut record = Record::default();
    assert!(record.keep(&files(), 1, layout(3, 4, 500, 400)));
    let tagged = Identity::application("org.example.Mail", Some("composer")).expect("kept");
    assert!(record.keep(
        &tagged,
        0,
        Layout {
            display: monitor(),
            arrangement: Arrangement::TiledRight,
            fullscreen: true,
            workspace: 3,
            ..layout(-20, 7, 640, 480)
        }
    ));
    let bytes = record.write();
    assert_eq!(Record::read(&bytes).expect("read"), record);
    // In the order of use, the slot never laid out written as null.
    let text = String::from_utf8(bytes).expect("UTF-8");
    assert!(text.starts_with(
        "{\"entries\":[{\"identity\":{\"application\":{\"app_id\":\"org.example.Mail\",\"tag\":\"composer\"}}"
    ));
    assert!(text.contains("\"slots\":[null,{"), "{text}");
    assert!(text.contains("\"arrangement\":\"tiled_right\""), "{text}");
}

#[test]
fn a_record_of_another_shape_or_past_a_bound_is_refused_naming_why() {
    let refused = |text: &str| Record::read(text.as_bytes()).expect_err(text);
    assert!(matches!(refused("[]"), Refused::Shape(_)));
    assert!(matches!(
        refused("{\"entries\":[],\"version\":2}"),
        Refused::Shape(_)
    ));
    let one =
        |identity: &str, slots: &str| format!("{{\"identity\":{identity},\"slots\":{slots}}}");
    let files = "{\"application\":{\"app_id\":\"de.ts13.atomos.Files\",\"tag\":null}}";
    let laid = "{\"display\":{\"connector\":\"eDP-1\",\"make\":\"\",\"model\":\"\"},\"x\":0,\"y\":0,\"width\":10,\"height\":10,\"arrangement\":\"maximised\",\"fullscreen\":false,\"workspace\":0}";
    let entries = |list: &[String]| format!("{{\"entries\":[{}],{SEEN}}}", list.join(","));
    assert!(matches!(
        refused(&entries(&[
            one(files, &format!("[{laid}]")),
            one(files, "[null]")
        ])),
        Refused::Twice(_)
    ));
    assert!(matches!(
        refused(&entries(&[one(files, "[]")])),
        Refused::Slots { count: 0, .. }
    ));
    let nine = ["null"; MOST_SLOTS + 1].join(",");
    assert!(matches!(
        refused(&entries(&[one(files, &format!("[{nine}]"))])),
        Refused::Slots { .. }
    ));
    assert!(matches!(
        refused(&entries(&[one(
            "{\"session\":{\"session\":\"\",\"name\":\"main\"}}",
            "[null]"
        )])),
        Refused::Name(_)
    ));
    assert!(matches!(
        refused(&entries(&[one(
            files,
            &format!("[{}]", laid.replace("\"width\":10", "\"width\":0"))
        )])),
        Refused::Layout(_)
    ));
    let many: Vec<String> = (0..=MOST_IDENTITIES)
        .map(|number| {
            one(
                &format!("{{\"application\":{{\"app_id\":\"App{number}\",\"tag\":null}}}}"),
                "[null]",
            )
        })
        .collect();
    assert!(matches!(
        refused(&entries(&many)),
        Refused::TooManyIdentities(count) if count == MOST_IDENTITIES + 1
    ));
    assert!(matches!(
        Record::read(&vec![b' '; MOST_BYTES + 1]),
        Err(Refused::TooLong(_))
    ));
}

#[test]
fn each_refusal_says_what_the_record_is_not() {
    let refused = |text: &str| Record::read(text.as_bytes()).expect_err(text);
    let one =
        |identity: &str, slots: &str| format!("{{\"identity\":{identity},\"slots\":{slots}}}");
    let files = "{\"application\":{\"app_id\":\"de.ts13.atomos.Files\",\"tag\":null}}";
    let laid = "{\"display\":{\"connector\":\"eDP-1\",\"make\":\"\",\"model\":\"\"},\"x\":0,\"y\":0,\"width\":10,\"height\":10,\"arrangement\":\"maximised\",\"fullscreen\":false,\"workspace\":0}";
    let entries = |list: &[String]| format!("{{\"entries\":[{}],{SEEN}}}", list.join(","));
    let many: Vec<String> = (0..=MOST_IDENTITIES)
        .map(|number| {
            one(
                &format!("{{\"application\":{{\"app_id\":\"App{number}\",\"tag\":null}}}}"),
                "[null]",
            )
        })
        .collect();
    assert_eq!(
        refused(&entries(&[one(files, "[]")])).to_string(),
        format!(
            "0 slots of Application {{ app_id: \"de.ts13.atomos.Files\", tag: None }}, where 1 to {MOST_SLOTS} are kept"
        )
    );
    assert_eq!(
        Refused::TooLong(9).to_string(),
        format!("9 bytes, more than a record's {MOST_BYTES}")
    );
    assert!(
        refused("{\"entries\":[")
            .to_string()
            .starts_with("not a record")
    );
    assert!(
        refused(&entries(&many))
            .to_string()
            .contains("identities, more than")
    );
    assert!(
        refused(&entries(&[
            one(files, &format!("[{laid}]")),
            one(files, "[null]")
        ]))
        .to_string()
        .starts_with("an identity named twice")
    );
    assert!(
        refused(&entries(&[one(
            "{\"session\":{\"session\":\"\",\"name\":\"main\"}}",
            "[null]"
        )]))
        .to_string()
        .starts_with("a name empty or longer than")
    );
    assert!(
        refused(&entries(&[one(
            files,
            &format!("[{}]", laid.replace("\"x\":0", "\"x\":2000000"))
        )]))
        .to_string()
        .starts_with("a layout of")
    );
}

/// The laptop, 1280 x 800 with a 32-pixel bar, and a monitor right of it.
fn shown<'a>(laptop: &'a Display, monitor: &'a Display) -> [Shown<'a>; 2] {
    [
        Shown {
            display: laptop,
            area: rect(0, 0, 1280, 800),
            work: rect(0, 32, 1280, 768),
        },
        Shown {
            display: monitor,
            area: rect(1280, 0, 1920, 1080),
            work: rect(1280, 0, 1920, 1080),
        },
    ]
}

#[test]
fn a_layout_is_given_back_on_its_display_at_its_place_from_the_corner() {
    let (laptop, monitor) = (laptop(), monitor());
    let shown = shown(&laptop, &monitor);
    let on_monitor = Layout {
        display: monitor.clone(),
        ..layout(200, 100, 800, 600)
    };
    assert_eq!(
        fitted(&on_monitor, &shown, 0, Size::default(), Size::default()),
        Some(Fitted {
            display: 1,
            own: true,
            floating: rect(1480, 100, 800, 600)
        })
    );
}

#[test]
fn the_same_monitor_on_another_connector_is_found_by_its_make_and_model() {
    let (laptop, moved) = (laptop(), display("HDMI-A-1", "DEL", "U2723QE"));
    let shown = shown(&laptop, &moved);
    let on_monitor = Layout {
        display: monitor(),
        ..layout(200, 100, 800, 600)
    };
    assert_eq!(
        fitted(&on_monitor, &shown, 0, Size::default(), Size::default())
            .map(|fit| (fit.display, fit.own)),
        Some((1, true))
    );
    // A display with no make and no model is never taken for another.
    let (bare, other_bare) = (display("DP-1", "", ""), display("DP-3", "", ""));
    let shown = shown_bare(&bare, &other_bare);
    let on_bare = Layout {
        display: display("DP-9", "", ""),
        ..layout(0, 0, 100, 100)
    };
    assert_eq!(
        fitted(&on_bare, &shown, 1, Size::default(), Size::default())
            .map(|fit| (fit.display, fit.own)),
        Some((1, false)),
        "the home display"
    );
}

fn shown_bare<'a>(one: &'a Display, other: &'a Display) -> [Shown<'a>; 2] {
    [
        Shown {
            display: one,
            area: rect(0, 0, 800, 600),
            work: rect(0, 0, 800, 600),
        },
        Shown {
            display: other,
            area: rect(800, 0, 800, 600),
            work: rect(800, 0, 800, 600),
        },
    ]
}

#[test]
fn a_display_gone_gives_the_window_to_the_home_display_wholly_on_it() {
    let laptop = laptop();
    let only = [Shown {
        display: &laptop,
        area: rect(0, 0, 1280, 800),
        work: rect(0, 32, 1280, 768),
    }];
    // Kept 1700 from the monitor's corner, 1000 wide: on the laptop it is
    // held to the work area, its far edge on the laptop's.
    let on_monitor = Layout {
        display: monitor(),
        ..layout(1700, 900, 1000, 700)
    };
    assert_eq!(
        fitted(&on_monitor, &only, 0, Size::default(), Size::default()),
        Some(Fitted {
            display: 0,
            own: false,
            floating: rect(280, 100, 1000, 700)
        })
    );
    // Nothing shown, or a home that is none: nothing given back.
    assert_eq!(
        fitted(&on_monitor, &[], 0, Size::default(), Size::default()),
        None
    );
    assert_eq!(
        fitted(&on_monitor, &only, 3, Size::default(), Size::default()),
        None
    );
}

#[test]
fn a_window_larger_than_its_display_now_is_shrunk_to_it_never_below_its_smallest() {
    let laptop = laptop();
    // The laptop shown at a larger scale: 1024 x 640 logical pixels.
    let scaled = [Shown {
        display: &laptop,
        area: rect(0, 0, 1024, 640),
        work: rect(0, 32, 1024, 608),
    }];
    assert_eq!(
        fitted(
            &layout(100, 100, 1200, 700),
            &scaled,
            0,
            Size::default(),
            Size::default()
        ),
        Some(Fitted {
            display: 0,
            own: true,
            floating: rect(0, 32, 1024, 608)
        })
    );
    // Its smallest wider than the area: it keeps its smallest, its corner
    // on the area.
    assert_eq!(
        fitted(
            &layout(100, 100, 1200, 700),
            &scaled,
            0,
            Size::new(1100, 0),
            Size::default()
        ),
        Some(Fitted {
            display: 0,
            own: true,
            floating: rect(0, 32, 1100, 608)
        })
    );
    // Its largest smaller than what was kept: no larger than its largest.
    assert_eq!(
        fitted(
            &layout(10, 40, 900, 500),
            &scaled,
            0,
            Size::default(),
            Size::new(600, 0)
        ),
        Some(Fitted {
            display: 0,
            own: true,
            floating: rect(10, 40, 600, 500)
        })
    );
}

#[test]
fn a_window_that_sizes_itself_keeps_its_size_and_is_given_back_its_place() {
    let laptop = laptop();
    let only = [Shown {
        display: &laptop,
        area: rect(0, 0, 1280, 800),
        work: rect(0, 32, 1280, 768),
    }];
    let fixed = Size::new(360, 520);
    assert_eq!(
        fitted(&layout(400, 100, 800, 600), &only, 0, fixed, fixed),
        Some(Fitted {
            display: 0,
            own: true,
            floating: rect(400, 100, 360, 520)
        })
    );
}

fn names() -> impl Strategy<Value = String> {
    proptest::string::string_regex("[A-Za-z0-9.-]{0,8}").expect("a pattern")
}

fn layouts() -> impl Strategy<Value = Layout> {
    (
        (names(), names(), names()),
        (any::<i32>(), any::<i32>(), any::<i32>(), any::<i32>()),
        (0..4_u8, any::<bool>(), any::<u32>()),
    )
        .prop_map(
            |(
                (connector, make, model),
                (x, y, width, height),
                (arranged, fullscreen, workspace),
            )| Layout {
                display: Display {
                    connector,
                    make,
                    model,
                },
                x,
                y,
                width,
                height,
                arrangement: match arranged {
                    0 => Arrangement::Floating,
                    1 => Arrangement::Maximised,
                    2 => Arrangement::TiledLeft,
                    _ => Arrangement::TiledRight,
                },
                fullscreen,
                workspace,
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_record_kept_reads_back_as_it_was_written(
        kept in proptest::collection::vec((names(), proptest::option::of(names()), 0..MOST_SLOTS + 2, layouts()), 0..40),
    ) {
        let mut record = Record::default();
        for (app_id, tag, slot, layout) in kept {
            if let Some(identity) = Identity::application(&app_id, tag.as_deref()) {
                let _changed = record.keep(&identity, slot, layout);
            }
        }
        let bytes = record.write();
        prop_assert!(bytes.len() <= MOST_BYTES);
        prop_assert_eq!(Record::read(&bytes).expect("what is written is read"), record);
    }

    #[test]
    fn a_window_given_back_is_wholly_on_a_work_area_that_holds_it(
        layout in layouts(),
        (x, y, width, height) in (-4096..4096, -4096..4096, 1..8192, 1..8192),
        (smallest_width, smallest_height) in (0..9000, 0..9000),
        (largest_width, largest_height) in (0..9000, 0..9000),
    ) {
        let only = layout.display.clone();
        let work = rect(x, y, width, height);
        let shown = [Shown { display: &only, area: work, work }];
        let smallest = Size::new(smallest_width, smallest_height);
        let largest = Size::new(largest_width, largest_height);
        let fit = fitted(&layout, &shown, 0, smallest, largest).expect("a display shown");
        let floating = fit.floating;
        // Its corner on the work area, and where it fits, all of it.
        prop_assert!(work.contains(floating.location), "{floating:?} off {work:?}");
        prop_assert!(floating.size.width >= 1 && floating.size.height >= 1);
        if floating.size.width <= width && floating.size.height <= height {
            prop_assert!(i64::from(floating.location.x) + i64::from(floating.size.width) <= i64::from(x) + i64::from(width));
            prop_assert!(i64::from(floating.location.y) + i64::from(floating.size.height) <= i64::from(y) + i64::from(height));
        }
        // Never larger than the area, but for a smallest that is.
        prop_assert!(floating.size.width <= width.max(smallest_width).max(1));
        prop_assert!(floating.size.height <= height.max(smallest_height).max(1));
    }
}
