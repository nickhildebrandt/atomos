// SPDX-License-Identifier: Apache-2.0

//! Permissions, their withdrawal by a test's clock, HTTPS-only's
//! exceptions, pop-ups, the ad blocker's switch, zoom, a private window's
//! settings and the file.

use proptest::prelude::{prop, proptest};

use super::{
    Decision, Grant, INSECURE_DAYS, LEAST_ZOOM, MOST_ZOOM, Permission, Sites, UNUSED_DAYS,
    ZoomRefused,
};
use crate::address::{Origin, Site};
use crate::moment::Moment;

fn day(days: u32) -> Moment {
    Moment::from_microseconds(0).plus_days(days)
}

fn origin(host: &str) -> Origin {
    Origin::new("https", host, 443).unwrap()
}

fn site(name: &str) -> Site {
    Site::named(name).unwrap()
}

#[test]
fn a_permission_is_written_as_its_word_and_read_from_it() {
    for permission in Permission::ALL {
        assert_eq!(Permission::of_word(permission.word()), Some(permission));
    }
    assert_eq!(Permission::of_word("usb"), None);
    assert_eq!(Permission::ClipboardRead.word(), "clipboard-read");
}

#[test]
fn an_answer_is_kept_used_and_forgotten() {
    let mut sites = Sites::new();
    let camera = origin("meet.example.org");
    assert_eq!(sites.permission(&camera, Permission::Camera), None);
    sites.decide(&camera, Permission::Camera, Decision::Allowed, day(1));
    sites.decide(&camera, Permission::Location, Decision::Refused, day(1));
    sites.used(&camera, Permission::Camera, day(5));
    sites.used(&camera, Permission::Camera, day(3));
    sites.used(&camera, Permission::Location, day(5));
    sites.used(&origin("other.example"), Permission::Camera, day(5));
    assert_eq!(
        sites.permission(&camera, Permission::Camera),
        Some(Grant {
            decision: Decision::Allowed,
            decided: day(1),
            used: day(5),
        })
    );
    assert_eq!(
        sites
            .permission(&camera, Permission::Location)
            .unwrap()
            .used,
        day(1)
    );
    assert_eq!(sites.permissions().count(), 2);
    sites.forget(&camera, Permission::Camera);
    sites.forget(&origin("other.example"), Permission::Camera);
    assert_eq!(sites.permission(&camera, Permission::Camera), None);
    sites.forget(&camera, Permission::Location);
    assert_eq!(sites, Sites::new());
}

#[test]
fn a_grant_unused_for_sixty_days_is_withdrawn_and_a_refusal_stays() {
    let mut sites = Sites::new();
    let used = origin("used.example");
    let idle = origin("idle.example");
    sites.decide(&used, Permission::Notifications, Decision::Allowed, day(0));
    sites.decide(&idle, Permission::Notifications, Decision::Allowed, day(0));
    sites.decide(&idle, Permission::Midi, Decision::Refused, day(0));
    sites.used(&used, Permission::Notifications, day(30));
    assert_eq!(sites.withdraw_unused(day(UNUSED_DAYS - 1)), []);
    assert_eq!(
        sites.withdraw_unused(day(UNUSED_DAYS)),
        [(idle.clone(), Permission::Notifications)]
    );
    assert!(sites.permission(&idle, Permission::Midi).is_some());
    assert!(sites.permission(&used, Permission::Notifications).is_some());
    assert_eq!(
        sites.withdraw_unused(day(30 + UNUSED_DAYS)),
        [(used.clone(), Permission::Notifications)]
    );
    assert_eq!(sites.permissions().count(), 1);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Withdrawal by a test's clock: after it, every grant left was used
    /// within the sixty days, every one withdrawn was not, and no refusal
    /// is withdrawn.
    #[test]
    fn withdrawal_takes_exactly_the_grants_unused_for_sixty_days(
        grants in prop::collection::vec((0_usize..4, 0_usize..10, prop::bool::ANY, 0_u32..200, 0_u32..200), 0..40),
        now in 0_u32..400,
    ) {
        let hosts = ["a.example", "b.example", "c.example", "d.example"];
        let mut sites = Sites::new();
        for (host, permission, allowed, decided, used) in &grants {
            let at = origin(hosts[*host]);
            let decision = if *allowed { Decision::Allowed } else { Decision::Refused };
            sites.decide(&at, Permission::ALL[*permission], decision, day(*decided));
            sites.used(&at, Permission::ALL[*permission], day(*used));
        }
        let before: Vec<_> = sites.permissions().map(|(origin, permission, grant)| (origin.clone(), permission, grant)).collect();
        let withdrawn = sites.withdraw_unused(day(now));
        let limit = day(now).minus_days(UNUSED_DAYS);
        for (origin, permission, grant) in before {
            let gone = withdrawn.contains(&(origin.clone(), permission));
            let unused = grant.decision == Decision::Allowed && grant.used <= limit;
            assert_eq!(gone, unused);
            assert_eq!(sites.permission(&origin, permission).is_none(), unused);
        }
    }
}

#[test]
fn an_exception_to_https_only_lapses_after_fifteen_days() {
    let mut sites = Sites::new();
    sites.allow_insecure("old.example", day(10)).unwrap();
    assert!(sites.allow_insecure("Old.example", day(10)).is_err());
    assert!(sites.insecure_allowed("old.example", day(10)));
    assert!(sites.insecure_allowed("old.example", day(10 + INSECURE_DAYS - 1)));
    assert!(!sites.insecure_allowed("old.example", day(10 + INSECURE_DAYS)));
    assert!(!sites.insecure_allowed("other.example", day(10)));
    sites.allow_insecure("new.example", day(20)).unwrap();
    sites.forget_lapsed(day(10 + INSECURE_DAYS));
    assert!(!sites.insecure_allowed("old.example", day(10)));
    assert!(sites.insecure_allowed("new.example", day(20)));
}

#[test]
fn pop_ups_are_blocked_unless_allowed_for_an_origin() {
    let mut sites = Sites::new();
    let shop = origin("shop.example");
    assert!(!sites.popups_allowed(&shop));
    sites.allow_popups(&shop, true);
    assert!(sites.popups_allowed(&shop));
    assert!(!sites.popups_allowed(&origin("other.shop.example")));
    // The same host by another scheme is another origin.
    assert!(!sites.popups_allowed(&Origin::new("http", "shop.example", 80).unwrap()));
    sites.allow_popups(&shop, false);
    assert!(!sites.popups_allowed(&shop));
}

#[test]
fn the_ad_blocker_runs_unless_switched_off_for_a_site() {
    let mut sites = Sites::new();
    let news = site("news.example");
    assert!(sites.filtering(&news));
    sites.set_filtering(&news, false);
    assert!(!sites.filtering(&news));
    assert!(sites.filtering(&site("other.example")));
    sites.set_filtering(&news, true);
    assert!(sites.filtering(&news));
}

#[test]
fn a_zoom_is_kept_per_host_within_its_range() {
    let mut sites = Sites::new();
    assert_eq!(sites.zoom("a.example"), None);
    sites.set_zoom("a.example", Some(LEAST_ZOOM)).unwrap();
    sites.set_zoom("b.example", Some(MOST_ZOOM)).unwrap();
    assert_eq!(sites.zoom("a.example"), Some(LEAST_ZOOM));
    assert_eq!(
        sites.set_zoom("a.example", Some(LEAST_ZOOM - 1)),
        Err(ZoomRefused::OutOfRange(29))
    );
    assert_eq!(
        sites.set_zoom("a.example", Some(MOST_ZOOM + 1)),
        Err(ZoomRefused::OutOfRange(301))
    );
    assert!(matches!(
        sites.set_zoom("A.example", Some(100)),
        Err(ZoomRefused::Host(_))
    ));
    assert_eq!(sites.zoom("a.example"), Some(LEAST_ZOOM));
    sites.set_zoom("a.example", None).unwrap();
    assert_eq!(sites.zoom("a.example"), None);
    assert_eq!(
        ZoomRefused::OutOfRange(29).to_string(),
        "a zoom of 29 % is outside 30 to 300 %"
    );
}

#[test]
fn forgetting_a_site_forgets_everything_on_its_hosts_and_nothing_else() {
    let mut sites = Sites::new();
    for host in ["example.org", "www.example.org", "example.com"] {
        sites.decide(&origin(host), Permission::Camera, Decision::Allowed, day(1));
        sites.allow_insecure(host, day(1)).unwrap();
        sites.allow_popups(&origin(host), true);
        sites.set_filtering(&site(host), false);
        sites.set_zoom(host, Some(150)).unwrap();
    }
    sites.forget_site(&site("example.org"));
    let mut kept = Sites::new();
    kept.decide(
        &origin("example.com"),
        Permission::Camera,
        Decision::Allowed,
        day(1),
    );
    kept.allow_insecure("example.com", day(1)).unwrap();
    kept.allow_popups(&origin("example.com"), true);
    kept.set_filtering(&site("example.com"), false);
    kept.set_zoom("example.com", Some(150)).unwrap();
    assert_eq!(sites, kept);
}

/// The breaker of the private window's settings: a private window begins
/// with the refusals, the ad blocker's switches and the zoom, and with no
/// grant and no exception; what it decides reaches no kept settings.
#[test]
fn a_private_window_starts_with_refusals_alone_and_changes_nothing_kept() {
    let mut sites = Sites::new();
    let camera = origin("camera.example");
    sites.decide(&camera, Permission::Camera, Decision::Allowed, day(1));
    sites.decide(&camera, Permission::Location, Decision::Refused, day(1));
    sites.decide(
        &origin("granted.example"),
        Permission::Midi,
        Decision::Allowed,
        day(1),
    );
    sites.allow_insecure("plain.example", day(1)).unwrap();
    sites.allow_popups(&camera, true);
    sites.set_filtering(&site("news.example"), false);
    sites.set_zoom("camera.example", Some(200)).unwrap();
    let kept = sites.clone();
    let mut private = sites.private();
    assert_eq!(private.permission(&camera, Permission::Camera), None);
    assert!(private.permission(&camera, Permission::Location).is_some());
    assert!(!private.insecure_allowed("plain.example", day(1)));
    assert!(!private.popups_allowed(&camera));
    assert!(!private.filtering(&site("news.example")));
    assert_eq!(private.zoom("camera.example"), Some(200));
    private.decide(&camera, Permission::Microphone, Decision::Allowed, day(2));
    assert!(
        private
            .permission(&camera, Permission::Microphone)
            .is_some()
    );
    private.forget(&camera, Permission::Location);
    private.allow_insecure("other.example", day(2)).unwrap();
    assert!(private.insecure_allowed("other.example", day(2)));
    private.allow_popups(&camera, true);
    assert!(private.popups_allowed(&camera));
    private.set_filtering(&site("news.example"), true);
    assert!(private.filtering(&site("news.example")));
    private.set_zoom("camera.example", Some(50)).unwrap();
    assert_eq!(private.zoom("camera.example"), Some(50));
    assert_eq!(sites, kept);
}

mod stored {
    use atomos_cbor::Value;

    use super::{Decision, Permission, Sites, day, origin, site};
    use crate::stored::Error;
    use crate::stored::tests::set;

    fn sites() -> Sites {
        let mut sites = Sites::new();
        sites.decide(
            &origin("a.example"),
            Permission::Camera,
            Decision::Allowed,
            day(1),
        );
        sites.decide(
            &origin("a.example"),
            Permission::Midi,
            Decision::Refused,
            day(2),
        );
        sites.allow_insecure("plain.example", day(3)).unwrap();
        sites.allow_popups(&origin("shop.example"), true);
        sites.set_filtering(&site("news.example"), false);
        sites.set_zoom("a.example", Some(125)).unwrap();
        sites
    }

    #[test]
    fn the_settings_written_read_back_as_they_were() {
        let sites = sites();
        assert_eq!(Sites::read(&sites.written()).unwrap(), sites);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sites");
        assert_eq!(Sites::open(&path).unwrap(), Sites::new());
        sites.write(&path).unwrap();
        assert_eq!(Sites::open(&path).unwrap(), sites);
    }

    fn broken(change: impl Fn(&mut Value)) -> Error {
        let format = crate::stored::Format {
            magic: b"atomos-web-sites\n",
            most: 256 * 1024 * 1024,
        };
        let mut value = format.read(&sites().written()).unwrap();
        change(&mut value);
        Sites::read(&format.written(&value)).unwrap_err()
    }

    fn place(error: Error) -> String {
        match error {
            Error::Malformed { place, .. } | Error::Address { place, .. } => place,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_file_that_breaks_what_the_settings_keep_true_is_refused_with_its_place() {
        let text = |text: &str| Value::Text(text.to_owned());
        let cases: [(&[&str], Value, &str); 9] = [
            (
                &["permissions", "0", "permission"],
                text("usb"),
                "sites.permissions[0].permission",
            ),
            (
                &["permissions", "0", "decision"],
                text("maybe"),
                "sites.permissions[0].decision",
            ),
            (
                &["permissions", "0", "origin"],
                Value::Null,
                "sites.permissions[0].origin",
            ),
            (
                &["permissions", "0", "used"],
                text("x"),
                "sites.permissions[0].used",
            ),
            (
                &["insecure", "0", "host"],
                text("Plain.example"),
                "sites.insecure[0].host",
            ),
            (&["popups", "0"], Value::Null, "sites.popups[0]"),
            (
                &["unfiltered", "0"],
                text("News.example"),
                "sites.unfiltered[0]",
            ),
            (
                &["zoom", "0", "percent"],
                crate::stored::number(29),
                "sites.zoom[0].percent",
            ),
            (
                &["zoom", "0", "host"],
                text("A.example"),
                "sites.zoom[0].host",
            ),
        ];
        for (path, to, expected) in cases {
            assert_eq!(place(broken(|v| set(v, path, to.clone()))), expected);
        }
        assert!(matches!(
            Sites::read(b"atomos-web-other\n"),
            Err(Error::NotThisFormat { .. })
        ));
    }
}
