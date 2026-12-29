// SPDX-License-Identifier: Apache-2.0

//! A feature's entry in chromestatus.com, Chrome's register of its
//! features (`/api/v0/features/<id>`): its name, whether chromestatus
//! holds it deleted, Chrome's status of it and the milestone it ships in on
//! each platform -- the fields the watch reads, every other passed over.

use serde::Deserialize;

use super::{Unreadable, answer};

/// The status chromestatus gives a feature Chrome ships to everyone, its
/// value in `browsers.chrome.status.val`: "Enabled by default" (the entry
/// of `X25519Kyber768`, as served on 2026-12-29).
pub const ENABLED_BY_DEFAULT: u32 = 5;

/// A feature's entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feature {
    /// Its id.
    pub id: u64,
    /// Its name, as the entry says it on the day read.
    pub name: String,
    /// Whether chromestatus holds the entry deleted.
    pub deleted: bool,
    /// Chrome's status of it, in chromestatus's words.
    pub status: String,
    /// Whether Chrome enables it by default ([`ENABLED_BY_DEFAULT`]).
    pub enabled: bool,
    /// The milestone it ships in on each platform, where the entry names
    /// one: desktop, Android, `WebView`, iOS.
    pub milestones: [(&'static str, Option<u32>); 4],
}

impl Feature {
    /// The first milestone it ships in on any platform the entry names.
    #[must_use]
    pub fn first_milestone(&self) -> Option<u32> {
        self.milestones
            .iter()
            .filter_map(|(_, milestone)| *milestone)
            .min()
    }

    /// Each platform's milestone, in words: `desktop 124, Android none`.
    #[must_use]
    pub fn platforms(&self) -> String {
        self.milestones
            .iter()
            .map(|(platform, milestone)| match milestone {
                Some(milestone) => format!("{platform} {milestone}"),
                None => format!("{platform} none"),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// An entry as chromestatus serves it, the fields read.
#[derive(Deserialize)]
struct Entry {
    id: u64,
    name: String,
    #[serde(default)]
    deleted: bool,
    browsers: Browsers,
}

#[derive(Deserialize)]
struct Browsers {
    chrome: Chrome,
}

#[derive(Deserialize)]
struct Chrome {
    status: Status,
    desktop: Option<u32>,
    android: Option<u32>,
    webview: Option<u32>,
    ios: Option<u32>,
}

#[derive(Deserialize)]
struct Status {
    text: String,
    val: u32,
}

/// The feature chromestatus's answer `bytes` holds.
///
/// # Errors
///
/// [`Unreadable`]: no answer of chromestatus's, or no entry of a feature.
pub fn read(bytes: &[u8]) -> Result<Feature, Unreadable> {
    let entry: Entry = answer(bytes, true)?;
    let chrome = entry.browsers.chrome;
    Ok(Feature {
        id: entry.id,
        name: entry.name,
        deleted: entry.deleted,
        enabled: chrome.status.val == ENABLED_BY_DEFAULT,
        status: chrome.status.text,
        milestones: [
            ("desktop", chrome.desktop),
            ("Android", chrome.android),
            ("WebView", chrome.webview),
            ("iOS", chrome.ios),
        ],
    })
}

#[cfg(test)]
mod tests {
    //! Entries as chromestatus served them on 2026-12-29, each reduced to
    //! the fields the reader reads (the rest -- people's addresses among
    //! them -- left out): `X25519Kyber768`, enabled by default from desktop
    //! 124; the post-quantum algorithms of `WebCrypto`, proposed, with
    //! milestones named all the same. The oracle is what the entries' pages
    //! show for them.

    use super::{Feature, read};

    const KYBER: &str =
        include_str!("../../../tests/fixtures/watch/chromestatus-entry-5257822742249472.json");
    const WEBCRYPTO: &str =
        include_str!("../../../tests/fixtures/watch/chromestatus-entry-5198951632470016.json");

    /// Verifies: REQ-DEP-281.
    /// Technique: partition over recorded answers -- one enabled by default,
    /// one proposed with milestones named, each platform's milestone said; one
    /// deleted, one with a field of another kind, one without its status.
    #[test]
    fn an_entry_is_read_with_its_status_and_each_platform_s_milestone() {
        let kyber = read(KYBER.as_bytes()).expect("read");
        assert_eq!(
            kyber,
            Feature {
                id: 5_257_822_742_249_472,
                name: "X25519Kyber768 key encapsulation for TLS".to_owned(),
                deleted: false,
                status: "Enabled by default".to_owned(),
                enabled: true,
                milestones: [
                    ("desktop", Some(124)),
                    ("Android", None),
                    ("WebView", None),
                    ("iOS", None)
                ],
            }
        );
        assert_eq!(kyber.first_milestone(), Some(124));
        assert_eq!(
            kyber.platforms(),
            "desktop 124, Android none, WebView none, iOS none"
        );
        let webcrypto = read(WEBCRYPTO.as_bytes()).expect("read");
        assert_eq!(
            (webcrypto.enabled, webcrypto.status.as_str()),
            (false, "Proposed")
        );
        assert_eq!(webcrypto.first_milestone(), Some(155));
        let deleted = read(
            KYBER
                .replace("\"deleted\": false", "\"deleted\": true")
                .as_bytes(),
        )
        .expect("read");
        assert!(deleted.deleted);
        // An entry that does not say it is deleted is not.
        let unmarked = read(KYBER.replace("\"deleted\": false, ", "").as_bytes()).expect("read");
        assert!(!unmarked.deleted);
        assert!(
            read(
                KYBER
                    .replace("\"desktop\": 124", "\"desktop\": \"124\"")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(read(KYBER.replace("\"status\"", "\"state\"").as_bytes()).is_err());
    }
}
