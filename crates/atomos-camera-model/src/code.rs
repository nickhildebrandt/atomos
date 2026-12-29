// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/qr_bottom_sheet.rs`; ported to Rust, a link offered to
//! open only where it is `http` or `https` in printable ASCII.
//!
//! A QR code the viewfinder read: what it says and what the person may do
//! with it (upstream's `qr_bottom_sheet.rs`: the contents shown, Copy, and
//! Open Link where the contents are a link).
//!
//! Nothing is done with a code by itself: it is shown, and the person
//! copies it or opens it (the coordinator's 2026-12-22 "an action, never
//! automatic"). A code is anyone's to print, so its contents are no one's
//! word: **a link** is offered to open only where it is `http` or `https`
//! and reads as a URI reference by RFC 3986's grammar -- printable ASCII
//! alone, each part within its characters, a host after `//`. No
//! other scheme -- `file:`, `javascript:`, a desktop file's, an app's own
//! -- is opened from a code, and an internationalised name, whose letters
//! may imitate another's, is shown as text to copy rather than offered to
//! open. Upstream offered "Open Link" for any text GLib could parse as a
//! URI (`qr_bottom_sheet.rs`), any scheme included.
//!
//! The text is the program's: it converts each run of a code's bytes from
//! the character set the code designates, and shows the text with every
//! character that hides or reorders it replaced, asking GLib for each
//! character's general category (`atomos-camera`'s `codes`). What is
//! copied is the text as it is -- copied as a secret where the code's
//! format carries one ([`Content::holds_secret`]: a Wi-Fi network's
//! password, a one-time password's key), so that the desktop's clipboard
//! history never keeps it (decision 0303, item 7, as amended on
//! 2026-12-26).

use atomos_uri::Reference;

/// What a code says.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Content {
    /// A link the person may open: `http` or `https`, printable ASCII.
    Link(String),
    /// Text the person may copy.
    Text(String),
}

impl Content {
    /// The code's text, as it is: what is copied.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Link(text) | Self::Text(text) => text,
        }
    }

    /// Whether the person may open it.
    #[must_use]
    pub const fn opens(&self) -> bool {
        matches!(self, Self::Link(_))
    }

    /// Whether it is copied as a secret: text whose format carries one,
    /// which begins with a prefix of [`SECRET_FORMATS`] in any case. A
    /// Wi-Fi network's code that names no password is copied so too: an
    /// open network's code is rare, and kept out of the history it costs
    /// nothing.
    #[must_use]
    pub fn holds_secret(&self) -> bool {
        let Self::Text(text) = self else {
            return false;
        };
        SECRET_FORMATS.iter().any(|prefix| {
            text.get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        })
    }
}

/// The beginnings of a code's text whose format carries a secret: a
/// Wi-Fi network's (`WIFI:`, the format Android and `ZXing` read and write,
/// its password in the field `P:`); a one-time password's key (`otpauth:`,
/// the Key Uri Format, its key in `secret=`) and several such keys at once
/// (`otpauth-migration:`, an authenticator's export); a `WireGuard`
/// tunnel's configuration (`[Interface]`, its `PrivateKey`), as its apps
/// scan it; and a smart home device's pairing code (`MT:`, Matter's
/// onboarding payload, and `X-HM://`, `HomeKit`'s setup code, each with its
/// passcode).
pub const SECRET_FORMATS: [&str; 6] = [
    "WIFI:",
    "otpauth:",
    "otpauth-migration:",
    "[Interface]",
    "MT:",
    "X-HM://",
];

/// The schemes a link from a code may be opened with.
pub const SCHEMES: [&str; 2] = ["http", "https"];

/// What the code whose text is `text` says: a link where [`SCHEMES`] and
/// printable ASCII allow one, text otherwise.
#[must_use]
pub fn content(text: &str) -> Content {
    if is_link(text) {
        Content::Link(text.to_owned())
    } else {
        Content::Text(text.to_owned())
    }
}

/// Whether `text` is a link a code may open: a URI reference as RFC 3986
/// reads it, by atomos's one reader of them -- which holds printable ASCII
/// alone -- with a scheme of [`SCHEMES`], in either case, and an authority
/// whose host is not empty.
fn is_link(text: &str) -> bool {
    Reference::read(text).is_ok_and(|link| {
        link.scheme()
            .is_some_and(|scheme| SCHEMES.contains(&scheme))
            && link
                .authority()
                .is_some_and(|authority| authority.host().is_some())
    })
}
