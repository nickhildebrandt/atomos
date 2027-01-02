// SPDX-License-Identifier: GPL-3.0-or-later

//! Every failure of a scan or a save as a heading and a sentence saying
//! what to do (rulebook R22.23, SC-21): never "I/O error", never a
//! failure without a next step.
//!
//! The headings are upstream's where it has one (`src/app-window.vala`,
//! `src/simple-scan.vala`, `src/scanner.vala`), so that their
//! translations apply; the sentences are the port's own, since upstream's
//! SANE says nothing of what to do. A scan the person stopped is no
//! failure and has no advice.

use atomos_gettext::Message;
use atomos_pdf_write::image::Unwritten;
use atomos_picture::protocol;

use crate::export;
use crate::options::Unoffered;
use crate::pixels::{self, Undecodable};
use crate::scanner::{Condition, Input, Refusal};
use crate::text::Text;

/// A failure, said.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Advice {
    /// What failed.
    pub heading: Text,
    /// What to do.
    pub advice: Text,
}

impl Advice {
    /// `heading` with `advice`.
    #[must_use]
    pub fn of(heading: Message, advice: Message) -> Self {
        Self {
            heading: Text::of(heading),
            advice: Text::of(advice),
        }
    }
}

/// Upstream's heading of a scan that failed.
pub const FAILED_TO_SCAN: Message = Message::new("Failed to scan");
/// Upstream's heading of a scanner that cannot be reached.
pub const UNABLE_TO_CONNECT: Message = Message::new("Unable to connect to scanner");
/// Upstream's heading of a scan that did not start.
pub const UNABLE_TO_START: Message = Message::new("Unable to start scan");
/// Upstream's heading of a scanner that answered wrongly.
pub const ERROR_COMMUNICATING: Message = Message::new("Error communicating with scanner");
/// Upstream's heading of an empty feeder.
pub const FEEDER_EMPTY: Message = Message::new("Document feeder empty");
/// Upstream's heading of a save that failed.
pub const FAILED_TO_SAVE: Message = Message::new("Failed to save file");
/// Upstream's heading of a page that could not be encoded, `%i` its
/// number.
pub const UNABLE_TO_ENCODE: Message = Message::new("Unable to encode page %i");

/// The scan service cannot be reached.
pub const SERVICE_MISSING: Message = Message::new(
    "The scan service is not running. Restart the computer; if scanning still fails, ask your administrator to check the scan service.",
);
/// The service and the app do not understand each other.
pub const SERVICE_FAILED: Message = Message::new(
    "The scan service answered in a way Document Scanner does not understand. Close Document Scanner and try again; if it fails again, ask your administrator to update the computer.",
);
/// The scanner is gone.
pub const NO_SUCH_SCANNER: Message = Message::new(
    "The scanner was not found again. Check that it is switched on and connected to this network, then refresh the list of scanners.",
);
/// Another user scans.
pub const BUSY_USER: Message = Message::new(
    "Another person on this computer is scanning with this scanner. Try again when their scan has finished.",
);
/// The key is not confirmed.
pub const KEY_UNCONFIRMED: Message = Message::new(
    "This scanner has not been confirmed yet. Compare the fingerprint shown with the one on the scanner's panel or its own web page, and confirm it only if they are the same.",
);
/// The key changed.
pub const KEY_CHANGED: Message = Message::new(
    "This scanner shows a different key than the one confirmed before. If it was reset or replaced, compare and confirm its new fingerprint; otherwise do not scan with it, as another device may be answering in its place.",
);
/// The scanner does not encrypt.
pub const UNENCRYPTED: Message = Message::new(
    "This scanner offers no encrypted connection. Turn on HTTPS in the scanner's own settings, or ask your administrator to allow it as an exception.",
);
/// The scanner cannot be reached.
pub const UNREACHABLE: Message = Message::new(
    "The scanner could not be reached. Check that it is switched on and connected to the network, then try again. A scanner that offers only an older encryption needs an exception from your administrator.",
);
/// The scanner answered wrongly.
pub const DEVICE_FAILED: Message = Message::new(
    "The scanner answered in a way no scanner should. Switch it off and on again, then try again.",
);
/// The scanner does not offer the input.
pub const UNSUPPORTED_INPUT: Message = Message::new(
    "This scanner cannot scan from there. Choose Single Page to scan from the glass, or All Pages From Feeder to scan from the document feeder.",
);
/// The scanner does not offer both sides.
pub const UNSUPPORTED_DUPLEX: Message = Message::new(
    "This scanner cannot scan both sides of a page. Choose the front side only in Preferences.",
);
/// The scanner does not offer the mode or resolution.
pub const UNSUPPORTED_SETTINGS: Message = Message::new(
    "This scanner does not offer the colour or resolution asked for. Choose another resolution in Preferences, or scan as Text or as Image.",
);
/// The scanner does not offer the paper size.
pub const UNSUPPORTED_REGION: Message = Message::new(
    "This scanner cannot scan the chosen paper size. Choose Automatic or a smaller size in Preferences.",
);
/// The scanner offers no format the service takes.
pub const UNSUPPORTED_FORMAT: Message = Message::new(
    "This scanner offers its pages only in a format that cannot be used. Use another scanner.",
);
/// The scanner is busy.
pub const CONDITION_BUSY: Message = Message::new(
    "The scanner is busy with other work. Wait until it has finished, then scan again.",
);
/// The feeder is empty.
pub const CONDITION_FEEDER_EMPTY: Message = Message::new(
    "Put the pages in the document feeder, then scan again; or choose Single Page to scan from the glass.",
);
/// The feeder is jammed.
pub const CONDITION_FEEDER_JAMMED: Message = Message::new(
    "Paper is jammed in the document feeder. Open the feeder, remove the paper, and scan again.",
);
/// The feeder is open.
pub const CONDITION_FEEDER_OPEN: Message =
    Message::new("The document feeder's cover is open. Close it, then scan again.");
/// The feeder took no sheet, or two.
pub const CONDITION_FEEDER_MISPICK: Message = Message::new(
    "The document feeder did not take the pages one at a time. Straighten the stack, put it back in the feeder, and scan again.",
);
/// The scanner is calibrating.
pub const CONDITION_CALIBRATING: Message =
    Message::new("The scanner is calibrating itself. Wait a moment, then scan again.");
/// The scanner stopped.
pub const CONDITION_STOPPED: Message =
    Message::new("The scanner has stopped. Check its panel for a message, then scan again.");
/// The scanner is out of order, or names a state the app does not know.
pub const CONDITION_DOWN: Message = Message::new(
    "The scanner reports a fault. Check its panel for a message, or switch it off and on again, then scan again.",
);
/// The app read too slowly.
pub const READER_STALLED: Message = Message::new(
    "The scan stopped because this computer did not keep up. Close other programs and scan again.",
);
/// The service's keys are unavailable.
pub const KEYS_UNAVAILABLE: Message = Message::new(
    "The confirmed scanners cannot be read on this computer, so no scanner is used. Ask your administrator to check the scan service.",
);
/// A page could not be read from the service, or was too large.
pub const PAGE_LOST: Message = Message::new(
    "The page could not be received completely. Scan it again, at a lower resolution if it is very large.",
);
/// A page in a format the app cannot show, `%s` its media type.
pub const PAGE_FORMAT: Message = Message::new(
    "The scanner sent the page as %s, which Document Scanner cannot show yet. Use another scanner.",
);
/// A page that could not be decoded.
pub const PAGE_CORRUPT: Message = Message::new(
    "The scanner sent a damaged page. Scan it again; if it is damaged again, switch the scanner off and on.",
);
/// A page with more pixels than the app takes, its size unknown.
pub const PAGE_TOO_LARGE: Message = Message::new(
    "The page is too large to keep. Scan it again at a lower resolution, chosen in Preferences.",
);
/// A page with more pixels than the app takes, `%i` a resolution in dots
/// per inch at which it is taken ([`pixels::fitting`]).
pub const PAGE_TOO_LARGE_AT: Message = Message::new(
    "The page is too large to keep. Scan it again at %i dpi or lower, chosen in Preferences.",
);
/// The file could not be written.
pub const WRITE_FAILED: Message = Message::new(
    "The file could not be written. Choose another folder, or free some space, and save again.",
);
/// A page that could not be encoded.
pub const ENCODE_FAILED: Message = Message::new(
    "The page could not be encoded in the format chosen. Choose another format, such as PNG, and save again.",
);
/// A document of no pages.
pub const NOTHING_TO_SAVE: Message = Message::new("Scan a page before saving the document.");
/// The draft of an earlier start is held: its pages could not be decoded
/// yet, the decode helper failing rather than judging them.
pub const DRAFT_HELD: Message = Message::new("Earlier pages not shown yet");
/// What the person does while the draft of an earlier start is held: the
/// pages scanned now are kept in no draft until it is read back.
pub const DRAFT_HELD_KEPT: Message = Message::new(
    "The pages scanned last time could not be shown yet. They stay kept, and are shown once they can be read; until then, save the document to keep the pages scanned now.",
);
/// The draft of an earlier start, held, was read at last and refused: its
/// pages are lost, the person having been told they are kept.
pub const DRAFT_UNREAD: Message = Message::new("Earlier pages could not be read");
/// What became of the pages while the draft of an earlier start is lost:
/// the pages scanned since are kept in its place.
pub const DRAFT_UNREAD_KEPT: Message = Message::new(
    "The pages scanned last time are no longer kept. The pages scanned since are kept in their place.",
);

/// Every message of advice.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![
        FAILED_TO_SCAN,
        UNABLE_TO_CONNECT,
        UNABLE_TO_START,
        ERROR_COMMUNICATING,
        FEEDER_EMPTY,
        FAILED_TO_SAVE,
        UNABLE_TO_ENCODE,
        SERVICE_MISSING,
        SERVICE_FAILED,
        NO_SUCH_SCANNER,
        BUSY_USER,
        KEY_UNCONFIRMED,
        KEY_CHANGED,
        UNENCRYPTED,
        UNREACHABLE,
        DEVICE_FAILED,
        UNSUPPORTED_INPUT,
        UNSUPPORTED_DUPLEX,
        UNSUPPORTED_SETTINGS,
        UNSUPPORTED_REGION,
        UNSUPPORTED_FORMAT,
        CONDITION_BUSY,
        CONDITION_FEEDER_EMPTY,
        CONDITION_FEEDER_JAMMED,
        CONDITION_FEEDER_OPEN,
        CONDITION_FEEDER_MISPICK,
        CONDITION_CALIBRATING,
        CONDITION_STOPPED,
        CONDITION_DOWN,
        READER_STALLED,
        KEYS_UNAVAILABLE,
        PAGE_LOST,
        PAGE_FORMAT,
        PAGE_CORRUPT,
        PAGE_TOO_LARGE,
        PAGE_TOO_LARGE_AT,
        WRITE_FAILED,
        ENCODE_FAILED,
        NOTHING_TO_SAVE,
        DRAFT_HELD,
        DRAFT_HELD_KEPT,
        DRAFT_UNREAD,
        DRAFT_UNREAD_KEPT,
    ]
}

/// What a translator is told of `message`.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        UNABLE_TO_ENCODE => Some("Translators: %i is the number of a page, counted from one."),
        PAGE_FORMAT => {
            Some("Translators: %s is a media type the scanner names, such as image/tiff.")
        }
        PAGE_TOO_LARGE_AT => Some(
            "Translators: %i is a resolution in dots per inch at which the page is taken, such as 600.",
        ),
        _ => None,
    }
}

/// What to do after the service refused; none for a scan the person
/// stopped.
#[must_use]
pub fn of_refusal(refusal: &Refusal) -> Option<Advice> {
    let (heading, advice) = match refusal {
        Refusal::Cancelled => return None,
        Refusal::NoSuchScanner => (UNABLE_TO_CONNECT, NO_SUCH_SCANNER),
        Refusal::Busy { .. } => (UNABLE_TO_START, BUSY_USER),
        Refusal::KeyUnconfirmed(_) => (UNABLE_TO_CONNECT, KEY_UNCONFIRMED),
        Refusal::KeyChanged { .. } => (UNABLE_TO_CONNECT, KEY_CHANGED),
        Refusal::Unencrypted => (UNABLE_TO_CONNECT, UNENCRYPTED),
        Refusal::Unreachable => (UNABLE_TO_CONNECT, UNREACHABLE),
        Refusal::DeviceFailed => (ERROR_COMMUNICATING, DEVICE_FAILED),
        Refusal::Unsupported { setting } => (
            UNABLE_TO_START,
            match setting.as_str() {
                "input" => UNSUPPORTED_INPUT,
                "duplex" => UNSUPPORTED_DUPLEX,
                "region" => UNSUPPORTED_REGION,
                "format" => UNSUPPORTED_FORMAT,
                _ => UNSUPPORTED_SETTINGS,
            },
        ),
        Refusal::Condition(condition) => return Some(of_condition(*condition)),
        Refusal::ReaderStalled => (FAILED_TO_SCAN, READER_STALLED),
        Refusal::KeysUnavailable => (UNABLE_TO_CONNECT, KEYS_UNAVAILABLE),
        Refusal::Other { .. } => (ERROR_COMMUNICATING, SERVICE_FAILED),
    };
    Some(Advice::of(heading, advice))
}

/// What to do about a scanner's `condition`; a condition the interface
/// does not name yet is said as a fault.
#[must_use]
pub fn of_condition(condition: Option<Condition>) -> Advice {
    let (heading, advice) = match condition {
        Some(Condition::Busy) => (UNABLE_TO_START, CONDITION_BUSY),
        Some(Condition::FeederEmpty) => (FEEDER_EMPTY, CONDITION_FEEDER_EMPTY),
        Some(Condition::FeederJammed) => (FAILED_TO_SCAN, CONDITION_FEEDER_JAMMED),
        Some(Condition::FeederOpen) => (UNABLE_TO_START, CONDITION_FEEDER_OPEN),
        Some(Condition::FeederMispick) => (FAILED_TO_SCAN, CONDITION_FEEDER_MISPICK),
        Some(Condition::Calibrating) => (UNABLE_TO_START, CONDITION_CALIBRATING),
        Some(Condition::Stopped) => (FAILED_TO_SCAN, CONDITION_STOPPED),
        Some(Condition::Down) | None => (FAILED_TO_SCAN, CONDITION_DOWN),
    };
    Advice::of(heading, advice)
}

/// What to do where the scanner has nothing for the person's choices.
#[must_use]
pub fn of_unoffered(unoffered: Unoffered) -> Advice {
    match unoffered {
        Unoffered::Input(Input::Feeder | Input::Platen) => {
            Advice::of(UNABLE_TO_START, UNSUPPORTED_INPUT)
        }
        Unoffered::Settings(_) => Advice::of(UNABLE_TO_START, UNSUPPORTED_SETTINGS),
    }
}

/// What to do with a page the app could not take, scanned at `resolution`
/// dots per inch: a page past one of the decode helper's bounds -- a side
/// too long, too many pixels, a file longer than the helper reads -- is
/// scanned again at a lower resolution, named where the refusal names the
/// page's sides: one at which the page is taken, whatever its colour depth
/// ([`pixels::fitting`]); every other page the helper refused, a page not
/// the format its media type names, and a page on which the helper failed
/// -- a decoder a page took over ends its own process -- is scanned again
/// as damaged.
#[must_use]
pub fn of_page(undecodable: &Undecodable, resolution: u32) -> Advice {
    match undecodable {
        Undecodable::Format { media } => Advice {
            heading: Text::of(FAILED_TO_SCAN),
            advice: Text::with(PAGE_FORMAT, &[media]),
        },
        Undecodable::Refused {
            refusal:
                protocol::Refusal::SideTooLong(sides) | protocol::Refusal::TooManyPixels(Some(sides)),
            ..
        } => Advice {
            heading: Text::of(FAILED_TO_SCAN),
            advice: Text::with(
                PAGE_TOO_LARGE_AT,
                &[&pixels::fitting(*sides, resolution).to_string()],
            ),
        },
        Undecodable::Refused {
            refusal: protocol::Refusal::TooManyPixels(None) | protocol::Refusal::TooLarge,
            ..
        } => Advice::of(FAILED_TO_SCAN, PAGE_TOO_LARGE),
        Undecodable::Refused {
            refusal:
                protocol::Refusal::Unreadable
                | protocol::Refusal::Unsupported
                | protocol::Refusal::Corrupt
                | protocol::Refusal::Colour
                | protocol::Refusal::Memory
                | protocol::Refusal::Region,
            ..
        }
        | Undecodable::Mislabelled { .. }
        | Undecodable::Helper { .. } => Advice::of(FAILED_TO_SCAN, PAGE_CORRUPT),
    }
}

/// What to do after a save failed.
#[must_use]
pub fn of_saving(error: &export::Error) -> Advice {
    match error {
        export::Error::Page {
            source, resolution, ..
        } => of_page(source, *resolution),
        // A page too small or too large for a PDF/A page is one the
        // format cannot encode: PNG holds it.
        export::Error::Encoding { page, .. } | export::Error::Pdf(Unwritten::Size { page }) => {
            Advice {
                heading: Text::with(UNABLE_TO_ENCODE, &[&page.to_string()]),
                advice: Text::of(ENCODE_FAILED),
            }
        }
        export::Error::Pdf(_) | export::Error::Write(_) => Advice::of(FAILED_TO_SAVE, WRITE_FAILED),
        export::Error::Empty => Advice::of(FAILED_TO_SAVE, NOTHING_TO_SAVE),
    }
}
