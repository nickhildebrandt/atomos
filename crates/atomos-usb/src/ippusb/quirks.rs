// SPDX-License-Identifier: Apache-2.0
//
// The rows are ipp-usb's (`ipp-usb-quirks/*.conf`, OpenPrinting,
// BSD-2-Clause, its master of 2026-12-23), the devices and what each
// needs as facts; the matching follows its manual page, ipp-usb(8),
// "QUIRKS".

//! The quirks of IPP-over-USB devices, as rows (SC-23): each the devices it
//! names -- by their vendor's and product's ids, or by the names they give
//! themselves -- and what they need.
//!
//! ipp-usb keeps eleven keys; four bear on eSCL as the scan service speaks
//! it, and are rows here:
//!
//! - `blacklist` and `disable-scan`: the device is not served
//!   ([`Quirks::served`]);
//! - `usb-max-interfaces`: no more of its interfaces are used
//!   ([`Quirks::most_interfaces`]);
//! - `http-connection`: the `Connection` header every request carries, or
//!   none -- the default, every device's ([`Quirks::connection`]);
//! - `init-reset`: the device, or each interface, reset before the first
//!   request ([`Quirks::reset`]).
//!
//! The others do not: `buggy-ipp-responses`, `ignore-ipp-status` and
//! `disable-fax` are IPP's and the fax's; `init-delay`, `init-timeout`,
//! `init-retry-partial` and `zlp-recv-hack` bear on ipp-usb's own start,
//! which asks a device's IPP attributes and eSCL capabilities before it
//! publishes it, and which the service does not make -- its first request
//! is an app's; `request-delay`, `usb-send-delay`, `usb-send-delay-threshold`
//! and `zlp-send` are named by no row. One row of a key that bears is left
//! out: the Brother QL-810W's `usb-max-interfaces`, a label printer, with
//! no scanner to serve.
//!
//! A device is named as ipp-usb names it ([`make_and_model`]): the
//! manufacturer's and the product's strings it gives, joined, the
//! manufacturer left out where the product's name begins with it, and
//! `Hewlett-Packard` and `Lexmark International` written `HP` and
//! `Lexmark`, as CUPS writes them -- and the name without that writing too.
//! A row of ids comes before a row of a name, a name before the default.

/// The `Connection` header a request carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    /// None: whatever the client wrote is taken out.
    Removed,
    /// `keep-alive`.
    KeepAlive,
    /// `close`.
    Close,
}

impl Connection {
    /// The header's value; none where it is taken out.
    #[must_use]
    pub const fn value(self) -> Option<&'static str> {
        match self {
            Self::Removed => None,
            Self::KeepAlive => Some("keep-alive"),
            Self::Close => Some("close"),
        }
    }
}

/// How a device is reset before its first request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reset {
    /// It is not.
    None,
    /// Each interface, by the printer class's `SOFT_RESET`.
    Soft,
    /// The device, on its port (`USBDEVFS_RESET`).
    Hard,
}

/// What a device needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quirks {
    /// Whether it is served at all.
    pub served: bool,
    /// The most of its interfaces used; all, where none is said.
    pub most_interfaces: Option<usize>,
    /// The `Connection` header of its requests.
    pub connection: Connection,
    /// How it is reset before its first request.
    pub reset: Reset,
}

/// What every device gets where no row says otherwise: ipp-usb's `[*]`,
/// which takes the `Connection` header out.
pub const DEFAULT: Quirks = Quirks {
    served: true,
    most_interfaces: None,
    connection: Connection::Removed,
    reset: Reset::None,
};

/// One key's value, as a row sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Set {
    Unserved,
    MostInterfaces(usize),
    Connection(Connection),
    Reset(Reset),
}

/// What a row names a device by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    /// Its vendor's and its product's ids.
    Ids(u16, u16),
    /// Its make and model.
    Model(&'static str),
}

/// The rows, as ipp-usb's files give them.
const ROWS: &[(Named, Set)] = &[
    // blacklist.conf
    (Named::Model("HP Inc. HP Laser MFP 135a"), Set::Unserved),
    (Named::Model("HP Inc. HP Laser 107a"), Set::Unserved),
    // HP.conf
    (
        Named::Model("HP LaserJet MFP M28-M31"),
        Set::Connection(Connection::KeepAlive),
    ),
    (
        Named::Model("HP OfficeJet Pro 8730"),
        Set::Connection(Connection::Close),
    ),
    (
        Named::Model("HP ScanJet Pro 4500 fn1"),
        Set::MostInterfaces(1),
    ),
    (
        Named::Model("HP OfficeJet Pro 8710"),
        Set::Reset(Reset::Soft),
    ),
    (Named::Model("HP LaserJet M406"), Set::Unserved),
    // Xerox.conf
    (Named::Ids(0x0924, 0x42e8), Set::Reset(Reset::Hard)),
    (Named::Ids(0x0924, 0x42ea), Set::Reset(Reset::Hard)),
    (Named::Ids(0x0924, 0x42e9), Set::Reset(Reset::Hard)),
];

/// A device's name as CUPS writes its manufacturer: `Hewlett-Packard` as
/// `HP`, `Lexmark International` as `Lexmark`, any case.
fn as_cups_writes(manufacturer: &str) -> &str {
    if manufacturer.eq_ignore_ascii_case("Hewlett-Packard") {
        "HP"
    } else if manufacturer.eq_ignore_ascii_case("Lexmark International") {
        "Lexmark"
    } else {
        manufacturer
    }
}

/// The make and model of a device that names its manufacturer and its
/// product so: the product's name, after the manufacturer's where it does
/// not begin with it; the manufacturer as CUPS writes it where `cups`.
#[must_use]
pub fn make_and_model(manufacturer: &str, product: &str, cups: bool) -> String {
    let manufacturer = if cups {
        as_cups_writes(manufacturer)
    } else {
        manufacturer
    };
    if manufacturer.is_empty() || product.starts_with(manufacturer) {
        product.to_owned()
    } else {
        format!("{manufacturer} {product}")
    }
}

/// The quirks of the device of `vendor` and `product`, which names itself
/// by `manufacturer` and `name`.
#[must_use]
pub fn of(vendor: u16, product: u16, manufacturer: &str, name: &str) -> Quirks {
    let models = [
        make_and_model(manufacturer, name, true),
        make_and_model(manufacturer, name, false),
    ];
    let mut quirks = DEFAULT;
    // Rows of a name first, then of ids, so that the ids' win where both
    // set a key.
    let named = ROWS
        .iter()
        .filter(|(named, _)| matches!(named, Named::Model(model) if models.iter().any(|known| known == model)));
    let ided = ROWS
        .iter()
        .filter(|(named, _)| *named == Named::Ids(vendor, product));
    for (_, set) in named.chain(ided) {
        match *set {
            Set::Unserved => quirks.served = false,
            Set::MostInterfaces(most) => quirks.most_interfaces = Some(most),
            Set::Connection(connection) => quirks.connection = connection,
            Set::Reset(reset) => quirks.reset = reset,
        }
    }
    quirks
}
