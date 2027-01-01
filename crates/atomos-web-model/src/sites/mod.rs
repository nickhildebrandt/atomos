// SPDX-License-Identifier: Apache-2.0

//! What a person decided for sites: permissions asked and answered per
//! origin, the sites a page may reach without encryption, the origins
//! whose pop-ups are allowed, the sites the ad blocker is off for, and each
//! host's zoom.
//!
//! **Permissions** are those the browser asks about (browserdesign §4.5):
//! notifications, camera, microphone, location, the screen, reading the
//! clipboard, the local network, storage access, idle detection and MIDI
//! without system-exclusive messages. Those refused without a question --
//! USB, serial, HID, Bluetooth, window management, local fonts, sensors --
//! are not kept here: no answer of a person's changes them. A grant a site
//! has not used for [`UNUSED_DAYS`] days is withdrawn
//! ([`Sites::withdraw_unused`]), as Chrome withdraws unused permissions; a
//! refusal stays, being the person's own word.
//!
//! **HTTPS only** (browserdesign §4.2): every address is tried with
//! encryption first; where a person continues to a host without it, the
//! exception is kept for [`INSECURE_DAYS`] days and lapses then, so that a
//! site that moved to HTTPS is tried again. It is kept per host, as
//! Chrome's HTTPS-only mode keeps it.
//!
//! **Pop-ups** are blocked unless allowed for an origin -- one origin,
//! never its whole site, as Chromium and Firefox keep the exception: the
//! narrower allowance (the coordinator's ruling of 2026-12-28 on webmodel's
//! review, in place of the brief's "per site"); **the ad
//! blocker** runs unless switched off for a site, the registrable domain
//! (browserdesign §3.5), so that one switch mends a broken page on each of
//! the site's hosts. **Zoom** is kept per host, as GNOME Web keeps it, from
//! 30 to 300 per cent.
//!
//! **A private window** is given [`Sites::private`]: the refusals, the
//! sites the ad blocker is off for and the zoom of the kept settings,
//! which only spare the person a question or a broken page, and none of
//! the grants or exceptions; what is decided there is kept in memory alone,
//! since a [`Private`] has no way to be written.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_cbor::Value;

use crate::address::{self, Origin, Site};
use crate::moment::Moment;
use crate::stored::{
    Error, Fields, Format, map, moment_of, moment_value, number, origin_of, origin_value, text,
    text_value,
};

/// The days a grant may go unused before it is withdrawn.
pub const UNUSED_DAYS: u32 = 60;

/// The days an exception to HTTPS only lasts.
pub const INSECURE_DAYS: u32 = 15;

/// The least zoom, in per cent.
pub const LEAST_ZOOM: u16 = 30;

/// The most zoom, in per cent.
pub const MOST_ZOOM: u16 = 300;

/// The format: its name, and at most 256 MiB.
const FORMAT: Format = Format {
    magic: b"atomos-web-sites\n",
    most: 256 * 1024 * 1024,
};

/// A permission a site asks a person for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    /// Showing notifications.
    Notifications,
    /// The camera.
    Camera,
    /// The microphone.
    Microphone,
    /// The location.
    Location,
    /// The screen, shared.
    Screen,
    /// Reading the clipboard.
    ClipboardRead,
    /// Reaching the local network.
    LocalNetwork,
    /// Its storage when embedded in another site.
    StorageAccess,
    /// Telling when the person is idle.
    IdleDetection,
    /// MIDI devices, without system-exclusive messages.
    Midi,
}

impl Permission {
    /// Every permission.
    pub const ALL: [Self; 10] = [
        Self::Notifications,
        Self::Camera,
        Self::Microphone,
        Self::Location,
        Self::Screen,
        Self::ClipboardRead,
        Self::LocalNetwork,
        Self::StorageAccess,
        Self::IdleDetection,
        Self::Midi,
    ];

    /// The word it is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Notifications => "notifications",
            Self::Camera => "camera",
            Self::Microphone => "microphone",
            Self::Location => "location",
            Self::Screen => "screen",
            Self::ClipboardRead => "clipboard-read",
            Self::LocalNetwork => "local-network",
            Self::StorageAccess => "storage-access",
            Self::IdleDetection => "idle-detection",
            Self::Midi => "midi",
        }
    }

    /// The permission written as `word`.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|permission| permission.word() == word)
    }
}

/// A person's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Allowed.
    Allowed,
    /// Refused.
    Refused,
}

/// A permission answered for an origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// The answer.
    pub decision: Decision,
    /// When it was given.
    pub decided: Moment,
    /// When the site last used it, or when it was given where it has not.
    pub used: Moment,
}

/// What a person decided for sites.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sites {
    /// The permissions answered, per origin.
    permissions: BTreeMap<Origin, BTreeMap<Permission, Grant>>,
    /// The hosts reached without encryption, and when that was allowed.
    insecure: BTreeMap<String, Moment>,
    /// The origins whose pop-ups are allowed.
    popups: BTreeSet<Origin>,
    /// The sites the ad blocker is off for.
    unfiltered: BTreeSet<Site>,
    /// Each host's zoom, in per cent.
    zoom: BTreeMap<String, u16>,
}

atomos_error::error! {
    /// Why a host's zoom is not set.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ZoomRefused {
        /// A zoom out of its range.
        #[error("a zoom of {0} % is outside {LEAST_ZOOM} to {MOST_ZOOM} %")]
        OutOfRange(u16),
        /// No host in the engine's canonical form.
        #[error("no host to set a zoom for")]
        Host(#[source] address::Error),
    }
}

impl Sites {
    /// Nothing decided.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The answer for `permission` at `origin`, none where none was given.
    #[must_use]
    pub fn permission(&self, origin: &Origin, permission: Permission) -> Option<Grant> {
        self.permissions.get(origin)?.get(&permission).copied()
    }

    /// Every answer, per origin.
    pub fn permissions(&self) -> impl Iterator<Item = (&Origin, Permission, Grant)> {
        self.permissions.iter().flat_map(|(origin, grants)| {
            grants
                .iter()
                .map(move |(permission, grant)| (origin, *permission, *grant))
        })
    }

    /// The person's `decision` on `permission` for `origin`, at `now`.
    pub fn decide(
        &mut self,
        origin: &Origin,
        permission: Permission,
        decision: Decision,
        now: Moment,
    ) {
        self.permissions.entry(origin.clone()).or_default().insert(
            permission,
            Grant {
                decision,
                decided: now,
                used: now,
            },
        );
    }

    /// `permission` used by `origin` at `now`, where it was allowed.
    pub fn used(&mut self, origin: &Origin, permission: Permission, now: Moment) {
        if let Some(grant) = self
            .permissions
            .get_mut(origin)
            .and_then(|grants| grants.get_mut(&permission))
            .filter(|grant| grant.decision == Decision::Allowed)
        {
            grant.used = grant.used.max(now);
        }
    }

    /// The answer for `permission` at `origin` forgotten, so that it is
    /// asked again.
    pub fn forget(&mut self, origin: &Origin, permission: Permission) {
        if let Some(grants) = self.permissions.get_mut(origin) {
            grants.remove(&permission);
            if grants.is_empty() {
                self.permissions.remove(origin);
            }
        }
    }

    /// Every grant unused for [`UNUSED_DAYS`] days at `now` withdrawn: the
    /// origins and permissions withdrawn, for the surface to tell.
    pub fn withdraw_unused(&mut self, now: Moment) -> Vec<(Origin, Permission)> {
        let limit = now.minus_days(UNUSED_DAYS);
        let mut withdrawn = Vec::new();
        for (origin, grants) in &mut self.permissions {
            grants.retain(|permission, grant| {
                let keep = grant.decision == Decision::Refused || grant.used > limit;
                if !keep {
                    withdrawn.push((origin.clone(), *permission));
                }
                keep
            });
        }
        self.permissions.retain(|_, grants| !grants.is_empty());
        withdrawn
    }

    /// `host` reached without encryption from `now` on, for
    /// [`INSECURE_DAYS`] days.
    ///
    /// # Errors
    ///
    /// Where it is no host in the engine's canonical form.
    pub fn allow_insecure(&mut self, host: &str, now: Moment) -> Result<(), address::Error> {
        address::host_holds(host)?;
        self.insecure.insert(host.to_owned(), now);
        Ok(())
    }

    /// Whether `host` may be reached without encryption at `now`.
    #[must_use]
    pub fn insecure_allowed(&self, host: &str, now: Moment) -> bool {
        self.insecure
            .get(host)
            .is_some_and(|&allowed| now < allowed.plus_days(INSECURE_DAYS))
    }

    /// Every exception to HTTPS only that has lapsed at `now` forgotten.
    pub fn forget_lapsed(&mut self, now: Moment) {
        self.insecure
            .retain(|_, allowed| now < allowed.plus_days(INSECURE_DAYS));
    }

    /// Whether `origin`'s pop-ups are allowed.
    #[must_use]
    pub fn popups_allowed(&self, origin: &Origin) -> bool {
        self.popups.contains(origin)
    }

    /// `origin`'s pop-ups allowed or blocked.
    pub fn allow_popups(&mut self, origin: &Origin, allowed: bool) {
        if allowed {
            self.popups.insert(origin.clone());
        } else {
            self.popups.remove(origin);
        }
    }

    /// Whether the ad blocker runs for `site`.
    #[must_use]
    pub fn filtering(&self, site: &Site) -> bool {
        !self.unfiltered.contains(site)
    }

    /// The ad blocker switched on or off for `site`.
    pub fn set_filtering(&mut self, site: &Site, on: bool) {
        if on {
            self.unfiltered.remove(site);
        } else {
            self.unfiltered.insert(site.clone());
        }
    }

    /// `host`'s zoom, in per cent, none where it has the default.
    #[must_use]
    pub fn zoom(&self, host: &str) -> Option<u16> {
        self.zoom.get(host).copied()
    }

    /// `host`'s zoom set, in per cent, or back to the default.
    ///
    /// # Errors
    ///
    /// Where it lies outside [`LEAST_ZOOM`] to [`MOST_ZOOM`], or `host`
    /// is no host in the engine's canonical form; nothing changes then.
    pub fn set_zoom(&mut self, host: &str, zoom: Option<u16>) -> Result<(), ZoomRefused> {
        match zoom {
            Some(percent) if !(LEAST_ZOOM..=MOST_ZOOM).contains(&percent) => {
                return Err(ZoomRefused::OutOfRange(percent));
            }
            Some(percent) => {
                address::host_holds(host).map_err(ZoomRefused::Host)?;
                self.zoom.insert(host.to_owned(), percent)
            }
            None => self.zoom.remove(host),
        };
        Ok(())
    }

    /// Everything decided for `site` forgotten: what "clear this site's
    /// data" clears of the settings.
    pub fn forget_site(&mut self, site: &Site) {
        self.permissions
            .retain(|origin, _| !site.holds(origin.host()));
        self.insecure.retain(|host, _| !site.holds(host));
        self.popups.retain(|origin| !site.holds(origin.host()));
        self.unfiltered
            .retain(|unfiltered| !site.holds(unfiltered.text()));
        self.zoom.retain(|host, _| !site.holds(host));
    }

    /// The settings a private window starts with: the refusals, the sites
    /// the ad blocker is off for and the zoom; no grant and no exception.
    #[must_use]
    pub fn private(&self) -> Private {
        let mut private = Self::new();
        for (origin, grants) in &self.permissions {
            let refused: BTreeMap<Permission, Grant> = grants
                .iter()
                .filter(|(_, grant)| grant.decision == Decision::Refused)
                .map(|(permission, grant)| (*permission, *grant))
                .collect();
            if !refused.is_empty() {
                private.permissions.insert(origin.clone(), refused);
            }
        }
        private.unfiltered.clone_from(&self.unfiltered);
        private.zoom.clone_from(&self.zoom);
        Private(private)
    }

    /// The settings `bytes` hold.
    ///
    /// # Errors
    ///
    /// Where they are no sites' file.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let value = FORMAT.read(bytes)?;
        let fields = Fields::of(&value, "sites")?;
        let mut sites = Self::new();
        for (index, value) in fields.array("permissions")?.iter().enumerate() {
            let place = format!("sites.permissions[{index}]");
            let grant = Fields::of(value, &place)?;
            let origin = origin_of(grant.get("origin")?, &format!("{place}.origin"))?;
            let permission = Permission::of_word(grant.text("permission")?)
                .ok_or_else(|| Error::malformed(format!("{place}.permission"), "a permission"))?;
            let decision = match grant.text("decision")? {
                "allowed" => Decision::Allowed,
                "refused" => Decision::Refused,
                _ => {
                    return Err(Error::malformed(
                        format!("{place}.decision"),
                        "allowed or refused",
                    ));
                }
            };
            sites.permissions.entry(origin).or_default().insert(
                permission,
                Grant {
                    decision,
                    decided: moment_of(grant.get("decided")?, &format!("{place}.decided"))?,
                    used: moment_of(grant.get("used")?, &format!("{place}.used"))?,
                },
            );
        }
        for (index, value) in fields.array("insecure")?.iter().enumerate() {
            let place = format!("sites.insecure[{index}]");
            let exception = Fields::of(value, &place)?;
            let host = host_of(exception.get("host")?, &format!("{place}.host"))?;
            sites.insecure.insert(
                host,
                moment_of(exception.get("allowed")?, &format!("{place}.allowed"))?,
            );
        }
        for (index, value) in fields.array("popups")?.iter().enumerate() {
            sites
                .popups
                .insert(origin_of(value, &format!("sites.popups[{index}]"))?);
        }
        for (index, value) in fields.array("unfiltered")?.iter().enumerate() {
            let place = format!("sites.unfiltered[{index}]");
            let site = Site::named(text(value, &place)?)
                .map_err(|source| Error::Address { place, source })?;
            sites.unfiltered.insert(site);
        }
        for (index, value) in fields.array("zoom")?.iter().enumerate() {
            let place = format!("sites.zoom[{index}]");
            let zoom = Fields::of(value, &place)?;
            let host = host_of(zoom.get("host")?, &format!("{place}.host"))?;
            let percent: u16 = zoom.integer("percent")?;
            sites.set_zoom(&host, Some(percent)).map_err(|_| {
                Error::malformed(format!("{place}.percent"), "a zoom from 30 to 300 per cent")
            })?;
        }
        Ok(sites)
    }

    /// The bytes of the sites' file.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let permissions = self
            .permissions()
            .map(|(origin, permission, grant)| {
                map([
                    ("decided", moment_value(grant.decided)),
                    (
                        "decision",
                        text_value(match grant.decision {
                            Decision::Allowed => "allowed",
                            Decision::Refused => "refused",
                        }),
                    ),
                    ("origin", origin_value(origin)),
                    ("permission", text_value(permission.word())),
                    ("used", moment_value(grant.used)),
                ])
            })
            .collect();
        FORMAT.written(&map([
            (
                "insecure",
                Value::Array(
                    self.insecure
                        .iter()
                        .map(|(host, allowed)| {
                            map([
                                ("allowed", moment_value(*allowed)),
                                ("host", text_value(host)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("permissions", Value::Array(permissions)),
            (
                "popups",
                Value::Array(self.popups.iter().map(origin_value).collect()),
            ),
            (
                "unfiltered",
                Value::Array(
                    self.unfiltered
                        .iter()
                        .map(|site| text_value(site.text()))
                        .collect(),
                ),
            ),
            (
                "zoom",
                Value::Array(
                    self.zoom
                        .iter()
                        .map(|(host, percent)| {
                            map([("host", text_value(host)), ("percent", number(*percent))])
                        })
                        .collect(),
                ),
            ),
        ]))
    }

    /// The settings the file at `path` holds; none decided where there is
    /// no file.
    ///
    /// # Errors
    ///
    /// Where the file cannot be read, or is no sites' file.
    pub fn open(path: &Path) -> Result<Self, Error> {
        FORMAT
            .contents(path)?
            .map_or_else(|| Ok(Self::new()), |bytes| Self::read(&bytes))
    }

    /// The settings written to the file at `path`, replacing it whole.
    ///
    /// # Errors
    ///
    /// Where they cannot be written, or would be larger than their file
    /// may be ([`Error::TooLarge`]); the file is then as it was.
    pub fn write(&self, path: &Path) -> Result<(), Error> {
        FORMAT.replace(path, &self.written())
    }
}

/// The host at `place`.
fn host_of(value: &Value, place: &str) -> Result<String, Error> {
    let host = text(value, place)?;
    address::host_holds(host).map_err(|source| Error::Address {
        place: place.to_owned(),
        source,
    })?;
    Ok(host.to_owned())
}

/// The settings of a private window: what [`Sites`] answers and changes,
/// and no way to be read from a file or written to one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Private(Sites);

impl Private {
    /// As [`Sites::permission`].
    #[must_use]
    pub fn permission(&self, origin: &Origin, permission: Permission) -> Option<Grant> {
        self.0.permission(origin, permission)
    }

    /// As [`Sites::decide`].
    pub fn decide(
        &mut self,
        origin: &Origin,
        permission: Permission,
        decision: Decision,
        now: Moment,
    ) {
        self.0.decide(origin, permission, decision, now);
    }

    /// As [`Sites::forget`].
    pub fn forget(&mut self, origin: &Origin, permission: Permission) {
        self.0.forget(origin, permission);
    }

    /// As [`Sites::insecure_allowed`].
    #[must_use]
    pub fn insecure_allowed(&self, host: &str, now: Moment) -> bool {
        self.0.insecure_allowed(host, now)
    }

    /// As [`Sites::allow_insecure`].
    ///
    /// # Errors
    ///
    /// As [`Sites::allow_insecure`].
    pub fn allow_insecure(&mut self, host: &str, now: Moment) -> Result<(), address::Error> {
        self.0.allow_insecure(host, now)
    }

    /// As [`Sites::popups_allowed`].
    #[must_use]
    pub fn popups_allowed(&self, origin: &Origin) -> bool {
        self.0.popups_allowed(origin)
    }

    /// As [`Sites::allow_popups`].
    pub fn allow_popups(&mut self, origin: &Origin, allowed: bool) {
        self.0.allow_popups(origin, allowed);
    }

    /// As [`Sites::filtering`].
    #[must_use]
    pub fn filtering(&self, site: &Site) -> bool {
        self.0.filtering(site)
    }

    /// As [`Sites::set_filtering`].
    pub fn set_filtering(&mut self, site: &Site, on: bool) {
        self.0.set_filtering(site, on);
    }

    /// As [`Sites::zoom`].
    #[must_use]
    pub fn zoom(&self, host: &str) -> Option<u16> {
        self.0.zoom(host)
    }

    /// As [`Sites::set_zoom`].
    ///
    /// # Errors
    ///
    /// As [`Sites::set_zoom`].
    pub fn set_zoom(&mut self, host: &str, zoom: Option<u16>) -> Result<(), ZoomRefused> {
        self.0.set_zoom(host, zoom)
    }
}

#[cfg(test)]
mod tests;
