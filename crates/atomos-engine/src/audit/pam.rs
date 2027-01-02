// SPDX-License-Identifier: Apache-2.0

//! The rules of PAM's services (roadmap M4.353), each what
//! [`super::fit_to_ship`] asks of a finished image.
//!
//! **PAM's fallback refuses** ([`the_fallback_refuses`]). Linux-PAM reads
//! the stack of the service `other` for every service whose own it does not
//! find (pam.d(5)), and Debian's includes Debian's common stacks, whose
//! `auth` takes the account's password by `pam_unix`, an empty one where the
//! field is empty: every service name a program asked for without a stack
//! of its own would authenticate through them. On every image that carries
//! Linux-PAM, `/etc/pam.d/other` is atomos's, byte for byte as the memory
//! module lays it: each facility said to the journal, then refused
//! ([`atomos_config::expectations::PAM_FALLBACK_STACK`]; the coordinator's
//! rulings of 2026-12-25 and 2027-01-01). A package, a step after the
//! memory module's or a copy of the configuration's `files` that replaced
//! it is refused here, whoever wrote it.
//!
//! **Every session's service has its stack**
//! ([`every_session_s_service_has_its_stack`]). A unit with `PAMName=`
//! opens its session through that service, asking PAM the account and the
//! session before its program runs (systemd.exec(5)); a service with no
//! stack of its own falls to the fallback, which refuses, and the unit
//! fails to start on every machine. So every such unit, of either manager,
//! any writer's, with every drop-in over it, names one PAM reads as it is
//! written, and its stack is in the image: a file, or a link that reaches
//! one.

use atomos_config::expectations::{PAM_FALLBACK, PAM_FALLBACK_BECAUSE, PAM_FALLBACK_STACK};
use atomos_modulekit::rootfs::{Content, Rootfs};

use super::{Carries, Reached, reached};
use crate::registries::pam_directories;
use crate::units::{Manager, services_of};

/// Linux-PAM's library, by the name every program that links it asks the
/// loader for: an image that has it anywhere under `/usr/lib` carries PAM.
const LIBPAM: &str = "libpam.so.0";

atomos_error::error! {
    /// A PAM service of the image read otherwise than atomos lays it.
    #[derive(Debug)]
    pub enum PamStack {
        /// PAM's fallback service is not the stack that refuses.
        #[error(
            "{path} in the finished image is {found}, not atomos's stack, which refuses every PAM \
         service without a stack of its own and says so to the journal (roadmap M4.353): PAM \
         reads it for each such service, and Debian's takes the account's password by pam_unix. \
         The memory module lays it; a package, a later step or a copy of `files` that replaced \
         it is to be taken out"
        )]
        FallbackOtherwise {
            /// The file, absolute.
            path: &'static str,
            /// What is there instead.
            found: String,
        },

        /// A unit that opens its session through a service with no stack.
        #[error(
            "{unit:?} in the finished image opens its session through the PAM service {service:?}, \
         and neither /etc/pam.d nor /usr/lib/pam.d holds its stack: PAM would read the \
         fallback's, which refuses, and the unit would fail on every machine. The module that \
         writes the unit lays its service's stack"
        )]
        Unstacked {
            /// The unit, as the image keys its file.
            unit: String,
            /// The service it names.
            service: String,
        },

        /// A unit that names its service otherwise than PAM reads it.
        #[error(
            "{unit:?} in the finished image names its PAM service {service:?}, which is read \
         otherwise than it is written -- a name of more than one part, one PAM folds to small \
         letters, or one with a specifier systemd expands -- so no stack can be held to it. Name \
         it as its stack is named: small letters, digits, '-', '_' and '.'"
        )]
        Unreadable {
            /// The unit, as the image keys its file.
            unit: String,
            /// The service as it names it.
            service: String,
        },
    }
}

/// The rule of PAM's fallback, alone: on an image that carries Linux-PAM
/// (`libpam.so.0`), [`PAM_FALLBACK`] is a file that holds exactly what
/// the memory module lays -- the header that says why, then
/// [`PAM_FALLBACK_STACK`]. An image without PAM is asked nothing.
///
/// # Errors
///
/// [`PamStack::FallbackOtherwise`], saying what is there instead.
pub fn the_fallback_refuses(image: &Rootfs) -> Result<(), Carries> {
    let carries_pam = image
        .entries()
        .keys()
        .any(|path| path.starts_with("usr/lib/") && path.rsplit('/').next() == Some(LIBPAM));
    if !carries_pam {
        return Ok(());
    }
    let wanted = format!(
        "{}{PAM_FALLBACK_STACK}",
        atomos_composition::header(PAM_FALLBACK_BECAUSE)
    );
    let found = match image
        .entries()
        .get(PAM_FALLBACK.trim_start_matches('/'))
        .map(|entry| &entry.content)
    {
        Some(Content::File(contents)) if *contents == wanted.as_bytes() => return Ok(()),
        Some(Content::File(_)) => "a stack of another text".to_owned(),
        Some(Content::Symlink(target)) => format!("a link to {target}"),
        // A directory, or another name of a file: nothing the memory
        // module writes.
        Some(_) => "no file of its own".to_owned(),
        None => "not there".to_owned(),
    };
    Err(PamStack::FallbackOtherwise {
        path: PAM_FALLBACK,
        found,
    }
    .into())
}

/// The rule of a session's service, alone: every service unit of either
/// manager (the image's whole set, as systemd loads them, each with every
/// drop-in over it) that says `PAMName=` names a service PAM reads as it is
/// written (`read_as_written`) whose stack is a file one of the
/// directories Debian's libpam reads reaches
/// (`registries::pam_directories`, the registries' reader's too),
/// every link on the way followed as PAM opens it. A stack in a vendor's
/// directory alone is one Debian's does not read, and is refused.
///
/// # Errors
///
/// [`PamStack::Unreadable`] or [`PamStack::Unstacked`], naming the first
/// such unit in the order of their names, the system manager's first.
pub fn every_session_s_service_has_its_stack(image: &Rootfs) -> Result<(), Carries> {
    for unit in Manager::BOTH
        .into_iter()
        .flat_map(|manager| services_of(image, manager))
    {
        let Some(service) = unit
            .service
            .last("PAMName")
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        if !read_as_written(service) {
            return Err(PamStack::Unreadable {
                unit: unit.path.clone(),
                service: service.to_owned(),
            }
            .into());
        }
        let stacked = pam_directories().iter().any(|directory| {
            matches!(
                reached(image, &format!("/{directory}/{service}")),
                Some(Reached::File(..))
            )
        });
        if !stacked {
            return Err(PamStack::Unstacked {
                unit: unit.path.clone(),
                service: service.to_owned(),
            }
            .into());
        }
    }
    Ok(())
}

/// Whether PAM reads `service` as it is written, the one file of its name
/// in a stack's directory: one part, not `.` or `..`, of small letters,
/// digits, `-`, `_` and `.` -- none PAM folds to small letters
/// (`pam_start`), and no `%`, which systemd expands as a specifier before
/// PAM is asked (systemd.exec(5)).
fn read_as_written(service: &str) -> bool {
    !matches!(service, "." | "..")
        && service.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
}
