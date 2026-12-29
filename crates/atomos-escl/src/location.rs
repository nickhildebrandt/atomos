// SPDX-License-Identifier: Apache-2.0

//! A job's address, from the `Location` a scanner answers a new job with
//! and the base address the job was posted to.
//!
//! Only the `Location`'s path, and its query, are kept, joined to the
//! scheme, host and port of the base: devices name a host the client
//! cannot reach -- `localhost` behind IPP-USB, a wrong address, an IPv6
//! address without its zone (the HP Deskjet 3520, the Xerox B205) -- and
//! the job is on the scanner that was asked, whatever it calls itself. So
//! sane-airscan joins it too. A fragment is dropped, being no part of what
//! a request asks; and so is a trailing slash, since the job's pages are
//! asked for below it.

use atomos_uri::Reference;

use crate::Malformed;

/// The job's address, from `header`, the `Location` the scanner answered
/// with, and `base`, the address the job was posted below: both read by
/// atomos-uri's one reader of URI references, the `Location` resolved
/// against the base (RFC 3986 section 5.2), its dot segments removed, and
/// its path and query joined to the base's scheme and authority.
///
/// # Errors
///
/// [`Malformed::Location`] where `header` is empty, is no URI reference --
/// a space or a control among its bytes -- or is neither an absolute path
/// nor an address with an authority; [`Malformed::Base`] where `base` is
/// no `http` or `https` address with a host.
pub fn read(base: &str, header: &str) -> Result<String, Malformed> {
    let base = Reference::read(base).map_err(|_| Malformed::Base)?;
    let origin = match (base.scheme(), base.authority()) {
        (Some(scheme @ ("http" | "https")), Some(authority)) if authority.host().is_some() => {
            format!("{scheme}://{authority}")
        }
        _ => return Err(Malformed::Base),
    };
    let location =
        Reference::read(header.trim_matches([' ', '\t'])).map_err(|_| Malformed::Location)?;
    if !location.path().starts_with('/')
        || (location.scheme().is_some() && location.authority().is_none())
    {
        return Err(Malformed::Location);
    }
    let target = base.resolve(&location).ok_or(Malformed::Location)?;
    let path = target.path().trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    let query = match target.query() {
        Some(query) if !query.is_empty() => format!("?{query}"),
        _ => String::new(),
    };
    Ok(format!("{origin}{path}{query}"))
}

/// `location` with `step` added to its path, before its query: the address
/// of what is below the job -- its next page.
pub(crate) fn below(location: &str, step: &str) -> String {
    match location.split_once('?') {
        Some((path, query)) => format!("{}/{step}?{query}", path.trim_end_matches('/')),
        None => format!("{}/{step}", location.trim_end_matches('/')),
    }
}

#[cfg(test)]
mod tests {
    use super::below;

    #[test]
    fn what_is_below_a_job_is_added_to_its_path_before_its_query() {
        assert_eq!(
            below("http://h/eSCL/ScanJobs/1", "NextDocument"),
            "http://h/eSCL/ScanJobs/1/NextDocument"
        );
        assert_eq!(
            below("http://h/eSCL/ScanJobs/1/", "NextDocument"),
            "http://h/eSCL/ScanJobs/1/NextDocument"
        );
        assert_eq!(
            below("http://h/eSCL/ScanJobs/1/?id=2", "NextDocument"),
            "http://h/eSCL/ScanJobs/1/NextDocument?id=2"
        );
    }
}
