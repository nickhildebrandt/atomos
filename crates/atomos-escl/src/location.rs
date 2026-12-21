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

use crate::Malformed;

/// The job's address, from `header`, the `Location` the scanner answered
/// with, and `base`, the address the job was posted below.
///
/// # Errors
///
/// [`Malformed::Location`] where `header` is empty, holds a byte outside
/// printable ASCII -- a space or a control among them -- or has no path
/// beginning with '/'; [`Malformed::Base`] where `base` is no `http` or
/// `https` address.
pub fn read(base: &str, header: &str) -> Result<String, Malformed> {
    let origin = origin(base).ok_or(Malformed::Base)?;
    let header = header.trim_matches([' ', '\t']);
    if header.is_empty() || !header.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(Malformed::Location);
    }
    let header = header.split_once('#').map_or(header, |(kept, _)| kept);
    let path = match header.split_once("//") {
        // An absolute address, or one relative to the scheme: its
        // authority dropped, up to its path.
        Some((scheme, rest)) if scheme.is_empty() || is_scheme(scheme) => {
            rest.find('/').map(|path| &rest[path..])
        }
        _ => header.starts_with('/').then_some(header),
    }
    .ok_or(Malformed::Location)?;
    let (path, query) = path
        .split_once('?')
        .map_or((path, ""), |(path, query)| (path, query));
    let path = path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    Ok(format!("{origin}{path}{query}"))
}

/// The scheme, host and port of `base`, an `http` or `https` address.
fn origin(base: &str) -> Option<&str> {
    let rest = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("https://"))?;
    let authority = rest.find('/').unwrap_or(rest.len());
    (authority > 0).then(|| &base[..base.len() - rest.len() + authority])
}

/// Whether `text`, before an address's `//`, is a scheme and its colon.
fn is_scheme(text: &str) -> bool {
    text.strip_suffix(':').is_some_and(|scheme| {
        scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
    })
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
