// SPDX-License-Identifier: Apache-2.0

//! A page a claim asks for, by its URL (Q-186): whether it is asked over
//! TLS, the host the request names, and the port it is asked at -- what the
//! prober connects to and the breaker closes.

/// A page's URL, read for where it is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Page<'a> {
    /// Whether it is `https://`.
    pub(crate) https: bool,
    /// The host the request names: the name the machine is asked for.
    pub(crate) host: &'a str,
    /// The port: the URL's, or its scheme's.
    pub(crate) port: u16,
}

impl<'a> Page<'a> {
    /// The page `url` names, where it names one: `http://` or `https://`,
    /// a host of letters, digits, dots and hyphens, and a port where it is
    /// not the scheme's.
    pub(crate) fn of(url: &'a str) -> Option<Self> {
        let (https, rest) = match url.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (false, url.strip_prefix("http://")?),
        };
        let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port > 0)?),
            None => (authority, if https { 443 } else { 80 }),
        };
        let named = !host.is_empty()
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte));
        named.then_some(Self { https, host, port })
    }
}

#[cfg(test)]
mod tests {
    use super::Page;

    #[test]
    fn a_page_is_asked_at_its_port_or_its_scheme_s() {
        assert_eq!(
            Page::of("https://wiki.example.org/health?full"),
            Some(Page {
                https: true,
                host: "wiki.example.org",
                port: 443
            })
        );
        assert_eq!(
            Page::of("http://web.gateway.example:8080"),
            Some(Page {
                https: false,
                host: "web.gateway.example",
                port: 8080
            })
        );
        for not_one in [
            "ftp://wiki.example.org/",
            "wiki.example.org",
            "http://:8080/",
            "http://wiki.example.org:0/",
            "http://wiki.example.org:http/",
            "http://user@wiki.example.org/",
            "http://wiki example/",
        ] {
            assert_eq!(Page::of(not_one), None, "{not_one}");
        }
    }
}
