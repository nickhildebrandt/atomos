// SPDX-License-Identifier: Apache-2.0

//! What a web server is told about the site, from one table of headers
//! (CONTRIBUTING §8b): the Content Security Policy of the site's pages and
//! of the manual's, transport security, what a browser may do, and how long
//! it keeps each file -- an asset, named by its digest, for a year, and
//! everything else asked for again each time, so that a page kept past a
//! new upload never names an asset the upload took away.
//!
//! The table is written in the three forms the common servers read -- an
//! `.htaccess` for Apache, `_headers` for Netlify and Cloudflare Pages, an
//! include for nginx -- with each server's own way to send a file's Brotli
//! or gzip copy beside it, and `README-DEPLOY.txt` saying which form belongs to
//! which server and what to upload.

use std::fmt::Write as _;

/// The headers every response of the site is sent with.
const EVERY: [(&str, &str); 6] = [
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    (
        "Permissions-Policy",
        "accelerometer=(), browsing-topics=(), camera=(), geolocation=(), gyroscope=(), \
         magnetometer=(), microphone=(), payment=(), usb=()",
    ),
    // Two years, the subdomains with it: what HSTS's preload list asks.
    (
        "Strict-Transport-Security",
        "max-age=63072000; includeSubDomains",
    ),
];

/// How long a browser keeps an asset, which is named by its digest and so
/// never changes under its name.
const KEPT: &str = "public, max-age=31536000, immutable";

/// How long a browser keeps anything else: it asks again every time, and
/// the server answers that nothing changed where nothing did.
const ASKED: &str = "no-cache";

/// The text files the build writes a gzip and a Brotli copy of, by
/// extension, and the media type each is sent as.
pub(super) const COMPRESSED: [(&str, &str); 7] = [
    ("html", "text/html; charset=utf-8"),
    ("css", "text/css; charset=utf-8"),
    ("js", "text/javascript; charset=utf-8"),
    ("svg", "image/svg+xml"),
    ("xml", "application/xml"),
    ("txt", "text/plain; charset=utf-8"),
    ("webmanifest", "application/manifest+json"),
];

/// What the server files of the site are written from.
pub(super) struct Served<'a> {
    /// Where the site is published, with its final `/`.
    pub(super) url: &'a str,
    /// The path the site is served at on its host: `/`, or `/atomos/`.
    pub(super) path: &'a str,
    /// The policy of the site's own pages.
    pub(super) policy: &'a str,
    /// The policy of the manual's pages.
    pub(super) manual: &'a str,
    /// The site's pages, each its address beneath the site: empty for the
    /// start page, `download/`, `404.html`.
    pub(super) pages: Vec<&'a str>,
    /// The page of an address that has none, beneath the site.
    pub(super) missing: &'a str,
}

impl Served<'_> {
    /// The host the site is published on, with its port where it names
    /// one, as the site's address reads (`site::address`): empty for no
    /// site's address.
    fn host(&self) -> String {
        super::address(self.url)
            .and_then(|address| {
                address
                    .authority()
                    .map(|authority| authority.without_userinfo().to_string())
            })
            .unwrap_or_default()
    }

    /// Where `public/`'s files go beneath the directory it is copied into,
    /// said after that directory: nothing for a site at the host's root.
    fn beneath(&self) -> String {
        if self.path == "/" {
            String::new()
        } else {
            format!(", as {} beneath it", self.path)
        }
    }

    /// A policy as a header says it: as the page's own, and refusing to be
    /// framed but by the site where the policy allows it.
    fn header_policy(policy: &str) -> String {
        if policy.contains("frame-ancestors") {
            policy.to_owned()
        } else {
            format!("{policy}; frame-ancestors 'none'")
        }
    }
}

/// The `.htaccess` of the site's root, for Apache with `mod_rewrite` and
/// `mod_headers`: HTTPS alone, the page of an address that has none, the
/// media types an older server lacks, a file's Brotli copy where the
/// browser takes one and its gzip copy where it takes that, the headers,
/// and how long each file is kept.
pub(super) fn htaccess(served: &Served<'_>) -> String {
    let path = served.path;
    let mut text = format!(
        "# Written by `cargo xtask build site` (CONTRIBUTING §8b), for Apache 2.4 with\n\
         # mod_rewrite and mod_headers: every response's headers, the page of an\n\
         # address that has none, the Brotli or gzip copy the build wrote beside each\n\
         # text file, and how long each file is kept. Regenerated with the site.\n\
         \n\
         ErrorDocument 404 {path}{}\n\
         Options -Indexes\n\
         AddDefaultCharset utf-8\n\
         AddType application/manifest+json .webmanifest\n\
         AddType font/woff2 .woff2\n\
         AddType image/webp .webp\n\
         # Debian's mime.conf names .br the Breton language: a Brotli copy is no page\n\
         # in Breton.\n\
         <IfModule mod_mime.c>\n\
         \x20 RemoveLanguage .br\n\
         </IfModule>\n\
         \n\
         <FilesMatch \"^(\\.ht|_headers$)\">\n\
         \x20 Require all denied\n\
         </FilesMatch>\n\
         \n\
         <IfModule mod_rewrite.c>\n\
         \x20 RewriteEngine On\n\
         \x20 RewriteCond %{{HTTPS}} !=on\n\
         \x20 RewriteRule ^ https://%{{HTTP_HOST}}%{{REQUEST_URI}} [R=301,L]\n\
         \x20 RewriteCond %{{HTTP:Accept-Encoding}} br\n\
         \x20 RewriteCond %{{REQUEST_FILENAME}}.br -s\n\
         \x20 RewriteRule ^(.+)$ $1.br [L]\n\
         \x20 RewriteCond %{{HTTP:Accept-Encoding}} gzip\n\
         \x20 RewriteCond %{{REQUEST_FILENAME}}.gz -s\n\
         \x20 RewriteRule ^(.+)$ $1.gz [L]\n",
        served.missing
    );
    for (extension, kind) in COMPRESSED {
        for copy in ["br", "gz"] {
            let _ = writeln!(
                text,
                "  RewriteRule \\.{extension}\\.{copy}$ - [T={},E=no-brotli:1,E=no-gzip:1]",
                kind.split(';').next().unwrap_or(kind)
            );
        }
    }
    text.push_str(
        "</IfModule>\n\
         \n\
         <IfModule mod_headers.c>\n\
         \x20 <FilesMatch \"\\.br$\">\n\
         \x20   Header set Content-Encoding br\n\
         \x20   Header append Vary Accept-Encoding\n\
         \x20 </FilesMatch>\n\
         \x20 <FilesMatch \"\\.gz$\">\n\
         \x20   Header set Content-Encoding gzip\n\
         \x20   Header append Vary Accept-Encoding\n\
         \x20 </FilesMatch>\n",
    );
    for (name, value) in EVERY {
        let _ = writeln!(text, "  Header always set {name} \"{value}\"");
    }
    let _ = write!(
        text,
        "  Header always set Content-Security-Policy \"{}\"\n\
         \x20 Header set Cache-Control \"{ASKED}\"\n\
         \x20 <If \"%{{REQUEST_URI}} =~ m#^{path}assets/#\">\n\
         \x20   Header set Cache-Control \"{KEPT}\"\n\
         \x20 </If>\n\
         </IfModule>\n",
        Served::header_policy(served.policy)
    );
    text
}

/// The `.htaccess` of the manual's directory: its own policy, over the
/// root's headers, which Apache applies first.
pub(super) fn manual_htaccess(served: &Served<'_>) -> String {
    format!(
        "# Written by `cargo xtask build site` (CONTRIBUTING §8b): the manual's pages\n\
         # run mdBook's inline scripts, each allowed by its SHA-256 alone.\n\
         \n\
         <IfModule mod_headers.c>\n\
         \x20 Header always set Content-Security-Policy \"{}\"\n\
         </IfModule>\n",
        Served::header_policy(served.manual)
    )
}

/// `_headers`, for Netlify and Cloudflare Pages, which join the values of
/// every rule a path matches: each header is therefore said by the rules of
/// one kind of path alone -- the site's pages, the manual's, the assets --
/// and the host's own Brotli and gzip take the place of the copies.
pub(super) fn headers_file(served: &Served<'_>) -> String {
    let path = served.path;
    let mut text = format!(
        "# Written by `cargo xtask build site` (CONTRIBUTING §8b), for Netlify and\n\
         # Cloudflare Pages: a path's headers are those of every rule it matches.\n\
         {path}*\n"
    );
    for (name, value) in EVERY {
        let _ = writeln!(text, "  {name}: {value}");
    }
    let _ = write!(text, "{path}assets/*\n  Cache-Control: {KEPT}\n");
    let _ = write!(
        text,
        "{path}manual/*\n  Content-Security-Policy: {}\n  Cache-Control: {ASKED}\n",
        Served::header_policy(served.manual)
    );
    let policy = Served::header_policy(served.policy);
    for page in &served.pages {
        let mut paths = vec![format!("{path}{page}")];
        if page.is_empty() || page.ends_with('/') {
            paths.push(format!("{path}{page}index.html"));
        }
        for at in paths {
            let _ = write!(
                text,
                "{at}\n  Content-Security-Policy: {policy}\n  Cache-Control: {ASKED}\n"
            );
        }
    }
    text
}

/// nginx's headers of a location: every one, as `add_header` hands on only
/// where a location sets none of its own.
fn nginx_headers(policy: &str, cache: &str) -> String {
    let mut text = String::new();
    for (name, value) in EVERY {
        let _ = writeln!(text, "    add_header {name} \"{value}\" always;");
    }
    let _ = write!(
        text,
        "    add_header Content-Security-Policy \"{}\" always;\n\
         \x20   add_header Cache-Control \"{cache}\" always;\n",
        Served::header_policy(policy)
    );
    text
}

/// An include for nginx's `server` block that answers the site over TLS,
/// its `root` the directory `public/` is copied into: the index, the page
/// of an address that has none, the Brotli and gzip copies -- the former
/// through the `brotli_static` of `ngx_brotli`, Debian's
/// `libnginx-mod-http-brotli-static` -- and each kind of path's headers.
pub(super) fn nginx(served: &Served<'_>) -> String {
    let path = served.path;
    format!(
        "# Written by `cargo xtask build site` (CONTRIBUTING §8b), for nginx: include it\n\
         # in the `server` block that answers https://{host}{path} over TLS, whose\n\
         # `root` is the directory `public/` is copied into{beneath}.\n\
         # nginx hands a location's `add_header` on only where the location sets none of\n\
         # its own, so each location says every header again.\n\
         \n\
         index index.html;\n\
         error_page 404 {path}{missing};\n\
         brotli_static on;\n\
         gzip_static on;\n\
         gzip_vary on;\n\
         charset utf-8;\n\
         charset_types text/plain text/css text/javascript application/javascript application/xml \
         image/svg+xml application/manifest+json;\n\
         \n\
         location = {path}_headers {{ return 404; }}\n\
         location = {path}.htaccess {{ return 404; }}\n\
         location = {path}manual/.htaccess {{ return 404; }}\n\
         \n\
         location = {path}manifest.webmanifest {{\n\
         \x20   types {{ }}\n\
         \x20   default_type application/manifest+json;\n\
         {pages_asked}}}\n\
         \n\
         location ^~ {path}assets/ {{\n\
         {kept}}}\n\
         \n\
         location ^~ {path}manual/ {{\n\
         {manual}}}\n\
         \n\
         location {path} {{\n\
         {pages_asked}\
         \x20   try_files $uri $uri/ =404;\n\
         }}\n",
        host = served.host(),
        beneath = served.beneath(),
        missing = served.missing,
        pages_asked = nginx_headers(served.policy, ASKED),
        kept = nginx_headers(served.policy, KEPT),
        manual = nginx_headers(served.manual, ASKED),
    )
}

/// What a build is, for `README-DEPLOY.txt`.
pub(super) struct Built<'a> {
    /// Where the site is published, and whether that is the placeholder a
    /// build is made with when none is given.
    pub(super) url: (&'a str, bool),
    /// The day the build is dated by, where it is.
    pub(super) date: Option<&'a str>,
    /// The release it offers, where one is given.
    pub(super) release: Option<&'a str>,
    /// Whether an Impressum was given.
    pub(super) impressum: bool,
    /// The figures and pictures it shows as gaps, each its kind and name
    /// -- `figure desktop_image` -- with who makes it.
    pub(super) pending: Vec<(&'a str, &'a str)>,
}

/// `README-DEPLOY.txt`, beside `public/`: what the build is, what to
/// upload, which file of the headers belongs to which server, which hosts
/// fit, and what is still to be done before the site is published.
pub(super) fn readme(served: &Served<'_>, built: &Built<'_>) -> String {
    format!(
        "atomos website -- how to deploy this build\n\
         ==========================================\n\
         \n\
         Written by `cargo xtask build site` (CONTRIBUTING §8b). Publishing it is the\n\
         owner's decision and act alone.\n\
         \n\
         This build\n\
         ----------\n\
         Address:  {url}\n\
         Dated:    {date}\n\
         Release:  {release}\n\
         \n\
         Before it is published\n\
         ----------------------\n\
         {gaps}\
         \n\
         What to upload\n\
         --------------\n\
         The contents of public/, whole, into the web server's root{beneath}. Every\n\
         link is relative to the page it is on, so the site works at the address it\n\
         was built for, at a host's root or in a directory of it. An upload replaces\n\
         the last one: assets are named by their digests, and a browser asks for a\n\
         page again at every visit, so no page it shows names an asset the upload\n\
         took away. Next to a text file are its Brotli copy (.br) and its gzip copy\n\
         (.gz), each where it is the smaller, which a server sends to a browser that\n\
         takes them, Brotli first.\n\
         \n\
         {given}",
        url = built.url.0,
        date = built.date.unwrap_or("not dated"),
        release = built
            .release
            .unwrap_or("none: the download page says none is published yet, and offers the key"),
        gaps = gaps(built),
        beneath = served.beneath(),
        given = GIVEN,
    )
}

/// What is still to be done before `built` is published, each a line of
/// its own, or that nothing is.
fn gaps(built: &Built<'_>) -> String {
    let mut gaps = Vec::new();
    if built.url.1 {
        gaps.push(format!(
            "The site is built for the placeholder address {}: build it again with\n\
             \x20 --url and the address it is published at.",
            built.url.0
        ));
    }
    if !built.impressum {
        gaps.push(
            "There is no Impressum, which section 5 of the German Digitale-Dienste-Gesetz\n\
             \x20 asks of a site published from Germany: the page impressum/ says so. Build\n\
             \x20 again with --impressum and a text file of the publisher's details, kept\n\
             \x20 outside the repository; the release build refuses to go without one."
                .to_owned(),
        );
    }
    if built.date.is_none() {
        gaps.push(
            "The build is dated by no day, so it holds no .well-known/security.txt: build\n\
             \x20 it with --date, as ci/site.sh does."
                .to_owned(),
        );
    }
    for (what, by) in &built.pending {
        gaps.push(format!("The {what} is a gap, still to come: {by}."));
    }
    if gaps.is_empty() {
        "None: the build is complete.\n".to_owned()
    } else {
        gaps.iter().fold(String::new(), |mut text, gap| {
            let _ = writeln!(text, "- {gap}");
            text
        })
    }
}

/// The part of `README-DEPLOY.txt` every build says alike: what a build is
/// given, the headers each server is handed, and the hosts that fit.
const GIVEN: &str = "What a build is given\n\
         ---------------------\n\
         ci/site.sh builds the manual's diagrams, the manual and the site in one\n\
         command, and hands every argument to `cargo xtask build site`:\n\
         \n\
         - --url <address>: where the site is published, https:// and ending in /;\n\
         \x20 the canonical addresses, the sitemap, the preview card and security.txt\n\
         \x20 name it. Without it the build is for https://atomos.invalid/.\n\
         - --impressum <file>: the Impressum, section 5 of the German\n\
         \x20 Digitale-Dienste-Gesetz -- the publisher's name, postal address and a way\n\
         \x20 to reach them quickly. A text file kept outside the repository, written by\n\
         \x20 the publisher: each line a line of the page impressum/, a blank line\n\
         \x20 between paragraphs, nothing else read from it. Without it the page says it\n\
         \x20 is not filled in, and --release refuses to build.\n\
         - --release <directory>: the release the download page offers, as the release\n\
         \x20 step leaves it signed (docs/releases.md): SHA256SUMS, its two signatures,\n\
         \x20 and the five files it lists, of one version. Each file is held to its sum\n\
         \x20 and copied beneath releases/<version>/; the page names the package, every\n\
         \x20 file's size and sum, and the install steps by the release's own names --\n\
         \x20 nothing on the page is edited by hand. Without it the page says that no\n\
         \x20 release is published yet and offers the release key alone.\n\
         - --draft: a figure or picture still to come shown as its gap, to look at;\n\
         \x20 never to publish.\n\
         \n\
         The release step is to publish a release by building the site with it and\n\
         uploading public/ as above:\n\
         \n\
         \x20 ci/site.sh --url <address> --impressum <file> --release <directory>\n\
         \n\
         Headers, by server\n\
         ------------------\n\
         All three are written from one table and say the same: the Content Security\n\
         Policy (the manual's its own), HSTS, Referrer-Policy, Permissions-Policy,\n\
         nosniff, the cross-origin policies, and Cache-Control -- a year and\n\
         immutable for assets/, asked again each time for everything else.\n\
         \n\
         - Apache 2.4: public/.htaccess and public/manual/.htaccess, already in place;\n\
         \x20 the server needs mod_rewrite and mod_headers, and AllowOverride All.\n\
         - Netlify, Cloudflare Pages: public/_headers, already in place; they\n\
         \x20 compress on their own and ignore the .br and .gz copies.\n\
         - nginx: nginx.conf, included in the server block that answers the site\n\
         \x20 over TLS, its root the directory public/ is copied into. Its\n\
         \x20 brotli_static needs ngx_brotli's module, Debian's\n\
         \x20 libnginx-mod-http-brotli-static; without it, nginx refuses the line.\n\
         \n\
         Hosts that fit are those that send headers of the site's choosing: a\n\
         server of the project's own with nginx, Apache web space, Netlify\n\
         and Cloudflare Pages. GitHub Pages does not: it sends no header but its own,\n\
         so the policy would be the pages' <meta> alone and frames would not be\n\
         refused.\n";

#[cfg(test)]
mod tests {
    use super::{Built, Served, headers_file, htaccess, manual_htaccess, nginx, readme};

    /// A site served at `path` of example.org.
    fn served(path: &str) -> Served<'_> {
        Served {
            url: if path == "/" {
                "https://example.org/"
            } else {
                "https://example.org/atomos/"
            },
            path,
            policy: "default-src 'none'",
            manual: "default-src 'self'; frame-ancestors 'self'",
            pages: vec!["", "download/", "404.html"],
            missing: "404.html",
        }
    }

    /// Verifies: C-SITE-1.
    #[test]
    fn every_server_is_told_the_same_headers_in_its_own_form() {
        let served = served("/atomos/");
        let apache = htaccess(&served);
        assert!(apache.contains("ErrorDocument 404 /atomos/404.html\n"));
        assert!(apache.contains("RewriteCond %{HTTPS} !=on"));
        // The Brotli copy first, where the browser takes it, then gzip's;
        // each sent as its file's type, and never compressed again.
        let brotli = apache
            .find("RewriteCond %{HTTP:Accept-Encoding} br\n")
            .expect("br");
        let gzip = apache
            .find("RewriteCond %{HTTP:Accept-Encoding} gzip\n")
            .expect("gzip");
        assert!(brotli < gzip, "{apache}");
        for copy in ["br", "gz"] {
            assert!(apache.contains(&format!(
                "  RewriteRule \\.css\\.{copy}$ - [T=text/css,E=no-brotli:1,E=no-gzip:1]\n"
            )));
        }
        assert!(apache.contains("    Header set Content-Encoding br\n"));
        // And no language of its own: Debian's mime.conf reads `.br` as
        // Breton's.
        assert!(apache.contains("<IfModule mod_mime.c>\n  RemoveLanguage .br\n</IfModule>\n"));
        assert!(apache.contains("    Header set Content-Encoding gzip\n"));
        assert!(apache.contains(
            "  Header always set Content-Security-Policy \"default-src 'none'; \
             frame-ancestors 'none'\"\n"
        ));
        assert!(apache.contains("<If \"%{REQUEST_URI} =~ m#^/atomos/assets/#\">"));
        assert!(apache.contains("Header always set X-Content-Type-Options \"nosniff\""));
        assert!(
            manual_htaccess(&served)
                .contains("Content-Security-Policy \"default-src 'self'; frame-ancestors 'self'\"")
        );
        let hosted = headers_file(&served);
        for rule in [
            "/atomos/*\n  X-Content-Type-Options: nosniff\n",
            "/atomos/assets/*\n  Cache-Control: public, max-age=31536000, immutable\n",
            "/atomos/manual/*\n  Content-Security-Policy: default-src 'self'; frame-ancestors \
             'self'\n  Cache-Control: no-cache\n",
            "/atomos/\n  Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\n",
            "/atomos/index.html\n",
            "/atomos/download/index.html\n",
            "/atomos/404.html\n",
        ] {
            assert!(hosted.contains(rule), "{rule}: {hosted}");
        }
        assert!(!hosted.contains("/atomos/404.htmlindex.html"));
        let nginx = nginx(&served);
        assert!(nginx.contains("https://example.org/atomos/ over TLS"));
        assert!(nginx.contains("error_page 404 /atomos/404.html;\n"));
        // Either copy is sent with `Vary: Accept-Encoding`, so that a cache
        // between keeps them apart.
        assert!(nginx.contains("brotli_static on;\ngzip_static on;\ngzip_vary on;\n"));
        assert!(nginx.contains("location ^~ /atomos/assets/ {\n"));
        assert!(nginx.contains("location = /atomos/manual/.htaccess { return 404; }"));
        assert_eq!(
            nginx
                .matches("add_header Strict-Transport-Security")
                .count(),
            4
        );
        assert!(nginx.contains(
            "    add_header Cache-Control \"public, max-age=31536000, immutable\" always;\n}"
        ));
    }

    #[test]
    fn the_readme_says_what_a_build_still_lacks_before_it_is_published() {
        let lacking = readme(
            &served("/atomos/"),
            &Built {
                url: ("https://atomos.invalid/", true),
                date: None,
                release: None,
                impressum: false,
                pending: vec![("figure desktop_image", "a lane")],
            },
        );
        for said in [
            "Address:  https://atomos.invalid/\n",
            "Dated:    not dated\n",
            "- The site is built for the placeholder address https://atomos.invalid/",
            "- There is no Impressum",
            "- The build is dated by no day",
            "- The figure desktop_image is a gap, still to come: a lane.\n",
            "into the web server's root, as /atomos/ beneath it. Every",
        ] {
            assert!(lacking.contains(said), "{said}: {lacking}");
        }
        let complete = readme(
            &served("/"),
            &Built {
                url: ("https://example.org/", false),
                date: Some("2026-12-21"),
                release: Some("0.1.0"),
                impressum: true,
                pending: Vec::new(),
            },
        );
        assert!(complete.contains("None: the build is complete.\n"));
        assert!(complete.contains("Release:  0.1.0\n"));
        assert!(complete.contains("into the web server's root. Every"));
        // Every build says what it is given, the Impressum and a release's
        // drop-in among it, whatever it was given this time.
        for readme in [&lacking, &complete] {
            for said in [
                "- --impressum <file>: the Impressum, section 5 of the German\n",
                "  ci/site.sh --url <address> --impressum <file> --release <directory>\n",
                "Release:  ",
            ] {
                assert!(readme.contains(said), "{said}: {readme}");
            }
        }
        assert!(lacking.contains("Release:  none: the download page says none is published yet"));
    }

    #[test]
    fn the_host_is_read_from_the_address() {
        let mut bare = served("/");
        assert_eq!(bare.host(), "example.org");
        bare.url = "https://user@[2001:DB8::1]:8443/";
        assert_eq!(bare.host(), "[2001:db8::1]:8443");
        bare.url = "example.org";
        assert_eq!(bare.host(), "");
    }
}
