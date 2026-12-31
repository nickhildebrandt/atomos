// SPDX-License-Identifier: Apache-2.0

//! What atomos itself fetches, and from whom, where the server agrees
//! nothing at the strict level yet: approved by atomos, and no exception
//! (the owner's answer of 2026-12-29 02:41 and 02:45 to he-1, amending
//! D-20261227-2253-12). No project declares one of these, no machine is
//! warned of one, and no person is asked about one or could take it out:
//! each is a constant of the product, beside its reason, asked where the
//! connection that needs it is made -- a build's fetches ([`Need::Build`]),
//! the threat feeds' ([`Need::Feeds`]), the certificates of the public's
//! trust ([`Need::Certificates`]) -- and the documentation's table of them
//! is made from this module (`docs/downloads.md`).
//!
//! Two kinds:
//!
//! - **A server** atomos fetches what it ships from, by its host name
//!   ([`APPROVED`]): asked as its entry allows, and as no less where a
//!   declared exception of the machine's allows less still. What is fetched
//!   there is held as its entry says -- by a digest or a signature atomos
//!   pins, which no older key exchange changes, but for a feed's list its
//!   publisher does not sign and the certificates an ACME account's key
//!   asks for -- and a classical exchange
//!   costs the connection's confidentiality alone, once a quantum computer
//!   breaks the curve. A check of the CI's asks each again
//!   (`crates/atomos-cryptography/tests/approved_servers.rs`), and fails
//!   the day one agrees a post-quantum exchange: then its approval goes.
//! - **A category** of servers whose recommended ones agree nothing at the
//!   strict level yet ([`PUBLIC_TIME`], the time servers): every server
//!   its client asks asked with the category's own minimum, set here with its reason, the
//!   measurement and its date -- the post-quantum groups first still, so
//!   that a server that has one agrees it. A check of the CI's asks the
//!   recommended servers again (`crates/atomos-cryptography/tests/public_time.rs`),
//!   and fails the day the first agrees a post-quantum exchange: then the
//!   minimum rises.
//!
//! What a person adds -- a printer, a foreign S3, a provider of their own
//! -- stays a declared exception ([`crate::tls::Exceptions`]): with a
//! reason and an end, shown, and theirs to take out (decision 7 of the
//! coordinator's rulings of 2026-12-28). atomos's services among each other
//! are asked in the highest exchange alone, no exception offered.

use crate::policy::Allowance;

/// What atomos needs a server of the world's for: the connection that asks
/// it says which, and is given the servers approved for it alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Need {
    /// A build's fetches -- the sources its recipes pin, the images and
    /// downloads it names -- atomos's own and a project's alike, by the
    /// same recipes.
    Build,
    /// The threat feeds of atomos-feeds' catalogue.
    Feeds,
    /// The certificates of the public's trust, by ACME (RFC 8555).
    Certificates,
}

impl Need {
    /// Every need, in the order the documentation lists them.
    pub const ALL: [Self; 3] = [Self::Build, Self::Feeds, Self::Certificates];

    /// What it is, in plain words, as the documentation heads it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Build => "a build's fetches",
            Self::Feeds => "the threat feeds",
            Self::Certificates => "certificates of the public's trust",
        }
    }
}

/// What was measured of a server, or of the servers of a category: when,
/// and what the strictest client agreed with each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measured {
    /// The day, as ISO 8601 writes it.
    pub on: &'static str,
    /// What was agreed.
    pub agreed: &'static str,
}

/// A server atomos fetches what it ships from, approved below the strict
/// level: see the [module](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approved {
    /// Its host name, in lower case.
    pub host: &'static str,
    /// Whether every host under it is approved with it: a network of
    /// mirrors that a download is redirected to, one picked for each
    /// request, under one domain.
    pub mirrors: bool,
    /// What atomos needs it for.
    pub need: Need,
    /// What it is asked as: the least it lets the connection agree.
    pub allows: Allowance,
    /// What atomos fetches there.
    pub fetched: &'static str,
    /// What holds what is fetched there, whatever the key exchange.
    pub held: &'static str,
    /// What it agreed, asked strictly.
    pub measured: Measured,
}

impl Approved {
    /// Whether it names `host`, in lower case: its own host, or one under
    /// it where it is a network of mirrors.
    #[must_use]
    pub fn names(&self, host: &str) -> bool {
        host == self.host || (self.mirrors && under(host, self.host))
    }
}

/// Whether `host` is a host under `domain`: `domain` with labels before it.
#[must_use]
pub fn under(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|labels| labels.len() > 1 && labels.ends_with('.'))
}

/// The measurement of 2026-12-28 of a server that agrees X25519 and no
/// post-quantum exchange.
const X25519_ALONE: Measured = Measured {
    on: "2026-12-28",
    agreed: "X25519 alone, under TLS 1.3",
};

/// The measurement of 2026-12-28 of a server that speaks TLS 1.2 alone.
const TLS_1_2_ALONE: Measured = Measured {
    on: "2026-12-28",
    agreed: "TLS 1.2 alone, its key agreed by ECDHE",
};

/// The measurement of 2026-12-30 of a server that agrees X25519 and no
/// post-quantum exchange (OpenSSL 3.5's client, the group asked alone).
const X25519_ALONE_SINCE_30: Measured = Measured {
    on: "2026-12-30",
    agreed: "X25519 alone, under TLS 1.3",
};

/// What holds a recipe's download: the digest it pins, and its publisher's
/// signature where one is published.
const PINNED: &str = "the SHA-256 digest its recipe pins, and its publisher's signature where one \
                      is published, checked against the key the recipe pins";

/// What holds an image: the digests of its manifest and of each blob.
const DIGESTED: &str = "the digest of its manifest and of each blob (OCI image specification)";

/// Every server atomos fetches from below the strict level, by need: see
/// the [module](self).
pub const APPROVED: &[Approved] = &[
    Approved {
        host: "github.com",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "the release archives and signatures of most of the base line's sources, \
                  OpenZFS's release and its signed digests, k3s's program, and the release \
                  archives of Noto's projects a desktop's faces are taken from -- each a \
                  redirect onward to release-assets.githubusercontent.com, which agrees \
                  X25519MLKEM768 -- and, answered by github.com itself, the colour emoji face \
                  in its vector form, one object of noto-emoji's repository asked by Git's \
                  protocol version 2",
        held: PINNED,
        measured: X25519_ALONE,
    },
    Approved {
        host: "codeload.github.com",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "the archive of a tag, where github.com redirects a source's `archive/refs/tags` \
                  download",
        held: PINNED,
        measured: X25519_ALONE,
    },
    Approved {
        host: "ftp.gnu.org",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "GNU's release archives and their signatures: binutils, GCC, glibc, and MPFR \
                  and MPC built with GCC",
        held: PINNED,
        measured: X25519_ALONE,
    },
    Approved {
        host: "gnupg.org",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "libgcrypt's release archive and its signature",
        held: PINNED,
        measured: X25519_ALONE,
    },
    Approved {
        host: "www.mpfr.org",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::Tls12,
        fetched: "MPFR's release archive and its signature, as the base line's own MPFR",
        held: PINNED,
        measured: TLS_1_2_ALONE,
    },
    Approved {
        host: "dl.sourceforge.net",
        mirrors: true,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "libtirpc's release archive: downloads.sourceforge.net, which agrees \
                  X25519MLKEM768, redirects each request to one of SourceForge's mirrors under \
                  dl.sourceforge.net, picked for that request",
        held: "the SHA-256 digest its recipe pins (libtirpc publishes no signature)",
        measured: Measured {
            on: "2026-12-29",
            agreed: "X25519 alone, under TLS 1.3, with each of the ten mirrors forty requests \
                     were redirected to",
        },
    },
    Approved {
        host: "ftp.osuosl.org",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::Tls12,
        fetched: "the release archives and signatures of Xiph.Org's libraries the base line \
                  builds -- libogg, libvorbis, opus and libtheora: downloads.xiph.org, which \
                  agrees X25519MLKEM768, redirects each to the Open Source Lab of Oregon State \
                  University, Xiph's one mirror, and offers no other (no mirror list, no \
                  metalink). Tried on 2026-12-30 and not serving: Xiph's GitLab, \
                  gitlab.xiph.org, which agrees X25519MLKEM768, links its releases back to \
                  downloads.xiph.org and holds only archives of tags, which lack the generated \
                  build files the release archives carry; GitHub's xiph releases hold libogg's \
                  and libvorbis's archives byte for byte but not opus's, and github.com agrees \
                  X25519 alone. Approved until Xiph's own source agrees X25519MLKEM768",
        held: PINNED,
        measured: Measured {
            on: "2026-12-30",
            agreed: "TLS 1.2 alone, its key agreed by ECDHE; TLS 1.3 refused",
        },
    },
    Approved {
        host: "dri.freedesktop.org",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "libdrm's release archive and its signature. Tried on 2026-12-30 and not \
                  serving: freedesktop.org's GitLab, gitlab.freedesktop.org, which agrees \
                  X25519MLKEM768, has no release of libdrm, only archives of its tags, which \
                  are other bytes than the signed release archive; www.x.org, which agrees \
                  X25519MLKEM768, redirects to xorg.freedesktop.org, which agrees X25519 \
                  alone and holds no libdrm. Approved until dri.freedesktop.org or another \
                  source of the release agrees X25519MLKEM768",
        held: PINNED,
        measured: X25519_ALONE_SINCE_30,
    },
    Approved {
        host: "production.cloudflare.docker.com",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::Tls12,
        fetched: "the blobs of Docker Hub's images: registry-1.docker.io, the registry an image \
                  named without one is fetched from, redirects each there",
        held: DIGESTED,
        measured: TLS_1_2_ALONE,
    },
    Approved {
        host: "ghcr.io",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "the manifests of images GitHub's registry holds, and its tokens; their blobs \
                  come from pkg-containers.githubusercontent.com, which agrees X25519MLKEM768",
        held: DIGESTED,
        measured: X25519_ALONE,
    },
    Approved {
        host: "quay.io",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "the manifests of images Quay holds, and its tokens; their blobs come from \
                  cdn01.quay.io, which agrees X25519MLKEM768",
        held: DIGESTED,
        measured: X25519_ALONE,
    },
    Approved {
        host: "downloads.digitalcorpora.org",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "GovDocs1's archive of the PDF engine's corpus (`cargo xtask setup corpora`): a \
                  redirect onward to Digital Corpora's own bucket, \
                  digitalcorpora.s3.amazonaws.com, which agrees X25519MLKEM768 and serves the \
                  bytes; owed, until the corpus table fetches GovDocs1 from that bucket itself \
                  (open-reds row 6bbe0f30b9), and then taken out",
        held: "the SHA-256 digest and the size the PDF engine's corpus table pins for each file \
               of it (crates/atomos-pdf-lab/data/corpus.tsv)",
        measured: Measured {
            on: "2026-12-30",
            agreed: "X25519 alone, under TLS 1.3",
        },
    },
    Approved {
        host: "eci.org",
        mirrors: false,
        need: Need::Build,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "the pages of the Altona Test Suite the European Color Initiative publishes, \
                  which the PDF engine's corpus reads (`cargo xtask setup corpora`); no other \
                  host of the ECI's serves them",
        held: "the SHA-256 digest and the size the PDF engine's corpus table pins \
               (crates/atomos-pdf-lab/data/corpus.tsv)",
        measured: Measured {
            on: "2026-12-30",
            agreed: "X25519 alone, under TLS 1.3",
        },
    },
    Approved {
        host: "urlhaus-api.abuse.ch",
        mirrors: false,
        need: Need::Feeds,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "URLhaus's list of the addresses serving malware, abuse.ch's, which the threat \
                  protection blocks",
        held: "TLS's certificate alone: abuse.ch signs no list. The request carries the \
               project's abuse.ch key, which a recording of it would give up once the curve is \
               broken",
        measured: X25519_ALONE,
    },
    Approved {
        host: "acme-v02.api.letsencrypt.org",
        mirrors: false,
        need: Need::Certificates,
        allows: Allowance::ClassicalKeyAgreement,
        fetched: "the certificates of the public's trust for a project's public sites, which \
                  are had from an authority of the public's alone; no client of atomos's asks \
                  it yet",
        held: "the account's key, which signs every request (RFC 8555 section 6.2), and the \
               certificate's own chain to a root of the machine's store",
        measured: X25519_ALONE,
    },
];

/// A category of servers in which none agrees the strict level yet: see
/// the [module](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Category {
    /// What its servers are.
    pub name: &'static str,
    /// The least every server of it is asked as.
    pub minimum: Allowance,
    /// Why no stricter minimum.
    pub why: &'static str,
    /// What its servers agreed, asked strictly.
    pub measured: Measured,
    /// The servers it is measured by, by host name: those atomos
    /// recommends, which the check asks again.
    pub servers: &'static [&'static str],
    /// The port they are asked on.
    pub port: u16,
}

/// The time servers a machine asks by NTS's key exchange (RFC 8915): none
/// of the public ones atomos recommends (decision 0207's keepers of legal
/// time, `atomos_config::choices::TIME_SERVERS`) agrees a post-quantum
/// group, and a clock kept by none of them is no clock. A time server's
/// name does not tell a public one from another, so every one is asked
/// so -- the post-quantum groups first, which one that has them agrees.
/// The time itself is held by NTS's keys, exported from the exchange and
/// checked on every answer; what a recording of the exchange would give up
/// once the curve is broken is that day's cookies, long expired.
pub const PUBLIC_TIME: Category = Category {
    name: "time servers, by NTS's key exchange",
    minimum: Allowance::ClassicalKeyAgreement,
    why: "none of the public time servers atomos recommends agrees a post-quantum exchange, and \
          a machine keeps its clock from them; a server's name does not tell a public one from \
          another",
    measured: Measured {
        on: "2026-12-31",
        agreed: "X25519 alone, under TLS 1.3, with each of the nine atomos recommends -- PTB's \
                 two, Netnod's in Stockholm and Gothenburg, BEV's two, TimeNL's two and \
                 Cloudflare's -- asked by the machine's client on a build machine on 2026-12-31 \
                 at 17:51 UTC, BEV's and TimeNL's among them; on 2026-12-29 so did 19 more public \
                 NTS servers of PTB, Netnod, SIDN, Cloudflare, System76, NIC.br, FAU and others, \
                 while two run by private persons, time.txryan.com and ntp1.glypnod.com, agreed \
                 SecP384r1MLKEM1024",
    },
    servers: &[
        "ptbtime1.ptb.de",
        "ptbtime4.ptb.de",
        "sth1.nts.netnod.se",
        "gbg1.nts.netnod.se",
        "bevtime1.metrologie.at",
        "bevtime2.metrologie.at",
        "ntppool3.time.nl",
        "ntppool4.time.nl",
        "time.cloudflare.com",
    ],
    port: 4460,
};

#[cfg(test)]
mod tests {
    use super::{APPROVED, Need, PUBLIC_TIME};
    use crate::policy::Allowance;
    use crate::tls::Exceptions;

    /// Requirement: a server is approved for the need it is listed for,
    /// by its name in any case, and for no other need; a name not listed
    /// is approved for nothing. Technique: equivalence partitions of the
    /// listed and unlisted names and of the needs. Oracle: the list.
    #[test]
    fn a_server_is_approved_for_its_need_alone_by_its_name_in_any_case() {
        let approved = |need, host| Exceptions::none().approving(need).allowed(host);
        assert_eq!(
            approved(Need::Build, "GitHub.com"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        assert_eq!(
            approved(Need::Build, "www.mpfr.org"),
            Some(Allowance::Tls12)
        );
        // The sources of FFmpeg's libraries the sysroot builds (roadmap
        // M24.8): Xiph's mirror, and freedesktop.org's for libdrm.
        assert_eq!(
            approved(Need::Build, "ftp.osuosl.org"),
            Some(Allowance::Tls12)
        );
        assert_eq!(
            approved(Need::Build, "dri.freedesktop.org"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        assert_eq!(approved(Need::Build, "downloads.xiph.org"), None);
        // Each names the publisher's other sources tried and why none
        // serves, and until when it holds (the coordinator, 2026-12-30
        // 18:45, on coretech-r97 item 4).
        for host in ["ftp.osuosl.org", "dri.freedesktop.org"] {
            let entry = (APPROVED.iter())
                .find(|entry| entry.host == host)
                .expect("listed");
            assert!(
                entry.fetched.contains("Tried on") && entry.fetched.contains("Approved until"),
                "{host}"
            );
        }
        assert_eq!(approved(Need::Feeds, "github.com"), None);
        assert_eq!(approved(Need::Build, "urlhaus-api.abuse.ch"), None);
        assert_eq!(
            approved(Need::Feeds, "urlhaus-api.abuse.ch"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        assert_eq!(
            approved(Need::Certificates, "acme-v02.api.letsencrypt.org"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        assert_eq!(
            approved(Need::Build, "release-assets.githubusercontent.com"),
            None
        );
    }

    /// Requirement: every entry names one server in lower case, once for
    /// its need, says what is fetched there and what holds it, and was
    /// measured on a day; every need is said, and the category's servers
    /// are host names asked on NTS's port. Technique: an invariant over the
    /// constants. Oracle: the rules of host names an exception holds to.
    #[test]
    fn every_entry_names_one_server_once_with_its_reason_and_measurement() {
        for (index, entry) in APPROVED.iter().enumerate() {
            assert!(Exceptions::nameable(entry.host), "{}", entry.host);
            assert!(
                APPROVED[..index]
                    .iter()
                    .all(|earlier| (earlier.host, earlier.need) != (entry.host, entry.need)),
                "{} twice",
                entry.host
            );
            for said in [entry.fetched, entry.held, entry.measured.agreed] {
                assert!(
                    said.len() > 10 && !said.contains("  "),
                    "{}: {said}",
                    entry.host
                );
            }
            assert_eq!(entry.measured.on.len(), 10, "{}", entry.host);
        }
        assert_eq!(
            Need::ALL.map(Need::said),
            [
                "a build's fetches",
                "the threat feeds",
                "certificates of the public's trust"
            ]
        );
        assert!(
            PUBLIC_TIME
                .servers
                .iter()
                .all(|host| Exceptions::nameable(host))
        );
        assert_eq!(PUBLIC_TIME.port, 4460, "RFC 8915 section 6");
        // A network of mirrors names the hosts under its domain, and no
        // other entry does.
        let naming = |host: &str| {
            APPROVED
                .iter()
                .filter(|entry| entry.names(host))
                .map(|entry| entry.host)
                .collect::<Vec<_>>()
        };
        assert_eq!(naming("netix.dl.sourceforge.net"), ["dl.sourceforge.net"]);
        assert_eq!(naming("dl.sourceforge.net"), ["dl.sourceforge.net"]);
        assert_eq!(naming("api.github.com"), [] as [&str; 0]);
        assert_eq!(naming("evil-dl.sourceforge.net"), [] as [&str; 0]);
    }
}
