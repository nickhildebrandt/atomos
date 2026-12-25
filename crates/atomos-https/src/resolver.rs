// SPDX-License-Identifier: Apache-2.0

//! How a client finds the addresses of a host: the machine's resolver,
//! asked again where it says its failure is temporary ([`Patient`]) --
//! or a [`Resolver`] of the caller's, which may ask the machine's itself
//! ([`Lookup::machine`]): a registry's client that remembers what it found,
//! a test's world whose every name is at the loopback.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs};
use ureq::unversioned::transport::NextTimeout;

use crate::Error;

/// A resolver of the caller's: the addresses a host stands for.
pub trait Resolver: fmt::Debug + Send + Sync + 'static {
    /// The addresses of `lookup`'s host on its port, in the order they are
    /// tried, of which the first sixteen are tried; none is the host not
    /// found.
    ///
    /// # Errors
    ///
    /// [`Error`] where the host has no address -- [`Error::HostNotFound`]
    /// -- or the lookup failed or took too long, as
    /// [`Lookup::machine`] says it.
    fn resolve(&self, lookup: &Lookup<'_>) -> Result<Vec<SocketAddr>, Error>;
}

/// One host to be looked up, for the request of an address: its name and
/// port, and the machine's resolver, which the request's bounds and its
/// client's configuration hold to.
#[expect(
    clippy::disallowed_types,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
pub struct Lookup<'a> {
    uri: &'a ureq::http::Uri,
    config: &'a ureq::config::Config,
    timeout: NextTimeout,
}

impl fmt::Debug for Lookup<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Lookup")
            .field("host", &self.host())
            .field("port", &self.port())
            .finish_non_exhaustive()
    }
}

impl Lookup<'_> {
    /// The host's name, or its address as the address writes it.
    #[must_use]
    pub fn host(&self) -> &str {
        self.uri.host().unwrap_or_default()
    }

    /// The port the address names, or its scheme's where it names none:
    /// 443 for `https`, 80 for any other.
    #[must_use]
    pub fn port(&self) -> u16 {
        let scheme = if self.uri.scheme_str() == Some("https") {
            443
        } else {
            80
        };
        self.uri.port_u16().unwrap_or(scheme)
    }

    /// The addresses the machine's resolver answers for the host, of the
    /// family the client's configuration names, asked again where it says
    /// its failure is temporary: three times at most, a second and then two
    /// between.
    ///
    /// # Errors
    ///
    /// [`Error::HostNotFound`] where the name has no address,
    /// [`Error::Timeout`] where the lookup took longer than it was given,
    /// and [`Error::Io`] with what the C library said otherwise.
    pub fn machine(&self) -> Result<Vec<SocketAddr>, Error> {
        ureq::unversioned::resolver::Resolver::resolve(
            &Patient::default(),
            self.uri,
            self.config,
            self.timeout,
        )
        .map(|addresses| addresses.to_vec())
        .map_err(Error::of)
    }
}

/// A [`Resolver`] of the caller's, as the HTTP library asks one.
#[derive(Debug)]
pub(crate) struct Asking<R>(pub(crate) R);

impl<R: Resolver> ureq::unversioned::resolver::Resolver for Asking<R> {
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let lookup = Lookup {
            uri,
            config,
            timeout,
        };
        let found = self.0.resolve(&lookup).map_err(Error::carried)?;
        let mut addresses = self.empty();
        for address in found {
            if addresses.try_push(address).is_err() {
                break;
            }
        }
        if addresses.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addresses)
    }
}

/// How many times a name is asked where the answer is that the failure is
/// temporary, and how long is waited before the second time; twice that
/// before the third.
pub(crate) const ASKED: u32 = 3;
const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// What the C library's resolver says where it could not ask now
/// (`EAI_AGAIN`), as `getaddrinfo` puts it in words, which is all the
/// standard library hands on.
const TEMPORARY: &str = "Temporary failure in name resolution";

/// A resolver -- the machine's, where nothing says -- asked again where it
/// says its failure is temporary: three times at most, a second and then two
/// between. Seen on a build machine whose router loses
/// a question now and then: four of one night's gate runs failed on a name
/// that answered when it was asked again. A name that is not there, or any
/// other failure, is said at once.
#[derive(Debug)]
pub(crate) struct Patient<R = DefaultResolver> {
    pub(crate) asked: R,
    pub(crate) pause: Duration,
}

impl Default for Patient {
    fn default() -> Self {
        Self {
            asked: DefaultResolver::default(),
            pause: FIRST_PAUSE,
        }
    }
}

impl<R: ureq::unversioned::resolver::Resolver> ureq::unversioned::resolver::Resolver
    for Patient<R>
{
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut pause = self.pause;
        let mut asked = 1;
        loop {
            match self.asked.resolve(uri, config, timeout) {
                Err(error) if asked < ASKED && temporary(&error) => {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "a retry's backoff: the resolver said its failure is temporary, \
                                  and nothing says when a question to it is answered again"
                    )]
                    std::thread::sleep(pause);
                    pause *= 2;
                    asked += 1;
                }
                answered => return answered,
            }
        }
    }
}

/// Whether `error` is the resolver saying it could not ask now.
fn temporary(error: &ureq::Error) -> bool {
    matches!(error, ureq::Error::Io(error) if error.to_string().contains(TEMPORARY))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use ureq::unversioned::resolver::Resolver as _;
    use ureq::unversioned::transport::{NextTimeout, time};

    use super::{ASKED, Asking, Lookup, Patient, Resolver};
    use crate::Error;

    /// A bound that never passes.
    fn unbounded() -> NextTimeout {
        NextTimeout {
            after: time::Duration::NotHappening,
            reason: ureq::Timeout::Global,
        }
    }

    /// A resolver that says the same failure each time, and counts how
    /// often it was asked.
    #[derive(Debug)]
    struct Failing {
        said: &'static str,
        asked: AtomicU32,
    }

    impl ureq::unversioned::resolver::Resolver for Failing {
        #[expect(
            clippy::disallowed_types,
            reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
        )]
        fn resolve(
            &self,
            _: &ureq::http::Uri,
            _: &ureq::config::Config,
            _: NextTimeout,
        ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            Err(ureq::Error::Io(std::io::Error::other(format!(
                "failed to lookup address information: {}",
                self.said
            ))))
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_name_is_asked_again_only_where_its_failure_is_temporary() {
        for (said, times) in [
            ("Temporary failure in name resolution", ASKED),
            ("Name or service not known", 1),
        ] {
            let patient = Patient {
                asked: Failing {
                    said,
                    asked: AtomicU32::new(0),
                },
                pause: Duration::ZERO,
            };
            let answered = patient.resolve(
                &"https://registry.example/".parse().expect("a URI"),
                &ureq::config::Config::default(),
                unbounded(),
            );
            assert!(
                answered.is_err_and(|error| error.to_string().contains(said)),
                "{said}"
            );
            assert_eq!(patient.asked.asked.load(Ordering::Relaxed), times, "{said}");
        }
    }

    /// A resolver of the caller's that answers what it was made with, and
    /// notes the host and port it was asked for.
    #[derive(Debug)]
    struct Answering {
        answer: Vec<SocketAddr>,
        noted: std::sync::Mutex<Vec<(String, u16)>>,
    }

    impl Resolver for Answering {
        fn resolve(&self, lookup: &Lookup<'_>) -> Result<Vec<SocketAddr>, Error> {
            self.noted
                .lock()
                .expect("the notes")
                .push((lookup.host().to_owned(), lookup.port()));
            match self.answer.first() {
                Some(_) => Ok(self.answer.clone()),
                None if lookup.host() == "slow.test" => Err(Error::Timeout(crate::Step::Resolve)),
                None => Ok(Vec::new()),
            }
        }
    }

    /// What `answer` comes to, asked through the library for `uri`.
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn asked(
        answer: Vec<SocketAddr>,
        uri: &str,
    ) -> (Result<Vec<SocketAddr>, Error>, (String, u16)) {
        let asking = Asking(Answering {
            answer,
            noted: std::sync::Mutex::default(),
        });
        let answered = asking
            .resolve(
                &uri.parse().expect("a URI"),
                &ureq::config::Config::default(),
                unbounded(),
            )
            .map(|addresses| addresses.to_vec())
            .map_err(Error::of);
        let noted = asking.0.noted.lock().expect("the notes")[0].clone();
        (answered, noted)
    }

    #[test]
    fn a_resolver_of_the_caller_s_is_asked_for_the_host_and_port_and_answered_in_order() {
        let many: Vec<SocketAddr> = (0..20)
            .map(|last| SocketAddr::from(([192, 0, 2, last], 8080)))
            .collect();
        let (answered, noted) = asked(many.clone(), "http://archive.test:8080/pool/");
        assert_eq!(answered.expect("addresses"), many[..16]);
        assert_eq!(noted, ("archive.test".to_owned(), 8080));
        // The scheme's port where the address names none.
        let (_, noted) = asked(many.clone(), "https://registry.test/v2/");
        assert_eq!(noted, ("registry.test".to_owned(), 443));
        let (_, noted) = asked(many, "http://[2001:db8::7]/");
        assert_eq!(noted, ("[2001:db8::7]".to_owned(), 80));
        // None is the host not found; a failure is said as it was.
        let (none, _) = asked(Vec::new(), "https://nowhere.test/");
        assert!(matches!(none, Err(Error::HostNotFound)), "{none:?}");
        let (late, _) = asked(Vec::new(), "https://slow.test/");
        assert!(
            matches!(late, Err(Error::Timeout(crate::Step::Resolve))),
            "{late:?}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn the_machine_s_resolver_answers_a_literal_address_of_the_family_configured() {
        let uri: ureq::http::Uri = "https://127.0.0.1:8443/".parse().expect("a URI");
        let config = ureq::config::Config::default();
        let lookup = Lookup {
            uri: &uri,
            config: &config,
            timeout: unbounded(),
        };
        assert_eq!(
            lookup.machine().expect("an address"),
            [SocketAddr::from(([127, 0, 0, 1], 8443))]
        );
        assert_eq!(
            format!("{lookup:?}"),
            r#"Lookup { host: "127.0.0.1", port: 8443, .. }"#
        );
        // IPv4 alone: an IPv6 address is none.
        let uri: ureq::http::Uri = "https://[::1]/".parse().expect("a URI");
        let config = ureq::Agent::config_builder()
            .ip_family(ureq::config::IpFamily::Ipv4Only)
            .build();
        let lookup = Lookup {
            uri: &uri,
            config: &config,
            timeout: unbounded(),
        };
        assert!(matches!(lookup.machine(), Err(Error::HostNotFound)));
    }
}
