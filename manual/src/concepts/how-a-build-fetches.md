---
type: explanation
area: building
---

# How a build fetches

A build takes Debian's packages, the indexes that name them, the source of
what a recipe compiles and the files a configuration pins from the network.
All of it goes through one fetch scheduler, which every build of an
`atomos` invocation shares. It follows from one fact: before the first step
runs, the build knows nearly everything it has to fetch.

## Asked for ahead, waited for when needed

A build reads the archive's signed release files and indexes first. From
them and the plan, it knows every package each step installs, with its size
and its SHA-256, before the first step starts. It also knows which steps the
cache serves: those fetch nothing. So the build asks at once for the
packages of every step that runs, and the scheduler starts on them while the
first steps run. A step waits only for its own files, and most have arrived
by then.

The queue is ordered by need. What an earlier step installs comes first, and
within one step the largest file comes first: the longest transfer starts
earliest, so the step's last file arrives soonest. This is the
*longest processing time first* rule of scheduling. A step that waits for a
file moves it to the front.

{{#diagram how-a-build-fetches}}

## As many connections as the line carries

How many connections to open to one host was measured on two lines. From a
data centre, one TCP connection to Debian's content delivery network is the
bound: the packages of an office image took 3.5 to 3.7 seconds over four
connections and 1.0 to 1.1 over sixteen. On a home line the line itself is
the bound, and sixteen connections fetched as fast as four, or a little
faster. A search for the number, starting at four and doubling where a
measured gain held, was built and measured too. It gained nothing over
sixteen on either line, and within a build it stayed at four, because the
mix of file sizes moved its measure more than the number did.

So each host is given sixteen connections from the start: the knee of the
data centre's line, past which thirty-two bought nothing, and the most a
widely used downloader, aria2, opens to one server. Debian states no limit
for `deb.debian.org`, a content delivery network. A host is given fewer only
on evidence:

- **It refuses.** An answer of `429 Too Many Requests` halves the number. A
  `503 Service Unavailable` does where it names a `Retry-After`, or comes
  within 30 seconds of another: a single 503 is as often maintenance, or the content
  delivery network failing to reach its origin, as too many connections
  (RFC 9110, section 15.6.4). The request is asked again after the pause
  the host names, at most a minute.
- **Its transfers are lost.** Where more than one in eight of the transfers
  that ended, among eight at least, ended without an answer -- a connection
  refused or reset, a timeout, a body cut short -- the number halves. In 142
  measured fetches, some 50,000 transfers, not one was lost.
- **Once a round.** Only a transfer begun since the number last changed is
  evidence: sixteen transfers in flight, all refused at once, halve the
  number once, not four times. TCP reduces its window once a round trip for
  the same reason (RFC 5681). Each ending is judged as it arrives, before
  anything else: a refusal, or a stalled transfer's loss, that comes late
  lowers the number it was asked at. The endings are counted for 30
  seconds at least, and a count that ended healthy begins afresh: an
  answer an hour ago says nothing of the host now. A count with too many
  losses goes on until they halve the number or answers outweigh them.
- **Probed back.** A count of 30 seconds in which eight transfers or more
  ended, and too few were lost to halve the number, doubles it again, up
  to sixteen: one burst of refusals, however far down it took the number,
  is climbed back from in two minutes while there is work. A host left
  idle, or asked for too little to use its number, is not probed: a number
  never used says nothing (RFC 7661). A probe the host refuses, or loses
  transfers on, doubles the next quiet, up to eight minutes, and a probe
  it bears clears that, so a host that keeps refusing is asked for more
  ever more rarely, and none is held to one connection for the rest of the
  build.

A host that asks its clients for restraint is given a small fixed number:
`snapshot.debian.org`, which serves every package Debian ever published,
gets two. Every request is HTTP/1.1 over connections kept between requests.
HTTP/2 multiplexes its streams over one TCP connection, and was measured
slower on both lines for that reason.

## Large files in parts

A file of sixteen mebibytes or more is cut into four byte ranges (RFC 9110,
section 14), each a request of its own on a connection of its own. The
kernel's package, a hundred mebibytes, arrived in less than half the time.
Only the first range is asked for first: a server that answers it with the
whole file, because it does not serve ranges, is taken at its word, and the
other three are never asked. Where it answers with the range, the other
three are asked at once, while the first range still arrives; waiting for
the first range to end held the kernel's three others back by up to 17
seconds on a home line.

What a server says about a range is untrusted input, and it is held to
exactly what was asked. A `206 Partial Content` counts only where its
`Content-Range` names the very bytes asked for, of the file's size; the
numbers are checked without overflow, and a range that ends past the size
it names does not read. A mirror behind a load balancer may serve ranges
from some of its machines and not from others. Any answer that is not the
range asked for, a whole file where a later part was asked or another
range, marks the host as one without ranges: from then on, every file from
that host is fetched whole, from its first byte, and the parts already
written are set aside. The build never stops for it.

## Verified on the way, kept by what it is

Each transfer is written to a partial file beside its place in the cache,
never held in memory. Once the last byte is written, the file is hashed as
it is on disk, not as its bytes arrived: what is on disk is what the build
uses. A file in several parts is first joined into a file of its own. Only a
file whose size and SHA-256 are the ones the signed index names, and whose
lock its build still holds, is renamed into its place, under its hash. Whatever the cache holds under a name is
therefore what that name says, and a file that changed on the way fails the
build, naming the address. It never reaches an image.

## Cut short, then resumed

A connection cut in the middle of a file is not the end of it. The transfer
is asked again from its last byte (`Range: bytes=n-`), up to four times, the
pause between doubling from a second, or as long as the host's
`Retry-After` names where that is longer. An answer of `429` or `5xx` is
asked again the same way. An answer that the host does not have the file,
`404 Not Found` or `410 Gone`, hands it to the next place it is at: a
package a build from a record takes is first asked of the archive, then of
`snapshot.debian.org`. From a host without ranges, a file cut short is
asked for again whole.

A build that is stopped leaves its partial files. The next build goes on
from where the last one stopped, and still holds the whole file to its hash
at the end; a resumed file whose hash comes out wrong is fetched once more
from its first byte.

Two builds that share a cache, at the same time, fetch a file they both
need once. The first to start on it takes the file's lock,
`.<sha256>.lock` beside its place, and holds it from the first byte to the
rename: it alone writes the file's partial files, and joins them into a
file of its own before the rename. The second waits, then finds the file in
its place, or, where the first stopped halfway, takes the lock and goes on
from where the first stopped. A build that holds the lock and writes
nothing for longer than all its attempts may take is waited for no longer:
the second build fails that file, saying another build holds it. The lock
is a `flock(2)` lock, so the system releases it when a build is killed.
Every partial file is opened without following a symbolic link, and is
marked as written when a build opens it.

The cache's collection takes part in the same lock. What a killed build
left beside a place, its lock and partial files a day old, is taken away
only by a collection that holds that file's lock itself: never a lock
another build holds, nor what that build is writing or going on with. A
lock taken from under its holder by anything else is noticed before the
rename, and nothing written under it is kept: the file fails, and is never
handed out as another.

## Waiting for Debian's snapshot archive

A build from a record, or from a lock list the archive has moved on from,
takes Debian's archive as it was from `snapshot.debian.org`, which imports
what Debian publishes several times a day. A state published a moment ago
may not be there yet. Either no import has been made since its release file
was signed, or one is listed and still answers `404` for the release file:
an import's files are served when the import is done, all at once. One
import of `debian-security` was measured still unserved sixteen minutes
after it began, though it had stored the release file within twenty seconds.

`snapshot.debian.org` imports the `debian` archive every six hours, in
eleven minutes on average, and says of no import that it is being made. The
build waits only where what it does say shows an import due or under way,
and fails at once otherwise, with the answer it had: a file the snapshot
archive lacks is never waited for.

- No import since the release file was signed, where it was signed less
  than six hours ago: the next import is due. Signed longer ago, the
  snapshot archive is behind, and waiting does not mend that.
- A `404` or `410` for a file of the release file's directory, the release
  file or an index, where the import is the newest the snapshot archive
  lists of its archive, began less than six hours ago, and serves not even
  that release file. An import listed after it means it is done; one that
  serves its release file serves everything it has; one begun six hours
  ago that serves nothing is broken.

The build asks again after 15 seconds, each pause twice the last, for 30
minutes in all over the whole build, and says each wait with its reason in
the running step's line, and as a line of its own with `--verbose`. After
the bound it fails, naming the last answer and how long it waited. A package is
not waited for: its import served the release file first, so it either has
the package or never gets it.

## Redirects

A redirect is followed at most five times, and never from HTTPS to plain
HTTP. A redirect to another scheme at all, from plain HTTP to HTTPS
included, is followed only for a file whose hash the build knows
beforehand, since the hash holds what comes back whatever carried it. A
release file or an index, whose hash is not known before it is read, is
taken only from the scheme it was asked over.

## A clean stop

A file a build asked for ahead that cannot be had at all stops that build:
its other transfers stop at their next read, unless another build of the
same invocation wants them too, and every step that waits says why. A build
that is going to fail says so before it fetches what it would not use. The
other builds of the invocation, the scheduler and its connections go on,
and a later build that asks for the same file asks for it again.

Every wait has a deadline. A step waits for a file for as long as its
transfers may take, from the size of the file and the slowest line a build
accepts, with every attempt and pause counted; where nothing of the file
and nothing of its host moved for longer, the file fails, naming the
address, rather than the build hanging.

## Through a proxy

atomos uses a proxy where the build machine's network has one, and hosts
none. It reads the variables curl and apt read: `http_proxy` for `http://`
addresses, `https_proxy` or `HTTPS_PROXY` for `https://` addresses, and
`no_proxy` or `NO_PROXY` for the hosts reached directly. `HTTP_PROXY` in
capitals is never read: a web server running a CGI program sets it from a
request's `Proxy:` header, the attack known as *httpoxy*. An `https://`
address is asked through a `CONNECT` tunnel (RFC 9110, section 9.3.6),
with TLS to the host itself inside it: the proxy sees the host's name and
nothing of what is said, and the host's certificate is verified as
without a proxy. A plain `http://` address is asked of the proxy in
absolute form (RFC 9112, section 3.2.2), `GET http://deb.debian.org/...`,
as apt and curl ask, so a proxy that admits tunnels to port 443 alone
still serves Debian's archive. The proxy is chosen for each request by
its own scheme, a redirect's included. The build machine never looks up a
name it asks the proxy for: the proxy does, as a network whose machines
resolve only internal names requires. `no_proxy` names hosts, domains
with their subdomains (`.example.com` or `*.example.com`, which also
exempt `example.com`), a host with its port, and networks such as
`10.0.0.0/8`; `*` exempts every host, and nothing is exempt without being
named, loopback included. `ALL_PROXY` is not read. A proxy's address
without a port is port 80. A user name and password in a proxy's address
may be percent-encoded, and a proxy that refuses them (`407`) fails the
build at once, naming the proxy. A proxy's address, or an entry of
`no_proxy`, that does not read stops the build before it fetches anything,
naming the variable and the entry. A proxy whose name has no address, or
that takes no connection, is asked again as any lost transfer is, and its
failure names the proxy rather than the host asked for. The build's
summary names the proxy, never its credentials.

## Which mirror

Every file of Debian's archives is named by its path below their root --
`debian/dists/trixie/InRelease`, `debian-security/pool/...` -- in the lock
list, the build's record and the cache's keys, never by a host's address.
Which host serves the file is the build machine's business, not the
project's: every byte is held to the SHA-256 that Debian's signed index
gives it, so a mirror changes nothing in the image, and which mirror is
near depends on where the build machine stands.

- **A mirror the build machine names** is asked, and nothing else for that
  archive: `--mirror debian=http://mirror.internal/debian` on `atomos
  build`, `atomos test` and `atomos lock update`, or the same words in
  `ATOMOS_MIRROR`. This is for a builder behind a firewall or without the
  internet. An address carries no credentials, query or fragment, because
  a build's log names where it fetched from. The build refuses an address
  that has any of them, and its refusal shows each as `***`.
- **Otherwise the build races.** It asks Debian's content delivery network,
  `deb.debian.org`, and the official mirror of the build machine's country,
  `ftp.<country>.debian.org`, for trixie's signed release file at the same
  time; the country is the one the machine's time zone belongs to. The first
  complete answer whose signature holds, which is trixie's and no other
  suite's, and which is as new as `deb.debian.org`'s answer and the release
  file the machine last verified, wins. A mirror that answers first waits
  for the network's answer, because only its date shows whether the mirror
  is behind. Asking several servers at once and taking the first good
  answer is the idea of *Happy Eyeballs* (RFC 8305), applied to a file the
  build fetches anyway. A machine whose time zone belongs to no country,
  such as `Etc/UTC` on a cloud machine, takes `deb.debian.org`.
- **The winner is remembered** in the build cache for a week. It is raced
  again sooner when a build fetched 16 MiB or more from it at less than half
  the speed it was first measured at, or when a release file it serves is
  refused; that build then fetches from `deb.debian.org`, which also serves
  any file the winner lacks and any index it serves wrong.

A mirror can do two things to a build without breaking a signature, and
atomos limits both:

- **Rollback and substitution.** It can serve an older release file, or
  another suite's: Debian's keys sign every suite, so `sid`'s release file
  verifies at trixie's path. No answer is taken when it is older than one
  the build machine has already verified, or when it names another suite
  than its path; The Update Framework calls the first a *rollback attack*.
  The build then uses the newer answer it remembers, and says so. A build
  told `--fresh` uses no remembered answer, but it is held to the newest
  one all the same. If it has no other answer, it reaches no archive
  state, and a build that installs packages stops.
- **Freezing.** It can stop following Debian and keep serving what it had.
  The damage is bounded, not ruled out. A race never picks a mirror behind
  trixie's last point release, because trixie's release file is held to
  the network's; that file changes only at a point release, so a mirror
  that froze since then can still win. What it can then withhold is
  `trixie-updates`, whose release file expires a week after it was signed
  (its `Valid-Until`): from then on the build takes the network's. Security
  updates come from `deb.debian.org` whichever mirror won.

What no mirror holds is the archive as it was. A lock list or a record
naming a state the archive has moved on from is fetched from
`snapshot.debian.org`, whichever mirror the machine names. The summary's
`Archive` row says which mirror the build took, and why.

## What is not fetched ahead

Two kinds of download are fetched when their step needs them, not ahead:
the source of what a recipe compiles, such as OpenZFS, and the files a
configuration pins. Both have a hash the build knows beforehand, so they
take the packages' path: streamed into a partial file, in ranges where
they are large, resumed where cut, held to their hash and kept in the
cache. Only the release files and indexes, whose hash is not known until
they are read and checked, are read whole, over one of their host's
connections, within the number the host is given. A recipe's build
environment, the packages it compiles with, is fetched when the recipe
runs. Fetching these ahead too is planned.

The build's summary says what was fetched: how many files, how many bytes,
in how long and over how many connections at most.

## Related

- [The build cache](the-build-cache.md)
- [Debian underneath](debian-underneath.md)
- [Build reproducibly](../guides/building/build-reproducibly.md)
- [Troubleshoot a build](../guides/building/troubleshoot-a-build.md)
