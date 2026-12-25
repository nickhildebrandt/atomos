# 0366 -- One percent-encoding and one `file` URI: `atomos-uri`

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 (block
codecowners), for the coordinator's acceptance; asked by the architecture
review's round 3, R3-12, and the codec residue's item 3, archreview-r4
R4-12 · **Amends:**
[decision 0205](0205-the-central-search-s-names-index.md) (point 8: a
result's identifier is spelt as GLib spells a `file` URI) ·
**Paragraphs:** §4, §5, §5d rules 17 and 28

## Context

Percent-encoding (RFC 3986 section 2.1) was written by hand fourteen
times in eleven crates, each with an accept set of its own: the proxy's
credentials (`atomos-https`), a D-Bus address (`atomos-dbus`, both ways),
an address apt prints and a package URL's components (`atomos-engine`,
one each way), a reference's fragment (`atomos-cyclonedx`), a package
URL's components (`atomos-scan`), a printer's resource path
(`atomos-ipp`), a TAXII query's value (`atomos-feeds`), the Trash
specification's path (`atomos-portal` and `atomos-files-model`, both
ways), a folder's `file` URI (`atomos-files-model`), a shell's working
directory and a file link (`atomos-console-model`), a search result's
identifier (`atomos-search`) and a session's URI check
(`atomos-text-editor-model`); the Text Editor stripped `file://` off a
URI by hand. Two of them read `u8::from_str_radix` on the two characters
after a `%`, which takes `%+1` for an escape; one decoded `%2F` into a
separator of an untrusted terminal's working directory.

One more is left as it is, deliberately: the template engine's
`urlencode` filter (`atomos-jinja`, `url_quoted`) writes Python's
`urllib.parse.quote`, a space as `+` in a query, and the engine depends
on nothing of this project (decision 0030), so it keeps its own
encoder.

A `file` URI was read and written three ways (R3-12): Files leaves `=`
and `!$&'()*+,:@` bare as GLib does, the search escaped them and refused
any other spelling, so a URI Files writes for `~/a=b.txt` was refused by
the search's reader, and one file had two URIs.

## Decision

`atomos-uri`, a leaf depending on nothing of this project, Apache-2.0,
which every crate above may link -- the programs inside an image, the
build, and the desktop's GPL models and programs (§11's direction is one
way: a GPL crate may depend on an Apache one).

- **`percent::read`** decodes bytes: every `%` followed by two
  hexadecimal digits, in either case, is the byte they name, and every
  other byte is itself. A `%` not followed by two digits is refused with
  the offset it stands at (`percent::Error`), never passed through.
  **`percent::read_into`** appends to a caller's buffer, making its room
  once before the first byte, so that a secret decoded into a buffer that
  wipes itself (the proxy's credentials, `SecretBox`) leaves no copy where
  the buffer grew. What the bytes may be -- UTF-8, no zero byte, no `/` --
  is the caller's format's to judge.
- **`percent::write`** writes every byte outside a set the caller leaves
  bare as `%` and two upper-case digits. A set (`percent::Bare`) holds
  ASCII alone and never `%`, refused as it is made -- a constant, so the
  build fails -- so whatever is written reads back as itself. The sets of
  RFC 3986 are named: `ALPHANUMERIC`, `UNRESERVED` (section 2.3) and
  `SEGMENT` (section 3.3's `pchar`); a format's own set is its own
  constant made from them: D-Bus's optionally-escaped bytes in
  `atomos-dbus`, and the Trash specification's unreserved characters and
  `/` here (`percent::TRASH_PATH`), as its two writers, the portal and
  Files, share it.
- **`file::write`** writes a path as GLib's `g_filename_to_uri` writes it
  with no host: `file://`, ASCII's letters and digits and
  `!$&'()*+,-./:=@_~` bare (`file::PATH`), every other byte escaped. A
  relative path is refused (`file::NotAbsolute`), as GLib refuses it:
  which file it names depends on the folder it is taken in.
- **`file::read`** reads a `file` URI (RFC 8089) strictly and hands the
  caller what it names: the host, this machine (`file::Host::Local`, no
  authority, an empty one or `localhost`) or a name as written, and the
  path's bytes. It refuses, at the byte: another scheme, where `file:` is
  not; a path that is not absolute; a query or a fragment; a malformed escape, an escaped
  slash and a zero byte, escaped or not; and a host that is no
  registered name of RFC 3986's characters (without escapes) or IPv6
  address in brackets -- no user, no port. Whether a named host is this
  machine is the caller's.
- **Each site keeps only its own format's rules on top:** the proxy
  decodes its credentials whole into their box; D-Bus writes over its
  optionally-escaped set; a package URL and a JSON pointer hold the bytes
  to UTF-8; a printer's resource path holds its segments to `SEGMENT`;
  the Trash specification's writers leave `/` bare; Files drops a query
  and a fragment first and refuses a host other than `localhost` --
  stricter than GIO, which drops the host and opens the path on this
  machine (`g_filename_from_uri` hands the host back, and the local file
  system ignores it): RFC 8089's host is the machine the file is on, and
  the file of that path here is another file; the Console holds a shell's
  report to OSC 7's authority, its host to a host name's characters and
  its path to a normalised one, whatever host it names; the Text Editor
  writes a local file's path after `admin://` as its `file` URI writes
  it.
- **The search spells a result as Files does** (amending decision 0205,
  point 8): its identifier is `file::write`'s URI of the file, its path
  escaped with GLib's set, and a URI the shell hands back is read by
  `file::read` and held to the one spelling the provider writes. One file
  has one URI on the desktop, the one Files and GIO write.

### Departures from the references

- **GLib's host.** `g_filename_from_uri` holds a host to a DNS name and
  refuses an address, `_` and a label beginning with a digit; RFC 8089
  takes RFC 3986's host, an address among them, and a shell on another
  machine may report one. The reader takes what RFC 3986 allows and the
  caller judges it.
- **A query and a fragment.** GLib 2.84 drops both; RFC 8089's grammar
  has neither, and a path holding `?` or `#` writes it escaped. The
  reader refuses them; Files, whose upstream drops them, drops them
  before reading.
- **A byte outside the URI's characters** -- a space, a byte above ASCII
  -- is a byte of the path, as GLib reads it: a caller that holds a URI
  to one spelling compares it with `file::write`'s.

## Alternatives

- **`percent-encoding` 2.3.2**, already in the lock beneath `ureq`: its
  `percent_decode` passes a `%` without two digits through as itself,
  which is the leniency this decision removes, and it has no strict mode;
  its encoder's `AsciiSet` is the same idea as `Bare`. Taking it would
  mean a decoder of our own anyway, beside it. Nor is it used as a
  differential oracle: the oracles are RFC 3986's text and GLib 2.84.4's
  own answers, recorded in the tests.
- **`url`**: a WHATWG URL parser, whose `file:` handling is the browser's
  (Windows drive letters, a host lowered and IDNA-mapped) and whose
  percent-decoding passes a malformed `%` through as well.
- **GLib's own functions** (`g_filename_to_uri`, `g_filename_from_uri`):
  the reference for a desktop's `file` URI, but the proxy, D-Bus, the
  build and the search service link no GLib (decision 0150), and GLib's
  reader drops a query and a fragment silently.
- **The codec in an existing crate**: none is reached by both the
  programs without GLib (`atomos-https`, `atomos-dbus`) and the desktop's
  models; §5d rule 28 asks for a leaf named for what it holds.

## What it costs

No dependency: `thiserror` alone, as every library; `proptest` for its
tests. The sites drop `hex` where it served only their escapes
(`atomos-console-model`, `atomos-search`, `atomos-portal`). Dropping the
crate means writing the decoder again in each format, which is where this
began.

## What checks it

Its tests: RFC 3986's examples and GLib 2.84.4's answers of
`g_filename_to_uri` and `g_filename_from_uri` (as run on Debian 13's
libglib2.0, each refusal of GLib's a row), the property that any bytes
written over any set read back as themselves and that every refusal names
its byte, and two fuzz targets, `read_percent` (the round trip as its
oracle) and `read_file_uri`. Each site's own tests hold its rules on top.
