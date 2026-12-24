#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The crafted half of the verifier's fixtures: one key, and the ways a message
# or a key file can be wrong that Debian's own files never are. Run by hand,
# once, with GnuPG; the files it writes are committed, and the tests read them
# with a clock of their own. Nothing builds or runs this.
#
# The key is made at 2026-01-01 00:00:00 UTC: an Ed25519 primary that
# certifies and signs, and an Ed25519 subkey that signs for two days,
# cross-certified as GnuPG does. Half an hour later the primary stops signing,
# an hour later the subkey is revoked: each a key file of its own.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
home="$(mktemp -d)"
trap 'rm -rf "$home"' EXIT
export GNUPGHOME="$home"
at="20260101T000000"
gpg=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time "$at!")

"${gpg[@]}" --quick-generate-key 'atomos test <test@atomos.invalid>' ed25519 cert,sign never
fingerprint="$("${gpg[@]}" --with-colons --list-keys | awk -F: '/^fpr/ { print $10; exit }')"
"${gpg[@]}" --quick-add-key "$fingerprint" ed25519 sign 2d
subkey="$("${gpg[@]}" --with-colons --list-keys | awk -F: '/^fpr/ { n++ } n == 2 { print $10; exit }')"
"${gpg[@]}" --export > "$here/test-signer.pgp"

message=$'Origin: atomos\nLabel: a test\n-- a line with dashes\nend\n'
sign() { printf '%s' "$message" | "${gpg[@]}" --clearsign "$@"; }
sign --local-user "$subkey!" --digest-algo SHA256 > "$here/test-signed.txt"
sign --local-user "$subkey!" --digest-algo SHA1 --allow-weak-digest-algos > "$here/test-sha1.txt"
sign --local-user "$fingerprint!" --digest-algo SHA256 > "$here/test-by-primary.txt"
sign --local-user "$subkey!" --digest-algo SHA256 --default-sig-expire 1d > "$here/test-expires.txt"
sign --local-user "$subkey!" --digest-algo SHA384 > "$here/test-sha384.txt"
sign --local-user "$subkey!" --digest-algo SHA512 > "$here/test-sha512.txt"
# Nothing signed at all: a message of no lines.
printf '' | "${gpg[@]}" --clearsign --local-user "$subkey!" --digest-algo SHA256 \
    > "$here/test-empty.txt"

# Release files as an archive writes them, signed well and wrong in their
# dates as Debian's never are: dated a day after they were signed, not dated
# at all, and good until a date that does not read.
release() {
    printf 'Origin: atomos\nSuite: test\n%sSHA256:\n %s 0 main/binary-amd64/Packages\n' \
        "$1" e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 |
        "${gpg[@]}" --clearsign --local-user "$subkey!" --digest-algo SHA256
}
release $'Date: Fri, 02 Jan 2026 00:00:00 UTC\n' > "$here/test-release-ahead.txt"
release '' > "$here/test-release-undated.txt"
release $'Date: Thu, 01 Jan 2026 00:00:00 UTC\nValid-Until: soon\n' > "$here/test-release-unread.txt"

# The primary, half an hour on, no longer signing: its newest self-signature
# says so, and that is the one that counts.
"${gpg[@]}" --expert --faked-system-time "20260101T003000!" --command-fd 0 --edit-key "$fingerprint" <<EOF
change-usage
S
Q
save
EOF
"${gpg[@]}" --export > "$here/test-primary-certifies.pgp"

# The subkey revoked an hour after it was made.
"${gpg[@]}" --faked-system-time "20260101T010000!" --command-fd 0 --edit-key "$fingerprint" <<EOF
key 1
revkey
y
0

y
save
EOF
"${gpg[@]}" --export > "$here/test-revoked.pgp"

# And the binding without the subkey's signature back: the embedded signature
# lives in the binding's unhashed area, so taking it out leaves the binding
# itself good -- which is exactly what a forger claiming the subkey would have.
python3 - "$here/test-signer.pgp" "$here/test-no-backsig.pgp" <<'PY'
import sys
data = open(sys.argv[1], 'rb').read()
out = bytearray()
i = 0
while i < len(data):
    first = data[i]
    assert first & 0x80, "a packet"
    if first & 0x40:
        tag, length = first & 0x3F, data[i + 1]
        if length < 192:
            head, size = 2, length
        elif length < 224:
            head, size = 3, ((length - 192) << 8) + data[i + 2] + 192
        else:
            assert length == 255
            head, size = 6, int.from_bytes(data[i + 2:i + 6], 'big')
    else:
        tag, octets = (first >> 2) & 0x0F, [1, 2, 4][first & 0x03]
        head, size = 1 + octets, int.from_bytes(data[i + 1:i + 1 + octets], 'big')
    body = data[i + head:i + head + size]
    i += head + size
    if tag == 2 and body[1] == 0x18:
        hashed = int.from_bytes(body[4:6], 'big')
        at = 6 + hashed
        unhashed = int.from_bytes(body[at:at + 2], 'big')
        area, kept = body[at + 2:at + 2 + unhashed], bytearray()
        j = 0
        while j < len(area):
            n = area[j]
            assert n < 192, "short subpacket lengths"
            if area[j + 1] & 0x7F != 32:
                kept += area[j:j + 1 + n]
            j += 1 + n
        body = body[:at] + len(kept).to_bytes(2, 'big') + bytes(kept) + body[at + 2 + unhashed:]
    size, first = len(body), 0xC0 | tag
    if size < 192:
        out += bytes([first, size])
    elif size < 8384:
        size -= 192
        out += bytes([first, (size >> 8) + 192, size & 0xFF])
    else:
        out += bytes([first, 255]) + size.to_bytes(4, 'big')
    out += body
open(sys.argv[2], 'wb').write(out)
PY

# The primary itself revoked, by the certificate GnuPG wrote when it made the
# key -- dated then, its armour line marked with a colon against taking it in
# by mistake -- taken in: nothing of it signs, its subkey included.
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$fingerprint.rev" \
    > "$home/revocation.asc"
"${gpg[@]}" --import "$home/revocation.asc"
"${gpg[@]}" --export > "$here/test-primary-revoked.pgp"

# A second key, of its own home: an RSA-3072 primary whose self-signatures and
# whose revocation of itself are over SHA-1, as a key made years ago and
# pinned for its material is. What it signs is over SHA-256. Its revocation,
# taken in, still ends it: honouring a revocation can only refuse.
old="$(mktemp -d)"
trap 'rm -rf "$home" "$old"' EXIT
weak=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time "$at!"
    --homedir "$old" --cert-digest-algo SHA1 --allow-weak-key-signatures
    --allow-weak-digest-algos)
"${weak[@]}" --quick-generate-key 'atomos old <old@atomos.invalid>' rsa3072 cert,sign never
aged="$("${weak[@]}" --with-colons --list-keys | awk -F: '/^fpr/ { print $10; exit }')"
"${weak[@]}" --export > "$here/test-sha1-key.pgp"
printf '%s' "$message" | "${weak[@]}" --clearsign --local-user "$aged!" --digest-algo SHA256 \
    > "$here/test-by-sha1-key.txt"
sed 's/^:-----BEGIN/-----BEGIN/' "$old/openpgp-revocs.d/$aged.rev" > "$old/revocation.asc"
"${weak[@]}" --import "$old/revocation.asc"
"${weak[@]}" --export > "$here/test-sha1-key-revoked.pgp"

# A third key, of its own home, for what a pinned primary binds (decision
# 0024, amended 2026-12-24): an RSA-3072 primary that only certifies, as
# OpenSSL's, expat's and pcre2's do, with four subkeys -- an Ed25519 one that
# signs, bound over SHA-256 and backed; a Curve25519 one that encrypts; an
# RSA-3072 one that signs, bound over SHA-1; and a second Ed25519 one that
# signs. Each signing subkey signs the message over SHA-256. Then the second
# Ed25519 subkey's back-signature, moved onto the first's binding: a binding
# that holds, backed by another key (test-foreign-backsig.pgp).
binder="$(mktemp -d)"
trap 'rm -rf "$home" "$old" "$binder"' EXIT
bound=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time "$at!"
    --homedir "$binder")
"${bound[@]}" --quick-generate-key 'atomos certifier <certifier@atomos.invalid>' rsa3072 cert never
certifier="$("${bound[@]}" --with-colons --list-keys | awk -F: '/^fpr/ { print $10; exit }')"
"${bound[@]}" --quick-add-key "$certifier" ed25519 sign never
"${bound[@]}" --quick-add-key "$certifier" cv25519 encr never
"${bound[@]}" --cert-digest-algo SHA1 --allow-weak-key-signatures --allow-weak-digest-algos \
    --quick-add-key "$certifier" rsa3072 sign never
"${bound[@]}" --quick-add-key "$certifier" ed25519 sign never
nth() { "${bound[@]}" --with-colons --list-keys | awk -F: -v n="$1" '/^fpr/ { i++ } i == n { print $10; exit }'; }
"${bound[@]}" --export > "$here/test-certifier.pgp"
by() { printf '%s' "$message" | "${bound[@]}" --clearsign --local-user "$(nth "$1")!" --digest-algo SHA256; }
by 2 > "$here/test-by-bound-subkey.txt"
by 4 > "$here/test-by-sha1-bound-subkey.txt"
by 5 > "$here/test-by-second-subkey.txt"
python3 - "$here/test-certifier.pgp" "$here/test-foreign-backsig.pgp" <<'PY'
import sys
data = open(sys.argv[1], 'rb').read()
packets, i = [], 0
while i < len(data):
    first = data[i]
    assert first & 0x80, "a packet"
    if first & 0x40:
        tag, length = first & 0x3F, data[i + 1]
        if length < 192:
            head, size = 2, length
        elif length < 224:
            head, size = 3, ((length - 192) << 8) + data[i + 2] + 192
        else:
            assert length == 255
            head, size = 6, int.from_bytes(data[i + 2:i + 6], 'big')
    else:
        tag, octets = (first >> 2) & 0x0F, [1, 2, 4][first & 0x03]
        head, size = 1 + octets, int.from_bytes(data[i + 1:i + 1 + octets], 'big')
    packets.append([tag, data[i + head:i + head + size]])
    i += head + size

def areas(body):
    hashed = int.from_bytes(body[4:6], 'big')
    at = 6 + hashed
    unhashed = int.from_bytes(body[at:at + 2], 'big')
    return at, unhashed

def embedded(body):
    at, unhashed = areas(body)
    area, j = body[at + 2:at + 2 + unhashed], 0
    while j < len(area):
        n = area[j]
        assert n < 192, "short subpacket lengths"
        if area[j + 1] & 0x7F == 32:
            return area[j:j + 1 + n]
        j += 1 + n
    raise SystemExit("no embedded signature")

def with_embedded(body, subpacket):
    at, unhashed = areas(body)
    area, kept, j = body[at + 2:at + 2 + unhashed], bytearray(), 0
    while j < len(area):
        n = area[j]
        if area[j + 1] & 0x7F != 32:
            kept += area[j:j + 1 + n]
        j += 1 + n
    kept += subpacket
    return body[:at] + len(kept).to_bytes(2, 'big') + bytes(kept) + body[at + 2 + unhashed:]

# The bindings, in subkey order: the first Ed25519 subkey's, then the
# encryption subkey's, the SHA-1-bound one's and the second Ed25519 one's.
bindings = [p for p in packets if p[0] == 2 and p[1][1] == 0x18]
assert len(bindings) == 4, len(bindings)
bindings[0][1] = with_embedded(bindings[0][1], embedded(bindings[3][1]))
out = bytearray()
for tag, body in packets:
    size, first = len(body), 0xC0 | tag
    if size < 192:
        out += bytes([first, size])
    elif size < 8384:
        size -= 192
        out += bytes([first, (size >> 8) + 192, size & 0xFF])
    else:
        out += bytes([first, 255]) + size.to_bytes(4, 'big')
    out += body
open(sys.argv[2], 'wb').write(out)
PY
