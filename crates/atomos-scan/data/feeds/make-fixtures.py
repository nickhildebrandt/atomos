#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The feeds and the bill of materials the scan's tests read, made again.

Each feed is an excerpt of its publisher's own, in its publisher's form --
Debian's security tracker's export, the records of OSV's archive of Debian
(every release's; the test publisher writes the archive, dated as it
publishes it),
NVD's gzip feeds of version 2.0 with their `.meta` files, CISA's catalogue,
FIRST's gzip CSV -- and a bill of materials as `atomos build` writes one, of
an image `gw` whose packages the feeds say things of:

- openssh 1:9.2p1-2: CVE-2024-6387, fixed at 1:9.7p1-7, high, known to be
  exploited, likely to be; CVE-2008-3844, open and unimportant.
- openssl 3.5.1-1: CVE-2025-1 fixed at exactly that version (not there);
  CVE-2026-2, open, which NVD's numbering authority scores 9.8 (critical).
- linux 6.12.57-1, carried by the signed kernel: CVE-2026-3, fixed at
  6.12.58-1, scored 5.3 in CVSS 4.0.
- zlib: CVE-2023-45853, never in trixie.
- dbus 1.16.2-2: CVE-2026-4, which only OSV knows.
- golang-1.24 1.24.4-1, linked statically into containerd: CVE-2026-5, fixed at
  1.24.6-1.
- atomos-openzfs, which atomos built from OpenZFS 2.4.5: matched as Debian's
  zfs-linux at that release, CVE-2026-6, fixed at 2.4.6-1 -- in OpenZFS
  2.4.6.
- The programs atomos laid, as `atomos build` names them (roadmap M4.102):
  atomos-init, built from smallvec 1.15.1 -- past every fix of
  RUSTSEC-2021-0003 -- and cggmp21 0.3.0, which RUSTSEC-2024-0393 affects
  (fixed at 0.4.0, rated low by GitHub's GHSA-rm66-9gh4-4gp8, no CVE); and
  atomos-pools, built from cggmp21 0.3.0 too and from lzw 0.10.0, which
  RustSec holds unmaintained (RUSTSEC-2020-0144): no vulnerability. A
  procedural macro's crate, `excluded`, is no part of what runs.

OSV's archive holds Debian's advisory DSA-5724-1 and its own record of the
tracker's DEBIAN-CVE-2024-6387 too, each naming CVE-2024-6387 as its
`upstream`: the same finding as the tracker's, not two more. And other
releases' records, as OSV's one archive of Debian holds them: CVE-2026-8,
which Debian 12's openssh is affected by and Debian 13's is not, and
Debian 12's advisory DLA-4000-1 of openssl -- neither a finding of trixie's.

The tracker's export is there gzip-compressed too, as its server sends it.

`osv-crates/` holds records of OSV's archive of `crates.io`, each as the
archive of 2026-12-22 held it, byte for byte (`unzip -p all.zip <id>.json`):
RustSec's (CC0-1.0), GitHub's (CC-BY-4.0, the GitHub Advisory Database) and
OpenSSF's malicious packages (Apache-2.0). They are not made here; the test
publisher writes them into an archive, dated as it publishes it.

`osv-go/` holds records in the form of OSV's archive of `Go` -- Go's
vulnerability database's, `GO-...` -- planted for atomos's tests, each
saying so in its `details`, and no record of Go's: two of containerd 2,
fixed in 2.3.9 and in 2.3.8 -- the release k3s's fork `v2.3.8-k3s1`
carries, which is affected by the first and not by the second -- one of Go's
standard library, fixed in 1.26.13, one of a module no image of the
fixtures links, and two of what k3s's launcher links -- wharfie, fixed in
0.7.2, and k3s itself, fixed in 1.37.5 --, which the scan of a member's
download raises. They are not made here; the tests publish them in an
archive, dated as they publish it (`tests/common/mod.rs`).

`chromium-releases.json` is Google's listing of Chromium's Stable releases
for Linux, byte for byte as its release dashboard answered
`https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Linux&num=120`
on 2026-12-28 at 01:21 UTC (72,130 bytes, SHA-256
68d80bac5c700d1543ad6983f656c0ed1ac1041ba799df9127094908bb669cba): the
120 releases from 131.0.6778.139 of 2024-12-10 to 159.0.8154.112 of
2026-12-17. No release came out between 2026-12-17 and that day, so it is
the listing as it stood on 2026-12-22 too. It is not made here; the test
publisher moves its releases by whole days, so that the newest came out
the day before it publishes it. Its terms: Google states none for the
listing -- the answer carries no licence, and neither does the dashboard's
page or script, read on 2026-12-28, whose only notice is of its source
code, "Copyright 2016 The Chromium Authors ... governed by a BSD-style
license". What it holds are facts of Chromium's releases: channels,
platforms, milestones, version numbers, the moments of release and the
commit hashes of Chromium's own repositories, which the Chromium Authors
publish under the BSD 3-Clause licence. It is redistributed as that
record of facts; should Google state terms for it, it is cut to the
fields the reader reads.

Run from this directory: python3 make-fixtures.py
"""

import gzip
import hashlib
import json
import os

def write(name, data):
    with open(name, "wb") as out:
        out.write(data)

def gzipped(data):
    return gzip.compress(data, compresslevel=9, mtime=0)

tracker = {
    "openssh": {
        "CVE-2024-6387": {
            "description": "A signal handler race condition in sshd (regreSSHion).",
            "scope": "remote", "debianbug": 1074478,
            "releases": {
                "trixie": {"status": "resolved", "repositories": {"trixie": "1:10.0p1-7"},
                           "fixed_version": "1:9.7p1-7", "urgency": "high"},
                "bookworm": {"status": "resolved", "repositories": {"bookworm": "1:9.2p1-2+deb12u7"},
                             "fixed_version": "1:9.2p1-2+deb12u3", "urgency": "high"}}},
        "CVE-2008-3844": {
            "description": "Certain Red Hat packages of OpenSSH were signed by an intruder.",
            "scope": "remote",
            "releases": {"trixie": {"status": "open", "repositories": {"trixie": "1:10.0p1-7"},
                                    "urgency": "unimportant", "nodsa": "Not affecting Debian",
                                    "nodsa_reason": "ignored"}}}},
    "openssl": {
        "CVE-2025-1": {"description": "A fault fixed in 3.5.1.", "scope": "remote",
                       "releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.1-1",
                                               "urgency": "medium"}}},
        "CVE-2026-2": {"description": "A heap overflow in the QUIC client.", "scope": "remote",
                       "releases": {"trixie": {"status": "open", "urgency": "not yet assigned"}}}},
    "linux": {
        "CVE-2026-3": {"description": "A use after free in netfilter.", "scope": "local",
                       "releases": {"trixie": {"status": "resolved", "fixed_version": "6.12.58-1",
                                               "urgency": "medium", "nodsa": "Minor issue",
                                               "nodsa_reason": "postponed"}}}},
    "golang-1.24": {
        "CVE-2026-5": {"description": "A race in database/sql.", "scope": "remote",
                       "releases": {"trixie": {"status": "resolved", "fixed_version": "1.24.6-1",
                                               "urgency": "medium"}}}},
    "zfs-linux": {
        "CVE-2026-6": {"description": "A fault in zfs receive.", "scope": "local",
                       "releases": {"trixie": {"status": "resolved", "fixed_version": "2.4.6-1",
                                               "urgency": "medium"}}}},
    "zlib": {
        "CVE-2023-45853": {"description": "MiniZip in zlib has an integer overflow.", "scope": "remote",
                           "releases": {"trixie": {"status": "resolved", "fixed_version": "0",
                                                   "urgency": "unimportant"}}}},
}
tracker_json = json.dumps(tracker, indent=1, sort_keys=True).encode()
write("tracker.json", tracker_json)
# As Debian's server sends it to a request that takes gzip.
write("tracker.json.gz", gzipped(tracker_json))

records = {
    "CVE-2024-6387.json": {
        "id": "CVE-2024-6387", "schema_version": "1.6.0",
        "modified": "2024-09-18T03:26:40.942997Z", "published": "2024-07-01T13:15:06Z",
        "details": "A security regression in OpenSSH's server (sshd).",
        "related": ["DSA-5724-1", "USN-6859-1"],
        "affected": [
            {"package": {"name": "openssh", "ecosystem": "Alpine:v3.17"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.1_p1-r6"}]}]},
            {"package": {"name": "openssh", "ecosystem": "Debian:13"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.7p1-7"}]}],
             "ecosystem_specific": {"urgency": "high"}}]},
    "CVE-2026-4.json": {
        "id": "CVE-2026-4", "schema_version": "1.6.0", "modified": "2026-12-01T00:00:00Z",
        "summary": "dbus-daemon lets one connection hold another's file descriptors.",
        "affected": [
            {"package": {"name": "dbus", "ecosystem": "Debian:13"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.16.2-3"}]}]}]},
    "DSA-5724-1.json": {
        "id": "DSA-5724-1", "schema_version": "1.6.0", "modified": "2024-07-01T13:00:00Z",
        "summary": "openssh - security update",
        "upstream": ["CVE-2024-6387", "DEBIAN-CVE-2024-6387"],
        "affected": [
            {"package": {"name": "openssh", "ecosystem": "Debian:13"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.7p1-7"}]}]}]},
    "DEBIAN-CVE-2024-6387.json": {
        "id": "DEBIAN-CVE-2024-6387", "schema_version": "1.6.0", "modified": "2024-07-01T13:00:00Z",
        "details": "A signal handler race condition in sshd.",
        "upstream": ["CVE-2024-6387"],
        "affected": [
            {"package": {"name": "openssh", "ecosystem": "Debian:13"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.7p1-7"}]}],
             "ecosystem_specific": {"urgency": "high"}}]},
    "CVE-2002-0391.json": {
        "id": "CVE-2002-0391", "schema_version": "1.6.0", "modified": "2002-01-01T00:00:00Z",
        "details": "An old one, of another ecosystem alone.",
        "affected": [{"package": {"name": "glibc", "ecosystem": "Alpine:v3.17"},
                      "versions": ["2.0"]}]},
}
# The archive of every Debian release's records holds other releases' too:
# a record of the tracker's that names each release with its own fix -- the
# version trixie holds is past Debian 13's and before Debian 12's -- and an
# advisory of Debian 12's alone. Neither is a finding of an image of trixie.
records["DEBIAN-CVE-2026-8.json"] = {
    "id": "DEBIAN-CVE-2026-8", "schema_version": "1.6.0", "modified": "2026-12-12T09:00:00Z",
    "details": "A fault in scp, fixed in each release apart.",
    "upstream": ["CVE-2026-8"],
    "affected": [
        {"package": {"name": "openssh", "ecosystem": "Debian:12"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u8"}]}]},
        {"package": {"name": "openssh", "ecosystem": "Debian:13"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.0p1-1"}]}]},
        {"package": {"name": "openssh", "ecosystem": "Debian:14"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:10.2p1-1"}]}]}]}
records["DLA-4000-1.json"] = {
    "id": "DLA-4000-1", "schema_version": "1.6.0", "modified": "2026-12-12T10:00:00Z",
    "summary": "openssl - security update",
    "upstream": ["CVE-2026-9"],
    "affected": [
        {"package": {"name": "openssl", "ecosystem": "Debian:12"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.18-1~deb12u1"}]}]}]}
# The records alone, each a file as OSV's archive holds it: the test
# publisher writes them into OSV's archive of Debian, `Debian/all.zip`, as of
# the moment it publishes it, beside the record OSV made last
# (atomos_testkit::published).
os.makedirs("osv-debian", exist_ok=True)
for name, record in sorted(records.items()):
    write(os.path.join("osv-debian", name), json.dumps(record, sort_keys=True).encode() + b"\n")

def metric(source, kind, version, vector, score):
    return {"source": source, "type": kind,
            "cvssData": {"version": version, "vectorString": vector, "baseScore": score}}

nvd = {
    2008: [{"cve": {"id": "CVE-2008-3844", "vulnStatus": "Modified", "metrics": {
        "cvssMetricV2": [dict(metric("nvd.nist.gov", "Primary", "2.0", "AV:N/AC:M/Au:N/C:C/I:C/A:C", 9.3),
                              baseSeverity="HIGH")]}}}],
    2024: [{"cve": {"id": "CVE-2024-6387", "vulnStatus": "Modified", "metrics": {
        "cvssMetricV31": [metric("redhat.com", "Secondary", "3.1",
                                 "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1)]}}},
           {"cve": {"id": "CVE-2024-0001", "vulnStatus": "Analyzed", "metrics": {}}}],
    2026: [{"cve": {"id": "CVE-2026-2", "vulnStatus": "Received", "metrics": {
        "cvssMetricV31": [metric("openssl.org", "Secondary", "3.1",
                                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)]}}},
           {"cve": {"id": "CVE-2026-3", "vulnStatus": "Analyzed", "metrics": {
        "cvssMetricV40": [metric("nvd.nist.gov", "Primary", "4.0",
                                 "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:H/SC:N/SI:N/SA:N", 5.3)]}}}],
}
for year, vulnerabilities in nvd.items():
    document = json.dumps({"resultsPerPage": len(vulnerabilities), "startIndex": 0,
                           "totalResults": len(vulnerabilities), "format": "NVD_CVE", "version": "2.0",
                           "timestamp": "2026-12-10T03:04:12.000", "vulnerabilities": vulnerabilities},
                          indent=1).encode()
    write(f"nvdcve-2.0-{year}.json.gz", gzipped(document))
    gz = gzipped(document)
    write(f"nvdcve-2.0-{year}.meta",
          # NVD ends its lines with CRLF, which the reader's own test holds;
          # here LF, as the repository keeps text.
          (f"lastModifiedDate:2026-12-10T03:04:12-05:00\nsize:{len(document)}\n"
           f"zipSize:{len(gz)}\ngzSize:{len(gz)}\n"
           f"sha256:{hashlib.sha256(document).hexdigest().upper()}\n").encode())

kev = {"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.12.11",
       "dateReleased": "2026-12-11T20:18:40.5654Z", "count": 1,
       "vulnerabilities": [{"cveID": "CVE-2024-6387", "vendorProject": "OpenBSD", "product": "OpenSSH",
                            "vulnerabilityName": "OpenSSH Signal Handler Race Condition",
                            "dateAdded": "2026-11-02", "shortDescription": "A race condition.",
                            "requiredAction": "Apply mitigations per vendor instructions.",
                            "dueDate": "2026-11-23", "knownRansomwareCampaignUse": "Unknown",
                            "notes": "", "cwes": ["CWE-362"]}]}
write("kev.json", json.dumps(kev, indent=4).encode())

write("epss.csv.gz", gzipped(
    b"#model_version:v2026.06.15,score_date:2026-12-13T12:00:20Z\n"
    b"cve,epss,percentile\n"
    b"CVE-2008-3844,0.0128,0.78021\n"
    b"CVE-2024-6387,0.4318,0.97411\n"
    b"CVE-2026-2,0.00052,0.18342\n"))

def package(name, version, source, source_version, built_using=(), part=None,
            static_built_using=()):
    def ancestor(ancestor_name, ancestor_version, relation):
        return {"type": "library", "supplier": {"name": "Debian"}, "name": ancestor_name,
                "version": ancestor_version,
                "purl": f"pkg:deb/debian/{ancestor_name}@{quote(ancestor_version)}?arch=source&distro=trixie",
                "properties": [{"name": "atomos:relation", "value": relation}]}
    component = {"type": "library", "bom-ref": f"package-{name}", "supplier": {"name": "Debian"},
                 "name": name, "version": version,
                 "purl": f"pkg:deb/debian/{name}@{quote(version)}?arch=amd64&distro=trixie",
                 "pedigree": {"ancestors": [ancestor(source, source_version, "source")]
                              + [ancestor(n, v, "built-using") for n, v in built_using]
                              + [ancestor(n, v, "static-built-using") for n, v in static_built_using]}}
    if part:
        component["properties"] = [{"name": "atomos:part", "value": part}]
    return component

def program(name, crates, part=None):
    """A program atomos laid, as `atomos build` names one, with the crates it
    is built from within it: `(name, version, scope)` each."""
    component = {"type": "application", "bom-ref": f"laid-program-{name}",
                 "supplier": {"name": "atomos"}, "name": name, "version": "0.1.0",
                 "hashes": [{"alg": "SHA-256", "content": "cd" * 32}],
                 "properties": [{"name": "atomos:path", "value": f"/usr/lib/atomos/{name}"}],
                 "components": [{"type": "library", "name": crate, "version": version,
                                 "scope": scope,
                                 "hashes": [{"alg": "SHA-256", "content": "ef" * 32}],
                                 "purl": f"pkg:cargo/{crate}@{version}"}
                                for crate, version, scope in crates]}
    if part:
        component["properties"].append({"name": "atomos:part", "value": part})
    return component

def quote(text):
    return text.replace(":", "%3A").replace("+", "%2B")

bill = {
    "bomFormat": "CycloneDX", "specVersion": "1.7",
    "serialNumber": "urn:uuid:abababab-abab-8bab-abab-abababababab", "version": 1,
    "metadata": {"timestamp": "2026-12-13T12:00:00Z", "lifecycles": [{"phase": "build"}],
                 "component": {"type": "operating-system", "bom-ref": "image", "name": "gw",
                               "hashes": [{"alg": "SHA-256", "content": "ab" * 32}]}},
    "components": [
        {"type": "file", "bom-ref": "output-qcow2", "name": "gw as qcow2"},
        package("openssh-server", "1:9.2p1-2", "openssh", "1:9.2p1-2"),
        package("openssh-client", "1:9.2p1-2", "openssh", "1:9.2p1-2"),
        package("libssl3t64", "3.5.1-1", "openssl", "3.5.1-1"),
        package("linux-image-6.12.57+deb13-amd64", "6.12.57-1", "linux-signed-amd64", "6.12.57+1",
                built_using=[("linux", "6.12.57-1")]),
        package("zlib1g", "1:1.3.dfsg+really1.3.1-1+b1", "zlib", "1:1.3.dfsg+really1.3.1-1"),
        package("dbus", "1.16.2-2", "dbus", "1.16.2-2"),
        package("containerd", "1.7.24-1", "containerd", "1.7.24-1",
                static_built_using=[("golang-1.24", "1.24.4-1")]),
        # As the build writes a package atomos built (Q-084): no supplier,
        # atomos's namespace, the release it was built from.
        {"type": "library", "bom-ref": "package-atomos-openzfs", "name": "atomos-openzfs",
         "version": "2.4.5", "purl": "pkg:deb/atomos/atomos-openzfs@2.4.5?arch=amd64&distro=trixie",
         "externalReferences": [{"type": "source-distribution", "url":
             "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz"}]},
        program("atomos-init", [("smallvec", "1.15.1", "required"),
                                ("cggmp21", "0.3.0", "required"),
                                ("serde_derive", "1.0.228", "excluded")], part="initramfs"),
        program("atomos-pools", [("cggmp21", "0.3.0", "required"),
                                 ("lzw", "0.10.0", "required")]),
    ],
}
write("gw.cdx.json", (json.dumps(bill, indent=2) + "\n").encode())
