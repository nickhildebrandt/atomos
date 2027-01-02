# SPDX-License-Identifier: Apache-2.0
"""Lays out one view of an install tree by hard links:
outputs  what the recipe's outputs are: OpenSSL's as its recipe lists them,
         the others' install tree without static archives
linked   the outputs without programs (ELF files under bin/ or libexec/),
         what a recipe that only links against the library reads
Usage: view.py <install tree> <destination> <outputs|linked> <library>"""
import os
import shutil
import sys

source, destination, view, library = sys.argv[1:5]
OPENSSL = [
    "usr/bin/openssl",
    "usr/lib/libcrypto.so.3",
    "usr/lib/libssl.so.3",
    "usr/lib/ossl-modules/legacy.so",
    "etc/ssl/openssl.cnf",
    "usr/include/openssl",
    "usr/lib/libcrypto.so",
    "usr/lib/libssl.so",
    "usr/lib/pkgconfig/libcrypto.pc",
    "usr/lib/pkgconfig/libssl.pc",
    "usr/lib/pkgconfig/openssl.pc",
]


def elf(path):
    with open(path, "rb") as handle:
        return handle.read(4) == b"\x7fELF"


def wanted(relative, path):
    if library == "openssl" and not any(
        relative == each or relative.startswith(each + "/") for each in OPENSSL
    ):
        return False
    if relative.endswith((".a", ".la")):
        return False
    if view == "linked" and not os.path.islink(path) and os.path.isfile(path):
        parts = relative.split("/")
        if ("bin" in parts or "libexec" in parts) and elf(path):
            return False
    return True


shutil.rmtree(destination, ignore_errors=True)
os.makedirs(destination)
for top, directories, files in os.walk(source):
    for name in sorted(files) + [d for d in directories if os.path.islink(os.path.join(top, d))]:
        path = os.path.join(top, name)
        relative = os.path.relpath(path, source)
        if not wanted(relative, path):
            continue
        target = os.path.join(destination, relative)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.islink(path):
            os.symlink(os.readlink(path), target)
        else:
            os.link(path, target)
# Directories keep their modes; empty ones of the tree are not laid.
for top, directories, _ in os.walk(destination):
    for name in directories:
        relative = os.path.relpath(os.path.join(top, name), destination)
        os.chmod(os.path.join(top, name), os.stat(os.path.join(source, relative)).st_mode & 0o7777)
