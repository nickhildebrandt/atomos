#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate package-accounts.tab: the accounts Debian's packages create.

Q-090: the check step knows which accounts an image will have without asking
the build machine. base-passwd's are copied whole beside this file; these are
the others -- the ones a package's maintainer script or sysusers.d file
creates when it is installed. Run it when the release changes:

    python3 package-accounts.py trixie > package-accounts.tab

It needs the network and about 120 MB of downloads, and reads only what the
archive itself publishes:

1. The package indexes, for every package that depends or pre-depends on
   something that creates accounts -- adduser, passwd (useradd), the sysusers
   implementations. A maintainer script must declare what it runs.
2. The Contents indexes, for every package that ships a sysusers.d file.
3. Each such package's control part, fetched by a range request, for the
   commands in its preinst, postinst and config; and the whole package where
   it ships a sysusers.d file, for that file.

Shell is not parsed, it is read: a command's last operand is the name, simple
assignments in the same scripts are substituted, and the few scripts that name
their account through debconf or a function are named below by hand, each
with the default the script falls back to.
"""

import collections, concurrent.futures, gzip, io, lzma, os, re, shlex, sys
import tarfile, urllib.request

try:
    import zstandard
except ImportError:  # only data.tar.zst needs it, and trixie has a few
    zstandard = None

MIRROR = "http://deb.debian.org/debian/"
COMPONENTS = ("main", "contrib", "non-free", "non-free-firmware")
CREATORS = {"adduser", "passwd", "systemd-sysusers",
            "systemd-standalone-sysusers", "opensysusers", "basic-accounts"}

# Named by debconf or a configuration file, with the default the script falls
# back to; or by nothing a configuration can count on (an empty entry).
BY_HAND = {
    "gitolite3": ({"gitolite3"}, {"gitolite3"}),
    "gnunet": ({"gnunet"}, {"gnunet"}),
    "vsftpd": ({"ftp"}, {"ftp"}),
    "miniflux": ({"miniflux"}, {"miniflux"}),
    "opensmtpd": ({"opensmtpd", "opensmtpq"}, {"opensmtpd", "opensmtpq"}),
    "piuparts-master": ({"piupartsm"}, {"piuparts"}),
    "piuparts-slave": ({"piupartss"}, {"piuparts"}),
    "opentracker-common": ({"_opentracker"}, {"_opentracker"}),
    "owfs-common": ({"Debian-ow"}, {"Debian-ow"}),
    "remotetrx": ({"svxlink"}, {"svxlink"}),
    "svxlink-server": ({"svxlink"}, {"svxlink"}),
    # Only adds its user to libvirt's group, whichever of two names it has.
    "ceilometer-common": (set(), set()),
    "ikiwiki-hosting-web": (set(), set()),
    "userv-dyndns": (set(), set()),
    "mlat-client-adsbfi": (set(), set()),
}

ADDUSER_ARGUMENT = {"--home", "--shell", "--ingroup", "--gid", "--uid",
                    "--gecos", "--comment", "--conf", "--firstuid",
                    "--lastuid", "--firstgid", "--lastgid", "--key"}
USERADD_ARGUMENT = {"-c", "-d", "-e", "-f", "-g", "-G", "-k", "-K", "-p", "-s",
                    "-u", "-b", "-R", "-P", "-Z", "--comment", "--home-dir",
                    "--home", "--base-dir", "--expiredate", "--inactive",
                    "--gid", "--groups", "--skel", "--key", "--password",
                    "--shell", "--uid", "--root", "--prefix", "--selinux-user",
                    "--btrfs-subvolume-home"}
GROUPADD_ARGUMENT = {"-g", "-K", "-p", "-R", "-P", "--gid", "--key",
                     "--password", "--root", "--prefix", "--users", "-U"}
# A variable that expands to options rather than to a name.
OPTIONS = re.compile(r"^\$\{?[A-Za-z_]*(?i:param|opt|quiet|badname|subids|args"
                     r"|extra|verbose)[A-Za-z_]*\}?$")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*\$?$")


def fetch(url, start=None, end=None):
    request = urllib.request.Request(url)
    if start is not None:
        request.add_header("Range", f"bytes={start}-{end}")
    for attempt in range(5):
        try:
            with urllib.request.urlopen(request, timeout=120) as answer:
                return answer.read()
        except OSError:
            if attempt == 4:
                raise


def stanzas(text):
    for stanza in text.split("\n\n"):
        fields, key = {}, None
        for line in stanza.split("\n"):
            if line.startswith(" ") and key:
                fields[key] += line
            elif ":" in line:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if "Package" in fields:
            yield fields


def members(archive):
    if archive[:8] != b"!<arch>\n":
        raise ValueError("not a Debian package")
    offset = 8
    while offset + 60 <= len(archive):
        header = archive[offset:offset + 60]
        size = int(header[48:58].decode().strip())
        yield header[:16].decode().strip().rstrip("/"), offset + 60, size
        offset += 60 + size + (size & 1)


def unpacked(blob, name):
    if name.endswith(".xz"):
        blob = lzma.decompress(blob)
    elif name.endswith(".gz"):
        blob = gzip.decompress(blob)
    elif name.endswith(".zst"):
        blob = zstandard.ZstdDecompressor().decompressobj().decompress(blob)
    return tarfile.open(fileobj=io.BytesIO(blob))


def read_package(url, whole):
    """The maintainer scripts and sysusers files of one package."""
    archive = fetch(url) if whole else fetch(url, 0, 262143)
    scripts, sysusers = {}, []
    for name, start, size in members(archive):
        if name.startswith("control.tar"):
            if start + size > len(archive):
                archive = fetch(url)
            tar = unpacked(archive[start:start + size], name)
            for member in tar.getmembers():
                script = member.name.lstrip("./")
                if member.isfile() and script in ("preinst", "postinst", "config"):
                    scripts[script] = tar.extractfile(member).read().decode(errors="replace")
        elif name.startswith("data.tar") and whole:
            tar = unpacked(archive[start:start + size], name)
            for member in tar.getmembers():
                if member.isfile() and "sysusers.d/" in member.name:
                    sysusers.append(tar.extractfile(member).read().decode(errors="replace"))
    return scripts, sysusers


def from_sysusers(text, users, groups):
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = shlex.split(line)
        kind = fields[0]
        if kind.startswith("u"):
            users.add(fields[1])
            group = fields[2] if len(fields) > 2 else "-"
            # A user line names its group after a colon, or makes one of its
            # own name.
            if ":" in group and not group.split(":")[1].isdigit():
                groups.add(group.split(":")[1])
            elif ":" not in group:
                groups.add(fields[1])
        elif kind.startswith("g"):
            groups.add(fields[1])
        elif kind.startswith("m"):
            groups.add(fields[2])


def assignments(text):
    found = collections.defaultdict(set)
    for match in re.finditer(
            r"(?:^|&&|;|\bthen)\s*(?:readonly\s+|local\s+|export\s+)?"
            r"([A-Za-z_][A-Za-z0-9_]*)=(\"([^\"`]*)\"|'([^']*)'|([^\s;`\"'()]+))",
            text, re.M):
        value = next(group for group in match.groups()[2:] if group is not None)
        found[match.group(1)].add(value)
    for match in re.finditer(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?[=-]([^}$]*)\}", text):
        found[match.group(1)].add(match.group(2).strip("\"'"))
    return found


def substituted(line, values):
    # A value that names another variable is that variable's value.
    for _ in range(3):
        values = {name: {substituted_once(value, values) for value in found}
                  for name, found in values.items()}
    return substituted_once(line, values)


def substituted_once(line, values):
    def one(match):
        literal = {value for value in values.get(match.group(1) or match.group(2), ())
                   if value and "$" not in value}
        return next(iter(literal)) if len(literal) == 1 else match.group(0)
    for _ in range(3):
        line = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[=-][^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                      one, line)
    return line


def operands(words, taking_an_argument):
    words = [word for word in words if not OPTIONS.match(word)]
    found, index = [], 0
    while index < len(words):
        word = words[index]
        if word in taking_an_argument:
            index += 2
            continue
        if not word.startswith("-"):
            found.append(word)
        index += 1
    return found


def from_scripts(scripts, users, groups):
    text = "\n".join(scripts.values()).replace("\\\n", " ")
    # OpenStack's packages share a function whose argument is the account.
    for match in re.finditer(r"^\s*pkgos_adduser\s+([A-Za-z0-9_.-]+)", text, re.M):
        users.add(match.group(1))
        groups.add(match.group(1))
    text = re.sub(r"pkgos_adduser\s*\(\)\s*\{.*?\n\}", "", text, flags=re.S)
    values = assignments(text)
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("#") or not re.search(r"\b(adduser|addgroup|useradd|groupadd)\b", line):
            continue
        line = substituted(line, values)
        for part in re.split(r"\|\||&&|;|\|(?!\|)|\bthen\b|\belse\b|\bdo\b|\$\(|`", line):
            part = re.sub(r"^((if|elif|while|until|!)\s+)+", "", part.strip().strip(")").strip())
            # Asking whether the program is there is not running it.
            if re.match(r"(\[|test\s|command\s|which\s|type\s|hash\s)", part):
                continue
            match = re.search(r"(?:^|\s|/)(adduser|addgroup|useradd|groupadd)(\s.*|$)", part)
            if not match:
                continue
            command, rest = match.groups()
            rest = re.split(r"\s(?:>|2>)", rest)[0]
            try:
                words = shlex.split(rest)
            except ValueError:
                words = rest.split()
            if command == "adduser":
                names = operands(words, ADDUSER_ARGUMENT)
                if "--system" not in words and "--group" not in words and len(names) == 2:
                    continue  # an existing user joining a group
                if "--group" in words and "--system" not in words and len(names) == 1:
                    groups.update(names)
                elif len(names) == 1:
                    users.update(names)
                    if "--group" in words:
                        groups.update(names)
            elif command == "addgroup":
                names = operands(words, ADDUSER_ARGUMENT)
                if len(names) == 1:
                    groups.update(names)
            elif command == "useradd":
                names = operands(words, USERADD_ARGUMENT)
                if len(names) == 1:
                    users.update(names)
                    if not {"-g", "--gid", "-N", "--no-user-group"} & set(words):
                        groups.update(names)
            elif command == "groupadd":
                names = operands(words, GROUPADD_ARGUMENT)
                if len(names) == 1:
                    groups.update(names)


def main(release):
    index = {}
    for component in COMPONENTS:
        text = lzma.decompress(fetch(f"{MIRROR}dists/{release}/{component}/binary-amd64/Packages.xz"))
        for fields in stanzas(text.decode()):
            index[fields["Package"]] = fields
    candidates = set()
    for name, fields in index.items():
        depends = fields.get("Depends", "") + "," + fields.get("Pre-Depends", "")
        if CREATORS & set(re.findall(r"(?:^|[,|]\s*)([a-z0-9][a-z0-9+.-]+)", depends)):
            candidates.add(name)
    shipping = set()
    for component in ("main", "contrib", "non-free"):
        for contents in ("Contents-amd64.gz", "Contents-all.gz"):
            text = gzip.decompress(fetch(f"{MIRROR}dists/{release}/{component}/{contents}")).decode()
            for line in text.splitlines():
                if re.match(r"(usr/)?lib/sysusers\.d/", line):
                    shipping.update(location.rsplit("/", 1)[-1] for location in line.split()[-1].split(","))
    wanted = sorted((candidates | shipping) & index.keys())

    def one(package):
        scripts, sysusers = read_package(MIRROR + index[package]["Filename"], package in shipping)
        users, groups = set(), set()
        for text in sysusers:
            from_sysusers(text, users, groups)
        from_scripts(scripts, users, groups)
        if package in BY_HAND:
            users = {name for name in users if NAME.match(name)} | BY_HAND[package][0]
            groups = {name for name in groups if NAME.match(name)} | BY_HAND[package][1]
        return package, users, groups

    made = collections.defaultdict(lambda: (set(), set()))
    unread = []
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for package, users, groups in pool.map(one, wanted):
            for kind, names in enumerate((users, groups)):
                for name in names:
                    if NAME.match(name):
                        made[name][kind].add(package)
                    else:
                        unread.append(f"{package}: {name}")
    if unread:
        sys.exit("names no rule above reads -- add them to BY_HAND:\n" + "\n".join(unread))

    here = os.path.dirname(os.path.abspath(__file__))
    fixed = set()
    for table in ("passwd.master", "group.master"):
        with open(os.path.join(here, "base-passwd", table)) as master:
            fixed.update(line.split(":")[0] for line in master if line and not line.startswith("#"))
    print(f"# The accounts Debian's packages create when they are installed, by name\n"
          f"# (Q-090), @generated by package-accounts.py from {release}'s own files. Not the\n"
          f"# ones base-passwd fixes, which are beside this. No ids: a package's\n"
          f"# account is given one at install time, and it differs between machines.\n"
          f"# release {release}\n"
          f"# name\tkind\tpackages")
    for name in sorted(made):
        if name in fixed:
            continue
        users, groups = made[name]
        kind = " ".join(word for word, packages in (("user", users), ("group", groups)) if packages)
        print(f"{name}\t{kind}\t{','.join(sorted(users | groups))}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "trixie")
