#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The ZIP archives tests/zip.rs reads, as Info-ZIP's zip 3.0 and 7-Zip 25.01
# -- Debian 13's -- write them, from one tree: deflated and stored, names in
# UTF-8 with and without the flag that says so, a data descriptor after
# every entry as a writer to a pipe writes them, ZIP64's fields forced, and
# 7-Zip's bzip2, LZMA and Deflate64, and encrypted entries -- ZipCrypto
# and WinZip's AES -- which a reader lists and refuses to decode.
#
# Run from this directory: ZIP and SEVENZIP name the programs, the PATH's
# where unset. Debian's packages are `zip` and `7zip`; nothing needs
# installing to run them -- `apt-get download` and `dpkg-deb -x` them.
set -eu
ZIP=${ZIP:-zip}
SEVENZIP=${SEVENZIP:-7z}
export LC_ALL=C.UTF-8 TZ=UTC
umask 022
here=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cd "$work"
mkdir -p tree/dir
printf 'hello\n' > tree/dir/file.txt
printf '#!/bin/sh\nexit 0\n' > tree/dir/run.sh
chmod 755 tree/dir/run.sh
ln -s file.txt tree/dir/link
printf 'caf\n' > "tree/caf$(printf '\303\251').txt"
# A file deflate makes much smaller, and one it cannot.
yes 'a line deflate makes small' | head -n 400 > tree/dir/lines.txt
head -c 3000 /dev/zero | tr '\0' 'x' > tree/dir/same.txt
find tree -exec touch -h -d @1797724800 {} +

# shellcheck disable=SC2086
{
    "$ZIP" -q -r -y info-zip.zip tree
    "$ZIP" -q -r -y -0 info-zip-stored.zip tree
    "$ZIP" -q -r -y -fz info-zip-zip64.zip tree
    # To a pipe, Info-ZIP cannot go back to a header: a data descriptor
    # follows each entry's data, of eight bytes a size where ZIP64's.
    "$ZIP" -q -r -y - tree | cat > info-zip-described.zip
    "$ZIP" -q -r -y -fz - tree | cat > info-zip-described-zip64.zip
    "$ZIP" -q -r -P example info-zip-zipcrypto.zip tree/dir/file.txt
}
for method in Deflate Copy BZip2 LZMA Deflate64; do
    "$SEVENZIP" a -bso0 -bsp0 -tzip -mm="$method" "7zip-$method.zip" \
        tree/dir/file.txt tree/dir/lines.txt > /dev/null
done
# A name flagged as UTF-8 (bit 11): Info-ZIP's, built as Debian builds
# it, stores a name as its bytes and never flags it.
"$SEVENZIP" a -bso0 -bsp0 -tzip -mcu=on 7zip-utf8.zip \
    "tree/caf$(printf '\303\251').txt" > /dev/null
"$SEVENZIP" a -bso0 -bsp0 -tzip -pexample -mem=AES256 7zip-aes.zip \
    tree/dir/file.txt > /dev/null

cp ./*.zip "$here/"
