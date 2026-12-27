#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# systemd credentials of a test's own, sealed every way systemd seals one,
# for PID 1's check of the SSH host key a machine keeps sealed on its ESP
# (`atomos_init_interface::sealed_key::check`, decision 0065) to be held to
# what systemd itself writes -- `atomos_testkit::credentials` compiles them
# in -- and for the booted machine's test to plant on an ESP in its key's
# place.
#
# Run by hand as root on a Debian 13 machine with systemd 257.13 and swtpm;
# the files it writes are committed, and a file there already is kept --
# above all policy-key.pem, whose private half is gone and to which the
# committed credentials are sealed -- so that a run adds only what is new.
# Nothing builds or runs this. The
# TPM is a software TPM of the run's own, the host secret a file of the
# run's own, both thrown away, and every credential holds the same line,
# which is no key: nothing here opens anything of a machine's.
#
# The files:
#   policy-key.pem      an RSA public key standing in for an image's PCR
#                       public key (its private half thrown away)
#   sealed.cred         sealed as atomos's unit seals the host key:
#                       tpm2-with-public-key, policy-key.pem for PCR 11,
#                       PCR 7+12 by value
#   null.cred           sealed with systemd's null key
#   host.cred           sealed with a host secret alone
#   tpm2.cred           sealed to the TPM by PCR 7+12 alone
#   host-tpm2-pk.cred   sealed as sealed.cred is, beside a host secret
#   staged.cred         sealed as atomos Setup stages the vault's passphrase
#                       (decision 0258): tpm2-with-public-key,
#                       policy-key.pem for PCR 11, PCR 7 alone by value
set -euo pipefail
out=$(realpath "$(dirname "$0")")
work=$(mktemp -d)
trap 'kill "$(cat "$work/swtpm.pid" 2>/dev/null)" 2>/dev/null; rm -rf "$work"' EXIT
mkdir "$work/tpm"
swtpm socket --tpm2 --tpmstate dir="$work/tpm" \
    --server type=unixio,path="$work/s" --ctrl type=unixio,path="$work/s.ctrl" \
    --flags not-need-init,startup-clear --daemon --pid file="$work/swtpm.pid"
sleep 1
if [ ! -e "$out/policy-key.pem" ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/policy.key"
    openssl pkey -in "$work/policy.key" -pubout -out "$out/policy-key.pem"
fi
printf 'atomos test fixture, no key\n' > "$work/plain"
tpm="swtpm:path=$work/s"
seal() {
    local file=$1 name=$2; shift 2
    [ -e "$out/$file.cred" ] && return 0
    SYSTEMD_CREDENTIAL_SECRET="$work/secret" systemd-creds encrypt \
        --name="$name" --timestamp=@1766275200 "$@" \
        "$work/plain" "$out/$file.cred"
}
host_key=ssh_host_ed25519_key
signed=(--tpm2-device="$tpm" --tpm2-public-key="$out/policy-key.pem"
    --tpm2-public-key-pcrs=11)
seal sealed "$host_key" --with-key=tpm2-with-public-key "${signed[@]}" --tpm2-pcrs=7+12
seal null "$host_key" --with-key=null
seal host "$host_key" --with-key=host
seal tpm2 "$host_key" --with-key=tpm2 --tpm2-device="$tpm" --tpm2-pcrs=7+12
seal host-tpm2-pk "$host_key" --with-key=host+tpm2-with-public-key "${signed[@]}" \
    --tpm2-pcrs=7+12
seal staged atomos-vault --with-key=tpm2-with-public-key "${signed[@]}" --tpm2-pcrs=7
chmod 0644 "$out"/*.cred "$out/policy-key.pem"
