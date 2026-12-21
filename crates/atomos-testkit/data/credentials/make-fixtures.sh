#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# systemd credentials of a test's own, sealed every way systemd seals one,
# for PID 1's check of the SSH host key a machine keeps sealed on its ESP
# (`atomos_init::sealed_key`, decision 0065) to be held to what systemd
# itself writes -- `atomos_testkit::credentials` compiles them in -- and for
# the booted machine's test to plant on an ESP in its key's place.
#
# Run by hand, once, as root on a Debian 13 machine with systemd 257.13 and
# swtpm; the files it writes are committed. Nothing builds or runs this. The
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
set -euo pipefail
out=$(realpath "$(dirname "$0")")
work=$(mktemp -d)
trap 'kill "$(cat "$work/swtpm.pid" 2>/dev/null)" 2>/dev/null; rm -rf "$work"' EXIT
mkdir "$work/tpm"
swtpm socket --tpm2 --tpmstate dir="$work/tpm" \
    --server type=unixio,path="$work/s" --ctrl type=unixio,path="$work/s.ctrl" \
    --flags not-need-init,startup-clear --daemon --pid file="$work/swtpm.pid"
sleep 1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/policy.key"
openssl pkey -in "$work/policy.key" -pubout -out "$out/policy-key.pem"
printf 'atomos test fixture, no key\n' > "$work/plain"
tpm="swtpm:path=$work/s"
seal() {
    local name=$1; shift
    SYSTEMD_CREDENTIAL_SECRET="$work/secret" systemd-creds encrypt \
        --name=ssh_host_ed25519_key --timestamp=@1766275200 "$@" \
        "$work/plain" "$out/$name.cred"
}
policed=(--tpm2-device="$tpm" --tpm2-public-key="$out/policy-key.pem"
    --tpm2-public-key-pcrs=11 --tpm2-pcrs=7+12)
seal sealed --with-key=tpm2-with-public-key "${policed[@]}"
seal null --with-key=null
seal host --with-key=host
seal tpm2 --with-key=tpm2 --tpm2-device="$tpm" --tpm2-pcrs=7+12
seal host-tpm2-pk --with-key=host+tpm2-with-public-key "${policed[@]}"
chmod 0644 "$out"/*.cred "$out/policy-key.pem"
