#!/bin/sh
# Packages the release binaries into a directory ready to attach to a GitHub
# release. Used by .github/workflows/release.yml, and by hand to build a
# release locally:
#
#   for d in proxmox; do
#     CARGO_TARGET_DIR=target/$d cargo zigbuild --release --locked \
#       --no-default-features --features "$d" --target x86_64-unknown-linux-gnu.2.28
#     CARGO_TARGET_DIR=target/$d cargo zigbuild --release --locked \
#       --no-default-features --features "$d" --target aarch64-unknown-linux-gnu.2.28
#   done
#   contrib/package-release.sh v0.1.0 dist
#
# One binary per hypervisor per architecture: a node runs one hypervisor, and
# the build it installs carries that driver and no other. Each driver is built
# into its own CARGO_TARGET_DIR, because they all produce a file of the same
# name.
#
# Output:
#   photon-agent_linux_<arch>_<driver>
#       bare binaries, what the install one-liner of the README downloads;
#   photon-agent_<version>_linux_<arch>_<driver>.tar.gz
#       the binary with LICENSE, README.md and the systemd unit;
#   SHA256SUMS
#       checksums of all of the above.
set -eu

usage="usage: package-release.sh <version> <output dir> [cargo target dir]"
version=${1:?$usage}
out=${2:?$usage}
target=${3:-${CARGO_TARGET_DIR:-target}}
version=${version#v}

# Kept in step with the cargo features in Cargo.toml and with
# hypervisor::DRIVERS.
drivers=${PHOTON_DRIVERS:-"proxmox incus libvirt virtualizor"}

cd "$(dirname "$0")/.."
mkdir -p "$out"
# Fixed timestamp and ownership, so packaging the same binaries twice gives
# the same archives.
mtime=$(git log -1 --format=%cI 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)

for driver in $drivers; do
    for pair in amd64:x86_64 arm64:aarch64; do
        arch=${pair%%:*}
        bin="$target/$driver/${pair##*:}-unknown-linux-gnu/release/photon-agent"
        if [ ! -x "$bin" ]; then
            echo "missing $bin, build it first" >&2
            exit 1
        fi
        install -m 0755 "$bin" "$out/photon-agent_linux_${arch}_${driver}"

        name="photon-agent_${version}_linux_${arch}_${driver}"
        stage=$(mktemp -d)
        install -d -m 0755 "$stage/$name"
        install -m 0755 "$bin" "$stage/$name/photon-agent"
        install -m 0644 LICENSE README.md contrib/photon-agent.service "$stage/$name/"
        tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$mtime" \
            -cf - "$name" | gzip -9n > "$out/$name.tar.gz"
        rm -rf "$stage"
    done
done

(cd "$out" && sha256sum photon-agent_* > SHA256SUMS)
echo "release files in $out:"
ls -l "$out"
