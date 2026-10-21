# Builds the guest images (Linux, OpenSBI, the root file system, riscv-tests) in Docker.
# usage: powershell scripts/build_images.ps1     (needs Docker; the result lands in images/)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
docker build -t rivet-build "$root/docker"
docker volume create rivet-build-cache | Out-Null
docker run --rm -v "${root}:/rivet" -v rivet-build-cache:/build rivet-build bash /rivet/docker/build_images.sh
