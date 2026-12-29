#!/usr/bin/env bash
# Builds the agent for each Linux platform with cross, then a multi-arch image with buildx.
#   ./build.sh                          build all platforms (cache only)
#   ./build.sh --load linux/arm64       build one platform into the local Docker
#   ./build.sh --push                   push ghcr.io/vwillcox/netthing:latest (after docker login)
# Set IMAGE to use another name, e.g. IMAGE=registry.example.com/netthing:dev.
set -euo pipefail
cd "$(dirname "$0")"
IMAGE=${IMAGE:-ghcr.io/vwillcox/netthing:latest}
declare -A TARGETS=(
  [amd64]=x86_64-unknown-linux-gnu
  [arm64]=aarch64-unknown-linux-gnu
  [armv7]=armv7-unknown-linux-gnueabihf
)
declare -A PLATFORMS=([amd64]=linux/amd64 [arm64]=linux/arm64 [armv7]=linux/arm/v7)

mode=${1:-}
only=${2:-}
arches=()
for arch in amd64 arm64 armv7; do
  if [[ -z "$only" || "${PLATFORMS[$arch]}" == "$only" ]]; then arches+=("$arch"); fi
done
[[ ${#arches[@]} -gt 0 ]] || { echo "unknown platform $only" >&2; exit 1; }

platforms=()
for arch in "${arches[@]}"; do
  target=${TARGETS[$arch]}
  (cd .. && cross build --release --target "$target")
  mkdir -p "bin/$arch"
  cp "../target/$target/release/netthing" "bin/$arch/netthing"
  platforms+=("${PLATFORMS[$arch]}")
done

args=(--platform "$(IFS=,; echo "${platforms[*]}")" -t "$IMAGE" .)
case "$mode" in
  --load) docker buildx build --load "${args[@]}" ;;
  --push) docker buildx build --push "${args[@]}" ;;
  *) docker buildx build "${args[@]}" ;;
esac
