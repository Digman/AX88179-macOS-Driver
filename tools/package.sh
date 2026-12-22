#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
repo_dir=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_dir"
version=$(cat VERSION)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Invalid VERSION.' >&2; exit 1; }
name="AX88179-macOS-Driver-$version"
stage=$(mktemp -d "${TMPDIR:-/tmp}/ax88179-package.XXXXXX")
trap 'rm -rf "$stage"' EXIT
package="$stage/$name"
mkdir -p "$package/tools" "$package/services" dist
lipo ax88179_driver -verify_arch arm64
lipo ax88179_driver -verify_arch x86_64
xcrun vtool -show-build ax88179_driver | awk '/minos/ { if ($2 != "14.0") exit 1; count++ } END { if (count != 2) exit 1 }'
cp ax88179_driver Install.command Uninstall.command README.md LICENSE VERSION "$package/"
cp tools/service.sh "$package/tools/"
cp services/local.ax88179.driver.plist "$package/services/"
chmod 755 "$package/ax88179_driver" "$package/Install.command" "$package/Uninstall.command"
codesign --force --sign - --timestamp=none "$package/ax88179_driver"
codesign --verify --strict --all-architectures "$package/ax88179_driver"
commit=$(git rev-parse --verify HEAD 2>/dev/null || echo unknown)
if [[ $commit != unknown ]] && ! git diff --quiet --ignore-submodules HEAD 2>/dev/null; then commit="$commit-dirty"; fi
printf 'Version: %s\nLocal commit: %s\nUpstream: osxdoc/Edimax_EU-4308_macos v0.1.2 (11a8ccf8852e8d051c88a96fb1b221c635b52a34)\nArchitectures: arm64 x86_64\nMinimum macOS: 14.0\nSigning: ad-hoc; no Developer ID or notarization\n' "$version" "$commit" > "$package/BUILD.txt"
(
    cd "$package"
    shasum -a 256 ax88179_driver Install.command Uninstall.command tools/service.sh services/*.plist README.md LICENSE VERSION BUILD.txt > SHA256SUMS
)
ditto -c -k --keepParent --norsrc --noextattr "$package" "dist/$name.zip"
(cd dist && shasum -a 256 "$name.zip" > "$name.zip.sha256")
echo "Created dist/$name.zip and dist/$name.zip.sha256"
