#!/bin/bash
set -euo pipefail
repo_dir=$(cd "$(dirname "$0")/.." && pwd)
test_root=$(mktemp -d "${TMPDIR:-/tmp}/ax88179-package-test.XXXXXX")
trap 'rm -rf "$test_root"' EXIT
version=$(cat "$repo_dir/VERSION")
name="AX88179-macOS-Driver-$version"
make -C "$repo_dir" package
(cd "$repo_dir/dist" && shasum -a 256 -c "$name.zip.sha256")
ditto -x -k "$repo_dir/dist/$name.zip" "$test_root"
package="$test_root/$name"
[[ -x "$package/ax88179_driver" && -x "$package/Install.command" && -x "$package/Uninstall.command" ]]
[[ -f "$package/tools/service.sh" && -f "$package/services/local.ax88179.driver.plist" ]]
[[ ! -e "$package/ax88179_driver.c" && ! -e "$package/Makefile" ]]
(cd "$package" && shasum -a 256 -c SHA256SUMS)
codesign --verify --strict --all-architectures "$package/ax88179_driver"
[[ $("$package/ax88179_driver" --version) == "ax88179_driver $version (experimental)" ]]

# Exercise both downloaded entry points with no compiler and no administrator changes.
mkdir "$test_root/mock"
export AX88179_TEST_EVENTS="$test_root/events"
cat > "$test_root/mock/make" <<'MOCK'
#!/bin/bash
echo 'Compiler unexpectedly requested' >&2
exit 99
MOCK
cat > "$test_root/mock/sudo" <<'MOCK'
#!/bin/bash
exec "$@"
MOCK
cat > "$package/tools/service.sh" <<'MOCK'
#!/bin/bash
printf '%s\n' "$1" >> "$AX88179_TEST_EVENTS"
MOCK
chmod +x "$test_root/mock/make" "$test_root/mock/sudo"
PATH="$test_root/mock:/usr/bin:/bin:/usr/sbin:/sbin" bash "$package/Install.command" </dev/null
PATH="$test_root/mock:/usr/bin:/bin:/usr/sbin:/sbin" bash "$package/Uninstall.command" </dev/null
[[ $(cat "$AX88179_TEST_EVENTS") == $'install\nuninstall' ]]
echo 'Universal package, signatures, checksums, and compiler-free entry points passed.'
