#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
trap 'echo "Uninstallation failed. See the error above." >&2; if [[ -t 0 ]]; then read -r -p "Press Enter to close..."; fi' ERR

if [[ -f ax88179_driver.c && ! -x ax88179_driver && ! -x /Library/PrivilegedHelperTools/ax88179_driver ]]; then
    make ax88179_driver
fi
sudo /bin/bash tools/service.sh uninstall
if [[ -t 0 ]]; then read -r -p 'Press Enter to close...'; fi
