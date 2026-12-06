#!/usr/bin/env bash
# Interactive N71 Kit entry point. All hardware operations use the same backend.
set -u
N71_PROJECT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
N71_BACKEND="$N71_PROJECT_DIR/scripts/n71_backend.py"
N71_PYTHON_BIN="${N71_PYTHON:-python3}"
if ! command -v "$N71_PYTHON_BIN" >/dev/null 2>&1; then
    printf 'Python 3.10 or later is required.\n' >&2
    exit 1
fi
if [ "$#" -gt 0 ]; then
    exec "$N71_PYTHON_BIN" "$N71_BACKEND" "$@"
fi
N71_ECID=""
N71_SESSION="main"
N71_ASSETS="$N71_PROJECT_DIR/work/assets"

run_backend() {
    "$N71_PYTHON_BIN" "$N71_BACKEND" "$@"
    N71_RESULT=$?
    case "$N71_RESULT" in
        3) printf '\nLive boot unconfirmed. Inspect the screen and saved logs.\n' >&2 ;;
        4) printf '\nDCSD captured a kernel panic. Inspect the saved log.\n' >&2 ;;
        0) ;;
        *) printf '\nOperation incomplete (exit %s). State and logs were retained.\n' "$N71_RESULT" >&2 ;;
    esac
    return "$N71_RESULT"
}

select_identity() {
    printf 'Device ECID (decimal or 0x-prefixed; blank reads DFU/recovery): '
    IFS= read -r N71_VALUE || return 1
    if [ -z "$N71_VALUE" ]; then
        N71_VALUE="$(PYTHONPATH="$N71_PROJECT_DIR/scripts${PYTHONPATH:+:$PYTHONPATH}" "$N71_PYTHON_BIN" - <<'PY'
import shutil,sys
from device_identity import identity
try:
    tool=shutil.which('irecovery')
    if not tool:raise ValueError('irecovery is missing')
    print(hex(identity(tool)['ecid']))
except Exception as error:
    print(error,file=sys.stderr)
    raise SystemExit(1)
PY
)" || return 1
    fi
    if ! "$N71_PYTHON_BIN" -c 'import sys; assert int(sys.argv[1],0)>0' "$N71_VALUE" 2>/dev/null; then
        printf 'Invalid ECID.\n' >&2
        return 1
    fi
    N71_ECID="$N71_VALUE"
    printf 'Selected device: %s\n' "$N71_ECID"
}

require_identity() {
    if [ -n "$N71_ECID" ]; then return 0; fi
    select_identity
}

pause_menu() {
    printf '\nPress Return to return to the menu...'
    IFS= read -r N71_UNUSED || exit 0
}

while :; do
    printf '\n==================================================\n'
    printf ' N71 Kit\n Samsung A9 N71AP | iOS 15.8.8 (19H422) -> 16.2 (20C65)\n'
    printf ' Device: %s    Session: %s\n' "${N71_ECID:-not selected}" "$N71_SESSION"
    printf '==================================================\n'
    printf ' 1. Set up pinned tools\n 2. Download / verify native iOS 15.8.8\n'
    printf ' A. Download / verify all official IPSW build inputs\n O. Build N71 system from official IPSWs\n'
    printf ' B. Package a local N71 firmware bundle\n'
    printf ' I. Import a local firmware bundle\n'
    printf ' 3. Build diagnostic and boot assets\n 4. Validate payload and assets\n'
    printf ' 5. Install system volume and Preboot (DFU)\n C. Resume installation (same SSH RAM disk)\n'
    printf ' 6. Boot all components and capture DCSD\n 7. Show session state\n'
    printf ' 8. Select ECID\n 9. Change session\n R. Restore session Preboot backups\n 0. Quit\n\nChoose: '
    IFS= read -r N71_CHOICE || exit 0
    case "$N71_CHOICE" in
        0|q|Q) exit 0 ;;
        1) run_backend setup; pause_menu ;;
        2) run_backend fetch; pause_menu ;;
        a|A) run_backend fetch-official; pause_menu ;;
        o|O) run_backend build-official; pause_menu ;;
        3) run_backend build --assets "$N71_ASSETS"; pause_menu ;;
        4) run_backend check --assets "$N71_ASSETS"; pause_menu ;;
        b|B)
            printf 'N71 candidate directory (blank uses work/candidate): '
            IFS= read -r N71_SOURCE || exit 0
            N71_SOURCE="${N71_SOURCE:-$N71_PROJECT_DIR/work/candidate}"
            printf 'New output .n71fw path: '
            IFS= read -r N71_OUTPUT || exit 0
            run_backend build-firmware --candidate "$N71_SOURCE" --output "$N71_OUTPUT"
            pause_menu ;;
        i|I)
            printf 'Local .n71fw path (imports into work/candidate): '
            IFS= read -r N71_INPUT || exit 0
            run_backend import-firmware --firmware "$N71_INPUT"
            pause_menu ;;
        5|c|C)
            if require_identity; then
                printf '\nInstallation adds a system volume, replaces Preboot files, and may migrate Data.\n'
                printf 'Use only the selected N71AP on native iOS 15.8.8.\n'
                printf 'Continue installation? [Y/N]: '
                IFS= read -r N71_ACK || exit 0
                if [[ "$N71_ACK" =~ ^([Yy]|[Yy][Ee][Ss])$ ]]; then
                    if [ "$N71_CHOICE" = 5 ]; then
                        run_backend install --ecid "$N71_ECID" --session-name "$N71_SESSION" --assets "$N71_ASSETS" --install-ack
                    else
                        run_backend install --ecid "$N71_ECID" --session-name "$N71_SESSION" --assets "$N71_ASSETS" --install-ack --resume-sshrd
                    fi
                else printf 'Installation canceled.\n'; fi
            fi
            pause_menu ;;
        6|7)
            if require_identity; then
                if [ "$N71_CHOICE" = 6 ]; then N71_ACTION=boot; else N71_ACTION=status; fi
                run_backend "$N71_ACTION" --ecid "$N71_ECID" --session-name "$N71_SESSION" --assets "$N71_ASSETS"
            fi
            pause_menu ;;
        8) select_identity; pause_menu ;;
        9)
            printf 'Session name (letters, digits, underscores or hyphens): '
            IFS= read -r N71_VALUE || exit 0
            case "$N71_VALUE" in
                ''|*[!a-zA-Z0-9_-]*) printf 'Invalid session name.\n' ;;
                *) N71_SESSION="$N71_VALUE" ;;
            esac
            ;;
        r|R)
            if require_identity; then
                printf 'Restore only this sessions Preboot backups (not Data)? [Y/N]: '
                IFS= read -r N71_ACK || exit 0
                if [[ "$N71_ACK" =~ ^([Yy]|[Yy][Ee][Ss])$ ]]; then
                    run_backend rollback --ecid "$N71_ECID" --session-name "$N71_SESSION" --assets "$N71_ASSETS" --install-ack
                fi
            fi
            pause_menu ;;
        *) printf 'Unknown option.\n' ;;
    esac
done
