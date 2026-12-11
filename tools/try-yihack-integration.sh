#!/usr/bin/env bash
# Try the yi-hack TLS_BRIDGE integration (pull request Sthroos:yi-tls-bridge on
# roleoroleo/yi-hack-MStar) on a camera running yi-hack 0.5.8, without building
# a firmware image. Run from this repository's root on Linux/WSL.
#
#   tools/try-yihack-integration.sh [--reboot] <camera-ip>
#   tools/try-yihack-integration.sh --undo [--reboot] <camera-ip>
#
# What it does:
#   - downloads the PR's diff from GitHub and applies the script changes to the
#     camera's own copies (cloudAPI wrapper, system.sh, system_init.sh,
#     check_conf.sh, fw_upgrade.sh); stops before touching the camera if a
#     change does not apply
#   - copies the new files (script/yi-tls-bridge.sh, share/yi-tls-bridge/) and
#     dist/yi-tls-bridge-armhf as /home/yi-hack/bin/yi-tls-bridge
#   - disables the SD-card install from install.sh (its startup.sh line)
#   - keeps the camera's original files in ./backup-yihack-<ip>/ for --undo
# The web UI toggle is not copied (the camera's HTML is minified); TLS_BRIDGE=yes
# is added to system.conf by check_conf.sh at boot.
set -euo pipefail

UNDO=0
REBOOT=0
while [[ $# -gt 1 ]]; do
    case "$1" in
        --undo) UNDO=1 ;;
        --reboot) REBOOT=1 ;;
        *) break ;;
    esac
    shift
done
CAM="${1:?usage: tools/try-yihack-integration.sh [--undo] [--reboot] <camera-ip>}"

HERE="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$HERE/dist/yi-tls-bridge-armhf"
DIFF_URL="https://github.com/roleoroleo/yi-hack-MStar/compare/master...Sthroos:yi-tls-bridge.diff"
BACKUP="$HERE/backup-yihack-$CAM"
SDHOOK=/tmp/sd/yi-hack/startup.sh
OLDSTART=/tmp/sd/yi-hack/yi-tls-bridge/start.sh

# repo path -> camera path, for files the PR changes
PATCHED="
src/static/static/home/yi-hack/bin/cloudAPI=/home/yi-hack/bin/cloudAPI
src/static/static/home/yi-hack/script/system.sh=/home/yi-hack/script/system.sh
src/static/static/home/yi-hack/script/system_init.sh=/home/yi-hack/script/system_init.sh
src/static/static/home/yi-hack/script/check_conf.sh=/home/yi-hack/script/check_conf.sh
src/www/httpd/cgi-bin/fw_upgrade.sh=/home/yi-hack/www/cgi-bin/fw_upgrade.sh
"

die() { echo "error: $*" >&2; exit 1; }
for t in ssh curl git; do command -v "$t" >/dev/null || die "$t not installed"; done

CTL="$(mktemp -u /tmp/yi-try-ssh.XXXXXX)"
SSH=(ssh -o ConnectTimeout=10 -o ControlMaster=auto -o ControlPath="$CTL" -o ControlPersist=120 "root@$CAM")
cleanup() { ssh -o ControlPath="$CTL" -O exit "root@$CAM" 2>/dev/null || true; }
trap cleanup EXIT

push() {  # local remote mode
    "${SSH[@]}" "cat > '$2.new' && chmod $3 '$2.new' && mv '$2.new' '$2'" < "$1"
}

reboot_or_hint() {
    if [[ $REBOOT -eq 1 ]]; then
        echo "== rebooting"
        "${SSH[@]}" "sync; reboot -f" || true
    else
        echo "== done; reboot the camera to activate: ssh root@$CAM 'sync; reboot -f'"
    fi
}

echo "== connecting to $CAM"
"${SSH[@]}" true || die "cannot ssh to root@$CAM"

if [[ $UNDO -eq 1 ]]; then
    [[ -d "$BACKUP" ]] || die "no backup in $BACKUP"
    echo "== restoring original files"
    while IFS='=' read -r src dst; do
        [[ -n "$src" ]] || continue
        [[ -f "$BACKUP/${src##*/}" ]] || continue
        push "$BACKUP/${src##*/}" "$dst" 755
        echo "   $dst"
    done <<< "$PATCHED"
    for f in "$BACKUP"/ca/*; do
        [[ -e "$f" ]] || continue
        push "$f" "/home/app/ca/${f##*/}" 644
    done
    "${SSH[@]}" "rm -f /home/yi-hack/script/yi-tls-bridge.sh /home/yi-hack/bin/yi-tls-bridge; \
      rm -rf /home/yi-hack/share/yi-tls-bridge /home/yi-hack/etc/yi-tls-bridge; rmdir /home/yi-hack/share 2>/dev/null; \
      [ -f $SDHOOK ] && sed -i 's|^# *\($OLDSTART\)|\1|' $SDHOOK; \
      sed -i '/^TLS_BRIDGE=/d' /home/yi-hack/etc/system.conf; sync"
    echo "   CA bundles restored, new files removed, SD-card install enabled again"
    mv "$BACKUP" "$BACKUP.undone-$(date +%Y%m%d-%H%M%S)"
    reboot_or_hint
    exit 0
fi

[[ -x "$BIN" ]] || die "$BIN missing"
VER="$("${SSH[@]}" cat /home/yi-hack/version)"
[[ "$VER" == "0.5.8" ]] || die "camera runs yi-hack $VER; this test expects 0.5.8"
"${SSH[@]}" "grep -q '^DISABLE_CLOUD=yes' /home/yi-hack/etc/system.conf" && die "DISABLE_CLOUD=yes on the camera"
FREE_KB="$("${SSH[@]}" "df -k /home | sed -n 2p" | awk '{print $4}')"
[[ "$FREE_KB" -gt 1000 ]] || die "only ${FREE_KB} KB free on /home (need ~700 KB)"
[[ -d "$BACKUP" ]] && die "$BACKUP exists: already applied? Use --undo first"

WORK="$(mktemp -d)"
trap 'cleanup; rm -rf "$WORK"' EXIT
echo "== downloading the PR diff"
curl -fsSL --max-time 60 "$DIFF_URL" -o "$WORK/pr.diff" || die "could not download $DIFF_URL"

echo "== fetching the camera's current files"
mkdir -p "$WORK/tree" "$BACKUP.tmp"
INCLUDES=()
while IFS='=' read -r src dst; do
    [[ -n "$src" ]] || continue
    mkdir -p "$WORK/tree/$(dirname "$src")"
    "${SSH[@]}" "cat '$dst'" < /dev/null > "$WORK/tree/$src" || die "cannot read $dst"
    chmod 755 "$WORK/tree/$src"
    cp "$WORK/tree/$src" "$BACKUP.tmp/${src##*/}"
    INCLUDES+=(--include="$src")
done <<< "$PATCHED"
# cloudAPI's CA bundles as they are now (with the SD-card install's CA), for --undo
mkdir -p "$BACKUP.tmp/ca"
for f in gd_bundle-g2-g1.crt gd_bundle-g2-g1.crt.orig ca.crt ca.crt.orig; do
    "${SSH[@]}" "[ -f /home/app/ca/$f ] && cat /home/app/ca/$f" < /dev/null > "$BACKUP.tmp/ca/$f" || rm -f "$BACKUP.tmp/ca/$f"
done
INCLUDES+=(--include='src/static/static/home/yi-hack/script/yi-tls-bridge.sh'
           --include='src/static/static/home/yi-hack/share/yi-tls-bridge/*')

echo "== applying the PR's changes"
(cd "$WORK/tree" && git apply --check "${INCLUDES[@]}" "$WORK/pr.diff") \
    || { rm -rf "$BACKUP.tmp"; die "the PR does not apply to this camera's files; nothing was changed"; }
(cd "$WORK/tree" && git apply "${INCLUDES[@]}" "$WORK/pr.diff")
mv "$BACKUP.tmp" "$BACKUP"
echo "   originals saved in $BACKUP"

echo "== copying to the camera"
while IFS='=' read -r src dst; do
    [[ -n "$src" ]] || continue
    push "$WORK/tree/$src" "$dst" 755
    echo "   $dst"
done <<< "$PATCHED"
S="$WORK/tree/src/static/static/home/yi-hack"
"${SSH[@]}" "mkdir -p /home/yi-hack/share/yi-tls-bridge"
push "$S/script/yi-tls-bridge.sh" /home/yi-hack/script/yi-tls-bridge.sh 755
for f in "$S"/share/yi-tls-bridge/*; do
    push "$f" "/home/yi-hack/share/yi-tls-bridge/${f##*/}" 644
done
push "$BIN" /home/yi-hack/bin/yi-tls-bridge 755
echo "   /home/yi-hack/script/yi-tls-bridge.sh, share/yi-tls-bridge/, bin/yi-tls-bridge"

echo "== disabling the SD-card install (install.sh)"
"${SSH[@]}" "[ -f $SDHOOK ] && sed -i 's|^\($OLDSTART\)|# \1|' $SDHOOK; sync"

cat <<EOF
== after the reboot, check:
   ssh root@$CAM 'tail -n 5 /tmp/yi-tls-bridge.log; ls -l /home/yi-hack/etc/yi-tls-bridge; ls -l /home/yi-hack/bin/cloudAPI_real'
     expect: "genkeys" and "relayed" events, three key files, link count 2 on cloudAPI_real
   curl -s 'http://$CAM/cgi-bin/fw_upgrade.sh?get=info'
     expect: "latest_fw" with a version number (verified download from GitHub)
   then the Yi app over 4G.
   Undo: tools/try-yihack-integration.sh --undo --reboot $CAM
EOF
reboot_or_hint
