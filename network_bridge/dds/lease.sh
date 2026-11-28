#!/bin/bash
# Temporary per-Router lease. No installed service or remote Python.
set -u
umask 077
work=${1-}
[[ "$work" =~ ^/tmp/nb-[A-Za-z0-9]+$ && -d "$work" && ! -L "$work" && -O "$work" ]] || exit 2
cd -- "$work" || exit 2
[[ -f router.AppImage && -f router.yaml && ! -L router.AppImage && ! -L router.yaml ]] || exit 2
mkdir -m 700 tmp || exit 2
export APPIMAGE_EXTRACT_AND_RUN=1 TMPDIR="$work/tmp"
pid=''
start=''
owned_group() {
  local raw
  local -a f
  [[ -n "$pid" && -r "/proc/$pid/stat" ]] || return 1
  IFS= read -r raw <"/proc/$pid/stat" || return 1
  read -ra f <<<"${raw##*) }"
  [[ ${f[2]-} == "$pid" && ${f[19]-} == "$start" ]]
}
cleanup() {
  trap - EXIT TERM INT HUP
  local i entry raw exe native=''
  local -a fields
  if owned_group; then
    # Let AppImage reap its own native Router before terminating the wrapper.
    for entry in /proc/[0-9]*; do
      [[ -r "$entry/stat" ]] || continue
      IFS= read -r raw <"$entry/stat" 2>/dev/null || continue
      read -ra fields <<<"${raw##*) }"
      [[ ${fields[2]-} == "$pid" ]] || continue
      exe=$(readlink "$entry/exe" 2>/dev/null) || continue
      [[ "$exe" == "$work"/tmp/appimage_extracted_*/usr/bin/ddsrouter ]] || continue
      native=${entry##*/}
      break
    done
    if [[ -n "$native" ]] && owned_group; then
      kill -TERM -- "$native" 2>/dev/null || true
      for ((i = 0; i < 40; i++)); do
        owned_group || break
        sleep .1
      done
    fi
    if owned_group; then
      kill -TERM -- "-$pid" 2>/dev/null || true
    fi
    for ((i = 0; i < 50; i++)); do
      kill -0 -- "-$pid" 2>/dev/null || break
      sleep .1
    done
    if owned_group; then
      kill -KILL -- "-$pid" 2>/dev/null || true
    fi
  fi
  if [[ -n "$pid" ]]; then
    wait "$pid" 2>/dev/null || true
    if kill -0 -- "-$pid" 2>/dev/null; then
      printf '%s\n' 'NB_CLEANUP pending'
      return 1
    fi
  fi
  shopt -s nullglob dotglob
  for entry in "$work"/tmp/*; do
    if [[ -d "$entry" && ! -L "$entry" && -O "$entry" && ${entry##*/} =~ ^appimage_extracted_[a-f0-9]+$ ]]; then
      rm -r -- "$entry" || return 1
    else
      printf '%s\n' 'NB_CLEANUP pending'
      return 1
    fi
  done
  if rmdir -- "$work/tmp" && rm -- "$work/router.AppImage" "$work/router.yaml" "$work/lease.sh" && cd / && rmdir -- "$work"; then
    printf '%s\n' 'NB_CLEANUP confirmed'
  else
    printf '%s\n' 'NB_CLEANUP pending'
    return 1
  fi
}
trap cleanup EXIT
trap 'exit 1' TERM INT HUP
/usr/bin/setsid -- "$work/router.AppImage" -c "$work/router.yaml" </dev/null &
pid=$!
for ((i = 0; i < 30; i++)); do
  if [[ -r "/proc/$pid/stat" ]]; then
    IFS= read -r raw <"/proc/$pid/stat" || exit 1
    read -ra fields <<<"${raw##*) }"
    if [[ ${fields[2]-} == "$pid" ]]; then
      start=${fields[19]}
      break
    fi
  fi
  sleep .05
done
owned_group || exit 1
printf 'NB_OWNER %s %s %s\n' "$pid" "$start" "$(cat /proc/sys/kernel/random/boot_id)"
while owned_group; do
  if ! IFS= read -r -t 20 line; then
    exit 0
  fi
  case "$line" in
    HEARTBEAT) ;;
    STOP) exit 0 ;;
    *) exit 1 ;;
  esac
done
exit 1
