#!/bin/bash
# Athar Live capture helper (stage 2). YOU run this yourself, in its own terminal:
#
#   bash scripts/live_capture.sh --dry-run --interface en0   # shows what it would do: no sudo, nothing captured
#   sudo bash scripts/live_capture.sh                        # asks for the interface, then captures
#
# What it does: runs tcpdump on ONE interface, capturing only this Mac's own traffic (-p: never promiscuous,
# never monitor mode), IP only, into 30-second files in samples/live/capture/, owned by you so the app can read
# them without elevated rights. It stops on Ctrl+C or when a size cap is reached, and deletes the last,
# unfinished file.
#
# Separation: the Athar app never starts, signals or stops this script, and this script never reads .env or
# any app file. They share only the folder samples/live/capture/.
#
# Other options:
#   --interface NAME     skip the interface question (letters, digits and dots only, e.g. en0)
#   --file-cap-mb N      stop when one file passes N MB (1 to 25, default 20; the app refuses windows over 25 MB)
#   --total-cap-mb N     stop when the folder passes N MB (10 to 5000, default 200)
#   --check-caps DIR     print whether DIR is under the caps and exit (used by the tests; no capture)
set -u
umask 077   # files and folders readable by their owner only

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$(cd "$HERE/.." && pwd)/samples/live/capture"
ROTATE_SECONDS=30
FILE_CAP_MB=20
TOTAL_CAP_MB=200
FILTER="ip or ip6"
NAME_PATTERN="athar_%Y%m%d_%H%M%S.pcap"   # names sort in time order, which the app relies on
DRY_RUN=0
IFACE=""
CHECK_DIR=""

notice() {
  cat <<'EOF'
================================================================================
 Athar Live capture helper: read this first
================================================================================
 - Capture only networks you own or are allowed to monitor.
 - Do not run this on a network where other people's traffic could appear.
 - Never run it on work, client or shared networks.
 - It captures only this Mac's own traffic on one interface (tcpdump -p): no
   promiscuous mode, no monitor mode, IP traffic only.
 - The details of captured traffic, such as host addresses and DNS names, are
   sent to the Claude API if you investigate a window in Athar.
 - Files go to samples/live/capture/ (git-ignored). Stop with Ctrl+C.
================================================================================
EOF
}

refuse_mode() {
  echo "Refused: '$1' asks for promiscuous or monitor mode, which can capture other devices' traffic." >&2
  echo "This helper only ever captures this Mac's own traffic (tcpdump -p)." >&2
  exit 3
}

usage() { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; }

is_int() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }

# ---- arguments ---------------------------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --interface) shift; IFACE="${1:-}"; [ -n "$IFACE" ] || { echo "error: --interface needs a name (for example en0)" >&2; exit 2; } ;;
    --file-cap-mb) shift; FILE_CAP_MB="${1:-}" ;;
    --total-cap-mb) shift; TOTAL_CAP_MB="${1:-}" ;;
    --check-caps) shift; CHECK_DIR="${1:-}" ;;
    -h|--help) usage; exit 0 ;;
    -I|--monitor|--monitor-mode|--rfmon) refuse_mode "$1" ;;
    *)
      if printf '%s' "$1" | grep -qiE 'monitor|promisc|rfmon'; then refuse_mode "$1"; fi
      echo "error: unknown option '$1' (see --help)" >&2
      exit 2 ;;
  esac
  shift
done

if ! is_int "$FILE_CAP_MB" || [ "$FILE_CAP_MB" -lt 1 ] || [ "$FILE_CAP_MB" -gt 25 ]; then
  echo "error: --file-cap-mb must be a whole number from 1 to 25" >&2; exit 2
fi
if ! is_int "$TOTAL_CAP_MB" || [ "$TOTAL_CAP_MB" -lt 10 ] || [ "$TOTAL_CAP_MB" -gt 5000 ] || [ "$TOTAL_CAP_MB" -lt "$FILE_CAP_MB" ]; then
  echo "error: --total-cap-mb must be a whole number from 10 to 5000, and at least the file cap" >&2; exit 2
fi
valid_iface() { printf '%s' "$1" | grep -qE '^[A-Za-z0-9.]{1,15}$'; }
if [ -n "$IFACE" ] && ! valid_iface "$IFACE"; then
  echo "error: the interface name must be letters, digits and dots only (for example en0)" >&2; exit 2
fi

# ---- the size caps ----------------------------------------------------------------------------------------
# Prints one line and returns 0 if the folder is under both caps, 1 if a cap is reached.
caps_status() {
  local dir="$1" big total_kb
  big="$(find "$dir" -maxdepth 1 -type f -name '*.pcap' -size +"$((FILE_CAP_MB * 1024))"k 2>/dev/null | head -n 1)"
  if [ -n "$big" ]; then
    echo "file cap reached: $(basename "$big") is over $FILE_CAP_MB MB"; return 1
  fi
  total_kb="$(du -sk "$dir" 2>/dev/null | cut -f1)"
  total_kb="${total_kb:-0}"
  if [ "$total_kb" -gt "$((TOTAL_CAP_MB * 1024))" ]; then
    echo "folder cap reached: the folder holds $((total_kb / 1024)) MB, over $TOTAL_CAP_MB MB"; return 1
  fi
  echo "under the caps: $((total_kb / 1024)) MB of $TOTAL_CAP_MB MB in the folder, no file over $FILE_CAP_MB MB"
  return 0
}

if [ -n "$CHECK_DIR" ]; then
  [ -d "$CHECK_DIR" ] || { echo "error: no such folder: $CHECK_DIR" >&2; exit 2; }
  caps_status "$CHECK_DIR"; exit $?
fi

# ---- the command --------------------------------------------------------------------------------------------
RUN_AS="${SUDO_USER:-$(id -un)}"
build_command() {
  # -p: not promiscuous (only this Mac's traffic)   -n: no name lookups (the helper adds no DNS traffic)
  # -U: write each packet at once (the app's "quiet for 35 s" rule relies on it)
  # -G: a new file every 30 s   -Z: drop root and write the files as you, so the app can read them
  CMD=(tcpdump -p -n -U -i "$1" -G "$ROTATE_SECONDS" -w "$OUT_DIR/$NAME_PATTERN" -Z "$RUN_AS" "$FILTER")
}
show_plan() {
  echo "Command : $(printf '%q ' "${CMD[@]}")"
  echo "Folder  : $OUT_DIR"
  echo "Caps    : stop when one file passes $FILE_CAP_MB MB or the folder passes $TOTAL_CAP_MB MB"
  echo "Stop    : press Ctrl+C in this terminal (the last, unfinished file is deleted)"
}

if [ "$DRY_RUN" -eq 1 ]; then
  notice
  echo "Dry run: nothing is captured and nothing is written."
  echo "Interfaces (tcpdump -D):"
  tcpdump -D 2>/dev/null | sed 's/^/  /' || ifconfig -l
  build_command "${IFACE:-<interface>}"
  show_plan
  exit 0
fi

# ---- a real capture: root, the notice, the interface ------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
  echo "error: capturing needs root. Run: sudo bash scripts/live_capture.sh   (or --dry-run to look first)" >&2
  exit 1
fi
if [ -z "${SUDO_USER:-}" ] || [ "$SUDO_USER" = "root" ]; then
  echo "error: run it with sudo from your own account, so the files can belong to you." >&2
  exit 1
fi

notice
printf 'Type "yes" to continue: '
read -r ANSWER
[ "$ANSWER" = "yes" ] || { echo "Not started."; exit 1; }

if [ -z "$IFACE" ]; then
  echo "Interfaces (tcpdump -D):"
  tcpdump -D 2>/dev/null | sed 's/^/  /' || ifconfig -l
  printf 'Interface to capture on (for example en0): '
  read -r IFACE
  valid_iface "$IFACE" || { echo "error: not a valid interface name" >&2; exit 2; }
fi

mkdir -p "$OUT_DIR"
for d in "$(dirname "$OUT_DIR")" "$OUT_DIR"; do chown "$RUN_AS" "$d"; chmod 700 "$d"; done
build_command "$IFACE"
show_plan

PID=""
stop() {
  trap - INT TERM
  echo
  echo "Stopping: $1"
  # TERM, not INT: a background job in a script ignores Ctrl+C's INT, so tcpdump would never see it.
  [ -n "$PID" ] && kill -TERM "$PID" 2>/dev/null
  [ -n "$PID" ] && wait "$PID" 2>/dev/null
  last="$(ls -t "$OUT_DIR"/athar_*.pcap 2>/dev/null | head -n 1)"
  if [ -n "$last" ]; then
    rm -f "$last" && echo "Deleted the unfinished file $(basename "$last")."
  fi
  echo "Capture stopped. Files are in $OUT_DIR"
  exit 0
}
trap 'stop "Ctrl+C pressed"' INT TERM

"${CMD[@]}" &
PID=$!
echo "Capturing (tcpdump process $PID). Press Ctrl+C to stop."
while kill -0 "$PID" 2>/dev/null; do
  sleep 2
  if ! status="$(caps_status "$OUT_DIR")"; then
    stop "$status"
  fi
done
wait "$PID"
echo "tcpdump ended by itself (exit code $?). Check the messages above." >&2
exit 1
