#!/usr/bin/env bash
# =============================================================================
#  DreamNodes Control — progress reporter
#
#  Usage: bash reporter.sh /path/to/report.env <installer PID>
#  report.env sets REPORT_URL, REPORT_TOKEN and LOG.
#
#  Sends new output from the installer log back to the control panel every few
#  seconds, until the installer has exited and everything has been delivered.
#  Works with curl or wget (curl is installed by the installer early on).
#  Removes its own folder (which holds the report token) when it is done.
# =============================================================================
set -u
ENVF="$1"
PID="$2"
# shellcheck source=/dev/null
source "$ENVF"
DIR="$(cd "$(dirname "$ENVF")" && pwd)"
TMP="$DIR/chunk"
OFF=0
FAILS=0
CHUNK=200000

send() {   # send <done 0|1> — POST the bytes in $TMP, print the response body
  local url="${REPORT_URL}?offset=${OFF}&done=$1"
  if command -v curl >/dev/null 2>&1; then
    curl -sS -m 150 -X POST \
      -H "Authorization: Bearer ${REPORT_TOKEN}" -H 'Content-Type: application/octet-stream' \
      --data-binary "@${TMP}" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 150 -O - \
      --header="Authorization: Bearer ${REPORT_TOKEN}" --header='Content-Type: application/octet-stream' \
      --post-file="$TMP" "$url"
  else
    return 1
  fi
}

sleep 3
while :; do
  alive=0
  kill -0 "$PID" 2>/dev/null && alive=1
  size="$(stat -c %s "$LOG" 2>/dev/null || echo 0)"

  if (( size > OFF || alive == 0 )); then
    tail -c +"$((OFF + 1))" "$LOG" 2>/dev/null | head -c "$CHUNK" > "$TMP"
    sent="$(stat -c %s "$TMP" 2>/dev/null || echo 0)"
    done_flag=0
    (( alive == 0 && OFF + sent >= size )) && done_flag=1

    if resp="$(send "$done_flag" 2>/dev/null)" && [[ "$resp" =~ \"next\":([0-9]+) ]]; then
      OFF="${BASH_REMATCH[1]}"
      FAILS=0
      [[ "$resp" == *'"finished":true'* ]] && break
      (( OFF < size )) && continue   # more waiting — send it straight away
    else
      FAILS=$((FAILS + 1))
      (( FAILS > 600 )) && break     # ~30 minutes without reaching the panel
    fi
  fi
  sleep 3
done

rm -rf "$DIR"
