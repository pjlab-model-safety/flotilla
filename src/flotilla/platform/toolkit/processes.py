"""Ending every process in an instance but the backend's own, the way a container's stop ends them all."""

from __future__ import annotations

import math

from flotilla.platform.toolkit.sandbox_root import BUSYBOX

#: Seconds between two sweeps of the process table.
ROUND_S = 0.2

#: Sweeps a process gets to end after the kill before the stop is declared unconfirmed.
KILL_ROUNDS = 50

#: The `own` pattern of a backend with nothing of its own in an instance but PID 1: no command line is empty.
SPARE_NONE = "^$"

#: How much longer than the grace period a stop's own bound is: the sweeps after the kill, and the round trip.
STOP_MARGIN_S = 30.0

#: Runs inside an instance through its BusyBox: `$0` is that BusyBox; `$1` the sweeps `signal` is given before
#: `KILL`, `$2` the signal, `$3` an extended regular expression over the command lines of the backend's own
#: processes, `$4` the seconds between two sweeps and `$5` the sweeps a process gets to end after the kill. Ends
#: every other process but PID 1 and this command's own chain, whatever session it moved to, and prints how many
#: it ended; exits 1 naming what outlived the kill. `PROC` is the process table, `/proc`.
CLEAR_PROCESSES = r"""set -u
proc=${PROC:-/proc}; self=$$; rounds=$1; sig=$2; own=$3; round=$4; kill_rounds=$5; bb=$0
ancestors=" 1 "; p=$self
while [ "$p" -gt 1 ] 2>/dev/null; do
  ancestors="$ancestors$p "
  p=$("$bb" sed 's/.*) //' "$proc/$p/stat" 2>/dev/null | "$bb" cut -d' ' -f2)
done
n=0; sent=0; ended=" "; count=0
while :; do
  targets=""
  for d in "$proc"/[0-9]*; do
    pid=${d##*/}
    case "$ancestors" in *" $pid "*) continue ;; esac
    cmd=$("$bb" tr '\0' ' ' < "$d/cmdline" 2>/dev/null) || continue
    cmd=${cmd% }  # the last argument's NUL
    [ -n "$cmd" ] || continue
    printf '%s\n' "$cmd" | "$bb" grep -Eq -- "$own" && continue
    targets="$targets $pid"
  done
  [ -z "$targets" ] && { echo "ended $count"; exit 0; }
  set -- $targets
  if [ "$sent" = 0 ]; then
    kill -"$sig" "$@" 2>/dev/null; sent=1
  elif [ "$n" -ge "$rounds" ]; then
    kill -KILL "$@" 2>/dev/null
  fi
  for pid in "$@"; do
    case "$ended" in *" $pid "*) ;; *) ended="$ended$pid "; count=$((count + 1)) ;; esac
  done
  [ "$n" -ge $((rounds + kill_rounds)) ] && { echo "outlived the kill:$targets"; exit 1; }
  "$bb" sleep "$round"
  n=$((n + 1))
done"""


def signal_name(signal: str) -> str:
    """`SIGTERM`, `TERM` or `15` as BusyBox `kill` takes it."""
    name = signal.strip().upper()
    return name[3:] if name.startswith("SIG") else name


def clear_argv(*, busybox: str, signal: str, grace_s: float, own: str) -> tuple[str, ...]:
    """The argv that runs `CLEAR_PROCESSES` in an instance: through the instance's BusyBox, `busybox` being the
    path `$0` names and `argv[0]` the logical one every backend maps to it; `signal` first, `KILL` once `grace_s`
    has passed, then `KILL_ROUNDS` sweeps to end; `own` is spared. A stop's own bound should exceed that."""
    rounds = max(1, math.ceil(grace_s / ROUND_S))
    return (
        BUSYBOX,
        "sh",
        "-c",
        CLEAR_PROCESSES,
        busybox,
        str(rounds),
        signal_name(signal),
        own,
        f"{ROUND_S}",
        str(KILL_ROUNDS),
    )
