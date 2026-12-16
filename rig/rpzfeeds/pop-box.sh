#!/bin/sh
# pop-box.sh start|stop|status|restart
#
# Runs the RPZ feeds rig's box: fake-edm on 127.0.0.1:8445 and pop, with DNS
# on 127.0.0.1:5354 serving rpz.pop.test. and fed by three RPZ feeds.
#
# Required for start, each as host:port ("192.0.2.1:53", "[2001:db8::1]:53"):
#   FEED1_UPSTREAM   the primary pop transfers feed1.rpz.test. from
#   FEED2_UPSTREAM   the primary pop transfers feed2.rpz.test. from
#   FEED3_UPSTREAM   the primary pop transfers feed3.rpz.test. from
#   POP_RIG_ALLOW_ETC=1
#                    pop reads its configuration from /etc/dnstapir and
#                    nowhere else. start writes it there only with this set,
#                    and only if the directory is absent, empty or marked as
#                    the rig's (.rig-generated), as pop's Go rig does.
# Optional:
#   POP_BOX_VAR      logs, serial cache, certificates, pids (default: var
#                    next to this script)
#   POP_BINARY, FAKE_EDM_BINARY, RIG_CERTS_BINARY
#                    default: out/ in this repository (make rpzfeeds)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
var=${POP_BOX_VAR:-$here/var}
pop_bin=${POP_BINARY:-$repo/out/dnstapir-pop}
edm_bin=${FAKE_EDM_BINARY:-$repo/out/fake-edm}
certs_bin=${RIG_CERTS_BINARY:-$repo/out/rig-certs}
etc=/etc/dnstapir
marker=.rig-generated
edm_pid=$var/run/fake-edm.pid
pop_pid=$var/run/dnstapir-pop.pid

die() {
	echo "pop-box.sh: $*" >&2
	exit 1
}

running() { # pidfile
	[ -s "$1" ] && kill -0 "$(cat "$1")" 2>/dev/null
}

check() {
	for v in FEED1_UPSTREAM FEED2_UPSTREAM FEED3_UPSTREAM; do
		eval "val=\${$v:-}"
		[ -n "$val" ] || die "$v is not set (host:port of the primary for that feed)"
	done
	[ "${POP_RIG_ALLOW_ETC:-}" = 1 ] ||
		die "start writes pop's configuration to $etc; set POP_RIG_ALLOW_ETC=1 on a machine where that is fine"
	if [ -d "$etc" ] && [ -n "$(ls -A "$etc")" ] && [ ! -e "$etc/$marker" ]; then
		die "$etc holds files the rig did not write ($(ls -A "$etc" | tr '\n' ' ')); move them away first"
	fi
	for b in "$pop_bin" "$edm_bin" "$certs_bin"; do
		[ -x "$b" ] || die "$b not found; run 'make rpzfeeds' in $repo"
	done
}

install_config() {
	mkdir -p "$etc" "$var/log" "$var/cache" "$var/run"
	echo "Written by rig/rpzfeeds/pop-box.sh. Safe to delete." >"$etc/$marker"
	key=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
	for f in "$here"/dnstapir/*.yaml; do
		sed -e "s|@VAR@|$var|g" -e "s|@APIKEY@|$key|g" \
			-e "s|@FEED1_UPSTREAM@|$FEED1_UPSTREAM|g" \
			-e "s|@FEED2_UPSTREAM@|$FEED2_UPSTREAM|g" \
			-e "s|@FEED3_UPSTREAM@|$FEED3_UPSTREAM|g" \
			"$f" >"$etc/$(basename "$f")"
	done
	chmod 600 "$etc/dnstapir-pop.yaml"
	"$certs_bin" -dir "$var"
}

start() {
	check
	install_config
	if running "$edm_pid"; then
		echo "fake-edm already running, pid $(cat "$edm_pid")"
	else
		nohup "$edm_bin" -listen 127.0.0.1:8445 -quiet >>"$var/log/fake-edm.log" 2>&1 &
		echo $! >"$edm_pid"
		echo "fake-edm started, pid $!"
	fi
	if running "$pop_pid"; then
		echo "dnstapir-pop already running, pid $(cat "$pop_pid")"
	else
		nohup "$pop_bin" >>"$var/log/pop.stdout" 2>&1 &
		echo $! >"$pop_pid"
		echo "dnstapir-pop started, pid $!; feeds from $FEED1_UPSTREAM, $FEED2_UPSTREAM, $FEED3_UPSTREAM"
	fi
	echo "logs in $var/log"
}

stop1() { # name pidfile
	if running "$2"; then
		pid=$(cat "$2")
		# TERM, not INT: a program started in the background from a script
		# ignores SIGINT, and fake-edm does not take it back.
		kill -TERM "$pid"
		i=0
		while kill -0 "$pid" 2>/dev/null && [ $i -lt 20 ]; do
			sleep 1
			i=$((i + 1))
		done
		if kill -0 "$pid" 2>/dev/null; then
			kill -KILL "$pid"
			echo "$1 (pid $pid) killed"
		else
			echo "$1 (pid $pid) stopped"
		fi
	else
		echo "$1 not running"
	fi
	rm -f "$2"
}

stop() {
	stop1 dnstapir-pop "$pop_pid"
	stop1 fake-edm "$edm_pid"
}

status() {
	for p in "fake-edm:$edm_pid" "dnstapir-pop:$pop_pid"; do
		name=${p%%:*}
		file=${p#*:}
		if running "$file"; then
			pid=$(cat "$file")
			echo "$name running, pid $pid, rss $(ps -o rss= -p "$pid" | tr -d ' ') KB"
		else
			echo "$name not running"
		fi
	done
}

case ${1:-} in
start) start ;;
stop) stop ;;
restart) stop; start ;;
status) status ;;
*) echo "usage: $0 start|stop|status|restart" >&2; exit 2 ;;
esac
