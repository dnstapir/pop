#!/bin/sh
# query.sh [-n names] [-H hit %] [-O one-feed %] [-s seed] [-d server] [-p port]
#          [-z rpz zone] [-e edm url] MANIFEST
#
# Picks names from MANIFEST (made by gen-feeds.sh): by default 60% in two or
# more feeds (the hits, -H), 20% in exactly one (-O) and the rest, 20%, in
# none. For each, asks pop for "<name><rpz zone> CNAME" and prints the rule as
# "RPZ: <owner> CNAME <action>", or "RPZ: no match for <name>". For a match
# it also asks the EDM why the name is filtered and prints "EDM: <json>", or
# "EDM: no match for <name>". At the end it prints how many names matched in
# the RPZ and how many the EDM knew.
#
# Defaults: 100 names, a new seed each run (printed, so a run can be
# repeated), pop at 127.0.0.1 port 5354 serving rpz.pop.test., the fake EDM
# at http://127.0.0.1:8445.
set -eu

count=100
hit=60
one=20
seed=$(date +%s)
server=127.0.0.1
port=5354
zone=rpz.pop.test.
edm=http://127.0.0.1:8445

usage() {
	echo "usage: $0 [-n names] [-H hit %] [-O one-feed %] [-s seed] [-d server] [-p port] [-z rpz zone] [-e edm url] MANIFEST" >&2
	exit 2
}
while getopts n:H:O:s:d:p:z:e: opt; do
	case $opt in
	n) count=$OPTARG ;;
	H) hit=$OPTARG ;;
	O) one=$OPTARG ;;
	s) seed=$OPTARG ;;
	d) server=$OPTARG ;;
	p) port=$OPTARG ;;
	z) zone=$OPTARG ;;
	e) edm=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage
manifest=$1
case $zone in *.) ;; *) zone=$zone. ;; esac
[ $((hit + one)) -le 100 ] || { echo "$0: -H $hit plus -O $one is more than 100%" >&2; exit 2; }

# The manifest's lines are: name<TAB>number of feeds<TAB>feeds.
names=$(awk -F'\t' -v seed="$seed" -v n="$count" -v hit="$hit" -v one="$one" '
# pick moves k random entries of a (c long) to the end of out.
function pick(a, c, k,   i, j, t) {
	for (i = 0; i < k && i < c; i++) {
		j = i + int(rand() * (c - i))
		t = a[i]; a[i] = a[j]; a[j] = t
		out[no++] = a[i]
	}
}
{
	if ($2 == 0) b0[c0++] = $1
	else if ($2 == 1) b1[c1++] = $1
	else b2[c2++] = $1
}
END {
	srand(seed)
	k2 = int(n * hit / 100)
	k1 = int(n * one / 100)
	k0 = n - k1 - k2
	pick(b0, c0, k0); pick(b1, c1, k1); pick(b2, c2, k2)
	# Mix the three groups, so the order says nothing.
	for (i = no - 1; i > 0; i--) {
		j = int(rand() * (i + 1))
		t = out[i]; out[i] = out[j]; out[j] = t
	}
	for (i = 0; i < no; i++) print out[i]
	printf "picked %d names (seed %s): %d in no feed, %d in one, %d in two or more\n", no, seed, k0, k1, k2 > "/dev/stderr"
}' "$manifest")

rpz=0
known=0
for name in $names; do
	ans=$(dog @"$server" -p "$port" "$name$zone" CNAME 2>/dev/null |
		awk '/^;; ANSWER SECTION:/ { a = 1; next } /^;;/ { a = 0 } a && $4 == "CNAME" { print "RPZ: " $1 " CNAME " $5 }')
	if [ -z "$ans" ]; then
		echo "RPZ: no match for $name"
		continue
	fi
	echo "$ans"
	rpz=$((rpz + 1))
	why=$(curl -s --max-time 10 "$edm/api/v1/why?name=$name" || true)
	case $why in
	*'"known":true'*)
		echo "EDM: $why"
		known=$((known + 1))
		;;
	*)
		echo "EDM: no match for $name"
		;;
	esac
done
echo "RPZ matches: $rpz"
echo "EDM matches: $known"
