#!/bin/sh
# gen-feeds.sh OUTDIR [SERIAL]
#
# Writes three synthetic RPZ feeds, feed1.rpz.test. .. feed3.rpz.test., with
# N names each, all "CNAME ." (NXDOMAIN), and a manifest of every name and
# the feeds it is in.
#
# Overlap, as shares of one feed (counts for the default N=20000):
#   in all three feeds                 5%   1000 names
#   in any two feeds (A and B, say)   10%   2000 names: the 1000 in all three
#                                           plus 1000 in just those two
#   in that feed only                 85%  17000 names
# So 55000 distinct names are listed, 4000 of them in two or more feeds. The
# manifest also holds 5000 names in no feed, for query.sh.
#
# Names are random ten-letter labels under example. or test.; a fixed seed
# makes the same names every time with the same awk.
#
# Environment:
#   N                 names per feed (default 20000)
#   SEED              seed for the names (default 20261215)
#   FEED_NS           the feeds' NS and SOA MNAME (default ns1.example.)
#   FEED_HOSTMASTER   the feeds' SOA RNAME (default hostmaster.example.)
# SERIAL defaults to today's date followed by 01. The SOA refresh is 60 s, so
# pop notices a new serial within a minute even without NOTIFY.
#
# Files: OUTDIR/feedN.rpz.test.zone and OUTDIR/manifest.txt, whose lines are
#   name<TAB>number of feeds<TAB>feeds (comma separated, "-" for none)
set -eu

out=${1:?usage: gen-feeds.sh OUTDIR [SERIAL]}
serial=${2:-$(date -u +%Y%m%d)01}
seed=${SEED:-20261215}
n=${N:-20000}
ns=${FEED_NS:-ns1.example.}
hostmaster=${FEED_HOSTMASTER:-hostmaster.example.}
mkdir -p "$out"

awk -v out="$out" -v serial="$serial" -v seed="$seed" -v N="$n" -v ns="$ns" -v hm="$hostmaster" '
function label(   s, i) {
	s = ""
	for (i = 0; i < 10; i++)
		s = s substr(letters, int(rand() * 26) + 1, 1)
	return s
}
function newname(   n) {
	do {
		n = label() "." tld[int(rand() * 2)] "."
	} while (n in seen)
	seen[n] = 1
	return n
}
# put writes count new names into the feeds listed in set ("1,3", say).
function put(count, set,   i, j, k, n, f, nf, feeds) {
	nf = split(set, f, ",")
	for (i = 0; i < count; i++) {
		n = newname()
		feeds = ""
		for (j = 1; j <= nf; j++) {
			k = f[j]
			printf "%s%s 3600 IN CNAME .\n", n, zone[k] >> file[k]
			feeds = feeds (j > 1 ? "," : "") "feed" k
		}
		printf "%s\t%d\t%s\n", n, nf, feeds >> manifest
	}
}
BEGIN {
	srand(seed)
	letters = "abcdefghijklmnopqrstuvwxyz"
	tld[0] = "example"; tld[1] = "test"
	manifest = out "/manifest.txt"
	printf "" > manifest
	for (k = 1; k <= 3; k++) {
		zone[k] = "feed" k ".rpz.test."
		file[k] = out "/" zone[k] "zone"
		printf "$ORIGIN %s\n$TTL 3600\n", zone[k] > file[k]
		printf "%s 3600 IN SOA %s %s %s 60 30 1209600 60\n", zone[k], ns, hm, serial >> file[k]
		printf "%s 3600 IN NS %s\n", zone[k], ns >> file[k]
	}
	tri = int(N * 5 / 100)          # in all three
	pair = int(N * 10 / 100) - tri  # in exactly two, per pair
	only = N - tri - 2 * pair       # in one only
	put(tri, "1,2,3")
	put(pair, "1,2"); put(pair, "1,3"); put(pair, "2,3")
	put(only, "1"); put(only, "2"); put(only, "3")
	for (i = 0; i < 5000; i++)
		printf "%s\t0\t-\n", newname() >> manifest
}'

for k in 1 2 3; do
	f="$out/feed$k.rpz.test.zone"
	echo "$f: $(grep -c ' CNAME ' "$f") names, serial $serial"
done
awk -F'\t' '{ n[$2]++ } END { for (c = 0; c <= 3; c++) printf "manifest: %d names in %d feeds\n", n[c], c }' "$out/manifest.txt"
