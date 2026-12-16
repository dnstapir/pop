# rig/rpzfeeds: three RPZ feeds from a real primary into pop

A test of pop with real zone transfers instead of MQTT: three synthetic RPZ
feeds on a real primary, pop on a box of its own pulling them as doubtlists,
and fake-edm on the same box receiving pop's decisions. A policy that needs two
feeds to agree filters exactly the names that two or more feeds list, and
`query.sh` shows that from both ends: the rule in pop's RPZ and the reason in
EDM.

Unlike the Go rig next door, nothing here is faked on the DNS side: the feeds
come from whatever primary you load them into, over the network.

## The feeds

`gen-feeds.sh OUTDIR [SERIAL]` writes `feed1.rpz.test.`, `feed2.rpz.test.`
and `feed3.rpz.test.`, N names each (default 20000), all `CNAME .`, and
`OUTDIR/manifest.txt`, which says which feeds each name is in. As a share of
one feed:

| in            | share | names at N=20000                            |
|---------------|-------|---------------------------------------------|
| all three     | 5%    | 1000                                        |
| any two       | 10%   | 2000 (the 1000 above + 1000 just those two) |
| that one only | 85%   | 17000                                       |

That is 55000 distinct names, 4000 of them in two or more feeds. The manifest
also holds 5000 names in no feed. The names are random but seeded (`SEED`),
so the same awk makes the same names. `FEED_NS` and `FEED_HOSTMASTER` set the
feeds' NS and SOA names.

Memory, for scale: with N=100000, pop held about 390 MB (260 MB with
GOMEMLIMIT=120MiB), and a tdns-auth primary about 300 MB while loading the
three zones. At N=20000, pop holds about 100 MB.

## Running it

1. Build pop, fake-edm and rig-certs into `out/` (cross-builds with
   `GOOS=... GOARCH=...` like `make build`):

       make rpzfeeds

2. Make the feeds and load them into a primary, allowing the box to transfer
   them. `primary.tdns-auth.yaml` is an example for tdns-auth; any primary
   will do, and the three feeds may sit on different ones.

       rig/rpzfeeds/gen-feeds.sh rig/rpzfeeds/out

3. On the box, start fake-edm and pop. Each `FEEDn_UPSTREAM` is the primary
   (`host:port`) for that feed. pop's configuration goes to `/etc/dnstapir`,
   the only place pop reads it; `pop-box.sh` writes there only with
   `POP_RIG_ALLOW_ETC=1`, and only if the directory is absent, empty or the
   rig's own.

       export FEED1_UPSTREAM=192.0.2.1:53
       export FEED2_UPSTREAM=192.0.2.1:53
       export FEED3_UPSTREAM="[2001:db8::1]:53"
       POP_RIG_ALLOW_ETC=1 rig/rpzfeeds/pop-box.sh start

   pop answers DNS on 127.0.0.1:5354 for `rpz.pop.test.`; fake-edm listens
   on 127.0.0.1:8445. Logs, the serial cache, certificates and pids go to
   `rig/rpzfeeds/var` (`POP_BOX_VAR`). `pop-box.sh status|stop|restart` do
   the obvious.

   The feeds' SOA refresh is 60 s, so pop polls for changes without NOTIFY.
   To change a feed, make it again with a higher serial and reload it on the
   primary.

4. Ask (needs `dog` and `curl`):

       rig/rpzfeeds/query.sh rig/rpzfeeds/out/manifest.txt

   It picks 100 names (`-n`): 60% in two or more feeds, the hits (`-H`), 20%
   in one (`-O`) and the rest in none; `-s SEED` repeats a pick. It asks pop for
   `<name>rpz.pop.test. CNAME`. A match prints the rule and, after asking
   fake-edm why the name is filtered, its answer:

       RPZ: mpbncvvbvf.test.rpz.pop.test. CNAME .
       EDM: {"name":"mpbncvvbvf.test.","known":true,"filtered":true,...,"sources":[...]}

   A name pop does not filter prints `RPZ: no match for <name>`; one EDM does
   not know, `EDM: no match for <name>`. At the end it prints the totals,
   which should both be the number of hits, 60 by default:

       RPZ matches: 60
       EDM matches: 60
