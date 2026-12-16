# The RPZ feeds come in through tdns's xfr package

Date: 2026-12-14. Status: spike, on top of the RPZ output through xfr
(`docs/2026-12-14-rpz-output-via-tdns-xfr.md`).

## What changes

Pop no longer pulls its RPZ feeds itself. Each `source: xfr` is now a
secondary zone of the same `xfr.Server` that serves the RPZ. xfr asks the
upstream for its SOA, transfers by IXFR or AXFR, retries, takes the upstream's
NOTIFYs, and stops serving a copy past its SOA EXPIRE.

Gone from pop:

- the refresh counters and the 1 s ticker that polled the feeds;
- the feeds' `tapir.ZoneData` copies (`RpzSources`), and `RpzRefresh` and its
  channel;
- the NOTIFY handling for the feeds;
- `ApexResponder`, `FindZone` and the responder for names in a feed.

Pop still turns each feed into its source's list. It still diffs every
version against the list (#197), sorts misplaced rules into the catchall
buckets, and hands the names whose rule changed to the publication seam.

## How it fits

`rpzin.go` holds the feeds side (`rpzFeeds`), which shares the RPZ's
`xfr.Server`.

- **Adding a feed.** `ParseRpzFeed` puts the source in the lists, empty, and
  adds its zone with the configured upstream, unsigned (`NOKEY`). The upstream's
  address is the only one that may NOTIFY. xfr pulls the zone at once, since
  `Run` is already running.
- **xfr's callbacks.** `OnUpdate` and `OnStatus` run on the feed's refresh
  goroutine. They only mark the feed dirty and wake the engine, through a
  channel of capacity 1, so several callbacks become one wakeup.
- **The engine.** `refreshFeeds` reads each dirty feed's current version and
  state from xfr itself, so versions that came and went in between are skipped.
- **`applyFeed`.** Walks the version, stages each CNAME rule through
  `stageRule` (the old parse function, same rules), and commits the delta to
  the list. A changed name is touched, and `publishSoon` is called.
  - A nil version is how a feed past EXPIRE looks. Nothing is staged, so the
    commit removes every name.
  - Publishing is safe even before the first full rebuild:
    - `publishPending` holds names back until the RPZ is published;
    - `GenerateRpzAxfr` holds `publishMu` from reading the lists to clearing
      what is pending.

    So a name touched during the rebuild stays pending, and one touched before
    it is in the lists the rebuild reads.
- **Startup.** `ParseRpzFeed` waits for the feed's first round, loaded or
  failed, for at most two minutes, and then lets startup go on.
- **Status.** The rpz-inbound status says how many feeds are served. It is
  Fail and names each feed that is expired, not loaded, or failing to refresh.
  A feed still on its first round is named as loading, without failing. The
  error text is logged and not compared, since it carries port numbers.
- **Refresh bounds.** `service.minrefresh` and `service.maxrefresh` become
  `xfr.Timing`.

Pop's DNS handler now hands every NOTIFY to xfr, along with queries at a
feed's apex. xfr answers a feed's SOA, refuses its transfer (it has no
downstreams), and refuses NOTIFYs for zones it doesn't pull. Pop still
answers queries for names in its own RPZ, so it still needs xfr's handler
through the scratch `Install`.

## What behaves differently

1. **A feed that is down at startup is pulled when it comes up.** Before, a
   failed first transfer left the feed unregistered until a restart. Now xfr
   retries after 30 s and then every 5 min, or at once on a NOTIFY. The names
   it brings in are published through the seam.
2. **Feeds are asked for IXFR first,** falling back to AXFR. Before, they were
   AXFR only.
3. **A feed's NOTIFY is taken from its upstream's address only.** A NOTIFY for
   any other zone is refused. Before, pop answered NOERROR to every NOTIFY,
   and refreshed a feed on one from anyone.
4. **A feed past its SOA EXPIRE leaves the lists and the RPZ,** and
   rpz-inbound says so. It returns when an upstream confirms it again. xfr
   never lets a copy expire sooner than refresh + retry + 30 s. Before, a
   feed's names stayed forever.
5. **An upstream older than the copy held is refused,** unless the copy has
   expired.
6. **SOA REFRESH and RETRY are clamped** to `[minrefresh, maxrefresh]`,
   60 s and 8 h by default. Before, there was no floor, and only
   `maxrefresh` capped the refresh. The rig sets `minrefresh: 1`.
7. **Rule names are lower case** (xfr canonicalises owner names), and an
   action is read whatever its case.
8. **Pop no longer answers for names inside a feed** (REFUSED). A feed's apex
   SOA is xfr's, and gives SERVFAIL while the feed isn't loaded or has expired.
9. **`BUMP` of a feed is an error.** It used to bump pop's copy's serial,
   which nothing read.
10. **`service.reset_soa_serial` is no longer read.**
11. **The debug commands `rrset` and `zonedata`** read xfr's copy.
12. **With `services.refreshengine.active: false`**, startup no longer hangs on
    the first feed. It waits two minutes per feed (in parallel) and goes on.
    Nothing is published, as before.

## What xfr is missing

These are follow-ups for tdns, not blockers.

- **`OnUpdate` gives the new version, not what changed.** After an IXFR, xfr
  knows the touched owners, but drops them. So pop walks the whole feed for
  every version. That costs the same as parsing an AXFR did, but it throws
  away what IXFR saves. The fix is to give `OnUpdate` the touched owners, with
  nil after an AXFR. Filed as johanix/tdns#1346.
- **An upstream that refuses IXFR is asked for one every time,** with a WARN
  and an AXFR each round. The rig's feeds do this, since they are AXFR only.
- **There is no exported way to ask whether the server holds a zone,** so pop
  keeps its own map of the feeds. This is minor.

## Open

- **Expiry** is implemented as "the names leave". It is Johan's call.
- **Memory.** xfr holds each feed as a whole zone, beside pop's lists. It
  hasn't been measured at a million names.
- **TSIG and XoT for the feeds,** and allowing NOTIFY from other addresses
  than the upstream's, are not configurable yet.
- **The catchall buckets still only grow** (the #197 limitation, unchanged).
- **The startup full rebuild runs on the main goroutine** while the engine
  may be applying a feed's change. That was already possible with the old
  refresh ticker, and is unchanged.

## Tests

Unit tests, in `rpzin_test.go`, use real sockets and the rig's fake feed:

- **Startup and later changes.** A feed is loaded before startup goes on. An
  added rule and a removed rule then both reach the RPZ.
- **NOTIFY and queries.** A NOTIFY sent to pop's handler has a feed with a
  600 s refresh pulled at once. A NOTIFY for another zone is refused. The
  feed's SOA comes from xfr, and a name inside the feed is refused.
- **A feed down at startup.** It doesn't hold startup up, and is reported as
  not loaded. When it comes up and NOTIFYs, it loads, its names are published,
  and the status goes to "1 of 1 served".
- **Expiry.** An expired feed (a nil version) empties its list and its names
  leave the RPZ. They come back when the feed is confirmed again.
- **Sorting rules.** `stageRule` puts misplaced rules in the catchall buckets
  and reads actions in any case. A commit with nothing staged removes every
  name.

Mutation checks, each with the source restored afterwards:

- NOTIFY not routed to xfr: the NOTIFY test fails.
- An expired feed keeping its names: the expiry test fails.
- A failed first round not ending the wait: the down-at-startup test fails.

The rig gets `NewFeedAt`, a feed on a given address, and `minrefresh: 1`. The
whole rig passes: 26/26 tests.
