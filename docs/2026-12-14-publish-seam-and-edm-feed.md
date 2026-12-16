# The publication seam and the EDM decision feed

Date: 2026-12-14. Status: spike, on branch `johani/spike/publish-seam`.

## What this is for

Two things were wanted from pop:

1. **EDM should be able to say why a name was filtered.** When pop publishes,
   it should also tell EDM, for each name, which sources list it and which
   policy turned those sources into the RPZ action.
2. **pop should stop publishing micro deltas.** Each input published on its
   own: an MQTT observation, an upstream feed transfer or a reaper sweep each
   produced an IXFR delta and a round of NOTIFY. A busy feed meant a stream of
   one-name deltas for every downstream to transfer.

Both have the same answer: one place, the *publication seam*, where a publish
happens. It runs at a controlled pace, decides each changed name once, and
feeds both outputs from that one decision.

## The seam (`publish.go`)

The inputs no longer publish. Each one changes the lists as before and then
calls `touch(names)`, which adds the names to a pending set. Then it calls
`publishSoon()`.

`publishSoon` publishes at once if pop has not published within the cadence.
Otherwise it arms a timer for *last publish + cadence*, and the engine's
select loop calls `publishPending` when the timer fires. The cadence is
`services.rpz.publishcadence` (default `5s`; `0s` publishes every change at
once). An `urgent` flag skips the wait; nothing passes it yet.

`publishPending` sorts the pending names and hands them to
`GenerateRpzIxfr(names)`. That function runs every name through `decide()`
once, against the lists as they stand at that moment, and compares the result
with the served snapshot:

| before        | now                           | delta        |
|---------------|-------------------------------|--------------|
| not in zone   | not filtered                  | –            |
| not in zone   | filtered                      | ADD          |
| in zone       | not filtered                  | DELETE       |
| in zone       | filtered, another action      | DELETE + ADD |
| in zone       | filtered, the same action     | –            |

The result is one new snapshot, one IXFR delta and one NOTIFY round. The
decisions also go to the EDM feed.

**Aggregation comes from deciding late.** Because each name is decided once,
at publish time, a burst of changes to it produces one delta. A name added and
removed again within one cadence finds itself as it was and produces nothing.
No delta is merged into another; the input to a publish is the set of names,
and the lists are the state.

**Failure.** If a publish fails, the names stay pending and a retry is armed
(the cadence, at least one second). That is why the reaper no longer keeps its
`ReaperData` buckets after a failed publish: the pending set is now what gets
retried.

**The full rebuild** (`GenerateRpzAxfr`, at startup and on `GEN-OUTPUT`)
now runs every candidate through `decide()` as well. That fixes #175 (a
denylisted name was served even when an allowlist listed it). The rebuild
also clears the pending set, since it has decided everything. A name that
cannot be an owner in the RPZ (for example, a label over 63 octets) is left
out with a log line, both here and in `touch`, rather than breaking every
transfer of the zone.

Locking: `publishMu` guards the pending set, the timer, the EDM feed's engine
side and the publishes themselves. `GenerateRpzAxfr` takes it itself, because
it also runs from `main` at startup. `GenerateRpzIxfr` expects the caller to
hold it. The snapshot rules are unchanged: there is one publisher, and a
snapshot is loaded only in the places `snapshot_invariants_test.go` allows.

## The EDM feed (`edm.go`, `edmfeed/`)

`edmfeed` is the contract: what pop POSTs to `<services.edm.url>/api/v1/rpz-decisions`,
and what the receiver answers.

```json
{ "epoch": "…", "seq": 7, "prev_seq": 6, "full": false,
  "zone": "rpz.example.", "serial": 1234, "time": "2026-12-14T18:00:05Z",
  "names": [
    { "name": "bad.example.", "filtered": true,
      "policy": { "action": "NXDOMAIN", "stage": "doubtlist", "rule": "numsources",
                  "detail": "…", "fired": [ { "rule": "numsources", "action": "NXDOMAIN", "detail": "…" } ] },
      "sources": [ { "source": "feed-a", "list": "doubtlist", "tags": ["likelymalware"],
                     "time_added": "…", "ttl": 3600 } ] } ] }
```

- **Only changed decisions are sent.** pop keeps a 64-bit hash of the last
  decision it sent for each filtered name. The hash covers the action, the
  stage, the winning rule, every rule that fired, and the deciding stage's
  sources with their tag masks. A name goes out again only when that hash
  changes. The time a source added the name, its TTL and the detail text are
  not in the hash: they change on every refresh of an unchanged decision. So
  a change of reason alone (say, a second source starts listing a name) is
  sent even when the RPZ does not change.
- **A name that leaves the RPZ** is sent with `filtered: false`, together with
  the decision that took it out (an allowlist, say).
- **Ordering.** Updates carry an `epoch` (one per pop process) and `seq` /
  `prev_seq`. A delta applies only on top of `prev_seq` in the same epoch. A
  receiver that holds anything else answers `409` with `want_full`, and pop
  sends a full update, which replaces everything the receiver held for this
  pop. pop also sends a full update first in each epoch, after a lost update,
  and when its queue overflows.
- **Delivery** is off the engine goroutine. Updates go into a bounded queue
  (1024). A sender goroutine POSTs them as gzipped JSON in order, retrying
  with backoff (1 s, doubling to 30 s). A slow or absent EDM never holds up
  the RPZ. A full update is sent only when the lists and the RPZ agree:
  right after a publish, or from the engine's one-second tick when nothing is
  pending. If EDM has been away long enough to fill the queue, the full
  update waits until there is room again, rather than being built and
  dropped every second.
- **Transport**: HTTPS, with the server checked against `services.edm.cacert`
  (or the system's roots) and, if `cert`/`key` are set, a client certificate.
  Plain `http://` works for testing.

Cost: the hash map holds about one entry per served name (the name string
plus 8 bytes), and a full update holds every filtered name in JSON. At a
million names, the map is tens of megabytes and a full update a few hundred
megabytes before gzip. That is fine for a resync, but it is the reason
deltas are the normal case.

## fake-edm (`edmfeed/fake`, `cmd/fake-edm`)

`fake-edm` is a stand-in for EDM's side of the feed. It accepts the POSTs,
keeps every decision per name in memory with the time it was made, and
answers one question:

```
GET /api/v1/why?name=bad.example&at=2026-12-14T18:00:00Z
```

This returns whether the name was filtered at that time, since when, under
which RPZ serial, the policy, and the sources. `at` defaults to now. A full
update that repeats a decision does not restart its "since". It enforces
`epoch`/`prev_seq` like a real receiver, so pop's resync path gets exercised.

```
fake-edm -listen 127.0.0.1:8445                      # plain HTTP
fake-edm -cert edm.crt -key edm.key -client-ca ca.crt  # TLS 1.3, client certificates required
```

## Tests

- Unit (`publish_test.go`, `edm_test.go`, `edmfeed/fake`):
  - the cadence rule;
  - a burst becomes one publish;
  - add-then-remove nets out;
  - an action change is a DELETE plus an ADD;
  - #175 in the full rebuild;
  - impossible names;
  - the config key;
  - a failed publish keeps the reaper's removals pending;
  - only changed decisions are sent, including a reason-only change and a
    removal;
  - the diff after a full rebuild;
  - what the decision hash covers;
  - end to end over HTTP to the fake, including the 409 resync after the
    fake restarts empty;
  - the fake's history queries.
- Rig, against the real binary:
  - `TestEdmLearnsWhyANameIsFiltered`: pop to an in-process fake, including
    a "why" for a time before the name was removed.
  - `TestCadenceHoldsABurstTogether`: eight upstream changes 1.2 s apart,
    each in its own transfer. They became 3 publishes with a 3 s cadence; the
    same test against `main` gives 8.
  - `TestAllowlistBeatsDenylist`, the #175 reproducer, now passes, so its
    known-bug guard is gone.

## Not in this spike

- **Outbound transfers through tdns `v2/xfr`.** The seam is shaped for it:
  `GenerateRpzIxfr` already reduces a publish to a list of changes against
  the served zone, which is what `Served.PublishDelta` takes. The work left
  is to hand them to xfr instead of building pop's own snapshot and IXFR
  chain. That move would also hand NOTIFY, SOA answers and the serial store
  to xfr. What blocks it today: xfr's `Install` takes over the whole DNS
  handler, while pop's dnsengine also answers queries itself, so xfr would
  need an exported handler. It also needs Go 1.27 and brings in quic-go.
- **EDM's real receiver.** EDM has no inbound API yet. `edmfeed` is the
  proposal; `fake-edm` shows the receiving side's whole job.
- **Keeping epoch and sequence across a restart.** A restarted pop starts a
  new epoch, so EDM gets a full update. That is correct, but costs a full
  transfer per restart.
- **Saving the serial** still happens only on a clean exit, as before.
