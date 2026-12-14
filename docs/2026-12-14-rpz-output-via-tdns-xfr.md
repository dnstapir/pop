# The RPZ goes out through tdns's xfr package

Date: 2026-12-14. Status: spike, on top of the publication seam
(`docs/2026-12-14-publish-seam-and-edm-feed.md`).

## What changes

Pop no longer serves its RPZ itself. Its own AXFR, IXFR and SOA code
(`xfr.go`, `RpzResponder`), the IXFR chain and its pruning by the serials
downstreams claim, and `NotifyDownstreams` are gone. The package
`github.com/johanix/tdns/v2/xfr` does that work instead.

Pop still decides what the zone holds and keeps its own snapshot of it
(`ZoneSnapshot`). That snapshot is the base the next delta is computed from,
and pop still answers queries for owner names from it. Each new version goes
to xfr at the same serial:

| When | What pop calls | Why |
|------|----------------|-----|
| The first full rebuild after startup | `Served.Publish`, the whole zone | xfr has nothing yet |
| Every publish after that, full rebuilds included | `Served.PublishDelta`, the rules removed and added | one version, one IXFR delta, at the cost of the change |

xfr picks the serial: one past both the version it serves and the serial
cache. It saves the serial before it serves the version, keeps the IXFR
history, and NOTIFYs the downstreams.

## How it fits

`rpzout.go` sets up the zone in an `xfr.Server` (`newRpzOut`):

- The NOTIFY targets are the downstreams in `pop-outputs.yaml`.
- Who may transfer is each downstream's address, plus the ip-specs in
  `services.rpz.allowtransfer`. All of them are unsigned.

xfr's `Install` would take over a whole `dns.Server`. Pop's DNS engine also
takes NOTIFYs from its feeds and answers queries for owner names, so pop calls
`Install` on a scratch `dns.Server` and keeps the handler and TSIG provider it
sets. Pop's own handler then passes xfr the queries at the RPZ apex (SOA,
AXFR, IXFR), and its servers carry xfr's TSIG provider. `RunRpzOutput` runs
the server's NOTIFY loop.

## Behaviour that changes

1. **Who may transfer.** Before, anyone could. Now only the downstreams and
   `services.rpz.allowtransfer` may; xfr refuses everyone else.
2. **Before the first full rebuild nothing is served.**
   - A SOA query gets SERVFAIL and a transfer is refused, so a downstream keeps
     the copy it has.
   - Before, pop served an empty zone at the cached serial.
   - Changes that arrive before the rebuild wait for it, because it decides
     every name anyway.
3. **The serial cache.**
   - Each serial is saved, with fsync, before it is served. Before, the serial
     was saved only at a clean shutdown. A crash can no longer reuse a serial
     (#198).
   - A cache that exists but cannot be read stops pop at startup. Before, pop
     started again from serial 1.
   - The file format is unchanged.
4. **NOTIFY is resent** until the downstream answers. Before, pop tried once
   per publish. `downstream-notify` is reported to the status updater when its
   state changes, and `rpz-ixfr` is no longer reported.
5. **A full rebuild is an IXFR delta** when it is within the IXFR history's
   bounds. Before, it reset the chain and every downstream transferred the
   whole zone.
6. **The IXFR history** keeps at most 1000 versions and xfr's default of
   100000 records. It is no longer pruned by the serials downstreams claim. A
   downstream further behind gets the whole zone.
7. **An IXFR from a client that is already current** gets a single SOA
   (RFC 1995 section 2). Before, it got two.
8. **Outputs are read once, at startup.** The second `ParseOutputs` in `main`
   is gone, because xfr's zone configuration is fixed once added.
9. **The `BUMP` command no longer NOTIFYs** the RPZ's downstreams. It bumps a
   source zone's serial, which gives them nothing new to fetch.

## The dependency

Pop requires `github.com/johanix/tdns/v2` and its `core` and `edns0` modules
at a pseudo-version of 4df427bd, the merge of tdns PR #1323. `v2/xfr` is not
in a tagged release yet.

- Pop keeps upstream miekg/dns 1.1.74. xfr builds against it with no replace.
- quic-go comes in as an indirect dependency, and the binary grows from 21.2
  to 22.4 MB.

## Open

- **An exported handler in xfr** (`Server.Handler()`, or
  `ServeDNS` + `TsigProvider()`) would replace the scratch `Install`. That is
  a change to tdns.
- **Pop's inbound side**, the feeds pulled over AXFR/IXFR with their NOTIFYs
  and SOA polls, is still its own. xfr's secondary zones could take it over,
  but then xfr would take the feeds' NOTIFYs too. *Taken up in the feeds
  spike stacked on this one: `docs/2026-12-14-rpz-feeds-via-tdns-xfr.md`.*
- **TSIG and XoT for transfers and NOTIFY** are not configurable yet. xfr has
  both.
- **Queries for owner names** are still answered by pop from its snapshot.
  Whether pop should answer them at all is undecided.
- **A first full rebuild that fails to publish** (the serial cannot be saved)
  is not retried: nothing is served until the next one, which today takes a
  restart or `gen-output`.

## Tests

Unit tests, in `rpzout_test.go`, use real sockets:

- AXFR, IXFR (delta and current) and SOA go through pop's handler to xfr, and
  a query for a rule is still pop's.
- A transfer from an address that is not allowed is refused.
- Nothing is served before the first full rebuild, and changes made before it
  wait for it.
- A downstream gets a NOTIFY for each version, and the status is reported once.
- The serial cache format holds, and a restart moves past the saved serial.

The publish and snapshot tests now look at the IXFR history xfr keeps. The
reaper's retry test makes the publish fail through a serial store that cannot
save.

In the rig, `ApplyIXFR` accepts the single-SOA answer. The test that IXFR from
an unknown serial falls back to the whole zone asks from 1000 below the
current serial instead of 1, because 1 can now be the first serial served.
