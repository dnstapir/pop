# Pop's queries behind xfr, and feeds read by what changed

Date: 2026-12-15. Status: spike, on top of the feeds through xfr
(`docs/2026-12-14-rpz-feeds-via-tdns-xfr.md`). Needs two tdns changes:
xfr's default handler (johanix/tdns#1348, issue #1347) and `OnUpdate` with
the changed owners (johanix/tdns#1349, issue #1346).

## Queries: xfr first, pop's handler second

Pop's DNS servers now hand every request to xfr (`installHandlers`, which
calls `xfr.Server.Install`). xfr answers what is its own:

- the SOA, AXFR and IXFR at the apex of the RPZ and of each feed;
- a feed's NOTIFY from its upstream;
- its own refusals: a transfer or NOTIFY its ACLs deny, a transfer of a zone
  with no version, AXFR over UDP.

Everything else goes to pop's handler (`xfr.Server.SetDefaultHandler`):

- **A name in the RPZ** is answered from pop's snapshot, as before. Another
  type at the RPZ's apex is now NOERROR (NS answered, the rest NODATA). Before,
  xfr refused it.
- **A name in a feed** is answered from the version xfr serves of the feed:
  the RRset asked for, or else the rule's CNAME, or NODATA, or NXDOMAIN with the
  SOA. SERVFAIL while no version is served. The 12-14 spike refused these.
- **The rest is refused:** a NOTIFY for the RPZ, any other opcode, a class
  other than IN, and a name in no zone pop has.

Pop no longer routes anything itself. `rpzOut.serves`, `rpzFeeds.serves`, the
scratch `Install` and the handler and TSIG provider kept from it are gone. TSIG
is xfr's: a request whose signature fails gets NOTAUTH before pop's handler,
and pop's reply to a signed request is signed.

## Feeds: read by the owners that changed

`OnUpdate(snap, changed)` now gives the owners an IXFR changed. `changed` is nil
after a whole transfer. The callback records the newest version and adds the
owners to a set (`rpzFeed.note`), and the engine takes both (`take`):

- **After an IXFR,** `applyFeed` reads only those owners. A rule there is staged,
  and `CommitNames` sets each one to its staged rule, or removes it when nothing
  was staged. The rest of the list stands.
- **After a whole transfer, the first version, or a version after expiry,** it
  reads the whole version and `Commit` diffs it against the list, as before.

The engine applies the version the callback gave with the owners noted
since the last version it applied, so the two always match. It asks xfr for
the current version only to see whether one is served at all. When none is
(past EXPIRE), the feed's names leave the list as before, and the next
version is read whole.

## A fix on the way: changed actions

A feed that changes a name's action (NXDOMAIN to DROP, say) without adding or
removing the name now touches it, so the RPZ is decided again for it. Before,
`Commit` reported only added and removed names. The list took the new action,
but the RPZ kept the old one until something else touched the name. This was
true on pop's main too.

## Tests

- **`TestFeedIxfrReadsOnlyChangedOwners`.** The upstream is an xfr primary,
  since the rig's feed serves only AXFR. Its IXFR removes a rule, adds one and
  changes an action. The changed ones reach the list and the RPZ. A sentinel name
  put in the list by hand is left alone, which a whole-version read would have
  removed.
- **`TestFeedNotifyThroughPopsHandler`.** A rule in a feed is answered with its
  CNAME, for CNAME and for A. A name with no rule gets NXDOMAIN with the SOA, and
  a name in no zone is refused.
- **`TestRpzServedThroughXfr`.** Another type at the RPZ's apex is NODATA, and a
  NOTIFY for the RPZ is refused.
- **`TestStageRuleSortsRules`.** A changed action is reported by `Commit` and
  `CommitNames`, and `CommitNames` leaves the names it isn't given.

Each mutation check below fails a test (source restored afterwards):

- every version read whole;
- a changed action not reported by `Commit`, then by `CommitNames`;
- no default handler set;
- a feed never found for a name inside it.
