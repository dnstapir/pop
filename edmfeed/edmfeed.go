/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package edmfeed is the contract between pop and EDM for the "why is this
// name filtered" feed: what pop POSTs each time it publishes, and what EDM
// answers.
//
// The feed follows the RPZ the way a secondary follows a zone. Each update
// carries a sequence number within an epoch (one epoch per pop process). A
// full update replaces everything the receiver holds for this pop. A delta
// update applies only on top of the update numbered PrevSeq in the same epoch;
// a receiver that does not hold exactly that answers 409 with WantFull, and pop
// sends a full update next.
//
// A delta holds only the names whose decision changed: the action, the stage,
// the rules that fired, or the sources with their tags. A name that leaves the
// RPZ is sent with Filtered false, together with the decision that took it
// out (an allowlist, say).
package edmfeed

import "time"

// UpdatePath is where pop POSTs an Update, relative to the configured EDM URL.
const UpdatePath = "/api/v1/rpz-decisions"

// WhyPath is the receiver's query: GET WhyPath?name=<name>[&at=<RFC 3339 time>].
const WhyPath = "/api/v1/why"

// Update is one POST from pop.
type Update struct {
	Epoch   string `json:"epoch"`    // changes when pop restarts
	Seq     uint64 `json:"seq"`      // 1, 2, 3, ... within the epoch
	PrevSeq uint64 `json:"prev_seq"` // the update this delta applies on; 0 for the first
	Full    bool   `json:"full"`     // replaces everything held for this pop

	Zone   string    `json:"zone"`   // the RPZ pop serves
	Serial uint32    `json:"serial"` // the RPZ serial that carries these decisions
	Time   time.Time `json:"time"`   // when pop published them

	Names []Name `json:"names"`
}

// Name is the decision for one name.
type Name struct {
	Name     string   `json:"name"`     // as listed by the sources, fully qualified, without the RPZ zone
	Filtered bool     `json:"filtered"` // in the RPZ
	Policy   Policy   `json:"policy"`
	Sources  []Source `json:"sources,omitempty"` // the sources of the deciding stage
}

// Policy is how the sources became the action.
type Policy struct {
	Action string `json:"action"`           // NXDOMAIN, NODATA, DROP, or PASSTHRU when not filtered
	Stage  string `json:"stage"`            // allowlist, denylist, doubtlist or none
	Rule   string `json:"rule,omitempty"`   // doubtlist: the rule whose action won
	Detail string `json:"detail,omitempty"` // doubtlist: why that rule fired
	Fired  []Rule `json:"fired,omitempty"`  // doubtlist: every rule that fired
}

// Rule is one doubtlist rule that fired.
type Rule struct {
	Rule   string `json:"rule"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

// Source is one source that lists the name.
type Source struct {
	Source    string     `json:"source"`
	List      string     `json:"list"`                 // allowlist, denylist or doubtlist
	Tags      []string   `json:"tags,omitempty"`       // TAPIR tags on this source's entry
	TimeAdded *time.Time `json:"time_added,omitempty"` // absent for lists without per-name data
	TTL       int64      `json:"ttl,omitempty"`        // seconds
}

// Reply is the receiver's answer to a POST.
type Reply struct {
	Seq      uint64 `json:"seq,omitempty"`       // the update now held
	WantFull bool   `json:"want_full,omitempty"` // with 409: send a full update
	Error    string `json:"error,omitempty"`
}

// Why is the receiver's answer to a WhyPath query.
type Why struct {
	Name     string    `json:"name"`
	At       time.Time `json:"at"`
	Known    bool      `json:"known"`    // the receiver has a decision for the name at that time
	Filtered bool      `json:"filtered"` // in the RPZ at that time
	Since    time.Time `json:"since,omitzero"`
	Serial   uint32    `json:"serial,omitempty"` // the RPZ serial that carried the decision
	Policy   *Policy   `json:"policy,omitempty"`
	Sources  []Source  `json:"sources,omitempty"`
}
