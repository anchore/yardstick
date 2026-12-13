package pairing

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/anchore/grype/grype/presenter/models"
	"github.com/anchore/yardstick/cmd/yardstick/internal/gatefile"
)

// RecordChanges is when each provider's record of a vulnerability last changed, by vulnerability
// id, then provider, e.g. "GHSA-6q48-6c7w-9gw2" then "github".
type RecordChanges map[string]map[string]time.Time

// Note records when a provider's record of an id changed, keeping the later of two.
func (c RecordChanges) Note(id, provider string, when time.Time) {
	if c[id] == nil {
		c[id] = map[string]time.Time{}
	}
	if cur, ok := c[id][provider]; !ok || when.After(cur) {
		c[id][provider] = when
	}
}

// Merge adds another DB's record changes, keeping the later of two.
func (c RecordChanges) Merge(o RecordChanges) {
	for id, byProvider := range o {
		for provider, when := range byProvider {
			c.Note(id, provider, when)
		}
	}
}

// captures is when a scan's DB captured each provider's data, from the scan's descriptor; nil
// when the descriptor names no providers.
func captures(doc *models.Document) map[string]time.Time {
	if doc == nil || doc.Descriptor.DB == nil {
		return nil
	}
	data, err := json.Marshal(doc.Descriptor.DB)
	if err != nil {
		return nil
	}
	var db struct {
		Providers map[string]struct {
			Captured *time.Time `json:"captured"`
		} `json:"providers"`
	}
	if json.Unmarshal(data, &db) != nil {
		return nil
	}
	out := map[string]time.Time{}
	for name, p := range db.Providers {
		if p.Captured != nil {
			out[name] = *p.Captured
		}
	}
	return out
}

// dropChanged leaves out each match only one setup reports whose vulnerability's record, from the
// provider the match came from, changed after the earlier of the two DBs captured that provider,
// and the labels only those matches pair. The two DBs then hold different versions of the
// record, so the match says nothing about either setup: a new advisory only the later DB has, or a
// CVE alias or version range only it has. A match whose provider dates no records, or that only
// one DB has, is kept.
func (r *Result) dropChanged(s Subject) {
	if r.filter == nil || !r.filter.DropRecordsChangedBetweenDBs || s.Changed == nil {
		return
	}
	cand, ref := captures(s.Scans[gatefile.Candidate]), captures(s.Scans[gatefile.Reference])
	dropped := map[*Match]bool{}
	var left []string
	kept := r.Matches[:0]
	for _, m := range r.Matches {
		if r.changedBetween(m, s.Changed, cand, ref) {
			dropped[m] = true
			// two matches can share a package name and version, found at two locations
			left = union(left, m.Vulnerability+" on "+m.Package.Name+"@"+m.Package.Version)
			continue
		}
		kept = append(kept, m)
	}
	r.Matches = kept
	if len(dropped) == 0 {
		return
	}
	labels := r.Labels[:0]
	droppedLabels := 0
	for _, b := range r.Labels {
		had := len(b.Matches)
		b.Matches = slices.DeleteFunc(b.Matches, func(m *Match) bool { return dropped[m] })
		if had > 0 && len(b.Matches) == 0 {
			droppedLabels++
			continue
		}
		labels = append(labels, b)
	}
	r.Labels = labels
	r.dropped += len(dropped) + droppedLabels
	r.Skipped = append(r.Skipped, fmt.Sprintf("subject %s: left out %d match(es) only one setup reports, and %d label(s) only they pair, because the record changed after the earlier DB captured its provider: %s",
		s.Name, len(dropped), droppedLabels, strings.Join(left, ", ")))
}

// changedBetween says whether a match only one setup reports came from a record that changed
// after the earlier of the two DBs captured its provider.
func (r *Result) changedBetween(m *Match, changed RecordChanges, cand, ref map[string]time.Time) bool {
	setup := gatefile.Candidate
	switch {
	case m.In(gatefile.Candidate) == m.In(gatefile.Reference):
		return false
	case m.In(gatefile.Reference):
		setup = gatefile.Reference
	}
	provider, _, _ := strings.Cut(m.Details[setup].Namespace, ":")
	c, okc := cand[provider]
	f, okf := ref[provider]
	if !okc || !okf {
		return false
	}
	earlier := c
	if f.Before(c) {
		earlier = f
	}
	// the match's aliases: grype may report a CVE (--by-cve) for a record the provider keeps
	// under its advisory id
	for _, id := range m.Aliases {
		if when, ok := changed[id][provider]; ok && when.After(earlier) {
			return true
		}
	}
	return false
}
