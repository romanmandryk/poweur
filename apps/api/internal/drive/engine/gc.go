package engine

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/poweur/api/internal/drive/provider"
)

// CollectResult reports what one collection pass removed.
type CollectResult struct {
	Versions int
	Chunks   int
	Orphans  int
	Freed    int64
	// Redacted counts journal segments rewritten without sealed keys.
	Redacted int
}

// Collect drops versions superseded longer than the retention period and
// deletes chunks nothing references any more, then sweeps uploads that were
// never committed and are older than UploadTTL. It runs under the drive's
// lock, so no commit can reference a chunk it is deleting.
func (e *Engine) Collect(ctx context.Context, driveID string) (CollectResult, error) {
	h, err := e.open(ctx, driveID)
	if err != nil {
		return CollectResult{}, err
	}
	defer h.mu.Unlock()
	if err := e.catchUp(ctx, h); err != nil {
		return CollectResult{}, err
	}
	var result CollectResult
	cutoff := e.now().Add(-e.opts.Retention)
	// A version still carrying a live node's key, name or content-key
	// envelope is kept however old: the node cannot be opened without it.
	envelopes := map[string]bool{}
	for _, n := range h.st.Nodes {
		if n.Removed {
			continue
		}
		e.fillEnvelopes(ctx, h, n)
		for _, id := range []string{n.KeyVersion, n.NameVersion, n.ContentVersion} {
			envelopes[id] = true
		}
	}
	var expired, stripped []string
	for id, v := range h.st.Versions {
		if v.Superseded.IsZero() || !v.Superseded.Before(cutoff) {
			continue
		}
		if !envelopes[id] {
			expired = append(expired, id)
		} else if len(v.Pages) > 0 {
			stripped = append(stripped, id)
		}
	}
	sort.Strings(expired)
	sort.Strings(stripped)
	if len(expired) > 0 || len(stripped) > 0 {
		before := make(map[string]bool, len(h.st.Chunks))
		for id := range h.st.Chunks {
			before[id] = true
		}
		usedBefore := h.st.Used
		nodes := map[string]string{}
		for _, id := range expired {
			nodes[id] = h.st.Versions[id].Node
		}
		if err := e.publish(ctx, h, journalOp{Kind: kindGC, At: e.now(), GC: &gcOp{Versions: expired, Stripped: stripped}}); err != nil {
			return result, err
		}
		result.Versions, result.Freed = len(expired)+len(stripped), usedBefore-h.st.Used
		for id := range before {
			if h.st.Chunks[id] == nil {
				_ = e.opts.Store.Delete(ctx, h.prefix+"chunks/"+id)
				result.Chunks++
			}
		}
		for id, nodeID := range nodes {
			_ = e.opts.Store.Delete(ctx, h.prefix+"versions/"+nodeID+"/"+id+".json")
		}
	}
	if n, err := e.redact(ctx, h); err != nil {
		return result, err
	} else {
		result.Redacted = n
	}
	// Uploads no version or record references, and system documents no
	// path refers to, past their grace period.
	uploadCutoff := e.now().Add(-e.opts.UploadTTL)
	liveSystem := map[string]bool{}
	for _, f := range h.st.System {
		liveSystem[f.Hash] = true
	}
	sweeps := []struct {
		dir  string
		live func(string) bool
	}{
		{h.prefix + "chunks/", func(id string) bool { return h.st.Chunks[id] != nil }},
		{h.prefix + "system/", func(id string) bool { return liveSystem[id] }},
	}
	for _, sweep := range sweeps {
		cursor := ""
		for {
			page, err := e.opts.Store.List(ctx, sweep.dir, cursor, 1000)
			if err != nil {
				return result, err
			}
			for _, obj := range page.Objects {
				if !sweep.live(strings.TrimPrefix(obj.Key, sweep.dir)) && obj.Modified.Before(uploadCutoff) {
					if err := e.opts.Store.Delete(ctx, obj.Key); err == nil {
						result.Orphans++
					}
				}
			}
			if page.Next == "" {
				break
			}
			cursor = page.Next
		}
	}
	return result, nil
}

// redact rewrites old journal segments without the sealed keys nobody needs
// any more: the name, node-key and content-key envelopes of collected
// versions, and the node key of shares that were re-issued (EPIC-032 T6).
// Without it a re-wrap to post-quantum seals protects nothing — the journal
// would keep every classical wrap forever.
//
// Segments are hash-chained, so a rewritten segment no longer replays from
// scratch. redact first writes a snapshot at the current sequence and only
// rewrites segments below it, then deletes the older snapshots: from then on
// the drive loads from that snapshot (or a later one) and the journal after
// it, and the rewritten segments are read only for append records, which
// keep every byte. Caller holds h.mu.
func (e *Engine) redact(ctx context.Context, h *driveHandle) (int, error) {
	st := h.st
	if len(st.Redact) == 0 && !st.RedactScan {
		return 0, nil
	}
	base := st.Seq
	var targets []uint64
	if st.RedactScan {
		seqs, err := listSeqs(ctx, e.opts.Store, h.prefix+"journal/")
		if err != nil {
			return 0, err
		}
		targets = seqs
	} else {
		targets = append(targets, st.Redact...)
	}
	// Segments at or after the snapshot stay as written; keep them queued.
	var later []uint64
	for _, seq := range targets {
		if seq >= base {
			later = append(later, seq)
		}
	}
	// The snapshot records the queue as done; on failure it is restored in
	// memory so the next collection retries.
	queued, scan := st.Redact, st.RedactScan
	st.Redact, st.RedactScan = later, false
	restore := func() { st.Redact, st.RedactScan = queued, scan }
	if err := e.writeSnapshot(ctx, h); err != nil && !errors.Is(err, provider.ErrPrecondition) {
		restore()
		return 0, err
	}
	rewritten := 0
	for _, seq := range targets {
		if seq >= base {
			continue
		}
		seg, _, err := loadSegment(ctx, e.opts.Store, h.prefix, seq)
		if errors.Is(err, provider.ErrNotFound) {
			continue
		}
		if err != nil {
			restore()
			return rewritten, err
		}
		if !redactSegment(st, &seg) {
			continue
		}
		raw, err := json.Marshal(seg)
		if err == nil {
			_, err = e.opts.Store.Put(ctx, h.prefix+"journal/"+seqName(seq)+".json", raw)
		}
		if err != nil {
			restore()
			return rewritten, err
		}
		h.cacheMu.Lock()
		delete(h.segments, seq)
		h.cacheMu.Unlock()
		rewritten++
	}
	// Older snapshots still hold superseded shares (and replay a journal
	// whose hashes no longer match): drop them.
	if snaps, err := listSeqs(ctx, e.opts.Store, h.prefix+"snapshots/"); err == nil {
		for _, seq := range snaps {
			if seq < base {
				_ = e.opts.Store.Delete(ctx, h.prefix+"snapshots/"+seqName(seq)+".json")
			}
		}
	}
	return rewritten, nil
}

// redactSegment strips sealed keys from ops whose version was collected or
// whose share no longer stands, and the inline payloads of records no
// longer served. It reports whether anything changed.
func redactSegment(st *state, seg *segment) bool {
	changed := false
	for i := range seg.Ops {
		op := &seg.Ops[i]
		if m := op.Manifest; m != nil && st.Versions[m.Version] == nil && (m.Name != nil || m.NodeKey != nil || m.ContentKey != nil) {
			stub := *m
			stub.Name, stub.NodeKey, stub.ContentKey = nil, nil, nil
			op.Manifest = &stub
			changed = true
		}
		// Records of a removed (or moved away) append file, or trimmed off
		// its front, are never served again: drop their inline payloads.
		for j := range op.Records {
			r := &op.Records[j]
			n := st.Nodes[r.Record.Node]
			if r.Record.Sealed != nil && (n == nil || n.Removed || r.Position < n.TrimmedBefore) {
				r.Record.Sealed = nil
				changed = true
			}
		}
		if s := op.Share; s != nil && s.NodeKey != nil && st.Shares[s.ID] == nil && st.Revoked[s.ID] == nil {
			stub := *s
			stub.NodeKey = nil
			op.Share = &stub
			changed = true
		}
	}
	return changed
}
