package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"

	driveclient "github.com/poweur/cli/internal/drive"
	idpkg "github.com/poweur/identity"
	protocol "github.com/poweur/identity/drive"
)

// History re-wrap (EPIC-032 E32-T19). Append records cannot be rewritten in
// place, so a conversation log holding any seal v1 document is copied into a
// fresh log with every record re-sealed (v2 once the identity has an X-Wing
// key), the old log is removed and the copy takes its name. The relay drops
// the removed log's records at its next collection. A run interrupted after
// the copy resumes: a leftover copy is discarded and the log is redone, or, if
// the old log is already gone, the copy is given the name.

const rewrapSuffix = ".rewrap"

type historyRewrapped struct {
	Logs      int  `json:"logs"`
	Records   int  `json:"records"`
	Unchanged int  `json:"unchanged"`
	ReadState bool `json:"read_state"`
}

func isSealV1(raw []byte) bool {
	doc, err := idpkg.ParseSealedDocument(raw)
	return err == nil && (doc.Alg == "" || doc.Alg == idpkg.SealAlgorithm)
}

func (h *historyStore) rewrap(ctx context.Context) (*historyRewrapped, error) {
	if len(h.kemSeed) == 0 {
		return nil, errors.New("this identity has no post-quantum key yet: run `poweur identity kem` first")
	}
	dir, err := h.messagesDir(ctx)
	if err != nil {
		if driveGone(err) {
			return nil, errStorageUnavailable
		}
		return nil, err
	}
	files := h.drive()
	children, err := files.List(ctx, dir)
	if err != nil {
		return nil, err
	}
	byName := map[string]*driveclient.File{}
	for _, child := range children {
		byName[child.Name] = child
	}
	out := &historyRewrapped{}
	for _, child := range children {
		if child.Manifest.Mode != protocol.ModeAppend {
			continue
		}
		if base, ok := strings.CutSuffix(child.Name, rewrapSuffix); ok {
			if byName[base] == nil {
				// Interrupted after the old log was removed: finish the rename.
				if err := files.Move(ctx, child, dir, base); err != nil {
					return out, err
				}
				out.Logs++
			} else if err := files.Remove(ctx, child); err != nil {
				return out, err
			}
			continue
		}
		n, err := h.rewrapLog(ctx, dir, child)
		if err != nil {
			return out, err
		}
		if n == 0 {
			out.Unchanged++
			continue
		}
		out.Logs++
		out.Records += n
	}
	if out.ReadState, err = h.rewrapReadState(ctx); err != nil {
		return out, err
	}
	return out, nil
}

// rewrapLog re-seals one conversation, returning how many records it copied
// (zero when every record was already v2).
func (h *historyStore) rewrapLog(ctx context.Context, dir, log *driveclient.File) (int, error) {
	files := h.drive()
	rows, err := files.Tail(ctx, log, 1)
	if err != nil {
		return 0, err
	}
	classical := false
	for _, row := range rows {
		if isSealV1(row.Plain) {
			classical = true
			break
		}
	}
	if !classical {
		return 0, nil
	}
	copied, err := files.CreateAppend(ctx, dir, log.Name+rewrapSuffix)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		var record idpkg.HistoryRecord
		if err := h.open(row.Plain, &record); err != nil {
			return 0, err
		}
		sealed, err := h.seal(record)
		if err != nil {
			return 0, err
		}
		if _, err := files.Append(ctx, copied, sealed); err != nil {
			return 0, err
		}
	}
	name := log.Name
	if err := files.Remove(ctx, log); err != nil {
		return 0, err
	}
	if err := files.Move(ctx, copied, dir, name); err != nil {
		return 0, err
	}
	return len(rows), nil
}

// rewrapReadState rewrites read-state.json when it is still seal v1. A
// replace file keeps no old content once its version is collected.
func (h *historyStore) rewrapReadState(ctx context.Context) (bool, error) {
	children, err := h.drive().List(ctx, h.private)
	if err != nil {
		return false, err
	}
	for _, child := range children {
		if child.Name != "read-state.json" {
			continue
		}
		var buf bytes.Buffer
		if err := h.drive().Read(ctx, child, &buf); err != nil {
			return false, err
		}
		if !isSealV1(buf.Bytes()) {
			return false, nil
		}
		state, err := h.readMarks(ctx)
		if err != nil {
			return false, err
		}
		return true, h.writeMarks(ctx, state)
	}
	return false, nil
}
