package engine

import (
	"context"
	"testing"
	"time"

	"github.com/poweur/identity/drive"
)

// A share re-issued for the same grant (a re-wrap or a rotation) replaces
// the old one outright: no revoked copy keeps its sealed key, and no
// rotation is forced, since the member keeps the same access.
func TestReissuedShareIsDroppedNotRevoked(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	root := f.root()
	docs := f.folder(root, nameHash(1))
	old := f.grant(docs, bob, drive.RoleRead)
	fresh := f.grant(docs, bob, drive.RoleRead)
	if err := f.unshare(owner, old.ID); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.eng.Node(ctx, owner, docs); n.RotateRequired {
		t.Fatal("replacing a share with an equal one forced a rotation")
	}
	active, revoked, err := f.eng.SharesOn(ctx, owner, docs)
	if err != nil || len(revoked) != 0 || len(active) != 1 || active[0].ID != fresh.ID {
		t.Fatalf("shares after re-issue: %+v %+v %v", active, revoked, err)
	}
	// A narrower re-issue is no replacement: the old share is revoked.
	admin := f.grant(docs, bob, drive.RoleAdmin)
	if err := f.unshare(owner, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, revoked, _ := f.eng.SharesOn(ctx, owner, docs); len(revoked) != 1 || revoked[0].Share.ID != admin.ID {
		t.Fatalf("narrower re-issue dropped the admin share: %+v", revoked)
	}
}

// After a collection, no journal segment keeps the envelopes of a collected
// version or the node key of a superseded share, older snapshots are gone,
// and the drive still loads and reads append records (EPIC-032 T6).
func TestCollectRedactsJournal(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	root := f.root()
	file, first := f.file(root, nameHash(1), drive.ModeReplace, f.chunk("content"))
	log, _ := f.file(root, nameHash(2), drive.ModeAppend)
	rec := record(f, log, owner, 1, "", f.chunk("entry"))
	if _, err := f.eng.Commit(ctx, owner, Request{ID: hexID(16), Records: []drive.AppendRecord{rec}}); err != nil {
		t.Fatal(err)
	}
	// Re-wrap the file: new key and content-key envelopes, then a move in
	// place for the name, so the create version carries none of them.
	old := f.grant(file, bob, drive.RoleRead)
	if err := f.rotate(file); err != nil {
		t.Fatal(err)
	}
	n, _ := f.eng.Node(ctx, owner, file)
	head, _ := f.eng.Version(ctx, owner, file, n.Head)
	f.mustCommit(drive.Manifest{Format: 1, Drive: owner, Node: file, Version: hexID(16), Parent: n.Head, Operation: drive.OpMove,
		Author: owner, Generation: n.Generation, Kind: drive.KindFile, Mode: drive.ModeReplace, Folder: root,
		Name: payload(7), NameHash: nameHash(1), NodeKey: payload(8), Count: n.Count, Pages: head.Pages}, nil)
	f.grant(file, bob, drive.RoleRead)
	if err := f.unshare(owner, old.ID); err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(31 * 24 * time.Hour)
	res, err := f.eng.Collect(ctx, owner)
	if err != nil || res.Redacted == 0 {
		t.Fatalf("collect: %+v %v", res, err)
	}
	prefix, _ := drivePrefix(owner)
	seqs, _ := listSeqs(ctx, f.store, prefix+"journal/")
	for _, seq := range seqs {
		seg, _, err := loadSegment(ctx, f.store, prefix, seq)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range seg.Ops {
			if m := op.Manifest; m != nil && m.Version == first && (m.NodeKey != nil || m.Name != nil || m.ContentKey != nil) {
				t.Fatalf("segment %d keeps the collected version's envelopes", seq)
			}
			if s := op.Share; s != nil && s.ID == old.ID && s.NodeKey != nil {
				t.Fatalf("segment %d keeps the superseded share's node key", seq)
			}
		}
	}
	snaps, _ := listSeqs(ctx, f.store, prefix+"snapshots/")
	if len(snaps) != 1 {
		t.Fatalf("snapshots after redaction: %v", snaps)
	}
	// A second pass has nothing left to rewrite.
	if again, err := f.eng.Collect(ctx, owner); err != nil || again.Redacted != 0 {
		t.Fatalf("second collect: %+v %v", again, err)
	}
	// The drive reloads from the snapshot and still serves records.
	f.eng.Forget()
	if _, err := f.eng.Node(ctx, owner, file); err != nil {
		t.Fatal(err)
	}
	got, _, err := f.eng.Records(ctx, owner, log, 1, 10)
	if err != nil || len(got) != 1 || got[0].Record.Sequence != 1 {
		t.Fatalf("records after redaction: %+v %v", got, err)
	}
	if ids, err := f.eng.Drives(ctx); err != nil || len(ids) != 1 || ids[0] != owner {
		t.Fatalf("drive index: %v %v", ids, err)
	}
	if all, err := f.eng.CollectAll(ctx); err != nil || all.Redacted != 0 {
		t.Fatalf("collect all: %+v %v", all, err)
	}
}

// Records of a removed append file are not served again: after collection
// no journal segment keeps their inline sealed payload (EPIC-032 T19, the
// history re-wrap replaces a log and removes the old one).
func TestCollectRedactsRecordsOfRemovedLogs(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	root := f.root()
	log, _ := f.file(root, nameHash(3), drive.ModeAppend)
	rec := drive.AppendRecord{Format: 1, Drive: owner, Node: log, Author: owner, Generation: 1, Sequence: 1, Chunks: []drive.ChunkRef{}, Sealed: payload(9)}
	if err := rec.Sign(f.keys[owner]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.eng.Commit(ctx, owner, Request{ID: hexID(16), Records: []drive.AppendRecord{rec}}); err != nil {
		t.Fatal(err)
	}
	n, _ := f.eng.Node(ctx, owner, log)
	f.mustCommit(drive.Manifest{Format: 1, Drive: owner, Node: log, Version: hexID(16), Parent: n.Head, Operation: drive.OpRemove,
		Author: owner, Generation: 1, Kind: drive.KindFile, Mode: drive.ModeAppend, Pages: []string{}}, nil)
	f.clock = f.clock.Add(31 * 24 * time.Hour)
	if _, err := f.eng.Collect(ctx, owner); err != nil {
		t.Fatal(err)
	}
	prefix, _ := drivePrefix(owner)
	seqs, _ := listSeqs(ctx, f.store, prefix+"journal/")
	for _, seq := range seqs {
		seg, _, _ := loadSegment(ctx, f.store, prefix, seq)
		for _, op := range seg.Ops {
			for _, r := range op.Records {
				if r.Record.Node == log && r.Record.Sealed != nil {
					t.Fatalf("segment %d keeps a removed log's record payload", seq)
				}
			}
		}
	}
	f.eng.Forget()
	if _, err := f.eng.Node(ctx, owner, root); err != nil {
		t.Fatalf("reload after record redaction: %v", err)
	}
}
