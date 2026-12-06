package drive

import (
	"context"
	"errors"

	protocol "github.com/poweur/identity/drive"
)

// Rewrapped reports a re-wrap: nodes whose envelopes were re-sealed, nodes
// that had to rotate (a revocation was pending), shares re-issued, and the
// key-bearing shares that stay classical — links (their secret is not ours
// to re-seal to) or members whose key did not resolve — must be recreated.
type Rewrapped struct {
	Nodes    int
	Rotated  int
	Skipped  int
	Reissued int
	Stale    []protocol.Share
	// Classical shares go to members or groups with no X-Wing key yet.
	Classical []protocol.Share
}

// RewrapProgress is told about each node as the walk reaches it.
type RewrapProgress func(done int, node string, changed bool)

// Rewrap moves file and everything below it to post-quantum seals
// (EPIC-032 T6) without changing any key: a node whose node-key, name or
// content-key envelope is seal v1 gets a version re-sealing the same keys
// v2 (a move in place; a rotation for the root), and every
// key-bearing share still sealed v1 is re-issued v2 and the old one
// removed. Content is not re-encrypted. Nodes already post-quantum are
// skipped, so an interrupted run resumes where it stopped. A node waiting
// for a rotation after a revocation is rotated instead (new keys).
//
// The relay drops the superseded versions and shares, and redacts them from
// its journal, at its next collection after DRIVE_RETENTION.
func (f *Files) Rewrap(ctx context.Context, file *File, progress RewrapProgress) (*Rewrapped, error) {
	parentKey := f.EncryptionKey
	var parent *File
	if file.Folder != "" {
		p, err := f.Open(ctx, file.Folder)
		if err != nil {
			return nil, err
		}
		parent, parentKey = p, p.NodeKey
	} else if !f.owner() {
		return nil, errors.New("only the owner re-wraps the root")
	}
	if f.isIdentityKey(parentKey) && len(f.KEMSeed) == 0 {
		return nil, errors.New("this identity has no X-Wing key yet: publish one with `poweur identity kem` first")
	}
	shares, err := f.Client.Shares(ctx)
	if err != nil {
		return nil, err
	}
	out := &Rewrapped{}
	done := 0
	var walk func(n, parent *File, parentKey []byte) error
	walk = func(n, parent *File, parentKey []byte) error {
		if n.Public {
			return nil
		}
		// List first: the children open through this node's key, which a
		// re-wrap keeps, but its head is about to change.
		var children []*File
		if n.Manifest.Kind == protocol.KindFolder {
			var err error
			if children, err = f.List(ctx, n); err != nil {
				return err
			}
		}
		info, err := f.nodeInfo(ctx, n.Manifest.Node)
		if err != nil {
			return err
		}
		if info.RotateRequired {
			rotated, err := f.Rotate(ctx, n)
			if err != nil {
				return err
			}
			out.Rotated++
			out.Reissued += rotated.Reissued
			out.Stale = append(out.Stale, rotated.Stale...)
			done++
			if progress != nil {
				progress(done, n.Manifest.Node, true)
			}
			return nil // Rotate re-keyed and re-sealed the whole subtree
		}
		changed := false
		if n.Classical {
			if n, err = f.reseal(ctx, n, parent, parentKey); err != nil {
				return err
			}
			out.Nodes++
			changed = true
		}
		for _, s := range shares {
			if s.Node != n.Manifest.Node || !protocol.KeyBearing(s.Role) || s.NodeKey == nil {
				continue
			}
			stale := s.Generation < n.Manifest.Generation // the reseal moved the node on
			if !stale && protocol.IsPostQuantum(*s.NodeKey) {
				continue
			}
			if s.Link != "" || f.EncryptionKeys == nil {
				out.Stale = append(out.Stale, s)
				continue
			}
			recipient, err := f.EncryptionKeys(ctx, s.Member)
			if err != nil {
				out.Stale = append(out.Stale, s)
				continue
			}
			if len(recipient) == 32 {
				// No X-Wing key yet: the share stays classical, re-issued only
				// when the reseal moved the node to a new generation.
				out.Classical = append(out.Classical, s)
				if !stale {
					continue
				}
			}
			if _, err := f.issue(ctx, n, s, recipient, nil, nil); err != nil {
				return err
			}
			if err := f.Client.Unshare(ctx, s.ID); err != nil {
				return err
			}
			out.Reissued++
			changed = true
		}
		if !changed {
			out.Skipped++
		}
		done++
		if progress != nil {
			progress(done, n.Manifest.Node, changed)
		}
		for _, child := range children {
			if err := walk(child, n, n.NodeKey); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(file, parent, parentKey); err != nil {
		return out, err
	}
	f.sharesLoaded, f.nodeShares, f.opened = false, nil, nil
	return out, nil
}

// reseal re-seals n's envelopes v2 with its keys unchanged. Below the root
// that is a move in place carrying the node key, name and content key: the
// generation stays, and with it the chunks' encryption. The root (a folder,
// no chunks, nothing to move into) gets a rotation version instead.
func (f *Files) reseal(ctx context.Context, n, parent *File, parentKey []byte) (*File, error) {
	out := &File{Manifest: n.Manifest, Name: n.Name, Folder: n.Folder, NodeKey: n.NodeKey, ContentKey: n.ContentKey}
	if parent != nil {
		if err := f.move(ctx, out, parent, out.Name, true); err != nil {
			return nil, err
		}
		return out, nil
	}
	m, err := f.next(n, protocol.OpRotate)
	if err != nil {
		return nil, err
	}
	m.Generation = n.Manifest.Generation + 1
	target, err := f.sealTarget(parentKey)
	if err != nil {
		return nil, err
	}
	wrapped, err := protocol.SealKey(target, n.NodeKey, contextFor(m, protocol.PurposeNodeKey))
	if err != nil {
		return nil, err
	}
	m.NodeKey = &wrapped
	if err = m.Sign(f.Client.Key); err != nil {
		return nil, err
	}
	if _, err = f.Client.Commit(ctx, Commit{Manifest: &m}); err != nil {
		return nil, err
	}
	out.Manifest = m
	return out, nil
}
