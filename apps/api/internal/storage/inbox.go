package storage

import (
	"time"
)

type StoredMessage struct {
	ID        string `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Timestamp string `json:"timestamp"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	// PQSignature is handed back so recipients that pinned the sender's
	// ML-DSA key can check it (PCP-0013 §6).
	PQSignature string `json:"pq_signature,omitempty"`
	Type        string `json:"type,omitempty"`
	// ThreadID, ExpiresAt and Metadata are part of what the sender signed
	// (EPIC-009 E09-T3), so the spool has to hand them back verbatim: a
	// recipient that recomputes the canonical string without them would
	// reject a message the relay already verified.
	ThreadID   string                `json:"thread_id,omitempty"`
	ExpiresAt  string                `json:"expires_at,omitempty"`
	Metadata   map[string]string     `json:"metadata,omitempty"`
	SessionID  string                `json:"session_id,omitempty"`
	Encryption *StoredEncryptionMeta `json:"encryption,omitempty"`
}

// StoredEncryptionMeta mirrors the encryption envelope carried on the wire.
// Preserving these fields is what lets the recipient decrypt the payload
// later when draining the inbox.
type StoredEncryptionMeta struct {
	Alg                string `json:"alg"`
	EphemeralPublicKey string `json:"ephemeral_public_key"`
	Nonce              string `json:"nonce"`
}

// InboxStore holds undelivered messages. Durable when opened with a data dir
// (EPIC-009 E09-T1): a relay restart used to lose every message nobody had
// polled for yet.
type InboxStore struct {
	spool *spool[StoredMessage]
}

// NewInboxStore returns a memory-only inbox — restart loses undelivered mail.
// Used by tests and by relays configured without POWEUR_DATA.
func NewInboxStore() *InboxStore {
	s, _ := newSpool[StoredMessage](nil, "messages")
	s.size = messageSize
	return &InboxStore{spool: s}
}

// messageSize approximates what a queued message holds in memory: its
// payload and signature dominate.
func messageSize(m StoredMessage) int64 {
	n := len(m.Payload) + len(m.Signature) + len(m.ID) + len(m.Sender) + len(m.Recipient) + len(m.Type) + len(m.ThreadID) + 256
	for k, v := range m.Metadata {
		n += len(k) + len(v)
	}
	return int64(n)
}

// OpenInboxStore spools under relay/spool/messages, loading whatever a
// previous process left behind.
func OpenInboxStore(objects Objects) (*InboxStore, error) {
	s, err := newSpoolSized[StoredMessage](objects, "messages", messageSize)
	if err != nil {
		return nil, err
	}
	return &InboxStore{spool: s}, nil
}

// Add appends msg to the identity's inbox. Returns false without storing when
// the inbox is at capacity (max > 0), so the caller can return a 503 and let
// the sender retry later rather than silently losing the message.
func (s *InboxStore) Add(identity string, msg StoredMessage, max int) bool {
	return s.spool.add(identity, msg, max, false)
}

// AddLimited is Add with per-class limits: the count and byte limits count
// only messages in `class` (the relay keeps email from the bridge and
// everything else apart), and Total bounds every queued message together.
func (s *InboxStore) AddLimited(identity string, msg StoredMessage, limits SpoolLimits, class func(StoredMessage) bool) bool {
	return s.spool.addLimited(identity, msg, limits, class)
}

// Bytes is the size of everything queued, for metrics and the relay-wide limit.
func (s *InboxStore) Bytes() int64 { return s.spool.bytes() }

// Drain returns everything and forgets it — the pre-cursor pickup, kept for
// clients that have not moved to `?since=`.
func (s *InboxStore) Drain(identity string) []StoredMessage {
	return s.spool.drain(identity)
}

// Since returns messages after `cursor` and leaves them in place; the returned
// cursor is what the client acknowledges with Consume once it has them.
func (s *InboxStore) Since(identity, cursor string) ([]StoredMessage, string) {
	return s.spool.since(identity, cursor)
}

// Consume forgets everything through `cursor`. Splitting this from the read is
// the point of the change: a connection that drops after the relay has already
// deleted the messages loses them.
func (s *InboxStore) Consume(identity, cursor string) int {
	return s.spool.consume(identity, cursor)
}

// Expire drops messages older than `before`, reporting them so the caller can
// tell each sender their message was never collected.
func (s *InboxStore) Expire(before time.Time) []ExpiredEntry[StoredMessage] {
	return s.spool.expire(before)
}

// Pending is how many messages are waiting for an identity.
func (s *InboxStore) Pending(identity string) int { return s.spool.count(identity) }

// Depth is the aggregate queue size; it reveals no identity names.
func (s *InboxStore) Depth() int64 {
	s.spool.mu.Lock()
	defer s.spool.mu.Unlock()
	var n int64
	for _, entries := range s.spool.entries {
		n += int64(len(entries))
	}
	return n
}
