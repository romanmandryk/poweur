package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/poweur/api/internal/buildinfo"
	"github.com/poweur/api/internal/telemetry"
	"github.com/poweur/api/internal/webpush"
	idpkg "github.com/poweur/identity"
)

const (
	DefaultListenAddr   = ":8080"
	DefaultRelayScheme  = "https"
	DefaultDNSTTL       = 300 * time.Second
	DefaultChallengeTTL = 60 * time.Second
	DefaultMinuteLimit  = 20
	DefaultHourLimit    = 200
	DefaultDayLimit     = 1000
	// Contact-request admissions charged to the *peer relay* that carried
	// them (EPIC-007 E07-T5). Hosted identities are cheap, so a flood is a
	// thousand fresh identities sending one request each — invisible to a
	// per-identity cap and obvious to a per-relay one. The numbers are
	// deliberately small: a contact request is a rare event per person, and
	// this bucket counts only requests-queue admissions, never conversation.
	DefaultRequestRelayMinuteLimit = 10
	DefaultRequestRelayHourLimit   = 60
	DefaultRequestRelayDayLimit    = 300
	// Global default is roughly 10× the per-sender hourly cap times an
	// expected-active-senders constant (here: 50). Tune per deployment via
	// env vars; 0 disables the global cap entirely.
	DefaultGlobalMinuteLimit = 1000
	DefaultGlobalHourLimit   = 100000
	DefaultGlobalDayLimit    = 1000000
	// Undelivered messages waiting for one identity, held in the relay's
	// memory as well as on disk. Messages from people and email from the
	// bridge are counted apart, so neither can crowd out the other. A full
	// message queue refuses the sender at once; a full email queue makes
	// the mail server wait and retry, so messages get the larger share.
	DefaultMaxInboxPerIdentity           = 200
	DefaultMaxInboxBytesPerIdentity      = 10 << 20
	DefaultMaxEmailInboxPerIdentity      = 100
	DefaultMaxEmailInboxBytesPerIdentity = 25 << 20
	// DefaultMaxInboxBytesTotal bounds everything queued on the relay.
	DefaultMaxInboxBytesTotal = 1 << 30
	// DefaultSpoolTTL is how long undelivered mail waits for a recipient who
	// never comes back (EPIC-009 E09-T1). Long enough for a holiday, short
	// enough that a dead identity is not a permanent storage cost.
	DefaultSpoolTTL = 30 * 24 * time.Hour
	// DefaultDriveRetention keeps superseded drive versions (for restore)
	// before collection deletes them and redacts their sealed keys from the
	// journal (EPIC-032 T6).
	DefaultDriveRetention = 30 * 24 * time.Hour
	// DefaultStaleIdentityMax is how long a sender's last verified identity
	// document stands in while their web and DNS are unreachable.
	DefaultStaleIdentityMax = 7 * 24 * time.Hour
	// DefaultIdentityStoreMax caps the stored sender documents.
	DefaultIdentityStoreMax = 100000
	// DefaultMaxStreamsPerIdentity allows a handful of devices without letting
	// a reconnect loop pin a connection per attempt.
	DefaultMaxStreamsPerIdentity = 8
	// DefaultStreamIdleTimeout closes a push stream after an hour; clients
	// reconnect, and catching up is a cursor read.
	DefaultStreamIdleTimeout  = time.Hour
	DefaultMaxAcksPerIdentity = 50
	// EPIC-003 storage defaults: 5 GiB per identity, 2 GiB max single file.
	DefaultMaxIdentityBytes = int64(5) << 30
	DefaultMaxFileBytes     = int64(2) << 30
	// StorageFS keeps drive objects on the POWEUR_DATA disk. StorageS3 keeps
	// them in an S3-compatible bucket. relay-fs was the removed v1 backend.
	StorageFS              = "fs"
	StorageS3              = "s3"
	DefaultStorageProvider = StorageFS
)

// RateLimits configures per-sender token-bucket caps. Each window resets on
// its own schedule (rolling minute / hour / day).
type RateLimits struct {
	PerMinute int
	PerHour   int
	PerDay    int
}

// GlobalRateLimits configures relay-wide caps that apply across all
// senders combined. They serve as a back-stop against many-sender DDoS
// patterns that individually stay under the per-sender cap. A zero value
// in any window disables that cap.
type GlobalRateLimits struct {
	PerMinute int
	PerHour   int
	PerDay    int
}

type Config struct {
	Telemetry           telemetry.Config
	TelemetryProxyError error
	ListenAddr          string
	// WebStaticDir, when set, serves the bundled web client SPA under GET /id/.
	WebStaticDir string
	RelayAddress string
	RelayScheme  string
	DNSTTL       time.Duration
	ChallengeTTL time.Duration
	// Version is the relay semver (buildinfo.Version unless VERSION is set).
	Version string
	// BuildTime and VersionHash are release metadata for GET / and /health.
	BuildTime        string
	VersionHash      string
	RateLimits       RateLimits
	GlobalRateLimits GlobalRateLimits
	// RequestRelayLimits caps contact-request admissions per *sending relay*
	// (EPIC-007 E07-T5). Keyed on the relay accountable for the sender, not
	// on the sender, because identities are cheap and relays are not.
	RequestRelayLimits RateLimits
	// EmailBridgeLimits replace RateLimits (and the global caps) for the
	// EMAIL_BRIDGE_ID sender: it delivers every user's mail, so the
	// per-person defaults would throttle the whole bridge.
	EmailBridgeLimits             RateLimits
	DNSProxyMode                  string
	MaxInboxPerIdentity           int
	MaxInboxBytesPerIdentity      int64
	MaxEmailInboxPerIdentity      int
	MaxEmailInboxBytesPerIdentity int64
	MaxInboxBytesTotal            int64
	// SpoolTTL retires undelivered messages and acks. 0 disables expiry.
	SpoolTTL time.Duration
	// DriveRetention (DRIVE_RETENTION) keeps superseded drive versions this
	// long; a daily collection then deletes them and their chunks and
	// redacts their sealed keys from the journal.
	DriveRetention time.Duration
	// SealV1Until (SEAL_V1_UNTIL, RFC3339 or YYYY-MM-DD) is the date after
	// which the relay refuses seal v1 envelopes to recipients that publish a
	// post-quantum key (EPIC-032 T9): their senders could have sealed v2.
	// Recipients without one still get v1. Zero (unset) never refuses.
	SealV1Until time.Time
	// MaxStreamsPerIdentity caps concurrent push streams per identity
	// (EPIC-009 E09-T2); 0 = unlimited.
	MaxStreamsPerIdentity int
	// StreamIdleTimeout closes a push stream after this long regardless of
	// traffic, so a forgotten tab does not hold a connection forever.
	// 0 disables the timeout.
	StreamIdleTimeout  time.Duration
	MaxAcksPerIdentity int
	DataDir            string
	// StaleIdentityMax is how old a stored sender identity document may be
	// and still verify a message when the sender's web and DNS can't be
	// reached (EPIC-029). Zero turns the fallback off.
	StaleIdentityMax time.Duration
	// IdentityCacheTTL is how long a resolved sender key is reused on the
	// message path. Zero means five minutes; negative turns the cache off
	// (tests). Not read from the environment.
	IdentityCacheTTL time.Duration
	// IdentityStoreMax caps how many sender documents are kept for it.
	IdentityStoreMax     int
	HostedDomains        []string
	ResolverAllowPrivate bool
	// RegistrationGate is "open" (default), "invite" or "pow" (EPIC-014:
	// hosted registration requires a solved proof-of-work challenge).
	RegistrationGate string
	// RegistrationPowBits is the PoW difficulty for REGISTRATION_GATE=pow
	// (0 = default; clamped by the pow window).
	RegistrationPowBits int
	// NamePolicy governs which hosted handles may be claimed (EPIC-018 E18-T1).
	// Operator configuration, loaded from NAME_* below; the character set is
	// not part of it and never configurable.
	NamePolicy idpkg.NamePolicy
	// NameBlockedFile is the path the blocked-terms list was read from, kept
	// for the startup log — an operator who typos it should see that no terms
	// loaded rather than assume the list is live.
	NameBlockedFile string
	// LauncherHost is the host that serves the claim flow for people who have
	// no identity yet (EPIC-018 E18-T3). Defaults to `id.<first hosted
	// domain>`; empty when nothing is hosted here. It is the *same* SPA on a
	// dedicated host, not a second app.
	//
	// It stays a single value because it is the *canonical* launcher — the one
	// a hand-off targets and the one docs name. LauncherHosts below is the set
	// that actually serves the flow.
	LauncherHost string
	// LauncherHosts is every host that serves the claim flow (EPIC-015 E15-T7).
	// Defaults to `id.<d>` *and* the bare `<d>` for each hosted domain: someone
	// typing the product's own domain is the commonest way to arrive, and
	// before this they were served the JSON service banner.
	//
	// LauncherHost is always the first entry, so a deployment that sets only
	// LAUNCHER_HOST keeps exactly today's behaviour.
	LauncherHosts []string
	// RegistrationInviteCodes are accepted invite_code values when gate=invite.
	RegistrationInviteCodes []string
	// OperatorToken lets the operator register a hosted name the name policy
	// holds back from everyone else (support.<domain>, a short handle). Sent
	// as X-Poweur-Operator-Token on POST /identities; the keys are still made
	// and held by the client. Empty (the default) disables it.
	OperatorToken string
	// MaxIdentityBytes is the per-identity storage quota (0 = unlimited).
	// Enforced on WebDAV PUT/MKCOL with 507 Insufficient Storage.
	MaxIdentityBytes int64
	// StorageQuotasFile gives individual identities their own quota, overriding
	// MaxIdentityBytes (default POWEUR_DATA/storage-quotas.json), used while
	// the store holds no relay/storage-quotas.json. The relay
	// re-reads it when it changes, so raising a limit needs no restart.
	StorageQuotasFile string
	// QuotaContact is who to ask for more space (a Poweur ID, usually),
	// named in over-quota errors and the quota report. Empty names nobody.
	QuotaContact string
	// MaxFileBytes caps a single uploaded file (0 = unlimited).
	MaxFileBytes int64
	// StorageProvider selects the drive object store: "fs" or "s3".
	// Filesystem objects live under POWEUR_DATA. An empty data directory with
	// "fs" is the memory-only relay and has no durable drive.
	StorageProvider string
	// S3Endpoint is host:port, or an http(s) URL whose scheme sets S3Secure.
	S3Endpoint string
	S3Bucket   string
	// S3Prefix is prepended to every object key. Empty stores drives/ at the
	// bucket root.
	S3Prefix       string
	S3Region       string
	S3AccessKey    string
	S3SecretKey    string
	S3SessionToken string
	// S3Secure uses TLS. A URL scheme in S3Endpoint overrides this.
	S3Secure bool
	// S3Presign lets clients upload and download chunks directly. Off means
	// those bytes go through the relay; conditional writes are still required.
	S3Presign bool
	// OAuthBridgeURL is the issuer of the OAuth/OIDC bridge this operator
	// runs or recommends (EPIC-022), e.g. https://oauth.poweur.org. Optional
	// and secret-free: hosted identities advertise it for IndieAuth discovery
	// and in their capabilities; the relay never talks to it.
	OAuthBridgeURL string
	// EmailBridgeID is the Poweur ID of the email bridge (EPIC-023) this
	// operator runs, e.g. email.poweur.net. Optional and secret-free: hosted
	// identities advertise it in their capabilities so clients can offer
	// `name@domain`; the relay never talks to it, and admits its `email.*`
	// messages only for users whose inbox policy names it.
	EmailBridgeID string

	// PushVAPIDPrivateKey is the relay's Web Push identity (EPIC-009
	// E09-T11): a raw P-256 private scalar, base64url. Empty disables
	// background push — the relay advertises none and SSE is all there is.
	// `poweur-relay vapid-keygen` prints a fresh one. Changing it orphans
	// every existing subscription (browsers bind them to the public key).
	PushVAPIDPrivateKey string
	// PushVAPIDSubject is the contact push services see (mailto: or
	// https:). Defaults to https://<LauncherHost>.
	PushVAPIDSubject string
	// PushEndpointHosts are the push-service hosts a subscription may point
	// at, matched as a domain suffix. The relay POSTs to whatever endpoint a
	// subscription names, so this list is what keeps that from being an
	// owner-controlled request to anywhere.
	PushEndpointHosts []string
	// PushCoalesce is how long the relay gathers events for one identity
	// before pushing, so a burst is one notification.
	PushCoalesce time.Duration

	// AppLinksIOSAppIDs are the store app's "<TeamID>.<bundle id>" values
	// (APP_LINKS_IOS_APP_IDS). With them the relay serves
	// /.well-known/apple-app-site-association so a scanned approve link
	// (/id/approve, EPIC-028) opens the installed app. Empty: not served.
	AppLinksIOSAppIDs []string
	// AppLinksAndroidPackage and AppLinksAndroidSHA256 (APP_LINKS_ANDROID_*)
	// are the Android app and its signing-certificate fingerprints for
	// /.well-known/assetlinks.json. Both are needed to serve it.
	AppLinksAndroidPackage string
	AppLinksAndroidSHA256  []string
}

// DefaultPushEndpointHosts are the browser vendors' push services.
var DefaultPushEndpointHosts = []string{
	"fcm.googleapis.com",        // Chrome, Edge on Android, most Chromium
	"push.apple.com",            // Safari / iOS home-screen apps (web.push.apple.com)
	"push.services.mozilla.com", // Firefox
	"notify.windows.com",        // Edge on Windows (wns2-*.notify.windows.com)
}

// DefaultPushCoalesce is the burst window for background pushes.
const DefaultPushCoalesce = 2 * time.Second

// PushSubject is the VAPID subject, falling back to the launcher's origin.
func (c Config) PushSubject() string {
	if c.PushVAPIDSubject != "" {
		return c.PushVAPIDSubject
	}
	if c.LauncherHost != "" {
		return "https://" + c.LauncherHost
	}
	return "https://" + c.RelayAddress
}

func (c Config) validateStorage() error {
	switch strings.ToLower(strings.TrimSpace(c.StorageProvider)) {
	case "", StorageFS:
		if c.S3Endpoint != "" || c.S3Bucket != "" || c.S3Prefix != "" || c.S3AccessKey != "" || c.S3SecretKey != "" || c.S3SessionToken != "" {
			return fmt.Errorf("S3_ENDPOINT, S3_BUCKET, S3_PREFIX and S3 credentials require STORAGE_PROVIDER=s3")
		}
		return nil
	case "relay-fs":
		return fmt.Errorf("invalid STORAGE_PROVIDER: relay-fs was removed; use fs or s3")
	case StorageS3:
		if strings.TrimSpace(c.S3Endpoint) == "" || strings.TrimSpace(c.S3Bucket) == "" {
			return fmt.Errorf("STORAGE_PROVIDER=s3 requires S3_ENDPOINT and S3_BUCKET")
		}
		if (strings.TrimSpace(c.S3AccessKey) == "") != (strings.TrimSpace(c.S3SecretKey) == "") {
			return fmt.Errorf("S3_ACCESS_KEY and S3_SECRET_KEY must be set together")
		}
		return nil
	default:
		return fmt.Errorf("invalid STORAGE_PROVIDER: %s (use fs|s3)", c.StorageProvider)
	}
}

func (c Config) Validate() error {
	if c.TelemetryProxyError != nil {
		return c.TelemetryProxyError
	}
	if err := c.Telemetry.Validate(); err != nil {
		return err
	}
	var missing []string
	if strings.TrimSpace(c.RelayAddress) == "" {
		missing = append(missing, "RELAY_ADDRESS")
	}
	if strings.TrimSpace(c.ListenAddr) == "" {
		missing = append(missing, "LISTEN_ADDR")
	}
	if c.DNSProxyMode != "" {
		switch strings.ToLower(c.DNSProxyMode) {
		case "auto", "always", "never":
		default:
			return fmt.Errorf("invalid DNS_PROXY_MODE: %s (use auto|always|never)", c.DNSProxyMode)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.RegistrationGate)) {
	case "", "open", "invite", "pow":
	default:
		return fmt.Errorf("invalid REGISTRATION_GATE: %s (use open|invite|pow)", c.RegistrationGate)
	}
	if err := c.validateStorage(); err != nil {
		return err
	}
	switch c.NamePolicy.BlockMode {
	case "", idpkg.BlockModeSubstring, idpkg.BlockModeExact:
	default:
		return fmt.Errorf("invalid NAME_BLOCK_MODE: %s (use substring|exact)", c.NamePolicy.BlockMode)
	}
	if c.NamePolicy.MinLen > c.NamePolicy.MaxLen && c.NamePolicy.MaxLen > 0 {
		return fmt.Errorf("NAME_MIN_LEN (%d) exceeds NAME_MAX_LEN (%d)",
			c.NamePolicy.MinLen, c.NamePolicy.MaxLen)
	}
	if c.NameBlockedFile != "" {
		if _, err := idpkg.LoadBlockedTerms(c.NameBlockedFile); err != nil {
			return fmt.Errorf("NAME_BLOCKED_FILE %s: %w", c.NameBlockedFile, err)
		}
	}
	if c.OAuthBridgeURL != "" {
		if _, err := idpkg.NormalizeOrigin(c.OAuthBridgeURL); err != nil {
			return fmt.Errorf("invalid OAUTH_BRIDGE_URL: %w", err)
		}
	}
	if c.EmailBridgeID != "" {
		if err := idpkg.ValidateIdentityName(c.EmailBridgeID); err != nil {
			return fmt.Errorf("invalid EMAIL_BRIDGE_ID: %w", err)
		}
	}
	if s := c.PushVAPIDSubject; s != "" && !strings.HasPrefix(s, "mailto:") && !strings.HasPrefix(s, "https://") {
		return fmt.Errorf("invalid PUSH_VAPID_SUBJECT: %s (use mailto: or https:)", s)
	}
	if c.PushVAPIDPrivateKey != "" {
		if _, err := webpush.VAPIDFromKey(c.PushVAPIDPrivateKey, c.PushSubject()); err != nil {
			return fmt.Errorf("invalid PUSH_VAPID_PRIVATE_KEY: %w", err)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("missing required config values: %s", strings.Join(missing, ", "))
}

// IsHostedDomain reports whether identity is under a configured hosted parent.
func (c Config) IsHostedDomain(identity string) bool {
	identity = strings.ToLower(strings.TrimSuffix(identity, "."))
	for _, d := range c.HostedDomains {
		parent := strings.ToLower(strings.TrimSuffix(d, "."))
		if parent == "" {
			continue
		}
		if identity == parent || strings.HasSuffix(identity, "."+parent) {
			return true
		}
	}
	return false
}

func FromEnv() Config {
	tc := telemetry.FromEnv()
	proxies, proxyErr := telemetry.ParseTrustedProxies(os.Getenv("TELEMETRY_TRUSTED_PROXIES"))
	tc.TrustedProxies = proxies
	return Config{
		Telemetry: tc, TelemetryProxyError: proxyErr,
		ListenAddr:                    getenv("LISTEN_ADDR", DefaultListenAddr),
		WebStaticDir:                  strings.TrimSpace(os.Getenv("WEB_STATIC_DIR")),
		OAuthBridgeURL:                strings.TrimRight(strings.TrimSpace(os.Getenv("OAUTH_BRIDGE_URL")), "/"),
		EmailBridgeID:                 strings.ToLower(strings.TrimSpace(os.Getenv("EMAIL_BRIDGE_ID"))),
		PushVAPIDPrivateKey:           strings.TrimSpace(os.Getenv("PUSH_VAPID_PRIVATE_KEY")),
		PushVAPIDSubject:              strings.TrimSpace(os.Getenv("PUSH_VAPID_SUBJECT")),
		PushEndpointHosts:             pushEndpointHostsFromEnv(),
		PushCoalesce:                  getenvDuration("PUSH_COALESCE", DefaultPushCoalesce),
		AppLinksIOSAppIDs:             splitList(os.Getenv("APP_LINKS_IOS_APP_IDS")),
		AppLinksAndroidPackage:        strings.TrimSpace(os.Getenv("APP_LINKS_ANDROID_PACKAGE")),
		AppLinksAndroidSHA256:         splitList(os.Getenv("APP_LINKS_ANDROID_SHA256")),
		RelayAddress:                  os.Getenv("RELAY_ADDRESS"),
		RelayScheme:                   getenv("RELAY_SCHEME", DefaultRelayScheme),
		DNSTTL:                        getenvDuration("DNS_TTL", DefaultDNSTTL),
		ChallengeTTL:                  getenvDuration("CHALLENGE_TTL", DefaultChallengeTTL),
		Version:                       getenv("VERSION", buildinfo.Version),
		BuildTime:                     getenv("BUILD_TIME", buildinfo.Time),
		VersionHash:                   getenv("VERSION_HASH", buildinfo.Hash),
		DNSProxyMode:                  strings.ToLower(getenv("DNS_PROXY_MODE", "auto")),
		MaxInboxPerIdentity:           getenvInt("MAX_INBOX_PER_IDENTITY", DefaultMaxInboxPerIdentity),
		MaxInboxBytesPerIdentity:      int64(getenvInt("MAX_INBOX_BYTES_PER_IDENTITY", DefaultMaxInboxBytesPerIdentity)),
		MaxEmailInboxPerIdentity:      getenvInt("MAX_EMAIL_INBOX_PER_IDENTITY", DefaultMaxEmailInboxPerIdentity),
		MaxEmailInboxBytesPerIdentity: int64(getenvInt("MAX_EMAIL_INBOX_BYTES_PER_IDENTITY", DefaultMaxEmailInboxBytesPerIdentity)),
		MaxInboxBytesTotal:            int64(getenvInt("MAX_INBOX_BYTES_TOTAL", DefaultMaxInboxBytesTotal)),
		SpoolTTL:                      getenvDuration("SPOOL_TTL", DefaultSpoolTTL),
		DriveRetention:                getenvDuration("DRIVE_RETENTION", DefaultDriveRetention),
		SealV1Until:                   getenvDate("SEAL_V1_UNTIL"),
		MaxStreamsPerIdentity:         getenvInt("MAX_STREAMS_PER_IDENTITY", DefaultMaxStreamsPerIdentity),
		StreamIdleTimeout:             getenvDuration("STREAM_IDLE_TIMEOUT", DefaultStreamIdleTimeout),
		MaxAcksPerIdentity:            getenvInt("MAX_ACKS_PER_IDENTITY", DefaultMaxAcksPerIdentity),
		DataDir:                       strings.TrimSpace(os.Getenv("POWEUR_DATA")),
		StaleIdentityMax:              getenvDuration("RELAY_STALE_IDENTITY_MAX", DefaultStaleIdentityMax),
		IdentityStoreMax:              getenvInt("RELAY_IDENTITY_STORE_MAX", DefaultIdentityStoreMax),
		HostedDomains:                 splitCSV(os.Getenv("HOSTED_DOMAINS")),
		ResolverAllowPrivate:          getenvBool("RESOLVER_ALLOW_PRIVATE"),
		RegistrationGate:              strings.ToLower(getenv("REGISTRATION_GATE", "open")),
		RegistrationPowBits:           int(getenvInt64("REGISTRATION_POW_BITS", 0)),
		NamePolicy:                    namePolicyFromEnv(),
		LauncherHost:                  launcherHostFromEnv(),
		LauncherHosts:                 launcherHostsFromEnv(),
		NameBlockedFile:               strings.TrimSpace(os.Getenv("NAME_BLOCKED_FILE")),
		RegistrationInviteCodes:       splitCSVRaw(os.Getenv("REGISTRATION_INVITE_CODES")),
		OperatorToken:                 strings.TrimSpace(os.Getenv("OPERATOR_TOKEN")),
		MaxIdentityBytes:              getenvInt64("MAX_IDENTITY_BYTES", DefaultMaxIdentityBytes),
		MaxFileBytes:                  getenvInt64("MAX_FILE_BYTES", DefaultMaxFileBytes),
		StorageQuotasFile:             storageQuotasFileFromEnv(),
		QuotaContact:                  strings.ToLower(strings.TrimSpace(os.Getenv("QUOTA_CONTACT"))),
		StorageProvider:               strings.ToLower(getenv("STORAGE_PROVIDER", DefaultStorageProvider)),
		S3Endpoint:                    strings.TrimSpace(os.Getenv("S3_ENDPOINT")),
		S3Bucket:                      strings.TrimSpace(os.Getenv("S3_BUCKET")),
		S3Prefix:                      strings.Trim(strings.TrimSpace(os.Getenv("S3_PREFIX")), "/"),
		S3Region:                      getenv("S3_REGION", "us-east-1"),
		S3AccessKey:                   os.Getenv("S3_ACCESS_KEY"),
		S3SecretKey:                   os.Getenv("S3_SECRET_KEY"),
		S3SessionToken:                os.Getenv("S3_SESSION_TOKEN"),
		S3Secure:                      getenvBoolDefault("S3_SECURE", true),
		S3Presign:                     getenvBoolDefault("S3_PRESIGN", true),
		RateLimits: RateLimits{
			PerMinute: getenvInt("RATE_LIMIT_MINUTE", DefaultMinuteLimit),
			PerHour:   getenvInt("RATE_LIMIT_HOUR", DefaultHourLimit),
			PerDay:    getenvInt("RATE_LIMIT_DAY", DefaultDayLimit),
		},
		GlobalRateLimits: GlobalRateLimits{
			PerMinute: getenvInt("GLOBAL_RATE_LIMIT_MINUTE", DefaultGlobalMinuteLimit),
			PerHour:   getenvInt("GLOBAL_RATE_LIMIT_HOUR", DefaultGlobalHourLimit),
			PerDay:    getenvInt("GLOBAL_RATE_LIMIT_DAY", DefaultGlobalDayLimit),
		},
		EmailBridgeLimits: RateLimits{
			PerMinute: getenvInt("EMAIL_BRIDGE_RATE_LIMIT_MINUTE", 600),
			PerHour:   getenvInt("EMAIL_BRIDGE_RATE_LIMIT_HOUR", 20000),
			PerDay:    getenvInt("EMAIL_BRIDGE_RATE_LIMIT_DAY", 200000),
		},
		RequestRelayLimits: RateLimits{
			PerMinute: getenvInt("REQUEST_RELAY_LIMIT_MINUTE", DefaultRequestRelayMinuteLimit),
			PerHour:   getenvInt("REQUEST_RELAY_LIMIT_HOUR", DefaultRequestRelayHourLimit),
			PerDay:    getenvInt("REQUEST_RELAY_LIMIT_DAY", DefaultRequestRelayDayLimit),
		},
	}
}

// namePolicyFromEnv builds the hosted name policy from NAME_*.
//
// Defaults are the package's dev-friendly ones (MinLen 3), not the production
// values: the fixtures and the integration suite are full of "bob", and a
// production deployment sets NAME_MIN_LEN=6 in its own config. A blocked-terms
// file that cannot be read is logged by the caller and treated as no terms —
// a relay must not refuse to boot over a profanity list.
func namePolicyFromEnv() idpkg.NamePolicy {
	policy := idpkg.DefaultHostedPolicy()
	policy.MinLen = getenvInt("NAME_MIN_LEN", policy.MinLen)
	policy.MaxLen = getenvInt("NAME_MAX_LEN", 24)
	policy.DisallowHyphen = !getenvBoolDefault("NAME_ALLOW_HYPHEN", true)
	policy.DisallowDigits = !getenvBoolDefault("NAME_ALLOW_DIGITS", true)
	policy.Reserved = splitCSV(os.Getenv("NAME_RESERVED"))
	policy.BlockMode = strings.ToLower(getenv("NAME_BLOCK_MODE", idpkg.BlockModeSubstring))
	if terms, err := idpkg.LoadBlockedTerms(os.Getenv("NAME_BLOCKED_FILE")); err == nil {
		policy.Blocked = terms
	}
	return policy
}

// pushEndpointHostsFromEnv reads PUSH_ENDPOINT_HOSTS, defaulting to the
// browser vendors' push services.
func pushEndpointHostsFromEnv() []string {
	if hosts := splitCSV(os.Getenv("PUSH_ENDPOINT_HOSTS")); len(hosts) > 0 {
		return hosts
	}
	return append([]string(nil), DefaultPushEndpointHosts...)
}

// launcherHostFromEnv resolves LAUNCHER_HOST, defaulting to `id.<first hosted
// domain>`. `id` is a reserved label (E18-T1), so the host can never collide
// with an identity someone claimed.
func launcherHostFromEnv() string {
	if explicit := strings.ToLower(strings.TrimSpace(os.Getenv("LAUNCHER_HOST"))); explicit != "" {
		return explicit
	}
	for _, domain := range splitCSV(os.Getenv("HOSTED_DOMAINS")) {
		parent := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if parent != "" {
			return "id." + parent
		}
	}
	return ""
}

// launcherHostsFromEnv resolves the set of hosts that serve the claim flow.
//
// LAUNCHER_HOSTS wins when set. Otherwise an explicit LAUNCHER_HOST stays a set
// of one — an operator who named a single host meant a single host, and
// silently adding the apex to their deployment would serve the SPA somewhere
// they did not ask for. Only the *default* expands to both `id.<d>` and `<d>`.
func launcherHostsFromEnv() []string {
	if explicit := splitCSV(os.Getenv("LAUNCHER_HOSTS")); len(explicit) > 0 {
		return normalizeHosts(explicit)
	}
	if explicit := strings.TrimSpace(os.Getenv("LAUNCHER_HOST")); explicit != "" {
		return normalizeHosts([]string{explicit})
	}
	var hosts []string
	for _, domain := range splitCSV(os.Getenv("HOSTED_DOMAINS")) {
		parent := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if parent == "" {
			continue
		}
		hosts = append(hosts, "id."+parent, parent)
	}
	return normalizeHosts(hosts)
}

// normalizeHosts lowercases, strips the root dot and drops duplicates while
// keeping first-seen order — the first entry is the canonical launcher.
func normalizeHosts(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, h := range in {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, host)
	}
	return out
}

// IsLauncherHost reports whether host serves the claim flow. Host may carry a
// port and a trailing root dot; both are stripped before comparison.
func (c Config) IsLauncherHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for _, h := range c.LauncherHosts {
		if host == h {
			return true
		}
	}
	// A Config literal built in a test may set LauncherHost alone.
	return c.LauncherHost != "" && host == strings.ToLower(strings.TrimSuffix(c.LauncherHost, "."))
}

// getenvBoolDefault differs from getenvBool: these two flags default to true,
// so an unset variable must not read as false.
func getenvBoolDefault(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// splitList is a comma-separated list kept as written: Apple Team IDs and
// certificate fingerprints are upper case.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitCSV(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// splitCSVRaw splits on commas without lowercasing (invite codes).
func splitCSVRaw(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func getenvBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func getenvInt(key string, fallback int) int {
	if value := os.Getenv(key); value != "" {
		parsed, err := strconv.Atoi(value)
		if err == nil {
			return parsed
		}
	}
	return fallback
}

// storageQuotasFileFromEnv is STORAGE_QUOTAS_FILE, or storage-quotas.json in
// POWEUR_DATA. Without either there is no override file.
func storageQuotasFileFromEnv() string {
	if path := strings.TrimSpace(os.Getenv("STORAGE_QUOTAS_FILE")); path != "" {
		return path
	}
	if dir := strings.TrimSpace(os.Getenv("POWEUR_DATA")); dir != "" {
		return filepath.Join(dir, "storage-quotas.json")
	}
	return ""
}

func getenvInt64(key string, fallback int64) int64 {
	if value := os.Getenv(key); value != "" {
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err == nil {
			return parsed
		}
	}
	return fallback
}

// getenvDate reads an RFC3339 time or a YYYY-MM-DD date (midnight UTC);
// unset or unparseable is the zero time.
func getenvDate(key string) time.Time {
	value := strings.TrimSpace(os.Getenv(key))
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t
	}
	if t, err := time.Parse("2006-01-02", value); err == nil {
		return t
	}
	return time.Time{}
}

func getenvDuration(key string, fallback time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		parsed, err := time.ParseDuration(value)
		if err == nil {
			return parsed
		}
	}
	return fallback
}
