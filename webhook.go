package stripe

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/web"
)

// SignatureHeader is the HTTP header carrying Stripe's HMAC-SHA256 signature.
const SignatureHeader = "Stripe-Signature"

// WebhookError represents a Stripe webhook verification or payload parsing failure.
type WebhookError struct {
	Code    int
	Message string
}

func (e WebhookError) Error() string   { return e.Message }
func (e WebhookError) StatusCode() int { return e.Code }

var (
	ErrWebhookDisabled           = WebhookError{Code: http.StatusNotFound, Message: "Stripe webhooks are disabled."}
	ErrWebhookUnconfigured       = WebhookError{Code: http.StatusServiceUnavailable, Message: "Stripe webhook signing secret is not configured."}
	ErrWebhookMissingSignature   = WebhookError{Code: http.StatusBadRequest, Message: "Missing Stripe-Signature header."}
	ErrWebhookMalformedSignature = WebhookError{Code: http.StatusBadRequest, Message: "Malformed Stripe-Signature header."}
	ErrWebhookExpiredTimestamp   = WebhookError{Code: http.StatusBadRequest, Message: "Stripe webhook timestamp is outside the allowed replay tolerance."}
	ErrWebhookInvalidSignature   = WebhookError{Code: http.StatusUnauthorized, Message: "Stripe webhook signature verification failed."}
	ErrWebhookInvalidPayload     = WebhookError{Code: http.StatusBadRequest, Message: "Stripe webhook payload is not valid JSON."}
	ErrWebhookPayloadTooLarge    = WebhookError{Code: http.StatusRequestEntityTooLarge, Message: "Stripe webhook payload exceeds maximum allowed size."}
	ErrWebhookMethodNotAllowed   = WebhookError{Code: http.StatusMethodNotAllowed, Message: "Method not allowed."}
	ErrWebhookLivemodeMismatch   = WebhookError{Code: http.StatusBadRequest, Message: "Stripe webhook livemode does not match expected environment."}
	ErrWebhookInProgress         = WebhookError{Code: http.StatusServiceUnavailable, Message: "Stripe webhook delivery is currently in progress."}
)

// DedupStore atomically claims Stripe event IDs to suppress duplicate deliveries.
// Multi-replica deployments must provide a shared store (e.g. Redis or Postgres);
// MemoryDedupStore is process-local.
type DedupStore interface {
	// Claim returns true if key was newly claimed, or false if already claimed.
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
	// Release deletes key so a failed handler delivery can be retried.
	Release(ctx context.Context, key string) error
}

// DedupStatus reports the result of acquiring a webhook processing lease.
type DedupStatus int

const (
	// DedupAcquired means this worker acquired an exclusive processing lease.
	DedupAcquired DedupStatus = iota
	// DedupInProgress means another worker currently holds an unexpired processing lease.
	DedupInProgress
	// DedupCompleted means this event was already processed to completion.
	DedupCompleted
)

// LeaseDedupStore is an optional extension of DedupStore that separates temporary
// processing leases (with ownership tokens and renewal) from durable completion markers.
// Implementations must enforce ownership checks on RenewLease, CompleteLease, and ReleaseLease
// so an expired worker can never overwrite or delete a newer worker's lease.
type LeaseDedupStore interface {
	DedupStore
	AcquireLease(ctx context.Context, key, owner string, ttl time.Duration) (DedupStatus, error)
	RenewLease(ctx context.Context, key, owner string, ttl time.Duration) (bool, error)
	CompleteLease(ctx context.Context, key, owner string, completedTTL time.Duration) (bool, error)
	ReleaseLease(ctx context.Context, key, owner string) error
}

type memoryDedupEntry struct {
	expiresAt time.Time
	owner     string
	completed bool
}

// MemoryDedupStore is a thread-safe, process-local in-memory DedupStore and LeaseDedupStore
// with TTL eviction and an optional injectable clock.
type MemoryDedupStore struct {
	// Now optionally overrides the clock for deterministic lease/TTL tests.
	Now func() time.Time

	mu        sync.Mutex
	entries   map[string]memoryDedupEntry
	lastSweep time.Time
}

// NewMemoryDedupStore creates an in-memory webhook deduplication store.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{entries: make(map[string]memoryDedupEntry)}
}

func (s *MemoryDedupStore) nowUTC() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *MemoryDedupStore) sweepLocked(now time.Time) {
	if s.entries == nil {
		s.entries = make(map[string]memoryDedupEntry)
		return
	}
	if len(s.entries) > 0 && (s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= time.Minute) {
		for k, ent := range s.entries {
			if !now.Before(ent.expiresAt) {
				delete(s.entries, k)
			}
		}
		s.lastSweep = now
	}
}

// Claim atomically claims key for ttl if not already active.
func (s *MemoryDedupStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	now := s.nowUTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
	if ent, exists := s.entries[key]; exists && now.Before(ent.expiresAt) {
		return false, nil
	}
	s.entries[key] = memoryDedupEntry{expiresAt: now.Add(ttl), completed: true}
	return true, nil
}

// Release removes key so a failed delivery can be retried.
func (s *MemoryDedupStore) Release(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
	return nil
}

// AcquireLease atomically acquires a processing lease unless the key is already leased or completed.
func (s *MemoryDedupStore) AcquireLease(_ context.Context, key, owner string, ttl time.Duration) (DedupStatus, error) {
	now := s.nowUTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
	if ent, exists := s.entries[key]; exists && now.Before(ent.expiresAt) {
		if ent.completed {
			return DedupCompleted, nil
		}
		return DedupInProgress, nil
	}
	s.entries[key] = memoryDedupEntry{
		expiresAt: now.Add(ttl),
		owner:     owner,
		completed: false,
	}
	return DedupAcquired, nil
}

// RenewLease extends the lease ttl only if key is still leased by owner and unexpired.
func (s *MemoryDedupStore) RenewLease(_ context.Context, key, owner string, ttl time.Duration) (bool, error) {
	now := s.nowUTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, exists := s.entries[key]
	if !exists || ent.completed || ent.owner != owner || !now.Before(ent.expiresAt) {
		return false, nil
	}
	ent.expiresAt = now.Add(ttl)
	s.entries[key] = ent
	return true, nil
}

// CompleteLease transitions a lease held by owner into a completed marker for completedTTL.
func (s *MemoryDedupStore) CompleteLease(_ context.Context, key, owner string, completedTTL time.Duration) (bool, error) {
	now := s.nowUTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, exists := s.entries[key]
	if !exists || ent.completed || ent.owner != owner || !now.Before(ent.expiresAt) {
		return false, nil
	}
	s.entries[key] = memoryDedupEntry{
		expiresAt: now.Add(completedTTL),
		completed: true,
	}
	return true, nil
}

// ReleaseLease releases a lease only if key is still leased by owner (never deleting another owner's lease or completion).
func (s *MemoryDedupStore) ReleaseLease(_ context.Context, key, owner string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ent, exists := s.entries[key]; exists && !ent.completed && ent.owner == owner {
		delete(s.entries, key)
	}
	return nil
}

// EventRequest captures the request metadata attached to a Stripe Event.
type EventRequest struct {
	ID             string `json:"id,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

// EventData holds the raw object payload (and optional previous_attributes) of a Stripe Event.
type EventData struct {
	Object             json.RawMessage `json:"object"`
	PreviousAttributes json.RawMessage `json:"previous_attributes,omitempty"`
}

// Event represents a verified, parsed Stripe webhook event.
type Event struct {
	ID              string          `json:"id"`
	Object          string          `json:"object,omitempty"`
	APIVersion      string          `json:"api_version,omitempty"`
	Created         int64           `json:"created,omitempty"`
	Livemode        bool            `json:"livemode,omitempty"`
	PendingWebhooks int64           `json:"pending_webhooks,omitempty"`
	Type            string          `json:"type"`
	Account         string          `json:"account,omitempty"`
	Request         *EventRequest   `json:"request,omitempty"`
	Data            EventData       `json:"data"`
	Raw             json.RawMessage `json:"-"`
	SignatureTime   int64           `json:"-"`

	// Typed payloads populated automatically by ParseEvent / ConstructEvent for
	// well-known Stripe event types.
	CheckoutSession *CheckoutSession `json:"-"`
	Invoice         *Invoice         `json:"-"`
	Subscription    *Subscription    `json:"-"`
	Charge          *Charge          `json:"-"`
	Dispute         *Dispute         `json:"-"`
	PaymentIntent   *PaymentIntent   `json:"-"`
	Refund          *Refund          `json:"-"`
	Customer        *Customer        `json:"-"`
}

// DecodeObject unmarshals Event.Data.Object into any custom destination struct.
func (e *Event) DecodeObject(dst any) error {
	if e == nil {
		return ErrWebhookInvalidPayload
	}
	raw := bytes.TrimSpace(e.Data.Object)
	if len(raw) == 0 || raw[0] != '{' {
		return ErrWebhookInvalidPayload
	}
	return json.Unmarshal(raw, dst)
}

// WebhookCallback handles a verified Stripe webhook event.
type WebhookCallback func(ctx context.Context, event *Event) error

// ComputeSignature computes the hex-encoded Stripe v1 HMAC-SHA256 digest of
// "<timestamp>.<body>" using secret.
func ComputeSignature(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// SignWebhookHeader creates a Stripe-Signature header value ("t=<unix>,v1=<hex>").
func SignWebhookHeader(secret string, ts time.Time, body []byte) string {
	unix := ts.UTC().Unix()
	return fmt.Sprintf("t=%d,v1=%s", unix, ComputeSignature(secret, unix, body))
}

// ParseSignatureHeader parses a Stripe-Signature header ("t=...,v1=...,v1=...")
// returning its Unix timestamp and all non-empty v1 hex signatures.
func ParseSignatureHeader(sigHeader string) (int64, []string, error) {
	if strings.TrimSpace(sigHeader) == "" {
		return 0, nil, ErrWebhookMissingSignature
	}
	var (
		ts    int64
		hasTS bool
		sigs  []string
	)
	for _, part := range strings.Split(sigHeader, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		switch k {
		case "t":
			parsed, err := strconv.ParseInt(v, 10, 64)
			if err != nil || parsed <= 0 {
				return 0, nil, ErrWebhookMalformedSignature
			}
			ts = parsed
			hasTS = true
		case "v1":
			if v != "" {
				sigs = append(sigs, strings.ToLower(v))
			}
		}
	}
	if !hasTS || len(sigs) == 0 {
		return 0, nil, ErrWebhookMalformedSignature
	}
	return ts, sigs, nil
}

// VerifySignature verifies a Stripe-Signature header against body and a single
// webhook signing secret, enforcing replay tolerance around now.
// If now is zero, time.Now().UTC() is used. If tolerance <= 0, DefaultWebhookTolerance (300s) is used.
func VerifySignature(body []byte, sigHeader, secret string, now time.Time, tolerance time.Duration) (int64, error) {
	return VerifySignatureMultiSecret(body, sigHeader, []string{secret}, now, tolerance)
}

// VerifySignatureMultiSecret verifies a Stripe-Signature header against one or
// more signing secrets (supporting zero-downtime secret rotation) and multiple
// v1 signatures within the header.
func VerifySignatureMultiSecret(body []byte, sigHeader string, secrets []string, now time.Time, tolerance time.Duration) (int64, error) {
	cleanSecrets := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			cleanSecrets = append(cleanSecrets, trimmed)
		}
	}
	if len(cleanSecrets) == 0 {
		return 0, ErrWebhookUnconfigured
	}

	ts, v1Sigs, err := ParseSignatureHeader(sigHeader)
	if err != nil {
		return 0, err
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	if tolerance <= 0 {
		tolerance = DefaultWebhookTolerance
	}
	diff := now.UTC().Sub(time.Unix(ts, 0).UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff > tolerance {
		return 0, ErrWebhookExpiredTimestamp
	}

	decodedSigs := make([][]byte, 0, len(v1Sigs))
	for _, sigHex := range v1Sigs {
		raw, decErr := hex.DecodeString(sigHex)
		if decErr == nil && len(raw) == sha256.Size {
			decodedSigs = append(decodedSigs, raw)
		}
	}
	if len(decodedSigs) == 0 {
		return 0, ErrWebhookInvalidSignature
	}

	tsBytes := []byte(strconv.FormatInt(ts, 10))
	for _, secret := range cleanSecrets {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(tsBytes)
		mac.Write([]byte("."))
		mac.Write(body)
		expected := mac.Sum(nil)

		for _, given := range decodedSigs {
			if subtle.ConstantTimeCompare(given, expected) == 1 {
				return ts, nil
			}
		}
	}
	return 0, ErrWebhookInvalidSignature
}

// Verifier verifies and parses Stripe webhooks with injectable clock and tolerance.
type Verifier struct {
	Secrets         []string
	Tolerance       time.Duration
	IgnoreTolerance bool
	Now             func() time.Time
}

// NewVerifier creates a Stripe webhook verifier for one or more signing secrets.
func NewVerifier(secrets ...string) *Verifier {
	return &Verifier{
		Secrets:   secrets,
		Tolerance: DefaultWebhookTolerance,
	}
}

// Verify checks the Stripe-Signature header and returns the verified timestamp.
func (v *Verifier) Verify(body []byte, sigHeader string) (int64, error) {
	now := time.Now().UTC()
	if v != nil && v.Now != nil {
		now = v.Now().UTC()
	}
	tol := DefaultWebhookTolerance
	if v != nil && v.Tolerance > 0 {
		tol = v.Tolerance
	}
	if v != nil && v.IgnoreTolerance {
		tol = 100 * 365 * 24 * time.Hour
	}
	var secrets []string
	if v != nil {
		secrets = v.Secrets
	}
	return VerifySignatureMultiSecret(body, sigHeader, secrets, now, tol)
}

// ConstructEvent verifies the Stripe-Signature header and parses the JSON event.
func (v *Verifier) ConstructEvent(body []byte, sigHeader string) (*Event, error) {
	ts, err := v.Verify(body, sigHeader)
	if err != nil {
		return nil, err
	}
	ev, err := ParseEvent(body)
	if err != nil {
		return nil, err
	}
	ev.SignatureTime = ts
	return ev, nil
}

// ConstructEvent verifies sigHeader against secret and parses the Stripe Event.
func ConstructEvent(body []byte, sigHeader, secret string, now time.Time, tolerance time.Duration) (*Event, error) {
	ts, err := VerifySignature(body, sigHeader, secret, now, tolerance)
	if err != nil {
		return nil, err
	}
	ev, err := ParseEvent(body)
	if err != nil {
		return nil, err
	}
	ev.SignatureTime = ts
	return ev, nil
}

// ParseEvent unmarshals a Stripe webhook payload into a typed Event.
func ParseEvent(body []byte) (*Event, error) {
	var ev Event
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, ErrWebhookInvalidPayload
	}
	rawObj := bytes.TrimSpace(ev.Data.Object)
	if strings.TrimSpace(ev.Type) == "" || len(rawObj) == 0 || rawObj[0] != '{' {
		return nil, ErrWebhookInvalidPayload
	}
	ev.Raw = append(json.RawMessage(nil), body...)

	switch {
	case strings.HasPrefix(ev.Type, "checkout.session."):
		var s CheckoutSession
		if err := json.Unmarshal(rawObj, &s); err != nil || strings.TrimSpace(s.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.CheckoutSession = &s

	case strings.HasPrefix(ev.Type, "invoice."):
		var inv Invoice
		if err := json.Unmarshal(rawObj, &inv); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		if ev.Type != "invoice.upcoming" && strings.TrimSpace(inv.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Invoice = &inv

	case strings.HasPrefix(ev.Type, "customer.subscription."):
		var sub Subscription
		if err := json.Unmarshal(rawObj, &sub); err != nil || strings.TrimSpace(sub.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Subscription = &sub

	case strings.HasPrefix(ev.Type, "charge.dispute."):
		var disp Dispute
		if err := json.Unmarshal(rawObj, &disp); err != nil || strings.TrimSpace(disp.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Dispute = &disp

	case strings.HasPrefix(ev.Type, "charge.refund."):
		var ref Refund
		if err := json.Unmarshal(rawObj, &ref); err != nil || strings.TrimSpace(ref.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Refund = &ref

	case strings.HasPrefix(ev.Type, "charge."):
		var ch Charge
		if err := json.Unmarshal(rawObj, &ch); err != nil || strings.TrimSpace(ch.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Charge = &ch

	case strings.HasPrefix(ev.Type, "payment_intent."):
		var pi PaymentIntent
		if err := json.Unmarshal(rawObj, &pi); err != nil || strings.TrimSpace(pi.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.PaymentIntent = &pi

	case strings.HasPrefix(ev.Type, "refund."):
		var ref Refund
		if err := json.Unmarshal(rawObj, &ref); err != nil || strings.TrimSpace(ref.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Refund = &ref

	case ev.Type == "customer.created" || ev.Type == "customer.updated" || ev.Type == "customer.deleted":
		var cust Customer
		if err := json.Unmarshal(rawObj, &cust); err != nil || strings.TrimSpace(cust.ID) == "" {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Customer = &cust
	}

	return &ev, nil
}

func newLeaseOwnerToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func dedupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
}

func reportDedupError(ctx context.Context, cfg Config, eventID string, err error) {
	if err != nil && cfg.OnDedupError != nil {
		cfg.OnDedupError(ctx, eventID, err)
	}
}

// ProcessWebhookRequest validates, verifies, parses, and dispatches a Stripe
// webhook HTTP request to onEvent.
func ProcessWebhookRequest(
	ctx context.Context,
	cfg Config,
	r *http.Request,
	onEvent WebhookCallback,
) (int, map[string]any, error) {
	if cfg.Disabled {
		return 0, nil, ErrWebhookDisabled
	}
	if r == nil {
		return 0, nil, ErrWebhookInvalidPayload
	}
	if r.Method != "" && r.Method != http.MethodPost {
		return 0, nil, ErrWebhookMethodNotAllowed
	}
	secrets := cfg.EffectiveWebhookSecrets()
	if len(secrets) == 0 {
		return 0, nil, ErrWebhookUnconfigured
	}
	tol, err := cfg.EffectiveTolerance()
	if err != nil {
		return 0, nil, ErrWebhookUnconfigured
	}

	sigHeader := strings.TrimSpace(r.Header.Get(SignatureHeader))
	if sigHeader == "" {
		return 0, nil, ErrWebhookMissingSignature
	}
	if r.Body == nil {
		return 0, nil, ErrWebhookInvalidPayload
	}

	maxBytes := cfg.EffectiveMaxWebhookBodyBytes()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return 0, nil, ErrWebhookInvalidPayload
	}
	if int64(len(body)) > maxBytes {
		return 0, nil, ErrWebhookPayloadTooLarge
	}

	ts, err := VerifySignatureMultiSecret(body, sigHeader, secrets, cfg.nowUTC(), tol)
	if err != nil {
		return 0, nil, err
	}

	ev, err := ParseEvent(body)
	if err != nil {
		return 0, nil, err
	}
	ev.SignatureTime = ts

	if cfg.ExpectedLivemode != nil && ev.Livemode != *cfg.ExpectedLivemode {
		return 0, nil, ErrWebhookLivemodeMismatch
	}

	dedup := cfg.DedupStore
	eventID := strings.TrimSpace(ev.ID)
	if dedup == nil || eventID == "" {
		if onEvent != nil {
			if err := onEvent(ctx, ev); err != nil {
				return 0, nil, err
			}
		}
		return http.StatusOK, map[string]any{
			"received": true,
			"event_id": ev.ID,
			"type":     ev.Type,
		}, nil
	}

	dedupKey := "stripe:webhook:" + eventID
	if ns := strings.TrimSpace(cfg.DedupNamespace); ns != "" {
		dedupKey = "stripe:webhook:" + ns + ":" + eventID
	}
	dedupTTL := cfg.EffectiveDedupTTL()
	leaseTTL := cfg.effectiveLeaseTTL()

	if leaseStore, ok := dedup.(LeaseDedupStore); ok {
		return processWithLeaseStore(ctx, cfg, leaseStore, dedupKey, eventID, leaseTTL, dedupTTL, ev, onEvent)
	}
	return processWithLegacyDedupStore(ctx, cfg, dedup, dedupKey, eventID, leaseTTL, dedupTTL, ev, onEvent)
}

func processWithLeaseStore(
	ctx context.Context,
	cfg Config,
	store LeaseDedupStore,
	dedupKey string,
	eventID string,
	leaseTTL time.Duration,
	dedupTTL time.Duration,
	ev *Event,
	onEvent WebhookCallback,
) (int, map[string]any, error) {
	owner, err := newLeaseOwnerToken()
	if err != nil {
		return 0, nil, err
	}

	status, err := store.AcquireLease(ctx, dedupKey, owner, leaseTTL)
	if err != nil {
		return 0, nil, err
	}
	switch status {
	case DedupCompleted:
		return http.StatusOK, map[string]any{
			"received":  true,
			"duplicate": true,
			"event_id":  ev.ID,
			"type":      ev.Type,
		}, nil
	case DedupInProgress:
		return 0, nil, ErrWebhookInProgress
	}

	// Periodically renew lease while onEvent runs (when leaseTTL is long enough for ticking).
	stopRenew := make(chan struct{})
	var renewWG sync.WaitGroup
	renewInterval := leaseTTL / 3
	if renewInterval > time.Minute {
		renewInterval = time.Minute
	}
	if renewInterval >= 10*time.Millisecond {
		renewWG.Add(1)
		go func() {
			defer renewWG.Done()
			ticker := time.NewTicker(renewInterval)
			defer ticker.Stop()
			for {
				select {
				case <-stopRenew:
					return
				case <-ticker.C:
					rCtx, cancel := dedupContext(ctx)
					ok, renewErr := store.RenewLease(rCtx, dedupKey, owner, leaseTTL)
					cancel()
					if renewErr != nil {
						reportDedupError(ctx, cfg, eventID, renewErr)
					}
					if !ok && renewErr == nil {
						return
					}
				}
			}
		}()
	}

	stopRenewer := func() {
		select {
		case <-stopRenew:
		default:
			close(stopRenew)
		}
		renewWG.Wait()
	}

	finishedNormally := false
	defer func() {
		stopRenewer()
		if !finishedNormally {
			relCtx, cancel := dedupContext(ctx)
			defer cancel()
			if relErr := store.ReleaseLease(relCtx, dedupKey, owner); relErr != nil {
				reportDedupError(ctx, cfg, eventID, relErr)
			}
		}
	}()

	var cbErr error
	if onEvent != nil {
		cbErr = onEvent(ctx, ev)
	}
	stopRenewer()

	if cbErr != nil {
		finishedNormally = true
		relCtx, cancel := dedupContext(ctx)
		relErr := store.ReleaseLease(relCtx, dedupKey, owner)
		cancel()
		if relErr != nil {
			reportDedupError(ctx, cfg, eventID, relErr)
			return 0, nil, errors.Join(cbErr, relErr)
		}
		return 0, nil, cbErr
	}

	finishedNormally = true
	compCtx, cancel := dedupContext(ctx)
	completedOK, compErr := store.CompleteLease(compCtx, dedupKey, owner, dedupTTL)
	cancel()
	if compErr != nil {
		reportDedupError(ctx, cfg, eventID, compErr)
		return 0, nil, compErr
	}
	if !completedOK {
		lostErr := fmt.Errorf("%w: processing lease expired before completion", ErrWebhookInProgress)
		reportDedupError(ctx, cfg, eventID, lostErr)
		return 0, nil, lostErr
	}

	return http.StatusOK, map[string]any{
		"received": true,
		"event_id": ev.ID,
		"type":     ev.Type,
	}, nil
}

func processWithLegacyDedupStore(
	ctx context.Context,
	cfg Config,
	dedup DedupStore,
	dedupKey string,
	eventID string,
	leaseTTL time.Duration,
	dedupTTL time.Duration,
	ev *Event,
	onEvent WebhookCallback,
) (int, map[string]any, error) {
	inflightKey := dedupKey + ":inflight"
	inflightClaimed, err := dedup.Claim(ctx, inflightKey, leaseTTL)
	if err != nil {
		return 0, nil, err
	}
	if !inflightClaimed {
		return 0, nil, ErrWebhookInProgress
	}

	releaseKey := func(key string) error {
		relCtx, cancel := dedupContext(ctx)
		defer cancel()
		return dedup.Release(relCtx, key)
	}

	releasedInflight := false
	defer func() {
		if !releasedInflight {
			if relErr := releaseKey(inflightKey); relErr != nil {
				reportDedupError(ctx, cfg, eventID, relErr)
			}
		}
	}()

	// Probe completion marker using a short TTL without leaving a long-lived claim during onEvent.
	// If the process crashes while onEvent runs, dedupKey is absent so Stripe retries cleanly.
	probeTTL := min(leaseTTL, 5*time.Second)
	if probeTTL < time.Second {
		probeTTL = time.Second
	}
	probeClaimed, err := dedup.Claim(ctx, dedupKey, probeTTL)
	if err != nil {
		return 0, nil, err
	}
	if !probeClaimed {
		releasedInflight = true
		if relErr := releaseKey(inflightKey); relErr != nil {
			reportDedupError(ctx, cfg, eventID, relErr)
		}
		return http.StatusOK, map[string]any{
			"received":  true,
			"duplicate": true,
			"event_id":  ev.ID,
			"type":      ev.Type,
		}, nil
	}
	if relErr := releaseKey(dedupKey); relErr != nil {
		reportDedupError(ctx, cfg, eventID, relErr)
		return 0, nil, relErr
	}

	if onEvent != nil {
		if cbErr := onEvent(ctx, ev); cbErr != nil {
			releasedInflight = true
			if relErr := releaseKey(inflightKey); relErr != nil {
				reportDedupError(ctx, cfg, eventID, relErr)
				return 0, nil, errors.Join(cbErr, relErr)
			}
			return 0, nil, cbErr
		}
	}

	// Mark event completed ONLY after onEvent succeeds.
	if _, claimErr := dedup.Claim(ctx, dedupKey, dedupTTL); claimErr != nil {
		reportDedupError(ctx, cfg, eventID, claimErr)
		return 0, nil, claimErr
	}
	releasedInflight = true
	if relErr := releaseKey(inflightKey); relErr != nil {
		reportDedupError(ctx, cfg, eventID, relErr)
	}

	return http.StatusOK, map[string]any{
		"received": true,
		"event_id": ev.ID,
		"type":     ev.Type,
	}, nil
}

func extractWebhookError(err error) (WebhookError, bool) {
	var we WebhookError
	if errors.As(err, &we) {
		return we, true
	}
	var wePtr *WebhookError
	if errors.As(err, &wePtr) && wePtr != nil {
		return *wePtr, true
	}
	return WebhookError{}, false
}

// NewWebhookHandler creates a Laravel web.Handler for Stripe webhooks.
func NewWebhookHandler(cfg Config, onEvent WebhookCallback) web.Handler {
	cfg = cloneConfig(cfg)
	if cfg.DedupStore == nil {
		cfg.DedupStore = NewMemoryDedupStore()
	}
	return func(r *web.Request) *web.Response {
		if r.Method != http.MethodPost {
			return web.JSON(map[string]any{"received": false, "error": ErrWebhookMethodNotAllowed.Message}).
				WithStatus(http.StatusMethodNotAllowed).
				WithHeader("Allow", http.MethodPost).
				WithHeader("Cache-Control", "no-store")
		}
		status, payload, err := ProcessWebhookRequest(r.Context(), cfg, r.Request, onEvent)
		if err != nil {
			if we, ok := extractWebhookError(err); ok {
				res := web.JSON(map[string]any{"received": false, "error": we.Message}).
					WithStatus(we.Code).
					WithHeader("Cache-Control", "no-store")
				if we.Code == http.StatusMethodNotAllowed {
					res = res.WithHeader("Allow", http.MethodPost)
				}
				return res
			}
			return web.Fail(err)
		}
		return web.JSON(payload).
			WithStatus(status).
			WithHeader("Cache-Control", "no-store")
	}
}

// NewHTTPWebhookHandler creates a standard net/http Handler for Stripe webhooks.
func NewHTTPWebhookHandler(cfg Config, onEvent WebhookCallback) http.Handler {
	cfg = cloneConfig(cfg)
	if cfg.DedupStore == nil {
		cfg.DedupStore = NewMemoryDedupStore()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSONResponse(w, http.StatusMethodNotAllowed, map[string]any{
				"received": false,
				"error":    "Method not allowed.",
			})
			return
		}
		status, payload, err := ProcessWebhookRequest(r.Context(), cfg, r, onEvent)
		if err != nil {
			if we, ok := extractWebhookError(err); ok {
				writeJSONResponse(w, we.Code, map[string]any{
					"received": false,
					"error":    we.Message,
				})
				return
			}
			writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
				"received": false,
				"error":    "Webhook handler failed.",
			})
			return
		}
		writeJSONResponse(w, status, payload)
	})
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
