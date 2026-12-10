package stripe

import (
	"context"
	"crypto/hmac"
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

// MemoryDedupStore is a thread-safe, process-local in-memory DedupStore with TTL eviction.
type MemoryDedupStore struct {
	mu        sync.Mutex
	entries   map[string]time.Time
	lastSweep time.Time
}

// NewMemoryDedupStore creates an in-memory webhook deduplication store.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{entries: make(map[string]time.Time)}
}

// Claim atomically claims key for ttl if not already active.
func (s *MemoryDedupStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]time.Time)
	}
	if len(s.entries) > 0 && (s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= time.Minute) {
		for k, exp := range s.entries {
			if !now.Before(exp) {
				delete(s.entries, k)
			}
		}
		s.lastSweep = now
	}
	if exp, exists := s.entries[key]; exists && now.Before(exp) {
		return false, nil
	}
	s.entries[key] = now.Add(ttl)
	return true, nil
}

// Release removes key so a failed delivery can be retried.
func (s *MemoryDedupStore) Release(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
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
	if e == nil || len(e.Data.Object) == 0 {
		return ErrWebhookInvalidPayload
	}
	return json.Unmarshal(e.Data.Object, dst)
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
	if strings.TrimSpace(ev.Type) == "" || len(ev.Data.Object) == 0 {
		return nil, ErrWebhookInvalidPayload
	}
	ev.Raw = append(json.RawMessage(nil), body...)

	switch {
	case strings.HasPrefix(ev.Type, "checkout.session."):
		var s CheckoutSession
		if err := json.Unmarshal(ev.Data.Object, &s); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.CheckoutSession = &s

	case strings.HasPrefix(ev.Type, "invoice."):
		var inv Invoice
		if err := json.Unmarshal(ev.Data.Object, &inv); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Invoice = &inv

	case strings.HasPrefix(ev.Type, "customer.subscription."):
		var sub Subscription
		if err := json.Unmarshal(ev.Data.Object, &sub); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Subscription = &sub

	case strings.HasPrefix(ev.Type, "charge.dispute."):
		var disp Dispute
		if err := json.Unmarshal(ev.Data.Object, &disp); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Dispute = &disp

	case strings.HasPrefix(ev.Type, "charge.refund."):
		var ref Refund
		if err := json.Unmarshal(ev.Data.Object, &ref); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Refund = &ref

	case strings.HasPrefix(ev.Type, "charge."):
		var ch Charge
		if err := json.Unmarshal(ev.Data.Object, &ch); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Charge = &ch

	case strings.HasPrefix(ev.Type, "payment_intent."):
		var pi PaymentIntent
		if err := json.Unmarshal(ev.Data.Object, &pi); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.PaymentIntent = &pi

	case strings.HasPrefix(ev.Type, "refund."):
		var ref Refund
		if err := json.Unmarshal(ev.Data.Object, &ref); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Refund = &ref

	case strings.HasPrefix(ev.Type, "customer."):
		var cust Customer
		if err := json.Unmarshal(ev.Data.Object, &cust); err != nil {
			return nil, ErrWebhookInvalidPayload
		}
		ev.Customer = &cust
	}

	return &ev, nil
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
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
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

	completed := false
	dedup := cfg.DedupStore
	eventID := strings.TrimSpace(ev.ID)
	if dedup != nil && eventID != "" {
		dedupKey := "stripe:webhook:" + eventID
		inflightKey := dedupKey + ":inflight"
		dedupTTL := cfg.EffectiveDedupTTL()

		releaseKey := func(key string) {
			baseCtx := ctx
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
			defer cancel()
			_ = dedup.Release(relCtx, key)
		}

		inflightTTL := min(dedupTTL, 5*time.Minute)
		if inflightTTL < time.Second {
			inflightTTL = time.Second
		}
		inflightClaimed, err := dedup.Claim(ctx, inflightKey, inflightTTL)
		if err != nil {
			return 0, nil, err
		}
		if !inflightClaimed {
			return 0, nil, ErrWebhookInProgress
		}
		defer releaseKey(inflightKey)

		claimed, err := dedup.Claim(ctx, dedupKey, dedupTTL)
		if err != nil {
			return 0, nil, err
		}
		if !claimed {
			return http.StatusOK, map[string]any{
				"received":  true,
				"duplicate": true,
				"event_id":  ev.ID,
				"type":      ev.Type,
			}, nil
		}
		defer func() {
			if !completed {
				releaseKey(dedupKey)
			}
		}()
	}

	if onEvent != nil {
		if err := onEvent(ctx, ev); err != nil {
			return 0, nil, err
		}
	}
	completed = true

	return http.StatusOK, map[string]any{
		"received": true,
		"event_id": ev.ID,
		"type":     ev.Type,
	}, nil
}

// NewWebhookHandler creates a Laravel web.Handler for Stripe webhooks.
func NewWebhookHandler(cfg Config, onEvent WebhookCallback) web.Handler {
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
			var we WebhookError
			if errors.As(err, &we) {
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
			var we WebhookError
			if errors.As(err, &we) {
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
