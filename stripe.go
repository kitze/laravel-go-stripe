// Package stripe provides a zero-bloat Stripe v1 REST client, HMAC-SHA256
// webhook signature verification with replay protection and secret rotation,
// typed event parsing, and Laravel for Go package integration.
package stripe

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const (
	// DefaultAPIBaseURL is the default Stripe API origin.
	DefaultAPIBaseURL = "https://api.stripe.com"
	// DefaultWebhookPath is the default Laravel route path for Stripe webhooks.
	DefaultWebhookPath = "/webhooks/stripe"
	// DefaultWebhookTolerance is Stripe's default 5-minute replay tolerance.
	DefaultWebhookTolerance = 300 * time.Second
	// MinWebhookTolerance is the smallest allowed replay window.
	MinWebhookTolerance = 1 * time.Second
	// MaxWebhookTolerance is the largest allowed replay window.
	MaxWebhookTolerance = 3600 * time.Second
	// DefaultWebhookDedupTTL is the default event deduplication retention window (24h).
	DefaultWebhookDedupTTL = 24 * time.Hour
	// DefaultMaxWebhookBodyBytes caps incoming webhook bodies at 4 MiB.
	DefaultMaxWebhookBodyBytes int64 = 4 << 20
)

// Config configures the Stripe REST client, webhook verifier, and Laravel package.
type Config struct {
	// Disabled turns off API requests and webhook handling when true.
	Disabled bool
	// SecretKey is the Stripe secret API key (sk_test_... or sk_live_...).
	SecretKey string
	// PublishableKey is the optional publishable key (pk_test_... or pk_live_...).
	PublishableKey string
	// WebhookSecret is the primary endpoint signing secret (whsec_...).
	WebhookSecret string
	// WebhookSecrets lists optional additional signing secrets tried during
	// zero-downtime secret rotation.
	WebhookSecrets []string
	// WebhookPath is the route registered in Laravel when OnWebhook is non-nil.
	WebhookPath string
	// WebhookTolerance sets the maximum age/skew for Stripe-Signature timestamps.
	// Defaults to DefaultWebhookTolerance (300s).
	WebhookTolerance time.Duration
	// WebhookDedupTTL sets how long verified event IDs are remembered by DedupStore.
	// Defaults to DefaultWebhookDedupTTL (24h) and is clamped to at least 2*WebhookTolerance+1s.
	WebhookDedupTTL time.Duration
	// WebhookLeaseTTL sets the duration of the temporary processing lease held while
	// OnWebhook executes. Defaults to min(EffectiveDedupTTL(), 5*time.Minute).
	WebhookLeaseTTL time.Duration
	// DedupNamespace optionally scopes deduplication keys to a logical webhook consumer
	// so independent consumers sharing a DedupStore do not suppress each other's events.
	DedupNamespace string
	// DedupStore atomically deduplicates deliveries by ev.ID. Defaults to an in-memory
	// store in NewWebhookHandler / NewHTTPWebhookHandler / Package.Register. Multi-replica
	// deployments should provide a shared Redis or Postgres DedupStore.
	DedupStore DedupStore
	// OnDedupError is optionally invoked when deduplication lease renewal, completion,
	// or cleanup encounters a storage error.
	OnDedupError func(ctx context.Context, eventID string, err error)
	// ExpectedLivemode optionally rejects webhooks whose event livemode does not match
	// (e.g. set to new(true) in production to reject test-mode events).
	ExpectedLivemode *bool
	// MaxWebhookBodyBytes limits webhook request body size. Defaults to 4 MiB.
	MaxWebhookBodyBytes int64
	// APIVersion optionally sends the Stripe-Version header on every API request.
	APIVersion string
	// APIBaseURL overrides https://api.stripe.com (primarily for tests or proxies).
	APIBaseURL string
	// HTTPClient optionally overrides the default 15s-timeout HTTP client.
	HTTPClient *http.Client
	// Now optionally overrides the clock used for webhook replay tolerance checks.
	Now func() time.Time
	// OnWebhook is an optional callback invoked by the auto-mounted webhook route
	// when registered into a Laravel application.
	OnWebhook WebhookCallback
}

// EffectiveAPIBaseURL returns the trimmed API origin without trailing slash.
func (c Config) EffectiveAPIBaseURL() string {
	if u := strings.TrimSpace(c.APIBaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	return DefaultAPIBaseURL
}

// EffectiveTolerance validates and returns the replay tolerance duration.
func (c Config) EffectiveTolerance() (time.Duration, error) {
	tol := c.WebhookTolerance
	if tol == 0 {
		tol = DefaultWebhookTolerance
	}
	if tol < MinWebhookTolerance || tol > MaxWebhookTolerance {
		return 0, fmt.Errorf("stripe: webhook tolerance %v must be between %v and %v", tol, MinWebhookTolerance, MaxWebhookTolerance)
	}
	return tol, nil
}

// EffectiveDedupTTL returns the webhook deduplication TTL clamped to at least
// the full replay tolerance window (2*tolerance + 1s).
func (c Config) EffectiveDedupTTL() time.Duration {
	ttl := c.WebhookDedupTTL
	if ttl <= 0 {
		ttl = DefaultWebhookDedupTTL
	}
	if tol, err := c.EffectiveTolerance(); err == nil {
		minTTL := 2*tol + time.Second
		if ttl < minTTL {
			ttl = minTTL
		}
	}
	const maxTTL = time.Duration(math.MaxInt64)
	if ttl > maxTTL {
		ttl = maxTTL
	}
	return ttl
}

// EffectiveMaxWebhookBodyBytes returns the configured body byte cap or default.
func (c Config) EffectiveMaxWebhookBodyBytes() int64 {
	if c.MaxWebhookBodyBytes > 0 {
		return c.MaxWebhookBodyBytes
	}
	return DefaultMaxWebhookBodyBytes
}

// EffectiveWebhookSecrets returns all non-empty configured signing secrets,
// starting with WebhookSecret followed by any unique entries in WebhookSecrets.
func (c Config) EffectiveWebhookSecrets() []string {
	out := make([]string, 0, 1+len(c.WebhookSecrets))
	seen := make(map[string]struct{}, 1+len(c.WebhookSecrets))
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(c.WebhookSecret)
	for _, s := range c.WebhookSecrets {
		add(s)
	}
	return out
}

// NormalizedWebhookPath validates and normalizes WebhookPath.
func (c Config) NormalizedWebhookPath() (string, error) {
	p := strings.TrimSpace(c.WebhookPath)
	if p == "" {
		p = DefaultWebhookPath
	}
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || len(p) < 2 {
		return "", fmt.Errorf("stripe: invalid STRIPE_WEBHOOK_PATH %q; must start with '/'", p)
	}
	return strings.TrimRight(p, "/"), nil
}

func (c Config) effectiveLeaseTTL() time.Duration {
	dedupTTL := c.EffectiveDedupTTL()
	lease := c.WebhookLeaseTTL
	if lease <= 0 {
		lease = min(dedupTTL, 5*time.Minute)
	}
	if lease > dedupTTL {
		lease = dedupTTL
	}
	if lease <= 0 {
		lease = time.Second
	}
	return lease
}

func (c Config) nowUTC() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func cloneConfig(c Config) Config {
	c.WebhookSecrets = slices.Clone(c.WebhookSecrets)
	if c.ExpectedLivemode != nil {
		v := *c.ExpectedLivemode
		c.ExpectedLivemode = &v
	}
	return c
}

// Package is the Laravel for Go package wrapper for Stripe.
type Package struct {
	configure []func(*Config)
	cfg       Config
	client    *Client
	dedup     DedupStore
}

// New creates a new Stripe Laravel for Go package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register installs Stripe into a Laravel for Go application.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	tolSecs := env.Int("STRIPE_WEBHOOK_TOLERANCE_SECONDS", int(DefaultWebhookTolerance/time.Second))

	var extraSecrets []string
	if raw := strings.TrimSpace(env.String("STRIPE_WEBHOOK_SECRETS", "")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				extraSecrets = append(extraSecrets, s)
			}
		}
	}

	disabled := false
	if rawEnabled := strings.TrimSpace(env.String("STRIPE_ENABLED", "")); rawEnabled != "" {
		disabled = !env.Bool("STRIPE_ENABLED", true)
	}

	var expectedLivemode *bool
	if rawLive := strings.TrimSpace(env.String("STRIPE_EXPECTED_LIVEMODE", "")); rawLive != "" {
		v := env.Bool("STRIPE_EXPECTED_LIVEMODE", false)
		expectedLivemode = &v
	}

	dedupSecs := env.Int("STRIPE_WEBHOOK_DEDUP_TTL_SECONDS", int(DefaultWebhookDedupTTL/time.Second))

	cfg := Config{
		Disabled:         disabled,
		SecretKey:        strings.TrimSpace(env.String("STRIPE_SECRET_KEY", "")),
		PublishableKey:   strings.TrimSpace(env.String("STRIPE_PUBLISHABLE_KEY", "")),
		WebhookSecret:    strings.TrimSpace(env.String("STRIPE_WEBHOOK_SECRET", "")),
		WebhookSecrets:   extraSecrets,
		WebhookPath:      env.String("STRIPE_WEBHOOK_PATH", DefaultWebhookPath),
		WebhookTolerance: time.Duration(tolSecs) * time.Second,
		WebhookDedupTTL:  time.Duration(dedupSecs) * time.Second,
		DedupNamespace:   strings.TrimSpace(env.String("STRIPE_WEBHOOK_DEDUP_NAMESPACE", "")),
		ExpectedLivemode: expectedLivemode,
		APIVersion:       strings.TrimSpace(env.String("STRIPE_API_VERSION", "")),
		APIBaseURL:       strings.TrimSpace(env.String("STRIPE_API_BASE_URL", "")),
	}

	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	if _, err := cfg.EffectiveTolerance(); err != nil {
		return err
	}
	webhookPath, err := cfg.NormalizedWebhookPath()
	if err != nil {
		return err
	}

	if cfg.DedupStore != nil {
		p.dedup = cfg.DedupStore
	} else {
		p.dedup = NewMemoryDedupStore()
		cfg.DedupStore = p.dedup
	}

	p.cfg = cloneConfig(cfg)
	p.client = NewClient(p.cfg)

	app.Services(p)
	app.Services(p.client)

	if p.cfg.OnWebhook != nil {
		handler := p.WebhookHandler(p.cfg.OnWebhook)
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Post(webhookPath, handler).Name("stripe.webhook")
		})
	}
	return nil
}

// From returns the registered Stripe *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// ClientFrom returns the registered Stripe *Client from ctx.
func ClientFrom(ctx context.Context) *Client {
	return laravel.ServicesOf[*Client](ctx)
}

// Client returns the underlying Stripe REST API client.
func (p *Package) Client() *Client { return p.client }

// Config returns the active Stripe configuration snapshot.
func (p *Package) Config() Config { return cloneConfig(p.cfg) }

// WebhookHandler returns a Laravel web.Handler that verifies Stripe-Signature
// headers, parses typed events, and invokes onEvent.
func (p *Package) WebhookHandler(onEvent WebhookCallback) web.Handler {
	return NewWebhookHandler(p.cfg, onEvent)
}

// HTTPWebhookHandler returns a standard net/http Handler that verifies
// Stripe-Signature headers, parses typed events, and invokes onEvent.
func (p *Package) HTTPWebhookHandler(onEvent WebhookCallback) http.Handler {
	return NewHTTPWebhookHandler(p.cfg, onEvent)
}
