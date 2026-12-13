package stripe_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/web"

	"github.com/kitze/laravel-go-stripe"
)

func makeSignedWebhookReq(secret string, ts time.Time, body []byte) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(body))
	req.Header.Set(stripe.SignatureHeader, stripe.SignWebhookHeader(secret, ts, body))
	return req
}

type failingReleaseLeaseStore struct {
	*stripe.MemoryDedupStore
	releaseErr error
}

func (s *failingReleaseLeaseStore) ReleaseLease(ctx context.Context, key, owner string) error {
	if s.releaseErr != nil {
		return s.releaseErr
	}
	return s.MemoryDedupStore.ReleaseLease(ctx, key, owner)
}

type legacyOnlyDedupStore struct {
	mu         sync.Mutex
	now        func() time.Time
	entries    map[string]time.Time
	releaseErr error
}

func (s *legacyOnlyDedupStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]time.Time)
	}
	now := s.now()
	if exp, ok := s.entries[key]; ok && now.Before(exp) {
		return false, nil
	}
	s.entries[key] = now.Add(ttl)
	return true, nil
}

func (s *legacyOnlyDedupStore) Release(_ context.Context, key string) error {
	if s.releaseErr != nil {
		return s.releaseErr
	}
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
	return nil
}

func TestWebhookCrashRecoveryLeaseExpiryAndCleanupErrors(t *testing.T) {
	t.Parallel()

	secret := "whsec_crash_test"
	baseTime := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	body := []byte(`{"id":"evt_crash_1","type":"invoice.paid","data":{"object":{"id":"in_1","status":"paid","amount_paid":1000}}}`)

	t.Run("simulated crash between lease acquire and callback completion does not lose event", func(t *testing.T) {
		t.Parallel()
		var clockMu sync.Mutex
		now := baseTime
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		store := stripe.NewMemoryDedupStore()
		store.Now = getNow

		// Simulate Worker 1 acquiring lease and crashing before completing or releasing.
		status, err := store.AcquireLease(context.Background(), "stripe:webhook:evt_crash_1", "dead-worker", 5*time.Minute)
		if err != nil || status != stripe.DedupAcquired {
			t.Fatalf("AcquireLease = (%v, %v)", status, err)
		}

		cfg := stripe.Config{
			WebhookSecret:   secret,
			DedupStore:      store,
			WebhookLeaseTTL: 5 * time.Minute,
			Now:             func() time.Time { return baseTime },
		}

		// Before lease expiry -> 503 InProgress.
		if _, _, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), nil); !errors.Is(err, stripe.ErrWebhookInProgress) {
			t.Fatalf("during active lease expected ErrWebhookInProgress, got %v", err)
		}

		// Advance store clock past lease TTL -> retry MUST execute callback (NOT duplicate:true).
		clockMu.Lock()
		now = baseTime.Add(6 * time.Minute)
		clockMu.Unlock()

		var executed atomic.Int32
		httpStatus, payload, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), func(context.Context, *stripe.Event) error {
			executed.Add(1)
			return nil
		})
		if err != nil || httpStatus != http.StatusOK || payload["duplicate"] != nil || executed.Load() != 1 {
			t.Fatalf("post-crash retry = (%d, %v, %v, executed=%d)", httpStatus, payload, err, executed.Load())
		}
	})

	t.Run("expired lease prevents stale owner from deleting or completing newer worker lease", func(t *testing.T) {
		t.Parallel()
		var clockMu sync.Mutex
		now := baseTime
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		store := stripe.NewMemoryDedupStore()
		store.Now = getNow

		cfg := stripe.Config{
			WebhookSecret:   secret,
			DedupStore:      store,
			WebhookLeaseTTL: 5 * time.Minute,
			Now:             func() time.Time { return baseTime },
		}

		worker1Started := make(chan struct{})
		releaseWorker1 := make(chan struct{})
		worker1ErrCh := make(chan error, 1)

		go func() {
			_, _, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), func(context.Context, *stripe.Event) error {
				close(worker1Started)
				<-releaseWorker1
				return errors.New("worker1 failed after lease expiry")
			})
			worker1ErrCh <- err
		}()

		<-worker1Started

		// Advance clock past worker1's 5m lease TTL.
		clockMu.Lock()
		now = baseTime.Add(6 * time.Minute)
		clockMu.Unlock()

		// Worker 2 acquires lease and pauses inside callback while worker 1 exits and runs ReleaseLease.
		worker2Started := make(chan struct{})
		releaseWorker2 := make(chan struct{})
		worker2Done := make(chan error, 1)
		go func() {
			_, _, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), func(context.Context, *stripe.Event) error {
				close(worker2Started)
				<-releaseWorker2
				return nil
			})
			worker2Done <- err
		}()

		<-worker2Started
		close(releaseWorker1)
		if err := <-worker1ErrCh; err == nil {
			t.Fatal("expected worker 1 callback error")
		}

		// Worker 1's ReleaseLease must NOT have deleted Worker 2's active lease!
		if _, _, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), nil); !errors.Is(err, stripe.ErrWebhookInProgress) {
			t.Fatalf("expected worker 2 lease to remain intact (ErrWebhookInProgress), got %v", err)
		}

		close(releaseWorker2)
		if err := <-worker2Done; err != nil {
			t.Fatalf("worker 2 should complete cleanly: %v", err)
		}

		// After worker 2 completes, replay returns duplicate:true.
		httpStatus, payload, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), nil)
		if err != nil || httpStatus != http.StatusOK || payload["duplicate"] != true {
			t.Fatalf("expected duplicate:true after worker 2 completion, got (%d, %v, %v)", httpStatus, payload, err)
		}
	})

	t.Run("cleanup ReleaseLease failure joins error, reports OnDedupError, and allows retry after lease expiry", func(t *testing.T) {
		t.Parallel()
		var clockMu sync.Mutex
		now := baseTime
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		mem := stripe.NewMemoryDedupStore()
		mem.Now = getNow
		relErr := errors.New("redis release unavailable")
		store := &failingReleaseLeaseStore{MemoryDedupStore: mem, releaseErr: relErr}

		var dedupErrReported atomic.Value
		cfg := stripe.Config{
			WebhookSecret:   secret,
			DedupStore:      store,
			WebhookLeaseTTL: 2 * time.Minute,
			Now:             func() time.Time { return baseTime },
			OnDedupError: func(_ context.Context, _ string, err error) {
				dedupErrReported.Store(err)
			},
		}

		cbErr := errors.New("db write failed")
		_, _, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), func(context.Context, *stripe.Event) error {
			return cbErr
		})
		if !errors.Is(err, cbErr) || !errors.Is(err, relErr) {
			t.Fatalf("expected joined callback + release error, got %v", err)
		}
		if rep, _ := dedupErrReported.Load().(error); !errors.Is(rep, relErr) {
			t.Fatalf("OnDedupError got %v, want %v", rep, relErr)
		}

		// Once lease expires, retry MUST execute instead of returning duplicate:true!
		store.releaseErr = nil
		clockMu.Lock()
		now = baseTime.Add(3 * time.Minute)
		clockMu.Unlock()

		var ran atomic.Bool
		status, payload, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), func(context.Context, *stripe.Event) error {
			ran.Store(true)
			return nil
		})
		if err != nil || status != http.StatusOK || payload["duplicate"] != nil || !ran.Load() {
			t.Fatalf("retry after failed release = (%d, %v, %v, ran=%v)", status, payload, err, ran.Load())
		}
	})

	t.Run("legacy DedupStore does not mark event completed on callback failure or release failure", func(t *testing.T) {
		t.Parallel()
		now := baseTime
		legacy := &legacyOnlyDedupStore{now: func() time.Time { return now }}
		cfg := stripe.Config{
			WebhookSecret:   secret,
			DedupStore:      legacy,
			WebhookLeaseTTL: 1 * time.Minute,
			Now:             func() time.Time { return baseTime },
		}

		cbErr := errors.New("handler boom")
		_, _, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), func(context.Context, *stripe.Event) error {
			legacy.releaseErr = errors.New("redis down during release")
			return cbErr
		})
		if !errors.Is(err, cbErr) {
			t.Fatalf("expected cbErr, got %v", err)
		}

		// After inflight expires (1m, NOT 24h), next delivery must run!
		legacy.releaseErr = nil
		now = baseTime.Add(2 * time.Minute)
		var ran atomic.Bool
		status, payload, err := stripe.ProcessWebhookRequest(context.Background(), cfg, makeSignedWebhookReq(secret, baseTime, body), func(context.Context, *stripe.Event) error {
			ran.Store(true)
			return nil
		})
		if err != nil || status != http.StatusOK || payload["duplicate"] != nil || !ran.Load() {
			t.Fatalf("legacy retry failed: (%d, %v, %v, ran=%v)", status, payload, err, ran.Load())
		}
	})
}

func TestModernBasilSubscriptionPeriodsAndInvoicePayments(t *testing.T) {
	t.Parallel()

	// 1. Legacy subscription with top-level period.
	var legacySub stripe.Subscription
	if err := json.Unmarshal([]byte(`{
		"id":"sub_legacy","status":"active",
		"current_period_start":1700000000,"current_period_end":1702592000
	}`), &legacySub); err != nil {
		t.Fatalf("unmarshal legacy sub: %v", err)
	}
	if st, end, ok := legacySub.ResolvedBillingPeriod(); !ok || st != 1700000000 || end != 1702592000 {
		t.Fatalf("legacy ResolvedBillingPeriod = (%d, %d, %v)", st, end, ok)
	}

	// 2. Modern 2025-03-31.basil subscription with uniform item periods.
	var modernSub stripe.Subscription
	if err := json.Unmarshal([]byte(`{
		"id":"sub_basil","status":"active",
		"items":{"object":"list","data":[
			{"id":"si_1","current_period_start":1750000000,"current_period_end":1752592000},
			{"id":"si_2","current_period_start":1750000000,"current_period_end":1752592000}
		]}
	}`), &modernSub); err != nil {
		t.Fatalf("unmarshal modern sub: %v", err)
	}
	if st, end, ok := modernSub.ResolvedBillingPeriod(); !ok || st != 1750000000 || end != 1752592000 {
		t.Fatalf("modern uniform ResolvedBillingPeriod = (%d, %d, %v)", st, end, ok)
	}

	// 3. Modern subscription with heterogeneous item billing periods.
	var mixedSub stripe.Subscription
	if err := json.Unmarshal([]byte(`{
		"id":"sub_mixed","status":"active",
		"items":{"object":"list","data":[
			{"id":"si_monthly","current_period_start":1750000000,"current_period_end":1752592000},
			{"id":"si_annual","current_period_start":1750000000,"current_period_end":1781536000}
		]}
	}`), &mixedSub); err != nil {
		t.Fatalf("unmarshal mixed sub: %v", err)
	}
	if _, _, ok := mixedSub.ResolvedBillingPeriod(); ok {
		t.Fatal("mixed item periods must not silently collapse to a single subscription period")
	}
	periods := mixedSub.ItemBillingPeriods()
	if len(periods) != 2 || periods[0].ItemID != "si_monthly" || periods[1].End != 1781536000 {
		t.Fatalf("ItemBillingPeriods = %+v", periods)
	}

	// 4. Modern Basil invoices: paid, open, partially paid, and multi-payment.
	var paidInv stripe.Invoice
	if err := json.Unmarshal([]byte(`{
		"id":"in_basil_paid","status":"paid","amount_due":5000,"amount_paid":5000,
		"payments":{"object":"list","data":[
			{"id":"inpay_1","status":"paid","amount_paid":3000,"payment":{"type":"payment_intent","payment_intent":"pi_1"}},
			{"id":"inpay_2","status":"paid","amount_paid":2000,"payment":{"type":"charge","charge":"ch_2"}}
		]}
	}`), &paidInv); err != nil {
		t.Fatalf("unmarshal basil paid invoice: %v", err)
	}
	if !paidInv.IsPaid() {
		t.Fatal("modern paid invoice must report IsPaid() == true even without legacy paid boolean")
	}
	if pis := paidInv.PaymentIntentIDs(); len(pis) != 1 || pis[0] != "pi_1" {
		t.Fatalf("PaymentIntentIDs = %v", pis)
	}
	if chs := paidInv.ChargeIDs(); len(chs) != 1 || chs[0] != "ch_2" {
		t.Fatalf("ChargeIDs = %v", chs)
	}

	var openInv stripe.Invoice
	_ = json.Unmarshal([]byte(`{"id":"in_open","status":"open","paid":true}`), &openInv)
	if openInv.IsPaid() {
		t.Fatal("open invoice must not report IsPaid() == true when status is open")
	}

	var partialInv stripe.Invoice
	_ = json.Unmarshal([]byte(`{"id":"in_partial","status":"open","amount_due":5000,"amount_paid":2000}`), &partialInv)
	if partialInv.IsPaid() {
		t.Fatal("partially paid open invoice must not report IsPaid() == true")
	}

	var legacyPaidInv stripe.Invoice
	_ = json.Unmarshal([]byte(`{"id":"in_legacy","paid":true}`), &legacyPaidInv)
	if !legacyPaidInv.IsPaid() {
		t.Fatal("legacy invoice with paid=true and empty status should report IsPaid() == true")
	}
}

func TestAPIEmptyNullAndEmptyObjectResponsesRejected(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		body    string
		wantOK  bool
		want502 bool
	}{
		{"empty body", "", false, true},
		{"whitespace body", "   \n\t ", false, true},
		{"null body", "null", false, true},
		{"empty json object", "{}", false, true},
		{"valid account", `{"id":"acct_ok","object":"account"}`, true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Request-Id", "req_empty_test")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			cli := stripe.NewClient(stripe.Config{SecretKey: "sk_test_1", APIBaseURL: srv.URL})
			acct, err := cli.GetAccount(context.Background())
			if tc.wantOK {
				if err != nil || acct == nil || acct.ID != "acct_ok" {
					t.Fatalf("expected valid account, got (%+v, %v)", acct, err)
				}
				if !cli.ValidateCredentials(context.Background()) {
					t.Fatal("ValidateCredentials should be true for valid account")
				}
				return
			}
			var apiErr *stripe.APIError
			if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway || apiErr.RequestID != "req_empty_test" {
				t.Fatalf("expected 502 APIError with RequestID, got %v", err)
			}
			if cli.ValidateCredentials(context.Background()) {
				t.Fatalf("ValidateCredentials must be false for %s", tc.name)
			}
		})
	}
}

func TestParseEventCustomerSubresourcesAndInvalidDataObject(t *testing.T) {
	t.Parallel()

	// Customer sub-resource events must leave ev.Customer nil.
	for _, evType := range []string{
		"customer.discount.created",
		"customer.discount.deleted",
		"customer.source.created",
		"customer.tax_id.created",
	} {
		raw := []byte(fmt.Sprintf(`{"id":"evt_1","type":%q,"data":{"object":{"id":"di_123","customer":"cus_real"}}}`, evType))
		ev, err := stripe.ParseEvent(raw)
		if err != nil {
			t.Fatalf("ParseEvent(%s): %v", evType, err)
		}
		if ev.Customer != nil {
			t.Fatalf("ParseEvent(%s) unexpectedly populated Customer: %+v", evType, ev.Customer)
		}
	}

	// Invalid data.object shapes rejected.
	for _, raw := range []string{
		`{"id":"evt_1","type":"charge.succeeded","data":{}}`,
		`{"id":"evt_1","type":"charge.succeeded","data":{"object":null}}`,
		`{"id":"evt_1","type":"charge.succeeded","data":{"object":"scalar"}}`,
		`{"id":"evt_1","type":"charge.succeeded","data":{"object":[1,2,3]}}`,
		`{"id":"evt_1","type":"charge.succeeded","data":{"object":{}}}`,
	} {
		if _, err := stripe.ParseEvent([]byte(raw)); !errors.Is(err, stripe.ErrWebhookInvalidPayload) {
			t.Fatalf("ParseEvent(%s) = %v, want ErrWebhookInvalidPayload", raw, err)
		}
	}

	// invoice.upcoming legitimately lacks an id.
	upcoming, err := stripe.ParseEvent([]byte(`{"id":"evt_up","type":"invoice.upcoming","data":{"object":{"customer":"cus_1","amount_due":1000}}}`))
	if err != nil || upcoming.Invoice == nil || upcoming.Invoice.Customer.ID != "cus_1" {
		t.Fatalf("invoice.upcoming failed: (%+v, %v)", upcoming, err)
	}
}

func TestCheckoutSetupModeMeteredQuantityAndSubscriptionDiscounts(t *testing.T) {
	t.Parallel()

	var lastForm map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		lastForm = r.PostForm
		switch r.URL.Path {
		case "/v1/checkout/sessions":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cs_ok", "mode": r.PostForm.Get("mode")})
		case "/v1/subscriptions/sub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sub_1", "status": "active"})
		}
	}))
	defer srv.Close()

	cli := stripe.NewClient(stripe.Config{SecretKey: "sk_test_1", APIBaseURL: srv.URL})
	ctx := context.Background()

	// Setup mode with neither currency nor payment_method_types fails locally.
	if _, err := cli.CreateCheckoutSession(ctx, stripe.CreateCheckoutSessionParams{
		Mode:       "setup",
		SuccessURL: "https://app.test/ok",
	}); err == nil {
		t.Fatal("setup mode without currency or payment_method_types must fail")
	}

	// Setup mode with currency succeeds.
	if _, err := cli.CreateCheckoutSession(ctx, stripe.CreateCheckoutSessionParams{
		Mode:       "setup",
		Currency:   "USD",
		SuccessURL: "https://app.test/ok",
	}); err != nil {
		t.Fatalf("setup mode with currency failed: %v", err)
	}
	if lastForm["currency"][0] != "usd" {
		t.Fatalf("currency form = %v", lastForm)
	}

	// Setup mode with payment_method_types succeeds.
	if _, err := cli.CreateCheckoutSession(ctx, stripe.CreateCheckoutSessionParams{
		Mode:               "setup",
		PaymentMethodTypes: []string{"card", "sepa_debit"},
		SuccessURL:         "https://app.test/ok",
	}); err != nil {
		t.Fatalf("setup mode with payment_method_types failed: %v", err)
	}
	if lastForm["payment_method_types[0]"][0] != "card" || lastForm["payment_method_types[1]"][0] != "sepa_debit" {
		t.Fatalf("payment_method_types form = %v", lastForm)
	}

	// Negative quantity rejected locally.
	if _, err := cli.CreateCheckoutSession(ctx, stripe.CreateCheckoutSessionParams{
		Mode:       "payment",
		SuccessURL: "https://app.test/ok",
		LineItems:  []stripe.CheckoutLineItemParams{{Price: "price_1", Quantity: -3}},
	}); err == nil {
		t.Fatal("negative quantity must fail locally")
	}

	// Metered item omits quantity.
	if _, err := cli.CreateCheckoutSession(ctx, stripe.CreateCheckoutSessionParams{
		Mode:       "subscription",
		SuccessURL: "https://app.test/ok",
		LineItems:  []stripe.CheckoutLineItemParams{{Price: "price_metered", OmitQuantity: true}},
	}); err != nil {
		t.Fatalf("metered checkout failed: %v", err)
	}
	if _, hasQty := lastForm["line_items[0][quantity]"]; hasQty {
		t.Fatalf("metered item must omit quantity, got %v", lastForm)
	}

	// Modern subscription discounts encoding.
	if _, err := cli.UpdateSubscription(ctx, "sub_1", stripe.UpdateSubscriptionParams{
		Discounts: []stripe.SubscriptionDiscountParams{
			{Coupon: "coup_1"},
			{PromotionCode: "promo_1"},
			{Discount: "di_existing"},
		},
	}); err != nil {
		t.Fatalf("UpdateSubscription discounts failed: %v", err)
	}
	if lastForm["discounts[0][coupon]"][0] != "coup_1" ||
		lastForm["discounts[1][promotion_code]"][0] != "promo_1" ||
		lastForm["discounts[2][discount]"][0] != "di_existing" {
		t.Fatalf("unexpected discounts form: %v", lastForm)
	}

	// Deliberate discount removal.
	if _, err := cli.UpdateSubscription(ctx, "sub_1", stripe.UpdateSubscriptionParams{
		ClearDiscounts: true,
	}); err != nil {
		t.Fatalf("UpdateSubscription ClearDiscounts failed: %v", err)
	}
	if vals, ok := lastForm["discounts"]; !ok || len(vals) != 1 || vals[0] != "" {
		t.Fatalf("ClearDiscounts form = %v, want discounts=\"\"", lastForm)
	}
}

func TestPaginationErrorsCyclesAndMutuallyExclusiveCursors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Mutually exclusive cursors rejected on ordinary list & auto-pagination.
	cliNoNet := stripe.NewClient(stripe.Config{SecretKey: "sk_test_1", APIBaseURL: "http://127.0.0.1:1"})
	if _, err := cliNoNet.ListProducts(ctx, stripe.ListProductsParams{StartingAfter: "prod_1", EndingBefore: "prod_2"}); err == nil {
		t.Fatal("ListProducts with both cursors must fail")
	}
	if _, err := cliNoNet.ListAllProducts(ctx, stripe.ListProductsParams{EndingBefore: "prod_2"}); err == nil {
		t.Fatal("ListAllProducts with EndingBefore must fail")
	}
	if _, err := cliNoNet.ListAllPrices(ctx, stripe.ListPricesParams{EndingBefore: "price_2"}); err == nil {
		t.Fatal("ListAllPrices with EndingBefore must fail")
	}

	// Malformed pagination responses return errors instead of silently truncating or looping.
	for _, tc := range []struct {
		name    string
		handler func(after string) map[string]any
	}{
		{
			name: "empty page with has_more=true",
			handler: func(string) map[string]any {
				return map[string]any{"object": "list", "has_more": true, "data": []any{}}
			},
		},
		{
			name: "missing item id",
			handler: func(string) map[string]any {
				return map[string]any{"object": "list", "has_more": true, "data": []map[string]any{{"id": ""}}}
			},
		},
		{
			name: "repeated cursor",
			handler: func(string) map[string]any {
				return map[string]any{"object": "list", "has_more": true, "data": []map[string]any{{"id": "prod_a"}}}
			},
		},
		{
			name: "multi-page cycle A -> B -> A",
			handler: func(after string) map[string]any {
				if after == "" || after == "prod_b" {
					return map[string]any{"object": "list", "has_more": true, "data": []map[string]any{{"id": "prod_a"}}}
				}
				return map[string]any{"object": "list", "has_more": true, "data": []map[string]any{{"id": "prod_b"}}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(tc.handler(r.URL.Query().Get("starting_after")))
			}))
			defer srv.Close()

			cli := stripe.NewClient(stripe.Config{SecretKey: "sk_test_1", APIBaseURL: srv.URL})
			if _, err := cli.ListAllProducts(ctx, stripe.ListProductsParams{}); err == nil {
				t.Fatalf("ListAllProducts(%s) expected pagination error, got nil", tc.name)
			}
			if _, err := cli.ListAllPrices(ctx, stripe.ListPricesParams{}); err == nil {
				t.Fatalf("ListAllPrices(%s) expected pagination error, got nil", tc.name)
			}
		})
	}
}

func TestAPIResponseSizeBoundaryEnforcement(t *testing.T) {
	t.Parallel()

	const limit = 16 << 20
	prefix := `{"id":"acct_big","object":"account","email":"`
	suffix := `"}`
	exactPad := strings.Repeat("a", limit-len(prefix)-len(suffix))
	exactBody := prefix + exactPad + suffix
	if len(exactBody) != limit {
		t.Fatalf("exactBody len = %d, want %d", len(exactBody), limit)
	}
	// Oversized response whose first 16 MiB is valid JSON followed by extra bytes!
	oversizedValidPrefix := exactBody + " "

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Request-Id", "req_size")
		if r.URL.Path == "/v1/account" {
			_, _ = w.Write([]byte(exactBody))
			return
		}
		_, _ = w.Write([]byte(oversizedValidPrefix))
	}))
	defer srv.Close()

	cli := stripe.NewClient(stripe.Config{SecretKey: "sk_test_1", APIBaseURL: srv.URL})
	if acct, err := cli.GetAccount(context.Background()); err != nil || acct.ID != "acct_big" {
		t.Fatalf("exact 16 MiB response failed: (%+v, %v)", acct, err)
	}

	_, err := cli.GetCustomer(context.Background(), "cus_big", nil)
	var apiErr *stripe.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway || !strings.Contains(apiErr.Message, "maximum allowed size") {
		t.Fatalf("oversized 16 MiB + 1 response = %v, want 502 max size error", err)
	}
}

func TestWebhookDedupNamespaceConfigIsolationNilGuardsPointerErrorsAndErrorClassifiers(t *testing.T) {
	t.Parallel()

	secret := "whsec_misc"
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"id":"evt_ns_1","type":"invoice.paid","data":{"object":{"id":"in_1","status":"paid"}}}`)

	// 1. Two independent consumers sharing one store with distinct DedupNamespace values both execute once.
	shared := stripe.NewMemoryDedupStore()
	var billingCalls, analyticsCalls atomic.Int32
	billingH := stripe.NewHTTPWebhookHandler(stripe.Config{
		WebhookSecret:  secret,
		DedupStore:     shared,
		DedupNamespace: "billing",
		Now:            func() time.Time { return now },
	}, func(context.Context, *stripe.Event) error {
		billingCalls.Add(1)
		return nil
	})
	analyticsH := stripe.NewHTTPWebhookHandler(stripe.Config{
		WebhookSecret:  secret,
		DedupStore:     shared,
		DedupNamespace: "analytics",
		Now:            func() time.Time { return now },
	}, func(context.Context, *stripe.Event) error {
		analyticsCalls.Add(1)
		return nil
	})

	for range 2 {
		rec1 := httptest.NewRecorder()
		billingH.ServeHTTP(rec1, makeSignedWebhookReq(secret, now, body))
		rec2 := httptest.NewRecorder()
		analyticsH.ServeHTTP(rec2, makeSignedWebhookReq(secret, now, body))
		if rec1.Code != http.StatusOK || rec2.Code != http.StatusOK {
			t.Fatalf("unexpected status codes: %d, %d", rec1.Code, rec2.Code)
		}
	}
	if billingCalls.Load() != 1 || analyticsCalls.Load() != 1 {
		t.Fatalf("calls = (billing:%d, analytics:%d), want (1, 1)", billingCalls.Load(), analyticsCalls.Load())
	}

	// 2. Config snapshot mutation isolation under race detector.
	secretsSlice := []string{"whsec_rot_1"}
	live := true
	origCfg := stripe.Config{
		SecretKey:        "sk_test_1",
		WebhookSecret:    secret,
		WebhookSecrets:   secretsSlice,
		ExpectedLivemode: &live,
		Now:              func() time.Time { return now },
	}
	cli := stripe.NewClient(origCfg)
	secretsSlice[0] = "whsec_mutated_caller"
	live = false

	snap := cli.Config()
	if snap.WebhookSecrets[0] != "whsec_rot_1" || snap.ExpectedLivemode == nil || !*snap.ExpectedLivemode {
		t.Fatalf("caller mutation leaked into Client config: %+v", snap)
	}
	snap.WebhookSecrets[0] = "whsec_mutated_snap"
	*snap.ExpectedLivemode = false
	snap2 := cli.Config()
	if snap2.WebhookSecrets[0] != "whsec_rot_1" || !*snap2.ExpectedLivemode {
		t.Fatalf("snapshot mutation leaked back into Client config: %+v", snap2)
	}

	// 3. Nil request and nil Body do not panic.
	if _, _, err := stripe.ProcessWebhookRequest(context.Background(), origCfg, nil, nil); !errors.Is(err, stripe.ErrWebhookInvalidPayload) {
		t.Fatalf("nil request = %v, want ErrWebhookInvalidPayload", err)
	}
	nilBodyReq := &http.Request{Method: http.MethodPost, Header: http.Header{stripe.SignatureHeader: []string{"t=1,v1=aa"}}}
	if _, _, err := stripe.ProcessWebhookRequest(context.Background(), origCfg, nilBodyReq, nil); !errors.Is(err, stripe.ErrWebhookInvalidPayload) {
		t.Fatalf("nil body POST = %v, want ErrWebhookInvalidPayload", err)
	}

	// 4. Both value and pointer WebhookError (direct and wrapped) map consistently in both adapters.
	var ptrWebhookErr error = &stripe.WebhookError{Code: http.StatusUnprocessableEntity, Message: "ptr-w"}
	errCases := []struct {
		name string
		err  error
	}{
		{"value direct", stripe.WebhookError{Code: http.StatusUnprocessableEntity, Message: "val"}},
		{"value wrapped", fmt.Errorf("wrap: %w", stripe.WebhookError{Code: http.StatusUnprocessableEntity, Message: "val-w"})},
		{"pointer direct", &stripe.WebhookError{Code: http.StatusUnprocessableEntity, Message: "ptr"}},
		{"pointer wrapped", fmt.Errorf("wrap: %w", ptrWebhookErr)},
	}
	for _, tc := range errCases {
		hHTTP := stripe.NewHTTPWebhookHandler(stripe.Config{
			WebhookSecret: secret,
			Now:           func() time.Time { return now },
		}, func(context.Context, *stripe.Event) error { return tc.err })
		recHTTP := httptest.NewRecorder()
		hHTTP.ServeHTTP(recHTTP, makeSignedWebhookReq(secret, now, body))
		if recHTTP.Code != http.StatusUnprocessableEntity {
			t.Fatalf("HTTP handler %s got %d, want 422", tc.name, recHTTP.Code)
		}

		hWeb := stripe.NewWebhookHandler(stripe.Config{
			WebhookSecret: secret,
			Now:           func() time.Time { return now },
		}, func(context.Context, *stripe.Event) error { return tc.err })
		resWeb := hWeb(web.NewRequest(makeSignedWebhookReq(secret, now, body)))
		if resWeb.Status != http.StatusUnprocessableEntity {
			t.Fatalf("web handler %s got %d, want 422", tc.name, resWeb.Status)
		}
	}

	// 5. Error classification helpers distinguish resource_missing vs generic 404 and rate_limit vs lock_timeout.
	errResourceMissing := &stripe.APIError{Status: http.StatusNotFound, Code: "resource_missing"}
	errGeneric404 := &stripe.APIError{Status: http.StatusNotFound, Code: ""}
	errRateLimit := &stripe.APIError{Status: http.StatusTooManyRequests, Type: "rate_limit_error", Code: "rate_limit"}
	errRateLimitTypeOnly := &stripe.APIError{Status: http.StatusTooManyRequests, Type: "rate_limit_error"}
	errLockTimeout := &stripe.APIError{Status: http.StatusTooManyRequests, Code: "lock_timeout"}

	if !stripe.IsNotFound(errResourceMissing) || stripe.IsNotFound(errGeneric404) {
		t.Fatal("IsNotFound must distinguish resource_missing from generic HTTP 404")
	}
	if !stripe.IsRateLimited(errRateLimit) || !stripe.IsRateLimited(errRateLimitTypeOnly) || stripe.IsRateLimited(errLockTimeout) {
		t.Fatal("IsRateLimited must match rate_limit/rate_limit_error and exclude lock_timeout")
	}
	if !stripe.IsLockTimeout(errLockTimeout) || stripe.IsLockTimeout(errRateLimit) {
		t.Fatal("IsLockTimeout must match only lock_timeout")
	}
}
