package stripe_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-stripe"
)

func TestStripeHMACVectorAndVerification(t *testing.T) {
	t.Parallel()

	// Independently verified HMAC-SHA256 vectors matching Stripe's documented format:
	// HMAC_SHA256(key="whsec_test_secret", msg="<timestamp>.<payload>")
	const (
		secret      = "whsec_test_secret"
		ts          = int64(1700000000)
		expectedHex = "70d91344fd932555cbc20a3d09d322e452ceb0ae96175acda2274846ed059800"
	)
	payload := []byte(`{"id":"evt_test_1","type":"charge.succeeded","data":{"object":{"id":"ch_1"}}}`)
	now := time.Unix(ts+45, 0).UTC()

	gotHex := stripe.ComputeSignature(secret, ts, payload)
	if gotHex != expectedHex {
		t.Fatalf("ComputeSignature = %q, want %q", gotHex, expectedHex)
	}
	if classic := stripe.ComputeSignature(secret, 1492774577, []byte(`{"id":"evt_test_webhook","object":"event"}`)); classic != "88a022085c6bdb887b02cb26ff76dd681234d9675c0f22844059f55552a8883a" {
		t.Fatalf("classic Stripe vector = %q", classic)
	}

	header := stripe.SignWebhookHeader(secret, time.Unix(ts, 0).UTC(), payload)
	if want := fmt.Sprintf("t=%d,v1=%s", ts, expectedHex); header != want {
		t.Fatalf("SignWebhookHeader = %q, want %q", header, want)
	}

	// Valid single v1 signature.
	verifiedTS, err := stripe.VerifySignature(payload, header, secret, now, 300*time.Second)
	if err != nil || verifiedTS != ts {
		t.Fatalf("VerifySignature valid = (%d, %v), want (%d, nil)", verifiedTS, err, ts)
	}

	// Exact boundary (now == ts + 300s and now == ts - 300s) must pass.
	if _, err := stripe.VerifySignature(payload, header, secret, time.Unix(ts+300, 0).UTC(), 300*time.Second); err != nil {
		t.Fatalf("expected +300s boundary to pass, got %v", err)
	}
	if _, err := stripe.VerifySignature(payload, header, secret, time.Unix(ts-300, 0).UTC(), 300*time.Second); err != nil {
		t.Fatalf("expected -300s boundary to pass, got %v", err)
	}

	// Expired timestamp (+301s) and future timestamp (-301s) must fail.
	if _, err := stripe.VerifySignature(payload, header, secret, time.Unix(ts+301, 0).UTC(), 300*time.Second); !errors.Is(err, stripe.ErrWebhookExpiredTimestamp) {
		t.Fatalf("expected ErrWebhookExpiredTimestamp for expired, got %v", err)
	}
	if _, err := stripe.VerifySignature(payload, header, secret, time.Unix(ts-301, 0).UTC(), 300*time.Second); !errors.Is(err, stripe.ErrWebhookExpiredTimestamp) {
		t.Fatalf("expected ErrWebhookExpiredTimestamp for future, got %v", err)
	}

	// Multi-v1 header with legacy v0 + old v1 + valid uppercase v1 (Stripe secret rotation).
	rotatedHeader := fmt.Sprintf("t=%d,v0=deadbeef,v1=0000000000000000000000000000000000000000000000000000000000000000,v1=%s", ts, strings.ToUpper(expectedHex))
	if _, err := stripe.VerifySignature(payload, rotatedHeader, secret, now, 300*time.Second); err != nil {
		t.Fatalf("multi-v1 rotation header failed: %v", err)
	}

	// Multi-secret verifier rotation (old secret + new secret configured).
	verifier := stripe.NewVerifier("whsec_old_secret", secret)
	verifier.Now = func() time.Time { return now }
	if _, err := verifier.Verify(payload, header); err != nil {
		t.Fatalf("multi-secret verifier failed: %v", err)
	}

	// Tampered payload must fail with ErrWebhookInvalidSignature.
	tampered := bytes.ReplaceAll(payload, []byte("ch_1"), []byte("ch_2"))
	if _, err := stripe.VerifySignature(tampered, header, secret, now, 300*time.Second); !errors.Is(err, stripe.ErrWebhookInvalidSignature) {
		t.Fatalf("expected ErrWebhookInvalidSignature on tampered payload, got %v", err)
	}

	// Wrong secret must fail.
	if _, err := stripe.VerifySignature(payload, header, "whsec_wrong", now, 300*time.Second); !errors.Is(err, stripe.ErrWebhookInvalidSignature) {
		t.Fatalf("expected ErrWebhookInvalidSignature on wrong secret, got %v", err)
	}

	// Missing / malformed headers & empty secret.
	if _, err := stripe.VerifySignature(payload, "", secret, now, 300*time.Second); !errors.Is(err, stripe.ErrWebhookMissingSignature) {
		t.Fatalf("expected ErrWebhookMissingSignature, got %v", err)
	}
	for _, bad := range []string{"t=abc,v1=" + expectedHex, "v1=" + expectedHex, "t=1700000000", "t=0,v1=" + expectedHex} {
		if _, err := stripe.VerifySignature(payload, bad, secret, now, 300*time.Second); !errors.Is(err, stripe.ErrWebhookMalformedSignature) {
			t.Fatalf("VerifySignature(%q) = %v, want ErrWebhookMalformedSignature", bad, err)
		}
	}
	if _, err := stripe.VerifySignature(payload, "t=1700000000,v1=not-hex!", secret, now, 300*time.Second); !errors.Is(err, stripe.ErrWebhookInvalidSignature) {
		t.Fatalf("expected ErrWebhookInvalidSignature on non-hex v1, got %v", err)
	}
	if _, err := stripe.VerifySignature(payload, header, "  ", now, 300*time.Second); !errors.Is(err, stripe.ErrWebhookUnconfigured) {
		t.Fatalf("expected ErrWebhookUnconfigured on empty secret, got %v", err)
	}

	// IgnoreTolerance allows older events during replay/backfill tests.
	verifier.IgnoreTolerance = true
	verifier.Now = func() time.Time { return time.Unix(ts+999999, 0).UTC() }
	if _, err := verifier.Verify(payload, header); err != nil {
		t.Fatalf("IgnoreTolerance verifier failed: %v", err)
	}
}

func TestConstructAndParseTypedEvents(t *testing.T) {
	t.Parallel()

	secret := "whsec_parse_secret"
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name    string
		payload string
		check   func(t *testing.T, ev *stripe.Event)
	}{
		{
			name: "checkout.session.completed with expanded customer and product",
			payload: `{
				"id":"evt_cs_1",
				"type":"checkout.session.completed",
				"created":1796637600,
				"data":{"object":{
					"id":"cs_test_1",
					"mode":"subscription",
					"payment_status":"paid",
					"amount_total":4900,
					"currency":"usd",
					"customer":{"id":"cus_exp_1","email":"exp@example.com"},
					"customer_details":{"email":"buyer@example.com","name":"Ada Lovelace"},
					"subscription":"sub_1",
					"payment_intent":"pi_1",
					"line_items":{"data":[{"id":"li_1","quantity":1,"price":{"id":"price_1","product":{"id":"prod_1","name":"Pro Plan"}}}]}
				}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.CheckoutSession == nil {
					t.Fatal("CheckoutSession nil")
				}
				cs := ev.CheckoutSession
				if cs.ID != "cs_test_1" || cs.Customer.ID != "cus_exp_1" || cs.Subscription.ID != "sub_1" {
					t.Fatalf("unexpected checkout session: %+v", cs)
				}
				if cs.ResolvedCustomerEmail() != "buyer@example.com" || cs.ResolvedCustomerName() != "Ada Lovelace" {
					t.Fatalf("unexpected resolved customer: %q / %q", cs.ResolvedCustomerEmail(), cs.ResolvedCustomerName())
				}
				if cs.LineItems == nil || len(cs.LineItems.Data) != 1 || cs.LineItems.Data[0].Price.Product.ID != "prod_1" || cs.LineItems.Data[0].Price.Product.Name != "Pro Plan" {
					t.Fatalf("unexpected line items: %+v", cs.LineItems)
				}
				var cust stripe.Customer
				if err := cs.Customer.Decode(&cust); err != nil || cust.Email != "exp@example.com" {
					t.Fatalf("Decode expanded customer = (%+v, %v)", cust, err)
				}
			},
		},
		{
			name: "invoice.paid with 2025 parent.subscription_details",
			payload: `{
				"id":"evt_inv_1",
				"type":"invoice.paid",
				"data":{"object":{
					"id":"in_1",
					"billing_reason":"subscription_cycle",
					"customer":"cus_1",
					"customer_email":"payer@example.com",
					"amount_paid":1900,
					"currency":"eur",
					"parent":{"type":"subscription_details","subscription_details":{"subscription":"sub_parent_1"}},
					"lines":{"data":[{"id":"il_1","period":{"start":1700000000,"end":1702592000},"price":{"id":"price_m","product":"prod_m"}}]}
				}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.Invoice == nil {
					t.Fatal("Invoice nil")
				}
				if ev.Invoice.ID != "in_1" || ev.Invoice.ResolvedSubscriptionID() != "sub_parent_1" || ev.Invoice.AmountPaid != 1900 {
					t.Fatalf("unexpected invoice: %+v", ev.Invoice)
				}
			},
		},
		{
			name: "invoice.payment_failed",
			payload: `{
				"id":"evt_inv_fail",
				"type":"invoice.payment_failed",
				"data":{"object":{"id":"in_fail","subscription":"sub_2","amount_due":2900,"currency":"usd","status":"open"}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.Invoice == nil || ev.Invoice.ID != "in_fail" || ev.Invoice.ResolvedSubscriptionID() != "sub_2" {
					t.Fatalf("unexpected invoice.payment_failed: %+v", ev.Invoice)
				}
			},
		},
		{
			name: "customer.subscription.updated",
			payload: `{
				"id":"evt_sub_1",
				"type":"customer.subscription.updated",
				"data":{"object":{
					"id":"sub_1",
					"status":"active",
					"customer":"cus_1",
					"cancel_at_period_end":true,
					"current_period_end":1799000000,
					"items":{"data":[{"id":"si_1","price":{"id":"price_1","product":"prod_sub"}}]}
				}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.Subscription == nil || !ev.Subscription.CancelAtPeriodEnd || ev.Subscription.FirstProductID() != "prod_sub" {
					t.Fatalf("unexpected subscription: %+v", ev.Subscription)
				}
			},
		},
		{
			name: "charge.refunded",
			payload: `{
				"id":"evt_ch_ref",
				"type":"charge.refunded",
				"data":{"object":{"id":"ch_1","amount":4900,"amount_refunded":4900,"refunded":true,"currency":"usd","payment_intent":"pi_99","billing_details":{"email":"a@b.com"}}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.Charge == nil || !ev.Charge.Refunded || ev.Charge.PaymentIntent.ID != "pi_99" {
					t.Fatalf("unexpected charge: %+v", ev.Charge)
				}
			},
		},
		{
			name: "charge.dispute.created",
			payload: `{
				"id":"evt_dp_1",
				"type":"charge.dispute.created",
				"data":{"object":{"id":"dp_1","charge":"ch_1","payment_intent":"pi_1","amount":4900,"currency":"usd","reason":"fraudulent","status":"needs_response"}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.Dispute == nil || ev.Dispute.ID != "dp_1" || ev.Dispute.Reason != "fraudulent" {
					t.Fatalf("unexpected dispute: %+v", ev.Dispute)
				}
			},
		},
		{
			name: "payment_intent.succeeded",
			payload: `{
				"id":"evt_pi_1",
				"type":"payment_intent.succeeded",
				"data":{"object":{"id":"pi_1","amount":2500,"amount_received":2500,"currency":"usd","receipt_email":"pi@example.com","metadata":{"product_id":"prod_1"}}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.PaymentIntent == nil || ev.PaymentIntent.ID != "pi_1" || ev.PaymentIntent.Metadata["product_id"] != "prod_1" {
					t.Fatalf("unexpected payment_intent: %+v", ev.PaymentIntent)
				}
			},
		},
		{
			name: "refund.created",
			payload: `{
				"id":"evt_re_1",
				"type":"refund.created",
				"data":{"object":{"id":"re_1","charge":"ch_1","amount":1500,"currency":"usd","status":"succeeded"}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.Refund == nil || ev.Refund.ID != "re_1" || ev.Refund.Amount != 1500 {
					t.Fatalf("unexpected refund: %+v", ev.Refund)
				}
			},
		},
		{
			name: "customer.created",
			payload: `{
				"id":"evt_cus_1",
				"type":"customer.created",
				"data":{"object":{"id":"cus_1","email":"new@example.com","name":"New User"}}
			}`,
			check: func(t *testing.T, ev *stripe.Event) {
				if ev.Customer == nil || ev.Customer.ID != "cus_1" || ev.Customer.Email != "new@example.com" {
					t.Fatalf("unexpected customer: %+v", ev.Customer)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sig := stripe.SignWebhookHeader(secret, now, []byte(tc.payload))
			ev, err := stripe.ConstructEvent([]byte(tc.payload), sig, secret, now.Add(5*time.Second), 300*time.Second)
			if err != nil {
				t.Fatalf("ConstructEvent: %v", err)
			}
			if ev.SignatureTime != now.Unix() {
				t.Fatalf("SignatureTime = %d, want %d", ev.SignatureTime, now.Unix())
			}
			tc.check(t, ev)
		})
	}

	// Unknown event can still be decoded via DecodeObject.
	customRaw := []byte(`{"id":"evt_x","type":"custom.ping","data":{"object":{"hello":"world"}}}`)
	ev, err := stripe.ParseEvent(customRaw)
	if err != nil {
		t.Fatalf("ParseEvent custom: %v", err)
	}
	var dst map[string]string
	if err := ev.DecodeObject(&dst); err != nil || dst["hello"] != "world" {
		t.Fatalf("DecodeObject = (%+v, %v)", dst, err)
	}

	// ExtractID and ExtractProduct helpers.
	if got := stripe.ExtractID(json.RawMessage(`"cus_abc"`)); got != "cus_abc" {
		t.Fatalf("ExtractID string = %q", got)
	}
	if id, name := stripe.ExtractProduct(json.RawMessage(`{"id":"prod_abc","name":"Widget"}`)); id != "prod_abc" || name != "Widget" {
		t.Fatalf("ExtractProduct obj = (%q, %q)", id, name)
	}
}

func TestStripeClientAllEndpointsAndPagination(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_test_123" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": "invalid_request_error", "message": "Invalid API Key"}})
			return
		}
		if r.Header.Get("Stripe-Version") != "2025-02-24.acacia" && r.Header.Get("Stripe-Version") != "2026-01-01" {
			t.Errorf("unexpected Stripe-Version header: %q", r.Header.Get("Stripe-Version"))
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Request-Id", "req_test_xyz")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/account":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "acct_1", "object": "account", "charges_enabled": true})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions":
			if r.Header.Get("Idempotency-Key") != "idem_cs_1" {
				t.Errorf("missing Idempotency-Key: %q", r.Header.Get("Idempotency-Key"))
			}
			if r.Header.Get("Stripe-Account") != "acct_connected" {
				t.Errorf("missing Stripe-Account: %q", r.Header.Get("Stripe-Account"))
			}
			if err := r.ParseForm(); err != nil {
				t.Errorf("ParseForm: %v", err)
			}
			if r.PostForm.Get("mode") != "subscription" ||
				r.PostForm.Get("line_items[0][price]") != "price_pro" ||
				r.PostForm.Get("line_items[0][quantity]") != "2" ||
				r.PostForm.Get("metadata[plan]") != "pro" ||
				r.PostForm.Get("subscription_data[trial_period_days]") != "7" ||
				r.PostForm.Get("allow_promotion_codes") != "true" {
				t.Errorf("unexpected checkout form: %v", r.PostForm)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "cs_1", "url": "https://checkout.stripe.com/c/pay/cs_1", "mode": "subscription", "status": "open",
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/checkout/sessions":
			if r.URL.Query().Get("payment_intent") != "pi_1" {
				t.Errorf("expected payment_intent=pi_1, got %q", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list", "has_more": false, "data": []map[string]any{{"id": "cs_from_pi"}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/checkout/sessions/cs_1/line_items":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list", "has_more": false,
				"data": []map[string]any{{"id": "li_1", "quantity": 2, "price": map[string]any{"id": "price_pro", "product": map[string]any{"id": "prod_1", "name": "Pro"}}}},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions/cs_1/expire":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cs_1", "status": "expired"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/subscriptions/sub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sub_1", "status": "active", "customer": "cus_1"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/subscriptions":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "has_more": false, "data": []map[string]any{{"id": "sub_1", "status": "active"}}})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/subscriptions/sub_1":
			_ = r.ParseForm()
			if r.PostForm.Get("cancel_at_period_end") != "true" || r.PostForm.Get("metadata[reason]") != "user_request" {
				t.Errorf("unexpected update subscription form: %v", r.PostForm)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sub_1", "status": "active", "cancel_at_period_end": true})

		case r.Method == http.MethodDelete && r.URL.Path == "/v1/subscriptions/sub_1":
			if r.URL.Query().Get("prorate") != "true" {
				t.Errorf("expected prorate=true, got %q", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sub_1", "status": "canceled"})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/subscriptions/sub_1/resume":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sub_1", "status": "active"})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/billing_portal/sessions":
			_ = r.ParseForm()
			if r.PostForm.Get("customer") != "cus_1" || r.PostForm.Get("return_url") != "https://app.test/billing" {
				t.Errorf("unexpected portal form: %v", r.PostForm)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "bps_1", "customer": "cus_1", "url": "https://billing.stripe.com/p/session/bps_1"})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/refunds":
			_ = r.ParseForm()
			if r.PostForm.Get("payment_intent") != "pi_1" || r.PostForm.Get("amount") != "1500" {
				t.Errorf("unexpected refund form: %v", r.PostForm)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "re_1", "amount": 1500, "currency": "usd", "status": "succeeded"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/refunds":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "has_more": false, "data": []map[string]any{{"id": "re_1", "amount": 1500}}})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/disputes/dp_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "dp_1", "charge": "ch_1", "amount": 4900, "reason": "fraudulent", "status": "needs_response"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/disputes":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "has_more": false, "data": []map[string]any{{"id": "dp_1", "status": "needs_response"}}})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/disputes/dp_1":
			_ = r.ParseForm()
			if r.PostForm.Get("evidence[customer_email_address]") != "buyer@example.com" || r.PostForm.Get("submit") != "true" {
				t.Errorf("unexpected update dispute form: %v", r.PostForm)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "dp_1", "status": "under_review"})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/disputes/dp_1/close":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "dp_1", "status": "lost"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/products":
			after := r.URL.Query().Get("starting_after")
			switch after {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"object": "list", "has_more": true,
					"data": []map[string]any{
						{"id": "prod_1", "name": "Starter", "active": true},
						{"id": "prod_2", "name": "Pro", "active": true},
					},
				})
			case "prod_2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"object": "list", "has_more": false,
					"data": []map[string]any{
						{"id": "prod_3", "name": "Team", "active": true},
					},
				})
			default:
				t.Errorf("unexpected starting_after: %q", after)
				w.WriteHeader(http.StatusBadRequest)
			}

		case r.Method == http.MethodGet && r.URL.Path == "/v1/prices":
			after := r.URL.Query().Get("starting_after")
			switch after {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"object": "list", "has_more": true,
					"data": []map[string]any{
						{"id": "price_1", "product": "prod_1", "currency": "usd", "unit_amount": 900, "type": "recurring", "active": true},
					},
				})
			case "price_1":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"object": "list", "has_more": false,
					"data": []map[string]any{
						{"id": "price_2", "product": "prod_2", "currency": "usd", "unit_amount": 2900, "type": "one_time", "active": true},
					},
				})
			default:
				w.WriteHeader(http.StatusBadRequest)
			}

		case r.Method == http.MethodPost && r.URL.Path == "/v1/customers":
			_ = r.ParseForm()
			if r.PostForm.Get("email") != "ada@example.com" || r.PostForm.Get("metadata[org]") != "labs" {
				t.Errorf("unexpected customer form: %v", r.PostForm)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cus_1", "email": "ada@example.com", "name": "Ada"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/customers/cus_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cus_1", "email": "ada@example.com"})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/customers/cus_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cus_1", "email": "ada@example.com", "name": "Ada Byron"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/customers":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "has_more": false, "data": []map[string]any{{"id": "cus_1", "email": "ada@example.com"}}})

		case r.Method == http.MethodDelete && r.URL.Path == "/v1/customers/cus_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cus_1", "deleted": true})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/checkout/sessions/cs_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cs_1", "mode": "subscription", "status": "open"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/refunds/re_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "re_1", "amount": 1500, "status": "succeeded"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/products/prod_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "prod_1", "name": "Starter", "active": true})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/prices/price_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "price_1", "product": "prod_1", "currency": "usd", "unit_amount": 900})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/payment_intents/pi_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "pi_1", "amount": 2900, "currency": "usd", "status": "succeeded"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/charges":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "has_more": false, "data": []map[string]any{{"id": "ch_1", "amount": 2900, "currency": "usd", "status": "succeeded"}}})

		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"type":    "invalid_request_error",
					"code":    "resource_missing",
					"message": "No such resource: " + r.URL.Path,
				},
			})
		}
	}))
	defer srv.Close()

	client := stripe.NewClient(stripe.Config{
		SecretKey:  "sk_test_123",
		APIVersion: "2025-02-24.acacia",
		APIBaseURL: srv.URL,
	})
	ctx := context.Background()

	if !client.ValidateCredentials(ctx) {
		t.Fatal("ValidateCredentials = false, want true")
	}

	allowPromo := true
	cs, err := client.CreateCheckoutSession(ctx, stripe.CreateCheckoutSessionParams{
		Mode:                  "subscription",
		SuccessURL:            "https://app.test/ok",
		CancelURL:             "https://app.test/cancel",
		AllowPromotionCodes:   &allowPromo,
		SubscriptionTrialDays: 7,
		LineItems:             []stripe.CheckoutLineItemParams{{Price: "price_pro", Quantity: 2}},
		Metadata:              stripe.Metadata{"plan": "pro"},
	}, stripe.WithIdempotencyKey("idem_cs_1"), stripe.WithStripeAccount("acct_connected"), stripe.WithAPIVersion("2026-01-01"))
	if err != nil || cs.ID != "cs_1" {
		t.Fatalf("CreateCheckoutSession = (%+v, %v)", cs, err)
	}

	sessions, err := client.ListCheckoutSessions(ctx, stripe.ListCheckoutSessionsParams{PaymentIntent: "pi_1", Limit: 10})
	if err != nil || len(sessions.Data) != 1 || sessions.Data[0].ID != "cs_from_pi" {
		t.Fatalf("ListCheckoutSessions = (%+v, %v)", sessions, err)
	}

	lineItems, err := client.ListCheckoutSessionLineItems(ctx, "cs_1", stripe.ListCheckoutSessionLineItemsParams{Expand: []string{"data.price.product"}})
	if err != nil || len(lineItems.Data) != 1 || lineItems.Data[0].Price.Product.Name != "Pro" {
		t.Fatalf("ListCheckoutSessionLineItems = (%+v, %v)", lineItems, err)
	}

	expiredCS, err := client.ExpireCheckoutSession(ctx, "cs_1")
	if err != nil || expiredCS.Status != "expired" {
		t.Fatalf("ExpireCheckoutSession = (%+v, %v)", expiredCS, err)
	}

	sub, err := client.GetSubscription(ctx, "sub_1", nil)
	if err != nil || sub.Status != "active" {
		t.Fatalf("GetSubscription = (%+v, %v)", sub, err)
	}
	subs, err := client.ListSubscriptions(ctx, stripe.ListSubscriptionsParams{Customer: "cus_1", Status: "active"})
	if err != nil || len(subs.Data) != 1 {
		t.Fatalf("ListSubscriptions = (%+v, %v)", subs, err)
	}
	cancelAtEnd := true
	updatedSub, err := client.UpdateSubscription(ctx, "sub_1", stripe.UpdateSubscriptionParams{
		CancelAtPeriodEnd: &cancelAtEnd,
		Metadata:          stripe.Metadata{"reason": "user_request"},
	})
	if err != nil || !updatedSub.CancelAtPeriodEnd {
		t.Fatalf("UpdateSubscription = (%+v, %v)", updatedSub, err)
	}
	prorate := true
	canceledSub, err := client.CancelSubscription(ctx, "sub_1", stripe.CancelSubscriptionParams{Prorate: &prorate})
	if err != nil || canceledSub.Status != "canceled" {
		t.Fatalf("CancelSubscription = (%+v, %v)", canceledSub, err)
	}
	resumedSub, err := client.ResumeSubscription(ctx, "sub_1", "now")
	if err != nil || resumedSub.Status != "active" {
		t.Fatalf("ResumeSubscription = (%+v, %v)", resumedSub, err)
	}

	portal, err := client.CreateBillingPortalSession(ctx, stripe.CreateBillingPortalSessionParams{
		Customer:  "cus_1",
		ReturnURL: "https://app.test/billing",
	})
	if err != nil || portal.ID != "bps_1" {
		t.Fatalf("CreateBillingPortalSession = (%+v, %v)", portal, err)
	}

	refAmt := int64(1500)
	refund, err := client.CreateRefund(ctx, stripe.CreateRefundParams{PaymentIntent: "pi_1", Amount: &refAmt, Reason: "requested_by_customer"})
	if err != nil || refund.ID != "re_1" {
		t.Fatalf("CreateRefund = (%+v, %v)", refund, err)
	}
	refunds, err := client.ListRefunds(ctx, stripe.ListRefundsParams{PaymentIntent: "pi_1"})
	if err != nil || len(refunds.Data) != 1 {
		t.Fatalf("ListRefunds = (%+v, %v)", refunds, err)
	}

	disp, err := client.GetDispute(ctx, "dp_1", nil)
	if err != nil || disp.Reason != "fraudulent" {
		t.Fatalf("GetDispute = (%+v, %v)", disp, err)
	}
	disps, err := client.ListDisputes(ctx, stripe.ListDisputesParams{Charge: "ch_1"})
	if err != nil || len(disps.Data) != 1 {
		t.Fatalf("ListDisputes = (%+v, %v)", disps, err)
	}
	submit := true
	updDisp, err := client.UpdateDispute(ctx, "dp_1", stripe.UpdateDisputeParams{
		Submit:   &submit,
		Evidence: map[string]string{"customer_email_address": "buyer@example.com"},
	})
	if err != nil || updDisp.Status != "under_review" {
		t.Fatalf("UpdateDispute = (%+v, %v)", updDisp, err)
	}
	closedDisp, err := client.CloseDispute(ctx, "dp_1")
	if err != nil || closedDisp.Status != "lost" {
		t.Fatalf("CloseDispute = (%+v, %v)", closedDisp, err)
	}

	// Cursor pagination across 2 pages for products & prices!
	active := true
	allProds, err := client.ListAllProducts(ctx, stripe.ListProductsParams{Active: &active, Limit: 2})
	if err != nil || len(allProds) != 3 || allProds[2].ID != "prod_3" {
		t.Fatalf("ListAllProducts = (%+v, %v)", allProds, err)
	}
	allPrices, err := client.ListAllPrices(ctx, stripe.ListPricesParams{Active: &active, Limit: 1})
	if err != nil || len(allPrices) != 2 || allPrices[1].ID != "price_2" {
		t.Fatalf("ListAllPrices = (%+v, %v)", allPrices, err)
	}

	cust, err := client.CreateCustomer(ctx, stripe.CreateCustomerParams{Email: "ada@example.com", Name: "Ada", Metadata: stripe.Metadata{"org": "labs"}})
	if err != nil || cust.ID != "cus_1" {
		t.Fatalf("CreateCustomer = (%+v, %v)", cust, err)
	}
	if got, err := client.GetCustomer(ctx, "cus_1", nil); err != nil || got.Email != "ada@example.com" {
		t.Fatalf("GetCustomer = (%+v, %v)", got, err)
	}
	if upd, err := client.UpdateCustomer(ctx, "cus_1", stripe.UpdateCustomerParams{Name: "Ada Byron"}); err != nil || upd.Name != "Ada Byron" {
		t.Fatalf("UpdateCustomer = (%+v, %v)", upd, err)
	}
	if custs, err := client.ListCustomers(ctx, stripe.ListCustomersParams{Email: "ada@example.com"}); err != nil || len(custs.Data) != 1 {
		t.Fatalf("ListCustomers = (%+v, %v)", custs, err)
	}
	if del, err := client.DeleteCustomer(ctx, "cus_1"); err != nil || !del.Deleted {
		t.Fatalf("DeleteCustomer = (%+v, %v)", del, err)
	}

	if charges, err := client.ListCharges(ctx, stripe.ListChargesParams{Limit: 10}); err != nil || len(charges.Data) != 1 {
		t.Fatalf("ListCharges = (%+v, %v)", charges, err)
	}
	if gotCS, err := client.GetCheckoutSession(ctx, "cs_1", nil); err != nil || gotCS.ID != "cs_1" {
		t.Fatalf("GetCheckoutSession = (%+v, %v)", gotCS, err)
	}
	if gotRef, err := client.GetRefund(ctx, "re_1", nil); err != nil || gotRef.ID != "re_1" {
		t.Fatalf("GetRefund = (%+v, %v)", gotRef, err)
	}
	if gotProd, err := client.GetProduct(ctx, "prod_1", nil); err != nil || gotProd.Name != "Starter" {
		t.Fatalf("GetProduct = (%+v, %v)", gotProd, err)
	}
	if gotPrice, err := client.GetPrice(ctx, "price_1", nil); err != nil || gotPrice.ID != "price_1" {
		t.Fatalf("GetPrice = (%+v, %v)", gotPrice, err)
	}
	if gotPI, err := client.GetPaymentIntent(ctx, "pi_1", nil); err != nil || gotPI.Status != "succeeded" {
		t.Fatalf("GetPaymentIntent = (%+v, %v)", gotPI, err)
	}
}

func TestStripeAPIErrorsAndValidation(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Request-Id", "req_err_1")
		switch r.URL.Path {
		case "/v1/customers/cus_404":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
				"type": "invalid_request_error", "code": "resource_missing", "message": "No such customer", "param": "id",
			}})
		case "/v1/refunds":
			w.Header().Set("Retry-After", "12")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
				"type": "rate_limit_error", "code": "rate_limit", "message": "Too many requests",
			}})
		case "/v1/charges/ch_card":
			w.WriteHeader(http.StatusPaymentRequired)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
				"type": "card_error", "code": "card_declined", "decline_code": "insufficient_funds", "message": "Your card has insufficient funds.",
			}})
		case "/v1/account":
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
				"type": "authentication_error", "message": "Invalid key",
			}})
		}
	}))
	defer srv.Close()

	client := stripe.NewClient(stripe.Config{SecretKey: "sk_test_bad", APIBaseURL: srv.URL})
	ctx := context.Background()

	// 404 NotFound
	_, err := client.GetCustomer(ctx, "cus_404", nil)
	if !stripe.IsNotFound(err) {
		t.Fatalf("expected IsNotFound, got %v", err)
	}
	var apiErr *stripe.APIError
	if !errors.As(err, &apiErr) || apiErr.RequestID != "req_err_1" || apiErr.Param != "id" || apiErr.Code != "resource_missing" {
		t.Fatalf("unexpected 404 APIError: %+v", apiErr)
	}

	// 429 Rate limit with Retry-After
	_, err = client.CreateRefund(ctx, stripe.CreateRefundParams{Charge: "ch_1"})
	if !stripe.IsRateLimited(err) {
		t.Fatalf("expected IsRateLimited, got %v", err)
	}
	errors.As(err, &apiErr)
	if apiErr.RetryAfter != 12*time.Second {
		t.Fatalf("RetryAfter = %v, want 12s", apiErr.RetryAfter)
	}

	// 402 Card error
	_, err = client.GetCharge(ctx, "ch_card", nil)
	if !stripe.IsCardError(err) {
		t.Fatalf("expected IsCardError, got %v", err)
	}
	errors.As(err, &apiErr)
	if apiErr.DeclineCode != "insufficient_funds" {
		t.Fatalf("DeclineCode = %q", apiErr.DeclineCode)
	}

	// Upstream 401 maps to 502 Bad Gateway for downstream callers.
	_, err = client.GetAccount(ctx)
	errors.As(err, &apiErr)
	if apiErr.StatusCode() != http.StatusBadGateway {
		t.Fatalf("401 StatusCode() = %d, want 502", apiErr.StatusCode())
	}

	// Path traversal rejection.
	for _, bad := range []string{"", ".", "..", "a/b", "a?b=1"} {
		if _, err := client.GetProduct(ctx, bad, nil); err == nil {
			t.Fatalf("GetProduct(%q) unexpectedly succeeded", bad)
		}
	}

	// Canceled context unwraps cleanly.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = client.GetAccount(cancelCtx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled unwrap, got %v", err)
	}

	// Disabled & missing secret key guards.
	disabledClient := stripe.NewClient(stripe.Config{Disabled: true, SecretKey: "sk_test_1"})
	if _, err := disabledClient.GetAccount(ctx); !errors.Is(err, stripe.ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
	noKeyClient := stripe.NewClient(stripe.Config{})
	if _, err := noKeyClient.GetAccount(ctx); !errors.Is(err, stripe.ErrMissingSecretKey) {
		t.Fatalf("expected ErrMissingSecretKey, got %v", err)
	}
}

func TestLaravelPackageRegistrationAndWebhookHandlers(t *testing.T) {
	t.Parallel()

	secret := "whsec_laravel_test"
	fixedNow := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var handledEventID atomic.Value

	env := config.NewEnv(map[string]string{
		"APP_ENV":                          "testing",
		"APP_KEY":                          "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":                   "memory",
		"CACHE_STORE":                      "memory",
		"STRIPE_SECRET_KEY":                "sk_test_laravel",
		"STRIPE_WEBHOOK_SECRET":            secret,
		"STRIPE_WEBHOOK_TOLERANCE_SECONDS": "300",
		"STRIPE_WEBHOOK_PATH":              "/webhooks/stripe",
	})

	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Packages: []laravel.Package{
			stripe.New(func(cfg *stripe.Config) {
				cfg.Now = func() time.Time { return fixedNow }
				cfg.OnWebhook = func(ctx context.Context, ev *stripe.Event) error {
					if stripe.From(ctx) == nil || stripe.ClientFrom(ctx) == nil {
						return errors.New("missing stripe services in context")
					}
					handledEventID.Store(ev.ID)
					return nil
				}
			}),
		},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Get("/check-stripe", func(req *web.Request) *web.Response {
					pkg := stripe.From(req.Context())
					cli := stripe.ClientFrom(req.Context())
					return web.JSON(map[string]any{
						"hasPkg":    pkg != nil,
						"hasClient": cli != nil,
						"enabled":   cli != nil && cli.IsEnabled(),
					})
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	// Verify services registered in Laravel container.
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/check-stripe", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"hasClient":true`) {
		t.Fatalf("check-stripe = (%d, %s)", rec.Code, rec.Body.String())
	}

	// Valid webhook hits auto-mounted POST /webhooks/stripe.
	body := []byte(`{"id":"evt_laravel_1","type":"invoice.paid","data":{"object":{"id":"in_1","amount_paid":1900,"currency":"usd"}}}`)
	sig := stripe.SignWebhookHeader(secret, fixedNow, body)

	req := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/stripe", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(stripe.SignatureHeader, sig)
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("laravel webhook = (%d, %s)", rec.Code, rec.Body.String())
	}
	if handledEventID.Load() != "evt_laravel_1" {
		t.Fatalf("handledEventID = %v, want evt_laravel_1", handledEventID.Load())
	}

	// Invalid signature returns 401.
	badReq := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/stripe", bytes.NewReader(body))
	badReq.Header.Set(stripe.SignatureHeader, "t="+strconv.FormatInt(fixedNow.Unix(), 10)+",v1=0000000000000000000000000000000000000000000000000000000000000000")
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid sig status = %d, want 401", rec.Code)
	}

	// Standalone net/http handler checks: 405, 413, 200.
	httpH := stripe.NewHTTPWebhookHandler(stripe.Config{
		WebhookSecret:       secret,
		MaxWebhookBodyBytes: 256,
		Now:                 func() time.Time { return fixedNow },
	}, func(_ context.Context, ev *stripe.Event) error {
		if ev.ID != "evt_laravel_1" {
			return errors.New("wrong id")
		}
		return nil
	})

	rec = httptest.NewRecorder()
	httpH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/webhooks/stripe", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", rec.Code)
	}

	huge := bytes.Repeat([]byte("a"), 300)
	hugeReq := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(huge))
	hugeReq.Header.Set(stripe.SignatureHeader, stripe.SignWebhookHeader(secret, fixedNow, huge))
	rec = httptest.NewRecorder()
	httpH.ServeHTTP(rec, hugeReq)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", rec.Code)
	}

	okReq := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(body))
	okReq.Header.Set(stripe.SignatureHeader, sig)
	rec = httptest.NewRecorder()
	httpH.ServeHTTP(rec, okReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("http handler ok status = %d, body=%s", rec.Code, rec.Body.String())
	}
}

func TestStripeConcurrencyRace(t *testing.T) {
	t.Parallel()

	secret := "whsec_concurrent_secret"
	now := time.Now().UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "acct_race", "charges_enabled": true})
	}))
	defer srv.Close()

	client := stripe.NewClient(stripe.Config{SecretKey: "sk_test_race", APIBaseURL: srv.URL})
	var received atomic.Int64
	handler := stripe.NewHTTPWebhookHandler(stripe.Config{
		WebhookSecret: secret,
		Now:           func() time.Time { return now },
	}, func(_ context.Context, _ *stripe.Event) error {
		received.Add(1)
		return nil
	})

	const workers = 24
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			if _, err := client.GetAccount(context.Background()); err != nil {
				t.Errorf("worker %d GetAccount: %v", idx, err)
			}
			body := []byte(fmt.Sprintf(`{"id":"evt_race_%d","type":"payment_intent.succeeded","data":{"object":{"id":"pi_%d","amount":1000,"currency":"usd"}}}`, idx, idx))
			req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(body))
			req.Header.Set(stripe.SignatureHeader, stripe.SignWebhookHeader(secret, now, body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("worker %d webhook status = %d", idx, rec.Code)
			}
		}(i)
	}
	wg.Wait()

	if received.Load() != workers {
		t.Fatalf("received = %d, want %d", received.Load(), workers)
	}
}

func TestStripeWebhookDedupMethodCheckAndExpectedLivemode(t *testing.T) {
	t.Parallel()

	secret := "whsec_dedup_livemode_secret"
	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	// 1. NewWebhookHandler rejects non-POST with 405 Method Not Allowed + Allow: POST.
	h := stripe.NewWebhookHandler(stripe.Config{
		WebhookSecret: secret,
		Now:           func() time.Time { return now },
	}, nil)
	getReq := web.NewRequest(httptest.NewRequest(http.MethodGet, "/webhooks/stripe", nil))
	getRes := h(getReq)
	if getRes.Status != http.StatusMethodNotAllowed || getRes.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("NewWebhookHandler GET = status %d allow=%q, want 405 POST", getRes.Status, getRes.Header.Get("Allow"))
	}

	// 2. ExpectedLivemode rejects mismatched livemode before invoking callback or claiming dedup.
	wantLive := true
	var calls atomic.Int32
	dedup := stripe.NewMemoryDedupStore()
	liveCfg := stripe.Config{
		WebhookSecret:    secret,
		Now:              func() time.Time { return now },
		DedupStore:       dedup,
		ExpectedLivemode: &wantLive,
	}
	testBody := []byte(`{"id":"evt_mode_1","livemode":false,"type":"invoice.paid","data":{"object":{"id":"in_1","amount_paid":500,"currency":"usd"}}}`)
	testReq := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(testBody))
	testReq.Header.Set(stripe.SignatureHeader, stripe.SignWebhookHeader(secret, now, testBody))
	if _, _, err := stripe.ProcessWebhookRequest(context.Background(), liveCfg, testReq, func(context.Context, *stripe.Event) error {
		calls.Add(1)
		return nil
	}); !errors.Is(err, stripe.ErrWebhookLivemodeMismatch) {
		t.Fatalf("expected ErrWebhookLivemodeMismatch for test event in live mode, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("callback invoked on mismatched livemode: %d", calls.Load())
	}

	// 3. Matching livemode + DedupStore suppresses duplicate ev.ID deliveries, releases on error/panic, and returns 503 for concurrent in-flight duplicates.
	liveBody := []byte(`{"id":"evt_dedup_1","livemode":true,"type":"invoice.paid","data":{"object":{"id":"in_2","amount_paid":1500,"currency":"usd"}}}`)
	makeReq := func(payload []byte) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(payload))
		req.Header.Set(stripe.SignatureHeader, stripe.SignWebhookHeader(secret, now, payload))
		return req
	}

	// First attempt fails -> dedup claim released so retry runs.
	failErr := errors.New("transient db error")
	if _, _, err := stripe.ProcessWebhookRequest(context.Background(), liveCfg, makeReq(liveBody), func(context.Context, *stripe.Event) error {
		calls.Add(1)
		return failErr
	}); !errors.Is(err, failErr) {
		t.Fatalf("expected transient error, got %v", err)
	}

	// Retry succeeds.
	status, payload, err := stripe.ProcessWebhookRequest(context.Background(), liveCfg, makeReq(liveBody), func(context.Context, *stripe.Event) error {
		calls.Add(1)
		return nil
	})
	if err != nil || status != http.StatusOK || payload["duplicate"] != nil {
		t.Fatalf("retry delivery = (%d, %v, %v)", status, payload, err)
	}

	// Subsequent replay returns 200 duplicate:true without calling callback again.
	status, payload, err = stripe.ProcessWebhookRequest(context.Background(), liveCfg, makeReq(liveBody), func(context.Context, *stripe.Event) error {
		calls.Add(1)
		return nil
	})
	if err != nil || status != http.StatusOK || payload["duplicate"] != true {
		t.Fatalf("duplicate delivery = (%d, %v, %v)", status, payload, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 callback invocations (1 failed + 1 succeeded), got %d", calls.Load())
	}

	// Concurrent in-flight delivery receives ErrWebhookInProgress (503).
	raceBody := []byte(`{"id":"evt_dedup_race","livemode":true,"type":"invoice.paid","data":{"object":{"id":"in_3","amount_paid":900,"currency":"usd"}}}`)
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, _, err := stripe.ProcessWebhookRequest(context.Background(), liveCfg, makeReq(raceBody), func(context.Context, *stripe.Event) error {
			close(entered)
			<-release
			return nil
		})
		done <- err
	}()
	<-entered
	if _, _, err := stripe.ProcessWebhookRequest(context.Background(), liveCfg, makeReq(raceBody), nil); !errors.Is(err, stripe.ErrWebhookInProgress) {
		t.Fatalf("concurrent duplicate = %v, want ErrWebhookInProgress", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("in-flight delivery failed: %v", err)
	}
}
