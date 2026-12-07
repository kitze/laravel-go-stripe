# laravel-go-stripe

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-stripe.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-stripe)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-bloat Stripe v1 REST API client and HMAC-SHA256 webhook signature verifier with replay protection, secret rotation, and typed event parsing for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-stripe
```

## Key Features

- **Zero-bloat Stripe webhook verification**: Constant-time `Stripe-Signature` (`t=...,v1=...,v1=...`) HMAC-SHA256 verification with configurable replay tolerance (default `300s`), multi-`v1` & multi-secret rotation, and injectable clock for deterministic tests.
- **Typed event parsing**: Automatic parsing for `checkout.session.*`, `invoice.*` (including 2025+ `parent.subscription_details`), `customer.subscription.*`, `charge.*`, `charge.dispute.*`, `payment_intent.*`, `refund.*`, and `customer.*`, plus `ExpandableID` decoding for string-or-object Stripe fields.
- **Lightweight Stripe v1 REST client**: Form-encoded `POST`, query `GET`, Bearer auth, optional `Stripe-Version`, per-request `Idempotency-Key` & `Stripe-Account`, cursor pagination (`starting_after` + `ListAllProducts` / `ListAllPrices`), and structured `*stripe.APIError` parsing.
- **Laravel for Go & stdlib `net/http` integration**: Drop-in `stripe.New(...)` package with `stripe.From(ctx)`, `stripe.ClientFrom(ctx)`, `web.Handler`, and `http.Handler`.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"context"
	"log/slog"

	"github.com/kitze/laravel-go-stripe"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			stripe.New(func(cfg *stripe.Config) {
				cfg.OnWebhook = func(ctx context.Context, ev *stripe.Event) error {
					switch ev.Type {
					case "checkout.session.completed":
						slog.Info("checkout completed",
							"session", ev.CheckoutSession.ID,
							"email", ev.CheckoutSession.ResolvedCustomerEmail(),
						)
					case "invoice.paid":
						slog.Info("invoice paid",
							"invoice", ev.Invoice.ID,
							"subscription", ev.Invoice.ResolvedSubscriptionID(),
						)
					}
					return nil
				}
			}),
		},
	}
}
```

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `STRIPE_SECRET_KEY` | — | Stripe secret API key (`sk_test_...` / `sk_live_...`) |
| `STRIPE_PUBLISHABLE_KEY` | — | Optional publishable key (`pk_test_...` / `pk_live_...`) |
| `STRIPE_WEBHOOK_SECRET` | — | Primary webhook endpoint signing secret (`whsec_...`) |
| `STRIPE_WEBHOOK_SECRETS` | — | Optional comma-separated additional secrets for rotation |
| `STRIPE_WEBHOOK_PATH` | `/webhooks/stripe` | Auto-mounted webhook route when `OnWebhook` is set |
| `STRIPE_WEBHOOK_TOLERANCE_SECONDS` | `300` | Replay protection window in seconds (`1`–`3600`) |
| `STRIPE_API_VERSION` | — | Optional `Stripe-Version` header value |
| `STRIPE_API_BASE_URL` | `https://api.stripe.com` | Optional API base URL override |
| `STRIPE_ENABLED` | `true` | Set to `false` to disable API calls and webhook handling |

### Using the REST Client

```go
client := stripe.ClientFrom(r.Context())

session, err := client.CreateCheckoutSession(r.Context(), stripe.CreateCheckoutSessionParams{
	Mode:       "subscription",
	SuccessURL: "https://example.com/success?session_id={CHECKOUT_SESSION_ID}",
	CancelURL:  "https://example.com/pricing",
	LineItems: []stripe.CheckoutLineItemParams{
		{Price: "price_123", Quantity: 1},
	},
	Metadata: stripe.Metadata{"user_id": userID},
}, stripe.WithIdempotencyKey("checkout-"+userID))

portal, err := client.CreateBillingPortalSession(r.Context(), stripe.CreateBillingPortalSessionParams{
	Customer:  "cus_123",
	ReturnURL: "https://example.com/billing",
})

products, err := client.ListAllProducts(r.Context(), stripe.ListProductsParams{
	Active: new(true),
})
```

### Standalone Webhook Verification

```go
ev, err := stripe.ConstructEvent(
	rawBody,
	r.Header.Get(stripe.SignatureHeader),
	webhookSecret,
	time.Now().UTC(),
	stripe.DefaultWebhookTolerance,
)
```

## API Overview

- **Package & Handlers**: `New`, `(*Package).Register`, `From`, `ClientFrom`, `(*Package).WebhookHandler`, `(*Package).HTTPWebhookHandler`, `NewWebhookHandler`, `NewHTTPWebhookHandler`, `ProcessWebhookRequest`
- **Webhook Verification**: `Verifier`, `NewVerifier`, `VerifySignature`, `VerifySignatureMultiSecret`, `ParseSignatureHeader`, `ConstructEvent`, `ParseEvent`, `SignWebhookHeader`, `ComputeSignature`
- **REST Client**: `NewClient`, `GetAccount`, `ValidateCredentials`, `CreateCheckoutSession`, `GetCheckoutSession`, `ListCheckoutSessions`, `ListCheckoutSessionLineItems`, `ExpireCheckoutSession`, `GetSubscription`, `ListSubscriptions`, `UpdateSubscription`, `CancelSubscription`, `ResumeSubscription`, `CreateBillingPortalSession`, `CreateRefund`, `GetRefund`, `ListRefunds`, `GetDispute`, `ListDisputes`, `UpdateDispute`, `CloseDispute`, `GetProduct`, `ListProducts`, `ListAllProducts`, `GetPrice`, `ListPrices`, `ListAllPrices`, `CreateCustomer`, `GetCustomer`, `UpdateCustomer`, `DeleteCustomer`, `ListCustomers`, `GetCharge`, `ListCharges`, `GetPaymentIntent`
- **Request Options & Errors**: `WithIdempotencyKey`, `WithStripeAccount`, `WithAPIVersion`, `*APIError`, `IsNotFound`, `IsRateLimited`, `IsCardError`, `WebhookError`

## Verification

```bash
gofmt -l .
go mod tidy
go vet ./...
go test -count=1 -race -v ./...
```

## License

MIT — see [LICENSE](LICENSE).
