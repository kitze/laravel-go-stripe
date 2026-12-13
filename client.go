package stripe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxAPIResponseBytes int64 = 16 << 20

// APIError represents a structured Stripe v1 API error or local request failure.
type APIError struct {
	Operation   string
	Status      int
	Type        string
	Code        string
	DeclineCode string
	Param       string
	Message     string
	DocURL      string
	RequestID   string
	RetryAfter  time.Duration
	Err         error
}

func (e *APIError) Error() string {
	if e.Message != "" {
		if e.Code != "" {
			return fmt.Sprintf("stripe: %s (%s): %s", e.Operation, e.Code, e.Message)
		}
		return fmt.Sprintf("stripe: %s: %s", e.Operation, e.Message)
	}
	return fmt.Sprintf("stripe: %s failed with status %d", e.Operation, e.Status)
}

// Unwrap returns the underlying transport or decoding error, if any.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// StatusCode maps Stripe errors to safe downstream HTTP status codes for Laravel.
func (e *APIError) StatusCode() int {
	switch e.Status {
	case http.StatusUnauthorized:
		// Never leak upstream Stripe auth failure as an end-user 401.
		return http.StatusBadGateway
	case http.StatusTooManyRequests, http.StatusNotFound, http.StatusForbidden,
		http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusServiceUnavailable:
		return e.Status
	default:
		if e.Status >= 400 && e.Status < 500 {
			return e.Status
		}
		return http.StatusBadGateway
	}
}

var (
	ErrDisabled         = &APIError{Operation: "stripe", Status: http.StatusServiceUnavailable, Message: "Stripe client is disabled."}
	ErrMissingSecretKey = &APIError{Operation: "stripe", Status: http.StatusInternalServerError, Message: "Stripe secret key is not configured."}
)

// IsNotFound reports whether err is a Stripe 404 resource_missing error.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr != nil && apiErr.Status == http.StatusNotFound && apiErr.Code == "resource_missing"
}

// IsRateLimited reports whether err is a Stripe 429 rate_limit error (excluding lock_timeout).
func IsRateLimited(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr == nil || apiErr.Status != http.StatusTooManyRequests {
		return false
	}
	return apiErr.Code == "rate_limit" || (apiErr.Code == "" && apiErr.Type == "rate_limit_error")
}

// IsLockTimeout reports whether err is a Stripe 429 lock_timeout error.
func IsLockTimeout(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr != nil && apiErr.Status == http.StatusTooManyRequests && apiErr.Code == "lock_timeout"
}

// IsCardError reports whether err is a Stripe card_error.
func IsCardError(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr != nil && apiErr.Type == "card_error"
}

// RequestOption customizes an individual Stripe API request.
type RequestOption func(*requestOptions)

type requestOptions struct {
	idempotencyKey string
	stripeAccount  string
	apiVersion     string
}

// WithIdempotencyKey sets the Stripe Idempotency-Key header on a request.
func WithIdempotencyKey(key string) RequestOption {
	return func(o *requestOptions) {
		o.idempotencyKey = strings.TrimSpace(key)
	}
}

// WithStripeAccount sets the Stripe-Account header for Connect requests.
func WithStripeAccount(accountID string) RequestOption {
	return func(o *requestOptions) {
		o.stripeAccount = strings.TrimSpace(accountID)
	}
}

// WithAPIVersion overrides the Stripe-Version header for a single request.
func WithAPIVersion(version string) RequestOption {
	return func(o *requestOptions) {
		o.apiVersion = strings.TrimSpace(version)
	}
}

// Client is a lightweight Stripe v1 REST API client.
type Client struct {
	cfg  Config
	http *http.Client
}

// NewClient constructs a Stripe v1 REST client.
func NewClient(cfg Config) *Client {
	cfg = cloneConfig(cfg)
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{cfg: cfg, http: hc}
}

// Config returns the client's configuration snapshot.
func (c *Client) Config() Config { return cloneConfig(c.cfg) }

// IsEnabled reports whether the Stripe client is enabled.
func (c *Client) IsEnabled() bool { return !c.cfg.Disabled }

// --- Account / Credentials ---

// GetAccount fetches the authenticated Stripe account (GET /v1/account).
func (c *Client) GetAccount(ctx context.Context, opts ...RequestOption) (*Account, error) {
	var out Account
	if err := c.do(ctx, "get_account", http.MethodGet, "/v1/account", nil, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ValidateCredentials verifies the configured SecretKey via GET /v1/account.
func (c *Client) ValidateCredentials(ctx context.Context) bool {
	_, err := c.GetAccount(ctx)
	return err == nil
}

// --- Checkout Sessions ---

// CheckoutLineItemParams defines a line item when creating a Checkout Session.
type CheckoutLineItemParams struct {
	Price string
	// Quantity defaults to 1 when 0 and OmitQuantity is false. Negative values are rejected.
	Quantity int64
	// OmitQuantity omits the quantity form field (required for Stripe metered recurring prices).
	OmitQuantity bool
}

// CreateCheckoutSessionParams configures POST /v1/checkout/sessions.
type CreateCheckoutSessionParams struct {
	Mode                  string // "payment" | "subscription" | "setup"
	Currency              string
	PaymentMethodTypes    []string
	SuccessURL            string
	CancelURL             string
	Customer              string
	CustomerEmail         string
	ClientReferenceID     string
	AllowPromotionCodes   *bool
	LineItems             []CheckoutLineItemParams
	Discounts             []CheckoutDiscountParams
	SubscriptionTrialDays int64
	SubscriptionMetadata  Metadata
	Metadata              Metadata
	Expand                []string
}

// CheckoutDiscountParams references a Stripe coupon or promotion code.
type CheckoutDiscountParams struct {
	Coupon        string
	PromotionCode string
}

// CreateCheckoutSession creates a Stripe Checkout Session (POST /v1/checkout/sessions).
func (c *Client) CreateCheckoutSession(ctx context.Context, params CreateCheckoutSessionParams, opts ...RequestOption) (*CheckoutSession, error) {
	mode := strings.TrimSpace(params.Mode)
	if mode == "" {
		mode = "payment"
	}
	if strings.TrimSpace(params.SuccessURL) == "" {
		return nil, &APIError{Operation: "create_checkout_session", Status: http.StatusUnprocessableEntity, Message: "success_url is required"}
	}
	if len(params.LineItems) == 0 && mode != "setup" {
		return nil, &APIError{Operation: "create_checkout_session", Status: http.StatusUnprocessableEntity, Message: "line_items must contain at least one item"}
	}
	var pmTypes []string
	for _, pm := range params.PaymentMethodTypes {
		if trimmed := strings.TrimSpace(pm); trimmed != "" {
			pmTypes = append(pmTypes, trimmed)
		}
	}
	currency := strings.ToLower(strings.TrimSpace(params.Currency))
	if mode == "setup" && currency == "" && len(pmTypes) == 0 {
		return nil, &APIError{Operation: "create_checkout_session", Status: http.StatusUnprocessableEntity, Message: "setup mode requires currency or payment_method_types"}
	}

	form := url.Values{}
	form.Set("mode", mode)
	setIfNonEmpty(form, "currency", currency)
	for i, pm := range pmTypes {
		form.Set(fmt.Sprintf("payment_method_types[%d]", i), pm)
	}
	form.Set("success_url", strings.TrimSpace(params.SuccessURL))
	setIfNonEmpty(form, "cancel_url", params.CancelURL)
	setIfNonEmpty(form, "customer", params.Customer)
	setIfNonEmpty(form, "customer_email", params.CustomerEmail)
	setIfNonEmpty(form, "client_reference_id", params.ClientReferenceID)
	if params.AllowPromotionCodes != nil {
		form.Set("allow_promotion_codes", strconv.FormatBool(*params.AllowPromotionCodes))
	}
	for i, item := range params.LineItems {
		if strings.TrimSpace(item.Price) == "" {
			return nil, &APIError{Operation: "create_checkout_session", Status: http.StatusUnprocessableEntity, Message: "line_items price is required"}
		}
		if item.Quantity < 0 {
			return nil, &APIError{Operation: "create_checkout_session", Status: http.StatusUnprocessableEntity, Message: "line_items quantity must not be negative"}
		}
		if item.OmitQuantity && item.Quantity > 0 {
			return nil, &APIError{Operation: "create_checkout_session", Status: http.StatusUnprocessableEntity, Message: "line_items cannot specify both quantity and OmitQuantity"}
		}
		prefix := fmt.Sprintf("line_items[%d]", i)
		form.Set(prefix+"[price]", strings.TrimSpace(item.Price))
		if !item.OmitQuantity {
			qty := item.Quantity
			if qty == 0 {
				qty = 1
			}
			form.Set(prefix+"[quantity]", strconv.FormatInt(qty, 10))
		}
	}
	for i, disc := range params.Discounts {
		prefix := fmt.Sprintf("discounts[%d]", i)
		setIfNonEmpty(form, prefix+"[coupon]", disc.Coupon)
		setIfNonEmpty(form, prefix+"[promotion_code]", disc.PromotionCode)
	}
	if params.SubscriptionTrialDays > 0 {
		form.Set("subscription_data[trial_period_days]", strconv.FormatInt(params.SubscriptionTrialDays, 10))
	}
	encodeMetadata(form, "subscription_data[metadata]", params.SubscriptionMetadata)
	encodeMetadata(form, "metadata", params.Metadata)
	encodeExpand(form, params.Expand)

	var out CheckoutSession
	if err := c.do(ctx, "create_checkout_session", http.MethodPost, "/v1/checkout/sessions", nil, form, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetCheckoutSession fetches a Checkout Session by ID.
func (c *Client) GetCheckoutSession(ctx context.Context, sessionID string, expand []string, opts ...RequestOption) (*CheckoutSession, error) {
	id, err := validateResourceID("get_checkout_session", sessionID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out CheckoutSession
	if err := c.do(ctx, "get_checkout_session", http.MethodGet, "/v1/checkout/sessions/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListCheckoutSessionsParams filters GET /v1/checkout/sessions.
type ListCheckoutSessionsParams struct {
	PaymentIntent string
	Subscription  string
	Customer      string
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// ListCheckoutSessions lists Checkout Sessions (GET /v1/checkout/sessions).
func (c *Client) ListCheckoutSessions(ctx context.Context, params ListCheckoutSessionsParams, opts ...RequestOption) (*ListResponse[CheckoutSession], error) {
	query := url.Values{}
	setIfNonEmpty(query, "payment_intent", params.PaymentIntent)
	setIfNonEmpty(query, "subscription", params.Subscription)
	setIfNonEmpty(query, "customer", params.Customer)
	if err := encodePagination("list_checkout_sessions", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[CheckoutSession]
	if err := c.do(ctx, "list_checkout_sessions", http.MethodGet, "/v1/checkout/sessions", query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListCheckoutSessionLineItemsParams configures GET /v1/checkout/sessions/{id}/line_items.
type ListCheckoutSessionLineItemsParams struct {
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// ListCheckoutSessionLineItems lists line items for a Checkout Session.
func (c *Client) ListCheckoutSessionLineItems(ctx context.Context, sessionID string, params ListCheckoutSessionLineItemsParams, opts ...RequestOption) (*ListResponse[LineItem], error) {
	id, err := validateResourceID("list_checkout_session_line_items", sessionID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	if err := encodePagination("list_checkout_session_line_items", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[LineItem]
	path := "/v1/checkout/sessions/" + url.PathEscape(id) + "/line_items"
	if err := c.do(ctx, "list_checkout_session_line_items", http.MethodGet, path, query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ExpireCheckoutSession expires an open Checkout Session.
func (c *Client) ExpireCheckoutSession(ctx context.Context, sessionID string, opts ...RequestOption) (*CheckoutSession, error) {
	id, err := validateResourceID("expire_checkout_session", sessionID)
	if err != nil {
		return nil, err
	}
	var out CheckoutSession
	path := "/v1/checkout/sessions/" + url.PathEscape(id) + "/expire"
	if err := c.do(ctx, "expire_checkout_session", http.MethodPost, path, nil, url.Values{}, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Subscriptions ---

// GetSubscription retrieves a Subscription by ID.
func (c *Client) GetSubscription(ctx context.Context, subscriptionID string, expand []string, opts ...RequestOption) (*Subscription, error) {
	id, err := validateResourceID("get_subscription", subscriptionID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out Subscription
	if err := c.do(ctx, "get_subscription", http.MethodGet, "/v1/subscriptions/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListSubscriptionsParams filters GET /v1/subscriptions.
type ListSubscriptionsParams struct {
	Customer      string
	Price         string
	Status        string // "active" | "past_due" | "canceled" | "all" | ...
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// ListSubscriptions lists Subscriptions (GET /v1/subscriptions).
func (c *Client) ListSubscriptions(ctx context.Context, params ListSubscriptionsParams, opts ...RequestOption) (*ListResponse[Subscription], error) {
	query := url.Values{}
	setIfNonEmpty(query, "customer", params.Customer)
	setIfNonEmpty(query, "price", params.Price)
	setIfNonEmpty(query, "status", params.Status)
	if err := encodePagination("list_subscriptions", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[Subscription]
	if err := c.do(ctx, "list_subscriptions", http.MethodGet, "/v1/subscriptions", query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateSubscriptionItemParams updates or adds an item on an existing Subscription.
type UpdateSubscriptionItemParams struct {
	ID       string
	Price    string
	Quantity *int64
	Deleted  bool
}

// SubscriptionDiscountParams configures an entry in Subscription.Discounts.
type SubscriptionDiscountParams struct {
	Coupon        string
	PromotionCode string
	Discount      string // Existing discount ID (di_...) to retain
}

// UpdateSubscriptionParams configures POST /v1/subscriptions/{id}.
type UpdateSubscriptionParams struct {
	CancelAtPeriodEnd *bool
	ProrationBehavior string
	TrialEnd          string // Unix timestamp or "now"
	// Coupon is the legacy top-level Stripe coupon parameter for older API versions.
	// Prefer Discounts / ClearDiscounts on modern Stripe API versions.
	Coupon         string
	Discounts      []SubscriptionDiscountParams
	ClearDiscounts bool
	DefaultPayment string
	Items          []UpdateSubscriptionItemParams
	Metadata       Metadata
	Expand         []string
}

// UpdateSubscription updates an existing Subscription (POST /v1/subscriptions/{id}).
func (c *Client) UpdateSubscription(ctx context.Context, subscriptionID string, params UpdateSubscriptionParams, opts ...RequestOption) (*Subscription, error) {
	id, err := validateResourceID("update_subscription", subscriptionID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(params.Coupon) != "" && (len(params.Discounts) > 0 || params.ClearDiscounts) {
		return nil, &APIError{Operation: "update_subscription", Status: http.StatusUnprocessableEntity, Message: "cannot combine legacy coupon with discounts or clear_discounts"}
	}
	if params.ClearDiscounts && len(params.Discounts) > 0 {
		return nil, &APIError{Operation: "update_subscription", Status: http.StatusUnprocessableEntity, Message: "cannot specify both clear_discounts and discounts"}
	}

	form := url.Values{}
	if params.CancelAtPeriodEnd != nil {
		form.Set("cancel_at_period_end", strconv.FormatBool(*params.CancelAtPeriodEnd))
	}
	setIfNonEmpty(form, "proration_behavior", params.ProrationBehavior)
	setIfNonEmpty(form, "trial_end", params.TrialEnd)
	if params.ClearDiscounts {
		form.Set("discounts", "")
	} else if len(params.Discounts) > 0 {
		for i, disc := range params.Discounts {
			prefix := fmt.Sprintf("discounts[%d]", i)
			setIfNonEmpty(form, prefix+"[coupon]", disc.Coupon)
			setIfNonEmpty(form, prefix+"[promotion_code]", disc.PromotionCode)
			setIfNonEmpty(form, prefix+"[discount]", disc.Discount)
		}
	} else {
		setIfNonEmpty(form, "coupon", params.Coupon)
	}
	setIfNonEmpty(form, "default_payment_method", params.DefaultPayment)
	for i, item := range params.Items {
		prefix := fmt.Sprintf("items[%d]", i)
		setIfNonEmpty(form, prefix+"[id]", item.ID)
		setIfNonEmpty(form, prefix+"[price]", item.Price)
		if item.Quantity != nil {
			form.Set(prefix+"[quantity]", strconv.FormatInt(*item.Quantity, 10))
		}
		if item.Deleted {
			form.Set(prefix+"[deleted]", "true")
		}
	}
	encodeMetadata(form, "metadata", params.Metadata)
	encodeExpand(form, params.Expand)

	var out Subscription
	if err := c.do(ctx, "update_subscription", http.MethodPost, "/v1/subscriptions/"+url.PathEscape(id), nil, form, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// CancelSubscriptionParams configures DELETE /v1/subscriptions/{id}.
type CancelSubscriptionParams struct {
	InvoiceNow *bool
	Prorate    *bool
}

// CancelSubscription immediately cancels a Subscription (DELETE /v1/subscriptions/{id}).
func (c *Client) CancelSubscription(ctx context.Context, subscriptionID string, params CancelSubscriptionParams, opts ...RequestOption) (*Subscription, error) {
	id, err := validateResourceID("cancel_subscription", subscriptionID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	if params.InvoiceNow != nil {
		query.Set("invoice_now", strconv.FormatBool(*params.InvoiceNow))
	}
	if params.Prorate != nil {
		query.Set("prorate", strconv.FormatBool(*params.Prorate))
	}
	var out Subscription
	if err := c.do(ctx, "cancel_subscription", http.MethodDelete, "/v1/subscriptions/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResumeSubscription resumes a paused Subscription (POST /v1/subscriptions/{id}/resume).
func (c *Client) ResumeSubscription(ctx context.Context, subscriptionID string, billingCycleAnchor string, opts ...RequestOption) (*Subscription, error) {
	id, err := validateResourceID("resume_subscription", subscriptionID)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	setIfNonEmpty(form, "billing_cycle_anchor", billingCycleAnchor)
	var out Subscription
	path := "/v1/subscriptions/" + url.PathEscape(id) + "/resume"
	if err := c.do(ctx, "resume_subscription", http.MethodPost, path, nil, form, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Customer Portal ---

// CreateBillingPortalSessionParams configures POST /v1/billing_portal/sessions.
type CreateBillingPortalSessionParams struct {
	Customer      string
	ReturnURL     string
	Configuration string
	Locale        string
}

// CreateBillingPortalSession creates a Stripe Customer Portal session.
func (c *Client) CreateBillingPortalSession(ctx context.Context, params CreateBillingPortalSessionParams, opts ...RequestOption) (*CustomerPortalSession, error) {
	if strings.TrimSpace(params.Customer) == "" {
		return nil, &APIError{Operation: "create_billing_portal_session", Status: http.StatusUnprocessableEntity, Message: "customer is required"}
	}
	form := url.Values{}
	form.Set("customer", strings.TrimSpace(params.Customer))
	setIfNonEmpty(form, "return_url", params.ReturnURL)
	setIfNonEmpty(form, "configuration", params.Configuration)
	setIfNonEmpty(form, "locale", params.Locale)

	var out CustomerPortalSession
	if err := c.do(ctx, "create_billing_portal_session", http.MethodPost, "/v1/billing_portal/sessions", nil, form, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Refunds ---

// CreateRefundParams configures POST /v1/refunds.
type CreateRefundParams struct {
	Charge        string
	PaymentIntent string
	Amount        *int64
	Reason        string // "duplicate" | "fraudulent" | "requested_by_customer"
	Metadata      Metadata
}

// CreateRefund creates a refund for a Charge or PaymentIntent (POST /v1/refunds).
func (c *Client) CreateRefund(ctx context.Context, params CreateRefundParams, opts ...RequestOption) (*Refund, error) {
	if strings.TrimSpace(params.Charge) == "" && strings.TrimSpace(params.PaymentIntent) == "" {
		return nil, &APIError{Operation: "create_refund", Status: http.StatusUnprocessableEntity, Message: "charge or payment_intent is required"}
	}
	form := url.Values{}
	setIfNonEmpty(form, "charge", params.Charge)
	setIfNonEmpty(form, "payment_intent", params.PaymentIntent)
	if params.Amount != nil {
		form.Set("amount", strconv.FormatInt(*params.Amount, 10))
	}
	setIfNonEmpty(form, "reason", params.Reason)
	encodeMetadata(form, "metadata", params.Metadata)

	var out Refund
	if err := c.do(ctx, "create_refund", http.MethodPost, "/v1/refunds", nil, form, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetRefund retrieves a Refund by ID.
func (c *Client) GetRefund(ctx context.Context, refundID string, expand []string, opts ...RequestOption) (*Refund, error) {
	id, err := validateResourceID("get_refund", refundID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out Refund
	if err := c.do(ctx, "get_refund", http.MethodGet, "/v1/refunds/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRefundsParams filters GET /v1/refunds.
type ListRefundsParams struct {
	Charge        string
	PaymentIntent string
	CreatedGte    *int64
	CreatedLte    *int64
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// ListRefunds lists Refunds (GET /v1/refunds).
func (c *Client) ListRefunds(ctx context.Context, params ListRefundsParams, opts ...RequestOption) (*ListResponse[Refund], error) {
	query := url.Values{}
	setIfNonEmpty(query, "charge", params.Charge)
	setIfNonEmpty(query, "payment_intent", params.PaymentIntent)
	if params.CreatedGte != nil {
		query.Set("created[gte]", strconv.FormatInt(*params.CreatedGte, 10))
	}
	if params.CreatedLte != nil {
		query.Set("created[lte]", strconv.FormatInt(*params.CreatedLte, 10))
	}
	if err := encodePagination("list_refunds", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[Refund]
	if err := c.do(ctx, "list_refunds", http.MethodGet, "/v1/refunds", query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Disputes ---

// GetDispute retrieves a Dispute by ID.
func (c *Client) GetDispute(ctx context.Context, disputeID string, expand []string, opts ...RequestOption) (*Dispute, error) {
	id, err := validateResourceID("get_dispute", disputeID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out Dispute
	if err := c.do(ctx, "get_dispute", http.MethodGet, "/v1/disputes/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListDisputesParams filters GET /v1/disputes.
type ListDisputesParams struct {
	Charge        string
	PaymentIntent string
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// ListDisputes lists Disputes (GET /v1/disputes).
func (c *Client) ListDisputes(ctx context.Context, params ListDisputesParams, opts ...RequestOption) (*ListResponse[Dispute], error) {
	query := url.Values{}
	setIfNonEmpty(query, "charge", params.Charge)
	setIfNonEmpty(query, "payment_intent", params.PaymentIntent)
	if err := encodePagination("list_disputes", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[Dispute]
	if err := c.do(ctx, "list_disputes", http.MethodGet, "/v1/disputes", query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateDisputeParams configures POST /v1/disputes/{id}.
type UpdateDisputeParams struct {
	Submit   *bool
	Evidence map[string]string
	Metadata Metadata
}

// UpdateDispute updates or submits evidence on a Dispute.
func (c *Client) UpdateDispute(ctx context.Context, disputeID string, params UpdateDisputeParams, opts ...RequestOption) (*Dispute, error) {
	id, err := validateResourceID("update_dispute", disputeID)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	if params.Submit != nil {
		form.Set("submit", strconv.FormatBool(*params.Submit))
	}
	encodeMetadata(form, "evidence", params.Evidence)
	encodeMetadata(form, "metadata", params.Metadata)

	var out Dispute
	if err := c.do(ctx, "update_dispute", http.MethodPost, "/v1/disputes/"+url.PathEscape(id), nil, form, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// CloseDispute closes a Dispute, accepting the loss (POST /v1/disputes/{id}/close).
func (c *Client) CloseDispute(ctx context.Context, disputeID string, opts ...RequestOption) (*Dispute, error) {
	id, err := validateResourceID("close_dispute", disputeID)
	if err != nil {
		return nil, err
	}
	var out Dispute
	path := "/v1/disputes/" + url.PathEscape(id) + "/close"
	if err := c.do(ctx, "close_dispute", http.MethodPost, path, nil, url.Values{}, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Products & Prices ---

// GetProduct fetches a Product by ID.
func (c *Client) GetProduct(ctx context.Context, productID string, expand []string, opts ...RequestOption) (*Product, error) {
	id, err := validateResourceID("get_product", productID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out Product
	if err := c.do(ctx, "get_product", http.MethodGet, "/v1/products/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListProductsParams filters GET /v1/products.
type ListProductsParams struct {
	Active        *bool
	IDs           []string
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// ListProducts lists Products (GET /v1/products).
func (c *Client) ListProducts(ctx context.Context, params ListProductsParams, opts ...RequestOption) (*ListResponse[Product], error) {
	query := url.Values{}
	if params.Active != nil {
		query.Set("active", strconv.FormatBool(*params.Active))
	}
	for _, id := range params.IDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			query.Add("ids[]", trimmed)
		}
	}
	if err := encodePagination("list_products", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[Product]
	if err := c.do(ctx, "list_products", http.MethodGet, "/v1/products", query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAllProducts auto-paginates GET /v1/products using starting_after until exhausted.
func (c *Client) ListAllProducts(ctx context.Context, params ListProductsParams, opts ...RequestOption) ([]Product, error) {
	if strings.TrimSpace(params.EndingBefore) != "" {
		return nil, &APIError{Operation: "list_all_products", Status: http.StatusUnprocessableEntity, Message: "ending_before is not supported in forward auto-pagination"}
	}
	if params.Limit <= 0 {
		params.Limit = 100
	}
	var all []Product
	cursor := strings.TrimSpace(params.StartingAfter)
	seen := make(map[string]bool)
	if cursor != "" {
		seen[cursor] = true
	}
	for {
		params.StartingAfter = cursor
		page, err := c.ListProducts(ctx, params, opts...)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if !page.HasMore {
			break
		}
		if len(page.Data) == 0 {
			return nil, &APIError{Operation: "list_all_products", Status: http.StatusBadGateway, Message: "Stripe pagination returned empty page with has_more=true"}
		}
		next := strings.TrimSpace(page.Data[len(page.Data)-1].ID)
		if next == "" || seen[next] {
			return nil, &APIError{Operation: "list_all_products", Status: http.StatusBadGateway, Message: "Stripe pagination returned invalid or repeated cursor"}
		}
		seen[next] = true
		cursor = next
	}
	return all, nil
}

// GetPrice fetches a Price by ID.
func (c *Client) GetPrice(ctx context.Context, priceID string, expand []string, opts ...RequestOption) (*Price, error) {
	id, err := validateResourceID("get_price", priceID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out Price
	if err := c.do(ctx, "get_price", http.MethodGet, "/v1/prices/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPricesParams filters GET /v1/prices.
type ListPricesParams struct {
	Active        *bool
	Product       string
	Currency      string
	Type          string // "one_time" | "recurring"
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// ListPrices lists Prices (GET /v1/prices).
func (c *Client) ListPrices(ctx context.Context, params ListPricesParams, opts ...RequestOption) (*ListResponse[Price], error) {
	query := url.Values{}
	if params.Active != nil {
		query.Set("active", strconv.FormatBool(*params.Active))
	}
	setIfNonEmpty(query, "product", params.Product)
	setIfNonEmpty(query, "currency", strings.ToLower(strings.TrimSpace(params.Currency)))
	setIfNonEmpty(query, "type", params.Type)
	if err := encodePagination("list_prices", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[Price]
	if err := c.do(ctx, "list_prices", http.MethodGet, "/v1/prices", query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAllPrices auto-paginates GET /v1/prices using starting_after until exhausted.
func (c *Client) ListAllPrices(ctx context.Context, params ListPricesParams, opts ...RequestOption) ([]Price, error) {
	if strings.TrimSpace(params.EndingBefore) != "" {
		return nil, &APIError{Operation: "list_all_prices", Status: http.StatusUnprocessableEntity, Message: "ending_before is not supported in forward auto-pagination"}
	}
	if params.Limit <= 0 {
		params.Limit = 100
	}
	var all []Price
	cursor := strings.TrimSpace(params.StartingAfter)
	seen := make(map[string]bool)
	if cursor != "" {
		seen[cursor] = true
	}
	for {
		params.StartingAfter = cursor
		page, err := c.ListPrices(ctx, params, opts...)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if !page.HasMore {
			break
		}
		if len(page.Data) == 0 {
			return nil, &APIError{Operation: "list_all_prices", Status: http.StatusBadGateway, Message: "Stripe pagination returned empty page with has_more=true"}
		}
		next := strings.TrimSpace(page.Data[len(page.Data)-1].ID)
		if next == "" || seen[next] {
			return nil, &APIError{Operation: "list_all_prices", Status: http.StatusBadGateway, Message: "Stripe pagination returned invalid or repeated cursor"}
		}
		seen[next] = true
		cursor = next
	}
	return all, nil
}

// --- Customers ---

// CreateCustomerParams configures POST /v1/customers.
type CreateCustomerParams struct {
	Email       string
	Name        string
	Phone       string
	Description string
	Metadata    Metadata
}

// CreateCustomer creates a Customer (POST /v1/customers).
func (c *Client) CreateCustomer(ctx context.Context, params CreateCustomerParams, opts ...RequestOption) (*Customer, error) {
	form := url.Values{}
	setIfNonEmpty(form, "email", params.Email)
	setIfNonEmpty(form, "name", params.Name)
	setIfNonEmpty(form, "phone", params.Phone)
	setIfNonEmpty(form, "description", params.Description)
	encodeMetadata(form, "metadata", params.Metadata)

	var out Customer
	if err := c.do(ctx, "create_customer", http.MethodPost, "/v1/customers", nil, form, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetCustomer retrieves a Customer by ID.
func (c *Client) GetCustomer(ctx context.Context, customerID string, expand []string, opts ...RequestOption) (*Customer, error) {
	id, err := validateResourceID("get_customer", customerID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out Customer
	if err := c.do(ctx, "get_customer", http.MethodGet, "/v1/customers/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateCustomerParams configures POST /v1/customers/{id}.
type UpdateCustomerParams struct {
	Email       string
	Name        string
	Phone       string
	Description string
	Metadata    Metadata
}

// UpdateCustomer updates an existing Customer.
func (c *Client) UpdateCustomer(ctx context.Context, customerID string, params UpdateCustomerParams, opts ...RequestOption) (*Customer, error) {
	id, err := validateResourceID("update_customer", customerID)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	setIfNonEmpty(form, "email", params.Email)
	setIfNonEmpty(form, "name", params.Name)
	setIfNonEmpty(form, "phone", params.Phone)
	setIfNonEmpty(form, "description", params.Description)
	encodeMetadata(form, "metadata", params.Metadata)

	var out Customer
	if err := c.do(ctx, "update_customer", http.MethodPost, "/v1/customers/"+url.PathEscape(id), nil, form, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteCustomer deletes a Customer (DELETE /v1/customers/{id}).
func (c *Client) DeleteCustomer(ctx context.Context, customerID string, opts ...RequestOption) (*Customer, error) {
	id, err := validateResourceID("delete_customer", customerID)
	if err != nil {
		return nil, err
	}
	var out Customer
	if err := c.do(ctx, "delete_customer", http.MethodDelete, "/v1/customers/"+url.PathEscape(id), nil, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListCustomersParams filters GET /v1/customers.
type ListCustomersParams struct {
	Email         string
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// ListCustomers lists Customers (GET /v1/customers).
func (c *Client) ListCustomers(ctx context.Context, params ListCustomersParams, opts ...RequestOption) (*ListResponse[Customer], error) {
	query := url.Values{}
	setIfNonEmpty(query, "email", params.Email)
	if err := encodePagination("list_customers", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[Customer]
	if err := c.do(ctx, "list_customers", http.MethodGet, "/v1/customers", query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Charges & PaymentIntents ---

// ListChargesParams filters GET /v1/charges.
type ListChargesParams struct {
	Customer      string
	PaymentIntent string
	CreatedGte    *int64
	CreatedLte    *int64
	Limit         int
	StartingAfter string
	EndingBefore  string
	Expand        []string
}

// GetCharge fetches a Charge by ID.
func (c *Client) GetCharge(ctx context.Context, chargeID string, expand []string, opts ...RequestOption) (*Charge, error) {
	id, err := validateResourceID("get_charge", chargeID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out Charge
	if err := c.do(ctx, "get_charge", http.MethodGet, "/v1/charges/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListCharges lists Charges (GET /v1/charges).
func (c *Client) ListCharges(ctx context.Context, params ListChargesParams, opts ...RequestOption) (*ListResponse[Charge], error) {
	query := url.Values{}
	setIfNonEmpty(query, "customer", params.Customer)
	setIfNonEmpty(query, "payment_intent", params.PaymentIntent)
	if params.CreatedGte != nil {
		query.Set("created[gte]", strconv.FormatInt(*params.CreatedGte, 10))
	}
	if params.CreatedLte != nil {
		query.Set("created[lte]", strconv.FormatInt(*params.CreatedLte, 10))
	}
	if err := encodePagination("list_charges", query, params.Limit, params.StartingAfter, params.EndingBefore); err != nil {
		return nil, err
	}
	encodeExpand(query, params.Expand)

	var out ListResponse[Charge]
	if err := c.do(ctx, "list_charges", http.MethodGet, "/v1/charges", query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetPaymentIntent fetches a PaymentIntent by ID.
func (c *Client) GetPaymentIntent(ctx context.Context, paymentIntentID string, expand []string, opts ...RequestOption) (*PaymentIntent, error) {
	id, err := validateResourceID("get_payment_intent", paymentIntentID)
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	encodeExpand(query, expand)
	var out PaymentIntent
	if err := c.do(ctx, "get_payment_intent", http.MethodGet, "/v1/payment_intents/"+url.PathEscape(id), query, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Core HTTP Transport ---

func (c *Client) do(
	ctx context.Context,
	operation string,
	method string,
	path string,
	query url.Values,
	form url.Values,
	dst any,
	opts ...RequestOption,
) error {
	if c.cfg.Disabled {
		return ErrDisabled
	}
	secretKey := strings.TrimSpace(c.cfg.SecretKey)
	if secretKey == "" {
		return ErrMissingSecretKey
	}

	var reqOpts requestOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&reqOpts)
		}
	}

	endpoint := c.cfg.EffectiveAPIBaseURL() + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}

	var bodyReader io.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return &APIError{Operation: operation, Status: http.StatusInternalServerError, Message: err.Error(), Err: err}
	}
	req.Header.Set("Authorization", "Bearer "+secretKey)
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	apiVersion := reqOpts.apiVersion
	if apiVersion == "" {
		apiVersion = strings.TrimSpace(c.cfg.APIVersion)
	}
	if apiVersion != "" {
		req.Header.Set("Stripe-Version", apiVersion)
	}
	if reqOpts.idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", reqOpts.idempotencyKey)
	}
	if reqOpts.stripeAccount != "" {
		req.Header.Set("Stripe-Account", reqOpts.stripeAccount)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return &APIError{Operation: operation, Status: http.StatusBadGateway, Message: err.Error(), Err: err}
	}
	defer resp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return &APIError{Operation: operation, Status: http.StatusBadGateway, Message: err.Error(), Err: err}
	}
	if int64(len(rawBody)) > maxAPIResponseBytes {
		return &APIError{
			Operation: operation,
			Status:    http.StatusBadGateway,
			Message:   "Stripe response exceeds maximum allowed size",
			RequestID: resp.Header.Get("Request-Id"),
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseStripeError(operation, resp.StatusCode, resp.Header, rawBody)
	}

	if dst != nil {
		trimmed := bytes.TrimSpace(rawBody)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] != '{' {
			return &APIError{
				Operation: operation,
				Status:    http.StatusBadGateway,
				Message:   "Stripe returned an empty or invalid response body",
				RequestID: resp.Header.Get("Request-Id"),
			}
		}
		if err := json.Unmarshal(trimmed, dst); err != nil {
			return &APIError{
				Operation: operation,
				Status:    http.StatusBadGateway,
				Message:   "failed to decode Stripe response JSON",
				RequestID: resp.Header.Get("Request-Id"),
				Err:       err,
			}
		}
		if err := validateDecodedResponse(dst); err != nil {
			return &APIError{
				Operation: operation,
				Status:    http.StatusBadGateway,
				Message:   err.Error(),
				RequestID: resp.Header.Get("Request-Id"),
			}
		}
	}
	return nil
}

func validateDecodedResponse(dst any) error {
	switch v := dst.(type) {
	case *Account:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe account response missing id")
		}
	case *CheckoutSession:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe checkout session response missing id")
		}
	case *Subscription:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe subscription response missing id")
		}
	case *CustomerPortalSession:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe billing portal session response missing id")
		}
	case *Refund:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe refund response missing id")
		}
	case *Dispute:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe dispute response missing id")
		}
	case *Product:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe product response missing id")
		}
	case *Price:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe price response missing id")
		}
	case *Customer:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe customer response missing id")
		}
	case *Charge:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe charge response missing id")
		}
	case *PaymentIntent:
		if strings.TrimSpace(v.ID) == "" {
			return errors.New("Stripe payment_intent response missing id")
		}
	case *ListResponse[CheckoutSession]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	case *ListResponse[LineItem]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	case *ListResponse[Subscription]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	case *ListResponse[Refund]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	case *ListResponse[Dispute]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	case *ListResponse[Product]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	case *ListResponse[Price]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	case *ListResponse[Customer]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	case *ListResponse[Charge]:
		if v.Object != "list" && v.Data == nil {
			return errors.New("Stripe list response missing object/data")
		}
	}
	return nil
}

func parseStripeError(operation string, status int, headers http.Header, body []byte) *APIError {
	apiErr := &APIError{
		Operation: operation,
		Status:    status,
		RequestID: headers.Get("Request-Id"),
	}
	if ra := strings.TrimSpace(headers.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			apiErr.RetryAfter = time.Duration(secs) * time.Second
		}
	}

	var env struct {
		Error *struct {
			Type        string `json:"type"`
			Code        string `json:"code"`
			DeclineCode string `json:"decline_code"`
			Param       string `json:"param"`
			Message     string `json:"message"`
			DocURL      string `json:"doc_url"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &env) == nil && env.Error != nil {
		apiErr.Type = env.Error.Type
		apiErr.Code = env.Error.Code
		apiErr.DeclineCode = env.Error.DeclineCode
		apiErr.Param = env.Error.Param
		apiErr.Message = env.Error.Message
		apiErr.DocURL = env.Error.DocURL
	} else if trimmed := strings.TrimSpace(string(body)); trimmed != "" {
		apiErr.Message = trimmed
	}
	return apiErr
}

func validateResourceID(operation, raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\?#") {
		return "", &APIError{
			Operation: operation,
			Status:    http.StatusUnprocessableEntity,
			Message:   "resource ID must be a valid non-empty identifier",
		}
	}
	return id, nil
}

func setIfNonEmpty(v url.Values, key, val string) {
	if trimmed := strings.TrimSpace(val); trimmed != "" {
		v.Set(key, trimmed)
	}
}

func encodePagination(operation string, v url.Values, limit int, startingAfter, endingBefore string) error {
	sa := strings.TrimSpace(startingAfter)
	eb := strings.TrimSpace(endingBefore)
	if sa != "" && eb != "" {
		return &APIError{
			Operation: operation,
			Status:    http.StatusUnprocessableEntity,
			Message:   "starting_after and ending_before are mutually exclusive",
		}
	}
	if limit > 0 {
		v.Set("limit", strconv.Itoa(limit))
	}
	setIfNonEmpty(v, "starting_after", sa)
	setIfNonEmpty(v, "ending_before", eb)
	return nil
}

func encodeExpand(v url.Values, expand []string) {
	for _, field := range expand {
		if trimmed := strings.TrimSpace(field); trimmed != "" {
			v.Add("expand[]", trimmed)
		}
	}
}

func encodeMetadata(v url.Values, prefix string, meta map[string]string) {
	if len(meta) == 0 {
		return
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v.Set(fmt.Sprintf("%s[%s]", prefix, k), meta[k])
	}
}
