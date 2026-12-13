package stripe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Metadata is a Stripe string-to-string key/value map.
type Metadata map[string]string

// ExpandableID unmarshals a Stripe field that may be either a bare resource ID
// string (e.g. "cus_123") or an expanded JSON object containing {"id": "cus_123", ...}.
type ExpandableID struct {
	ID   string
	Name string
	Raw  json.RawMessage
}

// UnmarshalJSON accepts either a JSON string or an expanded Stripe JSON object.
func (e *ExpandableID) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*e = ExpandableID{}
		return nil
	}
	e.Raw = append(json.RawMessage(nil), trimmed...)

	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		e.ID = s
		e.Name = ""
		return nil
	}

	var obj struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	e.ID = obj.ID
	e.Name = obj.Name
	return nil
}

// MarshalJSON encodes the ExpandableID back to its original raw JSON when present,
// or to a JSON string of ID.
func (e ExpandableID) MarshalJSON() ([]byte, error) {
	if len(e.Raw) > 0 {
		return e.Raw, nil
	}
	if e.ID == "" {
		return []byte("null"), nil
	}
	return json.Marshal(e.ID)
}

// String returns the resolved resource ID.
func (e ExpandableID) String() string {
	return e.ID
}

// Decode unmarshals an expanded object payload into dst.
// Returns an error if the field was not expanded (was a bare string ID or null).
func (e ExpandableID) Decode(dst any) error {
	trimmed := bytes.TrimSpace(e.Raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("stripe: field %q is not an expanded JSON object", e.ID)
	}
	return json.Unmarshal(trimmed, dst)
}

// ExtractID extracts a Stripe resource ID from a raw JSON field that may be either
// a string ID or an expanded object with an "id" field.
func ExtractID(raw json.RawMessage) string {
	var ref ExpandableID
	if err := json.Unmarshal(raw, &ref); err != nil {
		return ""
	}
	return ref.ID
}

// ExtractProduct extracts product ID and optional expanded product name from raw JSON.
func ExtractProduct(raw json.RawMessage) (id, name string) {
	var ref ExpandableID
	if err := json.Unmarshal(raw, &ref); err != nil {
		return "", ""
	}
	return ref.ID, ref.Name
}

// ListResponse is the standard Stripe cursor-paginated list envelope.
type ListResponse[T any] struct {
	Object  string `json:"object"`
	URL     string `json:"url"`
	HasMore bool   `json:"has_more"`
	Data    []T    `json:"data"`
}

// LastID returns the ID extracted by idFn from the final element, useful as the
// next starting_after cursor.
func (l ListResponse[T]) LastID(idFn func(T) string) string {
	if len(l.Data) == 0 || idFn == nil {
		return ""
	}
	return idFn(l.Data[len(l.Data)-1])
}

// Account represents a Stripe account returned by GET /v1/account.
type Account struct {
	ID               string `json:"id"`
	Object           string `json:"object"`
	BusinessType     string `json:"business_type,omitempty"`
	Country          string `json:"country,omitempty"`
	DefaultCurrency  string `json:"default_currency,omitempty"`
	Email            string `json:"email,omitempty"`
	ChargesEnabled   bool   `json:"charges_enabled"`
	PayoutsEnabled   bool   `json:"payouts_enabled"`
	DetailsSubmitted bool   `json:"details_submitted"`
}

// Customer represents a Stripe Customer resource.
type Customer struct {
	ID          string   `json:"id"`
	Object      string   `json:"object"`
	Email       string   `json:"email,omitempty"`
	Name        string   `json:"name,omitempty"`
	Phone       string   `json:"phone,omitempty"`
	Description string   `json:"description,omitempty"`
	Currency    string   `json:"currency,omitempty"`
	Created     int64    `json:"created,omitempty"`
	Delinquent  bool     `json:"delinquent,omitempty"`
	Deleted     bool     `json:"deleted,omitempty"`
	Livemode    bool     `json:"livemode,omitempty"`
	Metadata    Metadata `json:"metadata,omitempty"`
}

// CustomerDetails represents customer information captured on a Checkout Session.
type CustomerDetails struct {
	Email string `json:"email,omitempty"`
	Name  string `json:"name,omitempty"`
	Phone string `json:"phone,omitempty"`
}

// BillingDetails represents billing contact details on a Charge.
type BillingDetails struct {
	Email string `json:"email,omitempty"`
	Name  string `json:"name,omitempty"`
	Phone string `json:"phone,omitempty"`
}

// Product represents a Stripe Product resource.
type Product struct {
	ID           string       `json:"id"`
	Object       string       `json:"object"`
	Active       bool         `json:"active"`
	Name         string       `json:"name"`
	Description  string       `json:"description,omitempty"`
	DefaultPrice ExpandableID `json:"default_price,omitempty"`
	Images       []string     `json:"images,omitempty"`
	URL          string       `json:"url,omitempty"`
	Created      int64        `json:"created,omitempty"`
	Updated      int64        `json:"updated,omitempty"`
	Livemode     bool         `json:"livemode,omitempty"`
	Metadata     Metadata     `json:"metadata,omitempty"`
}

// PriceRecurring represents recurring billing parameters on a Price.
type PriceRecurring struct {
	Interval        string `json:"interval"`
	IntervalCount   int64  `json:"interval_count"`
	TrialPeriodDays *int64 `json:"trial_period_days,omitempty"`
	UsageType       string `json:"usage_type,omitempty"`
}

// Price represents a Stripe Price resource.
type Price struct {
	ID            string          `json:"id"`
	Object        string          `json:"object"`
	Active        bool            `json:"active"`
	Currency      string          `json:"currency"`
	Nickname      string          `json:"nickname,omitempty"`
	Product       ExpandableID    `json:"product"`
	Type          string          `json:"type"` // "one_time" | "recurring"
	UnitAmount    *int64          `json:"unit_amount,omitempty"`
	BillingScheme string          `json:"billing_scheme,omitempty"`
	Recurring     *PriceRecurring `json:"recurring,omitempty"`
	Created       int64           `json:"created,omitempty"`
	Livemode      bool            `json:"livemode,omitempty"`
	Metadata      Metadata        `json:"metadata,omitempty"`
}

// LineItem represents an item on a Stripe Checkout Session.
type LineItem struct {
	ID             string `json:"id"`
	Object         string `json:"object"`
	Description    string `json:"description,omitempty"`
	AmountDiscount int64  `json:"amount_discount,omitempty"`
	AmountSubtotal int64  `json:"amount_subtotal,omitempty"`
	AmountTax      int64  `json:"amount_tax,omitempty"`
	AmountTotal    int64  `json:"amount_total,omitempty"`
	Currency       string `json:"currency,omitempty"`
	Quantity       int64  `json:"quantity,omitempty"`
	Price          *Price `json:"price,omitempty"`
}

// CheckoutSession represents a Stripe Checkout Session resource.
type CheckoutSession struct {
	ID                string                  `json:"id"`
	Object            string                  `json:"object"`
	Mode              string                  `json:"mode,omitempty"` // "payment" | "subscription" | "setup"
	Status            string                  `json:"status,omitempty"`
	PaymentStatus     string                  `json:"payment_status,omitempty"` // "paid" | "unpaid" | "no_payment_required"
	URL               string                  `json:"url,omitempty"`
	SuccessURL        string                  `json:"success_url,omitempty"`
	CancelURL         string                  `json:"cancel_url,omitempty"`
	ClientReferenceID string                  `json:"client_reference_id,omitempty"`
	Customer          ExpandableID            `json:"customer,omitempty"`
	CustomerEmail     string                  `json:"customer_email,omitempty"`
	CustomerDetails   *CustomerDetails        `json:"customer_details,omitempty"`
	Subscription      ExpandableID            `json:"subscription,omitempty"`
	PaymentIntent     ExpandableID            `json:"payment_intent,omitempty"`
	Invoice           ExpandableID            `json:"invoice,omitempty"`
	AmountSubtotal    *int64                  `json:"amount_subtotal,omitempty"`
	AmountTotal       *int64                  `json:"amount_total,omitempty"`
	Currency          string                  `json:"currency,omitempty"`
	Created           int64                   `json:"created,omitempty"`
	ExpiresAt         int64                   `json:"expires_at,omitempty"`
	Livemode          bool                    `json:"livemode,omitempty"`
	Metadata          Metadata                `json:"metadata,omitempty"`
	LineItems         *ListResponse[LineItem] `json:"line_items,omitempty"`
}

// ResolvedCustomerEmail returns the best available email from CustomerEmail or CustomerDetails.
func (s *CheckoutSession) ResolvedCustomerEmail() string {
	if s == nil {
		return ""
	}
	if email := strings.TrimSpace(s.CustomerEmail); email != "" {
		return email
	}
	if s.CustomerDetails != nil {
		return strings.TrimSpace(s.CustomerDetails.Email)
	}
	return ""
}

// ResolvedCustomerName returns the customer name from CustomerDetails when present.
func (s *CheckoutSession) ResolvedCustomerName() string {
	if s == nil || s.CustomerDetails == nil {
		return ""
	}
	return strings.TrimSpace(s.CustomerDetails.Name)
}

// SubscriptionItem represents a line item attached to a Stripe Subscription.
// On Stripe API 2025-03-31.basil and later, current_period_start and current_period_end
// live on each subscription item rather than the parent subscription.
type SubscriptionItem struct {
	ID                 string   `json:"id"`
	Object             string   `json:"object"`
	Price              *Price   `json:"price,omitempty"`
	Quantity           int64    `json:"quantity,omitempty"`
	CurrentPeriodStart *int64   `json:"current_period_start,omitempty"`
	CurrentPeriodEnd   *int64   `json:"current_period_end,omitempty"`
	Metadata           Metadata `json:"metadata,omitempty"`
}

// BillingPeriod returns the item's billing period start and end timestamps when present.
func (si SubscriptionItem) BillingPeriod() (start, end int64, ok bool) {
	if si.CurrentPeriodStart == nil || si.CurrentPeriodEnd == nil {
		return 0, 0, false
	}
	return *si.CurrentPeriodStart, *si.CurrentPeriodEnd, true
}

// SubscriptionItemPeriod identifies a single subscription item's billing period.
type SubscriptionItemPeriod struct {
	ItemID string
	Start  int64
	End    int64
}

// PauseCollection represents Stripe's subscription pause_collection config.
type PauseCollection struct {
	Behavior  string `json:"behavior,omitempty"`
	ResumesAt *int64 `json:"resumes_at,omitempty"`
}

// Subscription represents a Stripe Subscription resource.
type Subscription struct {
	ID                 string                          `json:"id"`
	Object             string                          `json:"object"`
	Status             string                          `json:"status"` // "incomplete" | "incomplete_expired" | "trialing" | "active" | "past_due" | "canceled" | "unpaid" | "paused"
	Customer           ExpandableID                    `json:"customer"`
	Currency           string                          `json:"currency,omitempty"`
	CancelAtPeriodEnd  bool                            `json:"cancel_at_period_end"`
	CancelAt           *int64                          `json:"cancel_at,omitempty"`
	CanceledAt         *int64                          `json:"canceled_at,omitempty"`
	EndedAt            *int64                          `json:"ended_at,omitempty"`
	CurrentPeriodStart int64                           `json:"current_period_start,omitempty"`
	CurrentPeriodEnd   int64                           `json:"current_period_end,omitempty"`
	TrialStart         *int64                          `json:"trial_start,omitempty"`
	TrialEnd           *int64                          `json:"trial_end,omitempty"`
	LatestInvoice      ExpandableID                    `json:"latest_invoice,omitempty"`
	PauseCollection    *PauseCollection                `json:"pause_collection,omitempty"`
	Items              *ListResponse[SubscriptionItem] `json:"items,omitempty"`
	Created            int64                           `json:"created,omitempty"`
	Livemode           bool                            `json:"livemode,omitempty"`
	Metadata           Metadata                        `json:"metadata,omitempty"`
}

// FirstProductID returns the first item's product ID if available.
func (s *Subscription) FirstProductID() string {
	if s == nil || s.Items == nil || len(s.Items.Data) == 0 {
		return ""
	}
	if p := s.Items.Data[0].Price; p != nil {
		return p.Product.ID
	}
	return ""
}

// ItemBillingPeriods returns all item-level billing periods present on the subscription.
func (s *Subscription) ItemBillingPeriods() []SubscriptionItemPeriod {
	if s == nil || s.Items == nil || len(s.Items.Data) == 0 {
		return nil
	}
	var periods []SubscriptionItemPeriod
	for _, item := range s.Items.Data {
		if start, end, ok := item.BillingPeriod(); ok {
			periods = append(periods, SubscriptionItemPeriod{
				ItemID: item.ID,
				Start:  start,
				End:    end,
			})
		}
	}
	return periods
}

// ResolvedBillingPeriod returns the subscription's billing period.
// It uses the legacy top-level CurrentPeriodStart/CurrentPeriodEnd when set; otherwise
// it inspects item-level periods (Stripe API 2025-03-31.basil+) and succeeds only when
// all items with billing periods share the same period. When items have differing periods,
// ok is false and callers should inspect ItemBillingPeriods().
func (s *Subscription) ResolvedBillingPeriod() (start, end int64, ok bool) {
	if s == nil {
		return 0, 0, false
	}
	if s.CurrentPeriodStart != 0 || s.CurrentPeriodEnd != 0 {
		return s.CurrentPeriodStart, s.CurrentPeriodEnd, true
	}
	periods := s.ItemBillingPeriods()
	if len(periods) == 0 {
		return 0, 0, false
	}
	start, end = periods[0].Start, periods[0].End
	for _, p := range periods[1:] {
		if p.Start != start || p.End != end {
			return 0, 0, false
		}
	}
	return start, end, true
}

// InvoicePeriod represents the service period on an InvoiceLine.
type InvoicePeriod struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}

// InvoiceLine represents a line item on a Stripe Invoice.
type InvoiceLine struct {
	ID           string         `json:"id"`
	Amount       int64          `json:"amount"`
	Currency     string         `json:"currency,omitempty"`
	Description  string         `json:"description,omitempty"`
	Quantity     int64          `json:"quantity,omitempty"`
	Period       *InvoicePeriod `json:"period,omitempty"`
	Price        *Price         `json:"price,omitempty"`
	Subscription ExpandableID   `json:"subscription,omitempty"`
	Metadata     Metadata       `json:"metadata,omitempty"`
}

// InvoiceParent captures Stripe API 2025+ parent.subscription_details nesting.
type InvoiceParent struct {
	Type                string `json:"type,omitempty"`
	SubscriptionDetails *struct {
		Subscription ExpandableID `json:"subscription,omitempty"`
	} `json:"subscription_details,omitempty"`
}

// InvoicePaymentReference identifies the underlying PaymentIntent or Charge on an InvoicePayment.
type InvoicePaymentReference struct {
	Type          string       `json:"type,omitempty"` // "payment_intent" | "charge"
	PaymentIntent ExpandableID `json:"payment_intent,omitempty"`
	Charge        ExpandableID `json:"charge,omitempty"`
}

// InvoicePayment represents a Stripe 2025-03-31.basil+ invoice_payment entry in Invoice.Payments.
type InvoicePayment struct {
	ID              string                   `json:"id"`
	Object          string                   `json:"object,omitempty"`
	AmountPaid      *int64                   `json:"amount_paid,omitempty"`
	AmountRequested int64                    `json:"amount_requested,omitempty"`
	Currency        string                   `json:"currency,omitempty"`
	IsDefault       bool                     `json:"is_default,omitempty"`
	Status          string                   `json:"status,omitempty"` // "open" | "paid" | "canceled"
	Payment         *InvoicePaymentReference `json:"payment,omitempty"`
}

// Invoice represents a Stripe Invoice resource.
type Invoice struct {
	ID               string                        `json:"id"`
	Object           string                        `json:"object"`
	Number           string                        `json:"number,omitempty"`
	Status           string                        `json:"status,omitempty"`
	BillingReason    string                        `json:"billing_reason,omitempty"`
	Customer         ExpandableID                  `json:"customer,omitempty"`
	CustomerEmail    string                        `json:"customer_email,omitempty"`
	CustomerName     string                        `json:"customer_name,omitempty"`
	Subscription     ExpandableID                  `json:"subscription,omitempty"`
	Parent           *InvoiceParent                `json:"parent,omitempty"`
	PaymentIntent    ExpandableID                  `json:"payment_intent,omitempty"`
	Charge           ExpandableID                  `json:"charge,omitempty"`
	Payments         *ListResponse[InvoicePayment] `json:"payments,omitempty"`
	AmountDue        int64                         `json:"amount_due,omitempty"`
	AmountPaid       int64                         `json:"amount_paid,omitempty"`
	AmountRemaining  int64                         `json:"amount_remaining,omitempty"`
	Total            int64                         `json:"total,omitempty"`
	Currency         string                        `json:"currency,omitempty"`
	Paid             bool                          `json:"paid,omitempty"`
	HostedInvoiceURL string                        `json:"hosted_invoice_url,omitempty"`
	InvoicePDF       string                        `json:"invoice_pdf,omitempty"`
	Created          int64                         `json:"created,omitempty"`
	Livemode         bool                          `json:"livemode,omitempty"`
	Metadata         Metadata                      `json:"metadata,omitempty"`
	Lines            *ListResponse[InvoiceLine]    `json:"lines,omitempty"`
}

// IsPaid reports whether the invoice is paid, supporting both modern Stripe API versions
// (where Status == "paid" and the legacy paid field is removed) and legacy responses.
func (inv *Invoice) IsPaid() bool {
	if inv == nil {
		return false
	}
	if st := strings.TrimSpace(inv.Status); st != "" {
		return strings.EqualFold(st, "paid")
	}
	return inv.Paid
}

// PaymentIntentIDs returns all unique PaymentIntent IDs associated with the invoice,
// checking both the legacy payment_intent field and the modern payments collection.
func (inv *Invoice) PaymentIntentIDs() []string {
	if inv == nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	add(inv.PaymentIntent.ID)
	if inv.Payments != nil {
		for _, p := range inv.Payments.Data {
			if p.Payment != nil {
				add(p.Payment.PaymentIntent.ID)
			}
		}
	}
	return out
}

// ChargeIDs returns all unique Charge IDs associated with the invoice,
// checking both the legacy charge field and the modern payments collection.
func (inv *Invoice) ChargeIDs() []string {
	if inv == nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	add(inv.Charge.ID)
	if inv.Payments != nil {
		for _, p := range inv.Payments.Data {
			if p.Payment != nil {
				add(p.Payment.Charge.ID)
			}
		}
	}
	return out
}

// ResolvedSubscriptionID returns the subscription ID from either top-level
// subscription or Stripe 2025+ parent.subscription_details.subscription.
func (inv *Invoice) ResolvedSubscriptionID() string {
	if inv == nil {
		return ""
	}
	if inv.Subscription.ID != "" {
		return inv.Subscription.ID
	}
	if inv.Parent != nil && inv.Parent.SubscriptionDetails != nil {
		return inv.Parent.SubscriptionDetails.Subscription.ID
	}
	if inv.Lines != nil {
		for _, line := range inv.Lines.Data {
			if line.Subscription.ID != "" {
				return line.Subscription.ID
			}
		}
	}
	return ""
}

// Refund represents a Stripe Refund resource.
type Refund struct {
	ID            string       `json:"id"`
	Object        string       `json:"object"`
	Amount        int64        `json:"amount"`
	Currency      string       `json:"currency,omitempty"`
	Charge        ExpandableID `json:"charge,omitempty"`
	PaymentIntent ExpandableID `json:"payment_intent,omitempty"`
	Status        string       `json:"status,omitempty"`
	Reason        string       `json:"reason,omitempty"`
	Created       int64        `json:"created,omitempty"`
	Metadata      Metadata     `json:"metadata,omitempty"`
}

// Charge represents a Stripe Charge resource.
type Charge struct {
	ID             string                `json:"id"`
	Object         string                `json:"object"`
	Amount         int64                 `json:"amount"`
	AmountCaptured int64                 `json:"amount_captured,omitempty"`
	AmountRefunded int64                 `json:"amount_refunded,omitempty"`
	Currency       string                `json:"currency,omitempty"`
	Status         string                `json:"status,omitempty"`
	Paid           bool                  `json:"paid,omitempty"`
	Refunded       bool                  `json:"refunded,omitempty"`
	Disputed       bool                  `json:"disputed,omitempty"`
	Description    string                `json:"description,omitempty"`
	ReceiptEmail   string                `json:"receipt_email,omitempty"`
	ReceiptURL     string                `json:"receipt_url,omitempty"`
	Customer       ExpandableID          `json:"customer,omitempty"`
	PaymentIntent  ExpandableID          `json:"payment_intent,omitempty"`
	Invoice        ExpandableID          `json:"invoice,omitempty"`
	BillingDetails *BillingDetails       `json:"billing_details,omitempty"`
	Refunds        *ListResponse[Refund] `json:"refunds,omitempty"`
	Created        int64                 `json:"created,omitempty"`
	Livemode       bool                  `json:"livemode,omitempty"`
	Metadata       Metadata              `json:"metadata,omitempty"`
}

// Dispute represents a Stripe Dispute (chargeback) resource.
type Dispute struct {
	ID            string       `json:"id"`
	Object        string       `json:"object"`
	Amount        int64        `json:"amount"`
	Currency      string       `json:"currency,omitempty"`
	Charge        ExpandableID `json:"charge,omitempty"`
	PaymentIntent ExpandableID `json:"payment_intent,omitempty"`
	Reason        string       `json:"reason,omitempty"`
	Status        string       `json:"status,omitempty"`
	Created       int64        `json:"created,omitempty"`
	Livemode      bool         `json:"livemode,omitempty"`
	Metadata      Metadata     `json:"metadata,omitempty"`
}

// PaymentIntent represents a Stripe PaymentIntent resource.
type PaymentIntent struct {
	ID             string       `json:"id"`
	Object         string       `json:"object"`
	Amount         int64        `json:"amount"`
	AmountReceived int64        `json:"amount_received,omitempty"`
	Currency       string       `json:"currency,omitempty"`
	Status         string       `json:"status,omitempty"`
	ClientSecret   string       `json:"client_secret,omitempty"`
	Customer       ExpandableID `json:"customer,omitempty"`
	Invoice        ExpandableID `json:"invoice,omitempty"`
	LatestCharge   ExpandableID `json:"latest_charge,omitempty"`
	ReceiptEmail   string       `json:"receipt_email,omitempty"`
	Description    string       `json:"description,omitempty"`
	Created        int64        `json:"created,omitempty"`
	Livemode       bool         `json:"livemode,omitempty"`
	Metadata       Metadata     `json:"metadata,omitempty"`
}

// CustomerPortalSession represents a Stripe Billing Portal Session resource.
type CustomerPortalSession struct {
	ID            string `json:"id"`
	Object        string `json:"object"`
	Customer      string `json:"customer"`
	URL           string `json:"url"`
	ReturnURL     string `json:"return_url,omitempty"`
	Configuration string `json:"configuration,omitempty"`
	Created       int64  `json:"created,omitempty"`
	Livemode      bool   `json:"livemode,omitempty"`
}
