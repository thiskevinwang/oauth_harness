package oauth

import (
	"net/url"
	"slices"
	"time"
)

// Exchange records one HTTP round trip for display.
type Exchange struct {
	Method string
	URL    string
	// Form is the request body sent, with client_secret redacted.
	Form url.Values
	// AuthScheme is the Authorization header's scheme, such as "Basic" or
	// "Bearer", or "" when the header was not sent.
	AuthScheme string
	Status     int
	Duration   time.Duration
	Err        error
}

// Redacted replaces secret values in display output.
const Redacted = "[redacted]"

func redactForm(form url.Values) url.Values {
	if form == nil {
		return nil
	}
	out := make(url.Values, len(form))
	for k, vs := range form {
		out[k] = slices.Clone(vs)
		if k == "client_secret" {
			for i := range out[k] {
				out[k][i] = Redacted
			}
		}
	}
	return out
}
