package anthropic

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// TokenURL is where a signed identity is exchanged for a credential.
const TokenURL = "https://" + Host + "/v1/oauth/token"

// IDs are what setup at Anthropic produces for one application's grant. All
// four go in every exchange. None of them is secret.
type IDs struct {
	Rule           string `json:"federation_rule_id"`
	Organization   string `json:"organization_id"`
	ServiceAccount string `json:"service_account_id"`
	Workspace      string `json:"workspace_id"`
}

// Complete reports whether all four ids are present.
func (ids IDs) Complete() bool {
	return ids.Rule != "" && ids.Organization != "" && ids.ServiceAccount != "" && ids.Workspace != ""
}

// Token is a credential from an exchange.
type Token struct {
	Value    string
	Lifetime time.Duration
}

// Refused is the error for an exchange the provider answered and turned
// down. Setup is wrong, and trying again won't help. Anthropic gives the
// same 401 for every reason and records the reason only in the Console's
// history, so the status is all there is to report.
type Refused struct{ Status int }

func (r *Refused) Error() string {
	return fmt.Sprintf("the provider refused the exchange with status %d", r.Status)
}

// Exchange trades a signed identity for a credential, as doc/protocol.md
// section 4.2 describes. An error that isn't a *Refused is one that may
// pass: the provider couldn't be reached, or it answered with a 5xx.
//
// It calls the transport directly, so a redirect is never followed.
func Exchange(ctx context.Context, transport http.RoundTripper, url, assertion string, ids IDs) (Token, error) {
	body, err := json.Marshal(struct {
		GrantType string `json:"grant_type"`
		Assertion string `json:"assertion"`
		IDs
	}{"urn:ietf:params:oauth:grant-type:jwt-bearer", assertion, ids})
	if err != nil {
		return Token{}, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return Token{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return Token{}, err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 500, resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusRequestTimeout:
		return Token{}, fmt.Errorf("the provider answered the exchange with status %d", resp.StatusCode)
	default:
		return Token{}, &Refused{resp.StatusCode}
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Token{}, err
	}
	var reply struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return Token{}, errors.New("the provider's answer to the exchange isn't the JSON it documents")
	}
	if !headerSafe(reply.AccessToken) || reply.ExpiresIn <= 0 {
		return Token{}, errors.New("the provider's answer to the exchange has no usable token or lifetime")
	}
	return Token{reply.AccessToken, time.Duration(reply.ExpiresIn) * time.Second}, nil
}

// headerSafe reports whether a token can go in a header as it is: not
// empty, and visible ASCII with no spaces. The token is attached to
// requests, so one with a line break in it would add a header of the
// provider's choosing.
func headerSafe(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}
