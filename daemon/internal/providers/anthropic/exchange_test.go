package anthropic

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var ids = IDs{Rule: "fdrl_1", Organization: "org-1", ServiceAccount: "svac_1", Workspace: "wrkspc_1"}

func serve(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestExchange(t *testing.T) {
	var got map[string]string
	var contentType string
	url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		contentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Error(err)
		}
		w.Write([]byte(`{"access_token":"sk-ant-oat01-abc","token_type":"Bearer","expires_in":600,"scope":"workspace:inference"}`))
	})
	token, err := Exchange(context.Background(), http.DefaultTransport, url, "the.signed.identity", ids)
	if err != nil {
		t.Fatal(err)
	}
	if token.Value != "sk-ant-oat01-abc" || token.Lifetime != 10*time.Minute {
		t.Errorf("token %+v", token)
	}
	want := map[string]string{
		"grant_type":         "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":          "the.signed.identity",
		"federation_rule_id": "fdrl_1",
		"organization_id":    "org-1",
		"service_account_id": "svac_1",
		"workspace_id":       "wrkspc_1",
	}
	if len(got) != len(want) {
		t.Errorf("request body %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("request %s = %q, want %q", k, got[k], v)
		}
	}
	if contentType != "application/json" {
		t.Errorf("content type %q", contentType)
	}
}

func TestExchangeFailures(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		refused bool
	}{
		{"401, which is every refusal Anthropic gives", 401, `{"error":"invalid_grant"}`, true},
		{"400", 400, `{}`, true},
		{"403", 403, `{}`, true},
		{"404", 404, `{}`, true},
		{"500", 500, `{}`, false},
		{"503", 503, `{}`, false},
		{"429", 429, `{}`, false},
		{"a redirect, which is never followed", 302, ``, true},
		{"200 with no token", 200, `{"expires_in":600}`, false},
		{"200 with no lifetime", 200, `{"access_token":"x"}`, false},
		{"200 with a line break in the token", 200, `{"access_token":"x\r\nx-evil: 1","expires_in":600}`, false},
		{"200 with a space in the token", 200, `{"access_token":"a b","expires_in":600}`, false},
		{"200 with a body that isn't JSON", 200, `<html>`, false},
		{"200 with a key twice", 200, `{"access_token":"a","access_token":"b","expires_in":600}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			url := serve(t, func(w http.ResponseWriter, r *http.Request) {
				if c.status == 302 {
					w.Header().Set("Location", "https://elsewhere.example/")
				}
				w.WriteHeader(c.status)
				w.Write([]byte(c.body))
			})
			_, err := Exchange(context.Background(), http.DefaultTransport, url, "x", ids)
			if err == nil {
				t.Fatal("no error")
			}
			var refused *Refused
			if got := errors.As(err, &refused); got != c.refused {
				t.Errorf("refused=%v, want %v (%v)", got, c.refused, err)
			}
			if c.refused && refused.Status != c.status {
				t.Errorf("status %d, want %d", refused.Status, c.status)
			}
		})
	}
}

func TestExchangeUnreachable(t *testing.T) {
	url := serve(t, func(http.ResponseWriter, *http.Request) {})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Exchange(ctx, http.DefaultTransport, url, "x", ids)
	var refused *Refused
	if err == nil || errors.As(err, &refused) {
		t.Errorf("a request that never left is %v, want an error that isn't a refusal", err)
	}
}

func TestIDsComplete(t *testing.T) {
	if !ids.Complete() {
		t.Error("four ids aren't complete")
	}
	partial := ids
	partial.Workspace = ""
	if partial.Complete() {
		t.Error("three ids are complete")
	}
}
