package gateway

import (
	"net/http"
	"slices"
	"strings"

	"github.com/kirahowe/grants/daemon/internal/policy"
	"github.com/kirahowe/grants/daemon/internal/providers/anthropic"
)

// Request headers that are never forwarded, in lower case, from
// doc/protocol.md section 3.6. Upgrade and Trailer refuse a request before
// this runs, and are here so the function stands on its own.
var droppedRequest = []string{
	// Hop by hop. HTTP2-Settings travels with an offer of cleartext HTTP/2,
	// which the gateway doesn't pass on.
	"connection", "keep-alive", "proxy-connection", "te", "transfer-encoding", "expect", "upgrade", "trailer", "http2-settings",
	// Credentials, whatever the grant attaches.
	"authorization", "proxy-authorization", "cookie", "x-api-key", "api-key",
	// What a proxy says about the client.
	"forwarded", "via", "x-real-ip",
	// The transport writes these from the request itself.
	"host", "content-length",
}

// requestHeader builds the header for the provider from the client's. It
// removes what section 3.6 lists, then adds the credential. Every
// comparison ignores case and reads an underscore as a hyphen, and a name
// the client sent twice or in two forms is removed in every form.
//
// The removals are a set, so their order doesn't matter. What matters is
// that they all apply to the client's headers only: a Connection header
// that names Authorization can't remove the credential, which is added
// afterwards.
func requestHeader(in http.Header, file *policy.File, credential http.Header) http.Header {
	drop := dropSet(in, droppedRequest)
	drop[anthropic.PlaceholderHeader] = true
	for _, g := range file.Grants {
		for _, h := range g.Attach {
			drop[plainName(h.Name)] = true
		}
	}
	for k := range credential {
		drop[plainName(k)] = true
	}

	out := http.Header{}
	for k, vs := range in {
		name := plainName(k)
		if drop[name] || strings.HasPrefix(name, "x-forwarded-") || strings.HasPrefix(name, "grants-") {
			continue
		}
		out[k] = slices.Clone(vs)
	}
	for k, vs := range credential {
		key := http.CanonicalHeaderKey(k)
		out[key] = append(out[key], vs...)
	}
	if !hasHeader(out, "User-Agent") {
		// A present key with no value stops Go's transport from adding
		// its own User-Agent.
		out["User-Agent"] = nil
	}
	return out
}

// Response headers that are never passed back, in lower case, from
// doc/protocol.md section 3.8.
var droppedResponse = []string{
	"connection", "keep-alive", "proxy-connection", "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade",
	"set-cookie", "alt-svc", "strict-transport-security",
}

// responseHeader is the provider's header without what section 3.8
// removes. Removing every Grants- header means a provider can't forge one
// of the gateway's own errors.
func responseHeader(in http.Header) http.Header {
	drop := dropSet(in, droppedResponse)
	out := http.Header{}
	for k, vs := range in {
		name := plainName(k)
		if drop[name] || strings.HasPrefix(name, "access-control-") || strings.HasPrefix(name, "grants-") {
			continue
		}
		out[k] = slices.Clone(vs)
	}
	return out
}

// plainName is a header name as the filters compare it: in lower case, with
// an underscore read as a hyphen. Some servers and frameworks read
// X_Api_Key as X-Api-Key, so a name that differs from a removed one only by
// that is removed too. Otherwise the gateway and the provider could
// disagree about which credential a request carries.
func plainName(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// dropSet holds the names to drop, as plainName writes them, plus every
// name the header's own Connection lists.
func dropSet(h http.Header, names []string) map[string]bool {
	drop := map[string]bool{}
	for _, name := range names {
		drop[name] = true
	}
	for k, vs := range h {
		if !strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vs {
			for _, name := range strings.Split(v, ",") {
				drop[plainName(strings.TrimSpace(name))] = true
			}
		}
	}
	return drop
}

func hasHeader(h http.Header, name string) bool {
	for k := range h {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}
