// Package anthropic holds what the daemon knows about Anthropic's API: where
// it is, which operations a federated credential might cover, and how a
// signed identity is exchanged for one.
package anthropic

import "github.com/kirahowe/grants/daemon/internal/policy"

// Host is where a grant with :provider :anthropic sends its requests.
const Host = "api.anthropic.com"

// Audience is the aud claim of an identity token meant for Anthropic.
const Audience = "https://api.anthropic.com"

// PlaceholderHeader is the header a client is told to send. Anthropic's SDKs
// insist on a key, so the library gives them this one, and the gateway
// removes it and attaches the real credential.
const PlaceholderHeader = "x-api-key"

// KeyVariable is the environment variable Anthropic's SDKs read a key
// from. A launcher sets it to a placeholder, which wins over every other
// place an SDK would look for a key.
const KeyVariable = "ANTHROPIC_API_KEY"

// Allow is the built-in list from doc/protocol.md section 3.5. It is as wide
// as the provider's own scope might be, and the provider refuses what its
// scope doesn't cover. A grant's own :allow narrows it further.
var Allow = []policy.Rule{
	policy.MustRule("POST", "/v1/messages"),
	policy.MustRule("POST", "/v1/messages/count_tokens"),
	policy.MustRule("GET", "/v1/models"),
	policy.MustRule("GET", "/v1/models/*"),
	policy.MustRule("POST", "/v1/messages/batches"),
	policy.MustRule("GET", "/v1/messages/batches/*"),
	policy.MustRule("POST", "/v1/messages/batches/*/cancel"),
	policy.MustRule("GET", "/v1/messages/batches/*/results"),
}
