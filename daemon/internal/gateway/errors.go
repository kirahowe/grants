package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"log/slog"
)

// The gateway's own codes, from doc/protocol.md section 3.9. The codes a
// Source reports are in source.go.
const (
	codeBadRequestTarget    = "bad_request_target"
	codeBadHeader           = "bad_header"
	codeTaskTokenInvalid    = "task_token_invalid"
	codeGrantNotInTask      = "grant_not_in_task"
	codeOperationNotAllowed = "operation_not_allowed"
	codeBadHost             = "bad_host"
	codeBrowserRequest      = "browser_request"
	codeMethodNotSupported  = "method_not_supported"
	codeBodyTooLarge        = "body_too_large"
	codeUpstreamTLS         = "upstream_tls"
	codeUpstreamUnreachable = "upstream_unreachable"
	codeUpstreamTimeout     = "upstream_timeout"
	codeInternal            = "internal"
)

// codes holds every code the gateway answers with: its status, and whether
// an SDK may retry. internal isn't in section 3.9. It answers a Source
// that reports a code the table doesn't know, which is a bug.
var codes = map[string]struct {
	status int
	retry  bool
}{
	codeBadRequestTarget:    {400, false},
	codeBadHeader:           {400, false},
	codeTaskTokenInvalid:    {401, false},
	codeGrantNotInTask:      {403, false},
	codeOperationNotAllowed: {403, false},
	codeBadHost:             {403, false},
	codeBrowserRequest:      {403, false},
	"egress_not_allowed":    {403, false},
	codeMethodNotSupported:  {405, false},
	NotSealed:               {409, false},
	BindingMismatch:         {409, false},
	NotRegistered:           {409, false},
	Unsupported:             {409, false},
	codeBodyTooLarge:        {413, false},
	ExchangeRefused:         {502, false},
	codeUpstreamTLS:         {502, false},
	codeUpstreamUnreachable: {502, true},
	CredentialUnavailable:   {503, true},
	codeUpstreamTimeout:     {504, true},
	codeInternal:            {500, false},
}

type errorBody struct {
	Type  string      `json:"type"`
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Task    string `json:"task,omitempty"`
	Grant   string `json:"grant,omitempty"`
}

// refuse answers with one of the gateway's own errors and logs it.
func (c *call) refuse(code, message string) {
	e, ok := codes[code]
	if !ok {
		panic("gateway: no entry in the code table for " + code)
	}
	d := errorDetail{Type: "grants_gateway", Code: code, Message: message}
	if c.task != nil {
		d.Task = c.task.Name
	}
	if c.grant != nil {
		d.Grant = c.grant.Name
	}
	// A Source's message could hold invalid UTF-8. It becomes U+FFFD
	// rather than failing the answer.
	body, err := json.Marshal(errorBody{Type: "error", Error: d}, jsontext.AllowInvalidUTF8(true))
	if err != nil {
		panic(err) // every field is a string
	}
	h := c.w.Header()
	h.Set("Grants-Error", code)
	h.Set("Content-Type", "application/json")
	if !e.retry {
		h.Set("X-Should-Retry", "false")
	}
	c.w.WriteHeader(e.status)
	c.w.Write(body)
	c.log.LogAttrs(context.Background(), slog.LevelInfo, "refused", append(c.attrs(),
		slog.Int("status", e.status), slog.String("code", code))...)
}

// refuseProblem answers with a Source's problem. A code the table doesn't
// know is the Source's bug, and the client gets internal.
func (c *call) refuseProblem(p *Problem) {
	if _, ok := codes[p.Code]; !ok {
		c.refuse(codeInternal, "grants gateway: the issuer reported an unknown problem "+p.Code+": "+p.Message)
		return
	}
	c.refuse(p.Code, "grants gateway: "+p.Message)
}

// isTLSError reports whether err is a certificate that didn't verify.
func isTLSError(err error) bool {
	var verify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &verify) || errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &invalid)
}
