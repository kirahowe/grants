package main

import (
	"bufio"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kirahowe/grants/daemon/internal/issuer"
)

// issuerInfo is the daemon's answer to the issuer operation.
type issuerInfo struct {
	Issuer string     `json:"issuer"`
	Kid    string     `json:"kid"`
	JWK    issuer.JWK `json:"jwk"`
}

const noIssuerYet = `This machine's issuer has no address yet. grants init asks for one the
first time a project needs it. To give it one now:

  grants issuer --url https://id.example.com/laptop

The address can't be changed later, because every provider's rule is
written against it.
`

// issuerCommand is grants issuer. With no flags it shows this machine's
// issuer and checks what is published at its address. --url gives the
// issuer its address, once. --write makes the two public files that a
// provider fetches from there.
func issuerCommand(args []string) error {
	flags := flag.NewFlagSet("grants issuer", flag.ContinueOnError)
	url := flags.String("url", "", "give this machine's issuer its address. It can't be changed later")
	write := flags.String("write", "", "write the issuer's two public files into this directory, which is the one served at its address")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return exitStatus(2)
	}
	conn, err := connect()
	if err != nil {
		return err
	}
	defer conn.Close()

	// Asking the daemon what the issuer is called gives it a made-up name
	// if it has none, so look first.
	var st status
	if err := conn.call(5*time.Second, &st, "status"); err != nil {
		return err
	}
	if st.Issuer == "" && *url == "" {
		fmt.Print(noIssuerYet)
		if *write != "" {
			return exitStatus(1)
		}
		return nil
	}
	var iss issuerInfo
	fields := []any{}
	if *url != "" {
		fields = append(fields, "url", *url)
	}
	if err := conn.call(5*time.Second, &iss, "issuer", fields...); err != nil {
		return err
	}
	if *write != "" {
		return writeIssuerFiles(os.Stdout, *write, iss)
	}
	return reportIssuer(os.Stdout, iss, fetcher())
}

// reportIssuer prints what a provider is told about this machine, and for
// an address a provider could fetch, what it would find there.
func reportIssuer(out io.Writer, iss issuerInfo, client *http.Client) error {
	keys, err := json.Marshal(issuer.KeySet{Keys: []issuer.JWK{iss.JWK}})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "issuer  %s\nkey     %s\n\nFor a provider that is given the key:\n  %s\n\n", iss.Issuer, iss.Kid, keys)

	if !issuer.Fetchable(iss.Issuer) {
		fmt.Fprint(out, "Nothing can fetch this name, so a provider that fetches the key from the\nissuer's address can't trust this machine. The name can't be changed.\n")
		return nil
	}
	fmt.Fprintln(out, "For a provider that fetches the key:")
	failed := false
	for _, f := range checkPublished(client, iss) {
		if f.Problem == "" {
			fmt.Fprintf(out, "  ok    %s\n", f.URL)
		} else {
			failed = true
			fmt.Fprintf(out, "  FAIL  %s\n        %s\n", f.URL, f.Problem)
		}
		for _, note := range f.Notes {
			fmt.Fprintf(out, "        %s\n", note)
		}
	}
	if failed {
		fmt.Fprint(out, "\nTo publish: grants issuer --write <directory>, then serve that directory at\nthe issuer's address.\n")
		return exitStatus(1)
	}
	return nil
}

// writeIssuerFiles writes the discovery document and the key set under dir,
// replacing the ones there. Both are public.
func writeIssuerFiles(out io.Writer, dir string, iss issuerInfo) error {
	if !issuer.Fetchable(iss.Issuer) {
		return fmt.Errorf("this machine's issuer is %s, a name nothing can fetch, so there is nowhere to publish its key. Give a provider the key itself: grants issuer", iss.Issuer)
	}
	files := []struct {
		path string
		doc  any
	}{
		{issuer.DiscoveryPath, issuer.NewDiscovery(iss.Issuer)},
		{issuer.KeySetPath, issuer.KeySet{Keys: []issuer.JWK{iss.JWK}}},
	}
	fmt.Fprintln(out, "Wrote")
	for _, f := range files {
		raw, err := json.Marshal(f.doc, jsontext.WithIndent("  "))
		if err != nil {
			return err
		}
		path := filepath.Join(dir, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "  %s\n", path)
	}
	fmt.Fprintf(out, `
Serve %s at
  %s
so that the first file answers at
  %s
as application/json. Both files hold public keys and nothing secret.

Whoever can change what that address serves can sign as this machine, so
publish from somewhere only you can write to. Then check: grants issuer
`, dir, iss.Issuer, iss.Issuer+issuer.DiscoveryPath)
	return nil
}

// fetcher is the HTTP client the check uses. It doesn't follow a redirect,
// because a provider may not, and the check should see what one would.
func fetcher() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// finding is what the check found at one of the issuer's two addresses.
type finding struct {
	URL     string
	Problem string   // empty when a provider would find what it needs
	Notes   []string // things worth knowing that aren't failures
}

// checkPublished fetches the issuer's discovery document and then the key
// set the document names, the way a provider does, and says whether this
// machine's key is there.
func checkPublished(client *http.Client, iss issuerInfo) []finding {
	doc := finding{URL: iss.Issuer + issuer.DiscoveryPath}
	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	contentType, problem := fetchJSON(client, doc.URL, &discovery)
	switch {
	case problem != "":
		doc.Problem = problem
	case discovery.Issuer != iss.Issuer:
		doc.Problem = fmt.Sprintf("It says its issuer is %q. A provider compares that with %s exactly", discovery.Issuer, iss.Issuer)
	case !strings.HasPrefix(discovery.JWKSURI, "https://"):
		doc.Problem = fmt.Sprintf("Its jwks_uri is %q, and a provider needs an https address there", discovery.JWKSURI)
	}
	if doc.Problem != "" {
		return []finding{doc}
	}
	if media, _, _ := mime.ParseMediaType(contentType); media != "application/json" {
		doc.Notes = append(doc.Notes, fmt.Sprintf("It is served as %q. OpenID Connect Discovery says application/json, and a provider may insist on it", contentType))
	}

	keys := finding{URL: discovery.JWKSURI}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if _, problem := fetchJSON(client, keys.URL, &set); problem != "" {
		keys.Problem = problem
		return []finding{doc, keys}
	}
	found := false
	for _, k := range set.Keys {
		if k.Kid == iss.Kid && k.Kty == iss.JWK.Kty && k.Crv == iss.JWK.Crv && k.X == iss.JWK.X && k.Y == iss.JWK.Y {
			found = true
		}
	}
	switch others := len(set.Keys) - 1; {
	case !found:
		keys.Problem = fmt.Sprintf("This machine's key, %s, isn't in it", iss.Kid)
	case others == 1:
		keys.Notes = append(keys.Notes, "It holds one other key, which can sign as this issuer too")
	case others > 1:
		keys.Notes = append(keys.Notes, fmt.Sprintf("It holds %d other keys, and each can sign as this issuer too", others))
	}
	return []finding{doc, keys}
}

// fetchJSON gets a URL and reads its body into v. It returns the response's
// Content-Type, or what went wrong in words for the owner.
func fetchJSON(client *http.Client, url string, v any) (contentType, problem string) {
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Sprintf("It couldn't be fetched: %v", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return "", fmt.Sprintf("It answers %d, a redirect to %q, and a provider may not follow one", resp.StatusCode, resp.Header.Get("Location"))
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Sprintf("It answers %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Sprintf("It couldn't be read: %v", err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return "", "What it serves isn't the JSON document a provider expects"
	}
	return resp.Header.Get("Content-Type"), ""
}

// askIssuerURL asks the owner for this machine's issuer address, the one
// time it is chosen. An empty answer means the daemon makes up a name that
// nothing can fetch.
func askIssuerURL(in *bufio.Reader, out io.Writer) (string, error) {
	fmt.Fprint(out, `
This machine's issuer needs an address: the name providers will know this
machine by. It can't be changed later, because every provider's rule is
written against it.

Some providers are given this machine's public key, and any name does for
them. Others fetch the key from the issuer's address, so for those it has
to be an https address you control, serving two small public files that
grants issuer --write makes. Whoever can change what that address serves
can sign as this machine.

Give each machine its own, such as https://id.example.com/laptop. Leave it
empty for a made-up name, which only the first kind of provider can use.

`)
	for {
		fmt.Fprint(out, "Issuer address: ")
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("the input ended")
		}
		answer := strings.TrimSpace(line)
		if answer == "" {
			return "", nil
		}
		if err := issuer.CheckIssuerURL(answer); err != nil {
			fmt.Fprintf(out, "  %v.\n", err)
			continue
		}
		if !issuer.Fetchable(answer) {
			fmt.Fprintf(out, "  Nothing can fetch %s. Give an address you control, or leave it empty.\n", answer)
			continue
		}
		return answer, nil
	}
}
