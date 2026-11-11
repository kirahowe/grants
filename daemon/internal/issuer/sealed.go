package issuer

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/kirahowe/grants/daemon/internal/gateway"
	"github.com/kirahowe/grants/daemon/internal/policy"
	"github.com/kirahowe/grants/daemon/internal/seal"
)

const (
	// maxSealedValue is the longest value a slot of an :http grant can
	// hold, in bytes. It goes in a request header.
	maxSealedValue = 8 << 10

	// maxSealedSecret is the longest value a :value grant can hold. It has
	// room for a private key or a service account's file.
	maxSealedSecret = 64 << 10
)

// opened is what the issuer holds in memory for one sealed grant of one
// task: the values, the header an :http grant attaches, and the
// ciphertexts they came from, so a value that is sealed again is noticed.
// It goes when the task ends.
type opened struct {
	sealed []string
	values map[string]string
	header http.Header
}

// sealable reports whether a grant is served from sealed values.
func sealable(g *policy.Grant) bool {
	return g.Provider == policy.HTTP || g.Provider == policy.Value
}

// sealedRecords reads the record for each of a grant's slots and checks it
// against the file. It opens nothing, so it's cheap enough to run for every
// request.
func (i *Issuer) sealedRecords(app string, g *policy.Grant) ([]*seal.Record, *gateway.Problem) {
	fix := "Run: grants seal :" + g.Name
	notSealed := func(format string, args ...any) *gateway.Problem {
		return &gateway.Problem{Code: gateway.NotSealed, Message: fmt.Sprintf(format, args...) + ". " + fix}
	}
	if i.cfg.Sealing == nil {
		return nil, &gateway.Problem{Code: gateway.Unsupported, Message: fmt.Sprintf(":%s needs a sealed key, and this issuer has no sealing key", g.Name)}
	}
	keyID := seal.KeyID(i.cfg.Sealing.PublicKey())
	var records []*seal.Record
	for _, slot := range g.Slots() {
		raw, err := i.cfg.Store.Sealed(app, g.Segment(), slot)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notSealed("no value sealed for :%s on this machine", g.Name)
		}
		var r *seal.Record
		if err == nil {
			r, err = seal.Parse(raw)
		}
		switch {
		case err != nil:
			return nil, notSealed("the value sealed for :%s can't be read", g.Name)
		case r.Key != keyID:
			return nil, notSealed("the value for :%s was sealed to a key this machine doesn't have", g.Name)
		}
		if changed := r.Binding().Differences(seal.BindingOf(app, g, slot)); len(changed) > 0 {
			return nil, &gateway.Problem{Code: gateway.BindingMismatch, Message: fmt.Sprintf(
				":%s has changed since its value was sealed: %s. If the change is meant, seal the value again: grants seal :%s",
				g.Name, strings.Join(changed, ", "), g.Name)}
		}
		records = append(records, r)
	}
	return records, nil
}

// opened returns a task's sealed grant with its values open. The values
// are opened once for a task and kept until the task ends or a value is
// sealed again. For an :http grant it also builds the headers: each
// template of :attach, with the values in place of the slots.
func (i *Issuer) opened(gt *gateway.Task, g *policy.Grant) (*opened, *gateway.Problem) {
	if g.Bound == policy.Live {
		return nil, i.problem(gt.App, g)
	}
	records, p := i.sealedRecords(gt.App, g)
	if p != nil {
		return nil, p
	}
	i.mu.Lock()
	t := i.byTask[gt]
	i.mu.Unlock()
	if t == nil {
		return nil, &gateway.Problem{Code: gateway.CredentialUnavailable, Message: "the task ended"}
	}
	current := make([]string, len(records))
	for n, r := range records {
		current[n] = r.Sealed
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if o := t.opened[g.Name]; o != nil && slices.Equal(o.sealed, current) {
		return o, nil
	}
	values, p := i.open(g, records)
	if p != nil {
		return nil, p
	}
	o := &opened{sealed: current, values: values, header: http.Header{}}
	for _, h := range g.Attach {
		var value strings.Builder
		for _, part := range h.Template {
			if part.IsSlot() {
				value.WriteString(values[part.Slot])
			} else {
				value.WriteString(part.Text)
			}
		}
		o.header[h.Name] = []string{value.String()}
	}
	t.opened[g.Name] = o
	return o, nil
}

// Value returns the secret a :value grant hands to its task.
func (i *Issuer) Value(gt *gateway.Task, g *policy.Grant) (string, *gateway.Problem) {
	if g.Provider != policy.Value {
		return "", &gateway.Problem{Code: gateway.Unsupported, Message: fmt.Sprintf(":%s isn't a :value grant, so it has no value a task can read", g.Name)}
	}
	o, p := i.opened(gt, g)
	if p != nil {
		return "", p
	}
	i.cfg.Log.Info("value read", "app", gt.App, "task", gt.Name, "grant", g.Name)
	return o.values[policy.ValueSlot], nil
}

// open decrypts each record and returns the values by slot.
func (i *Issuer) open(g *policy.Grant, records []*seal.Record) (map[string]string, *gateway.Problem) {
	values := map[string]string{}
	for _, r := range records {
		value, err := r.Open(i.cfg.Sealing)
		if err != nil {
			i.cfg.Log.Warn("unseal failed", "app", r.App, "grant", g.Name, "slot", r.Slot, "error", err.Error())
			return nil, &gateway.Problem{Code: gateway.NotSealed, Message: fmt.Sprintf(
				"the value sealed for :%s doesn't open: %v. Run: grants seal :%s", g.Name, err, g.Name)}
		}
		values[r.Slot] = string(value)
	}
	return values, nil
}

// Seal stores a value for each slot of a grant, bound to what the file says
// the grant is for. values has exactly the grant's slots. Nothing is stored
// unless every value is accepted.
func (i *Issuer) Seal(dir, grant string, values map[string]string) *Error {
	file, ferr := ReadFile(dir)
	if ferr != nil {
		return ferr
	}
	g := file.Grant(grant)
	switch {
	case g == nil:
		return refuse(BadRequest, "%s has no grant :%s", dir, grant)
	case !sealable(g):
		return refuse(BadRequest, ":%s is an :%s grant, which has no key to seal", grant, g.Provider)
	case g.Bound == policy.Live:
		return refuse(Unsupported, ":%s is a live grant, and this is the %s build. Live keys need the signed build", grant, i.cfg.Build)
	case i.cfg.Sealing == nil:
		return refuse(Unsupported, "this issuer has no sealing key")
	}
	slots := g.Slots()
	for name := range values {
		if !slices.Contains(slots, name) {
			return refuse(BadRequest, ":%s has no slot :%s. Its slots are %s", grant, name, slotList(slots))
		}
	}
	records := make([]*seal.Record, len(slots))
	for n, slot := range slots {
		value, ok := values[slot]
		if !ok {
			return refuse(BadRequest, "no value was given for the slot :%s of :%s", slot, grant)
		}
		check := checkHeaderValue
		if g.Provider == policy.Value {
			check = checkSecret
		}
		if why := check(value); why != "" {
			return refuse(BadRequest, "the value for the slot :%s of :%s %s", slot, grant, why)
		}
		r, err := seal.Seal(i.cfg.Sealing.PublicKey(), seal.BindingOf(file.App, g, slot), []byte(value))
		if err != nil {
			return refuse(Internal, "couldn't seal the value for :%s: %v", grant, err)
		}
		records[n] = r
	}
	for _, r := range records {
		raw, err := r.Marshal()
		if err == nil {
			err = i.cfg.Store.PutSealed(file.App, g.Segment(), r.Slot, raw)
		}
		if err != nil {
			return refuse(Internal, "couldn't store the sealed value for :%s: %v", grant, err)
		}
	}
	i.cfg.Log.Info("sealed", "app", file.App, "grant", grant, "slots", strings.Join(slots, " "), "host", g.Host, "bound", g.Bound)
	return nil
}

// checkHeaderValue says why a value can't go in a request header, or
// returns "". A value with a line break in it would add a header of its
// own.
func checkHeaderValue(v string) string {
	switch {
	case v == "":
		return "is empty"
	case len(v) > maxSealedValue:
		return fmt.Sprintf("is %d bytes, and a sealed value holds at most %d", len(v), maxSealedValue)
	case v[0] == ' ' || v[len(v)-1] == ' ':
		return "starts or ends with a space"
	}
	for n := 0; n < len(v); n++ {
		if v[n] < 0x20 || v[n] > 0x7E {
			return "holds a character that can't go in a request header. Only printable ASCII is allowed"
		}
	}
	return ""
}

// checkSecret says why a value can't be a :value grant's, or returns "".
// Such a value can be anything a program reads as text, including several
// lines.
func checkSecret(v string) string {
	switch {
	case v == "":
		return "is empty"
	case len(v) > maxSealedSecret:
		return fmt.Sprintf("is %d bytes, and a :value grant holds at most %d", len(v), maxSealedSecret)
	case !utf8.ValidString(v):
		return "isn't UTF-8 text"
	case strings.ContainsRune(v, 0):
		return "holds a NUL character, which an environment variable can't carry"
	}
	return ""
}

func slotList(slots []string) string {
	names := make([]string, len(slots))
	for n, s := range slots {
		names[n] = ":" + s
	}
	return strings.Join(names, ", ")
}
