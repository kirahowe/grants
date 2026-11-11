package policy

import (
	"slices"
	"strings"

	"github.com/kirahowe/grants/daemon/internal/edn"
)

// check applies the schema to a file the grammar accepted. Anything the
// schema doesn't list is refused.
func check(top edn.Value) (*File, error) {
	fields, err := keywordFields(top, "the file", "app", "grants", "tasks", "default-task", "env")
	if err != nil {
		return nil, err
	}
	if err := require(top, fields, "the file", "app", "grants"); err != nil {
		return nil, err
	}

	f := &File{}

	app := fields["app"]
	if err := want(app, edn.String, ":app"); err != nil {
		return nil, err
	}
	if !edn.ValidName(app.Text) {
		return nil, edn.Errorf(BadApp, app.Line, ":app %s has to start with a lower-case letter and hold at most 63 lower-case letters, digits, and hyphens", app)
	}
	f.App = app.Text

	grants := fields["grants"]
	if err := want(grants, edn.Map, ":grants"); err != nil {
		return nil, err
	}
	for _, e := range grants.Entries {
		if e.Key.Kind != edn.Keyword {
			return nil, edn.Errorf(edn.WrongType, e.Key.Line, "a grant's name has to be a keyword, and %s is a string", e.Key)
		}
		g, err := checkGrant(e.Key, e.Val)
		if err != nil {
			return nil, err
		}
		f.Grants = append(f.Grants, g)
	}

	tasks, ok := fields["tasks"]
	if !ok {
		return checkOneTask(f, top, fields)
	}
	if _, ok := fields["env"]; ok {
		return nil, edn.Errorf(UnknownKey, keyLine(top, "env"), ":env at the top of the file is for a file with no :tasks. This file has tasks, so put :env in the task it's for")
	}
	if err := want(tasks, edn.Map, ":tasks"); err != nil {
		return nil, err
	}
	for _, e := range tasks.Entries {
		if e.Key.Kind != edn.Keyword {
			return nil, edn.Errorf(edn.WrongType, e.Key.Line, "a task's name has to be a keyword, and %s is a string", e.Key)
		}
		if strings.Contains(e.Key.Text, "/") {
			return nil, edn.Errorf(edn.BadKeyword, e.Key.Line, "a task's name can't have a namespace, and %s has one", e.Key)
		}
		t, err := checkTask(f, e.Key, e.Val)
		if err != nil {
			return nil, err
		}
		f.Tasks = append(f.Tasks, t)
	}

	if def, ok := fields["default-task"]; ok {
		if err := want(def, edn.Keyword, ":default-task"); err != nil {
			return nil, err
		}
		if f.Task(def.Text) == nil {
			return nil, edn.Errorf(UnknownTask, def.Line, ":default-task names %s, and :tasks has no task with that name", def)
		}
		f.DefaultTask = def.Text
	}
	return f, nil
}

// checkOneTask finishes a file with no :tasks. The file is then one task
// that lists every grant, and a top-level :env is that task's.
func checkOneTask(f *File, top edn.Value, fields map[string]edn.Value) (*File, error) {
	if def, ok := fields["default-task"]; ok {
		return nil, edn.Errorf(UnknownTask, def.Line, ":default-task names %s, and the file has no :tasks. A file with no :tasks is one task, :%s, which lists every grant", def, DefaultTaskName)
	}
	t := &Task{Name: DefaultTaskName, Line: top.Line}
	for _, g := range f.Grants {
		t.Grants = append(t.Grants, g.Name)
	}
	if env, ok := fields["env"]; ok {
		if err := want(env, edn.Map, ":env"); err != nil {
			return nil, err
		}
		t.Env = []Env{}
		for _, e := range env.Entries {
			entry, err := checkEnv(f, t, "", e)
			if err != nil {
				return nil, err
			}
			t.Env = append(t.Env, entry)
		}
	}
	f.Tasks = []*Task{t}
	f.DefaultTask = DefaultTaskName
	f.Implicit = true
	return f, nil
}

// keyLine is the line a map's keyword key starts on.
func keyLine(m edn.Value, name string) int {
	for _, e := range m.Entries {
		if e.Key.Kind == edn.Keyword && e.Key.Text == name {
			return e.Key.Line
		}
	}
	return m.Line
}

func checkGrant(name, v edn.Value) (*Grant, error) {
	where := "the grant " + name.String()
	if err := want(v, edn.Map, where); err != nil {
		return nil, err
	}
	g := &Grant{Name: name.Text, Line: name.Line}

	var provider edn.Value
	for _, e := range v.Entries {
		if e.Key.Kind == edn.Keyword && e.Key.Text == "provider" {
			provider = e.Val
		}
	}
	if provider.Kind == 0 {
		return nil, edn.Errorf(MissingKey, v.Line, "%s has no :provider", where)
	}
	var keys, required []string
	switch {
	case provider.Kind != edn.Keyword:
		return nil, edn.Errorf(edn.WrongType, provider.Line, ":provider has to be a keyword, and this is %s", provider.Kind)
	case provider.Text == Anthropic:
		keys = []string{"provider", "allow"}
	case provider.Text == HTTP:
		keys = []string{"provider", "host", "bound", "attach", "allow"}
		required = []string{"host", "bound", "attach", "allow"}
	case provider.Text == Value, provider.Text == Wrap:
		keys = []string{"provider", "bound"}
		required = []string{"bound"}
	default:
		return nil, edn.Errorf(edn.WrongType, provider.Line, ":provider %s isn't one of :anthropic, :http, :value, and :wrap", provider)
	}
	g.Provider = provider.Text

	where = "a grant with :provider " + provider.String()
	fields, err := keywordFields(v, where, keys...)
	if err != nil {
		return nil, err
	}
	if err := require(v, fields, where, required...); err != nil {
		return nil, err
	}

	if host, ok := fields["host"]; ok {
		if g.Host, err = checkHost(host, ":host"); err != nil {
			return nil, err
		}
	}
	if bound, ok := fields["bound"]; ok {
		if err := want(bound, edn.Keyword, ":bound"); err != nil {
			return nil, err
		}
		if !slices.Contains([]string{Test, Capped, ReadOnly, Live}, bound.Text) {
			return nil, edn.Errorf(edn.WrongType, bound.Line, ":bound %s isn't one of :test, :capped, :read-only, and :live", bound)
		}
		g.Bound = bound.Text
	}
	if attach, ok := fields["attach"]; ok {
		if g.Attach, err = checkAttach(attach); err != nil {
			return nil, err
		}
	}
	if allow, ok := fields["allow"]; ok {
		if g.Allow, err = checkAllow(allow); err != nil {
			return nil, err
		}
		g.HasAllow = true
	}
	return g, nil
}

// checkHost applies the :host rule: a lower-case DNS name of at least two
// labels, with nothing a resolver would read as an address.
func checkHost(v edn.Value, what string) (string, error) {
	if err := want(v, edn.String, what); err != nil {
		return "", err
	}
	if !validHost(v.Text) {
		return "", edn.Errorf(BadHost, v.Line, "%s %s has to be a lower-case DNS name with at least two labels and no trailing dot. An address and localhost aren't allowed", what, v)
	}
	return v.Text, nil
}

func validHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return !looksNumeric(labels[len(labels)-1])
}

// looksNumeric reports whether a resolver could read the label as a number:
// all digits, or 0x followed by hex digits. The system resolver turns a name
// that ends in one, such as 0x7f.0.0.0x1, into an address.
func looksNumeric(label string) bool {
	digits := label
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	if strings.HasPrefix(label, "0x") {
		digits = label[2:]
		isDigit = func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }
	}
	for i := 0; i < len(digits); i++ {
		if !isDigit(digits[i]) {
			return false
		}
	}
	return true
}

// Headers a grant may not attach. The gateway sets or removes each of these
// itself. Names that start with proxy- or grants- are refused too.
var reservedHeaders = []string{
	"host", "content-length", "transfer-encoding", "connection", "upgrade",
	"te", "trailer", "keep-alive", "expect",
}

func checkAttach(v edn.Value) ([]Header, error) {
	if err := want(v, edn.Map, ":attach"); err != nil {
		return nil, err
	}
	var headers []Header
	seen := map[string]bool{}
	for _, e := range v.Entries {
		if e.Key.Kind != edn.String {
			return nil, edn.Errorf(edn.WrongType, e.Key.Line, "a header's name in :attach has to be a string, and %s is a keyword", e.Key)
		}
		name := e.Key.Text
		lower := strings.ToLower(name)
		switch {
		case !httpToken(name):
			return nil, edn.Errorf(BadHeader, e.Key.Line, "%s isn't a valid header name", e.Key)
		case slices.Contains(reservedHeaders, lower), strings.HasPrefix(lower, "proxy-"), strings.HasPrefix(lower, "grants-"):
			return nil, edn.Errorf(BadHeader, e.Key.Line, "a grant can't attach the header %s. The gateway sets or removes it itself", e.Key)
		case seen[lower]:
			return nil, edn.Errorf(edn.DuplicateKey, e.Key.Line, "the header %s appears twice in one :attach. Header names are compared without regard to case", e.Key)
		}
		seen[lower] = true
		h := Header{Name: name}
		var err error
		if h.Template, h.Bare, err = checkTemplate(e.Key, e.Val); err != nil {
			return nil, err
		}
		headers = append(headers, h)
	}
	return headers, nil
}

func checkTemplate(header, v edn.Value) ([]Part, bool, error) {
	switch v.Kind {
	case edn.Keyword:
		slot, err := checkSlot(v)
		return []Part{{Slot: slot}}, true, err
	case edn.Map:
		return nil, false, edn.Errorf(edn.WrongType, v.Line, "the template for %s has to be a slot keyword or a vector, and this is a map", header)
	case edn.String:
		return nil, false, edn.Errorf(BadTemplate, v.Line, "the template for %s is fixed text with no slot, so it would attach no secret", header)
	}
	var parts []Part
	slots := 0
	for _, item := range v.Items {
		switch item.Kind {
		case edn.Keyword:
			slot, err := checkSlot(item)
			if err != nil {
				return nil, false, err
			}
			parts = append(parts, Part{Slot: slot})
			slots++
		case edn.String:
			if !printableASCII(item.Text) {
				return nil, false, edn.Errorf(BadTemplate, item.Line, "the text %s in the template for %s holds a character that can't go in a header value. Only printable ASCII is allowed", item, header)
			}
			parts = append(parts, Part{Text: item.Text})
		default:
			return nil, false, edn.Errorf(BadTemplate, item.Line, "the template for %s can hold strings and slot keywords, and this holds %s", header, item.Kind)
		}
	}
	if slots == 0 {
		return nil, false, edn.Errorf(BadTemplate, v.Line, "the template for %s has no slot, so it would attach no secret", header)
	}
	return parts, false, nil
}

func checkSlot(v edn.Value) (string, error) {
	if strings.Contains(v.Text, "/") {
		return "", edn.Errorf(BadSlot, v.Line, "a slot's name can't have a namespace, and %s has one", v)
	}
	return v.Text, nil
}

// Methods a rule may name, as they appear on the request line.
var methods = map[string]string{
	"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "head": "HEAD",
}

func checkAllow(v edn.Value) ([]Rule, error) {
	if err := want(v, edn.Vector, ":allow"); err != nil {
		return nil, err
	}
	var rules []Rule
	for _, item := range v.Items {
		if err := want(item, edn.Vector, "a rule in :allow"); err != nil {
			return nil, err
		}
		switch {
		case len(item.Items) >= 3:
			return nil, edn.Errorf(Reserved, item.Items[2].Line, "a rule is a method and a path. A third element is reserved for rules on request bodies, which this version doesn't have")
		case len(item.Items) < 2:
			return nil, edn.Errorf(edn.WrongType, item.Line, "a rule is a method and a path, such as [:post \"/v1/messages\"]")
		}
		m, p := item.Items[0], item.Items[1]
		method, ok := methods[m.Text]
		if m.Kind != edn.Keyword || !ok {
			return nil, edn.Errorf(BadMethod, m.Line, "%s isn't a method a rule can name. The methods are :get, :post, :put, :patch, :delete, and :head", m)
		}
		segments, ok := splitPattern(p.Text)
		if p.Kind != edn.String || !ok {
			return nil, edn.Errorf(BadPattern, p.Line, "%s isn't a path a rule can match. A path is segments that each start with a slash, with no empty or dot segments, and * stands alone for one whole segment", p)
		}
		rules = append(rules, Rule{Method: method, Pattern: p.Text, segments: segments})
	}
	return rules, nil
}

func checkTask(f *File, name, v edn.Value) (*Task, error) {
	where := "the task " + name.String()
	if err := want(v, edn.Map, where); err != nil {
		return nil, err
	}
	fields, err := keywordFields(v, "a task", "grants", "env", "egress")
	if err != nil {
		return nil, err
	}
	if err := require(v, fields, where, "grants"); err != nil {
		return nil, err
	}
	t := &Task{Name: name.Text, Line: name.Line}

	grants := fields["grants"]
	if err := want(grants, edn.Vector, "a task's :grants"); err != nil {
		return nil, err
	}
	for _, item := range grants.Items {
		if err := want(item, edn.Keyword, "a grant's name in a task's :grants"); err != nil {
			return nil, err
		}
		if f.Grant(item.Text) == nil {
			return nil, edn.Errorf(UnknownGrant, item.Line, "%s lists %s, and :grants has no grant with that name", where, item)
		}
		t.Grants = append(t.Grants, item.Text)
	}

	if env, ok := fields["env"]; ok {
		if err := want(env, edn.Map, "a task's :env"); err != nil {
			return nil, err
		}
		t.Env = []Env{}
		for _, e := range env.Entries {
			entry, err := checkEnv(f, t, where, e)
			if err != nil {
				return nil, err
			}
			t.Env = append(t.Env, entry)
		}
	}

	if egress, ok := fields["egress"]; ok {
		if err := want(egress, edn.Vector, "a task's :egress"); err != nil {
			return nil, err
		}
		t.Egress = []string{}
		for _, item := range egress.Items {
			host, err := checkHost(item, "the :egress host")
			if err != nil {
				return nil, err
			}
			t.Egress = append(t.Egress, host)
		}
	}
	return t, nil
}

// checkEnv reads one entry of an :env. where names the task it belongs to,
// and is empty for the :env of a file with no :tasks.
func checkEnv(f *File, t *Task, where string, e edn.Entry) (Env, error) {
	if e.Key.Kind != edn.String || !validVariable(e.Key.Text) {
		return Env{}, edn.Errorf(BadVariable, e.Key.Line, "%s isn't a variable name :env can set. A name is letters, digits, and underscores, doesn't start with a digit, and doesn't start with GRANTS_", e.Key)
	}
	env := Env{Name: e.Key.Text}
	grant := e.Val
	if e.Val.Kind == edn.Vector {
		if len(e.Val.Items) != 2 {
			return Env{}, edn.Errorf(edn.WrongType, e.Val.Line, "the value for %s has to be a grant, or a vector of a grant and a path suffix such as [:llm/openai \"/v1\"]", e.Key)
		}
		grant = e.Val.Items[0]
		suffix := e.Val.Items[1]
		if _, ok := SplitPath(suffix.Text); suffix.Kind != edn.String || !ok {
			return Env{}, edn.Errorf(BadSuffix, suffix.Line, "%s isn't a path suffix. It has to start with a slash and hold no spaces, such as \"/v1\"", suffix)
		}
		env.Suffix = suffix.Text
		env.Paired = true
	}
	if err := want(grant, edn.Keyword, "the grant for "+e.Key.String()); err != nil {
		return Env{}, err
	}
	switch {
	case t.Lists(grant.Text):
	case where == "":
		return Env{}, edn.Errorf(UnknownGrant, grant.Line, ":env gives %s the grant %s, and :grants has no grant with that name", e.Key, grant)
	default:
		return Env{}, edn.Errorf(UnknownGrant, grant.Line, ":env gives %s the grant %s, and %s doesn't list that grant", e.Key, grant, where)
	}
	if env.Paired && f.Grant(grant.Text).Provider == Value {
		return Env{}, edn.Errorf(BadSuffix, e.Val.Items[1].Line, ":env gives %s the grant %s with a path suffix. A suffix goes on a base URL, and the variable for a :value grant holds the value itself", e.Key, grant)
	}
	env.Grant = grant.Text
	return env, nil
}

func validVariable(s string) bool {
	if s == "" || strings.HasPrefix(s, "GRANTS_") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// keywordFields returns a map's values by key name, and refuses a key that
// isn't in allowed.
func keywordFields(m edn.Value, where string, allowed ...string) (map[string]edn.Value, error) {
	fields := map[string]edn.Value{}
	for _, e := range m.Entries {
		if e.Key.Kind != edn.Keyword || !slices.Contains(allowed, e.Key.Text) {
			return nil, edn.Errorf(UnknownKey, e.Key.Line, "%s isn't a key %s can have. The keys are %s", e.Key, where, keyList(allowed))
		}
		fields[e.Key.Text] = e.Val
	}
	return fields, nil
}

func require(m edn.Value, fields map[string]edn.Value, where string, keys ...string) error {
	for _, k := range keys {
		if _, ok := fields[k]; !ok {
			return edn.Errorf(MissingKey, m.Line, "%s has no :%s", where, k)
		}
	}
	return nil
}

func want(v edn.Value, kind edn.Kind, what string) error {
	if v.Kind != kind {
		return edn.Errorf(edn.WrongType, v.Line, "%s has to be %s, and this is %s", what, kind, v.Kind)
	}
	return nil
}

func keyList(keys []string) string {
	var b strings.Builder
	for i, k := range keys {
		switch {
		case i > 0 && i == len(keys)-1:
			b.WriteString(", and ")
		case i > 0:
			b.WriteString(", ")
		}
		b.WriteString(":" + k)
	}
	return b.String()
}

// httpToken reports whether s is a valid header name.
func httpToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}
