package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	runnel "github.com/runnelhq/sdk-go"
	"github.com/runnelhq/sdk-go/runneltest"

	"github.com/runnelhq/plugin-ldap/internal/ldaptest"
)

var people = runnel.Batch{
	Fields: runnel.Fields{{Name: "id", Type: runnel.TypeInt}, {Name: "login", Type: runnel.TypeString}, {Name: "cn", Type: runnel.TypeString}},
	Rows: [][]any{
		{1, "alice", "old"},
		{2, "bob", "old"},
		{3, "nobody", "old"},
		{4, nil, "old"},
		{5, "alice", "old"},
		{6, "*", "old"},
	},
}

func lookupConfigOf(conn map[string]any, kv ...any) map[string]any {
	c := map[string]any{"connection": conn, "filter": "(&(objectClass=inetOrgPerson)(uid={login}))", "fields": []any{
		map[string]any{"name": "cn"},
		map[string]any{"name": "number", "from": "employeeNumber", "type": "int"},
		map[string]any{"name": "mail", "type": "json"},
	}}
	for i := 0; i+1 < len(kv); i += 2 {
		c[kv[i].(string)] = kv[i+1]
	}
	return c
}

func TestLookup(t *testing.T) {
	s := ldaptest.Start(t)
	c := runneltest.Start(t, newPlugin())
	anon, _, _ := conns(s)

	// Default notFound: keep; cn of the record is replaced; the second alice comes from
	// the cache; null and * match no entry.
	res, err := c.RunTransform("ldap.lookup", lookupConfigOf(anon), people)
	if err != nil || res.Error != "" {
		t.Fatal(err, res.Error)
	}
	recs := res.Records(runnel.ToMain)
	if len(recs) != 6 {
		t.Fatalf("records = %v", recs)
	}
	if recs[0]["cn"] != "Alice Doe" || recs[0]["number"] != 1001.0 || len(recs[1]["mail"].([]any)) != 2 || recs[4]["cn"] != "Alice Doe" {
		t.Errorf("found = %v", recs)
	}
	for _, i := range []int{2, 3, 5} {
		if recs[i]["cn"] != nil || recs[i]["number"] != nil || recs[i]["mail"] != nil {
			t.Errorf("record %d without entry = %v", i, recs[i])
		}
	}
	if got := res.Emits[0].Fields; len(got) != 5 || got[2] != (runnel.Field{Name: "cn", Type: runnel.TypeString}) || got[3].Type != runnel.TypeInt || got[4].Type != runnel.TypeJSON {
		t.Errorf("fields = %v", got)
	}
	if !c.LogContains("looked up 6 records in dc=example,dc=org: 3 found, 4 searches") {
		t.Errorf("log = %v", c.Log())
	}

	// notFound: drop.
	res, err = c.RunTransform("ldap.lookup", lookupConfigOf(anon, "notFound", "drop", "cache", 0), people)
	if err != nil || res.Error != "" || len(res.Records(runnel.ToMain)) != 3 || len(res.Records(runnel.ToError)) != 0 {
		t.Errorf("drop: %v %q %v", err, res.Error, res.Records(runnel.ToMain))
	}
	if !c.LogContains("3 found, 5 searches") {
		t.Errorf("without cache: log = %v", c.Log())
	}

	// notFound: error; the record goes unchanged to the error link.
	res, err = c.RunTransform("ldap.lookup", lookupConfigOf(anon, "notFound", "error"), people)
	if err != nil || res.Error != "" {
		t.Fatal(err, res.Error)
	}
	errs := res.Records(runnel.ToError)
	if len(errs) != 3 || errs[0]["_error"] != "no entry matches (&(objectClass=inetOrgPerson)(uid=nobody))" || errs[0]["_errorField"] != "login" ||
		errs[0]["cn"] != "old" || errs[1]["_error"] != "no entry matches (&(objectClass=inetOrgPerson)(uid={login}))" || errs[2]["_error"] != `no entry matches (&(objectClass=inetOrgPerson)(uid=\2a))` {
		t.Errorf("errors = %v", errs)
	}

	// multiple: first and error.
	domain := runnel.Batch{Fields: runnel.Fields{{Name: "domain"}}, Rows: [][]any{{"example.org"}}}
	cfg := map[string]any{"connection": anon, "filter": "(mail=*@{domain})", "fields": []any{map[string]any{"name": "uid"}}}
	res, err = c.RunTransform("ldap.lookup", cfg, domain)
	if recs := res.Records(runnel.ToMain); err != nil || res.Error != "" || len(recs) != 1 || recs[0]["uid"] == nil {
		t.Errorf("multiple first: %v %q %v", err, res.Error, recs)
	}
	cfg["multiple"] = "error"
	res, err = c.RunTransform("ldap.lookup", cfg, domain)
	if errs := res.Records(runnel.ToError); err != nil || res.Error != "" || len(errs) != 1 || errs[0]["_error"] != "several entries match (mail=*@example.org)" {
		t.Errorf("multiple error: %v %q %v", err, res.Error, errs)
	}

	// A found value that does not fit its type, and a list in the filter.
	bad := runnel.Batch{Fields: runnel.Fields{{Name: "login", Type: runnel.TypeJSON}}, Rows: [][]any{{"alice"}, {[]any{"a", "b"}}}}
	res, err = c.RunTransform("ldap.lookup", lookupConfigOf(anon, "fields", []any{map[string]any{"name": "n", "from": "cn", "type": "int"}}), bad)
	if err != nil || res.Error != "" {
		t.Fatal(err, res.Error)
	}
	errs = res.Records(runnel.ToError)
	if len(errs) != 2 || errs[0]["_error"] != `field "n": "Alice Doe" is not a whole number` || errs[0]["_errorField"] != "n" ||
		errs[1]["_error"] != "the value is a list; the filter needs a single value" || errs[1]["_errorField"] != "login" {
		t.Errorf("errors = %v", errs)
	}

	// Mistakes that stop the pipeline.
	res, err = c.RunTransform("ldap.lookup", lookupConfigOf(anon, "filter", "(uid={user})"), people)
	if err != nil || res.Error != `filter uses {user}, but field "user" is not in the records` {
		t.Errorf("missing field: %v %q", err, res.Error)
	}
	res, err = c.RunTransform("ldap.lookup", lookupConfigOf(anon, "filter", "(uid={login}"), people)
	if err != nil || !strings.HasPrefix(res.Error, `invalid filter "(uid={login}"`) {
		t.Errorf("invalid filter: %v %q", err, res.Error)
	}
	res, err = c.RunTransform("ldap.lookup", lookupConfigOf(anon, "notFound", "skip"), people)
	if err != nil || res.Error != `notFound "skip" must be keep, drop or error` {
		t.Errorf("notFound: %v %q", err, res.Error)
	}
	res, err = c.RunTransform("ldap.lookup", lookupConfigOf(with(anon, "url", "ldap://127.0.0.1:1")), people)
	if err != nil || !strings.Contains(res.Error, "cannot connect to 127.0.0.1:1") {
		t.Errorf("no server: %v %q", err, res.Error)
	}
}

func TestLookupInit(t *testing.T) {
	c := runneltest.Start(t, newPlugin())
	in := runnel.InitInput{Input: runnel.RecordSchema{Fields: people.Fields}}
	res, err := c.Init("ldap.lookup", lookupConfigOf(map[string]any{}), in)
	if err != nil || len(res.Problems) != 0 || res.Output == nil || res.Output.Open {
		t.Fatalf("init = %+v, %v", res, err)
	}
	var names []string
	for _, f := range res.Output.Fields {
		names = append(names, f.Name+":"+f.Type)
	}
	if got := strings.Join(names, " "); got != "id:int login:string cn:string number:int mail:json" {
		t.Errorf("output = %s", got)
	}

	res, err = c.Init("ldap.lookup", lookupConfigOf(map[string]any{}, "filter", "(uid={user})", "scope", "all", "fields", []any{
		map[string]any{"name": "a"}, map[string]any{"name": "a"}, map[string]any{"name": "b", "type": "date"},
	}), in)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range res.Problems {
		got = append(got, p.Path)
	}
	if strings.Join(got, " ") != "filter scope fields[1].name fields[2].type" || len(res.Output.Fields) != 4 {
		t.Errorf("problems = %+v, output %v", res.Problems, res.Output.Fields)
	}
	if res.Problems[0].Message != `filter uses {user}, but field "user" is not in the input` {
		t.Errorf("message = %q", res.Problems[0].Message)
	}

	// Open input: fields of the filter are not checked; ${…} is not checked.
	res, err = c.Init("ldap.lookup", lookupConfigOf(map[string]any{}, "filter", "${FILTER}", "fields", nil), runnel.InitInput{Input: runnel.RecordSchema{Open: true}})
	if err != nil || len(res.Problems) != 1 || res.Problems[0].Path != "fields" || !res.Output.Open {
		t.Errorf("open input = %+v, %v", res, err)
	}
}

func TestFilterValue(t *testing.T) {
	tests := []struct {
		in    any
		want  string
		empty bool
	}{
		{nil, "", true},
		{"", "", true},
		{"a*b(c)", `a\2ab\28c\29`, false},
		{[]byte{0x01, 0xff}, `\01\ff`, false},
		{int64(7), "7", false},
		{2.5, "2.5", false},
		{true, "TRUE", false},
		{json.Number("12"), "12", false},
		{time.Date(2026, 11, 24, 11, 30, 0, 0, time.FixedZone("CET", 3600)), "20261124103000Z", false},
	}
	for _, tt := range tests {
		got, empty, err := filterValue(tt.in)
		if err != nil || got != tt.want || empty != tt.empty {
			t.Errorf("filterValue(%#v) = %q, %v, %v; want %q, %v", tt.in, got, empty, err, tt.want, tt.empty)
		}
	}
	if _, _, err := filterValue(map[string]any{"a": 1}); err == nil || !strings.Contains(err.Error(), "object") {
		t.Errorf("object: %v", err)
	}
}

func TestLRU(t *testing.T) {
	c := newLRU(2)
	a, b := lookupResult{entry: &ldap.Entry{DN: "a"}}, lookupResult{entry: &ldap.Entry{DN: "b"}}
	c.put("a", a)
	c.put("b", b)
	c.get("a") // b is now the oldest
	c.put("c", lookupResult{})
	if _, ok := c.get("b"); ok {
		t.Error("b was kept")
	}
	if got, ok := c.get("a"); !ok || got.entry.DN != "a" {
		t.Errorf("a = %v, %v", got, ok)
	}
	off := newLRU(0)
	off.put("a", a)
	if _, ok := off.get("a"); ok {
		t.Error("cache 0 kept an answer")
	}
}

// TestLookupWithRunnel adds the attributes of the people to the records of a CSV file in a
// pipeline of Runnel (needs RUNNEL_BIN and slapd).
func TestLookupWithRunnel(t *testing.T) {
	if os.Getenv(runneltest.RunnelEnv) == "" {
		t.Skip("RUNNEL_BIN is not set")
	}
	s := ldaptest.Start(t)
	p := runneltest.NewProject(t, ".", "plugin.yaml")
	p.WriteFile("connections/dir.yaml", "kind: Connection\napiVersion: runnel/v1\nname: dir\ntype: ldap\nwith:\n  url: "+s.TLSURL+"\n  caFile: "+s.CAFile+"\n  baseDn: dc=example,dc=org\n")
	p.WriteFile("logins.csv", "login\nbob\nnobody\nalice\n")
	p.WriteFile("pipelines/enrich.pipeline.yaml", `kind: Pipeline
apiVersion: runnel/v1
name: enrich
transforms:
  - id: read
    type: csv.input
    with:
      path: logins.csv
      fields: [{ name: login }]
  - id: lookup
    type: ldap.lookup
    with:
      connection: dir
      filter: (uid={login})
      notFound: error
      fields:
        - { name: name, from: cn }
        - { name: number, from: employeeNumber, type: int }
  - id: write
    type: csv.output
    with:
      path: people.csv
      encoding: utf-8
      fields: [{ name: login }, { name: name }, { name: number }]
  - id: missing
    type: csv.output
    with:
      path: missing.csv
      encoding: utf-8
      fields: [{ name: login }, { name: _error }]
links:
  - { from: read, to: lookup }
  - { from: lookup, to: write }
  - { from: lookup, to: missing, type: error }
`)
	if out, code := p.Validate(); code != 0 {
		t.Fatalf("validate: exit %d\n%s", code, out)
	}
	if out, code := p.Run("pipelines/enrich.pipeline.yaml"); code != 0 {
		t.Fatalf("run: exit %d\n%s", code, out)
	}
	if got := strings.ReplaceAll(readFile(t, filepath.Join(p.Dir, "people.csv")), "\r", ""); got != "login,name,number\nbob,Bob Roe,1002\nalice,Alice Doe,1001\n" {
		t.Errorf("people.csv:\n%s", got)
	}
	if got := strings.ReplaceAll(readFile(t, filepath.Join(p.Dir, "missing.csv")), "\r", ""); got != "login,_error\nnobody,no entry matches (uid=nobody)\n" {
		t.Errorf("missing.csv:\n%s", got)
	}
	// init: a field of the filter that is not in the records.
	p.WriteFile("pipelines/enrich.pipeline.yaml", strings.Replace(readFile(t, filepath.Join(p.Dir, "pipelines", "enrich.pipeline.yaml")), "(uid={login})", "(uid={user})", 1))
	if out, code := p.Validate(); code == 0 || !strings.Contains(out, `field "user" is not in the input`) {
		t.Fatalf("validate with unknown field: exit %d\n%s", code, out)
	}
}

// FuzzFilterValue checks that every text, escaped, keeps a filter valid.
func FuzzFilterValue(f *testing.F) {
	for _, s := range []string{"alice", "a*b", "(x)", `\`, "\x00", "ü"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, v := range []any{s, []byte(s)} {
			text, empty, err := filterValue(v)
			if err != nil || empty != (s == "") {
				t.Fatalf("filterValue(%q) = %v, %v", s, empty, err)
			}
			if _, err := ldap.CompileFilter("(uid=" + text + ")"); err != nil && !empty {
				t.Fatalf("filter with %q: %v", s, err)
			}
		}
	})
}

// BenchmarkLookupCached looks up records whose answers are in the cache, the work of
// ldap.lookup per record without the server: filter, cache, conversion, new row.
func BenchmarkLookupCached(b *testing.B) {
	tmpl, err := parseTemplate("(&(objectClass=user)(sAMAccountName={login}))")
	if err != nil {
		b.Fatal(err)
	}
	c := lookupConfig{Fields: []inputField{{Name: "mail"}, {Name: "number", From: "employeeNumber", Type: "int"}}, Separator: "; "}
	run := &lookupRun{c: c, tmpl: tmpl, cache: newLRU(defaultCache)}
	logins := []string{"alice", "bob", "carol", "dave"}
	for _, l := range logins {
		filter := tmpl.fill([]string{l})
		run.cache.put(filter, lookupResult{entry: ldap.NewEntry("uid="+l, map[string][]string{"mail": {l + "@example.org"}, "employeeNumber": {"1001"}})})
	}
	in := runnel.Fields{{Name: "id"}, {Name: "login"}}
	out, at := lookupOutput(in, c.Fields)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		row := []any{int64(i), logins[i%len(logins)]}
		i++
		res, bad, _, err := run.lookup(b.Context(), row, []int{1})
		if err != nil || bad != "" || res.entry == nil {
			b.Fatal(err, bad)
		}
		values, bad, _ := run.values(res.entry)
		if bad != "" {
			b.Fatal(bad)
		}
		_ = extend(row, len(out), at, values)
	}
}
