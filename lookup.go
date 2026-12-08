package main

import (
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	runnel "github.com/runnelhq/sdk-go"
)

// lookupConfig is the configuration of the transform ldap.lookup.
type lookupConfig struct {
	Connection connection   `json:"connection" doc:"LDAP connection (a file <name>.connection.yaml)" schema:"required,connection=ldap"`
	BaseDN     string       `json:"baseDn" doc:"Where the search starts, e.g. OU=Users,DC=example,DC=com; empty: baseDn of the connection"`
	Filter     string       `json:"filter" doc:"LDAP filter that finds the entry of a record, e.g. (&(objectClass=user)(mail={email})); {name} stands for the escaped value of the field name of the record" schema:"required,example=(sAMAccountName={login})"`
	Scope      string       `json:"scope" doc:"sub: baseDn and all entries below it, one: only the entries directly below, base: only baseDn itself" schema:"enum=sub|one|base,default=sub"`
	Fields     []inputField `json:"fields" doc:"Fields added to each record from the attributes of the found entry, with attribute and type; a field of the record with the same name is replaced" schema:"required"`
	Separator  string       `json:"separator" doc:"Text between several values of an attribute in a field of type string" schema:"default=; "`
	NotFound   string       `json:"notFound" doc:"Records without a matching entry: keep them with empty fields, drop them, or treat them as errors (error link)" schema:"enum=keep|drop|error,default=keep"`
	Multiple   string       `json:"multiple" doc:"Several matching entries: take the first the server returns, or treat the record as an error" schema:"enum=first|error,default=first"`
	Cache      *int         `json:"cache" doc:"Answers kept in memory, by filter; 0: ask the server for every record" schema:"default=1000"`
}

const defaultCache = 1000

// lookupReference documents the transform ldap.lookup.
var lookupReference = runnel.Reference{
	Outputs: []runnel.OutputField{{Name: "<fields[].name>", Type: "any", Description: "The value of the attribute of the found entry in the type of the field; null if no entry matches or the entry has no such attribute"}},
	Records: "Searches for each record the entry that filter finds with the values of the record and passes the record " +
		"on with the fields in fields; with notFound: drop, records without a matching entry are dropped.",
	Errors: "With notFound: error or multiple: error, such a record goes unchanged to the error link with _error and " +
		"_errorField; so does a record whose field in the filter holds a list or an object, or whose found value does " +
		"not fit the type of its field (int, bool, datetime). Without error link, the pipeline stops. Fails when the " +
		"connection or a search fails, the filter is invalid or a field of the filter is not in the records.",
	Limits: []string{
		"cache keeps the answers of the last filters in memory (default 1000).",
		"Each search reads at most two entries: one to use, one to notice several.",
		connectionTimeout,
	},
}

func addLookup(p *runnel.Plugin) {
	runnel.AddTransform(p, runnel.Transform[lookupConfig]{
		Type: "ldap.lookup", Category: runnel.CategoryCombine, Label: "LDAP Lookup",
		Description:  "Adds the attributes of the matching LDAP entry (Active Directory, OpenLDAP) to each record",
		Example:      "type: ldap.lookup\nwith:\n  connection: ad\n  baseDn: OU=Users,DC=example,DC=com\n  filter: (&(objectClass=user)(mail={email}))\n  fields:\n    - { name: login, from: sAMAccountName }\n    - { name: department }\n    - { name: groups, from: memberOf, type: json }\n",
		RecordErrors: true,
		Parallel:     true,
		Reference:    lookupReference,
		Run:          lookupRecords,
		Init:         initLookup,
	})
}

func (c lookupConfig) base() string {
	if c.BaseDN != "" {
		return c.BaseDN
	}
	return c.Connection.BaseDN
}

// filterTemplate is a filter split at its placeholders: parts has one more element than
// keys.
type filterTemplate struct {
	parts []string
	keys  []string // field names, in the order of the placeholders
}

// parseTemplate splits filter at {name} and checks its syntax with a value for each name.
func parseTemplate(filter string) (filterTemplate, error) {
	var t filterTemplate
	at := 0
	for _, m := range placeholder.FindAllStringSubmatchIndex(filter, -1) {
		t.parts = append(t.parts, filter[at:m[0]])
		t.keys = append(t.keys, filter[m[2]:m[3]])
		at = m[1]
	}
	t.parts = append(t.parts, filter[at:])
	values := make([]string, len(t.keys))
	for i := range values {
		values[i] = "x"
	}
	if err := checkFilter(t.fill(values), filter); err != nil {
		return t, err
	}
	return t, nil
}

// fill puts the escaped values into the filter.
func (t filterTemplate) fill(values []string) string {
	var b strings.Builder
	for i, p := range t.parts {
		b.WriteString(p)
		if i < len(values) {
			b.WriteString(values[i])
		}
	}
	return b.String()
}

// check checks the configuration that does not depend on the records.
func (c lookupConfig) check() (filterTemplate, int, error) {
	if c.Filter == "" {
		return filterTemplate{}, 0, fmt.Errorf("filter is empty: name the filter that finds the entry of a record")
	}
	t, err := parseTemplate(c.Filter)
	if err != nil {
		return t, 0, err
	}
	scope, err := scopeOf(c.Scope)
	if err != nil {
		return t, 0, err
	}
	switch {
	case len(c.Fields) == 0:
		return t, 0, fmt.Errorf("fields: name at least one field to add")
	case !slices.Contains([]string{"", "keep", "drop", "error"}, c.NotFound):
		return t, 0, fmt.Errorf("notFound %q must be keep, drop or error", c.NotFound)
	case !slices.Contains([]string{"", "first", "error"}, c.Multiple):
		return t, 0, fmt.Errorf("multiple %q must be first or error", c.Multiple)
	case c.Cache != nil && *c.Cache < 0:
		return t, 0, fmt.Errorf("cache must not be negative")
	}
	var problems []string
	checkFields(c.Fields, func(path, msg string) { problems = append(problems, path+": "+msg) })
	if len(problems) > 0 {
		return t, 0, fmt.Errorf("%s", problems[0])
	}
	return t, scope, nil
}

// lookupRun is a run of ldap.lookup: the session, the cache and the counts for the log.
type lookupRun struct {
	c        lookupConfig
	tmpl     filterTemplate
	scope    int
	session  *session
	attrs    []string
	cache    *lru
	searches int
	found    int
}

// lookupResult is the answer for one filter: the first entry (nil: none) and whether
// there were more.
type lookupResult struct {
	entry    *ldap.Entry
	multiple bool
}

// lookupRecords looks up the entry of every record and adds its attributes.
func lookupRecords(ctx context.Context, st *runnel.Stream, c lookupConfig) error {
	tmpl, scope, err := c.check()
	if err != nil {
		return err
	}
	if c.Separator == "" {
		c.Separator = "; "
	}
	size := defaultCache
	if c.Cache != nil {
		size = *c.Cache
	}
	s, err := c.Connection.open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	run := &lookupRun{c: c, tmpl: tmpl, scope: scope, session: s, attrs: attributesOf(c.Fields), cache: newLRU(size)}
	read := 0
	for {
		b, ok, err := st.Next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		read += len(b.Rows)
		if err := run.batch(ctx, st, b); err != nil {
			return err
		}
	}
	st.Log.Info("looked up %d records in %s: %d found, %d searches", read, c.base(), run.found, run.searches)
	return nil
}

// batch looks up the records of a batch and emits them to the data links, the error link
// or nowhere (notFound: drop).
func (run *lookupRun) batch(ctx context.Context, st *runnel.Stream, b runnel.Batch) error {
	keys := make([]int, len(run.tmpl.keys))
	for i, k := range run.tmpl.keys {
		if keys[i] = b.Fields.Index(k); keys[i] < 0 {
			return fmt.Errorf("filter uses {%s}, but field %q is not in the records", k, k)
		}
	}
	out, at := lookupOutput(b.Fields, run.c.Fields)
	var rows, errs [][]any
	for _, row := range b.Rows {
		res, bad, badField, err := run.lookup(ctx, row, keys)
		if err != nil {
			return err
		}
		var values []any
		if bad == "" && res.entry != nil {
			values, bad, badField = run.values(res.entry)
		}
		switch {
		case bad != "":
			errs = append(errs, runnel.ErrorRow(row, bad, badField))
		case res.entry == nil && run.c.NotFound == "drop":
		default:
			if res.entry != nil {
				run.found++
			}
			rows = append(rows, extend(row, len(out), at, values))
		}
	}
	if err := st.Emit(ctx, runnel.ToMain, out, rows); err != nil {
		return err
	}
	return st.Emit(ctx, runnel.ToError, runnel.ErrorFields(b.Fields), errs)
}

// lookup returns the answer for a record; bad and badField say why the record goes to
// the error link.
func (run *lookupRun) lookup(ctx context.Context, row []any, keys []int) (res lookupResult, bad, badField string, err error) {
	values, empty, bad, badField := run.keyValues(row, keys)
	if bad != "" {
		return res, bad, badField, nil
	}
	filter := "" // no search
	if !empty {
		if res, filter, err = run.find(ctx, values); err != nil {
			return res, "", "", err
		}
	}
	bad, badField = run.problem(res, filter)
	return res, bad, badField, nil
}

// lookupOutput returns the fields of the output and the position of each added field: a
// field of the record with the same name is replaced, the others are appended.
func lookupOutput(in runnel.Fields, fields []inputField) (runnel.Fields, []int) {
	out := slices.Clone(in)
	at := make([]int, len(fields))
	for i, f := range fields {
		field := runnel.Field{Name: f.Name, Type: f.typ()}
		if j := out.Index(f.Name); j >= 0 {
			out[j], at[i] = field, j
			continue
		}
		at[i] = len(out)
		out = append(out, field)
	}
	if out == nil {
		out = runnel.Fields{}
	}
	return out, at
}

// extend returns row with the values at their positions; without values (no entry) they
// are null.
func extend(row []any, size int, at []int, values []any) []any {
	out := make([]any, size)
	copy(out, row)
	for i, j := range at {
		out[j] = nil
		if values != nil {
			out[j] = values[i]
		}
	}
	return out
}

// keyValues returns the escaped values of the record for the placeholders of the filter;
// bad and badField name a value that cannot go into the filter. A record with an empty
// value matches no entry: empty is set.
func (run *lookupRun) keyValues(row []any, keys []int) (values []string, empty bool, bad, badField string) {
	values = make([]string, len(keys))
	for i, k := range keys {
		v, none, err := filterValue(row[k])
		switch {
		case err != nil:
			return nil, false, err.Error(), run.tmpl.keys[i]
		case none:
			return nil, true, "", ""
		}
		values[i] = v
	}
	return values, false, "", ""
}

// find returns the answer for the filter with the values, from the cache or the server,
// and the filled filter.
func (run *lookupRun) find(ctx context.Context, values []string) (res lookupResult, filter string, err error) {
	filter = run.tmpl.fill(values)
	if cached, ok := run.cache.get(filter); ok {
		return cached, filter, nil
	}
	run.searches++
	var entries []*ldap.Entry
	err = run.session.searchPages(ctx, run.c.base(), run.scope, filter, run.attrs, 0, 2, func(page []*ldap.Entry) (bool, error) {
		entries = append(entries, page...)
		return len(entries) > 1, nil
	})
	if err != nil {
		return res, filter, err
	}
	if len(entries) > 0 {
		res = lookupResult{entry: entries[0], multiple: len(entries) > 1}
	}
	run.cache.put(filter, res)
	return res, filter, nil
}

// problem says why a record goes to the error link (notFound or multiple: error); empty
// if it does not.
func (run *lookupRun) problem(res lookupResult, filter string) (string, string) {
	key := ""
	if len(run.tmpl.keys) > 0 {
		key = run.tmpl.keys[0]
	}
	if filter == "" {
		filter = run.c.Filter
	}
	switch {
	case res.entry == nil && run.c.NotFound == "error":
		return "no entry matches " + filter, key
	case res.multiple && run.c.Multiple == "error":
		return "several entries match " + filter, key
	}
	return "", ""
}

// values converts the attributes of the entry to the types of the fields.
func (run *lookupRun) values(e *ldap.Entry) ([]any, string, string) {
	values := make([]any, len(run.c.Fields))
	for i, f := range run.c.Fields {
		v, err := fieldValue(e, f, run.c.Separator)
		if err != nil {
			return nil, fmt.Sprintf("field %q: %s", f.Name, err), f.Name
		}
		values[i] = v
	}
	return values, "", ""
}

// filterValue writes a value of a record escaped for a filter; empty is set for null and
// empty text, which match no entry. Times are written as generalized time, binary values
// byte by byte (e.g. objectGUID).
func filterValue(v any) (text string, empty bool, err error) {
	switch x := v.(type) {
	case nil:
		return "", true, nil
	case string:
		return ldap.EscapeFilter(x), x == "", nil
	case []byte:
		var b strings.Builder
		for _, c := range x {
			fmt.Fprintf(&b, `\%02x`, c)
		}
		return b.String(), len(x) == 0, nil
	case bool:
		return strings.ToUpper(strconv.FormatBool(x)), false, nil
	case time.Time:
		return x.UTC().Format("20060102150405Z"), false, nil
	case int64:
		return strconv.FormatInt(x, 10), false, nil
	case float64:
		return ldap.EscapeFilter(strconv.FormatFloat(x, 'f', -1, 64)), false, nil
	case json.Number:
		return ldap.EscapeFilter(x.String()), false, nil
	case []any:
		return "", false, fmt.Errorf("the value is a list; the filter needs a single value")
	case map[string]any:
		return "", false, fmt.Errorf("the value is an object; the filter needs a single value")
	}
	return ldap.EscapeFilter(fmt.Sprint(v)), false, nil
}

// initLookup checks the configuration against the input and names the fields of the
// output; it does not connect.
func initLookup(_ context.Context, in runnel.InitInput, c lookupConfig) runnel.InitResult {
	var res runnel.InitResult
	problem := func(path, msg string) { res.Problems = append(res.Problems, runnel.Problem{Path: path, Message: msg}) }
	checkLookupFilter(in.Input, c.Filter, problem)
	if c.Scope != "" && !strings.Contains(c.Scope, "${") {
		if _, err := scopeOf(c.Scope); err != nil {
			problem("scope", err.Error())
		}
	}
	if len(c.Fields) == 0 {
		problem("fields", "name at least one field to add")
	}
	out, _ := lookupOutput(in.Input.Fields, validFields(c.Fields, checkFields(c.Fields, problem)))
	res.Output = &runnel.RecordSchema{Fields: out, Open: in.Input.Open}
	return res
}

// checkLookupFilter checks the syntax of filter and, with a closed input, that its fields
// are in the input; a filter with ${…} is checked when it runs.
func checkLookupFilter(in runnel.RecordSchema, filter string, problem func(path, msg string)) {
	if filter == "" || strings.Contains(filter, "${") {
		return
	}
	t, err := parseTemplate(filter)
	if err != nil {
		problem("filter", err.Error())
		return
	}
	if in.Open {
		return
	}
	for _, k := range t.keys {
		if in.Fields.Index(k) < 0 {
			problem("filter", fmt.Sprintf("filter uses {%s}, but field %q is not in the input", k, k))
		}
	}
}

// validFields returns the fields that checkFields kept (checked), each name once.
func validFields(fields []inputField, checked runnel.Fields) []inputField {
	var valid []inputField
	for _, f := range fields {
		if checked.Index(f.Name) >= 0 && !slices.ContainsFunc(valid, func(v inputField) bool { return v.Name == f.Name }) {
			valid = append(valid, f)
		}
	}
	return valid
}

// lru keeps the answers of the last filters; size 0 keeps none.
type lru struct {
	size  int
	order *list.List // front: last used
	items map[string]*list.Element
}

type lruItem struct {
	key string
	res lookupResult
}

func newLRU(size int) *lru {
	return &lru{size: size, order: list.New(), items: map[string]*list.Element{}}
}

func (c *lru) get(key string) (lookupResult, bool) {
	e, ok := c.items[key]
	if !ok {
		return lookupResult{}, false
	}
	c.order.MoveToFront(e)
	return e.Value.(*lruItem).res, true
}

func (c *lru) put(key string, res lookupResult) {
	if c.size == 0 {
		return
	}
	if c.order.Len() >= c.size {
		last := c.order.Back()
		c.order.Remove(last)
		delete(c.items, last.Value.(*lruItem).key)
	}
	c.items[key] = c.order.PushFront(&lruItem{key: key, res: res})
}
