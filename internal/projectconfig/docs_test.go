package projectconfig

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestReferenceNamesEveryField keeps docs/reference/project-config.md in
// line with the document's fields.
func TestReferenceNamesEveryField(t *testing.T) {
	data, err := os.ReadFile("../../docs/reference/project-config.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	var visit func(t reflect.Type, prefix string, check func(path string))
	visit = func(rt reflect.Type, prefix string, check func(path string)) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || rt == reflect.TypeFor[Sensitive]() {
			return
		}
		for i := range rt.NumField() {
			f := rt.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if name == "" {
				continue
			}
			path := prefix + name
			check(path)
			visit(f.Type, path+".", check)
		}
	}
	visit(reflect.TypeFor[Document](), "", func(path string) {
		// A slice of structs shows up as "services[].block" in the page.
		last := path[strings.LastIndex(path, ".")+1:]
		if !strings.Contains(doc, "`"+last+"`") && !strings.Contains(doc, "."+last+"`") && !strings.Contains(doc, "`"+path+"`") && !strings.Contains(doc, "`"+path+".") {
			t.Errorf("project-config.md does not name the field %s", path)
		}
	})
}
