package app_test

import (
	"go/build"
	"strings"
	"testing"
)

// The core must not depend on adapters, SQL or HTTP.
func TestDependencyRule(t *testing.T) {
	for _, dir := range []string{"../domain", "."} {
		pkg, err := build.ImportDir(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range pkg.Imports {
			if strings.Contains(imp, "/adapter/") || imp == "database/sql" || imp == "net/http" {
				t.Errorf("%s imports %s", dir, imp)
			}
		}
	}
}
