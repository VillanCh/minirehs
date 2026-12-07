package minirehs

import (
	"reflect"
	"sort"
	"testing"
)

func TestRestrictScratchSkipsDisallowedPattern(t *testing.T) {
	db, err := Compile([]Pattern{
		{ID: 0, Expr: "alpha"},
		{ID: 1, Expr: "beta"},
	}, WithBackend(BackendEngine))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer db.Close()
	scratch, err := db.NewScratch()
	if err != nil {
		t.Fatalf("NewScratch: %v", err)
	}
	defer scratch.Close()

	var got []PatternID
	scan := func() {
		got = nil
		if err := db.Scan([]byte("alpha beta"), scratch, func(m Match) bool {
			got = append(got, m.ID)
			return true
		}); err != nil {
			t.Fatalf("Scan: %v", err)
		}
	}
	RestrictScratch(scratch, []bool{true, false})
	scan()
	if !reflect.DeepEqual(got, []PatternID{0}) {
		t.Fatalf("restricted scan got=%v, want [0]", got)
	}

	RestrictScratch(scratch, nil)
	scan()
	sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
	if !reflect.DeepEqual(got, []PatternID{0, 1}) {
		t.Fatalf("unrestricted scan got=%v, want [0 1]", got)
	}
}
