package readers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// A line nested too deep to decode is skipped like any other line that does
// not decode, and the records around it are still read. It used to overflow
// the stack and take the process down.
func TestALineNestedTooDeepIsSkipped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deep.jsonl")
	body := `{"n": 1}` + "\n" + strings.Repeat("[", 3_000_000) + "\n" +
		strings.Repeat(`{"a":`, pyjson.MaxDepth+1) + "1" + strings.Repeat("}", pyjson.MaxDepth+1) + "\n" + `{"n": 2}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []string
	err := ForEach(path, func(v pyjson.Value) error {
		line, derr := pyjson.Dumps(v)
		got = append(got, line)
		return derr
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != `{"n": 1}` || got[1] != `{"n": 2}` {
		t.Fatalf("read %q, want the two records around the deep lines", got)
	}
}
