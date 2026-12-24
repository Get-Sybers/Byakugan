package rules

import (
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

func TestLoadEmbeddedRules(t *testing.T) {
	doc, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, section := range []string{"inheritance", "dedupe", "identity", "joins", "derived"} {
		if _, ok := Get(doc, section).(*pyjson.Object); !ok {
			t.Errorf("the rules have no %q section", section)
		}
	}
	key, err := Strings(doc, "dedupe", "key")
	if err != nil || len(key) == 0 {
		t.Fatalf("dedupe.key: %v, %v", key, err)
	}
	if system := Get(doc, "identity", "well_known_sids", "S-1-5-18"); system != "SYSTEM" {
		t.Errorf("identity.well_known_sids.S-1-5-18 = %v, want SYSTEM", system)
	}
}

func TestGetAndStringsOnWhatIsNotThere(t *testing.T) {
	doc, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if v := Get(doc, "dedupe", "absent", "deeper"); v != nil {
		t.Errorf("an absent path: got %v, want nil", v)
	}
	if v := Get(doc, "dedupe", "fold", "below a string"); v != nil {
		t.Errorf("a path through a string: got %v, want nil", v)
	}
	if _, err := Strings(doc, "dedupe", "fold"); err == nil {
		t.Error("Strings accepted a string where a list is wanted")
	}
	if _, err := Strings(doc, "dedupe", "absent"); err == nil {
		t.Error("Strings accepted an absent path")
	}
}
