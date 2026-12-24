package nativeids

import (
	"math/rand"
	"strings"
	"testing"
)

// Each pattern is tried only on text that passes a cheaper test. That is
// sound only if the pattern cannot match text the test turns away: held here
// on text built at random from the pieces the patterns are made of, and on
// each piece at the start, in the middle and at the end of a text.
func TestNoPatternMatchesWhatItsCheapTestTurnsAway(t *testing.T) {
	pieces := []string{
		"Volume{", "VOLUME{", "volume", "{", "}", "09931f21-0000-4000-8000-0123456789ab", "09931F21-0000-1000-8000-0123456789AB",
		"aaaaaaaa-bbbb-1ccc-9ddd-eeeeeeeeeeee", "-1", "-", "00:11:22:33:44:55", "00-11-22-33-44-55", "0a:0B-0c:0D-0e:0F",
		"12:34:56", "2020-01-01T00:00:01Z", ":", "ab", "g", "USBSTOR", "usbstor", "u\u017fb\u017ftor", "Ven_", "VEN_", "ven", "#", "\\", "/",
		"Disk&Ven_S&Prod_E", "AA0102&0", "&0", "&", "0", " ", "\"", ", ", "caf\u00e9", "\u212a", "_", ".",
		// whole tokens, so that the corpus holds each kind often and in every case
		"Volume{09931f21-0000-4000-8000-0123456789ab}", "volume{AAAAAAAA-0000-4000-8000-000000000001}",
		"USBSTOR\\Disk&Ven_S&Prod_E\\AA0102&0", "usbstor#disk&ven_x#BB0304&0", "UsbStor/Disk&VEN_y/CC0506&0",
		"u\u017fb\u017ftor#Disk&Ven_S#DD0708&0",
	}
	rng := rand.New(rand.NewSource(7))
	texts := []string{""}
	for _, p := range pieces {
		texts = append(texts, p, p+" tail", "head "+p, "head "+p+" tail", p+p)
	}
	for i := 0; i < 200000; i++ {
		var b strings.Builder
		for n := rng.Intn(9); n >= 0; n-- {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		texts = append(texts, b.String())
	}
	matched := map[string]int{}
	for _, text := range texts {
		plain := ascii(text)
		if volumeRE.MatchString(text) {
			matched["volume"]++
			if plain && !holds(text, "volume{") {
				t.Fatalf("a volume GUID in text the test turns away: %q", text)
			}
		}
		if usbstorRE.MatchString(text) {
			matched["usbstor"]++
			if plain && !(holds(text, "usbstor") && holds(text, "ven_")) {
				t.Fatalf("a USBSTOR path in text the test turns away: %q", text)
			}
		}
		if macLiteralRE.MatchString(text) {
			matched["mac"]++
			if !macShaped(text) {
				t.Fatalf("a MAC in text the test turns away: %q", text)
			}
		}
		if v1GUIDRE.MatchString(text) {
			matched["v1"]++
			if !v1Shaped(text) {
				t.Fatalf("a version-1 GUID in text the test turns away: %q", text)
			}
		}
		// and the whole extractors agree with the patterns run unconditionally
		if got, want := len(VolumeGUIDsIn(text)) > 0, volumeRE.MatchString(text); got != want {
			t.Fatalf("VolumeGUIDsIn(%q) found something: %v, the pattern matches: %v", text, got, want)
		}
	}
	for _, kind := range []string{"volume", "usbstor", "mac", "v1"} {
		if matched[kind] < 100 {
			t.Errorf("only %d texts hold a %s: the corpus does not test its cheap test", matched[kind], kind)
		}
	}
}

func TestCheapTests(t *testing.T) {
	for text, want := range map[string]bool{
		"volume{": true, "x VoLuMe{ y": true, "volume": false, "olume{": false, "": false, "volum{e": false,
	} {
		if got := holds(text, "volume{"); got != want {
			t.Errorf("holds(%q) = %v", text, got)
		}
	}
	for text, want := range map[string]bool{
		"00:11:22:33:44:55": true, "x00-11:22-33:44-55": true, "00:11:22:33:44:5": false, "00:11:22:33:44": false,
		"00:11:22:33:44;55": false, "0g:11:22:33:44:55": false, "": false,
	} {
		if got := macShaped(text); got != want {
			t.Errorf("macShaped(%q) = %v", text, got)
		}
	}
	for text, want := range map[string]bool{
		"aaaaaaaa-bbbb-1ccc-9ddd-eeeeeeeeeeee": true, "x aaaaaaaa-bbbb-1ccc-9ddd-eeeeeeeeeeee y": true,
		"aaaaaaaa-bbbb-4ccc-9ddd-eeeeeeeeeeee": false, "aaaaaaaa-bbbb-1ccc-9ddd-eeeeeeeeeee": false,
		"aaaaaaa-bbbb-1ccc-9ddd-eeeeeeeeeeee": false, "": false,
	} {
		if got := v1Shaped(text); got != want {
			t.Errorf("v1Shaped(%q) = %v", text, got)
		}
	}
	if ascii("caf\u00e9") || !ascii("cafe") || !ascii("") {
		t.Error("ascii is wrong about what is ASCII")
	}
}

// A pattern that ignores case matches letters outside ASCII (a long s for an
// s), which is why text that holds any is never turned away by a byte test.
func TestCaseIsIgnoredBeyondASCII(t *testing.T) {
	text := "u\u017fb\u017ftor#Disk&Ven_S#DD0708&0"
	if !usbstorRE.MatchString(text) {
		t.Skip("this Go's regexp does not fold a long s onto an s")
	}
	if got := DeviceSerialsIn(text); len(got) != 1 || got[0] != "DD0708" {
		t.Errorf("DeviceSerialsIn(%q) = %v", text, got)
	}
}
