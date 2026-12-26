package record

import (
	"strings"
	"testing"
)

// int() reads a decimal digit of any script as the digit it is, and refuses
// a base-10 number of more than 4,300 digits. Both were checked against
// CPython 3.13. It has no limit in base 16; here a number that is longer than
// that in base 10 is refused as well, because no reader of a row takes it.
func TestPyIntParseReadsAnyScriptAndStopsAtThe4300thDigit(t *testing.T) {
	for _, tc := range []struct {
		in   string
		base int
		want string // "" when int() raises
	}{
		{"\u0661\u0662\u0663", 10, "123"},            // Arabic-Indic
		{"\u0967\u0966", 10, "10"},                   // Devanagari
		{"\uff11\uff10", 10, "10"},                   // fullwidth
		{"\U0001d7ce\U0001d7d9\U0001d7e4", 10, "12"}, // three mathematical sets: 0, 1, 2
		{"-\u0665", 10, "-5"},
		{"1\u0660_0", 10, "100"},
		{"0x\u0661f", 16, "31"},
		{"\u00b2", 10, ""}, // superscript two is a digit, not a decimal one
		{"\u2167", 10, ""}, // a Roman numeral is neither
		{"\u0661x", 10, ""},
		{strings.Repeat("9", 4300), 10, strings.Repeat("9", 4300)},
		{strings.Repeat("9", 4301), 10, ""},
		{strings.Repeat("0", 4301), 10, ""},
		{"1" + strings.Repeat("_0", 4299), 10, "1" + strings.Repeat("0", 4299)},
		{"0x" + strings.Repeat("f", 3440), 16, "big"},
		{"0x" + strings.Repeat("f", 5000), 16, ""},
	} {
		got, ok := PyIntParse(tc.in, tc.base)
		switch {
		case tc.want == "":
			if ok {
				t.Errorf("PyIntParse(%.20q, %d) = %s, want it refused", tc.in, tc.base, got)
			}
		case !ok:
			t.Errorf("PyIntParse(%.20q, %d) was refused", tc.in, tc.base)
		case tc.want != "big" && got.String() != tc.want:
			t.Errorf("PyIntParse(%.20q, %d) = %.30s", tc.in, tc.base, got)
		}
	}
}
