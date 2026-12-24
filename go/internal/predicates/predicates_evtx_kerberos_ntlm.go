// Variant predicates of the evtx_kerberos_ntlm family: the Security events a
// credential check leaves on the machine that performed it — Kerberos 4768
// (TGT request), 4769 (service ticket request), 4771 (pre-authentication
// failed) and NTLM 4776 (credential validation).
//
// 4768, 4769 and 4776 record both outcomes in one EventId and tell them apart
// by Status, so each has an _ok and a _fail gate. A record whose Status is
// absent or unreadable matches neither: no outcome is asserted for it.
package predicates

import (
	"math/big"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

func init() {
	for _, id := range []int64{4768, 4769, 4776} {
		ok, fail := kntlmNames(id)
		Register(ok, func(r *record.Record) bool {
			return isSec(r, id) && kntlmStatus(r) == kntlmGranted
		})
		Register(fail, func(r *record.Record) bool {
			return isSec(r, id) && kntlmStatus(r) == kntlmDenied
		})
	}
	Register("is_sec_4771", func(r *record.Record) bool { return isSec(r, 4771) })
}

func kntlmNames(id int64) (ok, fail string) {
	n := big.NewInt(id).String()
	return "is_sec_" + n + "_ok", "is_sec_" + n + "_fail"
}

type kntlmVerdict int

const (
	kntlmUnknown kntlmVerdict = iota
	kntlmGranted
	kntlmDenied
)

// kntlmStatus reads the event's Status code. It is a hex-typed field, so
// EvtxECmd and Plaso render it "0x0" / "0xC000006A" and goevtx renders the
// same number in decimal ("0" / "3221225578"); zero is the one success code.
func kntlmStatus(r *record.Record) kntlmVerdict {
	s := record.Strip(r.EvtxPayloadField("Status"))
	base, digits := 10, "0123456789"
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s, base, digits = s[2:], 16, "0123456789abcdefABCDEF"
	}
	if s == "" || strings.Trim(s, digits) != "" {
		return kntlmUnknown
	}
	n, _ := new(big.Int).SetString(s, base)
	if n.Sign() == 0 {
		return kntlmGranted
	}
	return kntlmDenied
}
