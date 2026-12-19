// The variant gate of the plaso_services map: a wrapped Plaso row the
// winreg/windows_services plugin wrote for one subkey of the SYSTEM hive's
// Services key.
package predicates

import "github.com/Get-Sybers/Byakugan/go/internal/record"

func init() {
	Register("plasosvc_is_service", func(r *record.Record) bool {
		return prsDataType(r, "windows:registry:service")
	})
}
