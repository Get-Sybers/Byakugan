// The variant gates of the plaso_services and plaso_service_drivers maps: a
// wrapped Plaso row the winreg/windows_services plugin wrote for one subkey of
// the SYSTEM hive's Services key.
package predicates

import "github.com/Get-Sybers/Byakugan/go/internal/record"

const plasosvcDT = "windows:registry:service"

func init() {
	Register("plasosvc_is_service", func(r *record.Record) bool {
		return prsDataType(r, plasosvcDT)
	})
	// a Services subkey whose Type is 1 (kernel driver) or 2 (file system
	// driver) registers a driver, not a Win32 service
	Register("plasosvc_is_driver", func(r *record.Record) bool {
		if !prsDataType(r, plasosvcDT) {
			return false
		}
		v, _ := prsRec(r).Get("service_type")
		if _, isBool := v.(bool); isBool {
			return false
		}
		n, ok := record.PyInt(v)
		return ok && n.IsInt64() && (n.Int64() == 1 || n.Int64() == 2)
	})
}
