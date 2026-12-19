package authoring

// plaso_services — the SYSTEM hive's Services key → CAR service. Plaso's
// winreg/windows_services plugin writes one windows:registry:service row per
// subkey; plaso_registry already turns it into a registry row, and this map
// re-reads the same row as the service it defines.
//
// The row is a STATE assertion: the service is configured this way. It records
// no moment at which anything happened, so it is service/metadata with no
// timestamp (model/schema/matched-evidences.yaml, "SYSTEM hive services
// enumeration"). The key's last-write time is a bound and rides in native.
// Predicate plasosvc_is_service is in go/internal/predicates.

// the ImagePath as recorded: environment variables stay literal.
func svcKeyImage() Src { return ExePath(plr("image_path")) }

func init() {
	register("plaso_services", Entry{
		Variants: []Variant{
			{Pred: "plasosvc_is_service", Leaf: &Leaf{
				Object: "service", Action: "metadata", Ts: nil,
				Guid: GuidSpindle("plaso_services"), Host: HostLabel(plr("image_hostname")),
				Props: []Prop{
					{"name", plr("name")},
					{"image_path", svcKeyImage()},
					{"exe", Basename(svcKeyImage())},
					{"command_line", plr("image_path")},
					{"user", UserCanon(plr("object_name"))},
					{"hostname", plr("image_hostname")},
					{"fqdn", Regex1(plr("image_hostname"), `^([^.]+\..+)$`)},
				},
				NativeExtract: []Prop{
					{"data_type", plr("data_type")},
					{"key_path", plr("key_path")},
					{"last_write", "Timestamp"},
					{"service_dll", plr("service_dll")},
					{"service_type", plr("service_type")},
					{"start_type", plr("start_type")},
					{"error_control", plr("error_control")},
					{"object_name", plr("object_name")},
					{"artefact_file", plr("display_name")},
				},
			}},
		},
	})
}
