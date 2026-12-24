package authoring

// evtx_kerberos_ntlm — the Security events a credential check leaves on the
// machine that performed it → authentication:
//   - 4768 TGT request, 4769 service ticket request: Status 0 → success,
//     any other Status → failure
//   - 4771 Kerberos pre-authentication failed → failure
//   - 4776 NTLM credential validation: Status 0 → success, else failure
//
// These events name the account being authenticated and nothing about a
// calling process, so the subject columns (user, uid, ad_domain) stay null.
// Field homes follow docs/car-provenance/authentication.md; the client
// address is kept native, as on 4624, never written into hostname.
//
// Predicates is_sec_476x_* are in go/internal/predicates.

// credStatus is the event's Status in one rendering whatever the parser.
func credStatus() Src { return HexStr(evP("Status")) }

// kerberosProps is what every Kerberos event carries: the account, and the
// method the event itself proves.
func kerberosProps() []Prop {
	return []Prop{
		{"target_user", evP("TargetUserName")},
		{"method", Const("Kerberos")},
	}
}

func kerberosNative() []Prop {
	return []Prop{
		{"IpAddress", evP("IpAddress")},
		{"IpPort", evP("IpPort")},
		{"ServiceName", evP("ServiceName")},
		{"ServiceSid", evP("ServiceSid")},
		{"TicketOptions", evP("TicketOptions")},
		{"TicketEncryptionType", evP("TicketEncryptionType")},
		{"PreAuthType", evP("PreAuthType")},
		{"Status", credStatus()},
		{"LogonGuid", evP("LogonGuid")},
		{"TransmittedServices", evP("TransmittedServices")},
		{"CertIssuerName", evP("CertIssuerName")},
		{"CertSerialNumber", evP("CertSerialNumber")},
		{"CertThumbprint", evP("CertThumbprint")},
	}
}

// credLeaf is one authentication leaf of this family. A failure records why.
func credLeaf(pred, action string, props, native []Prop) Variant {
	if action == "failure" {
		props = append(props, Prop{"decision_reason", credStatus()})
	}
	return Variant{Pred: pred, Leaf: &Leaf{
		Object: "authentication", Action: action, Ts: "TimeCreated",
		Guid:  GuidFields("Computer", "Channel", "EventRecordId"),
		Host:  HostLabel("Computer"),
		Props: props,
		Keep:  authKeep, NativeExtract: native,
	}}
}

// tgtProps: 4768 and 4771 name the account's SID; 4768 also its realm.
func tgtProps() []Prop {
	return append(kerberosProps(),
		Prop{"target_uid", evP("TargetSid")},
		Prop{"target_ad_domain", evP("TargetDomainName")})
}

// serviceTicketProps: 4769 names the service the ticket is for.
func serviceTicketProps() []Prop {
	return append(kerberosProps(),
		Prop{"target_ad_domain", evP("TargetDomainName")},
		Prop{"auth_target", evP("ServiceName")})
}

// ntlmProps: 4776 names the package that validated and the client's own name
// for itself (client-reported, like 4624's WorkstationName).
func ntlmProps() []Prop {
	return []Prop{
		{"target_user", evP("TargetUserName")},
		{"hostname", evP("Workstation")},
		{"method", evP("PackageName")},
		{"auth_service", evP("PackageName")},
	}
}

func ntlmNative() []Prop { return []Prop{{"Status", credStatus()}} }

func init() {
	register("evtx_kerberos_ntlm", Entry{
		Variants: []Variant{
			credLeaf("is_sec_4768_ok", "success", tgtProps(), kerberosNative()),
			credLeaf("is_sec_4768_fail", "failure", tgtProps(), kerberosNative()),
			credLeaf("is_sec_4769_ok", "success", serviceTicketProps(), kerberosNative()),
			credLeaf("is_sec_4769_fail", "failure", serviceTicketProps(), kerberosNative()),
			credLeaf("is_sec_4771", "failure", tgtProps(), kerberosNative()),
			credLeaf("is_sec_4776_ok", "success", ntlmProps(), ntlmNative()),
			credLeaf("is_sec_4776_fail", "failure", ntlmProps(), ntlmNative()),
		},
	})
}
