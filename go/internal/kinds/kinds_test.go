package kinds

import (
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

func decode(t *testing.T, text string) pyjson.Value {
	t.Helper()
	v, err := pyjson.DecodeString(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return v
}

func dump(t *testing.T, v pyjson.Value) string {
	t.Helper()
	s, err := pyjson.Dumps(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestConvert(t *testing.T) {
	const no = "refused"
	for _, tc := range []struct {
		kind     carmodel.Kind
		in, want string
	}{
		{carmodel.Integer, `null`, `null`},
		{carmodel.Integer, `100`, `100`},
		{carmodel.Integer, `"100"`, `100`},
		{carmodel.Integer, `" 100 "`, `100`},
		{carmodel.Integer, `"0"`, `0`},
		{carmodel.Integer, `"0x64"`, `100`},
		{carmodel.Integer, `"0X1F4"`, `500`},
		{carmodel.Integer, `"-1"`, `-1`},
		{carmodel.Integer, `443.0`, `443`},
		// the source has no value: that is nothing to keep
		{carmodel.Integer, `""`, `null`},
		{carmodel.Integer, `"-"`, `null`},
		// hex is read as such only when it says so, and "bad" is also hex
		{carmodel.Integer, `"1f4"`, no},
		{carmodel.Integer, `"bad"`, no},
		{carmodel.Integer, `"0x"`, no},
		{carmodel.Integer, `"N/A"`, no},
		{carmodel.Integer, `"567 Kb"`, no},
		{carmodel.Integer, `4.5`, no},
		{carmodel.Integer, `"4.5"`, no},
		{carmodel.Integer, `NaN`, no},
		{carmodel.Integer, `Infinity`, no},
		{carmodel.Integer, `true`, no},
		{carmodel.Integer, `[4]`, no},
		{carmodel.Integer, `{"pid": 4}`, no},
		// 64 bits, signed: what Elasticsearch, SQLite and a Go int hold
		{carmodel.Integer, `9223372036854775807`, `9223372036854775807`},
		{carmodel.Integer, `"9223372036854775807"`, `9223372036854775807`},
		{carmodel.Integer, `9223372036854775808`, no},
		{carmodel.Integer, `"18446744073709551615"`, no},
		{carmodel.Integer, `1e300`, no},

		{carmodel.Boolean, `null`, `null`},
		{carmodel.Boolean, `true`, `true`},
		{carmodel.Boolean, `"True"`, `true`},
		{carmodel.Boolean, `" false "`, `false`},
		{carmodel.Boolean, `1`, `true`},
		{carmodel.Boolean, `0`, `false`},
		{carmodel.Boolean, `"1"`, `true`},
		{carmodel.Boolean, `""`, `null`},
		{carmodel.Boolean, `2`, no},
		{carmodel.Boolean, `1.0`, no},
		{carmodel.Boolean, `"Valid"`, no},
		{carmodel.Boolean, `[true]`, no},

		{carmodel.Text, `null`, `null`},
		{carmodel.Text, `"as it is "`, `"as it is "`},
		{carmodel.Text, `""`, `""`},
		{carmodel.Text, `7`, `"7"`},
		{carmodel.Text, `18446735277684027392`, `"18446735277684027392"`},
		{carmodel.Text, `2.5`, `"2.5"`},
		{carmodel.Text, `true`, `"true"`},
		{carmodel.Text, `["a"]`, no},
		{carmodel.Text, `{"cn": "x"}`, no},

		{carmodel.List, `null`, `null`},
		{carmodel.List, `["a@x", "b@y"]`, `["a@x", "b@y"]`},
		{carmodel.List, `[]`, `[]`},
		{carmodel.List, `"a@x"`, `["a@x"]`},
		{carmodel.List, `["a", 7]`, `["a", "7"]`},
		{carmodel.List, `[["a"]]`, no},
		{carmodel.List, `{"a": 1}`, no},
	} {
		t.Run(string(tc.kind)+" "+tc.in, func(t *testing.T) {
			got, ok := Convert(tc.kind, decode(t, tc.in))
			said := no
			if ok {
				said = dump(t, got)
			} else if got != nil {
				t.Errorf("a value that is refused is given back: %v", got)
			}
			if said != tc.want {
				t.Errorf("got %s, want %s", said, tc.want)
			}
		})
	}
}

func TestApply(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{
			"each column gets its kind, and the source's own record keeps its values",
			`{"car_object": "process", "guid": 7, "source_host": "H", "_native": {"pid": "0x64"}, "pid": "0x64", "ppid": 4, "signature_valid": 1, "user": "u"}`,
			`{"car_object": "process", "guid": "7", "source_host": "H", "_native": {"pid": "0x64"}, "pid": 100, "ppid": 4, "signature_valid": true, "user": "u"}`,
		},
		{
			"the process ids an event is linked by are numbers, and its other keys are its own",
			`{"car_object": "file", "owning_pid": "0x4", "parent_pid": null, "owning_offset": "18446708889337462784", "owning_guid_native": 7, "_native": {}}`,
			`{"car_object": "file", "owning_pid": 4, "parent_pid": null, "owning_offset": "18446708889337462784", "owning_guid_native": 7, "_native": {}}`,
		},
		{
			"a value of another kind is kept as it was said",
			`{"car_object": "flow", "_native": {"uid": "C1"}, "src_port": "ephemeral", "dest_port": "443", "in_bytes": 18446744073709551615, "src_ip": ["::1"]}`,
			`{"car_object": "flow", "_native": {"uid": "C1", "unconverted": {"src_port": "ephemeral", "in_bytes": 18446744073709551615, "src_ip": ["::1"]}}, "src_port": null, "dest_port": 443, "in_bytes": null, "src_ip": null}`,
		},
		{
			"an event with no native record gets one to keep it in",
			`{"car_object": "file", "pid": "N/A"}`,
			`{"car_object": "file", "pid": null, "_native": {"unconverted": {"pid": "N/A"}}}`,
		},
		{
			"a value that the row's producer kept is kept beside it",
			`{"car_object": "file", "pid": "N/A", "_native": {"unconverted": {"md5_hash": "none"}, "k": 1}, "extension": "a.b"}`,
			`{"car_object": "file", "pid": null, "_native": {"unconverted": {"md5_hash": "none", "pid": "N/A", "extension": "a.b"}, "k": 1}, "extension": null}`,
		},
		{
			"an address is text, however small",
			`{"car_object": "module", "_native": {}, "base_address": 140695483154432, "pid": 200}`,
			`{"car_object": "module", "_native": {}, "base_address": "140695483154432", "pid": 200}`,
		},
		{
			"each column's values are written in one way, and the source's own record keeps them as they came",
			`{"car_object": "registry", "_native": {"key": "HKEY_LOCAL_MACHINE\\Run"}, "key": "HKEY_LOCAL_MACHINE\\Run", "type": "RegSz", "data": "HKEY_LOCAL_MACHINE", "volume_guid": "{09931F21-7FAF-44A9-81D8-1E73C14B9EAF}"}`,
			`{"car_object": "registry", "_native": {"key": "HKEY_LOCAL_MACHINE\\Run"}, "key": "HKLM\\Run", "type": "REG_SZ", "data": "HKEY_LOCAL_MACHINE", "volume_guid": "09931f21-7faf-44a9-81d8-1e73c14b9eaf"}`,
		},
		{
			"a value that is not of its column's form is kept as it was said, and one that says nothing is not",
			`{"car_object": "flow", "_native": {}, "src_ip": "2001:DB8::A", "dest_ip": "*", "transport_protocol": "TCP", "application_protocol": "-", "uid": ""}`,
			`{"car_object": "flow", "_native": {"unconverted": {"dest_ip": "*"}}, "src_ip": "2001:db8::a", "dest_ip": null, "transport_protocol": "tcp", "application_protocol": null, "uid": null}`,
		},
		{
			"an event of no object the model has is left alone",
			`{"car_object": "website", "pid": "100"}`,
			`{"car_object": "website", "pid": "100"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := decode(t, tc.in).(*pyjson.Object)
			if err := Apply(ev); err != nil {
				t.Fatal(err)
			}
			if got := dump(t, ev); got != tc.want {
				t.Errorf("\n got %s\nwant %s", got, tc.want)
			}
			// a row that has its kinds keeps them
			if err := Apply(ev); err != nil {
				t.Fatal(err)
			}
			if got := dump(t, ev); got != tc.want {
				t.Errorf("a second time:\n got %s\nwant %s", got, tc.want)
			}
		})
	}
	// there must be a record to keep the value in
	if err := Apply(decode(t, `{"car_object": "file", "_native": [1], "pid": "N/A"}`).(*pyjson.Object)); err == nil {
		t.Error("a value that cannot be kept was dropped without an error")
	}
}
