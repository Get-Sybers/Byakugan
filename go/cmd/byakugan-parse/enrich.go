package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/enrich"
	"github.com/Get-Sybers/Byakugan/go/internal/nativeids"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// cmdFold reads one event per line and prints them with every group of
// same-event rows folded into one, in first-seen order.
func cmdFold(args []string) int {
	fs := flag.NewFlagSet("fold", flag.ExitOnError)
	in := fs.String("in", "", "events file, one JSON object per line; - reads stdin (required)")
	mode := fs.String("mode", "", "additive or most_populated (default: what the rules say)")
	_ = fs.Parse(args)
	if *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse fold: --in is required")
		return 2
	}
	events, err := readEvents(*in)
	if err == nil {
		events, err = enrich.Fold(events, *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse fold: %v\n", err)
		return 1
	}
	return writeEvents("fold", events)
}

// cmdEnrich reads one source's events, one per line, and prints them
// enriched: folded, linked to their owning and parent processes, sessions
// and connections, and filled with what they inherit.
func cmdEnrich(args []string) int {
	fs := flag.NewFlagSet("enrich", flag.ExitOnError)
	in := fs.String("in", "", "events file, one JSON object per line; - reads stdin (required)")
	_ = fs.Parse(args)
	if *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse enrich: --in is required")
		return 2
	}
	events, err := readEvents(*in)
	if err == nil {
		events, err = enrich.Enrich(events)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse enrich: %v\n", err)
		return 1
	}
	return writeEvents("enrich", events)
}

// cmdNativeIDs reads one event per line and prints, for each, the identifiers
// its native record carries: {"volume_guids", "mac_addresses",
// "device_serials"}, each a list in first-seen order.
func cmdNativeIDs(args []string) int {
	fs := flag.NewFlagSet("native-ids", flag.ExitOnError)
	in := fs.String("in", "", "events file, one JSON object per line; - reads stdin (required)")
	values := fs.Bool("values", false,
		"read one JSON object a line, {\"value\": V}, and print what each identifier's own reading makes of V")
	_ = fs.Parse(args)
	if *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse native-ids: --in is required")
		return 2
	}
	if *values {
		return nativeValues(*in)
	}
	events, err := readEvents(*in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse native-ids: %v\n", err)
		return 1
	}
	found := make([]*pyjson.Object, 0, len(events))
	for i, ev := range events {
		native, _ := ev.Get("_native")
		row := pyjson.NewObject()
		for _, kind := range []struct {
			name string
			find func(pyjson.Value) ([]string, error)
		}{
			{"volume_guids", nativeids.VolumeGUIDs},
			{"mac_addresses", nativeids.MACAddresses},
			{"device_serials", nativeids.DeviceSerials},
		} {
			list, err := kind.find(native)
			if err != nil {
				fmt.Fprintf(os.Stderr, "byakugan-parse native-ids: event %d: %v\n", i, err)
				return 1
			}
			values := make([]pyjson.Value, len(list))
			for n, s := range list {
				values[n] = s
			}
			row.Set(kind.name, values)
		}
		found = append(found, row)
	}
	return writeEvents("native-ids", found)
}

// writeEvents prints one event per stdout line, as every stage command does.
// nativeValues prints, for each value given as {"value": V}, what each
// identifier's own reading makes of it: the volume GUID it is (canonical), the
// hardware MAC it is (as_mac), the device serial it is (as_serial), and for a
// version-1 GUID the time it was minted (v1_guid_time) and the MAC of the
// machine that minted it (mac_from_v1_guid). What a value is not is null.
func nativeValues(in string) int {
	fail := func(n int, err error) int {
		fmt.Fprintf(os.Stderr, "byakugan-parse native-ids: value %d: %v\n", n, err)
		return 1
	}
	rows, err := readEvents(in)
	if err != nil {
		return fail(0, err)
	}
	text := func(s string, ok bool) pyjson.Value {
		if !ok {
			return nil
		}
		return s
	}
	out := make([]*pyjson.Object, len(rows))
	for i, row := range rows {
		v, _ := row.Get("value")
		made := pyjson.NewObject()
		made.Set("canonical", text(nativeids.Canonical(v)))
		mac, ok, err := nativeids.AsMAC(v)
		if err != nil {
			return fail(i, err)
		}
		made.Set("as_mac", text(mac, ok))
		made.Set("as_serial", text(nativeids.AsSerial(v)))
		if at, ok := nativeids.V1GUIDTime(v); ok {
			made.Set("v1_guid_time", at)
		} else {
			made.Set("v1_guid_time", nil)
		}
		mac, ok, err = nativeids.MACFromV1GUID(v)
		if err != nil {
			return fail(i, err)
		}
		made.Set("mac_from_v1_guid", text(mac, ok))
		out[i] = made
	}
	return writeEvents("native-ids", out)
}

func writeEvents(command string, events []*pyjson.Object) int {
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	for _, ev := range events {
		line, err := pyjson.Dumps(ev)
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse %s: %v\n", command, err)
			return 1
		}
		_, _ = out.WriteString(line)
		_ = out.WriteByte('\n')
	}
	if err := out.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse %s: %v\n", command, err)
		return 1
	}
	return 0
}
