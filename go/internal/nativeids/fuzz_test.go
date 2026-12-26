package nativeids

import (
	"slices"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// FuzzIn looks for ids in any text. Each one found is in the form of its column, is
// there once, and is found again in a text that says it as the engine writes it.
func FuzzIn(f *testing.F) {
	for _, s := range []string{
		`{"VolumeName": "\\\\?\\Volume{09931f21-7faf-44a9-81d8-1e73c14b9eaf}\\", "again": "VOLUME{09931F21-7FAF-44A9-81D8-1E73C14B9EAF}"}`,
		`mac 00:1A:2b:3c:4D:5e, 00-1a-2b-3c-4d-5e and {a1b2c3d4-0000-11ec-8d3d-0242ac130003}`,
		`USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.26\4C530001234567891234&0#{53f56307}`, `USBSTOR#Disk&Ven_a#aaaa&0USBSTOR#Disk&Ven_b#bbbb&0x`,
	} {
		f.Add(s)
	}
	model, err := carmodel.Load()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, text string) {
		macs, err := MACAddressesIn(text)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range []struct {
			column string
			ids    []string
			said   func(id string) string // a text that says it
			in     func(text string) []string
		}{
			{volumeColumn, VolumeGUIDsIn(text), func(id string) string { return `\\?\Volume{` + id + `}\` }, VolumeGUIDsIn},
			{macColumn, macs, func(id string) string { return id }, func(text string) []string {
				macs, err := MACAddressesIn(text)
				if err != nil {
					t.Fatal(err)
				}
				return macs
			}},
			{serialColumn, DeviceSerialsIn(text), func(id string) string { return `USBSTOR\Disk&Ven_x\` + id + `&0` }, DeviceSerialsIn},
		} {
			for i, id := range found.ids {
				if written, ok := model.FormOf(found.column).Written(id); !ok || written != id {
					t.Errorf("%s: %q is not in the form of its column", found.column, id)
				}
				if slices.Index(found.ids, id) != i {
					t.Errorf("%s: %q was found twice", found.column, id)
				}
				if again := found.in(found.said(id)); !slices.Equal(again, []string{id}) {
					t.Errorf("%s: %q was found, and in a text that says it, %q", found.column, id, again)
				}
			}
		}
		// a record is searched as the text it is written in
		if _, err := DeviceSerials(pyjson.Value(text)); err != nil {
			t.Error(err)
		}
	})
}
