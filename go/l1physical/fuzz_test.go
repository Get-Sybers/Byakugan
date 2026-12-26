package l1physical

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// FuzzRegister registers what a disk may say of itself, in the folder of a case that
// may be called anything, and looks it up again.
func FuzzRegister(f *testing.F) {
	f.Add("Case 1", "CASE-1", "guid", "WS01", "SER123", "{09931f21-7faf-44a9-81d8-1e73c14b9eaf}", strings.Repeat("a", 64), "Users/Jake/NTUSER.DAT")
	f.Add("Case #12", " CASE-1 ", "", "-", " - ", "", "", `C:\Windows\System32\winevt\Logs\Security.evtx`)
	f.Add("50% of what?", "x", "a", "b", "../../etc/passwd", "", "", "")
	f.Add("%41", "x", "\x00", "\xff", "..", ".", "", "...")
	f.Fuzz(func(t *testing.T, folder, caseID, hostID, hostLabel, serial, volume, sha, name string) {
		if folder == "" || len(folder) > 200 || strings.ContainsAny(folder, "/\x00") || strings.Trim(folder, ".") == "" {
			return // not the name of a folder
		}
		root := t.TempDir()
		path := Path(filepath.Join(root, folder))
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("the registry is not where it was to be: %v", err)
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
			t.Fatalf("beside the folder of the case there are %v, %v", entries, err)
		}

		s := Spindle{CaseID: caseID, HostID: hostID, HostLabel: hostLabel, DiskSerial: serial, VolumeGUID: volume, ImageSHA256: sha, Name: name}
		id := s.AssetID()
		if id == "." || id == ".." || strings.ContainsFunc(id, func(r rune) bool { return r == '/' || r == '\\' || unicode.IsControl(r) }) {
			t.Fatalf("%q does not name a file", id)
		}
		err = db.Register(s)
		if blank(caseID) || id == "" {
			if err == nil {
				t.Fatal("a spindle without a case or an id was registered")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Register(s); err != nil { // whoever parses it next
			t.Fatal(err)
		}
		want := Spindle{CaseID: strings.TrimSpace(caseID), HostID: kept(hostID), HostLabel: kept(hostLabel), DiskSerial: kept(serial),
			VolumeGUID: kept(volume), ImageSHA256: kept(sha), Name: kept(name)}
		if got, ok, err := db.Get(s); err != nil || !ok || got != want {
			t.Fatalf("registered %+v, looked up %+v, %v, %v", want, got, ok, err)
		}
		reader, err := OpenRead(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = reader.Close() }()
		if rows, err := reader.Rows(nil); err != nil || len(rows) != 1 {
			t.Fatalf("%d rows, %v", len(rows), err)
		}
	})
}

// kept is a value as the registry has it.
func kept(s string) string {
	if blank(s) {
		return ""
	}
	return strings.TrimSpace(s)
}
