// Package treetest writes the trees the parity vectors describe, for the
// tests that replay them: a recorder wrote the same entries to disk before it
// asked the Python engine about them.
package treetest

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

func field(e *pyjson.Object, key string) (string, bool) {
	v, _ := e.Get(key)
	s, ok := v.(string)
	return s, ok
}

// Write writes a tree under root from its entries, in order. An entry is one
// of:
//
//	{"dir": path}
//	{"file": path, "text": content}
//	{"file": path, "hex": content as hex, for bytes that are not text}
//	{"link": path, "to": target}
func Write(root string, entries pyjson.Value) error {
	list, _ := entries.([]pyjson.Value)
	for _, v := range list {
		e, ok := v.(*pyjson.Object)
		if !ok {
			return fmt.Errorf("treetest: an entry is not an object")
		}
		if dir, ok := field(e, "dir"); ok {
			if err := os.MkdirAll(filepath.Join(root, dir), 0o777); err != nil {
				return err
			}
			continue
		}
		rel, isFile := field(e, "file")
		if !isFile {
			rel, _ = field(e, "link")
		}
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
			return err
		}
		if !isFile {
			to, _ := field(e, "to")
			if err := os.Symlink(to, path); err != nil {
				return err
			}
			continue
		}
		content, isText := field(e, "text")
		data := []byte(content)
		if !isText {
			raw, _ := field(e, "hex")
			var err error
			if data, err = hex.DecodeString(raw); err != nil {
				return fmt.Errorf("treetest: %s: %w", rel, err)
			}
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
