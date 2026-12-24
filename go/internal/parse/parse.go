// Package parse runs one file of a processor's output through the maps it is
// routed to: every record, reshaped first where the file's format needs it,
// becomes the CAR events those maps make of it, in input order. It is what
// `byakugan-parse parse` prints and what a build feeds to enrichment.
package parse

import (
	"fmt"

	"github.com/Get-Sybers/Byakugan/go/internal/adapt"
	"github.com/Get-Sybers/Byakugan/go/internal/ir"
	"github.com/Get-Sybers/Byakugan/go/internal/normalize"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/readers"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// The adapters: how a record is reshaped before the maps see it.
const (
	None   = "none"
	Winevt = "winevt" // a wrapped Plaso winevt row becomes an EvtxECmd-shaped record
	Jlecmd = "jlecmd" // a jump-list record becomes one flat record for each DestListEntry
)

// ValidAdapter reports whether name is an adapter.
func ValidAdapter(name string) bool {
	return name == None || name == Winevt || name == Jlecmd
}

// adapterMaps resolves an adapter route key (ir.adapters) to the maps it fans
// out to, when that entry is driven by adapter. nil means key is not such a
// route key: the caller keeps what it was given.
func adapterMaps(key, adapter string) ([]string, error) {
	doc, err := ir.Load()
	if err != nil {
		return nil, err
	}
	entry := ir.Get(doc, "adapters", key)
	if entry == nil {
		return nil, nil
	}
	if name, _ := ir.Get(entry, "adapter").(string); name != adapter {
		return nil, nil
	}
	lst, ok := ir.Get(entry, "maps").([]pyjson.Value)
	if !ok {
		return nil, fmt.Errorf("ir: adapters.%s has no maps list", key)
	}
	maps := make([]string, 0, len(lst))
	for _, m := range lst {
		s, ok := m.(string)
		if !ok {
			return nil, fmt.Errorf("ir: adapters.%s.maps holds a non-string", key)
		}
		maps = append(maps, s)
	}
	return maps, nil
}

// File reads path and hands emit each event its records give under the maps
// named by artefacts, in input order: every map is run over a record before
// the next record is read, so the file is read once. A lone adapter route key
// fans out to the maps it feeds (l2t_winevt to every event-log map). host is
// the source_host of an event whose map derives none; "" leaves it null.
func File(path string, artefacts []string, adapter, host string, emit func(*pyjson.Object) error) error {
	if adapter != None && len(artefacts) == 1 {
		maps, err := adapterMaps(artefacts[0], adapter)
		if err != nil {
			return err
		}
		if maps != nil {
			artefacts = maps
		}
	}
	// events runs every map over one record, reshaped already.
	events := func(obj *pyjson.Object) error {
		rec := record.New(obj)
		for _, art := range artefacts {
			ev, err := normalize.Normalize(art, rec)
			if err != nil {
				return err
			}
			if ev == nil {
				continue
			}
			if sh, _ := ev.Get("source_host"); !record.Truthy(sh) {
				if host != "" {
					ev.Set("source_host", host)
				} else {
					ev.Set("source_host", nil)
				}
			}
			if err := emit(ev); err != nil {
				return err
			}
		}
		return nil
	}
	return readers.ForEach(path, func(v pyjson.Value) error {
		obj, ok := v.(*pyjson.Object)
		if !ok {
			// The Python engine crashed on a record that is not an object
			// too: the JSONL lanes only ever carry objects.
			return fmt.Errorf("record is not a JSON object")
		}
		switch adapter {
		case Winevt:
			// An unmapped (channel, EventId) leaves the row raw: dropped.
			shaped, err := adapt.Winevt(obj)
			if err != nil || shaped == nil {
				return err
			}
			return events(shaped)
		case Jlecmd:
			flats, err := adapt.Jlecmd(obj)
			if err != nil {
				return err
			}
			for _, flat := range flats {
				if err := events(flat); err != nil {
					return err
				}
			}
			return nil
		}
		return events(obj)
	})
}
