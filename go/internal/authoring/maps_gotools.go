package authoring

// The gowindowlicker sub-tools that parse one Windows artefact each and write
// their own record shape (Get-Sybers/gowindowlicker). Each map mirrors the
// Plaso map of the same artefact — the artefact decides the object and action,
// not the processor that read it:
//   - gorb        : a Recycle Bin $I record      → file/delete    (l2t_recyclebin)
//   - goappcompat : a ShimCache entry            → process/create (plaso_exec_winreg)
//   - goamcache   : an InventoryApplicationFile  → process/create (plaso_exec_winreg)
//   - gole_*      : a shortcut's target times    → file create/modify/read (l2t_lnk)
//
// None of these records names its host by name; the pipeline's fallback host
// applies, and the tools' own evidence stamp (stampHost, stampOrigin) is kept.
// Predicates are in go/internal/predicates/predicates_gotools.go.

// the Recycle Bin folder is named for its owner's SID; an image export
// renames the leading "$" to "_".
const recycleBinSid = `(?i)[$_]Recycle\.Bin[/\\](S-1-[0-9-]+)`

// goleTarget is the file a shortcut points at.
func goleTarget() Src { return First("LocalPath", "TargetIDAbsolutePath") }

// goleLeaf is one target time of a shortcut as a file event.
func goleLeaf(action, ts string) *Leaf {
	return &Leaf{
		Object: "file", Action: action, Ts: ts,
		Guid: GuidFields("SourceFile"),
		Props: []Prop{
			{"file_path", goleTarget()},
			{"file_name", Basename(goleTarget())},
			{"extension", Ext(goleTarget())},
			{"user", UserCanon(First(userFromPath("SourceFile"), userFromPath(goleTarget())))},
		},
		Keep: []string{
			"SourceFile", "SourceModified", "SourceAccessed", "TargetCreated",
			"TargetModified", "TargetAccessed", "FileSize", "Name", "RelativePath",
			"WorkingDirectory", "Arguments", "IconLocation", "CommonPath",
			"HeaderFlags", "FileAttributes", stampHost, stampOrigin,
		},
	}
}

func init() {
	register("gorb", Entry{
		Variants: []Variant{
			{Pred: "gorb_is_deletion", Leaf: &Leaf{
				Object: "file", Action: "delete", Ts: "DeletedOn",
				Guid: GuidFields("SourceName"),
				Props: []Prop{
					{"file_path", "FileName"},
					{"file_name", Basename("FileName")},
					{"extension", Ext("FileName")},
					{"user", UserCanon(userFromPath("FileName"))},
					{"uid", Regex1("SourceName", recycleBinSid)},
				},
				Keep: []string{"SourceName", "FileType", "FileSize", "DeletedOn", stampHost, stampOrigin},
			}},
		},
	})

	register("goappcompat", Entry{
		Variants: []Variant{
			{Pred: "goappcompat_is_entry", Leaf: &Leaf{
				Object: "process", Action: "create", Ts: "LastModifiedTimeUTC",
				Guid: GuidFields("SourceFile", "ControlSet", "CacheEntryPosition"),
				Props: []Prop{
					{"exe", WinProgramName("Path")},
					{"image_path", WinProgramPath("Path")},
				},
				Keep: []string{"ControlSet", "CacheEntryPosition", "Path",
					"LastModifiedTimeUTC", "SourceFile", stampHost, stampOrigin},
				NativeExtract: []Prop{
					{"execution_inferred", Const(true)},
					{"time_meaning", Const("file mtime, not run time")},
				},
			}},
		},
	})

	register("goamcache", Entry{
		Variants: []Variant{
			{Pred: "goamcache_is_file_entry", Leaf: &Leaf{
				Object: "process", Action: "create", Ts: "FileKeyLastWriteTimestamp",
				Guid: GuidFields("FullPath", "FileKeyLastWriteTimestamp"),
				Props: []Prop{
					{"exe", WinProgramName("FullPath")},
					{"image_path", WinProgramPath("FullPath")},
					{"sha1_hash", Lower("SHA1")},
				},
				Keep: []string{
					"FileKeyLastWriteTimestamp", "ProgramId", "FullPath", "Name",
					"FileExtension", "Publisher", "ProductName", "Version",
					"ProductVersion", "BinFileVersion", "BinaryType", "LinkDate", "Size",
					stampHost, stampOrigin,
				},
				NativeExtract: []Prop{
					{"execution_inferred", Const(true)},
					{"time_meaning", Const("amcache key write time, not run time")},
				},
			}},
		},
	})

	register("gole_create", Entry{Variants: []Variant{
		{Pred: "gole_has_created", Leaf: goleLeaf("create", "TargetCreated")}}})
	register("gole_modify", Entry{Variants: []Variant{
		{Pred: "gole_has_modified", Leaf: goleLeaf("modify", "TargetModified")}}})
	register("gole_read", Entry{Variants: []Variant{
		{Pred: "gole_has_accessed", Leaf: goleLeaf("read", "TargetAccessed")}}})
}
