package analysis

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/textscan"
)

// The debug packages of the standard library are not hardened against hostile
// files: names and tables that overlap can make them allocate far more memory
// than the file has bytes. So each format is checked, or the dangerous tables
// are blanked in a copy, before the file is parsed. Imports are read here, with
// limits, instead of with the ImportedSymbols methods.
const (
	maxELFSections   = 4096
	maxPESections    = 256
	maxMachoCommands = 1024
	maxFatArchs      = 16
	maxNamesBytes    = 1 << 20

	maxReportedSections  = 64
	maxReportedLibraries = 64
	maxReportedImports   = 512
	maxNameBytes         = 128
)

var errUnsafeHeader = errors.New("headers are damaged or crafted, not parsed")

// parseBinary summarizes the headers of an ELF, PE or Mach-O file. It returns
// nil for other types.
func parseBinary(fileType string, data []byte) (result *Binary, err error) {
	// A parser bug must not stop the worker.
	defer func() {
		if r := recover(); r != nil {
			result, err = nil, errUnsafeHeader
		}
	}()
	switch fileType {
	case "elf":
		return parseELF(data)
	case "pe":
		return parsePE(data)
	case "macho":
		return parseMacho(data)
	default:
		return nil, nil
	}
}

// cString returns the NUL-terminated string at offset, cut to maxNameBytes and
// safe to display.
func cString(data []byte, offset uint64) string {
	if offset >= uint64(len(data)) {
		return ""
	}
	data = data[offset:]
	data = data[:min(len(data), maxNameBytes)]
	if end := bytes.IndexByte(data, 0); end >= 0 {
		data = data[:end]
	}
	return cleanName(string(data))
}

func cleanName(name string) string {
	return textscan.Clean(name, maxNameBytes)
}

// slice returns data[offset:offset+size], cut to the end of data.
func slice(data []byte, offset, size uint64) []byte {
	if offset >= uint64(len(data)) {
		return nil
	}
	data = data[offset:]
	return data[:min(uint64(len(data)), size)]
}

func (b *Binary) addSection(name string, size uint64, content []byte) {
	if len(b.Sections) >= maxReportedSections {
		note := fmt.Sprintf("only the first %d sections are listed", maxReportedSections)
		if !slices.Contains(b.Notes, note) {
			b.Notes = append(b.Notes, note)
		}
		return
	}
	b.Sections = append(b.Sections, Section{Name: cleanName(name), Size: size, Entropy: entropy(content)})
}

// ELF

func parseELF(data []byte) (*Binary, error) {
	if err := checkELF(data); err != nil {
		return nil, err
	}
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parsing ELF: %s", cleanName(err.Error()))
	}
	result := &Binary{
		Format: "elf",
		Arch:   strings.ToLower(strings.TrimPrefix(file.Machine.String(), "EM_")),
		Bits:   32,
		Type:   strings.ToLower(strings.TrimPrefix(file.Type.String(), "ET_")),
		Entry:  fmt.Sprintf("0x%x", file.Entry),
	}
	if file.Class == elf.ELFCLASS64 {
		result.Bits = 64
	}
	for _, section := range file.Sections {
		if section.Type == elf.SHT_NULL {
			continue
		}
		var content []byte
		if section.Type != elf.SHT_NOBITS {
			content = slice(data, section.Offset, section.FileSize)
		}
		result.addSection(section.Name, section.Size, content)
	}
	if len(file.Sections) == 0 {
		result.Notes = append(result.Notes, "no section headers")
	}
	linked := func(section *elf.Section) []byte {
		if int(section.Link) >= len(file.Sections) {
			return nil
		}
		table := file.Sections[section.Link]
		return slice(data, table.Offset, table.FileSize)
	}

	if section := file.SectionByType(elf.SHT_DYNAMIC); section != nil {
		names := linked(section)
		entries, size := slice(data, section.Offset, section.FileSize), 16
		if result.Bits == 32 {
			size = 8
		}
		for ; len(entries) >= size && len(result.Libraries) < maxReportedLibraries; entries = entries[size:] {
			var tag, value uint64
			if result.Bits == 64 {
				tag, value = file.ByteOrder.Uint64(entries), file.ByteOrder.Uint64(entries[8:])
			} else {
				tag, value = uint64(file.ByteOrder.Uint32(entries)), uint64(file.ByteOrder.Uint32(entries[4:]))
			}
			if elf.DynTag(tag) == elf.DT_NULL {
				break
			}
			if elf.DynTag(tag) == elf.DT_NEEDED {
				if name := cString(names, value); name != "" {
					result.Libraries = append(result.Libraries, name)
				}
			}
		}
	}
	if section := file.SectionByType(elf.SHT_DYNSYM); section != nil {
		names := linked(section)
		symbols, size, indexOffset := slice(data, section.Offset, section.FileSize), 24, 6
		if result.Bits == 32 {
			size, indexOffset = 16, 14
		}
		for ; len(symbols) >= size && len(result.Imports) < maxReportedImports; symbols = symbols[size:] {
			if file.ByteOrder.Uint16(symbols[indexOffset:]) != uint16(elf.SHN_UNDEF) {
				continue
			}
			if name := cString(names, uint64(file.ByteOrder.Uint32(symbols))); name != "" {
				result.Imports = append(result.Imports, name)
			}
		}
	}
	return result, nil
}

// checkELF rejects headers that would make elf.NewFile use much memory:
// compressed name tables and names that add up to more than maxNamesBytes.
func checkELF(data []byte) error {
	if len(data) < 64 {
		return errUnsafeHeader
	}
	var order binary.ByteOrder = binary.LittleEndian
	if data[elf.EI_DATA] == byte(elf.ELFDATA2MSB) {
		order = binary.BigEndian
	}
	is64 := data[elf.EI_CLASS] == byte(elf.ELFCLASS64)

	var tableOffset uint64
	var entrySize, count, namesIndex uint64
	minEntry := uint64(40)
	if is64 {
		minEntry = 64
		tableOffset = order.Uint64(data[40:])
		entrySize, count, namesIndex = uint64(order.Uint16(data[58:])), uint64(order.Uint16(data[60:])), uint64(order.Uint16(data[62:]))
	} else {
		tableOffset = uint64(order.Uint32(data[32:]))
		entrySize, count, namesIndex = uint64(order.Uint16(data[46:])), uint64(order.Uint16(data[48:])), uint64(order.Uint16(data[50:]))
	}
	if tableOffset == 0 {
		return nil // no section headers
	}
	if count == 0 || count > maxELFSections || entrySize < minEntry || namesIndex >= count ||
		tableOffset > uint64(len(data)) || uint64(len(data))-tableOffset < count*entrySize {
		return errUnsafeHeader
	}

	type header struct {
		name, kind          uint32
		flags, offset, size uint64
	}
	read := func(i uint64) header {
		h := data[tableOffset+i*entrySize:]
		if is64 {
			return header{order.Uint32(h), order.Uint32(h[4:]), order.Uint64(h[8:]), order.Uint64(h[24:]), order.Uint64(h[32:])}
		}
		return header{order.Uint32(h), order.Uint32(h[4:]), uint64(order.Uint32(h[8:])), uint64(order.Uint32(h[16:])), uint64(order.Uint32(h[20:]))}
	}
	namesHeader := read(namesIndex)
	names := slice(data, namesHeader.offset, namesHeader.size)
	if namesHeader.flags&uint64(elf.SHF_COMPRESSED) != 0 {
		return errUnsafeHeader
	}
	budget := maxNamesBytes
	for i := range count {
		h := read(i)
		if uint64(h.name) >= uint64(len(names)) {
			continue
		}
		name := names[h.name:]
		name = name[:min(len(name), budget+1)]
		length := bytes.IndexByte(name, 0)
		if length < 0 {
			length = len(name)
		}
		if budget -= length; budget < 0 {
			return errUnsafeHeader
		}
	}
	return nil
}

// PE

var peMachines = map[uint16]string{
	pe.IMAGE_FILE_MACHINE_I386:  "x86",
	pe.IMAGE_FILE_MACHINE_AMD64: "x86_64",
	pe.IMAGE_FILE_MACHINE_ARM:   "arm",
	pe.IMAGE_FILE_MACHINE_ARMNT: "arm",
	pe.IMAGE_FILE_MACHINE_ARM64: "aarch64",
}

// peHeaderOffset returns the position of the COFF header of a PE file.
func peHeaderOffset(data []byte) (int, bool) {
	if len(data) < 64 {
		return 0, false
	}
	offset := uint64(binary.LittleEndian.Uint32(data[60:]))
	if offset+24 > uint64(len(data)) || string(data[offset:offset+4]) != "PE\x00\x00" {
		return 0, false
	}
	return int(offset) + 4, true
}

// blankPE returns a copy of data without symbols, relocations and references to
// the string table, which this package does not need.
func blankPE(data []byte) ([]byte, error) {
	coff, ok := peHeaderOffset(data)
	if !ok {
		return nil, errUnsafeHeader
	}
	count := int(binary.LittleEndian.Uint16(data[coff+2:]))
	table := coff + 20 + int(binary.LittleEndian.Uint16(data[coff+16:]))
	if count > maxPESections || table+count*40 > len(data) {
		return nil, errUnsafeHeader
	}
	data = bytes.Clone(data)
	clear(data[coff+8 : coff+16]) // symbol table offset and size
	for i := range count {
		section := data[table+i*40:]
		if section[0] == '/' {
			section[0] = '_' // a name stored in the string table
		}
		clear(section[32:34]) // relocation count
	}
	return data, nil
}

func parsePE(data []byte) (*Binary, error) {
	blanked, err := blankPE(data)
	if err != nil {
		return nil, err
	}
	file, err := pe.NewFile(bytes.NewReader(blanked))
	if err != nil {
		return nil, fmt.Errorf("parsing PE: %s", cleanName(err.Error()))
	}
	result := &Binary{Format: "pe", Arch: peMachines[file.Machine], Bits: 32, Type: "exe"}
	if result.Arch == "" {
		result.Arch = fmt.Sprintf("0x%x", file.Machine)
	}
	if file.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		result.Type = "dll"
	}
	var imports pe.DataDirectory
	switch header := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		result.Entry = fmt.Sprintf("0x%x", header.AddressOfEntryPoint)
		imports = header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT]
	case *pe.OptionalHeader64:
		result.Bits = 64
		result.Entry = fmt.Sprintf("0x%x", header.AddressOfEntryPoint)
		imports = header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT]
	}
	for _, section := range file.Sections {
		result.addSection(section.Name, uint64(section.Size), slice(data, uint64(section.Offset), uint64(section.Size)))
	}
	if imports.VirtualAddress != 0 {
		result.readPEImports(file, data, imports.VirtualAddress)
	}
	return result, nil
}

func (b *Binary) readPEImports(file *pe.File, data []byte, address uint32) {
	// at returns the file content at a virtual address.
	at := func(address uint32) []byte {
		for _, section := range file.Sections {
			if address >= section.VirtualAddress && address-section.VirtualAddress < section.Size {
				return slice(data, uint64(section.Offset)+uint64(address-section.VirtualAddress), uint64(section.Size-(address-section.VirtualAddress)))
			}
		}
		return nil
	}
	little := binary.LittleEndian
	for table := at(address); len(table) >= 20 && len(b.Libraries) < maxReportedLibraries; table = table[20:] {
		lookup, name := little.Uint32(table), little.Uint32(table[12:])
		if name == 0 {
			return
		}
		if lookup == 0 {
			lookup = little.Uint32(table[16:])
		}
		library := cString(at(name), 0)
		if library == "" {
			return
		}
		b.Libraries = append(b.Libraries, library)

		size := b.Bits / 8
		for thunks := at(lookup); len(thunks) >= size && len(b.Imports) < maxReportedImports; thunks = thunks[size:] {
			value, ordinal := uint64(little.Uint32(thunks)), uint64(1)<<31
			if size == 8 {
				value, ordinal = little.Uint64(thunks), uint64(1)<<63
			}
			if value == 0 {
				break
			}
			if value&ordinal != 0 {
				b.Imports = append(b.Imports, fmt.Sprintf("%s:#%d", library, value&0xffff))
				continue
			}
			// Two bytes of hint come before the name.
			if symbol := cString(at(uint32(value)), 2); symbol != "" {
				b.Imports = append(b.Imports, library+":"+symbol)
			}
		}
	}
}

// Mach-O

// Load commands that blankMacho looks at.
const (
	machoSegment32 = 0x1
	machoSymtab    = 0x2
	machoDysymtab  = 0xb
	machoSegment64 = 0x19
	machoMain      = 0x80000028
	machoIgnored   = 0x7fffffff
)

func parseMacho(data []byte) (*Binary, error) {
	if binary.BigEndian.Uint32(data) != macho.MagicFat {
		return parseThinMacho(data)
	}
	if len(data) < 8 {
		return nil, errUnsafeHeader
	}
	count := binary.BigEndian.Uint32(data[4:])
	if count == 0 || count > maxFatArchs || len(data) < 8+int(count)*20 {
		return nil, errUnsafeHeader
	}
	offset, size := binary.BigEndian.Uint32(data[16:]), binary.BigEndian.Uint32(data[20:])
	result, err := parseThinMacho(slice(data, uint64(offset), uint64(size)))
	if err == nil && count > 1 {
		result.Notes = append(result.Notes, fmt.Sprintf("universal binary: only the first of %d architectures is described", count))
	}
	return result, err
}

func parseThinMacho(data []byte) (*Binary, error) {
	blanked, entry, err := blankMacho(data)
	if err != nil {
		return nil, err
	}
	file, err := macho.NewFile(bytes.NewReader(blanked))
	if err != nil {
		return nil, fmt.Errorf("parsing Mach-O: %s", cleanName(err.Error()))
	}
	result := &Binary{
		Format: "macho",
		Arch:   strings.ToLower(strings.TrimPrefix(file.Cpu.String(), "Cpu")),
		Bits:   32,
		Type:   strings.ToLower(file.Type.String()),
		Entry:  entry,
	}
	if file.Magic == macho.Magic64 {
		result.Bits = 64
	}
	for _, section := range file.Sections {
		result.addSection(section.Seg+","+section.Name, section.Size, slice(data, uint64(section.Offset), section.Size))
	}
	libraries, err := file.ImportedLibraries()
	if err == nil {
		for _, library := range libraries[:min(len(libraries), maxReportedLibraries)] {
			result.Libraries = append(result.Libraries, cleanName(library))
		}
	}
	return result, nil
}

// blankMacho returns a copy of data without symbol tables and relocations, and
// the entry point if there is one.
func blankMacho(data []byte) ([]byte, string, error) {
	if len(data) < 32 {
		return nil, "", errUnsafeHeader
	}
	var order binary.ByteOrder = binary.LittleEndian
	magic := order.Uint32(data)
	if magic != macho.Magic32 && magic != macho.Magic64 {
		order = binary.BigEndian
		magic = order.Uint32(data)
	}
	position := 28
	if magic == macho.Magic64 {
		position = 32
	} else if magic != macho.Magic32 {
		return nil, "", errUnsafeHeader
	}
	count := order.Uint32(data[16:])
	if count > maxMachoCommands {
		return nil, "", errUnsafeHeader
	}

	data = bytes.Clone(data)
	entry := ""
	for range count {
		if position+8 > len(data) {
			return nil, "", errUnsafeHeader
		}
		kind, size := order.Uint32(data[position:]), order.Uint32(data[position+4:])
		if size < 8 || uint64(size) > uint64(len(data)-position) {
			return nil, "", errUnsafeHeader
		}
		command := data[position : position+int(size)]
		switch kind {
		case machoSymtab, machoDysymtab:
			order.PutUint32(command, machoIgnored)
		case machoSegment32:
			for section := 56; section+68 <= len(command); section += 68 {
				order.PutUint32(command[section+52:], 0)
			}
		case machoSegment64:
			for section := 72; section+80 <= len(command); section += 80 {
				order.PutUint32(command[section+60:], 0)
			}
		case machoMain:
			if len(command) >= 16 {
				entry = fmt.Sprintf("0x%x", order.Uint64(command[8:]))
			}
		}
		position += int(size)
	}
	return data, entry, nil
}
