package analysis

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The samples below are built from scratch: valid headers around filler bytes,
// with no program in them.

func pack(t *testing.T, order binary.ByteOrder, values ...any) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, value := range values {
		require.NoError(t, binary.Write(&out, order, value))
	}
	return out.Bytes()
}

// syntheticELF returns a 64-bit ELF file and the position of its section
// headers. names is added to the section name table.
func syntheticELF(t *testing.T, names string) ([]byte, int) {
	t.Helper()
	little := binary.LittleEndian
	contents := [][]byte{
		nil,
		bytes.Repeat([]byte{0x90}, 64),
		[]byte("\x00libc.so.6\x00connect\x00"),
		pack(t, little, elf.Sym64{}, elf.Sym64{Name: 11}),
		pack(t, little, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: 1}, elf.Dyn64{}),
		[]byte("\x00.text\x00.dynstr\x00.dynsym\x00.dynamic\x00.shstrtab\x00" + names),
	}
	headers := []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_PROGBITS)},
		{Name: 7, Type: uint32(elf.SHT_STRTAB)},
		{Name: 15, Type: uint32(elf.SHT_DYNSYM), Link: 2, Entsize: 24},
		{Name: 23, Type: uint32(elf.SHT_DYNAMIC), Link: 2, Entsize: 16},
		{Name: 32, Type: uint32(elf.SHT_STRTAB)},
	}
	var body []byte
	for i, content := range contents {
		headers[i].Off = uint64(64 + len(body))
		headers[i].Size = uint64(len(content))
		body = append(body, content...)
	}
	header := elf.Header64{
		Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1, Entry: 0x401000,
		Shoff: uint64(64 + len(body)), Ehsize: 64, Shentsize: 64, Shnum: uint16(len(headers)), Shstrndx: 5,
	}
	copy(header.Ident[:], []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1})
	data := append(pack(t, little, header), body...)
	return append(data, pack(t, little, headers)...), 64 + len(body)
}

func syntheticPE(t *testing.T) []byte {
	t.Helper()
	const base = 0x2000
	imports := make([]byte, 128)
	little := binary.LittleEndian
	little.PutUint32(imports, base+40)      // lookup table
	little.PutUint32(imports[12:], base+80) // library name
	little.PutUint64(imports[40:], base+64)
	little.PutUint64(imports[48:], 1<<63|7)
	copy(imports[66:], "WinExec")
	copy(imports[80:], "KERNEL32.dll")

	dos := make([]byte, 64)
	copy(dos, "MZ")
	little.PutUint32(dos[60:], 64)
	optional := pe.OptionalHeader64{Magic: 0x20b, AddressOfEntryPoint: 0x1000, NumberOfRvaAndSizes: 16}
	optional.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = pe.DataDirectory{VirtualAddress: base, Size: 40}
	section := pe.SectionHeader32{VirtualSize: 128, VirtualAddress: base, SizeOfRawData: 128, PointerToRawData: 512}
	copy(section.Name[:], ".idata")
	data := append(dos, "PE\x00\x00"...)
	data = append(data, pack(t, little,
		pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1, SizeOfOptionalHeader: uint16(binary.Size(optional)), Characteristics: pe.IMAGE_FILE_DLL},
		optional, section)...)
	return append(append(data, make([]byte, 512-len(data))...), imports...)
}

func syntheticMacho(t *testing.T) []byte {
	t.Helper()
	segment := macho.Segment64{Cmd: macho.LoadCmdSegment64, Len: 72 + 80, Nsect: 1, Offset: 512, Filesz: 64}
	copy(segment.Name[:], "__TEXT")
	section := macho.Section64{Size: 64, Offset: 512, Nreloc: 1 << 30}
	copy(section.Name[:], "__text")
	copy(section.Seg[:], "__TEXT")
	name := make([]byte, 32)
	copy(name, "/usr/lib/libSystem.B.dylib")
	commands := pack(t, binary.LittleEndian,
		segment, section,
		macho.DylibCmd{Cmd: macho.LoadCmdDylib, Len: 24 + 32, Name: 24}, name,
		uint32(machoSymtab), uint32(24), [4]uint32{0xffffff, 0xffffffff, 0xffffff, 0xffffffff},
		uint32(machoMain), uint32(24), uint64(0x1000), uint64(0),
	)
	header := pack(t, binary.LittleEndian, macho.FileHeader{
		Magic: macho.Magic64, Cpu: macho.CpuAmd64, Type: macho.TypeExec, Ncmd: 4, Cmdsz: uint32(len(commands)),
	}, uint32(0))
	data := append(header, commands...)
	return append(append(data, make([]byte, 512-len(data))...), bytes.Repeat([]byte{0x90}, 64)...)
}

func parse(t *testing.T, data []byte) (*Binary, error) {
	t.Helper()
	return parseBinary(detectType(data).Type, data)
}

func TestParseELF(t *testing.T) {
	data, _ := syntheticELF(t, "")
	assert.Equal(t, "elf", detectType(data).Type)
	got, err := parse(t, data)
	require.NoError(t, err)
	assert.Equal(t, "x86_64", got.Arch)
	assert.Equal(t, 64, got.Bits)
	assert.Equal(t, "exec", got.Type)
	assert.Equal(t, "0x401000", got.Entry)
	assert.Equal(t, []string{"libc.so.6"}, got.Libraries)
	assert.Equal(t, []string{"connect"}, got.Imports)
	require.Len(t, got.Sections, 5)
	assert.Equal(t, Section{Name: ".text", Size: 64, Entropy: 0}, got.Sections[0])
	assert.Positive(t, got.Sections[1].Entropy)
}

func TestParseELF_RejectsCraftedHeaders(t *testing.T) {
	order := binary.LittleEndian
	for name, craft := range map[string]func(data []byte, headers int){
		"compressed name table": func(data []byte, headers int) {
			order.PutUint64(data[headers+5*64+8:], uint64(elf.SHF_COMPRESSED))
		},
		"too many sections":   func(data []byte, _ int) { order.PutUint16(data[60:], 0xffff) },
		"headers outside":     func(data []byte, _ int) { order.PutUint64(data[40:], 1<<62) },
		"no name table":       func(data []byte, _ int) { order.PutUint16(data[62:], 77) },
		"small section entry": func(data []byte, _ int) { order.PutUint16(data[58:], 1) },
	} {
		t.Run(name, func(t *testing.T) {
			data, headers := syntheticELF(t, "")
			craft(data, headers)
			got, err := parse(t, data)
			assert.ErrorIs(t, err, errUnsafeHeader)
			assert.Nil(t, got)
		})
	}
	t.Run("overlapping long names", func(t *testing.T) {
		data, headers := syntheticELF(t, strings.Repeat("A", maxNamesBytes/2+1))
		for i := 1; i < 4; i++ {
			order.PutUint32(data[headers+i*64:], 42)
		}
		_, err := parse(t, data)
		assert.ErrorIs(t, err, errUnsafeHeader)
	})
}

func TestParseELF_WithoutSections(t *testing.T) {
	data, _ := syntheticELF(t, "")
	clear(data[40:48])
	clear(data[60:64])
	got, err := parse(t, data)
	require.NoError(t, err)
	assert.Contains(t, got.Notes, "no section headers")
}

func TestParsePE(t *testing.T) {
	data := syntheticPE(t)
	assert.Equal(t, "pe", detectType(data).Type)
	got, err := parse(t, data)
	require.NoError(t, err)
	assert.Equal(t, "x86_64", got.Arch)
	assert.Equal(t, 64, got.Bits)
	assert.Equal(t, "dll", got.Type)
	assert.Equal(t, "0x1000", got.Entry)
	assert.Equal(t, []string{"KERNEL32.dll"}, got.Libraries)
	assert.Equal(t, []string{"KERNEL32.dll:WinExec", "KERNEL32.dll:#7"}, got.Imports)
	require.Len(t, got.Sections, 1)
	assert.Equal(t, ".idata", got.Sections[0].Name)
}

func TestParsePE_CraftedTables(t *testing.T) {
	data := syntheticPE(t)
	// A symbol table of 4 GiB is ignored.
	binary.LittleEndian.PutUint32(data[68+8:], 16)
	binary.LittleEndian.PutUint32(data[68+12:], 0xffffffff)
	_, err := parse(t, data)
	assert.NoError(t, err)

	binary.LittleEndian.PutUint16(data[68+2:], 0xffff)
	_, err = parse(t, data)
	assert.ErrorIs(t, err, errUnsafeHeader)
}

func TestParseMacho(t *testing.T) {
	data := syntheticMacho(t)
	assert.Equal(t, "macho", detectType(data).Type)
	got, err := parse(t, data)
	require.NoError(t, err)
	assert.Equal(t, "amd64", got.Arch)
	assert.Equal(t, 64, got.Bits)
	assert.Equal(t, "exec", got.Type)
	assert.Equal(t, "0x1000", got.Entry)
	assert.Equal(t, []string{"/usr/lib/libSystem.B.dylib"}, got.Libraries)
	require.Len(t, got.Sections, 1)
	assert.Equal(t, "__TEXT,__text", got.Sections[0].Name)

	fat := pack(t, binary.BigEndian, macho.MagicFat, uint32(2), [10]uint32{uint32(macho.CpuAmd64), 3, 48, uint32(len(data))})
	fat = append(fat, data...)
	assert.Equal(t, "Mach-O universal binary", detectType(fat).Description)
	got, err = parse(t, fat)
	require.NoError(t, err)
	assert.Equal(t, "amd64", got.Arch)
	assert.Len(t, got.Notes, 1)

	binary.LittleEndian.PutUint32(data[16:], 0xffffffff)
	_, err = parse(t, data)
	assert.ErrorIs(t, err, errUnsafeHeader)
}

// Damaged files must end in an error, never in a panic.
func TestParseBinary_Truncated(t *testing.T) {
	elfData, _ := syntheticELF(t, "")
	for _, data := range [][]byte{elfData, syntheticPE(t), syntheticMacho(t)} {
		for length := range len(data) {
			_, _ = parseBinary(detectType(data[:length]).Type, data[:length])
			_, _ = parseBinary(detectType(data).Type, data[:length])
		}
	}
	got, err := parseBinary("text", []byte("text"))
	assert.NoError(t, err)
	assert.Nil(t, got)
}
