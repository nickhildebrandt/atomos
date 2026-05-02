package uki

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// makeStubFixture builds a minimal valid PE32+ binary suitable for unit
// tests. The stub has a single executable section, a SizeOfHeaders that
// leaves room for several extra section table entries, and proper
// alignment values.
func makeStubFixture(t *testing.T) []byte {
	t.Helper()
	const (
		fileAlign = 0x200
		secAlign  = 0x1000
		hdrSize   = 0x400
	)
	buf := make([]byte, hdrSize)

	// DOS header.
	binary.LittleEndian.PutUint16(buf[0:2], dosMagic) // "MZ"
	const peOff = 0x80
	binary.LittleEndian.PutUint32(buf[60:64], peOff)

	// PE signature.
	binary.LittleEndian.PutUint32(buf[peOff:peOff+4], peSignature)

	// COFF FileHeader (20 bytes) at peOff+4.
	coff := peOff + 4
	binary.LittleEndian.PutUint16(buf[coff+0:coff+2], 0x8664)        // Machine x64
	binary.LittleEndian.PutUint16(buf[coff+2:coff+4], 1)              // NumberOfSections
	binary.LittleEndian.PutUint32(buf[coff+4:coff+8], 0)              // TimeDateStamp
	binary.LittleEndian.PutUint32(buf[coff+8:coff+12], 0)             // PtrToSymTbl
	binary.LittleEndian.PutUint32(buf[coff+12:coff+16], 0)            // NumberOfSymbols
	binary.LittleEndian.PutUint16(buf[coff+16:coff+18], 0xF0)         // SizeOfOptionalHeader (PE32+ standard 240)
	binary.LittleEndian.PutUint16(buf[coff+18:coff+20], 0x2022)       // Characteristics

	// Optional header (PE32+) at coff+20. Fill the fields we need.
	opt := coff + 20
	binary.LittleEndian.PutUint16(buf[opt:opt+2], pe32PlusMagic)
	binary.LittleEndian.PutUint32(buf[opt+32:opt+36], secAlign)
	binary.LittleEndian.PutUint32(buf[opt+36:opt+40], fileAlign)

	// One initial section: ".text" at VA=0x1000, raw at hdrSize, size 0x100.
	binary.LittleEndian.PutUint32(buf[opt+56:opt+60], secAlign+secAlign) // SizeOfImage
	binary.LittleEndian.PutUint32(buf[opt+60:opt+64], hdrSize)            // SizeOfHeaders
	binary.LittleEndian.PutUint32(buf[opt+108:opt+112], 16)               // NumberOfRvaAndSizes

	// Section table starts at opt + sizeOfOptionalHeader.
	st := opt + 0xF0
	var name [8]byte
	copy(name[:], ".text")
	copy(buf[st:st+8], name[:])
	binary.LittleEndian.PutUint32(buf[st+8:st+12], 0x100)               // VirtualSize
	binary.LittleEndian.PutUint32(buf[st+12:st+16], secAlign)           // VirtualAddress
	binary.LittleEndian.PutUint32(buf[st+16:st+20], fileAlign)          // SizeOfRawData
	binary.LittleEndian.PutUint32(buf[st+20:st+24], hdrSize)            // PointerToRawData
	binary.LittleEndian.PutUint32(buf[st+36:st+40], defaultCharsRX)     // Characteristics

	// Provide raw data for the first section.
	buf = append(buf, make([]byte, fileAlign)...)
	return buf
}

func TestParsePE_ReadsBasics(t *testing.T) {
	stub := makeStubFixture(t)
	p, err := parsePE(stub)
	require.NoError(t, err)
	require.EqualValues(t, 1, p.numberOfSections)
	require.EqualValues(t, 0x200, p.fileAlignment)
	require.EqualValues(t, 0x1000, p.sectionAlignment)
}

func TestAppendSections_RoundTrip(t *testing.T) {
	stub := makeStubFixture(t)
	out, err := AppendSections(stub, []Section{
		{Name: ".osrel", Data: []byte("ID=test\n")},
		{Name: ".cmdline", Data: []byte("rw quiet")},
	})
	require.NoError(t, err)

	f, err := pe.NewFile(bytes.NewReader(out))
	require.NoError(t, err)
	defer f.Close()
	names := map[string]bool{}
	for _, s := range f.Sections {
		names[s.Name] = true
	}
	require.True(t, names[".text"])
	require.True(t, names[".osrel"])
	require.True(t, names[".cmdline"])
}

func TestAppendSections_DataPreserved(t *testing.T) {
	stub := makeStubFixture(t)
	body := []byte("Linus says hello")
	out, err := AppendSections(stub, []Section{{Name: ".uname", Data: body}})
	require.NoError(t, err)
	f, err := pe.NewFile(bytes.NewReader(out))
	require.NoError(t, err)
	defer f.Close()
	for _, s := range f.Sections {
		if s.Name == ".uname" {
			rd, err := s.Open(), error(nil)
			require.NoError(t, err)
			got, err := io.ReadAll(rd)
			require.NoError(t, err)
			require.Equal(t, body, got[:len(body)])
			return
		}
	}
	t.Fatal(".uname section not found")
}

func TestAppendSections_NoRoom(t *testing.T) {
	// Forge a stub whose SizeOfHeaders leaves no room.
	stub := makeStubFixture(t)
	// Set SizeOfHeaders to exactly fit the existing one section.
	p, _ := parsePE(stub)
	tightHeaders := p.sectionTableOff + uint32(p.numberOfSections)*sectionHeaderSize
	binary.LittleEndian.PutUint32(stub[p.optionalHeaderOff+60:p.optionalHeaderOff+64], tightHeaders)
	_, err := AppendSections(stub, []Section{{Name: ".x", Data: []byte("hi")}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "insufficient header padding")
}

func TestNameToBytes_TooLong(t *testing.T) {
	_, err := nameToBytes("toomanychars")
	require.Error(t, err)
}

func TestNullTerm(t *testing.T) {
	require.Equal(t, []byte{1, 2, 0}, nullTerm([]byte{1, 2}))
	require.Equal(t, []byte{1, 0}, nullTerm([]byte{1, 0}))
}

func TestDiscoverKernel_VersionedName(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "boot"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "boot/vmlinuz-6.1.0-test"), []byte("ELF"), 0o644))
	path, ver, err := discoverKernel(root)
	require.NoError(t, err)
	require.Equal(t, "6.1.0-test", ver)
	require.Contains(t, path, "vmlinuz-6.1.0-test")
}

func TestDiscoverKernel_BareNameNeedsModules(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "boot"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "boot/vmlinuz"), []byte("ELF"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "lib/modules/6.5.0"), 0o755))
	_, ver, err := discoverKernel(root)
	require.NoError(t, err)
	require.Equal(t, "6.5.0", ver)
}

func TestBuildOpts_Validate(t *testing.T) {
	require.Error(t, BuildOpts{}.validate())
	require.Error(t, BuildOpts{RootfsDir: "/x"}.validate())
	require.Error(t, BuildOpts{RootfsDir: "/x", InitramfsPath: "/y"}.validate())
	require.NoError(t, BuildOpts{RootfsDir: "/x", InitramfsPath: "/y", OutputPath: "/z"}.validate())
}
