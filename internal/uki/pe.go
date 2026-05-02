// Package uki assembles a Unified Kernel Image (UKI) by appending PE32+
// sections to the systemd `linuxx64.efi.stub` binary that ships with
// Debian's systemd-boot-efi package. The stub, when loaded by UEFI, finds
// the embedded sections (.linux, .initrd, .cmdline, .osrel, .uname) and
// chain-loads the kernel with the recorded command line.
//
// The implementation is a small, self-contained PE32+ writer that performs
// exactly the operations required: reading the existing headers, finding
// the highest virtual and file-data addresses, appending one or more
// sections at appropriately aligned offsets, and updating
// NumberOfSections, SizeOfImage, and the section table.
package uki

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// PE32+ constants used here.
const (
	dosMagic            = 0x5A4D     // "MZ"
	peSignature         = 0x00004550 // "PE\0\0"
	pe32PlusMagic       = 0x20B
	imageScnCntInitData = 0x00000040
	imageScnMemRead     = 0x40000000
	defaultCharsRX      = imageScnCntInitData | imageScnMemRead
	sectionHeaderSize   = 40
)

// peFile describes the parsed layout of a PE32+ binary.
type peFile struct {
	raw                 []byte
	peHeaderOffset      uint32 // offset of "PE\0\0"
	coffHeaderOffset    uint32 // offset of COFF FileHeader (= peHeaderOffset+4)
	optionalHeaderOff   uint32 // offset of OptionalHeader (= coffHeaderOffset+20)
	sectionTableOff     uint32 // offset of first section header
	numberOfSections    uint16
	sizeOfOptionalHdr   uint16
	fileAlignment       uint32
	sectionAlignment    uint32
	sizeOfImage         uint32
	sizeOfHeaders       uint32
}

// parsePE reads the headers of a PE32+ image. It does not modify raw.
func parsePE(raw []byte) (*peFile, error) {
	if len(raw) < 64 {
		return nil, errors.New("uki: file too small for DOS header")
	}
	if binary.LittleEndian.Uint16(raw[0:2]) != dosMagic {
		return nil, errors.New("uki: not a PE binary (no MZ)")
	}
	peOff := binary.LittleEndian.Uint32(raw[60:64])
	if int(peOff)+24 > len(raw) {
		return nil, errors.New("uki: PE header offset past EOF")
	}
	if binary.LittleEndian.Uint32(raw[peOff:peOff+4]) != peSignature {
		return nil, errors.New("uki: bad PE signature")
	}
	coffOff := peOff + 4
	numberOfSections := binary.LittleEndian.Uint16(raw[coffOff+2 : coffOff+4])
	sizeOfOptionalHdr := binary.LittleEndian.Uint16(raw[coffOff+16 : coffOff+18])
	optOff := coffOff + 20
	if int(optOff)+int(sizeOfOptionalHdr) > len(raw) {
		return nil, errors.New("uki: optional header past EOF")
	}
	if binary.LittleEndian.Uint16(raw[optOff:optOff+2]) != pe32PlusMagic {
		return nil, errors.New("uki: not PE32+ (need 0x20B magic)")
	}
	// PE32+ optional header layout (relative to optOff):
	//   0   2  Magic
	//   2   1  MajorLinkerVersion
	//   3   1  MinorLinkerVersion
	//   4   4  SizeOfCode
	//   8   4  SizeOfInitializedData
	//  12   4  SizeOfUninitializedData
	//  16   4  AddressOfEntryPoint
	//  20   4  BaseOfCode
	//  24   8  ImageBase
	//  32   4  SectionAlignment
	//  36   4  FileAlignment
	//  ...
	//  56   4  SizeOfImage
	//  60   4  SizeOfHeaders
	sectionAlignment := binary.LittleEndian.Uint32(raw[optOff+32 : optOff+36])
	fileAlignment := binary.LittleEndian.Uint32(raw[optOff+36 : optOff+40])
	sizeOfImage := binary.LittleEndian.Uint32(raw[optOff+56 : optOff+60])
	sizeOfHeaders := binary.LittleEndian.Uint32(raw[optOff+60 : optOff+64])

	return &peFile{
		raw:                 raw,
		peHeaderOffset:      peOff,
		coffHeaderOffset:    coffOff,
		optionalHeaderOff:   optOff,
		sectionTableOff:     optOff + uint32(sizeOfOptionalHdr),
		numberOfSections:    numberOfSections,
		sizeOfOptionalHdr:   sizeOfOptionalHdr,
		fileAlignment:       fileAlignment,
		sectionAlignment:    sectionAlignment,
		sizeOfImage:         sizeOfImage,
		sizeOfHeaders:       sizeOfHeaders,
	}, nil
}

// sectionEntry is the parsed form of one IMAGE_SECTION_HEADER.
type sectionEntry struct {
	Name             [8]byte
	VirtualSize      uint32
	VirtualAddress   uint32
	SizeOfRawData    uint32
	PointerToRawData uint32
	Characteristics  uint32
}

// readSection returns the n-th existing section header.
func (p *peFile) readSection(n uint16) sectionEntry {
	off := p.sectionTableOff + uint32(n)*sectionHeaderSize
	var s sectionEntry
	copy(s.Name[:], p.raw[off:off+8])
	s.VirtualSize = binary.LittleEndian.Uint32(p.raw[off+8 : off+12])
	s.VirtualAddress = binary.LittleEndian.Uint32(p.raw[off+12 : off+16])
	s.SizeOfRawData = binary.LittleEndian.Uint32(p.raw[off+16 : off+20])
	s.PointerToRawData = binary.LittleEndian.Uint32(p.raw[off+20 : off+24])
	s.Characteristics = binary.LittleEndian.Uint32(p.raw[off+36 : off+40])
	return s
}

// maxVAEnd returns the next aligned virtual address after the last existing
// section.
func (p *peFile) maxVAEnd() uint32 {
	var maxEnd uint32
	for i := uint16(0); i < p.numberOfSections; i++ {
		s := p.readSection(i)
		end := s.VirtualAddress + s.VirtualSize
		if end > maxEnd {
			maxEnd = end
		}
	}
	return alignUp(maxEnd, p.sectionAlignment)
}

// maxRawEnd returns the next aligned file offset after the last existing
// section's raw data.
func (p *peFile) maxRawEnd() uint32 {
	var maxEnd uint32
	for i := uint16(0); i < p.numberOfSections; i++ {
		s := p.readSection(i)
		end := s.PointerToRawData + s.SizeOfRawData
		if end > maxEnd {
			maxEnd = end
		}
	}
	if maxEnd == 0 {
		// No existing sections. Place data immediately after headers.
		maxEnd = p.sizeOfHeaders
	}
	return alignUp(maxEnd, p.fileAlignment)
}

// alignUp returns x rounded up to the nearest multiple of a.
func alignUp(x, a uint32) uint32 {
	if a == 0 {
		return x
	}
	return ((x + a - 1) / a) * a
}

// nameToBytes truncates / NUL-pads a section name to 8 bytes.
func nameToBytes(name string) ([8]byte, error) {
	var out [8]byte
	if len(name) > 8 {
		return out, fmt.Errorf("uki: section name %q exceeds 8 bytes", name)
	}
	copy(out[:], []byte(name))
	return out, nil
}
