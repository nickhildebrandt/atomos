package uki

import (
	"encoding/binary"
	"fmt"
)

// Section is one named PE section to append to the stub.
type Section struct {
	Name string // <= 8 ASCII bytes
	Data []byte
}

// AppendSections returns a new PE32+ binary that is stub with the given
// sections appended. The function never mutates stub.
//
// Layout choices:
//   - VirtualAddress for each new section starts at the next SectionAlignment
//     boundary after all existing sections.
//   - PointerToRawData for each new section starts at the next FileAlignment
//     boundary after all existing sections' raw data.
//   - SizeOfImage is recomputed as the new highest VA end, rounded to
//     SectionAlignment.
//   - NumberOfSections is incremented accordingly.
//
// The function returns an error if the new section table would not fit
// inside SizeOfHeaders (the stub leaves headroom for ~16 sections; we error
// loudly if it does not).
func AppendSections(stub []byte, sections []Section) ([]byte, error) {
	if len(sections) == 0 {
		out := make([]byte, len(stub))
		copy(out, stub)
		return out, nil
	}

	src, err := parsePE(stub)
	if err != nil {
		return nil, err
	}

	// Verify there is room in SizeOfHeaders for the new section table entries.
	tableEndAfter := src.sectionTableOff +
		uint32(src.numberOfSections+uint16(len(sections)))*sectionHeaderSize
	if tableEndAfter > src.sizeOfHeaders {
		return nil, fmt.Errorf(
			"uki: stub has insufficient header padding for %d new sections (table ends at %d, SizeOfHeaders=%d)",
			len(sections), tableEndAfter, src.sizeOfHeaders)
	}

	// Compute placement.
	nextVA := src.maxVAEnd()
	nextRaw := src.maxRawEnd()

	// Output starts as a copy of the stub (we will overwrite parts).
	out := make([]byte, len(stub))
	copy(out, stub)

	for i, sec := range sections {
		nameBytes, err := nameToBytes(sec.Name)
		if err != nil {
			return nil, err
		}
		dataLen := uint32(len(sec.Data))
		rawSize := alignUp(dataLen, src.fileAlignment)

		// Write the section header into the table.
		hdrOff := src.sectionTableOff + uint32(int(src.numberOfSections)+i)*sectionHeaderSize
		copy(out[hdrOff:hdrOff+8], nameBytes[:])
		binary.LittleEndian.PutUint32(out[hdrOff+8:hdrOff+12], dataLen)         // VirtualSize
		binary.LittleEndian.PutUint32(out[hdrOff+12:hdrOff+16], nextVA)         // VirtualAddress
		binary.LittleEndian.PutUint32(out[hdrOff+16:hdrOff+20], rawSize)        // SizeOfRawData
		binary.LittleEndian.PutUint32(out[hdrOff+20:hdrOff+24], nextRaw)        // PointerToRawData
		binary.LittleEndian.PutUint32(out[hdrOff+24:hdrOff+28], 0)              // PointerToRelocations
		binary.LittleEndian.PutUint32(out[hdrOff+28:hdrOff+32], 0)              // PointerToLinenumbers
		binary.LittleEndian.PutUint16(out[hdrOff+32:hdrOff+34], 0)              // NumberOfRelocations
		binary.LittleEndian.PutUint16(out[hdrOff+34:hdrOff+36], 0)              // NumberOfLinenumbers
		binary.LittleEndian.PutUint32(out[hdrOff+36:hdrOff+40], defaultCharsRX) // Characteristics

		// Extend the output slice to accommodate aligned raw data.
		if int(nextRaw+rawSize) > len(out) {
			out = append(out, make([]byte, int(nextRaw+rawSize)-len(out))...)
		}
		copy(out[nextRaw:nextRaw+dataLen], sec.Data)
		// Tail zero-pad already handled by the append above.

		nextVA = alignUp(nextVA+dataLen, src.sectionAlignment)
		nextRaw += rawSize
	}

	// Update NumberOfSections in the COFF File Header.
	binary.LittleEndian.PutUint16(
		out[src.coffHeaderOffset+2:src.coffHeaderOffset+4],
		src.numberOfSections+uint16(len(sections)),
	)

	// Update SizeOfImage in the optional header (offset 56 within optional).
	binary.LittleEndian.PutUint32(
		out[src.optionalHeaderOff+56:src.optionalHeaderOff+60],
		nextVA,
	)

	return out, nil
}
