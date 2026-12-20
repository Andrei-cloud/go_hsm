package keyblocklmk

import (
	"fmt"
	"strconv"
)

const (
	optBlockTagLen    = 2    // 2-byte ASCII optional block identifier
	optBlockHeaderLen = 4    // 2-byte ASCII Tag + 2-byte uppercase ASCII hex total length
	optBlockMaxLen    = 0xFF // Maximum single-byte hex length field (255 bytes total)
)

// OptionalBlock represents a Thales/TR-31 optional header block (Tag + 2H Length + Value).
// Tag is a 2-character ASCII identifier and Value is the optional block data.
type OptionalBlock struct {
	Tag   string
	Value []byte
}

// MarshalBytes returns the Thales/TR-31 ASCII encoding of the OptionalBlock:
// 2-byte ASCII Tag, 2 uppercase ASCII hex digits giving total block length (4 + len(Value)),
// followed by Value.
func (o OptionalBlock) MarshalBytes() ([]byte, error) {
	if len(o.Tag) != optBlockTagLen {
		return nil, fmt.Errorf("%w: optional block tag must be %d bytes, got %q", ErrKeyBlockFormat, optBlockTagLen, o.Tag)
	}

	totalLen := optBlockHeaderLen + len(o.Value)
	if totalLen > optBlockMaxLen {
		return nil, fmt.Errorf(
			"%w: optional block %q length %d exceeds %d",
			ErrKeyBlockFormat,
			o.Tag,
			totalLen,
			optBlockMaxLen,
		)
	}

	buf := make([]byte, 0, totalLen)
	buf = append(buf, o.Tag...)
	buf = fmt.Appendf(buf, "%02X", totalLen)
	buf = append(buf, o.Value...)

	return buf, nil
}

// Marshal returns the Thales/TR-31 encoding of the OptionalBlock, or nil if invalid.
func (o OptionalBlock) Marshal() []byte {
	buf, err := o.MarshalBytes()
	if err != nil {
		return nil
	}

	return buf
}

// ParseOptionalBlocks parses count Thales/TR-31 optional header blocks from the start of data.
// It returns the parsed blocks and total number of bytes consumed.
func ParseOptionalBlocks(data []byte, count int) ([]OptionalBlock, int, error) {
	if count == 0 {
		return nil, 0, nil
	}

	blocks := make([]OptionalBlock, 0, count)
	offset := 0

	for range count {
		if offset+optBlockHeaderLen > len(data) {
			return nil, 0, fmt.Errorf("%w: truncated optional block header", ErrKeyBlockFormat)
		}

		tag := string(data[offset : offset+2])
		lenHex := string(data[offset+2 : offset+optBlockHeaderLen])

		totalLen64, err := strconv.ParseInt(lenHex, 16, 32)
		if err != nil || totalLen64 < optBlockHeaderLen {
			return nil, 0, fmt.Errorf("%w: invalid optional block length %q", ErrKeyBlockFormat, lenHex)
		}

		totalLen := int(totalLen64)
		if offset+totalLen > len(data) {
			return nil, 0, fmt.Errorf("%w: optional block extends beyond key block", ErrKeyBlockFormat)
		}

		valLen := totalLen - optBlockHeaderLen
		val := make([]byte, valLen)
		copy(val, data[offset+optBlockHeaderLen:offset+totalLen])

		blocks = append(blocks, OptionalBlock{
			Tag:   tag,
			Value: val,
		})

		offset += totalLen
	}

	return blocks, offset, nil
}
