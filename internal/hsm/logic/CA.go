package logic

import (
	"fmt"
	"slices"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

const caPinFieldsMinLen = pinLengthFieldLen + pinBlockHexLen + pinFormatCodeLen*2

// ExecuteCA translates a PIN block encrypted under a TPK to one encrypted under
// a ZPK or BDK under Variant LMK.
func ExecuteCA(input []byte) ([]byte, error) {
	logInfo("CA: Starting PIN block translation.")
	logDebug(fmt.Sprintf("CA: Input length: %d, hex: %x", len(input), input))

	srcClear, data, err := readTaggedLMKKey("CA", input, "002")
	if err != nil {
		return nil, err
	}

	dstKeyType, data, err := parseCADestinationKeyType(data)
	if err != nil {
		return nil, err
	}

	dstClear, data, err := readTaggedLMKKey("CA", data, dstKeyType)
	if err != nil {
		return nil, err
	}

	if !cryptoutils.CheckKeyParity(srcClear) {
		logError("CA: Source key parity check failed")

		return nil, errorcodes.Err10
	}

	if !cryptoutils.CheckKeyParity(dstClear) {
		logError("CA: Destination key parity check failed")

		return nil, errorcodes.Err11
	}

	if len(data) < caPinFieldsMinLen {
		logError("CA: Insufficient data for PIN block fields")

		return nil, errorcodes.Err15
	}

	data = data[pinLengthFieldLen:] // skip max PIN length field
	pinHex := string(data[:pinBlockHexLen])
	data = data[pinBlockHexLen:]

	fmtSrc := string(data[:pinFormatCodeLen])
	fmtDst := string(data[pinFormatCodeLen : pinFormatCodeLen*2])
	data = data[pinFormatCodeLen*2:]

	srcFormat, err := pinblock.ParseThalesFormat(fmtSrc)
	if err != nil {
		logError("CA: Invalid source format code: " + fmtSrc)

		return nil, errorcodes.Err23
	}

	dstFormat, err := pinblock.ParseThalesFormat(fmtDst)
	if err != nil {
		logError("CA: Invalid destination format code: " + fmtDst)

		return nil, errorcodes.Err23
	}

	extra, err := parsePinBlockExtraData("CA", srcFormat, dstFormat, data)
	if err != nil {
		return nil, err
	}

	clearPin, out, err := translatePinBlock("CA", srcClear, dstClear, pinHex, srcFormat, dstFormat, extra)
	if err != nil {
		return nil, err
	}

	pinLen := []byte(fmt.Sprintf("%02d", len(clearPin)))
	resp := slices.Concat([]byte("CB00"), pinLen, cryptoutils.Raw2B(out), []byte(fmtDst))
	logDebug(fmt.Sprintf("CA: Final response: %s", string(resp)))

	return resp, nil
}

func parseCADestinationKeyType(data []byte) (string, []byte, error) {
	if len(data) < 1 {
		logError("CA: Missing destination key")

		return "", nil, errorcodes.Err15
	}

	switch data[0] {
	case '*':
		return "009", data[1:], nil
	case '~':
		return "609", data[1:], nil
	default:
		return "001", data, nil
	}
}
