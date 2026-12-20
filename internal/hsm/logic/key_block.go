package logic

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/moov-io/tr31/pkg/tr31"
)

const (
	// keyBlockScheme marks a key that travels as an ANSI X9 TR-31 key block
	// under the ZMK.
	keyBlockScheme = 'R'
	// keyBlockHeaderLength is the version letter and the four-digit length that
	// open every TR-31 block.
	keyBlockHeaderLength = 5
	// keyBlockFixedHeaderLength is a TR-31 header with no optional blocks,
	// the only kind sealKeyBlock makes.
	keyBlockFixedHeaderLength = 16
	// keyBlockVersion is the block version for a TDES ZMK: B, with key
	// derivation (version A is deprecated).
	keyBlockVersion = tr31.TR31_VERSION_B
)

// keyBlockUsageFor is the TR-31 key usage a key of keyType is sent with, and
// the usages a received block may carry to be taken in as keyType. It is a
// switch, not a package-level map: plugins are instantiated without running
// package initialisers, so a map TinyGo can't build at compile time would be
// empty there.
func keyBlockUsageFor(keyType string) (string, []string, bool) {
	switch keyType {
	case "000": // ZMK: key encryption or wrapping
		return "K0", []string{"K0"}, true
	case "001": // ZPK: PIN encryption
		return "P0", []string{"P0"}, true
	case "003", "008": // TAK, ZAK: MAC
		return "M3", []string{"M0", "M1", "M3"}, true
	default:
		return "", nil, false
	}
}

// modeOfUseFor is the mode of use a key with usage is sent with, and the modes
// a received block may carry: a MAC key generates and verifies (C), or only
// one of the two; a PIN or key-encryption key encrypts and decrypts (B), or
// only one of the two.
func modeOfUseFor(usage string) (string, []string) {
	if usage[0] == 'M' {
		return "C", []string{"C", "G", "V"}
	}

	return "B", []string{"B", "D", "E"}
}

// readKeyBlock reads a key block under the ZMK: 'R', then the block, whose
// length is its own characters 2 to 5. It returns the block and what follows.
func readKeyBlock(cmd string, data []byte) (string, []byte, error) {
	if len(data) < 1+keyBlockHeaderLength || data[0] != keyBlockScheme {
		logError(cmd + ": key block too short")
		return "", nil, errorcodes.Err83
	}

	length, err := strconv.Atoi(string(data[2 : 1+keyBlockHeaderLength]))
	if err != nil || length < keyBlockHeaderLength || len(data) < 1+length {
		logError(cmd + ": key block length doesn't hold")
		return "", nil, errorcodes.Err83
	}

	return string(data[1 : 1+length]), data[1+length:], nil
}

// unwrapTR31KeyBlock unwraps a TR-31 block under clear ZMK and returns the clear key and header.
func unwrapTR31KeyBlock(cmd string, zmk []byte, block string) ([]byte, *tr31.Header, error) {
	keyBlock, err := tr31.NewKeyBlock(zmk, nil)
	if err != nil {
		logError(cmd + ": ZMK can't open a key block")

		return nil, nil, errorcodes.Err83
	}

	key, err := keyBlock.Unwrap(block)
	if err != nil {
		var blockErr *tr31.KeyBlockError
		if errors.As(err, &blockErr) && blockErr.Message == tr31.BlockErrorMacNotMatched {
			logError(cmd + ": key block authentication failure")

			return nil, nil, errorcodes.ErrA4
		}

		logError(cmd + ": key block format error")

		return nil, nil, errorcodes.Err83
	}

	return key, keyBlock.GetHeader(), nil
}

// openKeyBlock opens block under the clear ZMK and checks that it may be
// taken in as a key of keyType: its key usage, its algorithm and its mode of
// use. It returns the clear key.
func openKeyBlock(cmd string, zmk []byte, block, keyType string) ([]byte, error) {
	key, _, err := openKeyBlockForType(cmd, zmk, block, keyType)

	return key, err
}

// openKeyBlockForType unwraps a TR-31 block and validates its attributes against keyType
// (when keyType != "FFF") or general Thales Key-Block rules (when keyType == "FFF").
func openKeyBlockForType(cmd string, zmk []byte, block, keyType string) ([]byte, KeyBlockHeader, error) {
	if keyType == kbKeyTypeKeyBlock {
		return openKeyBlockWithHeader(cmd, zmk, block)
	}

	_, accept, ok := keyBlockUsageFor(keyType)
	if !ok {
		logError(cmd + ": key type can't travel in a key block")

		return nil, KeyBlockHeader{}, errorcodes.Err04
	}

	key, header, err := unwrapTR31KeyBlock(cmd, zmk, block)
	if err != nil {
		return nil, KeyBlockHeader{}, err
	}

	if !slices.Contains(accept, header.KeyUsage) {
		logError(cmd + ": key block usage doesn't fit the key type")

		return nil, KeyBlockHeader{}, errorcodes.ErrA6
	}

	if header.Algorithm != tr31.ENC_ALGORITHM_TRIPLE_DES {
		logError(cmd + ": key block algorithm isn't TDES")

		return nil, KeyBlockHeader{}, errorcodes.ErrA7
	}

	if _, modes := modeOfUseFor(header.KeyUsage); !slices.Contains(modes, header.ModeOfUse) {
		logError(cmd + ": key block mode of use doesn't fit its usage")

		return nil, KeyBlockHeader{}, errorcodes.ErrA8
	}

	kbHdr, err := tr31HeaderToKeyBlockHeader(cmd, header)
	if err != nil {
		return nil, KeyBlockHeader{}, err
	}

	return key, kbHdr, nil
}

// openKeyBlockWithHeader unwraps a TR-31 block under clear ZMK without a variant key type,
// validating its header fields against Thales payShield Key-Block attribute rules.
func openKeyBlockWithHeader(cmd string, zmk []byte, block string) ([]byte, KeyBlockHeader, error) {
	key, header, err := unwrapTR31KeyBlock(cmd, zmk, block)
	if err != nil {
		return nil, KeyBlockHeader{}, err
	}

	kbHdr, err := tr31HeaderToKeyBlockHeader(cmd, header)
	if err != nil {
		return nil, KeyBlockHeader{}, err
	}

	return key, kbHdr, nil
}

func tr31HeaderToKeyBlockHeader(cmd string, header *tr31.Header) (KeyBlockHeader, error) {
	if !isValidThalesKeyUsage(header.KeyUsage) {
		logError(cmd + ": unsupported TR-31 key usage " + header.KeyUsage)

		return KeyBlockHeader{}, errorcodes.ErrA6
	}

	if header.Algorithm != tr31.ENC_ALGORITHM_TRIPLE_DES && header.Algorithm != tr31.ENC_ALGORITHM_DES {
		logError(cmd + ": unsupported TR-31 algorithm " + header.Algorithm)

		return KeyBlockHeader{}, errorcodes.ErrA7
	}

	if len(header.ModeOfUse) != 1 || !isValidThalesModeOfUse(header.ModeOfUse[0]) {
		logError(cmd + ": unsupported TR-31 mode of use " + header.ModeOfUse)

		return KeyBlockHeader{}, errorcodes.ErrA8
	}

	if !isValidKeyVersionNum(header.VersionNum) {
		logError(cmd + ": unsupported TR-31 key version " + header.VersionNum)

		return KeyBlockHeader{}, errorcodes.ErrA9
	}

	exp, err := parseTR31Exportability(cmd, header.Exportability)
	if err != nil {
		return KeyBlockHeader{}, err
	}

	return KeyBlockHeader{
		Version:       thalesKeyBlockVersion1,
		KeyUsage:      header.KeyUsage,
		Algorithm:     header.Algorithm[0],
		ModeOfUse:     header.ModeOfUse[0],
		KeyVersionNum: header.VersionNum,
		Exportability: exp,
	}, nil
}

func parseTR31Exportability(cmd, raw string) (byte, error) {
	exp := byte('N')
	if len(raw) == 1 {
		exp = raw[0]
	}

	if exp != 'E' && exp != 'N' && exp != 'S' {
		logError(cmd + ": unsupported TR-31 exportability")

		return 0, errorcodes.ErrAA
	}

	return exp, nil
}

// sealKeyBlock wraps key, of keyType, in a TR-31 block under the clear ZMK,
// with the usage and mode of use its key type travels with, key version 00
// and no further export.
func sealKeyBlock(cmd string, zmk, key []byte, keyType string) (string, error) {
	usage, _, ok := keyBlockUsageFor(keyType)
	if !ok {
		logError(cmd + ": key type can't travel in a key block")
		return "", errorcodes.Err04
	}

	mode, _ := modeOfUseFor(usage)
	header, err := tr31.NewHeader(keyBlockVersion, usage, tr31.ENC_ALGORITHM_TRIPLE_DES, mode, "00", "N")
	if err != nil {
		logError(cmd + ": key block header")
		return "", errorcodes.ErrB2
	}

	keyBlock, err := tr31.NewKeyBlock(zmk, header)
	if err != nil {
		logError(cmd + ": ZMK can't seal a key block")
		return "", errorcodes.ErrB2
	}

	block, err := keyBlock.Wrap(key, nil)
	if err != nil {
		logError(cmd + ": key block wrap failed")
		return "", errorcodes.ErrB2
	}

	// The library writes the encrypted key and MAC in lower-case hex; HSMs and
	// the standard's examples send upper case, and a peer may compare it as text.
	return block[:keyBlockFixedHeaderLength] + strings.ToUpper(block[keyBlockFixedHeaderLength:]), nil
}

// sealKeyBlockWithHeader wraps clearKey in a TR-31 version-B key block under clearZMK
// using the supplied usage, algorithm, mode of use, key version, and exportability.
func sealKeyBlockWithHeader(cmd string, zmk, key []byte, hdr KeyBlockHeader) (string, error) {
	if hdr.Algorithm != 'T' && hdr.Algorithm != 'D' {
		logError(cmd + ": TR-31 version B under TDES ZMK only supports DES/TDES keys")

		return "", errorcodes.ErrA7
	}

	alg := tr31.ENC_ALGORITHM_TRIPLE_DES
	if hdr.Algorithm == 'D' {
		alg = tr31.ENC_ALGORITHM_DES
	}

	kvn := hdr.KeyVersionNum
	if kvn == "" {
		kvn = "00"
	}

	exp := string(hdr.Exportability)
	if hdr.Exportability == 0 {
		exp = "N"
	}

	header, err := tr31.NewHeader(keyBlockVersion, hdr.KeyUsage, alg, string(hdr.ModeOfUse), kvn, exp)
	if err != nil {
		logError(cmd + ": invalid TR-31 key block header")

		return "", errorcodes.ErrB2
	}

	keyBlock, err := tr31.NewKeyBlock(zmk, header)
	if err != nil {
		logError(cmd + ": ZMK cannot seal TR-31 key block")

		return "", errorcodes.ErrB2
	}

	block, err := keyBlock.Wrap(key, nil)
	if err != nil {
		logError(cmd + ": TR-31 key block wrap failed")

		return "", errorcodes.ErrB2
	}

	return block[:keyBlockFixedHeaderLength] + strings.ToUpper(block[keyBlockFixedHeaderLength:]), nil
}
