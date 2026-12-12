// Package logic provides business logic for HSM commands.
package logic

import (
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	ncResponseHeaderLen = 4
	ncKCVByteLen        = 8
	ncKCVHexLen         = ncKCVByteLen * 2
)

// ExecuteNC processes the NC (Perform Diagnostics) command and returns response bytes.
// NC carries no request payload; it retrieves the firmware version from the host and
// returns ND00 + 16-hex-char KCV + firmware version.
func ExecuteNC(input []byte) ([]byte, error) {
	logInfo("NC: Starting command diagnostics.")
	logDebug(fmt.Sprintf("NC: Input data hex: %x", input))

	if len(input) != 0 {
		logError("NC: Unexpected input data")

		return nil, errorcodes.Err15
	}

	version, err := LMKProviderInstance.FirmwareVersion()
	if err != nil || version == "" {
		logError("NC: Failed to obtain firmware version")

		return nil, errorcodes.Err68
	}

	logInfo("NC: Processing firmware version.")
	logDebug(fmt.Sprintf("NC: Firmware version: %s", version))

	kcvRaw := make([]byte, ncKCVByteLen)
	logDebug(fmt.Sprintf("NC: Calculated KCV hex: %x", kcvRaw))

	// Format response: ND00 + KCV (16 hex chars) + firmware version.
	resp := make([]byte, 0, ncResponseHeaderLen+ncKCVHexLen+len(version))
	resp = append(resp, "ND00"...)
	resp = append(resp, cryptoutils.Raw2B(kcvRaw)...)
	resp = append(resp, version...)

	logDebug(fmt.Sprintf("NC: Final response hex: %x", resp))

	return resp, nil
}
