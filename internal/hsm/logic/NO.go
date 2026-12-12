package logic

import (
	"fmt"
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

const (
	noModeLen         = 2
	noFirmwareNumLen  = 9
	noResponseFixed   = "NP00"
	noIOBufferSize    = '3'    // 32K
	noEthernetType    = '1'    // 100Base-T
	noTCPSockets      = "64"   // sockets available
	noDSPFitted       = '0'    // no DSP board
	noDSPFirmwareVers = "0000" // no DSP firmware
)

// ExecuteNO processes the NO (HSM Status) command, which hosts commonly send as a
// keep-alive. The request carries a 2-digit mode flag; only mode 00 is supported (an
// empty request is treated as 00). The response is NP00 + I/O buffer size (1N) +
// Ethernet type (1N) + number of TCP sockets (2N) + firmware number (9A, the host's
// firmware version padded or cut to 9 characters) + DSP fitted (1N) + DSP firmware
// version (4A).
func ExecuteNO(input []byte) ([]byte, error) {
	logInfo("NO: Starting HSM status.")

	mode := "00"

	if len(input) > 0 {
		if len(input) != noModeLen {
			logError("NO: Invalid request length")

			return nil, errorcodes.Err15
		}

		mode = string(input)
	}

	if mode != "00" {
		logError(fmt.Sprintf("NO: Unsupported status mode %q", mode))

		return nil, errorcodes.Err15
	}

	version, err := LMKProviderInstance.FirmwareVersion()
	if err != nil || version == "" {
		logError("NO: Failed to obtain firmware version")

		return nil, errorcodes.Err68
	}

	firmware := (version + strings.Repeat(" ", noFirmwareNumLen))[:noFirmwareNumLen]

	resp := make([]byte, 0, len(noResponseFixed)+1+1+len(noTCPSockets)+noFirmwareNumLen+1+len(noDSPFirmwareVers))
	resp = append(resp, noResponseFixed...)
	resp = append(resp, noIOBufferSize, noEthernetType)
	resp = append(resp, noTCPSockets...)
	resp = append(resp, firmware...)
	resp = append(resp, noDSPFitted)

	return append(resp, noDSPFirmwareVers...), nil
}
