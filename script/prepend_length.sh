#!/bin/bash

# prepend_length.sh prepends a 2-byte big-endian length and fixed-length message header to binary stdin and writes to stdout.
# Usage: cat file | ./prepend_length.sh > out
# Env:
#   HEADER_LEN  Header length in bytes (1-255, default: 4).
#   HEADER      Explicit header bytes to send instead of the incremental binary counter.

set -euo pipefail

# Read all input from stdin as binary data and store in a temporary file.
messageFile=$(mktemp)
headerFile=$(mktemp)
trap 'rm -f "$messageFile" "$headerFile"' EXIT
cat > "$messageFile"

if [ -n "${HEADER:-}" ]; then
	printf '%s' "$HEADER" > "$headerFile"
	headerLength=$(wc -c < "$headerFile" | tr -d ' ')
	if [ -n "${HEADER_LEN:-}" ]; then
		if ! [[ "$HEADER_LEN" =~ ^[0-9]+$ ]] || [ "$HEADER_LEN" -lt 1 ] || [ "$HEADER_LEN" -gt 255 ]; then
			printf 'error: HEADER_LEN must be an integer between 1 and 255\n' >&2
			exit 1
		fi
		if [ "$headerLength" -ne "$HEADER_LEN" ]; then
			printf 'error: HEADER byte length (%d) does not match HEADER_LEN (%d)\n' "$headerLength" "$HEADER_LEN" >&2
			exit 1
		fi
	fi
	if [ "$headerLength" -lt 1 ] || [ "$headerLength" -gt 255 ]; then
		printf 'error: HEADER byte length must be between 1 and 255\n' >&2
		exit 1
	fi
else
	headerLength="${HEADER_LEN:-4}"
	if ! [[ "$headerLength" =~ ^[0-9]+$ ]] || [ "$headerLength" -lt 1 ] || [ "$headerLength" -gt 255 ]; then
		printf 'error: HEADER_LEN must be an integer between 1 and 255\n' >&2
		exit 1
	fi

	# Initialize or read counter from file.
	counterFile="/tmp/prepend_length_counter"
	if [ ! -f "$counterFile" ]; then
		printf '0' > "$counterFile"
	fi

	counter=$(cat "$counterFile")
	nextCounter=$(((counter + 1) % 4294967296))
	printf '%s' "$nextCounter" > "$counterFile"

	# Format big-endian incremental counter, zero-padded on the left when headerLength > 4
	# or using the low headerLength bytes when headerLength < 4.
	headerBin=""
	for ((i = headerLength - 1; i >= 0; i--)); do
		if [ "$i" -ge 4 ]; then
			byte=0
		else
			byte=$(((counter >> (i * 8)) & 0xFF))
		fi
		headerBin+=$(printf '\\x%02x' "$byte")
	done
	printf '%b' "$headerBin" > "$headerFile"
fi

# Calculate the length of the message in bytes.
messageLength=$(wc -c < "$messageFile" | tr -d ' ')

# Total length = header + message length.
totalLength=$((headerLength + messageLength))

# Check if total length fits in 2 bytes.
if [ "$totalLength" -gt 65535 ]; then
	printf 'error: message too long (max %d bytes for %d-byte header)\n' "$((65535 - headerLength))" "$headerLength" >&2
	exit 1
fi

# Split total length into high and low bytes.
high=$((totalLength >> 8))
low=$((totalLength & 0xFF))

# Format length as a 2-byte binary sequence.
lengthBin=$(printf '\\x%02x\\x%02x' "$high" "$low")

# Prepend binary length, header, and original message.
printf '%b' "$lengthBin"
cat "$headerFile" "$messageFile"
