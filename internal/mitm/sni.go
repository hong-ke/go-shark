package mitm

import (
	"bufio"
	"encoding/binary"
	"fmt"
)

func extractSNI(reader *bufio.Reader) (string, error) {
	header, err := reader.Peek(5)
	if err != nil {
		return "", fmt.Errorf("peek TLS header: %w", err)
	}

	if header[0] != 0x16 {
		return "", fmt.Errorf("not a TLS handshake record (type=0x%02x)", header[0])
	}

	recordLen := int(binary.BigEndian.Uint16(header[3:5]))
	if recordLen < 42 {
		return "", fmt.Errorf("TLS record too short: %d", recordLen)
	}

	raw, err := reader.Peek(5 + recordLen)
	if err != nil {
		return "", fmt.Errorf("peek ClientHello: %w", err)
	}

	return parseSNIFromClientHello(raw[5:])
}

func parseSNIFromClientHello(data []byte) (string, error) {
	if len(data) < 38 {
		return "", fmt.Errorf("ClientHello too short")
	}

	if data[0] != 0x01 {
		return "", fmt.Errorf("not a ClientHello (type=0x%02x)", data[0])
	}

	// Skip: handshake type (1) + length (3) + client version (2) + random (32) = 38
	pos := 38

	// Session ID
	if pos >= len(data) {
		return "", fmt.Errorf("truncated at session ID")
	}
	sessionIDLen := int(data[pos])
	pos += 1 + sessionIDLen

	// Cipher suites
	if pos+2 > len(data) {
		return "", fmt.Errorf("truncated at cipher suites")
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + cipherSuitesLen

	// Compression methods
	if pos >= len(data) {
		return "", fmt.Errorf("truncated at compression methods")
	}
	compMethodsLen := int(data[pos])
	pos += 1 + compMethodsLen

	// Extensions
	if pos+2 > len(data) {
		return "", fmt.Errorf("no extensions")
	}
	extensionsLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2

	end := pos + extensionsLen
	if end > len(data) {
		end = len(data)
	}

	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4

		if extType == 0x0000 { // SNI extension
			return parseSNIExtension(data[pos : pos+extLen])
		}
		pos += extLen
	}

	return "", fmt.Errorf("SNI extension not found")
}

func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 5 {
		return "", fmt.Errorf("SNI extension too short")
	}

	// SNI list length (2 bytes)
	pos := 2

	for pos+3 <= len(data) {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3

		if nameType == 0x00 { // host_name
			if pos+nameLen > len(data) {
				return "", fmt.Errorf("SNI hostname truncated")
			}
			return string(data[pos : pos+nameLen]), nil
		}
		pos += nameLen
	}

	return "", fmt.Errorf("no hostname in SNI")
}
