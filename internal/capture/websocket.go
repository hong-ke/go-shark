package capture

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/user/go-shark/pkg/model"
)

const (
	WSOpContinuation = 0x0
	WSOpText         = 0x1
	WSOpBinary       = 0x2
	WSOpClose        = 0x8
	WSOpPing         = 0x9
	WSOpPong         = 0xA
)

func ReadWSFrame(r io.Reader, maxPayload int64) (*model.WSFrame, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}

	opcode := int(header[0] & 0x0F)
	masked := (header[1] & 0x80) != 0
	payloadLen := int64(header[1] & 0x7F)

	switch payloadLen {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(r, ext); err != nil {
			return nil, err
		}
		payloadLen = int64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(r, ext); err != nil {
			return nil, err
		}
		payloadLen = int64(binary.BigEndian.Uint64(ext))
	}

	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err := io.ReadFull(r, maskKey); err != nil {
			return nil, err
		}
	}

	readLen := payloadLen
	if readLen > maxPayload {
		readLen = maxPayload
	}

	payload := make([]byte, readLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}

	if payloadLen > readLen {
		remaining := payloadLen - readLen
		if _, err := io.CopyN(io.Discard, r, remaining); err != nil {
			return nil, err
		}
	}

	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}

	isBinary := opcode == WSOpBinary
	payloadStr := string(payload)
	if isBinary {
		payloadStr = fmt.Sprintf("[二进制数据 %d 字节]", payloadLen)
	}

	return &model.WSFrame{
		Timestamp: time.Now(),
		Opcode:    opcode,
		Payload:   payloadStr,
		Size:      int(payloadLen),
		IsBinary:  isBinary,
	}, nil
}

func WSFrameToBytes(frame *model.WSFrame) []byte {
	var buf []byte

	b0 := byte(0x80) | byte(frame.Opcode&0x0F)
	buf = append(buf, b0)

	payload := []byte(frame.Payload)
	payloadLen := len(payload)
	switch {
	case payloadLen <= 125:
		buf = append(buf, byte(payloadLen))
	case payloadLen <= 65535:
		buf = append(buf, 126)
		ext := make([]byte, 2)
		binary.BigEndian.PutUint16(ext, uint16(payloadLen))
		buf = append(buf, ext...)
	default:
		buf = append(buf, 127)
		ext := make([]byte, 8)
		binary.BigEndian.PutUint64(ext, uint64(payloadLen))
		buf = append(buf, ext...)
	}

	buf = append(buf, payload...)
	return buf
}

func WSOpcodeName(opcode int) string {
	switch opcode {
	case WSOpContinuation:
		return "CONTINUATION"
	case WSOpText:
		return "TEXT"
	case WSOpBinary:
		return "BINARY"
	case WSOpClose:
		return "CLOSE"
	case WSOpPing:
		return "PING"
	case WSOpPong:
		return "PONG"
	default:
		return fmt.Sprintf("UNKNOWN(0x%x)", opcode)
	}
}
