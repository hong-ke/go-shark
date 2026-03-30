package model

import (
	"net/http"
	"time"
)

type CaptureRecord struct {
	ID          string            `json:"id"`
	Timestamp   time.Time         `json:"timestamp"`
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Host        string            `json:"host"`
	Path        string            `json:"path"`
	QueryParams map[string]string `json:"queryParams,omitempty"`

	ReqHeaders http.Header `json:"reqHeaders"`
	ReqBody    string      `json:"reqBody,omitempty"`
	ReqSize    int64       `json:"reqSize"`

	StatusCode  int         `json:"statusCode"`
	RespHeaders http.Header `json:"respHeaders"`
	RespBody    string      `json:"respBody,omitempty"`
	RespSize    int64       `json:"respSize"`

	Duration   time.Duration `json:"duration"`
	TLSVersion string        `json:"tlsVersion,omitempty"`

	Protocol    string    `json:"protocol"`
	IsWebSocket bool      `json:"isWebSocket"`
	WSFrames    []WSFrame `json:"wsFrames,omitempty"`
}

type WSFrame struct {
	Timestamp time.Time `json:"timestamp"`
	Direction string    `json:"direction"` // "send" or "recv"
	Opcode    int       `json:"opcode"`
	Payload   string    `json:"payload,omitempty"`
	Size      int       `json:"size"`
	IsBinary  bool      `json:"isBinary,omitempty"`
}
