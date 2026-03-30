package storage

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/user/go-shark/pkg/model"
)

type JSONLWriter struct {
	mu   sync.Mutex
	file *os.File
	enc  *json.Encoder
}

func NewJSONLWriter(path string) (*JSONLWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("open JSONL file: %w", err)
	}
	return &JSONLWriter{
		file: f,
		enc:  json.NewEncoder(f),
	}, nil
}

type jsonlRecord struct {
	ID          string            `json:"id"`
	Timestamp   string            `json:"timestamp"`
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Host        string            `json:"host"`
	Path        string            `json:"path"`
	QueryParams map[string]string `json:"queryParams,omitempty"`
	Protocol    string            `json:"protocol"`
	TLSVersion  string            `json:"tlsVersion,omitempty"`

	StatusCode int   `json:"statusCode"`
	Duration   int64 `json:"durationMs"`

	ReqHeaders  map[string][]string `json:"reqHeaders"`
	ReqBody     string              `json:"reqBody,omitempty"`
	ReqSize     int64               `json:"reqSize"`
	RespHeaders map[string][]string `json:"respHeaders,omitempty"`
	RespBody    string              `json:"respBody,omitempty"`
	RespSize    int64               `json:"respSize"`

	IsWebSocket bool            `json:"isWebSocket,omitempty"`
	WSFrames    []model.WSFrame `json:"wsFrames,omitempty"`
}

func (w *JSONLWriter) Write(r *model.CaptureRecord) error {
	rec := jsonlRecord{
		ID:          r.ID,
		Timestamp:   r.Timestamp.Format(time.RFC3339Nano),
		Method:      r.Method,
		URL:         r.URL,
		Host:        r.Host,
		Path:        r.Path,
		QueryParams: r.QueryParams,
		Protocol:    r.Protocol,
		TLSVersion:  r.TLSVersion,
		StatusCode:  r.StatusCode,
		Duration:    r.Duration.Milliseconds(),
		ReqHeaders:  r.ReqHeaders,
		ReqSize:     r.ReqSize,
		RespHeaders: r.RespHeaders,
		RespSize:    r.RespSize,
		IsWebSocket: r.IsWebSocket,
		WSFrames:    r.WSFrames,
	}

	rec.ReqBody = r.ReqBody
	rec.RespBody = r.RespBody

	w.mu.Lock()
	defer w.mu.Unlock()
	return w.enc.Encode(rec)
}

func (w *JSONLWriter) Close() {
	w.file.Close()
}
