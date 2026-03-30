package storage

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/user/go-shark/pkg/model"
)

type HARWriter struct {
	mu      sync.Mutex
	file    *os.File
	path    string
	entries []harEntry
}

func NewHARWriter(path string) (*HARWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return nil, fmt.Errorf("open HAR file: %w", err)
	}
	return &HARWriter{
		file: f,
		path: path,
	}, nil
}

func (w *HARWriter) Write(r *model.CaptureRecord) error {
	entry := harEntry{
		StartedDateTime: r.Timestamp.Format(time.RFC3339Nano),
		Time:            float64(r.Duration.Milliseconds()),
		Request: harRequest{
			Method:      r.Method,
			URL:         r.URL,
			HTTPVersion: "HTTP/1.1",
			Headers:     headersToHAR(r.ReqHeaders),
			QueryString: queryToHAR(r.QueryParams),
			BodySize:    r.ReqSize,
			HeadersSize: -1,
		},
		Response: harResponse{
			Status:      r.StatusCode,
			StatusText:  http.StatusText(r.StatusCode),
			HTTPVersion: "HTTP/1.1",
			Headers:     headersToHAR(r.RespHeaders),
			Content: harContent{
				Size:     r.RespSize,
				MimeType: getMimeType(r.RespHeaders),
				Text:     r.RespBody,
			},
			BodySize:    r.RespSize,
			HeadersSize: -1,
		},
		Timings: harTimings{
			Send:    0,
			Wait:    float64(r.Duration.Milliseconds()),
			Receive: 0,
		},
	}

	if len(r.ReqBody) > 0 {
		entry.Request.PostData = &harPostData{
			MimeType: getMimeType(r.ReqHeaders),
			Text:     r.ReqBody,
		}
	}

	w.mu.Lock()
	w.entries = append(w.entries, entry)
	w.mu.Unlock()

	return nil
}

func (w *HARWriter) Close() {
	w.flush()
	w.file.Close()
}

func (w *HARWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()

	har := harLog{
		Log: harLogInner{
			Version: "1.2",
			Creator: harCreator{
				Name:    "Go-Shark",
				Version: "0.1.0",
			},
			Entries: w.entries,
		},
	}

	w.file.Seek(0, 0)
	w.file.Truncate(0)
	enc := json.NewEncoder(w.file)
	enc.SetIndent("", "  ")
	enc.Encode(har)
}

type harLog struct {
	Log harLogInner `json:"log"`
}

type harLogInner struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Timings         harTimings  `json:"timings"`
}

type harRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Headers     []harNV      `json:"headers"`
	QueryString []harNV      `json:"queryString"`
	PostData    *harPostData `json:"postData,omitempty"`
	BodySize    int64        `json:"bodySize"`
	HeadersSize int64        `json:"headersSize"`
}

type harResponse struct {
	Status      int        `json:"status"`
	StatusText  string     `json:"statusText"`
	HTTPVersion string     `json:"httpVersion"`
	Headers     []harNV    `json:"headers"`
	Content     harContent `json:"content"`
	BodySize    int64      `json:"bodySize"`
	HeadersSize int64      `json:"headersSize"`
}

type harNV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

func headersToHAR(h http.Header) []harNV {
	var result []harNV
	for k, vv := range h {
		for _, v := range vv {
			result = append(result, harNV{Name: k, Value: v})
		}
	}
	return result
}

func queryToHAR(params map[string]string) []harNV {
	var result []harNV
	for k, v := range params {
		result = append(result, harNV{Name: k, Value: v})
	}
	return result
}

func getMimeType(h http.Header) string {
	if h == nil {
		return ""
	}
	ct := h.Get("Content-Type")
	if ct == "" {
		return "application/octet-stream"
	}
	return ct
}
