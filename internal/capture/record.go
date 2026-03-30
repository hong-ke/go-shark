package capture

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"time"

	"github.com/user/go-shark/pkg/model"
)

func BuildRecord(req *http.Request, reqBody []byte, resp *http.Response, respBody []byte, duration time.Duration, protocol string) *model.CaptureRecord {
	r := &model.CaptureRecord{
		ID:        GenerateID(),
		Timestamp: time.Now(),
		Method:    req.Method,
		URL:       req.URL.String(),
		Host:      req.Host,
		Path:      req.URL.Path,
		Protocol:  protocol,

		ReqHeaders: req.Header,
		ReqBody:    string(reqBody),
		ReqSize:    int64(len(reqBody)),

		Duration: duration,
	}

	if req.URL.RawQuery != "" {
		r.QueryParams = flattenQuery(req.URL.Query())
	}

	if resp != nil {
		r.StatusCode = resp.StatusCode
		r.RespHeaders = resp.Header
		r.RespBody = string(respBody)
		r.RespSize = int64(len(respBody))
	}

	return r
}

func flattenQuery(values url.Values) map[string]string {
	m := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) > 0 {
			m[k] = v[0]
		}
	}
	return m
}

func GenerateID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}
