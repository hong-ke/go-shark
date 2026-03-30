package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/user/go-shark/internal/capture"
	"github.com/user/go-shark/pkg/model"
)

//go:embed frontend/dist/*
var frontendFS embed.FS

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

type Server struct {
	port     int
	hub      *Hub
	store    *Store
	pipeline *capture.Pipeline
}

func NewServer(port int, pipeline *capture.Pipeline) *Server {
	s := &Server{
		port:     port,
		hub:      NewHub(),
		store:    NewStore(),
		pipeline: pipeline,
	}

	pipeline.Subscribe(func(r *model.CaptureRecord) {
		s.store.Add(r)
		s.hub.Broadcast(r)
	})

	pipeline.SubscribeWSFrame(func(evt capture.WSFrameEvent) {
		if s.store.AppendWSFrame(evt.RecordID, evt.Frame) {
			s.hub.BroadcastWSFrame(evt.RecordID, evt.Frame)
		}
	})

	return s
}

func (s *Server) Start(ctx context.Context) {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/records", s.handleRecords)
	mux.HandleFunc("/api/records/", s.handleRecordByID)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/clear", s.handleClear)
	mux.HandleFunc("/api/export/har", s.handleExportHAR)
	mux.HandleFunc("/api/export/curl/", s.handleExportCurl)
	mux.HandleFunc("/api/replay/", s.handleReplay)
	mux.HandleFunc("/ws", s.handleWebSocket)

	distFS, err := fs.Sub(frontendFS, "frontend/dist")
	if err != nil {
		log.Printf("[go-shark] warning: frontend assets not found, serving API only: %v", err)
	} else {
		serveFavicon := func(w http.ResponseWriter, r *http.Request) {
			data, err := fs.ReadFile(distFS, "favicon.svg")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=86400")
			if _, err := w.Write(data); err != nil {
				log.Printf("[go-shark] write favicon: %v", err)
			}
		}
		mux.HandleFunc("/favicon.ico", serveFavicon)
		mux.HandleFunc("/favicon.svg", serveFavicon)

		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/")
			if path == "" {
				path = "index.html"
			}

			data, err := fs.ReadFile(distFS, path)
			if err != nil {
				data, err = fs.ReadFile(distFS, "index.html")
				if err != nil {
					http.Error(w, "not found", 404)
					return
				}
				path = "index.html"
			}

			ct := "application/octet-stream"
			switch {
			case strings.HasSuffix(path, ".html"):
				ct = "text/html; charset=utf-8"
			case strings.HasSuffix(path, ".css"):
				ct = "text/css; charset=utf-8"
			case strings.HasSuffix(path, ".js"):
				ct = "application/javascript; charset=utf-8"
			case strings.HasSuffix(path, ".json"):
				ct = "application/json"
			case strings.HasSuffix(path, ".svg"):
				ct = "image/svg+xml"
			case strings.HasSuffix(path, ".png"):
				ct = "image/png"
			case strings.HasSuffix(path, ".ico"):
				ct = "image/x-icon"
			}

			w.Header().Set("Content-Type", ct)
			w.Header().Set("Cache-Control", "no-cache")
			w.Write(data)
		})
	}

	srv := &http.Server{
		Addr:    fmt.Sprintf(":%d", s.port),
		Handler: corsMiddleware(mux),
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(shutdownCtx)
	}()

	log.Printf("[go-shark] Web UI available at http://localhost:%d", s.port)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("[go-shark] web server error: %v", err)
	}
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == "OPTIONS" {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleRecords(w http.ResponseWriter, r *http.Request) {
	q := QueryParams{
		Method: r.URL.Query().Get("method"),
		Host:   r.URL.Query().Get("host"),
		Search: r.URL.Query().Get("search"),
		Offset: intParam(r, "offset", 0),
		Limit:  intParam(r, "limit", 50),
	}
	if sc := r.URL.Query().Get("status"); sc != "" {
		q.StatusCode, _ = strconv.Atoi(sc)
	}

	records, total := s.store.Query(q)
	writeJSON(w, map[string]interface{}{
		"records": records,
		"total":   total,
		"offset":  q.Offset,
		"limit":   q.Limit,
	})
}

func (s *Server) handleRecordByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/records/")
	if id == "" {
		http.Error(w, "id required", 400)
		return
	}
	rec := s.store.GetByID(id)
	if rec == nil {
		http.Error(w, "not found", 404)
		return
	}
	writeJSON(w, rec)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.store.GetStats())
}

func (s *Server) handleClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", 405)
		return
	}
	s.store.Clear()
	writeJSON(w, map[string]string{"status": "cleared"})
}

func (s *Server) handleExportHAR(w http.ResponseWriter, r *http.Request) {
	records := s.store.All()
	har := buildHAR(records)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=go-shark-export.har")
	json.NewEncoder(w).Encode(har)
}

func (s *Server) handleExportCurl(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/export/curl/")
	rec := s.store.GetByID(id)
	if rec == nil {
		http.Error(w, "not found", 404)
		return
	}
	curl := buildCurl(rec)
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(curl))
}

func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/replay/")
	rec := s.store.GetByID(id)
	if rec == nil {
		http.Error(w, "not found", 404)
		return
	}

	client := &http.Client{Timeout: 30 * time.Second}
	var body io.Reader
	if len(rec.ReqBody) > 0 {
		body = strings.NewReader(rec.ReqBody)
	}
	req, err := http.NewRequest(rec.Method, rec.URL, body)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	for k, vv := range rec.ReqHeaders {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	writeJSON(w, map[string]interface{}{
		"statusCode": resp.StatusCode,
		"headers":    resp.Header,
		"body":       string(respBody),
	})
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[go-shark] websocket upgrade error: %v", err)
		return
	}

	s.hub.Register(conn)
	defer s.hub.Unregister(conn)

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			break
		}
	}
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func intParam(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func buildCurl(r *model.CaptureRecord) string {
	var parts []string
	parts = append(parts, "curl")

	if r.Method != "GET" {
		parts = append(parts, "-X", r.Method)
	}

	for k, vv := range r.ReqHeaders {
		for _, v := range vv {
			parts = append(parts, "-H", fmt.Sprintf("'%s: %s'", k, v))
		}
	}

	if len(r.ReqBody) > 0 {
		parts = append(parts, "-d", fmt.Sprintf("'%s'", r.ReqBody))
	}

	parts = append(parts, fmt.Sprintf("'%s'", r.URL))
	return strings.Join(parts, " \\\n  ")
}

func buildHAR(records []*model.CaptureRecord) map[string]interface{} {
	entries := make([]map[string]interface{}, 0, len(records))
	for _, r := range records {
		entry := map[string]interface{}{
			"startedDateTime": r.Timestamp.Format(time.RFC3339Nano),
			"time":            float64(r.Duration.Milliseconds()),
			"request": map[string]interface{}{
				"method":      r.Method,
				"url":         r.URL,
				"httpVersion": "HTTP/1.1",
				"headers":     headerList(r.ReqHeaders),
				"bodySize":    r.ReqSize,
			},
			"response": map[string]interface{}{
				"status":      r.StatusCode,
				"statusText":  http.StatusText(r.StatusCode),
				"httpVersion": "HTTP/1.1",
				"headers":     headerList(r.RespHeaders),
				"content": map[string]interface{}{
					"size":     r.RespSize,
					"mimeType": getContentType(r.RespHeaders),
					"text":     r.RespBody,
				},
				"bodySize": r.RespSize,
			},
		}
		entries = append(entries, entry)
	}

	return map[string]interface{}{
		"log": map[string]interface{}{
			"version": "1.2",
			"creator": map[string]interface{}{
				"name":    "Go-Shark",
				"version": "0.1.0",
			},
			"entries": entries,
		},
	}
}

func headerList(h http.Header) []map[string]string {
	var list []map[string]string
	for k, vv := range h {
		for _, v := range vv {
			list = append(list, map[string]string{"name": k, "value": v})
		}
	}
	return list
}

func getContentType(h http.Header) string {
	if h == nil {
		return ""
	}
	return h.Get("Content-Type")
}
