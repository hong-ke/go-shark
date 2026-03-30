package capture

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/user/go-shark/internal/storage"
	"github.com/user/go-shark/pkg/model"
)

const defaultChannelSize = 4096

type PipelineConfig struct {
	OutputFile  string
	HARFile     string
	MaxBodySize int64
	Verbose     bool
}

type WSFrameEvent struct {
	RecordID string
	Frame    model.WSFrame
}

type Pipeline struct {
	ch            chan *model.CaptureRecord
	wsCh          chan WSFrameEvent
	config        PipelineConfig
	jsonlWriter   *storage.JSONLWriter
	harWriter     *storage.HARWriter
	subscribers   []func(*model.CaptureRecord)
	wsSubscribers []func(WSFrameEvent)
}

func NewPipeline(cfg PipelineConfig) (*Pipeline, error) {
	if cfg.MaxBodySize <= 0 {
		cfg.MaxBodySize = 10 * 1024 * 1024
	}

	p := &Pipeline{
		ch:     make(chan *model.CaptureRecord, defaultChannelSize),
		wsCh:   make(chan WSFrameEvent, defaultChannelSize),
		config: cfg,
	}

	if cfg.OutputFile != "" {
		w, err := storage.NewJSONLWriter(cfg.OutputFile)
		if err != nil {
			return nil, fmt.Errorf("open JSONL output: %w", err)
		}
		p.jsonlWriter = w
	}

	if cfg.HARFile != "" {
		w, err := storage.NewHARWriter(cfg.HARFile)
		if err != nil {
			return nil, fmt.Errorf("open HAR output: %w", err)
		}
		p.harWriter = w
	}

	go p.consume()
	go p.consumeWSFrames()
	return p, nil
}

func (p *Pipeline) MaxBodySize() int64 {
	return p.config.MaxBodySize
}

func (p *Pipeline) Subscribe(fn func(*model.CaptureRecord)) {
	p.subscribers = append(p.subscribers, fn)
}

func (p *Pipeline) SubscribeWSFrame(fn func(WSFrameEvent)) {
	p.wsSubscribers = append(p.wsSubscribers, fn)
}

func (p *Pipeline) SubmitWSFrame(recordID string, frame model.WSFrame) {
	select {
	case p.wsCh <- WSFrameEvent{RecordID: recordID, Frame: frame}:
	default:
	}
}

func (p *Pipeline) consumeWSFrames() {
	for evt := range p.wsCh {
		if p.config.Verbose {
			dir := "↓"
			if evt.Frame.Direction == "send" {
				dir = "↑"
			}
			opcodeNames := map[int]string{1: "TEXT", 2: "BIN", 8: "CLOSE", 9: "PING", 10: "PONG"}
			opName := opcodeNames[evt.Frame.Opcode]
			if opName == "" {
				opName = fmt.Sprintf("OP:%d", evt.Frame.Opcode)
			}
			payload := evt.Frame.Payload
			if len(payload) > 100 {
				payload = payload[:100] + "..."
			}
			fmt.Printf("  %s WS %s %s %dB: %s\n", dir, evt.Frame.Direction, opName, evt.Frame.Size, payload)
		}

		for _, fn := range p.wsSubscribers {
			fn(evt)
		}
	}
}

func (p *Pipeline) Submit(record *model.CaptureRecord) {
	select {
	case p.ch <- record:
	default:
		log.Println("[go-shark] analysis channel full, dropping record (non-blocking)")
	}
}

func (p *Pipeline) consume() {
	for record := range p.ch {
		p.printConsole(record)

		if p.jsonlWriter != nil {
			if err := p.jsonlWriter.Write(record); err != nil {
				log.Printf("[go-shark] JSONL write error: %v", err)
			}
		}

		if p.harWriter != nil {
			if err := p.harWriter.Write(record); err != nil {
				log.Printf("[go-shark] HAR write error: %v", err)
			}
		}

		for _, fn := range p.subscribers {
			fn(record)
		}
	}
}

func (p *Pipeline) printConsole(r *model.CaptureRecord) {
	ts := r.Timestamp.Format("15:04:05")
	sizeStr := formatSize(r.RespSize)
	durStr := formatDuration(r.Duration)

	statusText := ""
	if r.StatusCode > 0 {
		statusText = fmt.Sprintf("%d", r.StatusCode)
	}

	proto := strings.ToUpper(r.Protocol)
	if r.IsWebSocket {
		proto = "WS"
	}

	fmt.Printf("[%s] %s %s %s %s %s %s\n", ts, proto, r.Method, r.URL, statusText, durStr, sizeStr)

	if p.config.Verbose {
		if len(r.ReqHeaders) > 0 {
			fmt.Printf("  ├─ Request Headers: %s\n", formatHeaders(r.ReqHeaders))
		}
		if len(r.ReqBody) > 0 {
			fmt.Printf("  ├─ Request Body: %s\n", truncateBody(r.ReqBody, 200))
		}
		if len(r.RespHeaders) > 0 {
			fmt.Printf("  ├─ Response Headers: %s\n", formatHeaders(r.RespHeaders))
		}
		if len(r.RespBody) > 0 {
			fmt.Printf("  └─ Response Body: %s\n", truncateBody(r.RespBody, 200))
		}
	}

	fmt.Println()
}

func formatHeaders(h map[string][]string) string {
	parts := make([]string, 0, len(h))
	for k, vv := range h {
		for _, v := range vv {
			val := v
			lk := strings.ToLower(k)
			if lk == "authorization" || lk == "cookie" || lk == "set-cookie" {
				if len(val) > 20 {
					val = val[:20] + "***"
				}
			}
			parts = append(parts, k+": "+val)
		}
	}
	return strings.Join(parts, ", ")
}

func truncateBody(body string, maxLen int) string {
	if len(body) > maxLen {
		return body[:maxLen] + "..."
	}
	return body
}

func formatSize(bytes int64) string {
	switch {
	case bytes >= 1024*1024:
		return fmt.Sprintf("%.1fMB", float64(bytes)/1024/1024)
	case bytes >= 1024:
		return fmt.Sprintf("%.1fKB", float64(bytes)/1024)
	default:
		return fmt.Sprintf("%dB", bytes)
	}
}

func formatDuration(d time.Duration) string {
	if d >= time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return fmt.Sprintf("%dms", d.Milliseconds())
}

func (p *Pipeline) Close() {
	close(p.ch)
	close(p.wsCh)
	if p.jsonlWriter != nil {
		p.jsonlWriter.Close()
	}
	if p.harWriter != nil {
		p.harWriter.Close()
	}
}
