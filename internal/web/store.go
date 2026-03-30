package web

import (
	"sort"
	"strings"
	"sync"

	"github.com/user/go-shark/pkg/model"
)

type Store struct {
	mu      sync.RWMutex
	records []*model.CaptureRecord
	byID    map[string]*model.CaptureRecord
}

func NewStore() *Store {
	return &Store{
		byID: make(map[string]*model.CaptureRecord),
	}
}

func (s *Store) Add(r *model.CaptureRecord) {
	s.mu.Lock()
	s.records = append(s.records, r)
	s.byID[r.ID] = r
	s.mu.Unlock()
}

func (s *Store) AppendWSFrame(recordID string, frame model.WSFrame) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byID[recordID]
	if !ok {
		return false
	}
	rec.WSFrames = append(rec.WSFrames, frame)
	return true
}

func (s *Store) GetByID(id string) *model.CaptureRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byID[id]
}

type QueryParams struct {
	Method     string
	Host       string
	StatusCode int
	Search     string
	Offset     int
	Limit      int
}

func (s *Store) Query(q QueryParams) ([]*model.CaptureRecord, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if q.Limit <= 0 {
		q.Limit = 50
	}

	var filtered []*model.CaptureRecord
	for _, r := range s.records {
		if q.Method != "" && !strings.EqualFold(r.Method, q.Method) {
			continue
		}
		if q.Host != "" && !strings.Contains(r.Host, q.Host) {
			continue
		}
		if q.StatusCode > 0 && r.StatusCode != q.StatusCode {
			continue
		}
		if q.Search != "" {
			target := r.URL + r.Host + r.Path
			if !strings.Contains(strings.ToLower(target), strings.ToLower(q.Search)) {
				continue
			}
		}
		filtered = append(filtered, r)
	}

	total := len(filtered)

	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].Timestamp.After(filtered[j].Timestamp)
	})

	if q.Offset >= len(filtered) {
		return nil, total
	}
	end := q.Offset + q.Limit
	if end > len(filtered) {
		end = len(filtered)
	}
	return filtered[q.Offset:end], total
}

type Stats struct {
	TotalRequests   int            `json:"totalRequests"`
	MethodCounts    map[string]int `json:"methodCounts"`
	StatusCounts    map[int]int    `json:"statusCounts"`
	HostCounts      map[string]int `json:"hostCounts"`
	ProtocolCounts  map[string]int `json:"protocolCounts"`
	AvgDurationMs   float64        `json:"avgDurationMs"`
	MaxDurationMs   float64        `json:"maxDurationMs"`
	TotalBytes      int64          `json:"totalBytes"`
	DurationBuckets map[string]int `json:"durationBuckets"`
}

func (s *Store) GetStats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()

	stats := Stats{
		TotalRequests:   len(s.records),
		MethodCounts:    make(map[string]int),
		StatusCounts:    make(map[int]int),
		HostCounts:      make(map[string]int),
		ProtocolCounts:  make(map[string]int),
		DurationBuckets: make(map[string]int),
	}

	var totalDur float64
	for _, r := range s.records {
		stats.MethodCounts[r.Method]++
		if r.StatusCode > 0 {
			stats.StatusCounts[r.StatusCode]++
		}
		stats.HostCounts[r.Host]++
		stats.ProtocolCounts[r.Protocol]++
		stats.TotalBytes += r.ReqSize + r.RespSize

		durMs := float64(r.Duration.Milliseconds())
		totalDur += durMs
		if durMs > stats.MaxDurationMs {
			stats.MaxDurationMs = durMs
		}

		switch {
		case durMs < 100:
			stats.DurationBuckets["<100ms"]++
		case durMs < 500:
			stats.DurationBuckets["100-500ms"]++
		case durMs < 1000:
			stats.DurationBuckets["500ms-1s"]++
		case durMs < 5000:
			stats.DurationBuckets["1-5s"]++
		default:
			stats.DurationBuckets[">5s"]++
		}
	}

	if stats.TotalRequests > 0 {
		stats.AvgDurationMs = totalDur / float64(stats.TotalRequests)
	}

	return stats
}

func (s *Store) Clear() {
	s.mu.Lock()
	s.records = nil
	s.byID = make(map[string]*model.CaptureRecord)
	s.mu.Unlock()
}

func (s *Store) All() []*model.CaptureRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*model.CaptureRecord, len(s.records))
	copy(result, s.records)
	return result
}
