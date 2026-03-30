package web

import (
	"sync"

	"github.com/gorilla/websocket"
	"github.com/user/go-shark/pkg/model"
)

type connEntry struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

type Hub struct {
	mu      sync.RWMutex
	clients map[*websocket.Conn]*connEntry
}

func NewHub() *Hub {
	return &Hub{
		clients: make(map[*websocket.Conn]*connEntry),
	}
}

func (h *Hub) Register(conn *websocket.Conn) {
	h.mu.Lock()
	h.clients[conn] = &connEntry{conn: conn}
	h.mu.Unlock()
}

func (h *Hub) Unregister(conn *websocket.Conn) {
	h.mu.Lock()
	delete(h.clients, conn)
	h.mu.Unlock()
	conn.Close()
}

func (h *Hub) sendJSON(entry *connEntry, v interface{}) error {
	entry.mu.Lock()
	defer entry.mu.Unlock()
	return entry.conn.WriteJSON(v)
}

func (h *Hub) Broadcast(record *model.CaptureRecord) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	for _, entry := range h.clients {
		if err := h.sendJSON(entry, record); err != nil {
			go h.Unregister(entry.conn)
		}
	}
}

func (h *Hub) BroadcastWSFrame(recordID string, frame model.WSFrame) {
	msg := map[string]interface{}{
		"type":     "wsFrame",
		"recordId": recordID,
		"frame":    frame,
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, entry := range h.clients {
		if err := h.sendJSON(entry, msg); err != nil {
			go h.Unregister(entry.conn)
		}
	}
}
