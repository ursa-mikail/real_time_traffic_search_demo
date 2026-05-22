package handlers

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
	"netsniff/internal/db"
	"netsniff/internal/models"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// Hub broadcasts live captures to WebSocket clients
type Hub struct {
	mu      sync.RWMutex
	clients map[*websocket.Conn]bool
}

func NewHub() *Hub {
	return &Hub{clients: make(map[*websocket.Conn]bool)}
}

func (h *Hub) Register(conn *websocket.Conn) {
	h.mu.Lock()
	h.clients[conn] = true
	h.mu.Unlock()
}

func (h *Hub) Unregister(conn *websocket.Conn) {
	h.mu.Lock()
	delete(h.clients, conn)
	h.mu.Unlock()
}

func (h *Hub) Broadcast(msg interface{}) {
	data, err := json.Marshal(models.WSMessage{Type: "capture", Payload: msg})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for conn := range h.clients {
		conn.WriteMessage(websocket.TextMessage, data)
	}
}

func (h *Hub) BroadcastStats(stats interface{}) {
	data, _ := json.Marshal(models.WSMessage{Type: "stats", Payload: stats})
	h.mu.RLock()
	defer h.mu.RUnlock()
	for conn := range h.clients {
		conn.WriteMessage(websocket.TextMessage, data)
	}
}

// Handler groups all HTTP handlers
type Handler struct {
	DB  *db.DB
	Hub *Hub
}

func New(database *db.DB, hub *Hub) *Handler {
	return &Handler{DB: database, Hub: hub}
}

// GET /api/captures
func (h *Handler) ListCaptures(c echo.Context) error {
	var q models.SearchQuery
	q.Query     = c.QueryParam("q")
	q.Protocol  = c.QueryParam("protocol")
	q.Direction = c.QueryParam("direction")
	q.SrcIP     = c.QueryParam("src_ip")
	q.DstIP     = c.QueryParam("dst_ip")
	q.SniffMode = c.QueryParam("sniff_mode") // optional: "passive" | "mitm"

	if enc := c.QueryParam("encrypted"); enc != "" {
		b := enc == "true"
		q.Encrypted = &b
	}
	if tags := c.QueryParams()["tags"]; len(tags) > 0 {
		q.Tags = tags
	}

	q.Limit, _  = strconv.Atoi(c.QueryParam("limit"))
	q.Offset, _ = strconv.Atoi(c.QueryParam("offset"))
	if q.Limit == 0 {
		q.Limit = 50
	}

	// CSV export
	if c.QueryParam("export") == "csv" {
		q.Limit  = 10000
		q.Offset = 0
		captures, _, err := h.DB.SearchCaptures(c.Request().Context(), q)
		if err != nil {
			return c.JSON(500, map[string]string{"error": err.Error()})
		}

		// Include sniff_mode in filename so passive vs mitm exports are obvious
		mode := "all"
		if q.SniffMode != "" {
			mode = q.SniffMode
		}
		filename := fmt.Sprintf("netsniff-%s-%s.csv", mode, time.Now().Format("20060102-150405"))
		c.Response().Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		c.Response().Header().Set("Content-Type", "text/csv")

		w := csv.NewWriter(c.Response().Writer)
		// sniff_mode is the first column after id so it's immediately visible
		w.Write([]string{
			"id", "sniff_mode", "captured_at",
			"src_ip", "src_port", "dst_ip", "dst_port",
			"protocol", "app_protocol", "encrypted",
			"direction", "tcp_flags", "payload_size",
			"tags", "payload_preview",
		})
		for _, cap := range captures {
			tagsStr := ""
			for i, t := range cap.Tags {
				if i > 0 {
					tagsStr += ","
				}
				tagsStr += t
			}
			w.Write([]string{
				strconv.FormatInt(cap.ID, 10),
				cap.SniffMode,
				cap.CapturedAt.Format(time.RFC3339),
				cap.SrcIP, strconv.Itoa(cap.SrcPort),
				cap.DstIP, strconv.Itoa(cap.DstPort),
				cap.Protocol, cap.AppProtocol,
				strconv.FormatBool(cap.Encrypted),
				cap.Direction, cap.TCPFlags,
				strconv.FormatInt(cap.PayloadSize, 10),
				tagsStr, cap.PayloadPreview,
			})
		}
		w.Flush()
		return nil
	}

	captures, total, err := h.DB.SearchCaptures(c.Request().Context(), q)
	if err != nil {
		log.Printf("SearchCaptures error: %v", err)
		return c.JSON(500, map[string]string{"error": err.Error()})
	}
	return c.JSON(200, map[string]interface{}{
		"captures": captures,
		"total":    total,
		"limit":    q.Limit,
		"offset":   q.Offset,
	})
}

// GET /api/autocomplete?q=...
func (h *Handler) Autocomplete(c echo.Context) error {
	prefix := c.QueryParam("q")
	tags, err := h.DB.AutocompleteTags(c.Request().Context(), prefix, 10)
	if err != nil {
		return c.JSON(500, map[string]string{"error": err.Error()})
	}
	return c.JSON(200, tags)
}

// GET /api/stats
func (h *Handler) GetStats(c echo.Context) error {
	stats, err := h.DB.GetStats(c.Request().Context())
	if err != nil {
		return c.JSON(500, map[string]string{"error": err.Error()})
	}
	return c.JSON(200, stats)
}

// GET /api/services
func (h *Handler) GetServices(c echo.Context) error {
	svcs, err := h.DB.GetServices(c.Request().Context())
	if err != nil {
		return c.JSON(500, map[string]string{"error": err.Error()})
	}
	return c.JSON(200, svcs)
}

// GET /api/protocols
func (h *Handler) GetProtocols(c echo.Context) error {
	protos, err := h.DB.GetProtocols(c.Request().Context())
	if err != nil {
		return c.JSON(500, map[string]string{"error": err.Error()})
	}
	return c.JSON(200, protos)
}

// GET /ws
func (h *Handler) WebSocket(c echo.Context) error {
	conn, err := upgrader.Upgrade(c.Response(), c.Request(), nil)
	if err != nil {
		return err
	}
	defer conn.Close()

	h.Hub.Register(conn)
	defer h.Hub.Unregister(conn)

	// Send current stats on connect
	if stats, err := h.DB.GetStats(c.Request().Context()); err == nil {
		data, _ := json.Marshal(models.WSMessage{Type: "stats", Payload: stats})
		conn.WriteMessage(websocket.TextMessage, data)
	}

	// Keep alive
	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			break
		}
	}
	return nil
}
