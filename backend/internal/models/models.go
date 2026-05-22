package models

import "time"

type Service struct {
	ID          int       `json:"id"`
	Name        string    `json:"name"`
	IPAddress   string    `json:"ip_address"`
	Description string    `json:"description"`
	Color       string    `json:"color"`
	CreatedAt   time.Time `json:"created_at"`
}

type TrafficCapture struct {
	ID             int64     `json:"id"`
	SrcIP          string    `json:"src_ip"`
	DstIP          string    `json:"dst_ip"`
	SrcPort        int       `json:"src_port"`
	DstPort        int       `json:"dst_port"`
	SrcServiceID   *int      `json:"src_service_id,omitempty"`
	DstServiceID   *int      `json:"dst_service_id,omitempty"`
	SrcServiceName string    `json:"src_service_name,omitempty"`
	DstServiceName string    `json:"dst_service_name,omitempty"`
	Protocol       string    `json:"protocol"`
	AppProtocol    string    `json:"app_protocol"`
	Encrypted      bool      `json:"encrypted"`
	PayloadPreview string    `json:"payload_preview,omitempty"`
	PayloadSize    int64     `json:"payload_size"`
	TCPFlags       string    `json:"tcp_flags"`
	Tags           []string  `json:"tags"`
	Direction      string    `json:"direction"`
	// SniffMode records how the packet was captured: "passive" or "mitm".
	// Populated from the SNIFF_MODE env var at startup; carried through to DB
	// and the CSV export so exported files are self-describing.
	SniffMode  string    `json:"sniff_mode"`
	CapturedAt time.Time `json:"captured_at"`
}

type CaptureTag struct {
	Tag      string    `json:"tag"`
	Count    int       `json:"count"`
	LastSeen time.Time `json:"last_seen"`
}

type TrafficStats struct {
	TotalPackets     int64   `json:"total_packets"`
	EncryptedCount   int64   `json:"encrypted_count"`
	UnencryptedCount int64   `json:"unencrypted_count"`
	AToB             int64   `json:"a_to_b"`
	BToA             int64   `json:"b_to_a"`
	TotalBytes       int64   `json:"total_bytes"`
	EncryptedPct     float64 `json:"encrypted_pct"`
}

type SearchQuery struct {
	Query     string   `json:"query"     query:"q"`
	Protocol  string   `json:"protocol"  query:"protocol"`
	Encrypted *bool    `json:"encrypted" query:"encrypted"`
	Direction string   `json:"direction" query:"direction"`
	SrcIP     string   `json:"src_ip"    query:"src_ip"`
	DstIP     string   `json:"dst_ip"    query:"dst_ip"`
	SniffMode string   `json:"sniff_mode" query:"sniff_mode"` // filter by passive|mitm
	Tags      []string `json:"tags"      query:"tags"`
	Limit     int      `json:"limit"     query:"limit"`
	Offset    int      `json:"offset"    query:"offset"`
	ExportCSV bool     `json:"export_csv" query:"export_csv"`
}

type WSMessage struct {
	Type    string      `json:"type"`
	Payload interface{} `json:"payload"`
}
