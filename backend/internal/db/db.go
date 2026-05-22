package db

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"netsniff/internal/models"
)

type DB struct {
	Pool *pgxpool.Pool
}

func New(connStr string) (*DB, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("pgxpool.New: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping: %w", err)
	}
	return &DB{Pool: pool}, nil
}

func (d *DB) SearchCaptures(ctx context.Context, q models.SearchQuery) ([]models.TrafficCapture, int, error) {
	if q.Limit == 0 {
		q.Limit = 50
	}
	if q.Limit > 10000 {
		q.Limit = 10000
	}

	var conditions []string
	var args []interface{}
	argIdx := 1

	if q.Query != "" {
		conditions = append(conditions, fmt.Sprintf(
			`(tc.src_ip::text ILIKE $%d OR tc.dst_ip::text ILIKE $%d OR tc.app_protocol ILIKE $%d OR tc.payload_preview ILIKE $%d OR $%d = ANY(tc.tags))`,
			argIdx, argIdx+1, argIdx+2, argIdx+3, argIdx+4,
		))
		like := "%" + q.Query + "%"
		args = append(args, like, like, like, like, q.Query)
		argIdx += 5
	}
	if q.Protocol != "" {
		conditions = append(conditions, fmt.Sprintf("tc.app_protocol = $%d", argIdx))
		args = append(args, q.Protocol)
		argIdx++
	}
	if q.Encrypted != nil {
		conditions = append(conditions, fmt.Sprintf("tc.encrypted = $%d", argIdx))
		args = append(args, *q.Encrypted)
		argIdx++
	}
	if q.Direction != "" {
		conditions = append(conditions, fmt.Sprintf("tc.direction = $%d", argIdx))
		args = append(args, q.Direction)
		argIdx++
	}
	if q.SrcIP != "" {
		conditions = append(conditions, fmt.Sprintf("tc.src_ip::text = $%d", argIdx))
		args = append(args, q.SrcIP)
		argIdx++
	}
	if q.DstIP != "" {
		conditions = append(conditions, fmt.Sprintf("tc.dst_ip::text = $%d", argIdx))
		args = append(args, q.DstIP)
		argIdx++
	}
	// Filter by sniff mode (passive | mitm)
	if q.SniffMode != "" {
		conditions = append(conditions, fmt.Sprintf("tc.sniff_mode = $%d", argIdx))
		args = append(args, q.SniffMode)
		argIdx++
	}
	if len(q.Tags) > 0 {
		conditions = append(conditions, fmt.Sprintf("tc.tags && $%d", argIdx))
		args = append(args, q.Tags)
		argIdx++
	}

	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + strings.Join(conditions, " AND ")
	}

	countSQL := fmt.Sprintf(`SELECT COUNT(*) FROM traffic_captures tc %s`, where)
	var total int
	if err := d.Pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count query: %w", err)
	}

	dataSQL := fmt.Sprintf(`
		SELECT 
			tc.id, tc.src_ip::text, tc.dst_ip::text,
			tc.src_port, tc.dst_port,
			tc.src_service_id, tc.dst_service_id,
			COALESCE(sa.name, ''), COALESCE(sb.name, ''),
			tc.protocol, COALESCE(tc.app_protocol, ''),
			tc.encrypted,
			COALESCE(tc.payload_preview, ''),
			COALESCE(tc.payload_size, 0),
			COALESCE(tc.tcp_flags, ''),
			COALESCE(tc.tags, '{}'),
			COALESCE(tc.direction, ''),
			COALESCE(tc.sniff_mode, 'passive'),
			tc.captured_at
		FROM traffic_captures tc
		LEFT JOIN services sa ON sa.id = tc.src_service_id
		LEFT JOIN services sb ON sb.id = tc.dst_service_id
		%s
		ORDER BY tc.captured_at DESC
		LIMIT $%d OFFSET $%d
	`, where, argIdx, argIdx+1)

	args = append(args, q.Limit, q.Offset)

	rows, err := d.Pool.Query(ctx, dataSQL, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("data query: %w", err)
	}
	defer rows.Close()

	var captures []models.TrafficCapture
	for rows.Next() {
		var c models.TrafficCapture
		if err := rows.Scan(
			&c.ID, &c.SrcIP, &c.DstIP,
			&c.SrcPort, &c.DstPort,
			&c.SrcServiceID, &c.DstServiceID,
			&c.SrcServiceName, &c.DstServiceName,
			&c.Protocol, &c.AppProtocol,
			&c.Encrypted,
			&c.PayloadPreview,
			&c.PayloadSize,
			&c.TCPFlags,
			&c.Tags,
			&c.Direction,
			&c.SniffMode,
			&c.CapturedAt,
		); err != nil {
			return nil, 0, err
		}
		captures = append(captures, c)
	}
	return captures, total, nil
}

func (d *DB) AutocompleteTags(ctx context.Context, prefix string, limit int) ([]models.CaptureTag, error) {
	if limit == 0 {
		limit = 10
	}
	rows, err := d.Pool.Query(ctx, `
		SELECT tag, count, last_seen FROM capture_tags
		WHERE tag ILIKE $1
		ORDER BY count DESC, tag
		LIMIT $2
	`, prefix+"%", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tags []models.CaptureTag
	for rows.Next() {
		var t models.CaptureTag
		if err := rows.Scan(&t.Tag, &t.Count, &t.LastSeen); err != nil {
			return nil, err
		}
		tags = append(tags, t)
	}
	return tags, nil
}

func (d *DB) GetStats(ctx context.Context) (*models.TrafficStats, error) {
	var s models.TrafficStats
	err := d.Pool.QueryRow(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE encrypted),
			COUNT(*) FILTER (WHERE NOT encrypted),
			COUNT(*) FILTER (WHERE direction = 'A_TO_B'),
			COUNT(*) FILTER (WHERE direction = 'B_TO_A'),
			COALESCE(SUM(payload_size), 0)
		FROM traffic_captures
	`).Scan(&s.TotalPackets, &s.EncryptedCount, &s.UnencryptedCount, &s.AToB, &s.BToA, &s.TotalBytes)
	if err != nil {
		return nil, err
	}
	if s.TotalPackets > 0 {
		s.EncryptedPct = float64(s.EncryptedCount) / float64(s.TotalPackets) * 100
	}
	return &s, nil
}

func (d *DB) GetServices(ctx context.Context) ([]models.Service, error) {
	rows, err := d.Pool.Query(ctx, `SELECT id, name, ip_address::text, COALESCE(description,''), color, created_at FROM services ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var svcs []models.Service
	for rows.Next() {
		var s models.Service
		if err := rows.Scan(&s.ID, &s.Name, &s.IPAddress, &s.Description, &s.Color, &s.CreatedAt); err != nil {
			return nil, err
		}
		svcs = append(svcs, s)
	}
	return svcs, nil
}

func (d *DB) InsertCapture(ctx context.Context, c *models.TrafficCapture) error {
	_, err := d.Pool.Exec(ctx, `
		INSERT INTO traffic_captures
			(src_ip, dst_ip, src_port, dst_port, src_service_id, dst_service_id,
			 protocol, app_protocol, encrypted, payload_preview, payload_size,
			 tcp_flags, tags, direction, sniff_mode, captured_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
	`,
		c.SrcIP, c.DstIP, c.SrcPort, c.DstPort,
		c.SrcServiceID, c.DstServiceID,
		c.Protocol, c.AppProtocol, c.Encrypted,
		c.PayloadPreview, c.PayloadSize,
		c.TCPFlags, c.Tags, c.Direction, c.SniffMode, c.CapturedAt,
	)
	if err != nil {
		return err
	}

	// Upsert tags
	for _, tag := range c.Tags {
		d.Pool.Exec(ctx, `
			INSERT INTO capture_tags (tag, count, last_seen) VALUES ($1, 1, NOW())
			ON CONFLICT (tag) DO UPDATE SET count = capture_tags.count + 1, last_seen = NOW()
		`, tag)
	}
	return nil
}

func (d *DB) GetProtocols(ctx context.Context) ([]string, error) {
	rows, err := d.Pool.Query(ctx, `SELECT DISTINCT app_protocol FROM traffic_captures WHERE app_protocol IS NOT NULL ORDER BY app_protocol`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var protos []string
	for rows.Next() {
		var p string
		rows.Scan(&p)
		protos = append(protos, p)
	}
	return protos, nil
}
