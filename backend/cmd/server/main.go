package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/rs/cors"
	"netsniff/internal/db"
	"netsniff/internal/handlers"
	"netsniff/internal/models"
	"netsniff/internal/sniff"
)

func main() {
	dsn          := getEnv("DATABASE_URL", "postgres://netsniff:netsniff@localhost:5432/netsniff?sslmode=disable")
	port         := getEnv("PORT", "8080")
	targetIPs    := strings.Split(getEnv("TARGET_IPS", "192.168.1.100,10.0.0.50"), ",")
	netIface     := getEnv("NET_INTERFACE", "")
	sniffEnabled := getEnv("SNIFF_ENABLED", "false") == "true"
	sniffMode    := getEnv("SNIFF_MODE", "passive")
	keylogPath   := getEnv("KEYLOG_PATH", "/app/keylog/sslkeylog.log")

	if sniffMode != "passive" && sniffMode != "mitm" {
		log.Printf("WARNING: unknown SNIFF_MODE=%q, defaulting to 'passive'", sniffMode)
		sniffMode = "passive"
	}
	log.Printf("NetSniff starting — sniff_mode=%s  keylog=%s", sniffMode, keylogPath)

	// ── Open the NSS key log file ────────────────────────────────────────────
	// Ensure the directory exists (the volume mount creates it, but be safe).
	if err := os.MkdirAll(keylogDirOf(keylogPath), 0755); err != nil {
		log.Printf("WARNING: could not create keylog dir: %v", err)
	}
	keylogFile, err := os.OpenFile(keylogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0640)
	if err != nil {
		log.Printf("WARNING: could not open keylog file %s: %v — keylogging disabled", keylogPath, err)
		keylogFile = nil
	} else {
		// Write a fresh-session marker so analysts can identify session boundaries
		fmt.Fprintf(keylogFile, "\n# --- NetSniff session started %s ---\n", time.Now().UTC().Format(time.RFC3339))
		log.Printf("TLS key log: writing to %s", keylogPath)
	}

	// ── Wait for Postgres ─────────────────────────────────────────────────────
	var database *db.DB
	for i := 0; i < 20; i++ {
		database, err = db.New(dsn)
		if err == nil {
			break
		}
		log.Printf("Waiting for database... (%d/20): %v", i+1, err)
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	log.Println("Connected to database")

	hub := handlers.NewHub()
	h   := handlers.New(database, hub)

	stamp := func(c *models.TrafficCapture) { c.SniffMode = sniffMode }

	if sniffEnabled {
		svcMap := make(map[string]int)
		if svcs, _ := database.GetServices(context.Background()); svcs != nil {
			for _, s := range svcs {
				svcMap[s.IPAddress] = s.ID
			}
		}
		sniffer := sniff.New(sniff.Config{Interface: netIface, TargetIPs: targetIPs},
			func(capture *models.TrafficCapture) {
				stamp(capture)
				ctx := context.Background()
				if err := database.InsertCapture(ctx, capture); err != nil {
					log.Printf("InsertCapture error: %v", err)
					return
				}
				hub.Broadcast(capture)
				if stats, err := database.GetStats(ctx); err == nil {
					hub.BroadcastStats(stats)
				}
			})
		sniffer.SetServiceMap(svcMap)
		go func() {
			if err := sniffer.Start(context.Background()); err != nil {
				log.Printf("Sniffer error (may need root/libpcap): %v", err)
			}
		}()
	} else {
		log.Println("Sniffer disabled — using simulated demo data.")
		go simulateLivePackets(database, hub, targetIPs, stamp)
	}

	// ── Demo TLS client: makes real outbound HTTPS requests ──────────────────
	// This is what generates entries in the keylog file. It is NOT capturing
	// user input — it is a synthetic client making test requests so developers
	// have real TLS session keys to load into Wireshark.
	if keylogFile != nil {
		go runDemoTLSClient(keylogFile)
	}

	// ── Echo routes ───────────────────────────────────────────────────────────
	e := echo.New()
	e.HideBanner = true
	e.Use(middleware.Logger())
	e.Use(middleware.Recover())
	e.Use(echo.WrapMiddleware(cors.New(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"*"},
		AllowCredentials: true,
	}).Handler))

	api := e.Group("/api")
	api.GET("/captures",     h.ListCaptures)
	api.GET("/autocomplete", h.Autocomplete)
	api.GET("/stats",        h.GetStats)
	api.GET("/services",     h.GetServices)
	api.GET("/protocols",    h.GetProtocols)

	// Keylog endpoints
	api.GET("/keylog/info",     keylogInfoHandler(keylogPath))
	api.GET("/keylog/download", keylogDownloadHandler(keylogPath))

	e.GET("/ws", h.WebSocket)
	e.GET("/health", func(c echo.Context) error {
		return c.JSON(200, map[string]string{"status": "ok", "sniff_mode": sniffMode})
	})

	log.Printf("NetSniff backend listening on :%s", port)
	e.Logger.Fatal(e.Start(":" + port))
}

// ── Keylog API handlers ───────────────────────────────────────────────────────

// GET /api/keylog/info — returns file metadata so the UI can show status
func keylogInfoHandler(path string) echo.HandlerFunc {
	return func(c echo.Context) error {
		info, err := os.Stat(path)
		if err != nil {
			return c.JSON(200, map[string]interface{}{
				"exists":      false,
				"path":        path,
				"host_path":   "./frontend/tmp/sslkeylog.log",
				"size_bytes":  0,
				"line_count":  0,
				"modified_at": nil,
			})
		}
		// Count lines quickly
		f, _ := os.Open(path)
		lines := 0
		if f != nil {
			buf := make([]byte, 32*1024)
			for {
				n, err := f.Read(buf)
				for _, b := range buf[:n] {
					if b == '\n' {
						lines++
					}
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					break
				}
			}
			f.Close()
		}
		return c.JSON(200, map[string]interface{}{
			"exists":      true,
			"path":        path,
			"host_path":   "./frontend/tmp/sslkeylog.log",
			"size_bytes":  info.Size(),
			"line_count":  lines,
			"modified_at": info.ModTime().UTC().Format(time.RFC3339),
		})
	}
}

// GET /api/keylog/download — serves the file as an attachment
func keylogDownloadHandler(path string) echo.HandlerFunc {
	return func(c echo.Context) error {
		_, err := os.Stat(path)
		if err != nil {
			return c.JSON(404, map[string]string{"error": "keylog file not found"})
		}
		return c.Attachment(path, "sslkeylog.log")
	}
}

// ── Demo TLS client ───────────────────────────────────────────────────────────
// Periodically makes real HTTPS requests to public endpoints so that
// genuine TLS pre-master secrets are written to the keylog file.
// This lets developers practise loading the keylog into Wireshark against
// real captured traffic — no user input is involved.
func runDemoTLSClient(keylogWriter io.Writer) {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			KeyLogWriter: keylogWriter, // <-- writes CLIENT_RANDOM lines to the file
		},
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	// Benign public endpoints — only used to generate key material
	targets := []string{
		"https://httpbin.org/get",
		"https://api.github.com/zen",
		"https://jsonplaceholder.typicode.com/todos/1",
	}

	log.Println("[keylog] Demo TLS client started — writing session keys to keylog file")
	i := 0
	for {
		// Space out requests: one every 30–90 s
		delay := time.Duration(30+i%60) * time.Second
		time.Sleep(delay)

		url := targets[i%len(targets)]
		resp, err := client.Get(url)
		if err != nil {
			log.Printf("[keylog] demo request to %s failed: %v", url, err)
		} else {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			log.Printf("[keylog] demo TLS request to %s — session keys logged", url)
		}
		i++
	}
}

// ── Simulator ─────────────────────────────────────────────────────────────────

func simulateLivePackets(database *db.DB, hub *handlers.Hub, targetIPs []string, stamp func(*models.TrafficCapture)) {
	protocols := []struct{ name string; enc bool; port int }{
		{"HTTP", false, 8080}, {"HTTPS", true, 443}, {"gRPC", true, 50051},
		{"DNS", false, 53}, {"TCP", false, 9000},
	}
	flags   := []string{"SYN", "ACK", "SYNACK", "PSH", "FINACK"}
	tagSets := [][]string{
		{"health-check", "prod"}, {"auth", "staging"}, {"api-call", "prod"},
		{"db-query", "dev"}, {"error", "prod"}, {"cache-hit", "staging"},
	}

	srcIP, dstIP := "192.168.1.100", "10.0.0.50"
	if len(targetIPs) >= 2 {
		srcIP, dstIP = targetIPs[0], targetIPs[1]
	}

	i := 0
	for {
		time.Sleep(time.Duration(800+i%700) * time.Millisecond)
		p := protocols[i%len(protocols)]
		dir := "A_TO_B"
		src, dst := srcIP, dstIP
		srcPort, dstPort := 49000+(i%1000), p.port
		if i%3 == 0 {
			dir = "B_TO_A"
			src, dst = dstIP, srcIP
			srcPort, dstPort = p.port, 49000+(i%1000)
		}

		tags := append([]string{}, tagSets[i%len(tagSets)]...)
		if p.enc {
			tags = append(tags, "encrypted")
		} else {
			tags = append(tags, "plaintext")
		}

		var payload string
		if !p.enc {
			payload = fmt.Sprintf("GET /api/v1/data HTTP/1.1\r\nHost: service-b\r\nX-Request-ID: %d", i)
		}

		one, two := 1, 2
		c := &models.TrafficCapture{
			SrcIP: src, DstIP: dst, SrcPort: srcPort, DstPort: dstPort,
			SrcServiceID: &one, DstServiceID: &two,
			Protocol: "TCP", AppProtocol: p.name, Encrypted: p.enc,
			PayloadPreview: payload, PayloadSize: int64(512 + i*37%8192),
			TCPFlags: flags[i%len(flags)], Tags: tags, Direction: dir,
			CapturedAt: time.Now(),
		}
		if dir == "B_TO_A" {
			c.SrcServiceID, c.DstServiceID = &two, &one
		}
		stamp(c)

		ctx := context.Background()
		if err := database.InsertCapture(ctx, c); err != nil {
			log.Printf("sim insert error: %v", err)
		} else {
			hub.Broadcast(c)
			if stats, err := database.GetStats(ctx); err == nil {
				hub.BroadcastStats(stats)
			}
		}
		i++
	}
}

func keylogDirOf(path string) string {
	idx := strings.LastIndex(path, "/")
	if idx < 0 {
		return "."
	}
	return path[:idx]
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
