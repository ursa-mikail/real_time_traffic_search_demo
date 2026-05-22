package main

import (
	"context"
	"fmt"
	"log"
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
	dsn        := getEnv("DATABASE_URL", "postgres://netsniff:netsniff@localhost:5432/netsniff?sslmode=disable")
	port       := getEnv("PORT", "8080")
	targetIPs  := strings.Split(getEnv("TARGET_IPS", "192.168.1.100,10.0.0.50"), ",")
	netIface   := getEnv("NET_INTERFACE", "")
	sniffEnabled := getEnv("SNIFF_ENABLED", "false") == "true"
	sniffMode  := getEnv("SNIFF_MODE", "passive") // "passive" | "mitm"

	if sniffMode != "passive" && sniffMode != "mitm" {
		log.Printf("WARNING: unknown SNIFF_MODE=%q, defaulting to 'passive'", sniffMode)
		sniffMode = "passive"
	}
	log.Printf("NetSniff starting — sniff_mode=%s", sniffMode)

	// Wait for Postgres
	var database *db.DB
	var err error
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

	// stamp is a closure that tags every capture with the current sniff mode
	stamp := func(c *models.TrafficCapture) {
		c.SniffMode = sniffMode
	}

	if sniffEnabled {
		svcMap := make(map[string]int)
		if svcs, err := database.GetServices(context.Background()); err == nil {
			for _, s := range svcs {
				svcMap[s.IPAddress] = s.ID
			}
		}
		sniffer := sniff.New(sniff.Config{
			Interface: netIface,
			TargetIPs: targetIPs,
		}, func(capture *models.TrafficCapture) {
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
		log.Println("Sniffer disabled (SNIFF_ENABLED=false). Using simulated demo data.")
		go simulateLivePackets(database, hub, targetIPs, stamp)
	}

	e := echo.New()
	e.HideBanner = true
	e.Use(middleware.Logger())
	e.Use(middleware.Recover())

	corsHandler := cors.New(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"*"},
		AllowCredentials: true,
	})
	e.Use(echo.WrapMiddleware(corsHandler.Handler))

	// Routes
	api := e.Group("/api")
	api.GET("/captures",    h.ListCaptures)
	api.GET("/autocomplete", h.Autocomplete)
	api.GET("/stats",       h.GetStats)
	api.GET("/services",    h.GetServices)
	api.GET("/protocols",   h.GetProtocols)
	e.GET("/ws",            h.WebSocket)

	// Health (used by up.sh readiness check)
	e.GET("/health", func(c echo.Context) error {
		return c.JSON(200, map[string]string{"status": "ok", "sniff_mode": sniffMode})
	})

	log.Printf("NetSniff backend listening on :%s", port)
	e.Logger.Fatal(e.Start(":" + port))
}

func simulateLivePackets(database *db.DB, hub *handlers.Hub, targetIPs []string, stamp func(*models.TrafficCapture)) {
	protocols := []struct {
		name string
		enc  bool
		port int
	}{
		{"HTTP", false, 8080},
		{"HTTPS", true, 443},
		{"gRPC", true, 50051},
		{"DNS", false, 53},
		{"TCP", false, 9000},
	}
	flags   := []string{"SYN", "ACK", "SYNACK", "PSH", "FINACK"}
	tagSets := [][]string{
		{"health-check", "prod"},
		{"auth", "staging"},
		{"api-call", "prod"},
		{"db-query", "dev"},
		{"error", "prod"},
		{"cache-hit", "staging"},
	}

	srcIP := "192.168.1.100"
	dstIP := "10.0.0.50"
	if len(targetIPs) >= 2 {
		srcIP = targetIPs[0]
		dstIP = targetIPs[1]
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

		tags := tagSets[i%len(tagSets)]
		if p.enc {
			tags = append(tags, "encrypted")
		} else {
			tags = append(tags, "plaintext")
		}

		var payload string
		if !p.enc {
			payload = "GET /api/v1/data HTTP/1.1\r\nHost: service-b\r\nX-Request-ID: " + fmt.Sprintf("%d", i)
		}

		one := 1
		two := 2
		c := &models.TrafficCapture{
			SrcIP:          src,
			DstIP:          dst,
			SrcPort:        srcPort,
			DstPort:        dstPort,
			SrcServiceID:   &one,
			DstServiceID:   &two,
			Protocol:       "TCP",
			AppProtocol:    p.name,
			Encrypted:      p.enc,
			PayloadPreview: payload,
			PayloadSize:    int64(512 + i*37%8192),
			TCPFlags:       flags[i%len(flags)],
			Tags:           tags,
			Direction:      dir,
			CapturedAt:     time.Now(),
		}
		if dir == "B_TO_A" {
			c.SrcServiceID = &two
			c.DstServiceID = &one
		}

		stamp(c) // tag with passive|mitm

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

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
