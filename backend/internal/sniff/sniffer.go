package sniff

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"netsniff/internal/models"
)

type Config struct {
	Interface string
	TargetIPs []string
}

type Sniffer struct {
	config    Config
	onPacket  func(*models.TrafficCapture)
	ipToSvcID map[string]int
}

func New(cfg Config, onPacket func(*models.TrafficCapture)) *Sniffer {
	return &Sniffer{
		config:    cfg,
		onPacket:  onPacket,
		ipToSvcID: make(map[string]int),
	}
}

func (s *Sniffer) SetServiceMap(ipToSvcID map[string]int) {
	s.ipToSvcID = ipToSvcID
}

func (s *Sniffer) Start(ctx context.Context) error {
	if len(s.config.TargetIPs) == 0 {
		return fmt.Errorf("no target IPs configured")
	}

	// Build BPF filter
	hostParts := make([]string, len(s.config.TargetIPs))
	for i, ip := range s.config.TargetIPs {
		hostParts[i] = "host " + ip
	}
	filter := strings.Join(hostParts, " or ")

	iface := s.config.Interface
	if iface == "" {
		iface = detectInterface()
	}

	log.Printf("[sniff] Opening interface %s with filter: %s", iface, filter)

	handle, err := pcap.OpenLive(iface, 65535, true, pcap.BlockForever)
	if err != nil {
		return fmt.Errorf("pcap.OpenLive(%s): %w", iface, err)
	}

	if err := handle.SetBPFFilter(filter); err != nil {
		handle.Close()
		return fmt.Errorf("SetBPFFilter: %w", err)
	}

	go func() {
		<-ctx.Done()
		handle.Close()
	}()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packetSource.NoCopy = true

	log.Printf("[sniff] Sniffing started on %s", iface)
	for packet := range packetSource.Packets() {
		if capture := s.parsePacket(packet); capture != nil {
			s.onPacket(capture)
		}
	}
	return nil
}

func (s *Sniffer) parsePacket(packet gopacket.Packet) *models.TrafficCapture {
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return nil
	}
	ip := ipLayer.(*layers.IPv4)
	srcIP := ip.SrcIP.String()
	dstIP := ip.DstIP.String()

	c := &models.TrafficCapture{
		SrcIP:      srcIP,
		DstIP:      dstIP,
		Protocol:   "TCP",
		CapturedAt: packet.Metadata().Timestamp,
	}
	if c.CapturedAt.IsZero() {
		c.CapturedAt = time.Now()
	}

	// Assign service IDs
	if id, ok := s.ipToSvcID[srcIP]; ok {
		c.SrcServiceID = &id
	}
	if id, ok := s.ipToSvcID[dstIP]; ok {
		c.DstServiceID = &id
	}

	// Determine direction
	if len(s.config.TargetIPs) >= 2 {
		if srcIP == s.config.TargetIPs[0] {
			c.Direction = "A_TO_B"
		} else {
			c.Direction = "B_TO_A"
		}
	}

	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	udpLayer := packet.Layer(layers.LayerTypeUDP)

	if tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)
		c.SrcPort = int(tcp.SrcPort)
		c.DstPort = int(tcp.DstPort)
		c.TCPFlags = buildTCPFlags(tcp)
		c.AppProtocol, c.Encrypted = identifyProtocol(c.SrcPort, c.DstPort, tcp.Payload)
		c.PayloadSize = int64(len(tcp.Payload))
		if !c.Encrypted && len(tcp.Payload) > 0 {
			preview := string(tcp.Payload)
			if len(preview) > 512 {
				preview = preview[:512]
			}
			c.PayloadPreview = preview
		}
		c.Tags = buildTags(c)
	} else if udpLayer != nil {
		udp := udpLayer.(*layers.UDP)
		c.Protocol = "UDP"
		c.SrcPort = int(udp.SrcPort)
		c.DstPort = int(udp.DstPort)
		c.AppProtocol, c.Encrypted = identifyProtocol(c.SrcPort, c.DstPort, udp.Payload)
		c.PayloadSize = int64(len(udp.Payload))
		c.Tags = buildTags(c)
	} else {
		return nil
	}

	return c
}

func identifyProtocol(srcPort, dstPort int, payload []byte) (string, bool) {
	ports := map[int]struct {
		name      string
		encrypted bool
	}{
		80:    {"HTTP", false},
		443:   {"HTTPS", true},
		8080:  {"HTTP", false},
		8443:  {"HTTPS", true},
		53:    {"DNS", false},
		22:    {"SSH", true},
		25:    {"SMTP", false},
		587:   {"SMTP", false},
		5432:  {"PostgreSQL", false},
		3306:  {"MySQL", false},
		6379:  {"Redis", false},
		5672:  {"AMQP", false},
		9092:  {"Kafka", false},
		50051: {"gRPC", true},
	}

	for _, port := range []int{dstPort, srcPort} {
		if p, ok := ports[port]; ok {
			return p.name, p.encrypted
		}
	}

	// Heuristic: check for TLS ClientHello
	if len(payload) > 3 && payload[0] == 0x16 && payload[1] == 0x03 {
		return "TLS", true
	}
	// HTTP detection
	if len(payload) > 4 {
		prefix := string(payload[:min(len(payload), 8)])
		for _, m := range []string{"GET ", "POST ", "PUT ", "DELETE ", "HTTP/"} {
			if strings.HasPrefix(prefix, m) {
				return "HTTP", false
			}
		}
	}
	return "TCP", false
}

func buildTCPFlags(tcp *layers.TCP) string {
	var flags []string
	if tcp.SYN {
		flags = append(flags, "SYN")
	}
	if tcp.ACK {
		flags = append(flags, "ACK")
	}
	if tcp.FIN {
		flags = append(flags, "FIN")
	}
	if tcp.RST {
		flags = append(flags, "RST")
	}
	if tcp.PSH {
		flags = append(flags, "PSH")
	}
	if tcp.URG {
		flags = append(flags, "URG")
	}
	return strings.Join(flags, "|")
}

func buildTags(c *models.TrafficCapture) []string {
	var tags []string
	if c.Encrypted {
		tags = append(tags, "encrypted")
	} else {
		tags = append(tags, "plaintext")
	}
	if c.AppProtocol != "" {
		tags = append(tags, strings.ToLower(c.AppProtocol))
	}
	if c.Direction != "" {
		tags = append(tags, strings.ToLower(strings.ReplaceAll(c.Direction, "_", "-")))
	}
	return tags
}

func detectInterface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "eth0"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		if len(addrs) > 0 {
			return iface.Name
		}
	}
	return "eth0"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
