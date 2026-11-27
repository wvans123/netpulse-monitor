package parser

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"netpulse/internal/model"
)

func buildIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	ipLen := 20 + 20 + len(payload)
	buf := make([]byte, ipLen)
	buf[0] = 0x45 // v4, ihl=5
	binary.BigEndian.PutUint16(buf[2:4], uint16(ipLen))
	buf[8] = 64 // TTL
	buf[9] = 6  // TCP
	copy(buf[12:16], net.ParseIP(srcIP).To4())
	copy(buf[16:20], net.ParseIP(dstIP).To4())

	// TCP header
	binary.BigEndian.PutUint16(buf[20:22], srcPort)
	binary.BigEndian.PutUint16(buf[22:24], dstPort)
	buf[32] = 0x50 // data offset 5
	buf[33] = flags
	binary.BigEndian.PutUint16(buf[34:36], 65535)
	copy(buf[40:], payload)
	return buf
}

func buildIPv4UDP(srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	ipLen := 20 + 8 + len(payload)
	buf := make([]byte, ipLen)
	buf[0] = 0x45
	binary.BigEndian.PutUint16(buf[2:4], uint16(ipLen))
	buf[8] = 64
	buf[9] = 17 // UDP
	copy(buf[12:16], net.ParseIP(srcIP).To4())
	copy(buf[16:20], net.ParseIP(dstIP).To4())

	binary.BigEndian.PutUint16(buf[20:22], srcPort)
	binary.BigEndian.PutUint16(buf[22:24], dstPort)
	binary.BigEndian.PutUint16(buf[24:26], uint16(8+len(payload)))
	copy(buf[28:], payload)
	return buf
}

func buildTLSClientHello(sni string) []byte {
	// Build SNI extension
	sniBytes := []byte(sni)
	var sniExt bytes.Buffer
	binary.Write(&sniExt, binary.BigEndian, uint16(0x0000)) // type SNI
	binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)+5))
	binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)+3))
	sniExt.WriteByte(0) // host_name
	binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)))
	sniExt.Write(sniBytes)

	// Build ClientHello body
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})       // TLS 1.2
	body.Write(make([]byte, 32))         // Random
	body.WriteByte(0)                    // SessionID len
	binary.Write(&body, binary.BigEndian, uint16(2))
	body.Write([]byte{0x13, 0x01})       // 1 cipher suite
	body.Write([]byte{0x01, 0x00})       // compression
	binary.Write(&body, binary.BigEndian, uint16(sniExt.Len()))
	body.Write(sniExt.Bytes())

	// Handshake header
	var hs bytes.Buffer
	hs.WriteByte(1) // ClientHello
	hs.WriteByte(0)
	binary.Write(&hs, binary.BigEndian, uint16(body.Len()))
	hs.Write(body.Bytes())

	// TLS record header
	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestParseTLSClientHello(t *testing.T) {
	ch := buildTLSClientHello("api.github.com")
	pkt := buildIPv4TCP("192.168.1.10", "140.82.112.6", 54321, 443, 0x18, ch)
	res, ok := ParseIPPacket(pkt)
	if !ok {
		t.Fatal("failed to parse TLS packet")
	}
	if res.Event.Protocol != "TLS" {
		t.Fatalf("expected TLS protocol, got %s", res.Event.Protocol)
	}
	if res.ExtractedHost != "api.github.com" {
		t.Fatalf("expected SNI api.github.com, got %q", res.ExtractedHost)
	}
	if res.Event.Decoded.TLS == nil || res.Event.Decoded.TLS.SNI != "api.github.com" {
		t.Fatalf("missing decoded TLS SNI")
	}
}

func TestParseHTTP(t *testing.T) {
	httpPayload := []byte("POST /v1/collect HTTP/1.1\r\nHost: telemetry.example.com\r\nContent-Type: application/json\r\n\r\n{\"event\":\"heartbeat\"}")
	pkt := buildIPv4TCP("192.168.1.10", "93.184.216.34", 51111, 80, 0x18, httpPayload)
	res, ok := ParseIPPacket(pkt)
	if !ok {
		t.Fatal("failed to parse HTTP packet")
	}
	if res.Event.Protocol != "HTTP" {
		t.Fatalf("expected HTTP, got %s", res.Event.Protocol)
	}
	if res.ExtractedHost != "telemetry.example.com" {
		t.Fatalf("expected Host telemetry.example.com, got %q", res.ExtractedHost)
	}
	if res.Event.Decoded.HTTP.Method != "POST" || res.Event.Decoded.HTTP.Path != "/v1/collect" {
		t.Fatalf("unexpected HTTP decode: %+v", res.Event.Decoded.HTTP)
	}
}

func TestParseDNSResponse(t *testing.T) {
	// DNS response: example.com -> 93.184.216.34
	var dns bytes.Buffer
	dns.Write([]byte{0x12, 0x34}) // TxID
	dns.Write([]byte{0x81, 0x80}) // Response, NOERROR
	dns.Write([]byte{0x00, 0x01}) // QD=1
	dns.Write([]byte{0x00, 0x01}) // AN=1
	dns.Write([]byte{0x00, 0x00, 0x00, 0x00})
	// Question: example.com
	dns.Write([]byte{7})
	dns.WriteString("example")
	dns.Write([]byte{3})
	dns.WriteString("com")
	dns.WriteByte(0)
	dns.Write([]byte{0x00, 0x01, 0x00, 0x01}) // A IN
	// Answer: pointer to offset 12 (0xc00c)
	dns.Write([]byte{0xc0, 0x0c})
	dns.Write([]byte{0x00, 0x01, 0x00, 0x01}) // A IN
	dns.Write([]byte{0x00, 0x00, 0x00, 0x3c}) // TTL 60
	dns.Write([]byte{0x00, 0x04})             // RDLENGTH 4
	dns.Write([]byte{93, 184, 216, 34})

	pkt := buildIPv4UDP("8.8.8.8", "192.168.1.10", 53, 55001, dns.Bytes())
	res, ok := ParseIPPacket(pkt)
	if !ok {
		t.Fatal("failed to parse DNS packet")
	}
	if res.Event.Protocol != "DNS" {
		t.Fatalf("expected DNS, got %s", res.Event.Protocol)
	}
	if len(res.DNSBindings) != 1 || res.DNSBindings[0].Domain != "example.com" || res.DNSBindings[0].IP != "93.184.216.34" {
		t.Fatalf("unexpected DNS bindings: %+v", res.DNSBindings)
	}
}

func TestWritePCAP(t *testing.T) {
	pkt := buildIPv4TCP("192.168.1.10", "1.1.1.1", 12345, 443, 0x02, nil)
	res, _ := ParseIPPacket(pkt)
	res.Event.Timestamp = 1700000000123

	var out bytes.Buffer
	if err := WritePCAP(&out, []model.PacketEvent{res.Event}); err != nil {
		t.Fatalf("WritePCAP failed: %v", err)
	}
	if out.Len() != 24+16+len(pkt) {
		t.Fatalf("unexpected pcap length: got %d, want %d", out.Len(), 24+16+len(pkt))
	}
}
