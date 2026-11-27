package parser

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"netpulse/internal/model"
)

type DNSBinding struct {
	Domain string
	IP     string
}

type ParseResult struct {
	Event       model.PacketEvent
	DNSBindings []DNSBinding
	ExtractedHost string
	HostSource    string
}

const maxStoredPayload = 4096
const maxStoredPacket = 4096

// ParseEthernetFrame parses an Ethernet II frame (optionally with 802.1Q VLAN tag)
// and delegates the IPv4/IPv6 payload to ParseIPPacket.
func ParseEthernetFrame(frame []byte) (*ParseResult, bool) {
	if len(frame) < 14 {
		return nil, false
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	offset := 14
	if etherType == 0x8100 && len(frame) >= 18 {
		etherType = binary.BigEndian.Uint16(frame[16:18])
		offset = 18
	}
	if etherType != 0x0800 && etherType != 0x86DD {
		return nil, false
	}
	return ParseIPPacket(frame[offset:])
}

// ParseIPPacket parses a raw IPv4 or IPv6 packet (as received from Windows SIO_RCVALL or raw IP capture).
func ParseIPPacket(raw []byte) (*ParseResult, bool) {
	if len(raw) < 20 {
		return nil, false
	}
	version := raw[0] >> 4
	switch version {
	case 4:
		return parseIPv4(raw)
	case 6:
		return parseIPv6(raw)
	default:
		return nil, false
	}
}

func parseIPv4(raw []byte) (*ParseResult, bool) {
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl {
		return nil, false
	}
	totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if totalLen < ihl {
		totalLen = len(raw)
	}
	if totalLen > len(raw) {
		totalLen = len(raw)
	}
	id := binary.BigEndian.Uint16(raw[4:6])
	flagsFrag := binary.BigEndian.Uint16(raw[6:8])
	var ipFlags []string
	if flagsFrag&0x4000 != 0 {
		ipFlags = append(ipFlags, "DF")
	}
	if flagsFrag&0x2000 != 0 {
		ipFlags = append(ipFlags, "MF")
	}
	ttl := raw[8]
	proto := raw[9]
	srcIP := net.IP(raw[12:16]).String()
	dstIP := net.IP(raw[16:20]).String()

	decoded := &model.DecodedLayers{
		IP: &model.DecodedIP{
			Version:   4,
			TTL:       ttl,
			Protocol:  proto,
			HeaderLen: ihl,
			TotalLen:  totalLen,
			ID:        id,
			Flags:     strings.Join(ipFlags, ","),
		},
	}

	return parseTransport(raw[:totalLen], raw[ihl:totalLen], srcIP, dstIP, proto, totalLen, decoded)
}

func parseIPv6(raw []byte) (*ParseResult, bool) {
	if len(raw) < 40 {
		return nil, false
	}
	payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
	nextHdr := raw[6]
	hopLimit := raw[7]
	srcIP := net.IP(raw[8:24]).String()
	dstIP := net.IP(raw[24:40]).String()
	totalLen := 40 + payloadLen
	if totalLen > len(raw) {
		totalLen = len(raw)
	}

	// Skip common IPv6 extension headers if present
	offset := 40
	for hops := 0; hops < 4; hops++ {
		if nextHdr == 0 || nextHdr == 43 || nextHdr == 60 {
			if offset+2 > totalLen {
				break
			}
			extLen := (int(raw[offset+1]) + 1) * 8
			nextHdr = raw[offset]
			offset += extLen
		} else {
			break
		}
	}
	if offset > totalLen {
		return nil, false
	}

	decoded := &model.DecodedLayers{
		IP: &model.DecodedIP{
			Version:   6,
			TTL:       hopLimit,
			Protocol:  nextHdr,
			HeaderLen: offset,
			TotalLen:  totalLen,
		},
	}

	return parseTransport(raw[:totalLen], raw[offset:totalLen], srcIP, dstIP, nextHdr, totalLen, decoded)
}

func parseTransport(fullIP, l4 []byte, srcIP, dstIP string, proto uint8, totalLen int, decoded *model.DecodedLayers) (*ParseResult, bool) {
	res := &ParseResult{
		Event: model.PacketEvent{
			SrcIP:   srcIP,
			DstIP:   dstIP,
			Size:    totalLen,
			Decoded: decoded,
		},
	}

	// Store bounded raw IP packet for .pcap export
	pktCopyLen := len(fullIP)
	if pktCopyLen > maxStoredPacket {
		pktCopyLen = maxStoredPacket
	}
	res.Event.RawPacket = make([]byte, pktCopyLen)
	copy(res.Event.RawPacket, fullIP[:pktCopyLen])

	var payload []byte

	switch proto {
	case 6: // TCP
		if len(l4) < 20 {
			return nil, false
		}
		srcPort := binary.BigEndian.Uint16(l4[0:2])
		dstPort := binary.BigEndian.Uint16(l4[2:4])
		seq := binary.BigEndian.Uint32(l4[4:8])
		ack := binary.BigEndian.Uint32(l4[8:12])
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || dataOff > len(l4) {
			dataOff = 20
		}
		flagByte := l4[13]
		flags := formatTCPFlags(flagByte)
		win := binary.BigEndian.Uint16(l4[14:16])
		payload = l4[dataOff:]

		res.Event.Transport = "TCP"
		res.Event.Protocol = "TCP"
		res.Event.SrcPort = srcPort
		res.Event.DstPort = dstPort
		res.Event.TCPFlags = flags
		decoded.Transport = &model.DecodedTransport{
			Protocol: "TCP",
			SrcPort:  srcPort,
			DstPort:  dstPort,
			Seq:      seq,
			Ack:      ack,
			Window:   win,
			Flags:    flags,
		}

	case 17: // UDP
		if len(l4) < 8 {
			return nil, false
		}
		srcPort := binary.BigEndian.Uint16(l4[0:2])
		dstPort := binary.BigEndian.Uint16(l4[2:4])
		payload = l4[8:]

		res.Event.Transport = "UDP"
		res.Event.Protocol = "UDP"
		res.Event.SrcPort = srcPort
		res.Event.DstPort = dstPort
		decoded.Transport = &model.DecodedTransport{
			Protocol: "UDP",
			SrcPort:  srcPort,
			DstPort:  dstPort,
		}

	case 1, 58: // ICMP / ICMPv6
		res.Event.Transport = "ICMP"
		res.Event.Protocol = "ICMP"
		if len(l4) >= 2 {
			decoded.Transport = &model.DecodedTransport{
				Protocol: "ICMP",
				ICMPType: l4[0],
				ICMPCode: l4[1],
			}
			if len(l4) > 8 {
				payload = l4[8:]
			}
			res.Event.Summary = icmpSummary(proto == 58, l4[0], l4[1], len(payload))
		} else {
			res.Event.Summary = "ICMP 报文"
		}

	default:
		res.Event.Transport = fmt.Sprintf("IP-%d", proto)
		res.Event.Protocol = res.Event.Transport
		payload = l4
		res.Event.Summary = fmt.Sprintf("IP 协议 #%d (%d B)", proto, len(payload))
	}

	res.Event.PayloadSize = len(payload)
	if len(payload) > 0 {
		capLen := len(payload)
		if capLen > maxStoredPayload {
			capLen = maxStoredPayload
		}
		res.Event.RawPayload = make([]byte, capLen)
		copy(res.Event.RawPayload, payload[:capLen])
		res.Event.PayloadPreview = ExtractSingleLinePreview(payload, 140)
	}

	inspectL7(res, payload)
	return res, true
}

func inspectL7(res *ParseResult, payload []byte) {
	ev := &res.Event
	srcP := ev.SrcPort
	dstP := ev.DstPort

	// 1. DNS (UDP/TCP 53, mDNS 5353)
	if (ev.Transport == "UDP" || ev.Transport == "TCP") && (srcP == 53 || dstP == 53 || srcP == 5353 || dstP == 5353) && len(payload) >= 12 {
		dnsData := payload
		if ev.Transport == "TCP" && len(payload) > 14 {
			dnsData = payload[2:]
		}
		if decodedDNS, bindings, ok := parseDNS(dnsData); ok {
			ev.Decoded.DNS = decodedDNS
			res.DNSBindings = bindings
			if srcP == 5353 || dstP == 5353 {
				ev.Protocol = "mDNS"
			} else {
				ev.Protocol = "DNS"
			}
			if len(decodedDNS.Questions) > 0 {
				qParts := strings.SplitN(decodedDNS.Questions[0], " ", 2)
				if len(qParts) == 2 {
					res.ExtractedHost = qParts[1]
					res.HostSource = "dns"
				}
			}
			if decodedDNS.IsResponse {
				if len(decodedDNS.Answers) > 0 {
					ev.Summary = fmt.Sprintf("DNS 响应: %s → %s", firstOr(decodedDNS.Questions, "Query"), strings.Join(limitSlice(decodedDNS.Answers, 2), ", "))
				} else {
					ev.Summary = fmt.Sprintf("DNS 响应 (%s): %s", decodedDNS.RCode, firstOr(decodedDNS.Questions, ""))
				}
			} else {
				ev.Summary = fmt.Sprintf("DNS 查询: %s", strings.Join(limitSlice(decodedDNS.Questions, 2), ", "))
			}
			return
		}
	}

	// 2. TLS / HTTPS (any TCP port with TLS record header)
	if ev.Transport == "TCP" && len(payload) >= 5 {
		if decodedTLS, ok := parseTLS(payload); ok {
			ev.Decoded.TLS = decodedTLS
			ev.Protocol = "TLS"
			if decodedTLS.SNI != "" {
				res.ExtractedHost = decodedTLS.SNI
				res.HostSource = "sni"
				alpnStr := ""
				if len(decodedTLS.ALPN) > 0 {
					alpnStr = ", ALPN: " + strings.Join(decodedTLS.ALPN, "/")
				}
				ev.Summary = fmt.Sprintf("TLS ClientHello → %s (%s%s)", decodedTLS.SNI, decodedTLS.Version, alpnStr)
			} else {
				ev.Summary = fmt.Sprintf("TLS %s (%s, %d B)", decodedTLS.RecordType, decodedTLS.Version, len(payload))
			}
			return
		}
	}

	// 3. HTTP/1.x plaintext
	if ev.Transport == "TCP" && len(payload) >= 12 {
		if decodedHTTP, ok := parseHTTP(payload); ok {
			ev.Decoded.HTTP = decodedHTTP
			ev.Protocol = "HTTP"
			if decodedHTTP.Host != "" {
				hostOnly := decodedHTTP.Host
				if idx := strings.IndexByte(hostOnly, ':'); idx > 0 {
					hostOnly = hostOnly[:idx]
				}
				res.ExtractedHost = hostOnly
				res.HostSource = "http"
			}
			if decodedHTTP.IsResponse {
				ev.Summary = fmt.Sprintf("HTTP 响应 %s (%s)", decodedHTTP.Status, decodedHTTP.ContentType)
			} else {
				hostTag := ""
				if decodedHTTP.Host != "" {
					hostTag = " [" + decodedHTTP.Host + "]"
				}
				ev.Summary = fmt.Sprintf("HTTP %s %s%s", decodedHTTP.Method, truncateStr(decodedHTTP.Path, 60), hostTag)
			}
			return
		}
	}

	// 4. QUIC (UDP 443 / 8443)
	if ev.Transport == "UDP" && (dstP == 443 || srcP == 443 || dstP == 8443 || srcP == 8443) {
		ev.Protocol = "QUIC"
		if len(payload) > 0 && (payload[0]&0x80) != 0 {
			ev.Summary = fmt.Sprintf("QUIC/HTTP3 握手包 (%d B)", len(payload))
		} else {
			ev.Summary = fmt.Sprintf("QUIC/HTTP3 加密数据 (%d B)", len(payload))
		}
		return
	}

	// 5. Well-known service classification by port
	if ev.Transport == "TCP" || ev.Transport == "UDP" {
		if svc := classifyByPort(ev.Transport, srcP, dstP); svc != "" {
			ev.Protocol = svc
		}
	}

	// 6. Default informative summary
	if ev.Summary == "" {
		switch ev.Transport {
		case "TCP":
			if len(payload) == 0 {
				ev.Summary = fmt.Sprintf("TCP [%s] 握手/控制帧", ev.TCPFlags)
			} else if ev.Protocol == "TLS" {
				ev.Summary = fmt.Sprintf("TLS/HTTPS 加密数据 (%d B)", len(payload))
			} else if ev.PayloadPreview != "" && isMostlyPrintable(payload) {
				ev.Summary = fmt.Sprintf("%s 明文 (%d B): %s", ev.Protocol, len(payload), truncateStr(ev.PayloadPreview, 64))
			} else {
				ev.Summary = fmt.Sprintf("%s [%s] 载荷 %d B", ev.Protocol, ev.TCPFlags, len(payload))
			}
		case "UDP":
			if ev.PayloadPreview != "" && isMostlyPrintable(payload) {
				ev.Summary = fmt.Sprintf("%s 数据报 (%d B): %s", ev.Protocol, len(payload), truncateStr(ev.PayloadPreview, 64))
			} else {
				ev.Summary = fmt.Sprintf("%s 数据报 (%d B)", ev.Protocol, len(payload))
			}
		}
	}
}

func parseTLS(data []byte) (*model.DecodedTLS, bool) {
	if len(data) < 5 {
		return nil, false
	}
	recType := data[0]
	major, minor := data[1], data[2]
	if major != 3 || minor > 4 {
		return nil, false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recLen == 0 || recLen > 16640 {
		return nil, false
	}

	var recName string
	switch recType {
	case 20:
		recName = "ChangeCipherSpec"
	case 21:
		recName = "Alert"
	case 22:
		recName = "Handshake"
	case 23:
		recName = "ApplicationData"
	default:
		return nil, false
	}

	tlsInfo := &model.DecodedTLS{
		RecordType: recName,
		Version:    tlsVersionName(major, minor),
	}

	// Parse Handshake ClientHello (type 1) to extract SNI, ALPN, supported versions
	if recType == 22 && len(data) >= 43 && data[5] == 1 {
		tlsInfo.RecordType = "ClientHello"
		pos := 9 // 5 (record) + 4 (handshake header)
		if pos+2+32+1 > len(data) {
			return tlsInfo, true
		}
		clientMaj, clientMin := data[pos], data[pos+1]
		tlsInfo.Version = tlsVersionName(clientMaj, clientMin)
		pos += 2 + 32 // version + random

		// Session ID
		if pos >= len(data) {
			return tlsInfo, true
		}
		sessLen := int(data[pos])
		pos += 1 + sessLen

		// Cipher suites
		if pos+2 > len(data) {
			return tlsInfo, true
		}
		csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		tlsInfo.CipherSuites = csLen / 2
		pos += 2 + csLen

		// Compression methods
		if pos >= len(data) {
			return tlsInfo, true
		}
		compLen := int(data[pos])
		pos += 1 + compLen

		// Extensions
		if pos+2 > len(data) {
			return tlsInfo, true
		}
		extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		pos += 2
		end := pos + extTotal
		if end > len(data) {
			end = len(data)
		}

		for pos+4 <= end {
			extType := binary.BigEndian.Uint16(data[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > end {
				break
			}
			extData := data[pos : pos+extLen]
			switch extType {
			case 0x0000: // server_name (SNI)
				if len(extData) >= 5 {
					listLen := int(binary.BigEndian.Uint16(extData[0:2]))
					if listLen+2 <= len(extData) && extData[2] == 0 {
						nameLen := int(binary.BigEndian.Uint16(extData[3:5]))
						if 5+nameLen <= len(extData) {
							sni := string(extData[5 : 5+nameLen])
							if isValidDomain(sni) {
								tlsInfo.SNI = sni
							}
						}
					}
				}
			case 0x0010: // ALPN
				if len(extData) >= 2 {
					p := 2
					for p < len(extData) {
						l := int(extData[p])
						p++
						if p+l > len(extData) {
							break
						}
						tlsInfo.ALPN = append(tlsInfo.ALPN, string(extData[p:p+l]))
						p += l
					}
				}
			case 0x002b: // supported_versions
				if len(extData) >= 3 {
					for p := 1; p+1 < len(extData); p += 2 {
						if extData[p] == 3 && extData[p+1] == 4 {
							tlsInfo.Version = "TLS 1.3"
							break
						}
					}
				}
			}
			pos += extLen
		}
	} else if recType == 22 && len(data) >= 6 && data[5] == 2 {
		tlsInfo.RecordType = "ServerHello"
	}

	return tlsInfo, true
}

func tlsVersionName(maj, min byte) string {
	switch {
	case maj == 3 && min == 0:
		return "SSL 3.0"
	case maj == 3 && min == 1:
		return "TLS 1.0"
	case maj == 3 && min == 2:
		return "TLS 1.1"
	case maj == 3 && min == 3:
		return "TLS 1.2"
	case maj == 3 && min == 4:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("TLS %d.%d", maj, min)
	}
}

func parseDNS(data []byte) (*model.DecodedDNS, []DNSBinding, bool) {
	if len(data) < 12 {
		return nil, nil, false
	}
	txID := binary.BigEndian.Uint16(data[0:2])
	flags := binary.BigEndian.Uint16(data[2:4])
	qdCount := int(binary.BigEndian.Uint16(data[4:6]))
	anCount := int(binary.BigEndian.Uint16(data[6:8]))
	if qdCount == 0 && anCount == 0 {
		return nil, nil, false
	}
	if qdCount > 32 || anCount > 64 {
		return nil, nil, false
	}

	isResp := (flags & 0x8000) != 0
	rcode := dnsRCodeName(flags & 0x000f)

	dnsInfo := &model.DecodedDNS{
		IsResponse: isResp,
		TxID:       txID,
		RCode:      rcode,
	}

	pos := 12
	var primaryDomain string
	for i := 0; i < qdCount; i++ {
		name, nextPos, ok := readDNSName(data, pos)
		if !ok || nextPos+4 > len(data) {
			return nil, nil, false
		}
		qtype := binary.BigEndian.Uint16(data[nextPos : nextPos+2])
		pos = nextPos + 4
		if primaryDomain == "" {
			primaryDomain = name
		}
		dnsInfo.Questions = append(dnsInfo.Questions, fmt.Sprintf("%s %s", dnsTypeName(qtype), name))
	}

	var bindings []DNSBinding
	for i := 0; i < anCount && pos < len(data); i++ {
		name, nextPos, ok := readDNSName(data, pos)
		if !ok || nextPos+10 > len(data) {
			break
		}
		rtype := binary.BigEndian.Uint16(data[nextPos : nextPos+2])
		rdLen := int(binary.BigEndian.Uint16(data[nextPos+8 : nextPos+10]))
		rdataStart := nextPos + 10
		if rdataStart+rdLen > len(data) {
			break
		}
		rdata := data[rdataStart : rdataStart+rdLen]

		switch rtype {
		case 1: // A
			if rdLen == 4 {
				ip := net.IP(rdata).String()
				dnsInfo.Answers = append(dnsInfo.Answers, fmt.Sprintf("A %s", ip))
				targetDomain := primaryDomain
				if targetDomain == "" {
					targetDomain = name
				}
				if targetDomain != "" {
					bindings = append(bindings, DNSBinding{Domain: targetDomain, IP: ip})
				}
			}
		case 28: // AAAA
			if rdLen == 16 {
				ip := net.IP(rdata).String()
				dnsInfo.Answers = append(dnsInfo.Answers, fmt.Sprintf("AAAA %s", ip))
				targetDomain := primaryDomain
				if targetDomain == "" {
					targetDomain = name
				}
				if targetDomain != "" {
					bindings = append(bindings, DNSBinding{Domain: targetDomain, IP: ip})
				}
			}
		case 5: // CNAME
			if cname, _, ok := readDNSName(data, rdataStart); ok {
				dnsInfo.Answers = append(dnsInfo.Answers, fmt.Sprintf("CNAME %s", cname))
			}
		case 12: // PTR
			if ptr, _, ok := readDNSName(data, rdataStart); ok {
				dnsInfo.Answers = append(dnsInfo.Answers, fmt.Sprintf("PTR %s", ptr))
			}
		case 16: // TXT
			dnsInfo.Answers = append(dnsInfo.Answers, fmt.Sprintf("TXT %s", ExtractSingleLinePreview(rdata, 48)))
		default:
			dnsInfo.Answers = append(dnsInfo.Answers, fmt.Sprintf("%s (%d B)", dnsTypeName(rtype), rdLen))
		}
		pos = rdataStart + rdLen
	}

	return dnsInfo, bindings, true
}

func readDNSName(data []byte, start int) (string, int, bool) {
	var labels []string
	pos := start
	jumped := false
	retPos := start

	for jumps := 0; jumps < 32; jumps++ {
		if pos >= len(data) {
			return "", 0, false
		}
		length := int(data[pos])
		if length == 0 {
			if !jumped {
				retPos = pos + 1
			}
			break
		}
		if (length & 0xc0) == 0xc0 {
			if pos+1 >= len(data) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(data[pos:pos+2]) & 0x3fff)
			if !jumped {
				retPos = pos + 2
				jumped = true
			}
			pos = ptr
			continue
		}
		if length > 63 || pos+1+length > len(data) {
			return "", 0, false
		}
		labels = append(labels, string(data[pos+1:pos+1+length]))
		pos += 1 + length
	}

	return strings.Join(labels, "."), retPos, true
}

func dnsTypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func dnsRCodeName(code uint16) string {
	switch code {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE-%d", code)
	}
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "}

func parseHTTP(data []byte) (*model.DecodedHTTP, bool) {
	isReq := false
	isResp := bytes.HasPrefix(data, []byte("HTTP/1.")) || bytes.HasPrefix(data, []byte("HTTP/2"))
	if !isResp {
		for _, m := range httpMethods {
			if bytes.HasPrefix(data, []byte(m)) {
				isReq = true
				break
			}
		}
	}
	if !isReq && !isResp {
		return nil, false
	}

	text := string(data)
	headerPart, bodyPart, _ := strings.Cut(text, "\r\n\r\n")
	lines := strings.Split(headerPart, "\r\n")
	if len(lines) == 0 {
		return nil, false
	}

	httpInfo := &model.DecodedHTTP{
		IsResponse: isResp,
		Headers:    make(map[string]string),
	}

	firstParts := strings.SplitN(lines[0], " ", 3)
	if isResp {
		if len(firstParts) >= 2 {
			httpInfo.Version = firstParts[0]
			httpInfo.Status = strings.Join(firstParts[1:], " ")
		}
	} else {
		if len(firstParts) >= 2 {
			httpInfo.Method = firstParts[0]
			httpInfo.Path = firstParts[1]
			if len(firstParts) == 3 {
				httpInfo.Version = firstParts[2]
			}
		}
	}

	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if len(httpInfo.Headers) < 20 {
			httpInfo.Headers[key] = val
		}
		switch strings.ToLower(key) {
		case "host":
			httpInfo.Host = val
		case "content-type":
			httpInfo.ContentType = val
		case "user-agent":
			httpInfo.UserAgent = val
		}
	}

	if bodyPart != "" {
		httpInfo.BodyPreview = ExtractPrintableText([]byte(bodyPart), 1024)
	}

	return httpInfo, true
}

func formatTCPFlags(b byte) string {
	var f []string
	if b&0x02 != 0 {
		f = append(f, "SYN")
	}
	if b&0x10 != 0 {
		f = append(f, "ACK")
	}
	if b&0x08 != 0 {
		f = append(f, "PSH")
	}
	if b&0x01 != 0 {
		f = append(f, "FIN")
	}
	if b&0x04 != 0 {
		f = append(f, "RST")
	}
	if b&0x20 != 0 {
		f = append(f, "URG")
	}
	if len(f) == 0 {
		return "NONE"
	}
	return strings.Join(f, ",")
}

func classifyByPort(transport string, srcP, dstP uint16) string {
	for _, p := range []uint16{dstP, srcP} {
		switch p {
		case 443, 8443:
			if transport == "TCP" {
				return "TLS"
			}
			return "QUIC"
		case 80, 8080, 8000:
			if transport == "TCP" {
				return "HTTP"
			}
		case 53:
			return "DNS"
		case 5353:
			return "mDNS"
		case 22:
			return "SSH"
		case 3389:
			return "RDP"
		case 445:
			return "SMB"
		case 123:
			return "NTP"
		case 1900:
			return "SSDP"
		case 3306:
			return "MySQL"
		case 5432:
			return "Postgres"
		case 6379:
			return "Redis"
		case 7890, 7891, 1080, 10808, 10809:
			return "PROXY"
		}
	}
	return ""
}

func icmpSummary(v6 bool, typ, code uint8, payloadLen int) string {
	if !v6 {
		switch typ {
		case 8:
			return fmt.Sprintf("ICMP Ping 请求 (Echo Request, %d B)", payloadLen)
		case 0:
			return fmt.Sprintf("ICMP Ping 响应 (Echo Reply, %d B)", payloadLen)
		case 3:
			return fmt.Sprintf("ICMP 目标不可达 (code=%d)", code)
		case 11:
			return "ICMP 超时 (Time Exceeded)"
		}
	} else {
		switch typ {
		case 128:
			return fmt.Sprintf("ICMPv6 Ping 请求 (%d B)", payloadLen)
		case 129:
			return fmt.Sprintf("ICMPv6 Ping 响应 (%d B)", payloadLen)
		case 135:
			return "ICMPv6 邻居请求 (NS)"
		case 136:
			return "ICMPv6 邻居通告 (NA)"
		}
	}
	return fmt.Sprintf("ICMP type=%d code=%d (%d B)", typ, code, payloadLen)
}

// FormatHexDump returns classic Wireshark-style hex + ASCII dump lines.
func FormatHexDump(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	lines := make([]string, 0, (len(data)+15)/16)
	for offset := 0; offset < len(data); offset += 16 {
		end := offset + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]
		var hexPart strings.Builder
		var asciiPart strings.Builder
		for i := 0; i < 16; i++ {
			if i == 8 {
				hexPart.WriteByte(' ')
			}
			if i < len(chunk) {
				b := chunk[i]
				fmt.Fprintf(&hexPart, "%02x ", b)
				if b >= 32 && b <= 126 {
					asciiPart.WriteByte(b)
				} else {
					asciiPart.WriteByte('.')
				}
			} else {
				hexPart.WriteString("   ")
				asciiPart.WriteByte(' ')
			}
		}
		lines = append(lines, fmt.Sprintf("%04x  %s |%s|", offset, hexPart.String(), asciiPart.String()))
	}
	return lines
}

// ExtractPrintableText returns human-readable text preserving line breaks for detail inspection.
func ExtractPrintableText(data []byte, maxLen int) string {
	if len(data) == 0 {
		return ""
	}
	if len(data) > maxLen {
		data = data[:maxLen]
	}
	if utf8.Valid(data) {
		var sb strings.Builder
		for _, r := range string(data) {
			if r == '\n' || r == '\r' || r == '\t' || (r >= 32 && r != 127) {
				sb.WriteRune(r)
			} else {
				sb.WriteByte('.')
			}
		}
		return sb.String()
	}
	var sb strings.Builder
	for _, b := range data {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 32 && b <= 126) {
			sb.WriteByte(b)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

// ExtractSingleLinePreview returns a concise single-line preview for the packet list.
func ExtractSingleLinePreview(data []byte, maxLen int) string {
	if len(data) == 0 {
		return ""
	}
	limit := len(data)
	if limit > maxLen*2 {
		limit = maxLen * 2
	}
	var sb strings.Builder
	printable := 0
	for i := 0; i < limit && sb.Len() < maxLen; i++ {
		b := data[i]
		if b >= 32 && b <= 126 {
			sb.WriteByte(b)
			printable++
		} else if b == '\r' || b == '\n' || b == '\t' {
			sb.WriteByte(' ')
		} else {
			sb.WriteByte('.')
		}
	}
	if printable < 4 {
		// Binary / encrypted payload — show compact hex head
		n := len(data)
		if n > 16 {
			n = 16
		}
		var hx strings.Builder
		hx.WriteString("hex: ")
		for i := 0; i < n; i++ {
			if i > 0 {
				hx.WriteByte(' ')
			}
			fmt.Fprintf(&hx, "%02x", data[i])
		}
		if len(data) > n {
			hx.WriteString(" ...")
		}
		return hx.String()
	}
	return strings.TrimSpace(sb.String())
}

func isMostlyPrintable(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := len(data)
	if sample > 64 {
		sample = 64
	}
	good := 0
	for i := 0; i < sample; i++ {
		b := data[i]
		if (b >= 32 && b <= 126) || b == '\r' || b == '\n' || b == '\t' {
			good++
		}
	}
	return float64(good)/float64(sample) > 0.72
}

func isValidDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return strings.Contains(s, ".")
}

func firstOr(slice []string, fallback string) string {
	if len(slice) > 0 {
		return slice[0]
	}
	return fallback
}

func limitSlice(slice []string, n int) []string {
	if len(slice) <= n {
		return slice
	}
	return slice[:n]
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
