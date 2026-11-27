package parser

import (
	"encoding/binary"
	"io"

	"netpulse/internal/model"
)

// WritePCAP writes captured raw IP packets in standard Libpcap format (LINKTYPE_RAW = 101)
// so exported captures open directly in Wireshark.
func WritePCAP(w io.Writer, packets []model.PacketEvent) error {
	// Global PCAP header (24 bytes, little-endian)
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4) // magic number
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)          // major version
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)          // minor version
	binary.LittleEndian.PutUint32(ghdr[8:12], 0)         // thiszone
	binary.LittleEndian.PutUint32(ghdr[12:16], 0)        // sigfigs
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)    // snaplen
	binary.LittleEndian.PutUint32(ghdr[20:24], 101)      // LINKTYPE_RAW (raw IPv4/IPv6)

	if _, err := w.Write(ghdr[:]); err != nil {
		return err
	}

	var phdr [16]byte
	for _, pkt := range packets {
		if len(pkt.RawPacket) == 0 {
			continue
		}
		sec := uint32(pkt.Timestamp / 1000)
		usec := uint32((pkt.Timestamp % 1000) * 1000)
		inclLen := uint32(len(pkt.RawPacket))
		origLen := uint32(pkt.Size)
		if origLen < inclLen {
			origLen = inclLen
		}

		binary.LittleEndian.PutUint32(phdr[0:4], sec)
		binary.LittleEndian.PutUint32(phdr[4:8], usec)
		binary.LittleEndian.PutUint32(phdr[8:12], inclLen)
		binary.LittleEndian.PutUint32(phdr[12:16], origLen)

		if _, err := w.Write(phdr[:]); err != nil {
			return err
		}
		if _, err := w.Write(pkt.RawPacket); err != nil {
			return err
		}
	}
	return nil
}
