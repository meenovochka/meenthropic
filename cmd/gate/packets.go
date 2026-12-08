package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

const (
	controlPort = 38421
	frameLimit  = 1514
)

var (
	guestIP    = netip.MustParseAddr("10.192.90.2")
	gatewayIP  = netip.MustParseAddr("10.192.90.1")
	guestMAC   = []byte{0x52, 0x54, 0x00, 0x4d, 0x45, 0x02}
	gatewayMAC = []byte{0x52, 0x54, 0x00, 0x4d, 0x45, 0x01}
	broadcast  = bytes.Repeat([]byte{0xff}, 6)
)

type datagram struct {
	destination netip.AddrPort
	sourcePort  uint16
	payload     []byte
}

func guestDatagram(frame []byte) (datagram, bool) {
	if len(frame) < 42 || !bytes.Equal(frame[:6], gatewayMAC) || !bytes.Equal(frame[6:12], guestMAC) || binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return datagram{}, false
	}
	ip := frame[14:]
	length := int(binary.BigEndian.Uint16(ip[2:4]))
	if ip[0] != 0x45 || length < 28 || length > len(ip) || ip[9] != 17 || binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 || netip.AddrFrom4([4]byte(ip[12:16])) != guestIP {
		return datagram{}, false
	}
	udp := ip[20:length]
	source := binary.BigEndian.Uint16(udp[:2])
	if source == 0 || int(binary.BigEndian.Uint16(udp[4:6])) != len(udp) {
		return datagram{}, false
	}
	return datagram{
		destination: netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip[16:20])), binary.BigEndian.Uint16(udp[2:4])),
		sourcePort:  source,
		payload:     udp[8:],
	}, true
}

func answerARP(frame []byte) []byte {
	if len(frame) < 42 || (!bytes.Equal(frame[:6], broadcast) && !bytes.Equal(frame[:6], gatewayMAC)) ||
		!bytes.Equal(frame[6:12], guestMAC) || !bytes.Equal(frame[12:22], []byte{8, 6, 0, 1, 8, 0, 6, 4, 0, 1}) ||
		!bytes.Equal(frame[22:28], guestMAC) || netip.AddrFrom4([4]byte(frame[28:32])) != guestIP ||
		netip.AddrFrom4([4]byte(frame[38:42])) != gatewayIP {
		return nil
	}
	answer := make([]byte, 60)
	copy(answer[:6], guestMAC)
	copy(answer[6:12], gatewayMAC)
	copy(answer[12:22], []byte{8, 6, 0, 1, 8, 0, 6, 4, 0, 2})
	copy(answer[22:28], gatewayMAC)
	copy(answer[28:32], gatewayIP.AsSlice())
	copy(answer[32:38], guestMAC)
	copy(answer[38:42], guestIP.AsSlice())
	return answer
}

func replyFrame(source netip.AddrPort, port uint16, payload []byte) []byte {
	length := 42 + len(payload)
	if length < 60 {
		length = 60
	}
	frame := make([]byte, length)
	copy(frame[:6], guestMAC)
	copy(frame[6:12], gatewayMAC)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:4], uint16(28+len(payload)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	copy(ip[12:16], source.Addr().AsSlice())
	copy(ip[16:20], guestIP.AsSlice())
	binary.BigEndian.PutUint16(ip[10:12], headerChecksum(ip))
	udp := frame[34:42]
	binary.BigEndian.PutUint16(udp[:2], source.Port())
	binary.BigEndian.PutUint16(udp[2:4], port)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(frame[42:], payload)
	return frame
}

func headerChecksum(header []byte) uint16 {
	var total uint32
	for i := 0; i < len(header); i += 2 {
		total += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for total > 0xffff {
		total = (total >> 16) + (total & 0xffff)
	}
	return ^uint16(total)
}

func wireGuardType(payload []byte) uint32 {
	if len(payload) < 4 || len(payload) > frameLimit-42 {
		return 0
	}
	packetType := binary.LittleEndian.Uint32(payload[:4])
	switch packetType {
	case 1:
		if len(payload) == 148 {
			return packetType
		}
	case 2:
		if len(payload) == 92 {
			return packetType
		}
	case 3:
		if len(payload) == 64 {
			return packetType
		}
	case 4:
		if len(payload) >= 32 {
			return packetType
		}
	}
	return 0
}

func readFrame(reader io.Reader) ([]byte, error) {
	var length [4]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(length[:])
	if size < 14 || size > frameLimit {
		return nil, errors.New("unexpected Ethernet frame size")
	}
	frame := make([]byte, size)
	_, err := io.ReadFull(reader, frame)
	return frame, err
}

func writeFrame(writer io.Writer, frame []byte) error {
	packet := make([]byte, 4+len(frame))
	binary.BigEndian.PutUint32(packet[:4], uint32(len(frame)))
	copy(packet[4:], frame)
	n, err := writer.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}
