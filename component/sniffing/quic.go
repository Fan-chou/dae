/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"encoding/binary"
	"errors"

	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
	"github.com/daeuniverse/outbound/pool"
)

const (
	QuicFlag_PacketNumberLength = 0
	QuicFlag_Reserved           = 2
	QuicFlag_LongPacketType     = 4
	QuicFlag_FixedBit           = 6
	QuicFlag_HeaderForm         = 7
)
const (
	QuicFlag_HeaderForm_LongHeader    = 1
	QuicFlag_LongPacketType_Initial   = 0
	QuicFlag_LongPacketType_InitialV2 = 1
)

const (
	QuicVersion1 = 0x00000001
	QuicVersion2 = 0x6b3343cf
)

func quicInitialPacketTypeForVersion(version uint32) byte {
	if v, err := quicutils.ParseVersion(version); err == nil && v == quicutils.Version_V2 {
		return QuicFlag_LongPacketType_InitialV2
	}
	return QuicFlag_LongPacketType_Initial
}

func isQuicInitialLongHeader(buf []byte) bool {
	const minQuicInitialHeaderLen = 7
	if len(buf) < minQuicInitialHeaderLen {
		return false
	}
	if ((buf[0] >> QuicFlag_HeaderForm) & 0b1) != QuicFlag_HeaderForm_LongHeader {
		return false
	}
	version := binary.BigEndian.Uint32(buf[1:5])
	packetType := (buf[0] >> QuicFlag_LongPacketType) & 0b11
	return packetType == quicInitialPacketTypeForVersion(version)
}

// IsLikelyQuicInitialPacket checks if the buffer appears to be a QUIC Initial packet.
// It validates the Long Header format and Initial packet type.
//
// FixedBit is NOT strictly checked to maintain compatibility with various QUIC
// implementations (e.g., Nginx, Cloudflare). Packet type bits are version-aware:
// RFC 9000 v1 Initial is 0b00, RFC 9369 v2 Initial is 0b01. Unknown versions
// keep the v1 mapping so drafts that reuse v1 type bits still sniff.
func IsLikelyQuicInitialPacket(buf []byte) bool {
	return isQuicInitialLongHeader(buf)
}

const (
	quicMaxConnIDLen             = 20
	quicMinClientInitialDatagram = 1200
)

// IsStrictQuicClientInitialPacket reports a client Initial suitable for
// block_quic on any UDP port. Unlike IsLikelyQuicInitialPacket, it requires a
// known version, a parseable long header (DCID/SCID/token/length), and the
// RFC 9000 §14.1 1200-byte client datagram floor. The cheap likely-check is
// reserved for 443/8443 sniffing and must not be used as a global QUIC oracle.
func IsStrictQuicClientInitialPacket(buf []byte) bool {
	if len(buf) < quicMinClientInitialDatagram {
		return false
	}
	if ((buf[0] >> QuicFlag_HeaderForm) & 0b1) != QuicFlag_HeaderForm_LongHeader {
		return false
	}
	version := binary.BigEndian.Uint32(buf[1:5])
	if version == 0 {
		return false
	}
	if _, err := quicutils.ParseVersion(version); err != nil {
		return false
	}
	packetType := (buf[0] >> QuicFlag_LongPacketType) & 0b11
	if packetType != quicInitialPacketTypeForVersion(version) {
		return false
	}
	off := 5
	if off >= len(buf) {
		return false
	}
	dcidLen := int(buf[off])
	off++
	if dcidLen > quicMaxConnIDLen || off+dcidLen > len(buf) {
		return false
	}
	off += dcidLen
	if off >= len(buf) {
		return false
	}
	scidLen := int(buf[off])
	off++
	if scidLen > quicMaxConnIDLen || off+scidLen > len(buf) {
		return false
	}
	off += scidLen
	tokenLen, n, err := quicutils.BigEndianUvarint(buf[off:])
	if err != nil {
		return false
	}
	off += n
	if tokenLen > uint64(len(buf)-off) {
		return false
	}
	off += int(tokenLen)
	pktLen, n, err := quicutils.BigEndianUvarint(buf[off:])
	if err != nil {
		return false
	}
	off += n
	if pktLen == 0 || pktLen > uint64(len(buf)-off) {
		return false
	}
	return true
}

func (s *Sniffer) SniffQuic() (d string, err error) {
	if s == nil || s.buf == nil {
		return "", ErrNotApplicable
	}
	if s.quicNextRead > s.buf.Len() {
		return "", ErrNotApplicable
	}
	nextBlock := s.buf.Bytes()[s.quicNextRead:]
	isQuic := false
	for {
		nextBlock, err = sniffQuicBlock(s, nextBlock)
		if err != nil {
			// If block is not a quic block, return it.
			if errors.Is(err, ErrNotApplicable) {
				// But if we have found quic block before, correct it.
				if isQuic {
					// Unexpected non-block
					break
				}
				return "", err
			}
			// The code should NOT run here.
			return "", err
		}
		// Should be quic block.
		isQuic = true
		if len(nextBlock) == 0 {
			break
		}
	}
	// Is quic.
	s.quicNextRead = s.buf.Len()
	return s.sniffQuicAssembled()
}

func (s *Sniffer) sniffQuicAssembled() (d string, err error) {
	if s.quicReasm.Overflowed() {
		s.needMore = false
		return "", ErrNotFound
	}
	assembled := s.quicReasm.Assembled()
	st, hsEnd := quicutils.ClassifyClientHello(assembled)
	switch st {
	case quicutils.ClientHelloIncomplete:
		if s.quicReasm.Closed() {
			s.needMore = false
			return "", ErrNotFound
		}
		s.needMore = true
		return "", ErrNotFound
	case quicutils.ClientHelloInvalid:
		s.needMore = false
		return "", ErrNotFound
	default:
		sni, err := extractSniFromTls(quicutils.BuiltinBytesLocator(assembled[:hsEnd]))
		if err != nil || sni == "" {
			s.needMore = false
			return "", ErrNotFound
		}
		return sni, nil
	}
}

func sniffQuicBlock(s *Sniffer, buf []byte) (next []byte, err error) {
	// QUIC: A UDP-Based Multiplexed and Secure Transport
	// https://datatracker.ietf.org/doc/html/rfc9000#name-initial-packet
	const dstConnIdPos = 6
	boundary := dstConnIdPos
	if len(buf) < boundary {
		return nil, ErrNotApplicable
	}
	// Check flag.
	// Long header: 4 bits masked
	// High 4 bits are not protected, so we can access QuicFlag_HeaderForm and QuicFlag_LongPacketType without decryption.
	if !isQuicInitialLongHeader(buf) {
		return nil, ErrNotApplicable
	}

	// Skip version. DecryptQuic_ reads it for the Initial salt.

	destConnIdLength := int(buf[boundary-1])
	boundary += destConnIdLength + 1 // +1 because next field has 1B length
	if len(buf) < boundary {
		return nil, ErrNotApplicable
	}
	destConnId := buf[dstConnIdPos : dstConnIdPos+destConnIdLength]

	srcConnIdLength := int(buf[boundary-1])
	boundary += srcConnIdLength + quicutils.MaxVarintLen64 // The next fields may have quic.MaxVarintLen64 bytes length
	if len(buf) < boundary {
		return nil, ErrNotApplicable
	}
	tokenLength, n, err := quicutils.BigEndianUvarint(buf[boundary-quicutils.MaxVarintLen64:])
	if err != nil {
		return nil, ErrNotApplicable
	}
	boundary = boundary - quicutils.MaxVarintLen64 + n // Correct boundary.
	if tokenLength > uint64(len(buf)-boundary) || uint64(len(buf)-boundary)-tokenLength < quicutils.MaxVarintLen64 {
		return nil, ErrNotApplicable
	}
	boundary += int(tokenLength) + quicutils.MaxVarintLen64
	if len(buf) < boundary {
		return nil, ErrNotApplicable
	}
	// https://datatracker.ietf.org/doc/html/rfc9000#name-variable-length-integer-enc
	length, n, err := quicutils.BigEndianUvarint(buf[boundary-quicutils.MaxVarintLen64:])
	if err != nil {
		return nil, ErrNotApplicable
	}
	boundary = boundary - quicutils.MaxVarintLen64 + n // Correct boundary.
	if length > uint64(len(buf)-boundary) {
		return nil, ErrNotApplicable
	}
	blockEnd := boundary + int(length)
	if len(buf) < blockEnd {
		return nil, ErrNotApplicable
	}
	boundary += quicutils.MaxPacketNumberLength
	if len(buf) < boundary {
		return nil, ErrNotApplicable
	}
	header := buf[:boundary]
	// Decrypt protected Packets.
	// https://datatracker.ietf.org/doc/html/rfc9000#packet-protected

	// This function will modify the packet in place, thus we should save the first byte and MaxPacketNumberLength
	// and recover it later.
	firstByte := header[0]
	rawPacketNumber := pool.Get(quicutils.MaxPacketNumberLength)
	copy(rawPacketNumber, header[boundary-quicutils.MaxPacketNumberLength:])
	defer func() {
		header[0] = firstByte
		copy(header[boundary-quicutils.MaxPacketNumberLength:], rawPacketNumber)
		pool.Put(rawPacketNumber)
	}()
	plaintext, err := quicutils.DecryptQuic_(buf, boundary-quicutils.MaxPacketNumberLength, blockEnd, destConnId)
	if err != nil {
		return nil, ErrNotApplicable
	}
	// CRYPTO fragments are owned by s.quicReasm (contiguous prefix from 0).
	// Unknown frames stop the walk without failing the packet. ACK is skipped;
	// CONNECTION_CLOSE is skipped but marks the reassembly closed.
	_ = quicutils.CollectCryptoFrames(plaintext, &s.quicReasm)
	plaintext.Put() // CryptoReassembly owns a copy of each fragment.
	return buf[blockEnd:], nil
}
