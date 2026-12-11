/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"fmt"

	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

// dnsDefaultUDPSize is the classic DNS-over-UDP response size limit
// (RFC 1035 section 4.2.1) applied when the client does not advertise
// EDNS0. Responses larger than the limit must be truncated with the TC
// bit set so the client retries over TCP instead of silently dropping
// the answers (which manifests as "noerror, 0 answer, tc=0").
const dnsDefaultUDPSize = 512

// dnsUDPResponseSizeLimit returns the maximum UDP response size allowed
// for a client request: its EDNS0 advertised size (RFC 6891) when
// present, otherwise the classic 512-byte limit. Values below 512 are
// clamped up per RFC 6891 section 6.2.5.
func dnsUDPResponseSizeLimit(req *dnsmessage.Msg) int {
	limit := dnsDefaultUDPSize
	if opt := req.IsEdns0(); opt != nil {
		if s := int(opt.UDPSize()); s > limit {
			limit = s
		}
	}
	return limit
}

type dnsUDPResponseWriter struct {
	dnsmessage.ResponseWriter
	limit int
}

func (w *dnsUDPResponseWriter) WriteMsg(msg *dnsmessage.Msg) error {
	if msg.Len() > w.limit {
		// Truncate changes sections and compression; cached and singleflight
		// payloads must stay intact for clients that retry over TCP.
		msg = msg.Copy()
		truncateDNSMessage(msg, w.limit)
	}
	return w.ResponseWriter.WriteMsg(msg)
}

// questionEchoMatches reports whether an upstream response echoes the
// request question. Transaction IDs are only 16 bits, so ID equality alone
// cannot prove a response belongs to a request: a hijacked upstream, a
// cross-talked connection, or an off-path spoofer that collides with the ID
// must not reach the response cache or the client (RFC 5452). The question
// section is the mandatory second factor; compliant upstreams echo it
// verbatim, including on CNAME-chased and pipelined replies.
func questionEchoMatches(req dnsmessage.Question, resp *dnsmessage.Msg) bool {
	if len(resp.Question) == 0 {
		return false
	}
	rq := resp.Question[0]
	// CanonicalName lowercases and FQDN-terminates, giving the
	// case-insensitive name equality DNS requires.
	return req.Qtype == rq.Qtype && req.Qclass == rq.Qclass &&
		dnsmessage.CanonicalName(req.Name) == dnsmessage.CanonicalName(rq.Name)
}

// questionlessTerminalReply reports whether an upstream response may inherit
// the request question. DNSPod answers some Bonjour/DNS-SD NXDOMAINs with
// QDCOUNT=0. That shape is not another query's answer only when it cannot
// carry records: NXDOMAIN, REFUSED, or SERVFAIL, with empty answer and
// authority sections. An EDNS OPT in the additional section is signaling, not
// data, and is allowed. A positive answer, NODATA, an authority SOA, or any
// other additional record must still echo the question (RFC 5452).
func questionlessTerminalReply(resp *dnsmessage.Msg) bool {
	if resp == nil || !resp.Response || len(resp.Question) != 0 {
		return false
	}
	switch resp.Rcode {
	case dnsmessage.RcodeNameError, dnsmessage.RcodeRefused, dnsmessage.RcodeServerFailure:
	default:
		return false
	}
	if len(resp.Answer) != 0 || len(resp.Ns) != 0 {
		return false
	}
	for _, rr := range resp.Extra {
		if _, ok := rr.(*dnsmessage.OPT); !ok {
			return false
		}
	}
	return true
}

// truncateDNSMessage requires exclusive ownership of msg and its records.
func truncateDNSMessage(msg *dnsmessage.Msg, limit int) {
	msg.Truncate(limit)
	opt := msg.IsEdns0()
	if opt == nil || msg.Len() <= limit {
		return
	}

	// Truncate retains the entire OPT even when its options exceed the
	// budget. Keep its header and every complete option that still fits;
	// omitted options require TCP retry just like omitted resource records.
	options := opt.Option
	opt.Option = nil
	for _, option := range options {
		opt.Option = append(opt.Option, option)
		if msg.Len() > limit {
			opt.Option = opt.Option[:len(opt.Option)-1]
			msg.Truncated = true
		}
	}
}

// truncateDNSResponse returns packed unchanged if it fits within limit;
// otherwise it returns a truncated repack with the TC bit set (RFC 1035
// section 4.2.1) so the client retries over TCP. On unpack/pack failure the
// original bytes are returned unchanged.
func truncateDNSResponse(packed []byte, limit int) []byte {
	if len(packed) <= limit {
		return packed
	}
	var msg dnsmessage.Msg
	if err := msg.Unpack(packed); err != nil {
		return packed
	}
	truncateDNSMessage(&msg, limit)
	if data, err := msg.Pack(); err == nil {
		return data
	}
	return packed
}

// dnsPlainEDNS0OPT is the 11-byte RFC 6891 OPT record emitted by
// msg.SetEdns0(dnsmessage.MaxMsgSize, false):
// Name=root(0x00), Type=OPT(41), Class=MaxMsgSize(65535), TTL=0(ver=0, DO=0), RDLENGTH=0.
var dnsPlainEDNS0OPT = [11]byte{
	0x00,
	0x00, 0x29,
	byte((dnsmessage.MaxMsgSize >> 8) & 0xff), byte(dnsmessage.MaxMsgSize & 0xff),
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00,
}

// canSpliceEDNS0Wire reports whether a cached DNS wire response can have a
// plain 11-byte EDNS0 OPT record spliced directly onto the wire without
// Unpack/Pack. It admits only plain EDNS0 queries (DO=0, version=0, no options)
// when the cached wire has ARCOUNT=0 and the spliced reply fits within the
// client's UDP payload budget (or TCP transport) without triggering truncation.
func canSpliceEDNS0Wire(reqMsg *dnsmessage.Msg, resp []byte, responseWriter dnsmessage.ResponseWriter) bool {
	if reqMsg == nil || len(resp) < 12 || binary.BigEndian.Uint16(resp[10:12]) != 0 {
		return false
	}
	if !dnsQueryCanShare(reqMsg) {
		return false
	}
	opt := reqMsg.IsEdns0()
	if opt == nil || opt.Hdr.Ttl != 0 || len(opt.Option) != 0 {
		return false
	}
	if responseWriter != nil && dnsResponseWriterUsesTCP(responseWriter) {
		return true
	}
	return len(resp)+len(dnsPlainEDNS0OPT) <= dnsUDPResponseSizeLimit(reqMsg)
}

// writeCachedResponse sends a cached DNS response to the client.
// OPTIMIZED: Uses pre-packed response with ID patching and wire-level plain
// EDNS0 OPT splicing to avoid Unpack/Pack overhead on common cache hits.
// For responseWriter path, uses Unpack/WriteMsg (slower but handles ID correctly).
// For UDP path, patches the ID directly using buffer pool to avoid allocations.
// If the packed response exceeds the client's UDP size limit (512 or EDNS0),
// it is truncated with the TC bit set (rare path: only large answers pay the
// Unpack/Truncate cost).
func (c *DnsController) writeCachedResponse(resp []byte, reqId uint16, req *udpRequest, responseWriter dnsmessage.ResponseWriter, reqMsg *dnsmessage.Msg) error {
	if reqMsg != nil && len(reqMsg.Question) > 0 {
		q := reqMsg.Question[0]
		resp = c.rewriteClientPacked(q.Name, q.Qtype, resp, req)
	}
	appendPlainOPT := false
	// Ordinary shared answers never inherit another client's OPT. Plain EDNS0
	// queries (DO=0, no options, ARCOUNT=0, fits UDP limit) splice the 11-byte
	// OPT directly on the wire; all other Extra/OPT cases fall back to Unpack/Pack.
	if dnsQueryCanShare(reqMsg) && (len(reqMsg.Extra) != 0 || (len(resp) >= 12 && binary.BigEndian.Uint16(resp[10:12]) != 0)) {
		if canSpliceEDNS0Wire(reqMsg, resp, responseWriter) {
			appendPlainOPT = true
		} else {
			var msg dnsmessage.Msg
			if err := msg.Unpack(resp); err != nil {
				return err
			}
			extra := msg.Extra[:0]
			for _, rr := range msg.Extra {
				if rr.Header().Rrtype != dnsmessage.TypeOPT {
					extra = append(extra, rr)
				}
			}
			msg.Extra = extra
			if reqMsg.IsEdns0() != nil {
				msg.SetEdns0(dnsmessage.MaxMsgSize, false)
			}
			var err error
			resp, err = msg.Pack()
			if err != nil {
				return err
			}
		}
	}
	// Optimization: Patch ID directly in the packed buffer if possible.
	// For UDP, we can use Write() directly. For TCP, we might need WriteMsg or manual length.
	// However, most responseWriters here are either UDP or wrappers that handle message framing.

	if responseWriter != nil {
		var respMsg dnsmessage.Msg
		if err := respMsg.Unpack(resp); err != nil {
			return fmt.Errorf("failed to unpack DNS response: %w", err)
		}
		if appendPlainOPT {
			respMsg.SetEdns0(dnsmessage.MaxMsgSize, false)
		}
		// Set the correct ID from the original request
		respMsg.Id = reqId
		return responseWriter.WriteMsg(&respMsg)
	}

	// For UDP path, directly send pre-packed response with patched ID
	if req == nil || req.lConn == nil {
		return fmt.Errorf("dns request connection is nil for cached response")
	}

	outLen := len(resp)
	if appendPlainOPT {
		outLen += len(dnsPlainEDNS0OPT)
	}

	// OPTIMIZATION: Use buffer pool to avoid memory allocation on every cache hit.
	// DNS Message ID is in the first 2 bytes (big-endian).
	if len(resp) >= 2 && outLen <= 1024 {
		bufPtr := dnsResponseBufPool.Get().(*[]byte)
		defer dnsResponseBufPool.Put(bufPtr)

		patchedResp := (*bufPtr)[:outLen]
		copy(patchedResp, resp)
		if appendPlainOPT {
			copy(patchedResp[len(resp):], dnsPlainEDNS0OPT[:])
			binary.BigEndian.PutUint16(patchedResp[10:12], 1)
		}
		binary.BigEndian.PutUint16(patchedResp[0:2], reqId)

		// Truncate oversized UDP responses with the TC bit set so the client
		// retries over TCP (RFC 1035). Without this the client receives a
		// "noerror, 0 answer, tc=0" reply and believes the name has no
		// addresses. Only large answers pay the Unpack/Truncate cost.
		limit := dnsDefaultUDPSize
		if reqMsg != nil {
			limit = dnsUDPResponseSizeLimit(reqMsg)
		}
		patchedResp = truncateDNSResponse(patchedResp, limit)

		// Transparent DNS replies must preserve the original DNS server tuple.
		// sendPkt also carries the DNS port-conflict raw fallback for host-local
		// clients where binding the source address may fail transiently.
		if err := sendRuntimeTrackedPkt(c.log, patchedResp, req.realDst, req.realSrc, req.replySoMark(), req.downloadRecorder()); err != nil {
			return fmt.Errorf("failed to write cached DNS resp: %w", err)
		}
		return nil
	}

	// Fallback for oversized responses (rare)
	patchedResp := make([]byte, outLen)
	copy(patchedResp, resp)
	if appendPlainOPT {
		copy(patchedResp[len(resp):], dnsPlainEDNS0OPT[:])
		binary.BigEndian.PutUint16(patchedResp[10:12], 1)
	}
	if len(resp) >= 2 {
		binary.BigEndian.PutUint16(patchedResp[0:2], reqId)
	}

	limit := dnsDefaultUDPSize
	if reqMsg != nil {
		limit = dnsUDPResponseSizeLimit(reqMsg)
	}
	patchedResp = truncateDNSResponse(patchedResp, limit)

	if err := sendRuntimeTrackedPkt(c.log, patchedResp, req.realDst, req.realSrc, req.replySoMark(), req.downloadRecorder()); err != nil {
		return fmt.Errorf("failed to write oversized cached DNS resp: %w", err)
	}
	return nil
}

// sendDnsErrorResponse_ is the shared implementation for the reject/refused/
// truncated control responses. It sets the common response fields, logs at
// trace level, and sends the response via responseWriter or UDP.
func (c *DnsController) sendDnsErrorResponse_(
	dnsMessage *dnsmessage.Msg,
	rcode int,
	truncated bool,
	traceMsg string,
	req *udpRequest,
	responseWriter dnsmessage.ResponseWriter,
) (err error) {
	dnsMessage.Answer = nil
	dnsMessage.Rcode = rcode
	dnsMessage.Response = true
	dnsMessage.RecursionAvailable = true
	dnsMessage.Truncated = truncated
	dnsMessage.Compress = true
	if c.log.IsLevelEnabled(logrus.TraceLevel) {
		c.log.WithFields(logrus.Fields{
			"question": dnsMessage.Question,
		}).Traceln(traceMsg)
	}
	if responseWriter != nil {
		return responseWriter.WriteMsg(dnsMessage)
	}
	if req == nil || req.lConn == nil {
		return nil
	}
	// Pack into a pooled DNS response buffer; data is consumed synchronously by the send.
	bufPtr := dnsResponseBufPool.Get().(*[]byte)
	defer dnsResponseBufPool.Put(bufPtr)
	data, err := dnsMessage.PackBuffer((*bufPtr)[:cap(*bufPtr)])
	if err != nil {
		return fmt.Errorf("pack DNS packet: %w", err)
	}
	data = truncateDNSResponse(data, dnsUDPResponseSizeLimit(dnsMessage))
	if err = sendRuntimeTrackedPkt(c.log, data, req.realDst, req.realSrc, req.replySoMark(), req.downloadRecorder()); err != nil {
		return err
	}
	return nil
}

// sendRefusedWithResponseWriter_ sends REFUSED response when overload protection is triggered.
func (c *DnsController) sendRefusedWithResponseWriter_(dnsMessage *dnsmessage.Msg, req *udpRequest, responseWriter dnsmessage.ResponseWriter) (err error) {
	return c.sendDnsErrorResponse_(dnsMessage, dnsmessage.RcodeRefused, false, "Refused due to concurrency limit", req, responseWriter)
}

// sendDnsTruncatedResponse_ sends a TC=1 success response for oversized answers.
func (c *DnsController) sendDnsTruncatedResponse_(dnsMessage *dnsmessage.Msg, req *udpRequest, responseWriter dnsmessage.ResponseWriter) error {
	return c.sendDnsErrorResponse_(dnsMessage, dnsmessage.RcodeSuccess, true, "Truncated", req, responseWriter)
}

// sendRejectWithResponseWriter_ send empty answer.
func (c *DnsController) sendRejectWithResponseWriter_(dnsMessage *dnsmessage.Msg, req *udpRequest, responseWriter dnsmessage.ResponseWriter) (err error) {
	return c.sendDnsErrorResponse_(dnsMessage, dnsmessage.RcodeSuccess, false, "Reject", req, responseWriter)
}

// applyPreferenceWait implements RFC 8305 Happy Eyeballs Resolution Delay.
// When ip_version_prefer is set and a non-preferred A/AAAA response is received,
// wait briefly (50ms) for the preferred response to arrive before proceeding.
//
// This function handles two scenarios:
// 1. Non-preferred response arrives (e.g., A when prefer=6): Register wait and wait for preferred
// 2. Preferred response arrives (e.g., AAAA when prefer=6): Notify any waiting requests
//
// The original response is always returned unchanged. The wait only delays
// when the caller releases this response downstream, giving a preferred
// response a chance to arrive first; the preferred message itself is never
// substituted here.
func (c *DnsController) applyPreferenceWait(respMsg *dnsmessage.Msg) *dnsmessage.Msg {
	c.requireStore()
	// Fast path: preference not enabled
	if c.currentQtypePrefer() == 0 {
		return respMsg
	}

	// Only handle A/AAAA responses
	if len(respMsg.Question) == 0 {
		return respMsg
	}
	q := respMsg.Question[0]
	if q.Qtype != dnsmessage.TypeA && q.Qtype != dnsmessage.TypeAAAA {
		return respMsg
	}

	// Get canonical qname for matching
	qname := dnsmessage.CanonicalName(q.Name)

	// Case 1: This is the preferred response type - notify waiting requests
	qtypePrefer := c.currentQtypePrefer()
	if isPreferredType(q.Qtype, qtypePrefer) {
		// Notify any waiting requests for this domain
		if c.prefWaitRegistry.notifyPreferred(qname, q.Qtype, qtypePrefer) {
			if c.log.IsLevelEnabled(logrus.TraceLevel) {
				c.log.Tracef("Preferred %v response for %v notified waiting request", QtypeToString(q.Qtype), qname)
			}
		}
		return respMsg
	}

	// Case 2: This is a non-preferred response - register wait and wait for preferred
	if wait := c.prefWaitRegistry.registerWait(qname, q.Qtype, qtypePrefer); wait != nil {
		// Non-preferred response arrived before preferred - wait briefly for preferred
		if c.log.IsLevelEnabled(logrus.TraceLevel) {
			c.log.Tracef("Non-preferred %v response for %v, waiting %v for preferred %v",
				QtypeToString(q.Qtype), qname, PreferenceResolutionDelay, QtypeToString(qtypePrefer))
		}

		// Wait for preferred response or timeout
		preferred := wait.waitFor()

		// Clean up wait registry
		c.prefWaitRegistry.remove(wait)

		if preferred {
			if c.log.IsLevelEnabled(logrus.TraceLevel) {
				c.log.Tracef("Preferred %v response arrived for %v during wait for %v",
					QtypeToString(qtypePrefer), qname, QtypeToString(q.Qtype))
			}
		} else if c.log.IsLevelEnabled(logrus.TraceLevel) {
			c.log.Tracef("Preferred %v response not arrived for %v within %v, using %v response",
				QtypeToString(qtypePrefer), qname, PreferenceResolutionDelay, QtypeToString(q.Qtype))
		}

		// Always return the original response. The wait only changes when we
		// release the response, not the DNS question/answer type pairing.
		return respMsg
	}

	return respMsg
}

// dnsQueryCanShare recognizes only the semantics represented by the scoped
// cache key. UDP size is a delivery limit, not a different DNS answer.
func dnsQueryCanShare(msg *dnsmessage.Msg) bool {
	if msg == nil || len(msg.Question) != 1 || msg.Question[0].Qclass != dnsmessage.ClassINET || msg.Opcode != dnsmessage.OpcodeQuery || msg.CheckingDisabled || msg.AuthenticatedData || !msg.RecursionDesired {
		return false
	}
	for _, rr := range msg.Extra {
		opt, ok := rr.(*dnsmessage.OPT)
		if !ok || opt.Hdr.Ttl != 0 || len(opt.Option) != 0 {
			return false
		}
	}
	return len(msg.Extra) <= 1
}
