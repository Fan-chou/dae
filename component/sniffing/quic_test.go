/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"crypto/aes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/rand"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/hkdf"
)

var QuicStream2_2, _ = hex.DecodeString("cc0000000108e8da6ed9f385c987000044d026f109c2764c22f0ea2656550ea03e832d0ed5113eff115f2a057f77655cf5bbbb69fc98f7f70a3f407e0d94f37960c5ba5bd95a2df75f6f25020c2f2f21ddf9db5266bb4293991d58efec945468a820c61b743ca4b73663c3adcda58dee75607c5465e255b58477069a928687789c18c2ccb53911a47d64b83d5b58398ee4fd58f4f88f78788d5594218730cab9db3bac2fbfb947f2cb4eafb5e2964fce361042c622dfa7130afaf0e9d391ffc3aba2f5ee2f5c4d0dfaae0d71db2b3d7fab6dbccbb63d7961ddab55711d5a1beacf00ce5a82030a2c79c4ea65a2762f3b8e5f8fec8f6963b1a42c0f8a8d863225b2d6e7a15e9758e43095459e3d7ff88dc276605452b10de95a8795fe9952eb0b1eb200465ca9b00f98e2c4ad6a2a2e2bff2e2430438241525e1d16d5423c2262134a97056b7e86d5eb7eb2ac546086a3b8d7a97bc2263fa9a8b46f4b7d31cad63762c17a653b89593434aecf7a5e8fc169cfb5aa4a47e78ee817e115feceb9b68b29da6e15c647b7528980fb7cdc7c9ca660871228d0367f030f658d19ddddefe55908a2ec4ef5f5d89ec5aebee33f88a116c2857f7d1a2fd98321f28468a93938da406a68e4e660f0668fe49118812d5264073f28a8aa800c5970ef3f6fb4f0e9e4e48510700a5465c92886c50f2c6af570075f29f6a80636171f73d91864583d2d199e39b18623ee0cb489b449838bd9f7cd67ccc3e38f1b5a3ce08814f979f94db45cdcfa39a475e3efc4847def8e8e4c707a88d2f486fc85e10910ab0f1bbeb40468af777ff2bb0e655f1a006cde0d2e2ae036dafe60f110e859543699e0c9aa47eefa53d792b3cbcfa11ea1d3b55d3629de0345517d47f4e4c801104b81710ad28cd8611e150a1fc32160cb784cfcfdd908052cd43969b27929013edd2b0f3cd914590a32b2f99d4fc88873838b6fa0ec1450adb95f395988998801e85319fa448925ba767e3191df2b5b0983990beb4127216c93291a94463b453a4972c9a974742b0b22c935f4235c350120b6cf8296fc6d3c2812f74a17acf334e3c34ff9988f980e0cfff737a8b1a03508f47d8bf3748fbb5bd5ad7f1f47120c3a33822612f3a614aae7fe536b73db814aa4aac4b685aa1e7357309cf921b931113624881ce764feeff3292d2d794c6fa76529f3da8e6327e8f28aafe8b675a80ae3f478c65f1bf8fd7f2b140fea130dfa55982f0b0fcd61b42c8b2ea27a2b8bb44511eb44c1416ac16698f0ddb739e3d773f2afdd35bcfed0ffd7966aa3e727f8f08d02cab8d034a7ae363e42c9089901ddee147c98a856df4e5dcfeeb2f72e9edb12da513f32d99e1c653f4503e9a7f7fee1f4724ce9d6d530485362d993cb3bc4faff683327a02aee6f004bd9f98a8a4841091d48f5cd27af46431c66e68007750be57361e293650a0ae9fc9fa82ddf4483663c9805dc6e4a9b43529c0b2267cc3c0fb9084378acbda4962150a73e0c1b5aef6e40538d2630d8dbc2b084f9a53079cc73484906b7ad4a5021f280baf276a01b0fcea57d5c4284364f4d795645fc7bd8bb7d00021af924b75829e8a936e153676a182803537a23c76fee7c881e8063751ca0f5a585481b9077e9593734f9997e78b79ba38f6e13a1b631106a2ceddafdf51110b8bf07ec9337024355088d0bb3de2d46a03d3e3e7362b8b815613e36d746e5a9992f8e62ad5257e5798bd49b1a62717f02151b75a18e051df1292191d4")
var QuicStream2_1, _ = hex.DecodeString("ce0000000108e8da6ed9f385c987000044d0f34f94dcc26b99261ea264742abe4e552a146e16e89e4b7ef0ab3d6f3a34227b59742e4ba83a1e18cea494d2f67e469be4a7ff01334b151e9b7ca63b53735008eecc1f5c618419982292eca5731bb163ba81c1300e0bb99f2536d89ab0faf2dbd37ebfdb3d71f7343296a2190914bda556b8f9ccf5219964eb3cd373966fcfaca8a4735fb59fbaf69bbbdfc3a81b11570bb81fd3f5ef780fb7036e0666b997b0f4ed3305b68eafa1a99b3c8a6a2142ad9fe1e6b0a0eade6ace92b57416d4bf68fa2e9295bfc22757b0542ce91c8af3f547ef0ad385788db230a50158a0009fd95a7e8ee6e0dd11d6f9a906cbe8117e85bd507cdbd8f1a5a6cabf2617de7227d1ae8a8c6086b8ec325df90c0e16b37b4ed0ce617a00c7598a21924a19aec1b08c31b69430b23eefbe555ca2433431d28a4ffec548e463e8e6363b6b4fe9b8477c686c393571273c30b2e1785261faa0fd6f560c12418b27cd0491e013db5a8b3294e01a46a6e4c6b52e32756ab4be6f4ebc886c0c472d63f117ce30115182a97f1308c7f28989ce301cabced825154b0f4fa3bf4a55ce2f384ff11d9cbc0460d69db363664f92dc014bdb771b9b1e1ab6672c6da71c90aa514dcdc3a4ce45298bf9e5a395ebac3dff2a738c4b4690ee06fdab572a277addac7035d94afe794df05da75a56c79c37f42de1d727dc65e3060d9331e2fc82de2d7cef6cb9ae46f648b9930593975c35960b24deb770d5ee4332f8f57a05503399ca7bfdf7207f66a0f73d6b53269a944d5a3043b225adddfdd29d20ea8f500bb09ea3bb724083dd29ea8839e8192c4360ba3c5a6db0d695af5d357d6c4ed94aa28305033629201689764189774bbd4f0ae41b878b8f29a0fe0e124075ea08c5054871506a05be2f90e9ec0c2db48c0780580312e9ff4071054386e4206841f575f7ca06c228f7ee11e2333d08652b9b4f0b97f473a46a3d79c4f9a3416fb20fdbd88cacfa36f06fe1d73618195c6f0bf759a77c6a16b7e271c6cdb672ea53f6edfac860fcaf03313564abde1f66bca441d844d289a9e1025711c284f2c7c805353f2a89e9aeb52e3f452e879f0fafcdc0b48a0676afcf617a85037d991762664f6db64847eff2308447c4e8ea6688838bb7237a5fdfe0f1695afaa0bbb821b0004585adf151b029bd3458e28ba49dfc17eef1d2dd14ccda88d0848d4cd36d33cc5bab173c2448785ec1bdabc8873c904b95d7847d1b89857f2c7e078c6e2eb96029aa91c077e0efcf7b2ed2f30c7abc12189627793c7870dc0e70342cc27402ee1d6dec5ceea0ca06159002ea14a20c63b85689ed1840f404e46cb83d91c5e02f3ed938462364d3349f689310234083f7044e4b338ac54bed94530640d684c9688651b915d8c8895ef0f05f376292871b589751ac5b233e3d85572bb0c11bbbe91cc49a4ef0422f2676a2f3cc62bc88dbb7acf03cb5e847e976bfca6a90b9cee743ea77be5472ef162ff101c6873043df94c53c252840fd6a2662018f0897a06cd215997d6050917876500796fef718957212c773c39d1c7b839931af1e7dfae6e2c1d2251e78896521bb35b20057bad77df85aaed90288c17edb081398815e47239aeb77293a02a61a5125109fc3953593233fa83c17770a815fad7831c1b8647c6089ec621ee774a12a714def498d4335d0bb8a4a6a3dddead8ddb1176f58218477d55317df88cd2ca5a06b72679cf2ff7253ebd76a5ed3")
var QuicStream3, _ = hex.DecodeString("c00000000110787cb250e5ebaa3070534ac6f568006c14376bb3d77569ef83965513f7ab60499d3d6fe8cd00411e61c97af492e1c220194c2460a093505250315e811506fda1a54b7b6bfc85e18d997db284c578a4c4576258c92176200b5f85d40b28734880c8c01a9e9d5944b17568a24e112e966bf0ee955981635f0dde48e0d176f8492708a4436a53a4794a29dd8b020521824823db71bb6a4266baaf9364a2268cf87ee1dd9a543c9268c3d7ef6726e9bdea6f38d615b9ba08b3a290a22ebc1fcd9093bde5098c3c0d6151ab1e30243d21906a88e8d248a55a2c4d282e309fced134e4d13d9d2ef49325a2741824b14f1a018cfed76d0de5b6cd2881c0c708bbcca59cff5cb60ad7b9a2909b1afb4efe0b358ba098b6b2a598da1f9d23accdab814f524c1e1e0d86d3c1e4199b358a5dad8eacfe6d5d1cf431a44129538177824ed150650d97631d4d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")

func dumpAssembled(t *testing.T, s *Sniffer) {
	t.Helper()
	assembled := s.quicReasm.Assembled()
	t.Logf("assembled %d bytes:\n%s", len(assembled), hex.Dump(assembled))
}

func TestQuicReassemble(t *testing.T) {
	logrus.SetLevel(logrus.DebugLevel)
	sniffer := NewPacketSniffer(QuicStream2_1, 300*time.Millisecond)
	d, err := sniffer.SniffQuic()
	if err != nil {
		if sniffer.NeedMore() {
			sniffer.AppendData(QuicStream2_2)
			d, err = sniffer.SniffQuic()
		} else {
			t.Fatal(err)
		}
	}
	dumpAssembled(t, sniffer)
	if err != nil {
		t.Fatal(err)
	}
	if d == "" {
		t.Fatal("domain is empty")
	}
	t.Log(d)
}
func TestQuic(t *testing.T) {
	logrus.SetLevel(logrus.DebugLevel)
	sniffer := NewPacketSniffer(QuicStream3, 300*time.Millisecond)
	d, err := sniffer.SniffQuic()
	if err != nil {
		dumpAssembled(t, sniffer)
		if sniffer.NeedMore() {
			t.Fatal("need more")
		} else {
			t.Fatal(err)
		}
	}
	dumpAssembled(t, sniffer)
	t.Log(d)
}

func TestIsLikelyQuicInitialPacket(t *testing.T) {
	if !IsLikelyQuicInitialPacket(QuicStream2_1) {
		t.Fatal("expected QUIC initial packet to be recognized")
	}

	if IsLikelyQuicInitialPacket([]byte{0x00, 0x01, 0x02}) {
		t.Fatal("short random payload should not be recognized as QUIC initial")
	}

	mutated := append([]byte(nil), QuicStream2_1...)
	mutated[0] &^= 1 << QuicFlag_FixedBit
	if !IsLikelyQuicInitialPacket(mutated) {
		t.Fatal("packet with fixed bit cleared should be recognized (relaxed check)")
	}
}

func paddedQuicClientInitial(version []byte, first byte, dcid, scid []byte) []byte {
	buf := make([]byte, quicMinClientInitialDatagram)
	buf[0] = first
	copy(buf[1:5], version)
	off := 5
	buf[off] = byte(len(dcid))
	off++
	copy(buf[off:], dcid)
	off += len(dcid)
	buf[off] = byte(len(scid))
	off++
	copy(buf[off:], scid)
	off += len(scid)
	buf[off] = 0x00 // empty token
	off++
	remain := len(buf) - off - 2
	buf[off] = 0x40 | byte(remain>>8) // 2-byte varint
	buf[off+1] = byte(remain)
	return buf
}

func TestIsStrictQuicClientInitialPacket(t *testing.T) {
	t.Parallel()
	short := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01}
	if !IsLikelyQuicInitialPacket(short) {
		t.Fatal("cheap likely-check should still accept a 7-byte long header")
	}
	if IsStrictQuicClientInitialPacket(short) {
		t.Fatal("short long-header datagram must not count as a client Initial")
	}

	unknown := make([]byte, quicMinClientInitialDatagram)
	unknown[0] = 0xc0
	copy(unknown[1:5], []byte{0x12, 0x34, 0x56, 0x78})
	if !IsLikelyQuicInitialPacket(unknown) {
		t.Fatal("cheap likely-check accepts arbitrary versions")
	}
	if IsStrictQuicClientInitialPacket(unknown) {
		t.Fatal("unknown QUIC version must not identify off-port QUIC")
	}

	good := paddedQuicClientInitial(
		[]byte{0x00, 0x00, 0x00, 0x01},
		0xc0,
		[]byte{1, 2, 3, 4, 5, 6, 7, 8},
		nil,
	)
	if !IsStrictQuicClientInitialPacket(good) {
		t.Fatal("padded QUIC v1 client Initial must be recognized")
	}

	v2 := paddedQuicClientInitial(
		[]byte{0x6b, 0x33, 0x43, 0xcf},
		0xd0,
		[]byte{1, 2, 3, 4, 5, 6, 7, 8},
		nil,
	)
	if !IsStrictQuicClientInitialPacket(v2) {
		t.Fatal("padded QUIC v2 client Initial must be recognized")
	}

	if !IsStrictQuicClientInitialPacket(QuicStream3) {
		t.Fatal("captured padded client Initial must be recognized")
	}
}

func TestIsStrictQuicClientInitialPacket_RandomUDP(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(1))
	likely := 0
	strict := 0
	const n = 4000
	for i := 0; i < n; i++ {
		buf := make([]byte, 64)
		_, _ = rng.Read(buf)
		if IsLikelyQuicInitialPacket(buf) {
			likely++
		}
		if IsStrictQuicClientInitialPacket(buf) {
			strict++
		}
		padded := make([]byte, quicMinClientInitialDatagram)
		_, _ = rng.Read(padded)
		if IsStrictQuicClientInitialPacket(padded) {
			strict++
		}
	}
	if likely == 0 {
		t.Fatal("expected the cheap likely-check to fire on some random 64-byte datagrams")
	}
	if strict != 0 {
		t.Fatalf("strict client Initial must not match random UDP, got %d", strict)
	}
}

// TestIsLikelyQuicInitialPacket_MultiVersionSupport verifies that the sniffing
// function accepts all valid QUIC versions, not just v1.
func TestIsLikelyQuicInitialPacket_MultiVersionSupport(t *testing.T) {
	tests := []struct {
		name       string
		version    []byte
		shouldPass bool
	}{
		{
			name:       "QUIC v1 (0x00000001)",
			version:    []byte{0x00, 0x00, 0x00, 0x01},
			shouldPass: true,
		},
		{
			name:       "unknown version with v1 Initial type bits",
			version:    []byte{0x70, 0x9a, 0x50, 0xc4},
			shouldPass: true,
		},
		{
			name:       "RFC 9369 QUIC v2 version with v1 type bits is Handshake",
			version:    []byte{0x6b, 0x33, 0x43, 0xcf},
			shouldPass: false,
		},
		{
			name:       "Draft-29 (0xff00001d)",
			version:    []byte{0xff, 0x00, 0x00, 0x1d},
			shouldPass: true,
		},
		{
			name:       "Draft-27 (0xff00001b)",
			version:    []byte{0xff, 0x00, 0x00, 0x1b},
			shouldPass: true,
		},
		{
			name:       "Arbitrary version",
			version:    []byte{0x12, 0x34, 0x56, 0x78},
			shouldPass: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, 16)
			// Set Long Header + Initial packet type + Fixed bit
			buf[0] = 0xC0
			copy(buf[1:5], tt.version)

			result := IsLikelyQuicInitialPacket(buf)
			if result != tt.shouldPass {
				t.Errorf("IsLikelyQuicInitialPacket() = %v, want %v", result, tt.shouldPass)
			}
		})
	}
}

func TestIsLikelyQuicInitialPacket_QUICv2InitialType(t *testing.T) {
	buf := make([]byte, 16)
	copy(buf[1:5], []byte{0x6b, 0x33, 0x43, 0xcf})

	buf[0] = 0xD0 // Long header + RFC 9369 Initial (0b01) + Fixed bit
	if !IsLikelyQuicInitialPacket(buf) {
		t.Fatal("RFC 9369 QUIC v2 Initial should be recognized")
	}

	buf[0] = 0xC0 // Long header + type 0b00 is Handshake in v2
	if IsLikelyQuicInitialPacket(buf) {
		t.Fatal("RFC 9369 QUIC v2 Handshake must not look like Initial")
	}

	v1 := make([]byte, 16)
	v1[0] = 0xD0
	v1[4] = 0x01 // version 1
	if IsLikelyQuicInitialPacket(v1) {
		t.Fatal("v1 0-RTT (type 0b01) must not look like Initial")
	}
}

func TestIsLikelyQuicInitialPacket_HeaderValidation(t *testing.T) {
	// Test that header form, packet type, and fixed bit are still validated
	tests := []struct {
		name       string
		setupBuf   func([]byte)
		shouldPass bool
	}{
		{
			name: "valid QUIC Initial header",
			setupBuf: func(buf []byte) {
				buf[0] = 0xC0 // Long Header + Initial + Fixed bit
			},
			shouldPass: true,
		},
		{
			name: "Short header should fail",
			setupBuf: func(buf []byte) {
				buf[0] = 0x40 // Short header
			},
			shouldPass: false,
		},
		{
			name: "Fixed bit cleared should pass (relaxed)",
			setupBuf: func(buf []byte) {
				buf[0] = 0x80 // Long Header + Initial but no Fixed bit
			},
			shouldPass: true,
		},
		{
			name: "Non-Initial packet type should fail",
			setupBuf: func(buf []byte) {
				buf[0] = 0xD0 // Long Header + 0-RTT + Fixed bit
			},
			shouldPass: false,
		},
		{
			name: "too short buffer should fail",
			setupBuf: func(buf []byte) {
				// just don't set anything
			},
			shouldPass: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.shouldPass {
				buf := make([]byte, 16)
				tt.setupBuf(buf)
				result := IsLikelyQuicInitialPacket(buf)
				if result != tt.shouldPass {
					t.Errorf("IsLikelyQuicInitialPacket() = %v, want %v", result, tt.shouldPass)
				}
			} else {
				if tt.name == "too short buffer should fail" {
					buf := make([]byte, 3)
					result := IsLikelyQuicInitialPacket(buf)
					if result {
						t.Error("short buffer should not be recognized as QUIC")
					}
				} else {
					buf := make([]byte, 16)
					tt.setupBuf(buf)
					result := IsLikelyQuicInitialPacket(buf)
					if result {
						t.Errorf("invalid header should not be recognized: %s", tt.name)
					}
				}
			}
		})
	}
}

func TestSniffQuic_IncompleteDoesNotCompleteWithoutSecondPacket(t *testing.T) {
	sniffer := NewPacketSniffer(QuicStream2_1, 300*time.Millisecond)
	defer sniffer.Close()
	_, err := sniffer.SniffQuic()
	if err == nil {
		t.Fatal("expected first fragment to be incomplete")
	}
	if !sniffer.NeedMore() {
		t.Fatal("expected NeedMore on incomplete ClientHello")
	}
}

func TestSniffQuic_CompleteHelloWithoutSNIDoesNotNeedMore(t *testing.T) {
	hello := minimalClientHello("")
	sniffer := NewPacketSniffer(nil, 300*time.Millisecond)
	defer sniffer.Close()
	sniffer.quicReasm.Insert(0, hello)
	d, err := sniffer.sniffQuicAssembled()
	if d != "" {
		t.Fatalf("domain = %q, want empty", d)
	}
	if err == nil {
		t.Fatal("expected error for complete ClientHello without SNI")
	}
	if sniffer.NeedMore() {
		t.Fatal("complete ClientHello without SNI must not hold the flow")
	}
}

func TestSniffQuic_ConnectionCloseIncompleteDoesNotNeedMore(t *testing.T) {
	sniffer := NewPacketSniffer(nil, 300*time.Millisecond)
	defer sniffer.Close()
	sniffer.quicReasm.Insert(0, []byte{0x01, 0x00, 0x00, 0x20})
	sniffer.quicReasm.MarkClosed()
	_, err := sniffer.sniffQuicAssembled()
	if err == nil {
		t.Fatal("expected error for incomplete ClientHello after CONNECTION_CLOSE")
	}
	if sniffer.NeedMore() {
		t.Fatal("CONNECTION_CLOSE must not hold the first datagram")
	}
}

func TestSniffQuic_ConnectionCloseAfterCompleteStillExtractsSNI(t *testing.T) {
	hello := minimalClientHello("close.example")
	sniffer := NewPacketSniffer(nil, 300*time.Millisecond)
	defer sniffer.Close()
	sniffer.quicReasm.Insert(0, hello)
	sniffer.quicReasm.MarkClosed()
	d, err := sniffer.sniffQuicAssembled()
	if err != nil {
		t.Fatalf("complete ClientHello with CLOSE: %v", err)
	}
	if d != "close.example" {
		t.Fatalf("domain = %q, want close.example", d)
	}
}

func TestGiveUpIncompleteClearsNeedMore(t *testing.T) {
	sniffer := NewPacketSniffer(QuicStream2_1, 300*time.Millisecond)
	defer sniffer.Close()
	_, _ = sniffer.SniffQuic()
	if !sniffer.NeedMore() {
		t.Fatal("expected NeedMore")
	}
	sniffer.GiveUpIncomplete()
	if sniffer.NeedMore() {
		t.Fatal("GiveUpIncomplete must clear NeedMore")
	}
}

func TestSniffQuicLatencyEnvelope(t *testing.T) {
	const rounds = 200
	durations := make([]time.Duration, 0, rounds)
	for i := 0; i < rounds; i++ {
		start := time.Now()
		sniffer := NewPacketSniffer(QuicStream3, 300*time.Millisecond)
		d, err := sniffer.SniffQuic()
		elapsed := time.Since(start)
		_ = sniffer.Close()
		if err != nil || d == "" {
			t.Fatalf("sniff failed: domain=%q err=%v", d, err)
		}
		durations = append(durations, elapsed)
	}
	min, max, sum := durations[0], durations[0], time.Duration(0)
	for _, d := range durations {
		if d < min {
			min = d
		}
		if d > max {
			max = d
		}
		sum += d
	}
	avg := sum / time.Duration(len(durations))
	t.Logf("single-packet QUIC sniff latency: min=%v avg=%v max=%v n=%d", min, avg, max, rounds)
	if max > 500*time.Millisecond {
		t.Fatalf("sniff max latency %v exceeds 500ms envelope (possible regression)", max)
	}
}

func TestSniffQuicMultiPacketLatencyEnvelope(t *testing.T) {
	const rounds = 100
	var sum time.Duration
	var max time.Duration
	for i := 0; i < rounds; i++ {
		start := time.Now()
		sniffer := NewPacketSniffer(QuicStream2_1, 300*time.Millisecond)
		_, err := sniffer.SniffQuic()
		if err != nil && sniffer.NeedMore() {
			sniffer.AppendData(QuicStream2_2)
			_, err = sniffer.SniffQuic()
		}
		elapsed := time.Since(start)
		_ = sniffer.Close()
		if err != nil {
			t.Fatal(err)
		}
		sum += elapsed
		if elapsed > max {
			max = elapsed
		}
	}
	t.Logf("two-packet QUIC sniff latency: avg=%v max=%v n=%d", sum/time.Duration(rounds), max, rounds)
	if max > 500*time.Millisecond {
		t.Fatalf("two-packet sniff max latency %v exceeds 500ms envelope", max)
	}
}

func minimalClientHello(sni string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x00)
	body = append(body, 0x00)
	if sni == "" {
		body = append(body, 0x00, 0x00)
	} else {
		name := []byte(sni)
		listInner := []byte{0x00, byte(len(name) >> 8), byte(len(name))}
		listInner = append(listInner, name...)
		list := []byte{byte(len(listInner) >> 8), byte(len(listInner))}
		list = append(list, listInner...)
		ext := []byte{0x00, 0x00, byte(len(list) >> 8), byte(len(list))}
		ext = append(ext, list...)
		body = append(body, byte(len(ext)>>8), byte(len(ext)))
		body = append(body, ext...)
	}
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return hs
}

func TestSniffQuicHugeLengthsRejected(t *testing.T) {
	prefix := []byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0}
	huge := []byte{0xc0, 0, 0, 0, 0x80, 0, 0, 0}
	for _, token := range []bool{true, false} {
		buf := append([]byte(nil), prefix...)
		if !token {
			buf = append(buf, 0)
		}
		buf = append(buf, huge...)
		sniffer := NewPacketSniffer(buf, 50*time.Millisecond)
		_, err := sniffer.SniffQuic()
		if err != ErrNotApplicable {
			t.Fatalf("token=%v err=%v", token, err)
		}
	}
}

func encryptTestQuicInitial(t *testing.T, version uint32, dcid []byte, sni string) []byte {
	t.Helper()
	ver, err := quicutils.ParseVersion(version)
	if err != nil {
		t.Fatalf("ParseVersion(%#08x): %v", version, err)
	}
	hello := minimalClientHello(sni)
	// CRYPTO frame: type=0x06, offset=0x00, len(varint 2-byte), payload.
	payload := make([]byte, 0, 128)
	payload = append(payload, 0x06, 0x00)
	payload = append(payload, 0x40|byte(len(hello)>>8), byte(len(hello)))
	payload = append(payload, hello...)
	for len(payload) < 64 {
		payload = append(payload, 0x00) // PADDING
	}

	const pnLen = 1
	const aeadTagLen = 16
	header := make([]byte, 0, 64)
	header = append(header, 0xc0) // Long header, Initial, 1-byte PN
	var vbuf [4]byte
	binary.BigEndian.PutUint32(vbuf[:], version)
	header = append(header, vbuf[:]...)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0x00) // SCID len = 0
	header = append(header, 0x00) // Token len = 0
	pktLen := pnLen + len(payload) + aeadTagLen
	header = append(header, 0x40|byte(pktLen>>8), byte(pktLen))
	pnOffset := len(header)
	header = append(header, 0x01) // PN = 1

	initialSecret := hkdf.Extract(sha256.New, dcid, ver.InitialSalt())
	clientSecret, err := quicutils.HkdfExpandLabelFromPool(sha256.New, initialSecret, ver.InitialSecretLabel(), nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	key, err := quicutils.HkdfExpandLabelFromPool(sha256.New, clientSecret, ver.KeyLabel(), nil, 16)
	if err != nil {
		t.Fatal(err)
	}
	iv, err := quicutils.HkdfExpandLabelFromPool(sha256.New, clientSecret, ver.IvLabel(), nil, 12)
	if err != nil {
		t.Fatal(err)
	}
	hpKey, err := quicutils.HkdfExpandLabelFromPool(sha256.New, clientSecret, ver.HpLabel(), nil, 16)
	if err != nil {
		t.Fatal(err)
	}

	aead, err := common.NewGcm(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := append([]byte(nil), iv...)
	nonce[len(nonce)-1] ^= 0x01
	ciphertext := aead.Seal(nil, nonce, payload, header)

	pkt := append(append([]byte(nil), header...), ciphertext...)
	sampleOffset := pnOffset + quicutils.MaxPacketNumberLength
	sample := pkt[sampleOffset : sampleOffset+quicutils.SampleSize]
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatal(err)
	}
	mask := make([]byte, hpBlock.BlockSize())
	hpBlock.Encrypt(mask, sample)
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	return pkt
}

func TestSniffQuicMvfstVersions(t *testing.T) {
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	for _, tc := range []struct {
		name    string
		version uint32
		sni     string
	}{
		{"mvfst draft-27", 0xfaceb002, "i.instagram.com"},
		{"mvfst experimental", 0xfaceb00e, "graph.instagram.com"},
		{"mvfst v1 alias", 0xfaceb003, "scontent.cdninstagram.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := encryptTestQuicInitial(t, tc.version, dcid, tc.sni)
			sniffer := NewPacketSniffer(pkt, 50*time.Millisecond)
			got, err := sniffer.SniffQuic()
			if err != nil || got != tc.sni {
				t.Fatalf("SniffQuic(%#08x) = (%q, %v), want (%q, nil)", tc.version, got, err, tc.sni)
			}
		})
	}
}
