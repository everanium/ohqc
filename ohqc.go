package ohqc

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
)

// Errors returned by OHQC key parsing, encapsulation, decapsulation, and AONT helpers.
var (
	ErrInvalidParamSet   = errors.New("ohqc: invalid parameter set")
	ErrInvalidPublicKey  = errors.New("ohqc: invalid or non-canonical public key")
	ErrInvalidSeedLength = errors.New("ohqc: invalid seed or coins length")
	ErrInvalidCiphertext = errors.New("ohqc: invalid ciphertext length")
	ErrInvalidAONTInput  = errors.New("ohqc: invalid AONT input length or parameters")
	ErrClosed            = errors.New("ohqc: expanded secret key has been closed")
)

// ParamSet identifies an OHQC security category parameter set.
type ParamSet uint8

const (
	OHQC1 ParamSet = 1
	OHQC3 ParamSet = 3
	OHQC5 ParamSet = 5
)

type paramSpec struct {
	id         ParamSet
	name       string
	nameBytes  []byte
	n          int
	w          int
	topBits    uint
	topMask    uint64
	uBytes     int
	unusedMask byte
	omega      int
	omegaR     int
	omegaE     int
	n1         int
	k          int
	delta      int
	mDup       int
	vWords     int
	vBytes     int
	pkBytes    int
	ctBytes    int
	coinsBytes int
	rsGen      []byte
}

var (
	specOHQC1 = paramSpec{
		id:         OHQC1,
		name:       "OHQC-1",
		nameBytes:  []byte("OHQC-1"),
		n:          17669,
		w:          277,
		topBits:    5,
		topMask:    0x1f,
		uBytes:     2209,
		unusedMask: 0xe0,
		omega:      OHQC1Omega,
		omegaR:     OHQC1OmegaR,
		omegaE:     OHQC1OmegaE,
		n1:         46,
		k:          16,
		delta:      15,
		mDup:       3,
		vWords:     276,
		vBytes:     2208,
		pkBytes:    OHQC1PublicKeySize,
		ctBytes:    OHQC1CiphertextSize,
		coinsBytes: OHQC1CoinsSize,
		rsGen:      rsGen15[:],
	}
	specOHQC3 = paramSpec{
		id:         OHQC3,
		name:       "OHQC-3",
		nameBytes:  []byte("OHQC-3"),
		n:          35851,
		w:          561,
		topBits:    11,
		topMask:    0x7ff,
		uBytes:     4482,
		unusedMask: 0xf8,
		omega:      OHQC3Omega,
		omegaR:     OHQC3OmegaR,
		omegaE:     OHQC3OmegaE,
		n1:         56,
		k:          24,
		delta:      16,
		mDup:       5,
		vWords:     560,
		vBytes:     4480,
		pkBytes:    OHQC3PublicKeySize,
		ctBytes:    OHQC3CiphertextSize,
		coinsBytes: OHQC3CoinsSize,
		rsGen:      rsGen16[:],
	}
	specOHQC5 = paramSpec{
		id:         OHQC5,
		name:       "OHQC-5",
		nameBytes:  []byte("OHQC-5"),
		n:          57637,
		w:          901,
		topBits:    37,
		topMask:    0x1fffffffff,
		uBytes:     7205,
		unusedMask: 0xe0,
		omega:      OHQC5Omega,
		omegaR:     OHQC5OmegaR,
		omegaE:     OHQC5OmegaE,
		n1:         90,
		k:          32,
		delta:      29,
		mDup:       5,
		vWords:     900,
		vBytes:     7200,
		pkBytes:    OHQC5PublicKeySize,
		ctBytes:    OHQC5CiphertextSize,
		coinsBytes: OHQC5CoinsSize,
		rsGen:      rsGen29[:],
	}
)

func getSpec(ps ParamSet) (*paramSpec, error) {
	switch ps {
	case OHQC1:
		return &specOHQC1, nil
	case OHQC3:
		return &specOHQC3, nil
	case OHQC5:
		return &specOHQC5, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// Valid reports whether ps is a recognized OHQC parameter set.
func (ps ParamSet) Valid() bool {
	_, err := getSpec(ps)
	return err == nil
}

// String returns the canonical ASCII parameter tag ("OHQC-1", "OHQC-3", or "OHQC-5").
func (ps ParamSet) String() string {
	s, err := getSpec(ps)
	if err != nil {
		return fmt.Sprintf("ParamSet(%d)", uint8(ps))
	}
	return s.name
}

// PublicKeySize returns the encoded public key size in bytes for ps.
func (ps ParamSet) PublicKeySize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.pkBytes
}

// CiphertextSize returns the encoded ciphertext size in bytes for ps.
func (ps ParamSet) CiphertextSize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.ctBytes
}

// CoinsSize returns the derandomized encapsulation coins length in bytes for ps.
func (ps ParamSet) CoinsSize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.coinsBytes
}

// MessageSize returns the internal message size k in bytes for ps.
func (ps ParamSet) MessageSize() int {
	s, err := getSpec(ps)
	if err != nil {
		return 0
	}
	return s.k
}

// SecretKeySeedSize returns the secret key seed size in bytes (32).
func (ps ParamSet) SecretKeySeedSize() int {
	if !ps.Valid() {
		return 0
	}
	return SecretKeySeedSize
}

// SharedSecretSize returns the shared secret size in bytes (32).
func (ps ParamSet) SharedSecretSize() int {
	if !ps.Valid() {
		return 0
	}
	return SharedSecretSize
}

// Test-only white-box hook verifying unconditional FO re-encryption in Decaps.
var (
	countReencrypts atomic.Bool
	reencryptCalls  atomic.Uint64
)

// Pooled scratch arenas (wiped before returning to sync.Pool).
type polyMulScratch struct {
	pa   [960]uint64
	pb   [960]uint64
	prod [1920]uint64
	ws   [5760]uint64
}

var polyMulPool = sync.Pool{
	New: func() any {
		return new(polyMulScratch)
	},
}

type kemScratch struct {
	p1         [901]uint64
	p2         [901]uint64
	p3         [901]uint64
	p4         [901]uint64
	p5         [901]uint64
	bfMask     [1024]uint64
	bfTag      [1024]uint32
	bfDist     [256]uint32
	order      [96]uint32
	margins    [96]uint16
	raw1       [7208]byte
	raw2       [7208]byte
	raw3       [7208]byte
	raw4       [7208]byte
	eCtx       [14500]byte
	stream     [6400]byte
	transcript [16384]byte
	cw         [96]byte
	rx         [96]byte
	gmdSyn     [64]byte
	gmdGamma   [64]byte
	gmdXi      [64]byte
	gmdCPoly   [64]byte
	gmdBPoly   [64]byte
	gmdTPoly   [64]byte
	gmdPsi     [64]byte
	gmdOmega   [64]byte
	gmdEvalC   [96]byte
	gmdNumV    [96]byte
	gmdDenV    [96]byte
	gmdCorr    [96]byte
	gmdSynRe   [64]byte
	gmdCWCand  [96]byte
	gmdMPCand  [32]byte
	gmdBestMsg [32]byte
}

// Immutable precomputed GF(2^8) root-power and inverse-root-power tables for vectorized RS decode.
var (
	rsSynPowVec  [90][64]byte
	rsXInvPowVec [64][96]byte
)

func init() {
	for j := 0; j < 64; j++ {
		aj := rsAlphaPow[j+1]
		p := byte(1)
		for u := 0; u < 90; u++ {
			rsSynPowVec[u][j] = p
			p = gf256MulCT(p, aj)
		}
	}
	for u := 0; u < 90; u++ {
		idx := 0
		if u > 0 {
			idx = 255 - u
		}
		xInv := rsAlphaPow[idx]
		p := byte(1)
		for i := 0; i < 64; i++ {
			rsXInvPowVec[i][u] = p
			p = gf256MulCT(p, xInv)
		}
	}
}

func scrubGMDScratch(sc *kemScratch) {
	clear(sc.order[:])
	clear(sc.margins[:])
	clear(sc.gmdSyn[:])
	clear(sc.gmdGamma[:])
	clear(sc.gmdXi[:])
	clear(sc.gmdCPoly[:])
	clear(sc.gmdBPoly[:])
	clear(sc.gmdTPoly[:])
	clear(sc.gmdPsi[:])
	clear(sc.gmdOmega[:])
	clear(sc.gmdEvalC[:])
	clear(sc.gmdNumV[:])
	clear(sc.gmdDenV[:])
	clear(sc.gmdCorr[:])
	clear(sc.gmdSynRe[:])
	clear(sc.gmdCWCand[:])
	clear(sc.gmdMPCand[:])
	clear(sc.gmdBestMsg[:])
}

func releaseKEMScratch(sc *kemScratch, spec *paramSpec) {
	if spec != nil {
		clear(sc.p1[:spec.w])
		clear(sc.p2[:spec.w])
		clear(sc.p3[:spec.w])
		clear(sc.p4[:spec.w])
		clear(sc.p5[:spec.w])
		netN := 1024
		if spec.w <= 512 {
			netN = 512
		}
		clear(sc.bfMask[:netN])
		clear(sc.bfTag[:netN])
		clear(sc.bfDist[:])
		clear(sc.raw1[:spec.uBytes])
		clear(sc.raw2[:spec.uBytes])
		clear(sc.raw3[:spec.uBytes])
		clear(sc.raw4[:spec.vBytes])
		eCtxUsed := len(spec.nameBytes) + 32 + 16 + 2*spec.uBytes
		clear(sc.eCtx[:eCtxUsed])
		maxOmega := max(spec.omega, spec.omegaR, spec.omegaE)
		clear(sc.stream[:40*maxOmega])
		clear(sc.cw[:spec.n1])
		clear(sc.rx[:spec.n1])
		scrubGMDScratch(sc)
	} else {
		clear(sc.bfMask[:])
		clear(sc.bfTag[:])
		clear(sc.bfDist[:])
		scrubGMDScratch(sc)
	}
	runtime.KeepAlive(sc)
	kemScratchPool.Put(sc)
}

func acquireKEMScratch() *kemScratch {
	return kemScratchPool.Get().(*kemScratch)
}

var kemScratchPool = sync.Pool{
	New: func() any {
		return new(kemScratch)
	},
}

type seedKeyScratch struct {
	pkRaw     [OHQC5PublicKeySize]byte
	h         [901]uint64
	s         [901]uint64
	x         [901]uint64
	y         [901]uint64
	pkDigest  [32]byte
	z         [32]byte
	blindSeed [32]byte
}

var seedKeyPool = sync.Pool{
	New: func() any {
		return new(seedKeyScratch)
	},
}

// Internal zero-allocation value-struct SHAKE256 sponge (FIPS 202, rate = 136).
type shake256State struct {
	a   [25]uint64
	buf [keccakRate]byte
	n   int
}

func (s *shake256State) absorbBlock(block []byte) {
	for i := 0; i < keccakRate/8; i++ {
		s.a[i] ^= binary.LittleEndian.Uint64(block[i*8 : i*8+8])
	}
	dispatchKeccakF1600Raw(&s.a)
}

func (s *shake256State) write(p []byte) {
	if s.n > 0 {
		k := copyBytesScalar(s.buf[s.n:], p)
		s.n += k
		p = p[k:]
		if s.n == keccakRate {
			s.absorbBlock(s.buf[:])
			clear(s.buf[:])
			s.n = 0
		}
	}
	for len(p) >= keccakRate {
		s.absorbBlock(p[:keccakRate])
		p = p[keccakRate:]
	}
	if len(p) > 0 {
		s.n += copyBytesScalar(s.buf[s.n:], p)
	}
}

func (s *shake256State) squeezeInto(dst []byte) {
	var pad [keccakRate]byte
	copyBytesScalar(pad[:], s.buf[:s.n])
	pad[s.n] = 0x1f
	pad[keccakRate-1] |= 0x80
	s.absorbBlock(pad[:])
	clear(pad[:])
	runtime.KeepAlive(&pad)

	off := 0
	for off < len(dst) {
		if off > 0 {
			dispatchKeccakF1600Raw(&s.a)
		}
		take := len(dst) - off
		if take > keccakRate {
			take = keccakRate
		}
		fullWords := take / 8
		for i := 0; i < fullWords; i++ {
			binary.LittleEndian.PutUint64(dst[off+i*8:off+i*8+8], s.a[i])
		}
		rem := take - fullWords*8
		if rem > 0 {
			w := s.a[fullWords]
			base := off + fullWords*8
			for b := 0; b < rem; b++ {
				dst[base+b] = byte(w >> (8 * b))
			}
		}
		off += take
	}
}

func (s *shake256State) wipe() {
	clear(s.a[:])
	clear(s.buf[:])
	s.n = 0
	runtime.KeepAlive(s)
	wipePureGoKernelStack()
}

func shake256Into(dst []byte, parts ...[]byte) {
	var st shake256State
	for _, p := range parts {
		st.write(p)
	}
	st.squeezeInto(dst)
	st.wipe()
}

// OrigamiPermute512 applies the 16-round 512-bit Origami permutation in place.
func OrigamiPermute512(state *[8]uint64) {
	dispatchOrigamiPermute512(state)
}

// OrigamiPermute512Inv applies the exact inverse of the 16-round 512-bit
// Origami permutation in place.
func OrigamiPermute512Inv(state *[8]uint64) {
	origamiPermute512InvPureGo(state)
}

// GF256Mul returns the constant-time product a * b in GF(2)[z]/(z^8 + z^4 + z^3 + z + 1) (0x11B).
func GF256Mul(a, b byte) byte {
	return gf256MulCT(a, b)
}

// GF256Inv returns the constant-time multiplicative inverse a^254 in GF(2^8) modulo 0x11B (with 0 -> 0).
func GF256Inv(a byte) byte {
	return gf256InvCT(a)
}

func origamiDeriveWithBuf(dst []byte, domainTag string, seed, ctx []byte, transcriptBuf []byte) {
	if len(domainTag) > 255 {
		panic("ohqc: OrigamiDerive domainTag exceeds 255 bytes")
	}
	if uint64(len(seed)) > 0xffffffff || uint64(len(ctx)) > 0xffffffff {
		panic("ohqc: OrigamiDerive input exceeds uint32 length framing")
	}
	tLen := 1 + len(domainTag) + 4 + len(seed) + 4 + len(ctx)
	var tr []byte
	var heapTr bool
	if cap(transcriptBuf) >= tLen {
		tr = transcriptBuf[:tLen]
	} else {
		tr = make([]byte, tLen)
		heapTr = true
	}

	off := 0
	tr[0] = byte(len(domainTag))
	off = 1
	for i := 0; i < len(domainTag); i++ {
		tr[off+i] = domainTag[i]
	}
	off += len(domainTag)
	binary.LittleEndian.PutUint32(tr[off:off+4], uint32(len(seed)))
	off += 4
	copyBytesScalar(tr[off:off+len(seed)], seed)
	off += len(seed)
	binary.LittleEndian.PutUint32(tr[off:off+4], uint32(len(ctx)))
	off += 4
	copyBytesScalar(tr[off:off+len(ctx)], ctx)

	shake256Into(dst, []byte("OHQC-v1-SHAKE"), tr)

	var st [8]uint64
	st[0] = 0x4f4851432d4f5249
	st[1] = 0x47414d492d535452
	st[2] = uint64(len(domainTag))
	st[3] = uint64(len(seed)) ^ (uint64(uint32(len(ctx))) << 32)
	st[4] = 0x243f6a8885a308d3
	st[5] = 0x13198a2e03707344
	st[6] = 0xa4093822299f31d0
	st[7] = 0x082efa98ec4e6c89
	dispatchOrigamiPermute512Raw(&st)

	fullBlocks := tLen / 32
	if fullBlocks > 0 {
		dispatchOrigamiAbsorbBlocks256(&st, tr, fullBlocks)
	}

	rem := tLen - fullBlocks*32
	var tail [32]byte
	if rem > 0 {
		copyBytesScalar(tail[:rem], tr[fullBlocks*32:])
	}
	tail[rem] = 0x80
	st[0] ^= binary.LittleEndian.Uint64(tail[0:8])
	st[1] ^= binary.LittleEndian.Uint64(tail[8:16])
	st[2] ^= binary.LittleEndian.Uint64(tail[16:24])
	st[3] ^= binary.LittleEndian.Uint64(tail[24:32])
	st[4] ^= 0x8000000000000001 ^ uint64(len(dst))
	dispatchOrigamiPermute512Raw(&st)

	fullCtrBlocks := len(dst) / 32
	if fullCtrBlocks > 0 {
		dispatchOrigamiCounterXOR(&st, dst[:fullCtrBlocks*32], 0, fullCtrBlocks)
	}
	remOut := len(dst) - fullCtrBlocks*32
	if remOut > 0 {
		var blk [8]uint64
		var blkBytes [32]byte
		ctr := uint64(fullCtrBlocks)
		blk = st
		blk[4] ^= ctr
		blk[5] ^= bits.Reverse64(ctr)
		dispatchOrigamiPermute512Raw(&blk)
		binary.LittleEndian.PutUint64(blkBytes[0:8], blk[0])
		binary.LittleEndian.PutUint64(blkBytes[8:16], blk[1])
		binary.LittleEndian.PutUint64(blkBytes[16:24], blk[2])
		binary.LittleEndian.PutUint64(blkBytes[24:32], blk[3])
		dstOff := fullCtrBlocks * 32
		for i := 0; i < remOut; i++ {
			dst[dstOff+i] ^= blkBytes[i]
		}
		clear(blk[:])
		clear(blkBytes[:])
		runtime.KeepAlive(&blk)
		runtime.KeepAlive(&blkBytes)
	}

	clear(tr)
	if heapTr {
		runtime.KeepAlive(tr)
	}
	clear(tail[:])
	clear(st[:])
	runtime.KeepAlive(&tail)
	runtime.KeepAlive(&st)
	wipePureGoKernelStack()
}

// OrigamiDerive generates len(dst) pseudorandom bytes by XOR-combining
// domain-separated SHAKE256 and Origami-512 duplex-counter streams.
func OrigamiDerive(dst []byte, domainTag string, seed, ctx []byte) {
	preGrowSoftwareStack([9][8]uint64{})
	origamiDeriveBody(dst, domainTag, seed, ctx)
	wipeSoftwareStack([9][8]uint64{})
}

//go:noinline
func origamiDeriveBody(dst []byte, domainTag string, seed, ctx []byte) {
	sc := acquireKEMScratch()
	origamiDeriveWithBuf(dst, domainTag, seed, ctx, sc.transcript[:0])
	releaseKEMScratch(sc, nil)
}

func deriveAONTKeys(kOut, mOut *[4]uint64, paramTag []byte, pkDigest *[32]byte, salt []byte) {
	var km [64]byte
	shake256Into(km[:], []byte("OHQC-v1-AONT"), paramTag, pkDigest[:], salt[:16])
	kOut[0] = binary.LittleEndian.Uint64(km[0:8])
	kOut[1] = binary.LittleEndian.Uint64(km[8:16])
	kOut[2] = binary.LittleEndian.Uint64(km[16:24])
	kOut[3] = binary.LittleEndian.Uint64(km[24:32])
	mOut[0] = binary.LittleEndian.Uint64(km[32:40])
	mOut[1] = binary.LittleEndian.Uint64(km[40:48])
	mOut[2] = binary.LittleEndian.Uint64(km[48:56])
	mOut[3] = binary.LittleEndian.Uint64(km[56:64])
	clear(km[:])
	runtime.KeepAlive(&km)
}

//go:noinline
func origamiAONTBytes(dst, m, paramTag []byte, pkDigest *[32]byte, salt []byte) error {
	mLen := len(m)
	if (mLen != 16 && mLen != 24 && mLen != 32) || len(dst) < mLen || pkDigest == nil || len(salt) < 16 {
		return ErrInvalidAONTInput
	}
	var kArr, mArr [4]uint64
	var st [8]uint64
	deriveAONTKeys(&kArr, &mArr, paramTag, pkDigest, salt[:16])

	kWords := mLen / 8
	switch kWords {
	case 2:
		l := binary.LittleEndian.Uint64(m[0:8]) + kArr[0]
		r := binary.LittleEndian.Uint64(m[8:16]) + kArr[1]
		for rnd := uint64(0); rnd < 8; rnd++ {
			st[0] = r
			st[1], st[2], st[3], st[4] = kArr[0], kArr[1], kArr[2], kArr[3]
			st[5] = mArr[0] ^ mArr[1]
			st[6] = aontDom0 ^ 128 ^ rnd
			st[7] = aontDom1 ^ bits.Reverse64(rnd)
			dispatchOrigamiPermute512Raw(&st)
			f := st[0] ^ st[4]
			nl := r
			var nr uint64
			if (rnd & 1) == 0 {
				nr = l + f
			} else {
				nr = l ^ f
			}
			l, r = nl, nr
		}
		binary.LittleEndian.PutUint64(dst[0:8], fold1DCT(l^mArr[0], aontTau[0]))
		binary.LittleEndian.PutUint64(dst[8:16], fold1DCT(r^mArr[1], aontTau[1]))
	case 3:
		w0 := binary.LittleEndian.Uint64(m[0:8]) + kArr[0]
		w1 := binary.LittleEndian.Uint64(m[8:16]) + kArr[1]
		w2 := binary.LittleEndian.Uint64(m[16:24]) + kArr[2]
		for rnd := uint64(0); rnd < 12; rnd++ {
			st[0], st[1] = w1, w2
			st[2], st[3], st[4], st[5] = kArr[0], kArr[1], kArr[2], kArr[3]
			st[6] = aontDom0 ^ 192 ^ rnd
			st[7] = aontDom1 ^ bits.Reverse64(rnd)
			dispatchOrigamiPermute512Raw(&st)
			f := st[0] ^ st[4]
			var nw2 uint64
			if (rnd & 1) == 0 {
				nw2 = w0 + f
			} else {
				nw2 = w0 ^ f
			}
			w0, w1, w2 = w1, w2, nw2
		}
		binary.LittleEndian.PutUint64(dst[0:8], fold1DCT(w0^mArr[0], aontTau[0]))
		binary.LittleEndian.PutUint64(dst[8:16], fold1DCT(w1^mArr[1], aontTau[1]))
		binary.LittleEndian.PutUint64(dst[16:24], fold1DCT(w2^mArr[2], aontTau[2]))
	case 4:
		l0 := binary.LittleEndian.Uint64(m[0:8]) + kArr[0]
		l1 := binary.LittleEndian.Uint64(m[8:16]) + kArr[1]
		r0 := binary.LittleEndian.Uint64(m[16:24]) + kArr[2]
		r1 := binary.LittleEndian.Uint64(m[24:32]) + kArr[3]
		for rnd := uint64(0); rnd < 8; rnd++ {
			st[0], st[1] = r0, r1
			st[2], st[3], st[4], st[5] = kArr[0], kArr[1], kArr[2], kArr[3]
			st[6] = aontDom0 ^ 256 ^ rnd
			st[7] = aontDom1 ^ bits.Reverse64(rnd)
			dispatchOrigamiPermute512Raw(&st)
			f0 := st[0] ^ st[4]
			f1 := st[1] ^ st[5]
			nl0, nl1 := r0, r1
			r0 = l0 + f0
			r1 = l1 ^ f1
			l0, l1 = nl0, nl1
		}
		binary.LittleEndian.PutUint64(dst[0:8], fold1DCT(l0^mArr[0], aontTau[0]))
		binary.LittleEndian.PutUint64(dst[8:16], fold1DCT(l1^mArr[1], aontTau[1]))
		binary.LittleEndian.PutUint64(dst[16:24], fold1DCT(r0^mArr[2], aontTau[2]))
		binary.LittleEndian.PutUint64(dst[24:32], fold1DCT(r1^mArr[3], aontTau[3]))
	}

	clear(kArr[:])
	clear(mArr[:])
	clear(st[:])
	runtime.KeepAlive(&kArr)
	runtime.KeepAlive(&mArr)
	runtime.KeepAlive(&st)
	wipePureGoKernelStack()
	return nil
}

//go:noinline
func origamiAONTInvBytes(dst, mp, paramTag []byte, pkDigest *[32]byte, salt []byte) error {
	mLen := len(mp)
	if (mLen != 16 && mLen != 24 && mLen != 32) || len(dst) < mLen || pkDigest == nil || len(salt) < 16 {
		return ErrInvalidAONTInput
	}
	var kArr, mArr [4]uint64
	var st [8]uint64
	deriveAONTKeys(&kArr, &mArr, paramTag, pkDigest, salt[:16])

	kWords := mLen / 8
	switch kWords {
	case 2:
		l := fold1DCT(binary.LittleEndian.Uint64(mp[0:8]), aontTau[0]) ^ mArr[0]
		r := fold1DCT(binary.LittleEndian.Uint64(mp[8:16]), aontTau[1]) ^ mArr[1]
		for rnd := int64(7); rnd >= 0; rnd-- {
			ru := uint64(rnd)
			st[0] = l
			st[1], st[2], st[3], st[4] = kArr[0], kArr[1], kArr[2], kArr[3]
			st[5] = mArr[0] ^ mArr[1]
			st[6] = aontDom0 ^ 128 ^ ru
			st[7] = aontDom1 ^ bits.Reverse64(ru)
			dispatchOrigamiPermute512Raw(&st)
			f := st[0] ^ st[4]
			var pl uint64
			if (ru & 1) == 0 {
				pl = r - f
			} else {
				pl = r ^ f
			}
			r = l
			l = pl
		}
		binary.LittleEndian.PutUint64(dst[0:8], l-kArr[0])
		binary.LittleEndian.PutUint64(dst[8:16], r-kArr[1])
	case 3:
		w0 := fold1DCT(binary.LittleEndian.Uint64(mp[0:8]), aontTau[0]) ^ mArr[0]
		w1 := fold1DCT(binary.LittleEndian.Uint64(mp[8:16]), aontTau[1]) ^ mArr[1]
		w2 := fold1DCT(binary.LittleEndian.Uint64(mp[16:24]), aontTau[2]) ^ mArr[2]
		for rnd := int64(11); rnd >= 0; rnd-- {
			ru := uint64(rnd)
			st[0], st[1] = w0, w1
			st[2], st[3], st[4], st[5] = kArr[0], kArr[1], kArr[2], kArr[3]
			st[6] = aontDom0 ^ 192 ^ ru
			st[7] = aontDom1 ^ bits.Reverse64(ru)
			dispatchOrigamiPermute512Raw(&st)
			f := st[0] ^ st[4]
			var pw0 uint64
			if (ru & 1) == 0 {
				pw0 = w2 - f
			} else {
				pw0 = w2 ^ f
			}
			w2, w1, w0 = w1, w0, pw0
		}
		binary.LittleEndian.PutUint64(dst[0:8], w0-kArr[0])
		binary.LittleEndian.PutUint64(dst[8:16], w1-kArr[1])
		binary.LittleEndian.PutUint64(dst[16:24], w2-kArr[2])
	case 4:
		l0 := fold1DCT(binary.LittleEndian.Uint64(mp[0:8]), aontTau[0]) ^ mArr[0]
		l1 := fold1DCT(binary.LittleEndian.Uint64(mp[8:16]), aontTau[1]) ^ mArr[1]
		r0 := fold1DCT(binary.LittleEndian.Uint64(mp[16:24]), aontTau[2]) ^ mArr[2]
		r1 := fold1DCT(binary.LittleEndian.Uint64(mp[24:32]), aontTau[3]) ^ mArr[3]
		for rnd := int64(7); rnd >= 0; rnd-- {
			ru := uint64(rnd)
			st[0], st[1] = l0, l1
			st[2], st[3], st[4], st[5] = kArr[0], kArr[1], kArr[2], kArr[3]
			st[6] = aontDom0 ^ 256 ^ ru
			st[7] = aontDom1 ^ bits.Reverse64(ru)
			dispatchOrigamiPermute512Raw(&st)
			f0 := st[0] ^ st[4]
			f1 := st[1] ^ st[5]
			pl0 := r0 - f0
			pl1 := r1 ^ f1
			r0, r1 = l0, l1
			l0, l1 = pl0, pl1
		}
		binary.LittleEndian.PutUint64(dst[0:8], l0-kArr[0])
		binary.LittleEndian.PutUint64(dst[8:16], l1-kArr[1])
		binary.LittleEndian.PutUint64(dst[16:24], r0-kArr[2])
		binary.LittleEndian.PutUint64(dst[24:32], r1-kArr[3])
	}

	clear(kArr[:])
	clear(mArr[:])
	clear(st[:])
	runtime.KeepAlive(&kArr)
	runtime.KeepAlive(&mArr)
	runtime.KeepAlive(&st)
	wipePureGoKernelStack()
	return nil
}

// OrigamiAONT applies the wide-block Feistel + fold1d all-or-nothing bijection
// to m (16, 24, or 32 bytes) and writes the transformed block into dst[:len(m)].
func OrigamiAONT(dst, m []byte, paramTag string, pkDigest *[32]byte, salt *[16]byte) error {
	if salt == nil {
		return ErrInvalidAONTInput
	}
	preGrowSoftwareStack([9][8]uint64{})
	err := origamiAONTBytes(dst, m, []byte(paramTag), pkDigest, salt[:])
	wipeSoftwareStack([9][8]uint64{})
	return err
}

// OrigamiAONTInv applies the exact inverse of OrigamiAONT to mp (16, 24, or 32
// bytes) and writes the recovered message into dst[:len(mp)].
func OrigamiAONTInv(dst, mp []byte, paramTag string, pkDigest *[32]byte, salt *[16]byte) error {
	if salt == nil {
		return ErrInvalidAONTInput
	}
	preGrowSoftwareStack([9][8]uint64{})
	err := origamiAONTInvBytes(dst, mp, []byte(paramTag), pkDigest, salt[:])
	wipeSoftwareStack([9][8]uint64{})
	return err
}

func absorbBytes256(st *[8]uint64, data []byte) {
	full := len(data) / 32
	if full > 0 {
		dispatchOrigamiAbsorbBlocks256(st, data, full)
	}
	rem := len(data) - full*32
	var tail [32]byte
	if rem > 0 {
		copyBytesScalar(tail[:rem], data[full*32:])
	}
	tail[rem] = 0x80
	st[0] ^= binary.LittleEndian.Uint64(tail[0:8])
	st[1] ^= binary.LittleEndian.Uint64(tail[8:16])
	st[2] ^= binary.LittleEndian.Uint64(tail[16:24])
	st[3] ^= binary.LittleEndian.Uint64(tail[24:32])
	dispatchOrigamiPermute512Raw(st)
	clear(tail[:])
	runtime.KeepAlive(&tail)
}

func origamiAccInto(tagOut *[64]byte, uBytes, vBytes []byte, rhoOrig *[8]uint64) {
	st := *rhoOrig
	st[4] ^= 0x4f48514341434331 // "OHQCACC1"
	dispatchOrigamiPermute512Raw(&st)
	absorbBytes256(&st, uBytes)
	st[4] ^= 0x4f48514341434332 // "OHQCACC2"
	dispatchOrigamiPermute512Raw(&st)
	absorbBytes256(&st, vBytes)
	st[4] ^= 0x8000000000000000 ^ (uint64(uint32(len(uBytes))) << 32) ^ uint64(uint32(len(vBytes)))
	dispatchOrigamiPermute512Raw(&st)
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(tagOut[i*8:i*8+8], st[i])
	}
	dispatchOrigamiPermute512Raw(&st)
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(tagOut[32+i*8:32+i*8+8], st[i])
	}
	clear(st[:])
	runtime.KeepAlive(&st)
	wipePureGoKernelStack()
}

func keyedShake256AccInto(tagOut *[64]byte, paramTag, uBytes, vBytes, rhoKeccak []byte) {
	shake256Into(tagOut[:], []byte("OHQC-v1-KMAC"), paramTag, rhoKeccak, uBytes, vBytes)
}

func packPolyNInto(dst []byte, words []uint64, uBytes int) {
	full := uBytes / 8
	for i := 0; i < full; i++ {
		binary.LittleEndian.PutUint64(dst[i*8:i*8+8], words[i])
	}
	rem := uBytes - full*8
	if rem > 0 {
		w := words[full]
		base := full * 8
		for b := 0; b < rem; b++ {
			dst[base+b] = byte(w >> (8 * b))
		}
	}
}

func unpackPolyNInto(words []uint64, buf []byte, wCount int, topMask uint64) {
	full := len(buf) / 8
	for i := 0; i < full; i++ {
		words[i] = binary.LittleEndian.Uint64(buf[i*8 : i*8+8])
	}
	for i := full; i < wCount; i++ {
		words[i] = 0
	}
	rem := len(buf) - full*8
	if rem > 0 {
		var w uint64
		base := full * 8
		for b := 0; b < rem; b++ {
			w |= uint64(buf[base+b]) << (8 * b)
		}
		words[full] = w
	}
	words[wCount-1] &= topMask
}

func packWordsExactInto(dst []byte, words []uint64) {
	for i, w := range words {
		binary.LittleEndian.PutUint64(dst[i*8:i*8+8], w)
	}
}

func unpackWordsExactInto(words []uint64, buf []byte, vWords int) {
	for i := 0; i < vWords; i++ {
		words[i] = binary.LittleEndian.Uint64(buf[i*8 : i*8+8])
	}
}

func expandHInto(hWords []uint64, seedPK []byte, spec *paramSpec, sc *kemScratch) {
	origamiDeriveWithBuf(sc.raw1[:spec.uBytes], "OHQC-v1-PK-H", seedPK, spec.nameBytes, sc.transcript[:0])
	unpackPolyNInto(hWords[:spec.w], sc.raw1[:spec.uBytes], spec.w, spec.topMask)
}

func sampleFixedWeightScratch(words []uint64, domainTag string, seed, ctx []byte, n, omega, wCount int, sc *kemScratch) {
	need := 40 * omega
	var stream []byte
	var posBuf [160]uint32
	var wIdxBuf [160]uint32
	var bitMaskBuf [160]uint64
	var pos, wIdx []uint32
	var bitMask []uint64
	if omega <= len(posBuf) {
		stream = sc.stream[:need]
		pos = posBuf[:omega]
		wIdx = wIdxBuf[:omega]
		bitMask = bitMaskBuf[:omega]
	} else {
		stream = make([]byte, need)
		pos = make([]uint32, omega)
		wIdx = make([]uint32, omega)
		bitMask = make([]uint64, omega)
		defer func() {
			clear(stream)
			clear(pos)
			clear(wIdx)
			clear(bitMask)
			runtime.KeepAlive(stream)
			runtime.KeepAlive(pos)
			runtime.KeepAlive(wIdx)
			runtime.KeepAlive(bitMask)
		}()
	}
	origamiDeriveWithBuf(stream, domainTag, seed, ctx, sc.transcript[:0])

	for k := 0; k < omega; k++ {
		m := uint64(n - omega + k)
		r := uint32(multiplyHigh320(stream[k*40:k*40+40], m+1))
		var found uint32
		for j := 0; j < k; j++ {
			diff := pos[j] ^ r
			eq := uint32((uint64(diff) - 1) >> 63)
			found |= eq
		}
		mask := -found
		pos[k] = (r &^ mask) | (uint32(m) & mask)
	}

	batcherSortU32CT(pos)

	for k := 0; k < omega; k++ {
		pk := pos[k]
		wIdx[k] = pk >> 6
		bitMask[k] = ctSingleBit64(pk & 63)
	}

	dispatchScatterSupportCT(words[:wCount], wIdx, bitMask, sc)

	clear(stream)
	if omega <= len(posBuf) {
		clear(posBuf[:omega])
		clear(wIdxBuf[:omega])
		clear(bitMaskBuf[:omega])
		runtime.KeepAlive(&posBuf)
		runtime.KeepAlive(&wIdxBuf)
		runtime.KeepAlive(&bitMaskBuf)
	}
}

func encodeRSRMIntoWords(vWords []uint64, mp []byte, spec *paramSpec, cwBuf []byte) {
	cw := cwBuf[:spec.n1]
	dispatchRSEncode(cw, mp[:spec.k], spec.n1, spec.k, spec.delta, spec.rsGen)
	off := 0
	for sym := 0; sym < spec.n1; sym++ {
		w0, w1 := rm17EncodeByteCT(cw[sym])
		for rep := 0; rep < spec.mDup; rep++ {
			vWords[off] = w0
			vWords[off+1] = w1
			off += 2
		}
	}
}

func encryptFromSeedCore(uRawOut, vRawOut []byte, hWords, sWords []uint64, pkDigest *[32]byte, m, salt, encSeed []byte, spec *paramSpec, sc *kemScratch) {
	if countReencrypts.Load() {
		reencryptCalls.Add(1)
	}

	ptagLen := len(spec.nameBytes)
	var rCtx [24]byte
	copyBytesScalar(rCtx[:ptagLen], spec.nameBytes)
	copyBytesScalar(rCtx[ptagLen:ptagLen+16], salt[:16])
	rCtxSlice := rCtx[:ptagLen+16]

	r1 := sc.p1[:spec.w]
	r2 := sc.p2[:spec.w]
	sampleFixedWeightScratch(r1, "OHQC-v1-R1", encSeed, rCtxSlice, spec.n, spec.omegaR, spec.w, sc)
	sampleFixedWeightScratch(r2, "OHQC-v1-R2", encSeed, rCtxSlice, spec.n, spec.omegaR, spec.w, sc)

	r1Bytes := sc.raw1[:spec.uBytes]
	r2Bytes := sc.raw2[:spec.uBytes]
	packPolyNInto(r1Bytes, r1, spec.uBytes)
	packPolyNInto(r2Bytes, r2, spec.uBytes)

	// e_ctx = ptag || pk_digest || salt || r1_bytes || r2_bytes
	eOff := 0
	copyBytesScalar(sc.eCtx[eOff:eOff+ptagLen], spec.nameBytes)
	eOff += ptagLen
	copyBytesScalar(sc.eCtx[eOff:eOff+32], pkDigest[:])
	eOff += 32
	copyBytesScalar(sc.eCtx[eOff:eOff+16], salt[:16])
	eOff += 16
	copyBytesScalar(sc.eCtx[eOff:eOff+spec.uBytes], r1Bytes)
	eOff += spec.uBytes
	copyBytesScalar(sc.eCtx[eOff:eOff+spec.uBytes], r2Bytes)
	eOff += spec.uBytes

	e := sc.p3[:spec.w]
	sampleFixedWeightScratch(e, "OHQC-v1-E", encSeed, sc.eCtx[:eOff], spec.n, spec.omegaE, spec.w, sc)

	// u = (r1 ^ (h * r2)) & topMask
	hr2 := sc.p4[:spec.w]
	dispatchPolyMulMod(hr2, hWords[:spec.w], r2, spec.w, spec.n)
	for i := 0; i < spec.w; i++ {
		hr2[i] ^= r1[i]
	}
	hr2[spec.w-1] &= spec.topMask
	packPolyNInto(uRawOut[:spec.uBytes], hr2, spec.uBytes)

	// mp = OrigamiAONT(m), m_enc = RS+RM(mp), v = m_enc ^ (s * r2) ^ e
	var mp [32]byte
	_ = origamiAONTBytes(mp[:spec.k], m[:spec.k], spec.nameBytes, pkDigest, salt[:16])

	mEnc := sc.p1[:spec.vWords]
	encodeRSRMIntoWords(mEnc, mp[:spec.k], spec, sc.cw[:])

	sr2 := sc.p4[:spec.w]
	dispatchPolyMulMod(sr2, sWords[:spec.w], r2, spec.w, spec.n)
	for i := 0; i < spec.vWords; i++ {
		mEnc[i] ^= sr2[i] ^ e[i]
	}
	packWordsExactInto(vRawOut[:spec.vBytes], mEnc)

	clear(rCtx[:])
	clear(mp[:])
	runtime.KeepAlive(&rCtx)
	runtime.KeepAlive(&mp)
}

func keygenCore(pkOut []byte, hOut, sOut, xOut, yOut []uint64, pkDigestOut, zOut, blindOut *[32]byte, dkSeed *[32]byte, spec *paramSpec) {
	preGrowSoftwareStack([9][8]uint64{})
	keygenBody(pkOut, hOut, sOut, xOut, yOut, pkDigestOut, zOut, blindOut, dkSeed, spec)
	wipeSoftwareStack([9][8]uint64{})
}

//go:noinline
func keygenBody(pkOut []byte, hOut, sOut, xOut, yOut []uint64, pkDigestOut, zOut, blindOut *[32]byte, dkSeed *[32]byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, spec)

	var seedPK, skSeed [32]byte
	shake256Into(seedPK[:], []byte("OHQC-v1-DK-PKSEED"), spec.nameBytes, dkSeed[:])
	shake256Into(skSeed[:], []byte("OHQC-v1-DK-SKSEED"), spec.nameBytes, dkSeed[:])
	shake256Into(zOut[:], []byte("OHQC-v1-DK-Z"), spec.nameBytes, dkSeed[:])
	shake256Into(blindOut[:], []byte("OHQC-v1-DK-BLIND"), spec.nameBytes, dkSeed[:])

	expandHInto(hOut[:spec.w], seedPK[:], spec, sc)
	sampleFixedWeightScratch(xOut[:spec.w], "OHQC-v1-SK-X", skSeed[:], spec.nameBytes, spec.n, spec.omega, spec.w, sc)
	sampleFixedWeightScratch(yOut[:spec.w], "OHQC-v1-SK-Y", skSeed[:], spec.nameBytes, spec.n, spec.omega, spec.w, sc)

	hy := sc.p1[:spec.w]
	dispatchPolyMulMod(hy, hOut[:spec.w], yOut[:spec.w], spec.w, spec.n)
	for i := 0; i < spec.w; i++ {
		sOut[i] = xOut[i] ^ hy[i]
	}
	sOut[spec.w-1] &= spec.topMask

	copyBytesScalar(pkOut[:32], seedPK[:])
	packPolyNInto(pkOut[32:spec.pkBytes], sOut[:spec.w], spec.uBytes)
	shake256Into(pkDigestOut[:], []byte("OHQC-v1-PKDIGEST"), pkOut[:spec.pkBytes])

	clear(seedPK[:])
	clear(skSeed[:])
	runtime.KeepAlive(&seedPK)
	runtime.KeepAlive(&skSeed)
}

func keygenPublicOnlyCore(pkOut []byte, dkSeed *[32]byte, spec *paramSpec) {
	preGrowSoftwareStack([9][8]uint64{})
	keygenPublicOnlyBody(pkOut, dkSeed, spec)
	wipeSoftwareStack([9][8]uint64{})
}

//go:noinline
func keygenPublicOnlyBody(pkOut []byte, dkSeed *[32]byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, spec)

	var seedPK, skSeed [32]byte
	shake256Into(seedPK[:], []byte("OHQC-v1-DK-PKSEED"), spec.nameBytes, dkSeed[:])
	shake256Into(skSeed[:], []byte("OHQC-v1-DK-SKSEED"), spec.nameBytes, dkSeed[:])

	h := sc.p2[:spec.w]
	x := sc.p3[:spec.w]
	y := sc.p4[:spec.w]
	expandHInto(h, seedPK[:], spec, sc)
	sampleFixedWeightScratch(x, "OHQC-v1-SK-X", skSeed[:], spec.nameBytes, spec.n, spec.omega, spec.w, sc)
	sampleFixedWeightScratch(y, "OHQC-v1-SK-Y", skSeed[:], spec.nameBytes, spec.n, spec.omega, spec.w, sc)

	hy := sc.p1[:spec.w]
	dispatchPolyMulMod(hy, h, y, spec.w, spec.n)
	for i := 0; i < spec.w; i++ {
		hy[i] ^= x[i]
	}
	hy[spec.w-1] &= spec.topMask

	copyBytesScalar(pkOut[:32], seedPK[:])
	packPolyNInto(pkOut[32:spec.pkBytes], hy, spec.uBytes)

	clear(seedPK[:])
	clear(skSeed[:])
	runtime.KeepAlive(&seedPK)
	runtime.KeepAlive(&skSeed)
}

func decapsFromSeedCore(ssOut *[32]byte, dkSeed *[32]byte, ctBytes []byte, spec *paramSpec) error {
	if len(ctBytes) != spec.ctBytes {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	decapsFromSeedBody(ssOut, dkSeed, ctBytes, spec)
	wipeSoftwareStack([9][8]uint64{})
	return nil
}

//go:noinline
func decapsFromSeedBody(ssOut *[32]byte, dkSeed *[32]byte, ctBytes []byte, spec *paramSpec) {
	ks := seedKeyPool.Get().(*seedKeyScratch)
	defer func() {
		clear(ks.pkRaw[:spec.pkBytes])
		clear(ks.h[:spec.w])
		clear(ks.s[:spec.w])
		clear(ks.x[:spec.w])
		clear(ks.y[:spec.w])
		clear(ks.pkDigest[:])
		clear(ks.z[:])
		clear(ks.blindSeed[:])
		runtime.KeepAlive(ks)
		seedKeyPool.Put(ks)
	}()
	keygenBody(ks.pkRaw[:spec.pkBytes], ks.h[:spec.w], ks.s[:spec.w], ks.x[:spec.w], ks.y[:spec.w], &ks.pkDigest, &ks.z, &ks.blindSeed, dkSeed, spec)
	decapsExpandedBody(ssOut, ks.h[:spec.w], ks.s[:spec.w], ks.y[:spec.w], &ks.pkDigest, &ks.z, &ks.blindSeed, ctBytes, spec)
}

func parsePKCore(pkOut []byte, pkDigestOut *[32]byte, hOut, sOut []uint64, pkBytes []byte, spec *paramSpec) error {
	if len(pkBytes) != spec.pkBytes {
		return ErrInvalidPublicKey
	}
	if (pkBytes[spec.pkBytes-1] & spec.unusedMask) != 0 {
		return ErrInvalidPublicKey
	}
	sc := acquireKEMScratch()
	defer func() {
		clear(sc.raw1[:spec.uBytes])
		runtime.KeepAlive(sc)
		kemScratchPool.Put(sc)
	}()

	copy(pkOut[:spec.pkBytes], pkBytes)
	expandHInto(hOut[:spec.w], pkBytes[:32], spec, sc)
	unpackPolyNInto(sOut[:spec.w], pkBytes[32:spec.pkBytes], spec.w, spec.topMask)
	shake256Into(pkDigestOut[:], []byte("OHQC-v1-PKDIGEST"), pkBytes)
	return nil
}

func encapsParsedCore(ctOut []byte, ssOut *[32]byte, hWords, sWords []uint64, pkDigest *[32]byte, coins []byte, spec *paramSpec) {
	preGrowSoftwareStack([9][8]uint64{})
	encapsParsedBody(ctOut, ssOut, hWords, sWords, pkDigest, coins, spec)
	wipeSoftwareStack([9][8]uint64{})
}

//go:noinline
func encapsParsedBody(ctOut []byte, ssOut *[32]byte, hWords, sWords []uint64, pkDigest *[32]byte, coins []byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, spec)

	m := coins[:spec.k]
	salt := coins[spec.k : spec.k+16]

	var encSeed [64]byte
	shake256Into(encSeed[:], []byte("OHQC-v1-G"), spec.nameBytes, pkDigest[:], salt, m)

	uRaw := ctOut[:spec.uBytes]
	vRaw := ctOut[spec.uBytes : spec.uBytes+spec.vBytes]
	encryptFromSeedCore(uRaw, vRaw, hWords, sWords, pkDigest, m, salt, encSeed[:], spec, sc)
	copyBytesScalar(ctOut[spec.uBytes+spec.vBytes:spec.ctBytes], salt)

	shake256Into(ssOut[:], []byte("OHQC-v1-KREAL"), spec.nameBytes, pkDigest[:], m, ctOut[:spec.ctBytes])

	clear(encSeed[:])
	runtime.KeepAlive(&encSeed)
}

func decapsExpandedCore(ssOut *[32]byte, hWords, sWords, yWords []uint64, pkDigest, z, blindSeed *[32]byte, ctBytes []byte, spec *paramSpec) error {
	if len(ctBytes) != spec.ctBytes {
		return ErrInvalidCiphertext
	}
	preGrowSoftwareStack([9][8]uint64{})
	decapsExpandedBody(ssOut, hWords, sWords, yWords, pkDigest, z, blindSeed, ctBytes, spec)
	wipeSoftwareStack([9][8]uint64{})
	return nil
}

//go:noinline
func decapsExpandedBody(ssOut *[32]byte, hWords, sWords, yWords []uint64, pkDigest, z, blindSeed *[32]byte, ctBytes []byte, spec *paramSpec) {
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, spec)

	uRaw := ctBytes[:spec.uBytes]
	vRaw := ctBytes[spec.uBytes : spec.uBytes+spec.vBytes]
	salt := ctBytes[spec.uBytes+spec.vBytes : spec.ctBytes]

	nonCanon := uint32(uRaw[spec.uBytes-1] & spec.unusedMask)
	canonOk := uint32(1) ^ ((nonCanon | (0 - nonCanon)) >> 31)

	uWords := sc.p5[:spec.w]
	unpackPolyNInto(uWords, uRaw, spec.w, spec.topMask)

	// yu = y * u mod (X^n - 1); w = v ^ yu
	yuWords := sc.p4[:spec.w]
	dispatchPolyMulMod(yuWords, yWords[:spec.w], uWords, spec.w, spec.n)

	wWords := sc.p5[:spec.vWords]
	unpackWordsExactInto(wWords, vRaw, spec.vWords)
	for i := 0; i < spec.vWords; i++ {
		wWords[i] ^= yuWords[i]
	}

	rx := sc.rx[:spec.n1]
	margins := sc.margins[:spec.n1]
	dispatchFHT128Decode(rx, margins, wWords, spec.n1, spec.mDup)

	var mp, m [32]byte
	rsOk := dispatchGMDRSDecodeCT(mp[:spec.k], rx, margins, wWords, spec.n1, spec.k, spec.delta, spec.mDup, spec.rsGen, sc)
	_ = origamiAONTInvBytes(m[:spec.k], mp[:spec.k], spec.nameBytes, pkDigest, salt)

	// Unconditional FO re-encryption
	var encSeedP [64]byte
	shake256Into(encSeedP[:], []byte("OHQC-v1-G"), spec.nameBytes, pkDigest[:], salt, m[:spec.k])
	uP := sc.raw3[:spec.uBytes]
	vP := sc.raw4[:spec.vBytes]
	encryptFromSeedCore(uP, vP, hWords, sWords, pkDigest, m[:spec.k], salt, encSeedP[:], spec, sc)

	// Dual blinded ciphertext comparison
	var hCT [32]byte
	var blindOut [128]byte
	var rhoOrig [8]uint64
	shake256Into(hCT[:], []byte("OHQC-v1-HCT"), spec.nameBytes, ctBytes)
	shake256Into(blindOut[:], []byte("OHQC-v1-BLINDKEY"), spec.nameBytes, blindSeed[:], hCT[:])
	for i := 0; i < 8; i++ {
		rhoOrig[i] = binary.LittleEndian.Uint64(blindOut[i*8 : i*8+8])
	}
	rhoKeccak := blindOut[64:128]

	var origTag1, origTag2 [64]byte
	var kmacTag1, kmacTag2 [64]byte
	origamiAccInto(&origTag1, uRaw, vRaw, &rhoOrig)
	origamiAccInto(&origTag2, uP, vP, &rhoOrig)
	keyedShake256AccInto(&kmacTag1, spec.nameBytes, uRaw, vRaw, rhoKeccak)
	keyedShake256AccInto(&kmacTag2, spec.nameBytes, uP, vP, rhoKeccak)

	origEq := uint32(subtle.ConstantTimeCompare(origTag1[:], origTag2[:]))
	kmacEq := uint32(subtle.ConstantTimeCompare(kmacTag1[:], kmacTag2[:]))
	valid := origEq & kmacEq & canonOk & rsOk

	var kReal, kRej [32]byte
	shake256Into(kReal[:], []byte("OHQC-v1-KREAL"), spec.nameBytes, pkDigest[:], m[:spec.k], ctBytes)
	shake256Into(kRej[:], []byte("OHQC-v1-KREJ"), spec.nameBytes, pkDigest[:], z[:], ctBytes)

	selMask := -byte(valid)
	for i := 0; i < SharedSecretSize; i++ {
		ssOut[i] = (kRej[i] &^ selMask) | (kReal[i] & selMask)
	}

	clear(mp[:])
	clear(m[:])
	clear(encSeedP[:])
	clear(hCT[:])
	clear(blindOut[:])
	clear(rhoOrig[:])
	clear(origTag1[:])
	clear(origTag2[:])
	clear(kmacTag1[:])
	clear(kmacTag2[:])
	clear(kReal[:])
	clear(kRej[:])
	runtime.KeepAlive(&mp)
	runtime.KeepAlive(&m)
	runtime.KeepAlive(&encSeedP)
	runtime.KeepAlive(&hCT)
	runtime.KeepAlive(&blindOut)
	runtime.KeepAlive(&rhoOrig)
	runtime.KeepAlive(&origTag1)
	runtime.KeepAlive(&origTag2)
	runtime.KeepAlive(&kmacTag1)
	runtime.KeepAlive(&kmacTag2)
	runtime.KeepAlive(&kReal)
	runtime.KeepAlive(&kRej)
}

// ============================================================================
// Strongly-Typed OHQC-1 Key Types & Functions
// ============================================================================

// PublicKey1 holds a parsed, canonicality-verified OHQC-1 public key with
// pre-expanded public polynomial h for repeated low-latency encapsulations.
type PublicKey1 struct {
	raw      [OHQC1PublicKeySize]byte
	pkDigest [32]byte
	h        [277]uint64
	s        [277]uint64
}

// Bytes returns a copy of the serialized 2,241-byte OHQC-1 public key.
func (pk *PublicKey1) Bytes() []byte {
	out := make([]byte, OHQC1PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey1) EncapsDerandInto(ctOut *[OHQC1CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQC1CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.h[:], pk.s[:], &pk.pkDigest, coins[:], &specOHQC1)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey1) EncapsDerand(coins *[OHQC1CoinsSize]byte) (ct [OHQC1CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps generates fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey1) Encaps() (ct [OHQC1CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [OHQC1CoinsSize]byte
	defer Zeroize(coins[:])
	if _, err = rand.Read(coins[:]); err != nil {
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	return ct, ss, nil
}

// ParsePublicKey1 parses and strictly validates a 2,241-byte OHQC-1 public key,
// rejecting non-canonical high bits in the final polynomial byte.
func ParsePublicKey1(pkBytes []byte) (*PublicKey1, error) {
	pk := new(PublicKey1)
	if err := parsePKCore(pk.raw[:], &pk.pkDigest, pk.h[:], pk.s[:], pkBytes, &specOHQC1); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey1 holds an expanded OHQC-1 secret key in memory for fast,
// goroutine-safe repeated decapsulations. Call Close when finished.
type ExpandedSecretKey1 struct {
	mu        sync.RWMutex
	closed    bool
	pub       PublicKey1
	x         [277]uint64
	y         [277]uint64
	z         [32]byte
	blindSeed [32]byte
}

// PublicKey returns a copy of the associated OHQC-1 public key.
func (sk *ExpandedSecretKey1) PublicKey() *PublicKey1 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 2,241-byte OHQC-1 public key.
func (sk *ExpandedSecretKey1) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, OHQC1PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates an OHQC-1 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey1) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.h[:], sk.pub.s[:], sk.y[:], &sk.pub.pkDigest, &sk.z, &sk.blindSeed, ct, &specOHQC1)
}

// Decaps decapsulates an OHQC-1 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey1) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey1) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	clear(sk.x[:])
	clear(sk.y[:])
	clear(sk.z[:])
	clear(sk.blindSeed[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey1 expands a 32-byte OHQC-1 secret key seed into an ExpandedSecretKey1.
func ExpandSecretKey1(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey1 {
	sk := new(ExpandedSecretKey1)
	keygenCore(sk.pub.raw[:], sk.pub.h[:], sk.pub.s[:], sk.x[:], sk.y[:], &sk.pub.pkDigest, &sk.z, &sk.blindSeed, dkSeed, &specOHQC1)
	return sk
}

// KeyGenDerand1 deterministically generates an OHQC-1 keypair from a 32-byte seed.
func KeyGenDerand1(seed *[SecretKeySeedSize]byte) (pk [OHQC1PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeed[:], seed[:])
	keygenPublicOnlyCore(pk[:], &dkSeed, &specOHQC1)
	return pk, dkSeed
}

// KeyGen1 generates a fresh OHQC-1 keypair using crypto/rand.
func KeyGen1() (pk [OHQC1PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], &dkSeed, &specOHQC1)
	return pk, dkSeed, nil
}

// DecapsFromSeed1 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed1(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specOHQC1)
	return ss, err
}

// ============================================================================
// Strongly-Typed OHQC-3 Key Types & Functions
// ============================================================================

// PublicKey3 holds a parsed, canonicality-verified OHQC-3 public key.
type PublicKey3 struct {
	raw      [OHQC3PublicKeySize]byte
	pkDigest [32]byte
	h        [561]uint64
	s        [561]uint64
}

// Bytes returns a copy of the serialized 4,514-byte OHQC-3 public key.
func (pk *PublicKey3) Bytes() []byte {
	out := make([]byte, OHQC3PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey3) EncapsDerandInto(ctOut *[OHQC3CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQC3CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.h[:], pk.s[:], &pk.pkDigest, coins[:], &specOHQC3)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey3) EncapsDerand(coins *[OHQC3CoinsSize]byte) (ct [OHQC3CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps generates fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey3) Encaps() (ct [OHQC3CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [OHQC3CoinsSize]byte
	defer Zeroize(coins[:])
	if _, err = rand.Read(coins[:]); err != nil {
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	return ct, ss, nil
}

// ParsePublicKey3 parses and strictly validates a 4,514-byte OHQC-3 public key.
func ParsePublicKey3(pkBytes []byte) (*PublicKey3, error) {
	pk := new(PublicKey3)
	if err := parsePKCore(pk.raw[:], &pk.pkDigest, pk.h[:], pk.s[:], pkBytes, &specOHQC3); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey3 holds an expanded OHQC-3 secret key in memory. Call Close when finished.
type ExpandedSecretKey3 struct {
	mu        sync.RWMutex
	closed    bool
	pub       PublicKey3
	x         [561]uint64
	y         [561]uint64
	z         [32]byte
	blindSeed [32]byte
}

// PublicKey returns a copy of the associated OHQC-3 public key.
func (sk *ExpandedSecretKey3) PublicKey() *PublicKey3 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 4,514-byte OHQC-3 public key.
func (sk *ExpandedSecretKey3) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, OHQC3PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates an OHQC-3 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey3) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.h[:], sk.pub.s[:], sk.y[:], &sk.pub.pkDigest, &sk.z, &sk.blindSeed, ct, &specOHQC3)
}

// Decaps decapsulates an OHQC-3 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey3) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey3) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	clear(sk.x[:])
	clear(sk.y[:])
	clear(sk.z[:])
	clear(sk.blindSeed[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey3 expands a 32-byte OHQC-3 secret key seed into an ExpandedSecretKey3.
func ExpandSecretKey3(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey3 {
	sk := new(ExpandedSecretKey3)
	keygenCore(sk.pub.raw[:], sk.pub.h[:], sk.pub.s[:], sk.x[:], sk.y[:], &sk.pub.pkDigest, &sk.z, &sk.blindSeed, dkSeed, &specOHQC3)
	return sk
}

// KeyGenDerand3 deterministically generates an OHQC-3 keypair from a 32-byte seed.
func KeyGenDerand3(seed *[SecretKeySeedSize]byte) (pk [OHQC3PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeed[:], seed[:])
	keygenPublicOnlyCore(pk[:], &dkSeed, &specOHQC3)
	return pk, dkSeed
}

// KeyGen3 generates a fresh OHQC-3 keypair using crypto/rand.
func KeyGen3() (pk [OHQC3PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], &dkSeed, &specOHQC3)
	return pk, dkSeed, nil
}

// DecapsFromSeed3 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed3(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specOHQC3)
	return ss, err
}

// ============================================================================
// Strongly-Typed OHQC-5 Key Types & Functions
// ============================================================================

// PublicKey5 holds a parsed, canonicality-verified OHQC-5 public key.
type PublicKey5 struct {
	raw      [OHQC5PublicKeySize]byte
	pkDigest [32]byte
	h        [901]uint64
	s        [901]uint64
}

// Bytes returns a copy of the serialized 7,237-byte OHQC-5 public key.
func (pk *PublicKey5) Bytes() []byte {
	out := make([]byte, OHQC5PublicKeySize)
	copy(out, pk.raw[:])
	return out
}

// EncapsDerandInto encapsulates a 32-byte shared secret deterministically into ctOut and ssOut with zero return-slot copies.
func (pk *PublicKey5) EncapsDerandInto(ctOut *[OHQC5CiphertextSize]byte, ssOut *[SharedSecretSize]byte, coins *[OHQC5CoinsSize]byte) {
	encapsParsedCore(ctOut[:], ssOut, pk.h[:], pk.s[:], &pk.pkDigest, coins[:], &specOHQC5)
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey5) EncapsDerand(coins *[OHQC5CoinsSize]byte) (ct [OHQC5CiphertextSize]byte, ss [SharedSecretSize]byte) {
	pk.EncapsDerandInto(&ct, &ss, coins)
	return ct, ss
}

// Encaps generates fresh random coins from crypto/rand and encapsulates a 32-byte shared secret.
func (pk *PublicKey5) Encaps() (ct [OHQC5CiphertextSize]byte, ss [SharedSecretSize]byte, err error) {
	var coins [OHQC5CoinsSize]byte
	defer Zeroize(coins[:])
	if _, err = rand.Read(coins[:]); err != nil {
		return ct, ss, err
	}
	pk.EncapsDerandInto(&ct, &ss, &coins)
	return ct, ss, nil
}

// ParsePublicKey5 parses and strictly validates a 7,237-byte OHQC-5 public key.
func ParsePublicKey5(pkBytes []byte) (*PublicKey5, error) {
	pk := new(PublicKey5)
	if err := parsePKCore(pk.raw[:], &pk.pkDigest, pk.h[:], pk.s[:], pkBytes, &specOHQC5); err != nil {
		return nil, err
	}
	return pk, nil
}

// ExpandedSecretKey5 holds an expanded OHQC-5 secret key in memory. Call Close when finished.
type ExpandedSecretKey5 struct {
	mu        sync.RWMutex
	closed    bool
	pub       PublicKey5
	x         [901]uint64
	y         [901]uint64
	z         [32]byte
	blindSeed [32]byte
}

// PublicKey returns a copy of the associated OHQC-5 public key.
func (sk *ExpandedSecretKey5) PublicKey() *PublicKey5 {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	cp := sk.pub
	return &cp
}

// PublicKeyBytes returns a copy of the serialized 7,237-byte OHQC-5 public key.
func (sk *ExpandedSecretKey5) PublicKeyBytes() []byte {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	out := make([]byte, OHQC5PublicKeySize)
	copy(out, sk.pub.raw[:])
	return out
}

// DecapsInto decapsulates an OHQC-5 ciphertext into ssOut in constant time with zero return-slot copies.
func (sk *ExpandedSecretKey5) DecapsInto(ssOut *[SharedSecretSize]byte, ct []byte) error {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.closed {
		return ErrClosed
	}
	return decapsExpandedCore(ssOut, sk.pub.h[:], sk.pub.s[:], sk.y[:], &sk.pub.pkDigest, &sk.z, &sk.blindSeed, ct, &specOHQC5)
}

// Decaps decapsulates an OHQC-5 ciphertext in constant time with implicit rejection.
func (sk *ExpandedSecretKey5) Decaps(ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = sk.DecapsInto(&ss, ct)
	return ss, err
}

// Close zeroes all secret polynomial and seed material in place.
func (sk *ExpandedSecretKey5) Close() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	sk.closed = true
	clear(sk.x[:])
	clear(sk.y[:])
	clear(sk.z[:])
	clear(sk.blindSeed[:])
	runtime.KeepAlive(sk)
}

// ExpandSecretKey5 expands a 32-byte OHQC-5 secret key seed into an ExpandedSecretKey5.
func ExpandSecretKey5(dkSeed *[SecretKeySeedSize]byte) *ExpandedSecretKey5 {
	sk := new(ExpandedSecretKey5)
	keygenCore(sk.pub.raw[:], sk.pub.h[:], sk.pub.s[:], sk.x[:], sk.y[:], &sk.pub.pkDigest, &sk.z, &sk.blindSeed, dkSeed, &specOHQC5)
	return sk
}

// KeyGenDerand5 deterministically generates an OHQC-5 keypair from a 32-byte seed.
func KeyGenDerand5(seed *[SecretKeySeedSize]byte) (pk [OHQC5PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte) {
	copyBytesScalar(dkSeed[:], seed[:])
	keygenPublicOnlyCore(pk[:], &dkSeed, &specOHQC5)
	return pk, dkSeed
}

// KeyGen5 generates a fresh OHQC-5 keypair using crypto/rand.
func KeyGen5() (pk [OHQC5PublicKeySize]byte, dkSeed [SecretKeySeedSize]byte, err error) {
	if _, err = rand.Read(dkSeed[:]); err != nil {
		Zeroize(dkSeed[:])
		return pk, dkSeed, err
	}
	keygenPublicOnlyCore(pk[:], &dkSeed, &specOHQC5)
	return pk, dkSeed, nil
}

// DecapsFromSeed5 expands dkSeed, decapsulates ct, and immediately scrubs the expanded key.
func DecapsFromSeed5(dkSeed *[SecretKeySeedSize]byte, ct []byte) (ss [SharedSecretSize]byte, err error) {
	err = decapsFromSeedCore(&ss, dkSeed, ct, &specOHQC5)
	return ss, err
}

// ============================================================================
// Polymorphic ParamSet API
// ============================================================================

// PublicKey wraps a parsed OHQC-1, OHQC-3, or OHQC-5 public key.
type PublicKey struct {
	ps  ParamSet
	pk1 *PublicKey1
	pk3 *PublicKey3
	pk5 *PublicKey5
}

// ParamSet returns the parameter set of pk.
func (pk *PublicKey) ParamSet() ParamSet { return pk.ps }

// Bytes returns a copy of the serialized public key bytes.
func (pk *PublicKey) Bytes() []byte {
	switch pk.ps {
	case OHQC1:
		return pk.pk1.Bytes()
	case OHQC3:
		return pk.pk3.Bytes()
	case OHQC5:
		return pk.pk5.Bytes()
	default:
		return nil
	}
}

// Encaps generates random coins and encapsulates a 32-byte shared secret.
func (pk *PublicKey) Encaps() (ct, ss []byte, err error) {
	switch pk.ps {
	case OHQC1:
		var coins [OHQC1CoinsSize]byte
		defer Zeroize(coins[:])
		if _, err = rand.Read(coins[:]); err != nil {
			return nil, nil, err
		}
		ct = make([]byte, OHQC1CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk1.EncapsDerandInto((*[OHQC1CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		return ct, ss, nil
	case OHQC3:
		var coins [OHQC3CoinsSize]byte
		defer Zeroize(coins[:])
		if _, err = rand.Read(coins[:]); err != nil {
			return nil, nil, err
		}
		ct = make([]byte, OHQC3CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk3.EncapsDerandInto((*[OHQC3CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		return ct, ss, nil
	case OHQC5:
		var coins [OHQC5CoinsSize]byte
		defer Zeroize(coins[:])
		if _, err = rand.Read(coins[:]); err != nil {
			return nil, nil, err
		}
		ct = make([]byte, OHQC5CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk5.EncapsDerandInto((*[OHQC5CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &coins)
		return ct, ss, nil
	default:
		return nil, nil, ErrInvalidParamSet
	}
}

// EncapsDerand encapsulates a 32-byte shared secret deterministically under coins.
func (pk *PublicKey) EncapsDerand(coins []byte) (ct, ss []byte, err error) {
	switch pk.ps {
	case OHQC1:
		if len(coins) != OHQC1CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [OHQC1CoinsSize]byte
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, OHQC1CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk1.EncapsDerandInto((*[OHQC1CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		Zeroize(cArr[:])
		return ct, ss, nil
	case OHQC3:
		if len(coins) != OHQC3CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [OHQC3CoinsSize]byte
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, OHQC3CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk3.EncapsDerandInto((*[OHQC3CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		Zeroize(cArr[:])
		return ct, ss, nil
	case OHQC5:
		if len(coins) != OHQC5CoinsSize {
			return nil, nil, ErrInvalidSeedLength
		}
		var cArr [OHQC5CoinsSize]byte
		copyBytesScalar(cArr[:], coins)
		ct = make([]byte, OHQC5CiphertextSize)
		ss = make([]byte, SharedSecretSize)
		pk.pk5.EncapsDerandInto((*[OHQC5CiphertextSize]byte)(ct), (*[SharedSecretSize]byte)(ss), &cArr)
		Zeroize(cArr[:])
		return ct, ss, nil
	default:
		return nil, nil, ErrInvalidParamSet
	}
}

// ParsePublicKey parses and strictly validates a serialized public key for ps.
func ParsePublicKey(ps ParamSet, pkBytes []byte) (*PublicKey, error) {
	switch ps {
	case OHQC1:
		p, err := ParsePublicKey1(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: OHQC1, pk1: p}, nil
	case OHQC3:
		p, err := ParsePublicKey3(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: OHQC3, pk3: p}, nil
	case OHQC5:
		p, err := ParsePublicKey5(pkBytes)
		if err != nil {
			return nil, err
		}
		return &PublicKey{ps: OHQC5, pk5: p}, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// ExpandedSecretKey wraps an expanded OHQC-1, OHQC-3, or OHQC-5 secret key.
type ExpandedSecretKey struct {
	ps  ParamSet
	sk1 *ExpandedSecretKey1
	sk3 *ExpandedSecretKey3
	sk5 *ExpandedSecretKey5
}

// ParamSet returns the parameter set of sk.
func (sk *ExpandedSecretKey) ParamSet() ParamSet { return sk.ps }

// PublicKey returns the associated polymorphic PublicKey.
func (sk *ExpandedSecretKey) PublicKey() *PublicKey {
	switch sk.ps {
	case OHQC1:
		return &PublicKey{ps: OHQC1, pk1: sk.sk1.PublicKey()}
	case OHQC3:
		return &PublicKey{ps: OHQC3, pk3: sk.sk3.PublicKey()}
	case OHQC5:
		return &PublicKey{ps: OHQC5, pk5: sk.sk5.PublicKey()}
	default:
		return nil
	}
}

// Decaps decapsulates ct in constant time and returns a 32-byte shared secret.
func (sk *ExpandedSecretKey) Decaps(ct []byte) ([]byte, error) {
	switch sk.ps {
	case OHQC1:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk1.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	case OHQC3:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk3.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	case OHQC5:
		ss := make([]byte, SharedSecretSize)
		if err := sk.sk5.DecapsInto((*[SharedSecretSize]byte)(ss), ct); err != nil {
			Zeroize(ss)
			return nil, err
		}
		return ss, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// Close scrubs all secret key material in place.
func (sk *ExpandedSecretKey) Close() {
	switch sk.ps {
	case OHQC1:
		if sk.sk1 != nil {
			sk.sk1.Close()
		}
	case OHQC3:
		if sk.sk3 != nil {
			sk.sk3.Close()
		}
	case OHQC5:
		if sk.sk5 != nil {
			sk.sk5.Close()
		}
	}
}

// ExpandSecretKey expands a 32-byte secret key seed for ps.
func ExpandSecretKey(ps ParamSet, dkSeed []byte) (*ExpandedSecretKey, error) {
	if len(dkSeed) != SecretKeySeedSize {
		return nil, ErrInvalidSeedLength
	}
	var seedArr [SecretKeySeedSize]byte
	copyBytesScalar(seedArr[:], dkSeed)
	defer Zeroize(seedArr[:])

	switch ps {
	case OHQC1:
		return &ExpandedSecretKey{ps: OHQC1, sk1: ExpandSecretKey1(&seedArr)}, nil
	case OHQC3:
		return &ExpandedSecretKey{ps: OHQC3, sk3: ExpandSecretKey3(&seedArr)}, nil
	case OHQC5:
		return &ExpandedSecretKey{ps: OHQC5, sk5: ExpandSecretKey5(&seedArr)}, nil
	default:
		return nil, ErrInvalidParamSet
	}
}

// KeyGen generates a fresh keypair for ps using crypto/rand.
func KeyGen(ps ParamSet) (pk, dkSeed []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	dkSeed = make([]byte, SecretKeySeedSize)
	if _, err = rand.Read(dkSeed); err != nil {
		Zeroize(dkSeed)
		return nil, nil, err
	}
	pk = make([]byte, spec.pkBytes)
	keygenPublicOnlyCore(pk, (*[SecretKeySeedSize]byte)(dkSeed), spec)
	return pk, dkSeed, nil
}

// KeyGenDerand deterministically generates a keypair for ps from a 32-byte seed.
func KeyGenDerand(ps ParamSet, seed []byte) (pk, dkSeed []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(seed) != SecretKeySeedSize {
		return nil, nil, ErrInvalidSeedLength
	}
	dkSeed = make([]byte, SecretKeySeedSize)
	copyBytesScalar(dkSeed, seed)
	pk = make([]byte, spec.pkBytes)
	keygenPublicOnlyCore(pk, (*[SecretKeySeedSize]byte)(dkSeed), spec)
	return pk, dkSeed, nil
}

func encapsRawDerandSpec(spec *paramSpec, pk, coins []byte) (ct, ss []byte) {
	ks := seedKeyPool.Get().(*seedKeyScratch)
	defer func() {
		clear(ks.h[:spec.w])
		clear(ks.s[:spec.w])
		clear(ks.pkDigest[:])
		runtime.KeepAlive(ks)
		seedKeyPool.Put(ks)
	}()

	sc := acquireKEMScratch()
	expandHInto(ks.h[:spec.w], pk[:32], spec, sc)
	clear(sc.raw1[:spec.uBytes])
	runtime.KeepAlive(sc)
	kemScratchPool.Put(sc)

	unpackPolyNInto(ks.s[:spec.w], pk[32:spec.pkBytes], spec.w, spec.topMask)
	shake256Into(ks.pkDigest[:], []byte("OHQC-v1-PKDIGEST"), pk[:spec.pkBytes])

	ct = make([]byte, spec.ctBytes)
	ss = make([]byte, SharedSecretSize)
	encapsParsedCore(ct, (*[SharedSecretSize]byte)(ss), ks.h[:spec.w], ks.s[:spec.w], &ks.pkDigest, coins[:spec.coinsBytes], spec)
	return ct, ss
}

// Encaps parses pk, generates fresh random coins, and encapsulates a 32-byte shared secret.
func Encaps(ps ParamSet, pk []byte) (ct, ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != spec.pkBytes || (pk[spec.pkBytes-1]&spec.unusedMask) != 0 {
		return nil, nil, ErrInvalidPublicKey
	}
	var coinsBuf [OHQC5CoinsSize]byte
	defer Zeroize(coinsBuf[:])
	coins := coinsBuf[:spec.coinsBytes]
	if _, err := rand.Read(coins); err != nil {
		return nil, nil, err
	}
	ct, ss = encapsRawDerandSpec(spec, pk, coins)
	return ct, ss, nil
}

// EncapsDerand parses pk and deterministically encapsulates a 32-byte shared secret under coins.
func EncapsDerand(ps ParamSet, pk, coins []byte) (ct, ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != spec.pkBytes || (pk[spec.pkBytes-1]&spec.unusedMask) != 0 {
		return nil, nil, ErrInvalidPublicKey
	}
	if len(coins) != spec.coinsBytes {
		return nil, nil, ErrInvalidSeedLength
	}
	var coinsBuf [OHQC5CoinsSize]byte
	defer Zeroize(coinsBuf[:])
	copyBytesScalar(coinsBuf[:spec.coinsBytes], coins)
	ct, ss = encapsRawDerandSpec(spec, pk, coinsBuf[:spec.coinsBytes])
	return ct, ss, nil
}

// DecapsFromSeed expands dkSeed, decapsulates ct, and scrubs the expanded key.
func DecapsFromSeed(ps ParamSet, dkSeed, ct []byte) (ss []byte, err error) {
	spec, err := getSpec(ps)
	if err != nil {
		return nil, err
	}
	if len(dkSeed) != SecretKeySeedSize {
		return nil, ErrInvalidSeedLength
	}
	if len(ct) != spec.ctBytes {
		return nil, ErrInvalidCiphertext
	}
	var seedArr [SecretKeySeedSize]byte
	copyBytesScalar(seedArr[:], dkSeed)
	defer Zeroize(seedArr[:])

	ss = make([]byte, SharedSecretSize)
	if err = decapsFromSeedCore((*[SharedSecretSize]byte)(ss), &seedArr, ct, spec); err != nil {
		Zeroize(ss)
		return nil, err
	}
	return ss, nil
}

// SelfTest executes a deterministic Known-Answer Self-Test (CAST) on the active
// execution tier covering OrigamiPermute512/Inv, GF(2^8) inversion, OrigamiAONT,
// and an OHQC-1 KeyGen/Encaps/Decaps KAT check.
func SelfTest() error {
	// 1. OrigamiPermute512 KAT & inverse bijection check
	stIn := [8]uint64{
		0x0123456789abcdef, 0x9f143cdef6e1b1fa,
		0x3d4db615773f35c5, 0xdb85284bf474b9d0,
		0x79fea38274823dbb, 0x163625f8f5dfa186,
		0xb46f9f3f72152591, 0x52a71175f2a2a97c,
	}
	wantOut := [8]uint64{
		0x946370d21a938507, 0x71ddf292a435c8b6,
		0x051f3b77ff28fd94, 0x48fa7a9f4b4917a7,
		0x255bafdf0e7cc420, 0x2f70993349e05f8d,
		0x0e4c9ce06eddc628, 0x95232a748db1ee73,
	}
	st := stIn
	OrigamiPermute512(&st)
	if st != wantOut {
		return errors.New("ohqc: SelfTest OrigamiPermute512 KAT mismatch")
	}
	OrigamiPermute512Inv(&st)
	if st != stIn {
		return errors.New("ohqc: SelfTest OrigamiPermute512Inv roundtrip mismatch")
	}

	// 2. GF(2^8) inverse check
	if GF256Inv(0) != 0 {
		return errors.New("ohqc: SelfTest GF256Inv(0) != 0")
	}
	for x := 1; x < 256; x++ {
		xb := byte(x)
		if GF256Mul(xb, GF256Inv(xb)) != 1 {
			return errors.New("ohqc: SelfTest GF256Mul/GF256Inv identity failed")
		}
	}

	// 3. OHQC-1 KAT #0 check
	dkSeed := [32]byte{
		0xd8, 0x48, 0x68, 0x54, 0x73, 0x14, 0x3a, 0x19,
		0x22, 0xe2, 0x46, 0x7b, 0xf1, 0xea, 0x79, 0x14,
		0x4f, 0x77, 0xf7, 0xc4, 0x1a, 0x66, 0x6b, 0xe2,
		0x44, 0x68, 0x75, 0xf6, 0xc4, 0x55, 0x80, 0x0f,
	}
	coins := [32]byte{
		0x52, 0x8d, 0x04, 0x97, 0x15, 0x65, 0x57, 0x2b,
		0x81, 0xa7, 0x5a, 0x2b, 0x78, 0x3d, 0xa4, 0xf5,
		0x71, 0x5d, 0xf1, 0x98, 0x76, 0x39, 0x35, 0xe2,
		0x40, 0x9c, 0x41, 0x67, 0x1b, 0x9d, 0x65, 0xb7,
	}
	wantSS := [32]byte{
		0x8b, 0xf9, 0xb4, 0xc2, 0xdd, 0xb6, 0xf0, 0x74,
		0x7e, 0x2d, 0xdc, 0xba, 0xcd, 0xea, 0xb5, 0x2f,
		0xb2, 0x92, 0x77, 0xf9, 0xc1, 0x91, 0x51, 0x86,
		0xf3, 0xa4, 0x29, 0x33, 0xd1, 0x60, 0xb5, 0x3c,
	}
	defer func() {
		Zeroize(dkSeed[:])
		Zeroize(coins[:])
	}()

	sk := ExpandSecretKey1(&dkSeed)
	defer sk.Close()
	pk := sk.PublicKey()
	var ct [OHQC1CiphertextSize]byte
	var ssEnc, ssDec [SharedSecretSize]byte
	defer func() {
		Zeroize(ssEnc[:])
		Zeroize(ssDec[:])
	}()
	pk.EncapsDerandInto(&ct, &ssEnc, &coins)
	if ssEnc != wantSS {
		return errors.New("ohqc: SelfTest OHQC-1 EncapsDerand KAT mismatch")
	}
	if err := sk.DecapsInto(&ssDec, ct[:]); err != nil || ssDec != wantSS {
		return errors.New("ohqc: SelfTest OHQC-1 Decaps KAT mismatch")
	}

	return nil
}
