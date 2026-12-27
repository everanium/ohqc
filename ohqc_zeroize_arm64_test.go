//go:build arm64 && !purego

package ohqc

import (
	"bytes"
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

//go:noescape
func dumpSIMDRegs(dst *[96]uint64, hasAVX512 bool)

//go:noescape
func dirtySIMDRegForTest(masked uint64)

const (
	hasSIMDRegProbe     = true
	ohqcResidueGap      = 1 << 10
	ohqcResiduePad      = 2 << 10
	ohqcResidueWindow   = 32 << 10
	ohqcResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	ohqcSIMDWords       = 96
	ohqcStackWords      = ohqcResidueWindow / 8
	ohqcTotalWords      = ohqcStackWords + ohqcSIMDWords
)

//go:noinline
func ohqcResidueGrow(i int) byte {
	var pad [4 * ohqcResidueWindow]byte
	pad[i] = 1
	return pad[(i+1)%len(pad)]
}

//go:noinline
//go:nocheckptr
func ohqcResidueProbe(fn func(), res []uint64, regs *[ohqcSIMDWords]uint64) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -ohqcResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = ohqcResidueSentinel
	}
	ohqcResidueDeep(fn, 0, regs)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func ohqcResidueDeep(fn func(), i int, regs *[ohqcSIMDWords]uint64) byte {
	var pad [ohqcResiduePad]byte
	pad[i] = 1
	dumpSIMDRegs(regs, false)
	fn()
	dumpSIMDRegs(regs, false)
	return pad[(i+7)%len(pad)]
}

//go:noinline
func captureOHQCFrameAndRegResidue(call func(), dst *[ohqcTotalWords]uint64) int {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ohqcResidueGrow(0)
		var simd [ohqcSIMDWords]uint64
		ohqcResidueProbe(call, dst[:ohqcStackWords], &simd)
		copy(dst[ohqcStackWords:], simd[:])
	}()
	<-done
	written := 0
	for i := 0; i < ohqcStackWords; i++ {
		if dst[i] != ohqcResidueSentinel {
			written++
		}
	}
	return written
}

func testOHQCArchAsmNegativeControls(t *testing.T, res *[ohqcTotalWords]uint64) {
	_ = t
	_ = res
}

func testOHQCArchAsmKernels(t *testing.T, tier string, res *[ohqcTotalWords]uint64) {
	if !hasARM64 {
		return
	}

	inOrig := new([8]uint64)
	stOrig := new([8]uint64)
	for i := 0; i < 8; i++ {
		inOrig[i] = uint64(0x1928374655647382) ^ (uint64(i+1) * 0x9E3779B97F4A7C15)
	}
	*stOrig = *inOrig
	if written := captureOHQCFrameAndRegResidue(func() {
		origamiPermute512ARM64(stOrig, &roundConst, &tstepConst, &tau1D, &tauPair)
	}, res); written == 0 {
		t.Fatalf("[%s] origamiPermute512ARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(inOrig[:], stOrig[:])); found {
		t.Fatalf("[%s] origamiPermute512ARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	absData := new([64]byte)
	for i := range absData {
		absData[i] = byte(0x31 + i*7)
	}
	*stOrig = *inOrig
	if written := captureOHQCFrameAndRegResidue(func() {
		origamiAbsorbBlocks256ARM64(stOrig, &absData[0], 2, &roundConst, &tstepConst, &tau1D, &tauPair)
	}, res); written == 0 {
		t.Fatalf("[%s] origamiAbsorbBlocks256ARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, append(u64SliceToNonZeroWords(inOrig[:], stOrig[:]), bytesToNonZeroWords(absData[:])...)); found {
		t.Fatalf("[%s] origamiAbsorbBlocks256ARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	ctrDst := new([64]byte)
	ctrOrig := new([64]byte)
	for i := range ctrOrig {
		ctrOrig[i] = byte(0x47 + i*11)
	}
	*ctrDst = *ctrOrig
	if written := captureOHQCFrameAndRegResidue(func() {
		origamiCounterXORBlocksARM64(stOrig, &ctrDst[0], 3, 2, &roundConst, &tstepConst, &tau1D, &tauPair)
	}, res); written == 0 {
		t.Fatalf("[%s] origamiCounterXORBlocksARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, append(u64SliceToNonZeroWords(stOrig[:]), bytesToNonZeroWords(ctrOrig[:], ctrDst[:])...)); found {
		t.Fatalf("[%s] origamiCounterXORBlocksARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	for _, nWords := range []int{19, 27} {
		wIdx := new([8]uint32)
		bm := new([8]uint64)
		scWords := make([]uint64, nWords)
		for i := 0; i < 8; i++ {
			wIdx[i] = uint32(i * 3)
			bm[i] = uint64(0x1122334455667788) ^ (uint64(i+1) * 0x94D049BB133111EB)
		}
		if written := captureOHQCFrameAndRegResidue(func() {
			scatterSupportCTARM64(&scWords[0], len(scWords), &wIdx[0], &bm[0], len(wIdx))
		}, res); written == 0 {
			t.Fatalf("[%s] scatterSupportCTARM64(%d): probe missed stack window", tier, nWords)
		}
		if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(bm[:], scWords)); found {
			t.Fatalf("[%s] scatterSupportCTARM64(%d) leaked word %#016x at offset %d", tier, nWords, word, off)
		}
	}

	for _, tc := range []struct {
		wCount int
		logN   int
		omega  int
	}{
		{277, 9, 76},
		{901, 10, 150},
	} {
		netN := 1 << uint(tc.logN)
		wIdx := make([]uint32, tc.omega)
		bm := make([]uint64, tc.omega)
		bfMask := new([1024]uint64)
		bfTag := new([1024]uint32)
		bfDist := new([256]uint32)
		scWords := make([]uint64, tc.wCount)
		for i := 0; i < tc.omega; i++ {
			wIdx[i] = uint32((i * (tc.wCount - 1)) / tc.omega)
			bm[i] = uint64(0x13579BDF2468ACE1) ^ (uint64(i+1) * 0x94D049BB133111EB)
		}
		scatterCoalesceAndCompactCT(bfMask, bfTag, bfDist, wIdx, bm, netN)
		if written := captureOHQCFrameAndRegResidue(func() {
			scatterButterflyARM64(&scWords[0], tc.wCount, &bfMask[0], &bfTag[0], tc.logN, tc.omega)
		}, res); written == 0 {
			t.Fatalf("[%s] scatterButterflyARM64(%d): probe missed stack window", tier, tc.wCount)
		}
		for i := 0; i < netN; i++ {
			if bfMask[i] != 0 || bfTag[i] != 0 {
				t.Fatalf("[%s] scatterButterflyARM64(%d) left non-zero buffer at %d: mask=%#x tag=%#x", tier, tc.wCount, i, bfMask[i], bfTag[i])
			}
		}
		if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(bm, scWords)); found {
			t.Fatalf("[%s] scatterButterflyARM64(%d) leaked word %#016x at offset %d", tier, tc.wCount, word, off)
		}
	}

	inKec := new([25]uint64)
	stKec := new([25]uint64)
	for i := 0; i < 25; i++ {
		inKec[i] = uint64(0x517CC1B727220A95) ^ (uint64(i+3) * 0xBF58476D1CE4E5B9)
	}
	*stKec = *inKec
	if written := captureOHQCFrameAndRegResidue(func() {
		keccakF1600ARM64(stKec)
	}, res); written == 0 {
		t.Fatalf("[%s] keccakF1600ARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(inKec[:], stKec[:])); found {
		t.Fatalf("[%s] keccakF1600ARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	a2 := new([8]uint64)
	b2 := new([8]uint64)
	dst4 := new([16]uint64)
	for i := range a2 {
		a2[i] = uint64(0x243F6A8885A308D3) ^ (uint64(i+1) * 0x94D049BB133111EB)
		b2[i] = uint64(0x13198A2E03707344) ^ (uint64(i+7) * 0xD1B54A32D192ED03)
	}
	if written := captureOHQCFrameAndRegResidue(func() {
		clmulBatch2x2ARM64(&dst4[0], &a2[0], &b2[0], 4)
	}, res); written == 0 {
		t.Fatalf("[%s] clmulBatch2x2ARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(a2[:], b2[:], dst4[:])); found {
		t.Fatalf("[%s] clmulBatch2x2ARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	pxDst := new([19]uint64)
	pxOrig := new([19]uint64)
	pxSrc := new([19]uint64)
	for i := range pxDst {
		pxOrig[i] = uint64(0xA4093822299F31D0) ^ (uint64(i+1) * 0x6C62272E07BB0142)
		pxSrc[i] = uint64(0x082EFA98EC4E6C89) ^ (uint64(i+3) * 0x62B821756295C58D)
	}
	*pxDst = *pxOrig
	if written := captureOHQCFrameAndRegResidue(func() {
		polyXorWordsARM64(&pxDst[0], &pxSrc[0], len(pxDst))
	}, res); written == 0 {
		t.Fatalf("[%s] polyXorWordsARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(pxOrig[:], pxDst[:], pxSrc[:])); found {
		t.Fatalf("[%s] polyXorWordsARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	msg := new([16]byte)
	wantCW := new([46]byte)
	rm := new([276]uint64)
	rx := new([46]byte)
	margins := new([46]uint16)
	for i := range msg {
		msg[i] = byte(0x53 + i*11)
	}
	encodeRSRMIntoWords(rm[:], msg[:], &specOHQC1, wantCW[:])
	if written := captureOHQCFrameAndRegResidue(func() {
		fht128DecodeARM64(&rx[0], &margins[0], &rm[0], 46, 3)
	}, res); written == 0 {
		t.Fatalf("[%s] fht128DecodeARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(rx[:])); found {
		t.Fatalf("[%s] fht128DecodeARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	cwRM := new([46]byte)
	for i := range cwRM {
		cwRM[i] = byte(0x37 + i*19)
	}
	wantDist := rmConcatHammingDistPureGo(rm[:], cwRM[:], 46, 3)
	var gotDist uint32
	if written := captureOHQCFrameAndRegResidue(func() {
		gotDist = rmXorPopcntARM64(&cwRM[0], &rm[0], 46, 3)
	}, res); written == 0 {
		t.Fatalf("[%s] rmXorPopcntARM64: probe missed stack window", tier)
	}
	if gotDist != wantDist {
		t.Fatalf("[%s] rmXorPopcntARM64 distance mismatch: got %d, want %d", tier, gotDist, wantDist)
	}
	if word, off, found := scanForOHQCWords(res, append(u64SliceToNonZeroWords(rm[:16]), bytesToNonZeroWords(cwRM[:])...)); found {
		t.Fatalf("[%s] rmXorPopcntARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	for _, tc := range []struct {
		n1, k, delta int
		gen          []byte
		top          *byte
	}{
		{46, 16, 15, rsGen15[:], &kRSGenTop32_15[0]},
		{56, 24, 16, rsGen16[:], &kRSGenTop32_16[0]},
		{90, 32, 29, rsGen29[:], &kRSGenTop64_29[0]},
	} {
		msgRS := make([]byte, tc.k)
		cwRS := make([]byte, tc.n1)
		wantRS := make([]byte, tc.n1)
		for i := range msgRS {
			msgRS[i] = byte(0x53 + i*11)
		}
		rsEncodePureGo(wantRS, msgRS, tc.n1, tc.k, tc.delta, tc.gen)
		red := tc.n1 - tc.k
		if written := captureOHQCFrameAndRegResidue(func() {
			rsEncodeARM64(&cwRS[0], &msgRS[0], tc.k, red, tc.top)
		}, res); written == 0 {
			t.Fatalf("[%s] rsEncodeARM64(delta=%d): probe missed stack window", tier, tc.delta)
		}
		if !bytes.Equal(cwRS, wantRS) {
			t.Fatalf("[%s] rsEncodeARM64(delta=%d) output mismatch", tier, tc.delta)
		}
		if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(msgRS, cwRS)); found {
			t.Fatalf("[%s] rsEncodeARM64(delta=%d) leaked word %#016x at offset %d", tier, tc.delta, word, off)
		}
	}

	gfDst := new([64]byte)
	gfOrig := new([64]byte)
	gfSrc := new([64]byte)
	for i := range gfDst {
		gfOrig[i] = byte(0x17 + i*5)
		gfSrc[i] = byte(0x83 + i*7)
	}
	*gfDst = *gfOrig
	if written := captureOHQCFrameAndRegResidue(func() {
		gf256MulXorVec64ARM64(gfDst, gfSrc, 0x5B)
	}, res); written == 0 {
		t.Fatalf("[%s] gf256MulXorVec64ARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(gfOrig[:], gfDst[:], gfSrc[:])); found {
		t.Fatalf("[%s] gf256MulXorVec64ARM64 leaked word %#016x at offset %d", tier, word, off)
	}

	gfDst96 := new([96]byte)
	gfOrig96 := new([96]byte)
	gfSrc96 := new([96]byte)
	for i := range gfDst96 {
		gfOrig96[i] = byte(0x23 + i*5)
		gfSrc96[i] = byte(0x91 + i*7)
	}
	*gfDst96 = *gfOrig96
	if written := captureOHQCFrameAndRegResidue(func() {
		gf256MulXorVecARM64(&gfDst96[0], &gfSrc96[0], 0x5B, 6)
	}, res); written == 0 {
		t.Fatalf("[%s] gf256MulXorVecARM64: probe missed stack window", tier)
	}
	if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(gfOrig96[:], gfDst96[:], gfSrc96[:])); found {
		t.Fatalf("[%s] gf256MulXorVecARM64 leaked word %#016x at offset %d", tier, word, off)
	}
}
