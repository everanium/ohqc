//go:build amd64 && !purego

package ohqc

import (
	"bytes"
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"

	"golang.org/x/sys/cpu"
)

//go:noescape
func dumpSIMDRegs(dst *[288]uint64, simdMode uint8)

//go:noescape
func dirtySIMDRegForTest(masked uint64)

//go:noescape
func dirtyYMMUpperForTest(masked uint64)

//go:noescape
func dirtyZMM27ForTest(masked uint64)

const (
	hasSIMDRegProbe     = true
	ohqcResidueGap      = 1 << 10
	ohqcResiduePad      = 2 << 10
	ohqcResidueWindow   = 32 << 10
	ohqcResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	ohqcSIMDWords       = 288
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
func ohqcResidueProbe(fn func(), res []uint64, regs *[ohqcSIMDWords]uint64, simdMode uint8) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -ohqcResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = ohqcResidueSentinel
	}
	ohqcResidueDeep(fn, 0, regs, simdMode)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func ohqcResidueDeep(fn func(), i int, regs *[ohqcSIMDWords]uint64, simdMode uint8) byte {
	var pad [ohqcResiduePad]byte
	pad[i] = 1
	dumpSIMDRegs(regs, simdMode)
	fn()
	dumpSIMDRegs(regs, simdMode)
	return pad[(i+7)%len(pad)]
}

//go:noinline
func captureOHQCFrameAndRegResidue(call func(), dst *[ohqcTotalWords]uint64) int {
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	var simdMode uint8
	if hasAVX512 && TierCode() >= TierAVX512 {
		simdMode = 2
	} else if hasAVX2 && TierCode() >= TierAVX2 {
		simdMode = 1
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ohqcResidueGrow(0)
		var simd [ohqcSIMDWords]uint64
		ohqcResidueProbe(call, dst[:ohqcStackWords], &simd, simdMode)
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
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	t.Run("NegativeControl_YMMUpper", func(t *testing.T) {
		if !hasAVX2 {
			t.Skip("host CPU lacks AVX2")
		}
		if err := SetTier("avx2"); err != nil {
			t.Fatalf("SetTier(avx2): %v", err)
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xA1B2C3D4E5F60718)
		masked := secret ^ mask
		written := captureOHQCFrameAndRegResidue(func() {
			dirtyYMMUpperForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("NegativeControl_YMMUpper: no stack words were written inside the probe window")
		}
		if _, _, inStack := scanForOHQCWordsInStack(res, []uint64{secret}); inStack {
			t.Fatal("NegativeControl_YMMUpper: sentinel unexpectedly appeared in stack window instead of Y11[255:128]")
		}
		if _, _, found := scanForOHQCWordsInRegs(res, []uint64{secret}); !found {
			t.Fatal("NegativeControl_YMMUpper: sentinel planted ONLY in Y11[255:128] was not detected by dumpVEX")
		}
	})

	t.Run("NegativeControl_ZMM27", func(t *testing.T) {
		if !hasAVX512 {
			t.Skip("host CPU lacks AVX-512")
		}
		if err := SetTier("avx512"); err != nil {
			t.Fatalf("SetTier(avx512): %v", err)
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0x1928374655647382)
		masked := secret ^ mask
		written := captureOHQCFrameAndRegResidue(func() {
			dirtyZMM27ForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("NegativeControl_ZMM27: no stack words were written inside the probe window")
		}
		if _, _, inStack := scanForOHQCWordsInStack(res, []uint64{secret}); inStack {
			t.Fatal("NegativeControl_ZMM27: sentinel unexpectedly appeared in stack window instead of Z27[511:128]")
		}
		if _, _, found := scanForOHQCWordsInRegs(res, []uint64{secret}); !found {
			t.Fatal("NegativeControl_ZMM27: sentinel planted ONLY in Z27[511:128] was not detected by dumpEVEX")
		}
	})
}

func testOHQCArchAsmKernels(t *testing.T, tier string, res *[ohqcTotalWords]uint64) {
	runOrigami := func(name string, fn func(*[8]uint64, *[128]uint64, *[128]uint64, *[128]uint64, *[16]uint64)) {
		in := new([8]uint64)
		st := new([8]uint64)
		for i := 0; i < 8; i++ {
			in[i] = uint64(0x1928374655647382) ^ (uint64(i+1) * 0x9E3779B97F4A7C15)
		}
		*st = *in
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(st, &roundConst, &tstepConst, &tau1D, &tauPair)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(in[:], st[:])); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runOrigamiAbsorb := func(name string, fn func(*[8]uint64, *byte, int, *[128]uint64, *[128]uint64, *[128]uint64, *[16]uint64)) {
		in := new([8]uint64)
		st := new([8]uint64)
		data := new([64]byte)
		for i := 0; i < 8; i++ {
			in[i] = uint64(0x2718281828459045) ^ (uint64(i+1) * 0x9E3779B97F4A7C15)
		}
		for i := range data {
			data[i] = byte(0x31 + i*7)
		}
		*st = *in
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(st, &data[0], 2, &roundConst, &tstepConst, &tau1D, &tauPair)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, append(u64SliceToNonZeroWords(in[:], st[:]), bytesToNonZeroWords(data[:])...)); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runOrigamiCtr := func(name string, nUnits, bytesPerUnit int, fn func(*[8]uint64, *byte, uint64, int, *[128]uint64, *[128]uint64, *[128]uint64, *[16]uint64)) {
		st := new([8]uint64)
		dst := make([]byte, nUnits*bytesPerUnit)
		orig := make([]byte, nUnits*bytesPerUnit)
		for i := 0; i < 8; i++ {
			st[i] = uint64(0x3141592653589793) ^ (uint64(i+3) * 0xBF58476D1CE4E5B9)
		}
		for i := range orig {
			orig[i] = byte(0x47 + i*11)
		}
		copy(dst, orig)
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(st, &dst[0], 3, nUnits, &roundConst, &tstepConst, &tau1D, &tauPair)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, append(u64SliceToNonZeroWords(st[:]), bytesToNonZeroWords(orig, dst)...)); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runScatter := func(name string, fn func(*uint64, int, *uint32, *uint64, int)) {
		for _, nWords := range []int{19, 27} {
			wIdx := new([8]uint32)
			bm := new([8]uint64)
			words := make([]uint64, nWords)
			for i := 0; i < 8; i++ {
				wIdx[i] = uint32(i * 3)
				bm[i] = uint64(0x1122334455667788) ^ (uint64(i+1) * 0x94D049BB133111EB)
			}
			if written := captureOHQCFrameAndRegResidue(func() {
				fn(&words[0], len(words), &wIdx[0], &bm[0], len(wIdx))
			}, res); written == 0 {
				t.Fatalf("[%s] %s(%d): probe missed stack window", tier, name, nWords)
			}
			if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(bm[:], words)); found {
				t.Fatalf("[%s] %s(%d) leaked word %#016x at offset %d", tier, name, nWords, word, off)
			}
		}
	}

	runKeccak := func(name string, fn func(*[25]uint64)) {
		in := new([25]uint64)
		st := new([25]uint64)
		for i := 0; i < 25; i++ {
			in[i] = uint64(0x517CC1B727220A95) ^ (uint64(i+3) * 0xBF58476D1CE4E5B9)
		}
		*st = *in
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(st)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(in[:], st[:])); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runCLMUL := func(name string, limbW int, fn func(*uint64, *uint64, *uint64, int)) {
		const count = 4
		a := make([]uint64, count*limbW)
		b := make([]uint64, count*limbW)
		dst := make([]uint64, count*2*limbW)
		for i := range a {
			a[i] = uint64(0x243F6A8885A308D3) ^ (uint64(i+1) * 0x94D049BB133111EB)
			b[i] = uint64(0x13198A2E03707344) ^ (uint64(i+7) * 0xD1B54A32D192ED03)
		}
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(&dst[0], &a[0], &b[0], count)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(a, b, dst)); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runPolyXor := func(name string, fn func(*uint64, *uint64, int)) {
		dst := new([19]uint64)
		orig := new([19]uint64)
		src := new([19]uint64)
		for i := range dst {
			orig[i] = uint64(0xA4093822299F31D0) ^ (uint64(i+1) * 0x6C62272E07BB0142)
			src[i] = uint64(0x082EFA98EC4E6C89) ^ (uint64(i+3) * 0x62B821756295C58D)
		}
		*dst = *orig
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(&dst[0], &src[0], len(dst))
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(orig[:], dst[:], src[:])); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runFHT := func(name string, fn func(*byte, *uint16, *uint64, int, int)) {
		msg := new([16]byte)
		cw := new([46]byte)
		rm := new([276]uint64)
		rx := new([46]byte)
		margins := new([46]uint16)
		for i := range msg {
			msg[i] = byte(0x53 + i*11)
		}
		encodeRSRMIntoWords(rm[:], msg[:], &specOHQC1, cw[:])
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(&rx[0], &margins[0], &rm[0], 46, 3)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(rx[:])); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runRMPopcnt := func(name string, fn func(*byte, *uint64, int, int) uint32) {
		wWords := new([276]uint64)
		cw := new([46]byte)
		for i := range wWords {
			wWords[i] = uint64(0x13579BDF2468ACE1) ^ (uint64(i+1) * 0x94D049BB133111EB)
		}
		for i := range cw {
			cw[i] = byte(0x37 + i*19)
		}
		wantDist := rmConcatHammingDistPureGo(wWords[:], cw[:], 46, 3)
		var dist uint32
		if written := captureOHQCFrameAndRegResidue(func() {
			dist = fn(&cw[0], &wWords[0], 46, 3)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if dist != wantDist {
			t.Fatalf("[%s] %s distance mismatch: got %d, want %d", tier, name, dist, wantDist)
		}
		if word, off, found := scanForOHQCWords(res, append(u64SliceToNonZeroWords(wWords[:16]), bytesToNonZeroWords(cw[:])...)); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runRSEnc := func(name string, callFn func(cw, msg *byte, k, red int, use64 bool)) {
		for _, tc := range []struct {
			n1, k, delta int
			gen          []byte
			use64        bool
		}{
			{46, 16, 15, rsGen15[:], false},
			{56, 24, 16, rsGen16[:], false},
			{90, 32, 29, rsGen29[:], true},
		} {
			msg := make([]byte, tc.k)
			cw := make([]byte, tc.n1)
			want := make([]byte, tc.n1)
			for i := range msg {
				msg[i] = byte(0x29 + i*13)
			}
			rsEncodePureGo(want, msg, tc.n1, tc.k, tc.delta, tc.gen)
			red := tc.n1 - tc.k
			if written := captureOHQCFrameAndRegResidue(func() {
				callFn(&cw[0], &msg[0], tc.k, red, tc.use64)
			}, res); written == 0 {
				t.Fatalf("[%s] %s(delta=%d): probe missed stack window", tier, name, tc.delta)
			}
			if !bytes.Equal(cw, want) {
				t.Fatalf("[%s] %s(delta=%d) output mismatch", tier, name, tc.delta)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(msg, cw)); found {
				t.Fatalf("[%s] %s(delta=%d) leaked word %#016x at offset %d", tier, name, tc.delta, word, off)
			}
		}
	}

	runGFVec := func(name string, fn func(*[64]byte, *[64]byte, byte)) {
		dst := new([64]byte)
		orig := new([64]byte)
		src := new([64]byte)
		for i := range dst {
			orig[i] = byte(0x17 + i*5)
			src[i] = byte(0x83 + i*7)
		}
		*dst = *orig
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(dst, src, 0x5B)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(orig[:], dst[:], src[:])); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	runGFVec96 := func(name string, chunks int, fn func(*byte, *byte, byte, int)) {
		dst := new([96]byte)
		orig := new([96]byte)
		src := new([96]byte)
		for i := range dst {
			orig[i] = byte(0x23 + i*5)
			src[i] = byte(0x91 + i*7)
		}
		*dst = *orig
		if written := captureOHQCFrameAndRegResidue(func() {
			fn(&dst[0], &src[0], 0x5B, chunks)
		}, res); written == 0 {
			t.Fatalf("[%s] %s: probe missed stack window", tier, name)
		}
		if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(orig[:], dst[:], src[:])); found {
			t.Fatalf("[%s] %s leaked word %#016x at offset %d", tier, name, word, off)
		}
	}

	rsTopVar := func(red int) *byte {
		switch red {
		case 30:
			return &kRSGenTop32_15[0]
		case 32:
			return &kRSGenTop32_16[0]
		default:
			return &kRSGenTop64_29[0]
		}
	}
	rsTop64 := func(red int) *[64]byte {
		switch red {
		case 30:
			return &kRSGenTop64_15
		case 32:
			return &kRSGenTop64_16
		default:
			return &kRSGenTop64_29
		}
	}

	switch tier {
	case "pclmul":
		runOrigami("origamiPermute512PCLMUL", origamiPermute512PCLMUL)
		runOrigamiAbsorb("origamiAbsorbBlocks256PCLMUL", origamiAbsorbBlocks256PCLMUL)
		runOrigamiCtr("origamiCounterXORBlocksPCLMUL", 2, 32, origamiCounterXORBlocksPCLMUL)
		runScatter("scatterSupportCTPCLMUL", scatterSupportCTPCLMUL)
		runKeccak("keccakF1600PCLMUL", keccakF1600PCLMUL)
		runCLMUL("clmulBatch2x2PCLMUL", 2, clmulBatch2x2PCLMUL)
		runPolyXor("polyXorWordsPCLMUL", polyXorWordsPCLMUL)
		runFHT("fht128DecodePCLMUL", fht128DecodePCLMUL)
		runRSEnc("rsEncodePCLMUL", func(cw, msg *byte, k, red int, _ bool) {
			rsEncodePCLMUL(cw, msg, k, red, rsTopVar(red))
		})
		runGFVec("gf256MulXorVec64PCLMUL", gf256MulXorVec64PCLMUL)
		runGFVec96("gf256MulXorVecPCLMUL", 6, gf256MulXorVecPCLMUL)
		runRMPopcnt("rmXorPopcntPCLMUL", rmXorPopcntPCLMUL)
	case "avx2":
		runOrigami("origamiPermute512AVX2", origamiPermute512AVX2)
		runOrigamiAbsorb("origamiAbsorbBlocks256AVX2", origamiAbsorbBlocks256AVX2)
		runOrigamiCtr("origamiCounterXORBlocksAVX2", 2, 32, origamiCounterXORBlocksAVX2)
		runOrigamiCtr("origamiCounterXOR4xAVX2", 2, 128, origamiCounterXOR4xAVX2)
		runScatter("scatterSupportCTAVX2", scatterSupportCTAVX2)
		if cpu.X86.HasBMI1 {
			runKeccak("keccakF1600AVX2", keccakF1600AVX2)
		}
		runCLMUL("clmulBatch4x4AVX2", 4, clmulBatch4x4AVX2)
		if hasVPCLMUL256 {
			runCLMUL("clmulBatch4x4VPCLMULAVX2", 4, clmulBatch4x4VPCLMULAVX2)
		}
		runPolyXor("polyXorWordsAVX2", polyXorWordsAVX2)
		runFHT("fht128DecodeAVX2", fht128DecodeAVX2)
		runRSEnc("rsEncodeAVX2", func(cw, msg *byte, k, red int, _ bool) {
			rsEncodeAVX2(cw, msg, k, red, rsTopVar(red))
		})
		runGFVec("gf256MulXorVec64AVX2", gf256MulXorVec64AVX2)
		runGFVec96("gf256MulXorVecAVX2", 3, gf256MulXorVecAVX2)
		runRMPopcnt("rmXorPopcntAVX2", rmXorPopcntAVX2)
		if hasGFNI {
			runRSEnc("rsEncodeGFNIAVX2", func(cw, msg *byte, k, red int, _ bool) {
				rsEncodeGFNIAVX2(cw, msg, k, red, rsTopVar(red))
			})
			msg := new([16]byte)
			cw := new([46]byte)
			dec := new([16]byte)
			for i := range msg {
				msg[i] = byte(0x61 + i*9)
			}
			rsEncodePureGo(cw[:], msg[:], 46, 16, 15, rsGen15[:])
			cw[3] ^= 0xA5
			cw[27] ^= 0x3C
			if written := captureOHQCFrameAndRegResidue(func() {
				if ok := rsDecodeCTGFNIAVX2(&dec[0], &cw[0], 46, 16, 15); ok != 1 {
					t.Errorf("rsDecodeCTGFNIAVX2 failed")
				}
			}, res); written == 0 {
				t.Fatalf("[%s] rsDecodeCTGFNIAVX2: probe missed stack window", tier)
			}
			if !bytes.Equal(dec[:], msg[:]) {
				t.Fatalf("[%s] rsDecodeCTGFNIAVX2 decoded mismatch", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(cw[:], dec[:])); found {
				t.Fatalf("[%s] rsDecodeCTGFNIAVX2 leaked word %#016x at offset %d", tier, word, off)
			}
			synBuf := new([64]byte)
			gammaBuf := new([64]byte)
			gammaBuf[0] = 1
			if written := captureOHQCFrameAndRegResidue(func() {
				rsSynPrecompGFNIAVX2(synBuf, &cw[0], 46, 30)
			}, res); written == 0 {
				t.Fatalf("[%s] rsSynPrecompGFNIAVX2: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(cw[:], synBuf[:])); found {
				t.Fatalf("[%s] rsSynPrecompGFNIAVX2 leaked word %#016x at offset %d", tier, word, off)
			}
			trialDec := new([16]byte)
			if written := captureOHQCFrameAndRegResidue(func() {
				if ok := rsDecodeErasuresTrialGFNIAVX2(&trialDec[0], &cw[0], synBuf, gammaBuf, 46, 16, 30, 0); ok != 1 {
					t.Errorf("rsDecodeErasuresTrialGFNIAVX2 failed")
				}
			}, res); written == 0 {
				t.Fatalf("[%s] rsDecodeErasuresTrialGFNIAVX2: probe missed stack window", tier)
			}
			if !bytes.Equal(trialDec[:], msg[:]) {
				t.Fatalf("[%s] rsDecodeErasuresTrialGFNIAVX2 decoded mismatch", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(cw[:], trialDec[:], synBuf[:])); found {
				t.Fatalf("[%s] rsDecodeErasuresTrialGFNIAVX2 leaked word %#016x at offset %d", tier, word, off)
			}
		}
	case "avx512":
		runOrigami("origamiPermute512AVX512", origamiPermute512AVX512)
		runOrigamiAbsorb("origamiAbsorbBlocks256AVX512", origamiAbsorbBlocks256AVX512)
		runOrigamiCtr("origamiCounterXORBlocksAVX512", 2, 32, origamiCounterXORBlocksAVX512)
		runOrigamiCtr("origamiCounterXOR8xAVX512", 2, 256, origamiCounterXOR8xAVX512)
		runScatter("scatterSupportCTAVX512", scatterSupportCTAVX512)
		runKeccak("keccakF1600AVX512", keccakF1600AVX512)
		runCLMUL("clmulBatch8x8AVX512", 8, clmulBatch8x8AVX512)
		runPolyXor("polyXorWordsAVX512", polyXorWordsAVX512)
		runFHT("fht128DecodeAVX512", fht128DecodeAVX512)
		runRSEnc("rsEncodeGFNI", func(cw, msg *byte, k, red int, _ bool) {
			rsEncodeGFNI(cw, msg, k, red, rsTop64(red))
		})
		msg := new([16]byte)
		cw := new([46]byte)
		dec := new([16]byte)
		for i := range msg {
			msg[i] = byte(0x61 + i*9)
		}
		rsEncodePureGo(cw[:], msg[:], 46, 16, 15, rsGen15[:])
		cw[3] ^= 0xA5
		cw[27] ^= 0x3C
		if written := captureOHQCFrameAndRegResidue(func() {
			if ok := rsDecodeCTGFNI(&dec[0], &cw[0], 46, 16, 15); ok != 1 {
				t.Errorf("rsDecodeCTGFNI failed")
			}
		}, res); written == 0 {
			t.Fatalf("[%s] rsDecodeCTGFNI: probe missed stack window", tier)
		}
		if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(cw[:], dec[:])); found {
			t.Fatalf("[%s] rsDecodeCTGFNI leaked word %#016x at offset %d", tier, word, off)
		}
		runRMPopcnt("rmXorPopcntAVX512", rmXorPopcntAVX512)
		synBuf := new([64]byte)
		gammaBuf := new([64]byte)
		gammaBuf[0] = 1
		if written := captureOHQCFrameAndRegResidue(func() {
			rsSynPrecompGFNI(synBuf, &cw[0], 46, 30)
		}, res); written == 0 {
			t.Fatalf("[%s] rsSynPrecompGFNI: probe missed stack window", tier)
		}
		if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(cw[:], synBuf[:])); found {
			t.Fatalf("[%s] rsSynPrecompGFNI leaked word %#016x at offset %d", tier, word, off)
		}
		trialDec := new([16]byte)
		if written := captureOHQCFrameAndRegResidue(func() {
			if ok := rsDecodeErasuresTrialGFNI(&trialDec[0], &cw[0], synBuf, gammaBuf, 46, 16, 30, 0); ok != 1 {
				t.Errorf("rsDecodeErasuresTrialGFNI failed")
			}
		}, res); written == 0 {
			t.Fatalf("[%s] rsDecodeErasuresTrialGFNI: probe missed stack window", tier)
		}
		if !bytes.Equal(trialDec[:], msg[:]) {
			t.Fatalf("[%s] rsDecodeErasuresTrialGFNI decoded mismatch", tier)
		}
		if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(cw[:], trialDec[:], synBuf[:])); found {
			t.Fatalf("[%s] rsDecodeErasuresTrialGFNI leaked word %#016x at offset %d", tier, word, off)
		}
	}
}

func TestAMD64SubDispatchParity(t *testing.T) {
	if !hasAVX2 {
		t.Skip("host CPU lacks AVX2")
	}
	origTier := Tier()
	origGFNI := hasGFNI
	origVPCLMUL := hasVPCLMUL256
	defer func() {
		hasGFNI = origGFNI
		hasVPCLMUL256 = origVPCLMUL
		_ = SetTier(origTier)
	}()

	var seed [32]byte
	seed[0] = 0x42
	var coins [OHQC5CoinsSize]byte
	coins[0] = 0x99

	if err := SetTier("purego"); err != nil {
		t.Fatalf("SetTier(purego): %v", err)
	}
	wantPK, wantDK := KeyGenDerand5(&seed)
	wantPKParsed, err := ParsePublicKey5(wantPK[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5: %v", err)
	}
	wantCT, wantSS := wantPKParsed.EncapsDerand(&coins)

	if err := SetTier("avx2"); err != nil {
		t.Fatalf("SetTier(avx2): %v", err)
	}
	hasGFNI = false
	hasVPCLMUL256 = false

	gotPK, gotDK := KeyGenDerand5(&seed)
	if gotPK != wantPK || gotDK != wantDK {
		t.Fatal("AVX2 non-VPCLMUL KeyGenDerand5 mismatch against purego")
	}
	gotPKParsed, err := ParsePublicKey5(gotPK[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5(avx2): %v", err)
	}
	gotCT, gotSS := gotPKParsed.EncapsDerand(&coins)
	if gotCT != wantCT || gotSS != wantSS {
		t.Fatal("AVX2 non-GFNI/non-VPCLMUL EncapsDerand mismatch against purego")
	}
	decSS, err := DecapsFromSeed5(&gotDK, gotCT[:])
	if err != nil || decSS != wantSS {
		t.Fatalf("AVX2 non-GFNI/non-VPCLMUL DecapsFromSeed5 mismatch: err=%v", err)
	}

	if origGFNI {
		hasGFNI = true
		hasVPCLMUL256 = origVPCLMUL
		gfniPK, gfniDK := KeyGenDerand5(&seed)
		if gfniPK != wantPK || gfniDK != wantDK {
			t.Fatal("AVX2 GFNI-enabled KeyGenDerand5 mismatch against baseline")
		}
		gfniPKParsed, err := ParsePublicKey5(gfniPK[:])
		if err != nil {
			t.Fatalf("ParsePublicKey5(avx2+gfni): %v", err)
		}
		gfniCT, gfniSS := gfniPKParsed.EncapsDerand(&coins)
		if gfniCT != wantCT || gfniSS != wantSS {
			t.Fatal("AVX2 GFNI-enabled EncapsDerand mismatch against baseline")
		}
		gfniDecSS, err := DecapsFromSeed5(&gfniDK, gfniCT[:])
		if err != nil || gfniDecSS != wantSS {
			t.Fatalf("AVX2 GFNI-enabled DecapsFromSeed5 mismatch: err=%v", err)
		}
	}

	t.Setenv("OHQC_DISABLE_AVX2_SUBFEAT", "1")
	hasGFNI = false
	hasVPCLMUL256 = false
	_, _, _, _ = probeCPU()
	if hasGFNI || hasVPCLMUL256 {
		t.Fatal("OHQC_DISABLE_AVX2_SUBFEAT=1 failed to keep AVX2 subfeatures disabled in probeCPU")
	}
}
