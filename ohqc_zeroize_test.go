package ohqc

import (
	"encoding/binary"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"unsafe"
)

var ohqcSink uint64

//go:noinline
func leakyOHQCFrame(secret uint64, i int) {
	var frame [64]uint64
	for j := range frame {
		frame[j] = secret
	}
	ohqcSink = frame[(i+1)%len(frame)]
}

func bytesToNonZeroWords(bufs ...[]byte) []uint64 {
	var out []uint64
	for _, b := range bufs {
		for i := 0; i+8 <= len(b); i += 8 {
			wLE := binary.LittleEndian.Uint64(b[i : i+8])
			if wLE != 0 {
				out = append(out, wLE)
			}
			if wNat := binary.NativeEndian.Uint64(b[i : i+8]); wNat != 0 && wNat != wLE {
				out = append(out, wNat)
			}
		}
	}
	return out
}

func u64SliceToNonZeroWords(slices ...[]uint64) []uint64 {
	var out []uint64
	for _, s := range slices {
		for _, w := range s {
			if w != 0 && w != ohqcResidueSentinel {
				out = append(out, w)
			}
		}
	}
	return out
}

func isNonTrivialWord32(u uint32) bool {
	return u != 0 && u != uint32(ohqcResidueSentinel&0xFFFFFFFF) &&
		(u&0xff) != 0 && ((u>>8)&0xff) != 0 && ((u>>16)&0xff) != 0 && ((u>>24)&0xff) != 0
}

func matchWord32On32Bit(w, t uint64) (uint64, bool) {
	if unsafe.Sizeof(uintptr(0)) != 4 {
		return 0, false
	}
	wLo := uint32(w)
	wHi := uint32(w >> 32)
	tLo := uint32(t)
	tHi := uint32(t >> 32)
	if isNonTrivialWord32(tLo) && (wLo == tLo || wHi == tLo) {
		return uint64(tLo), true
	}
	if isNonTrivialWord32(tHi) && (wLo == tHi || wHi == tHi) {
		return uint64(tHi), true
	}
	return 0, false
}

func scanForOHQCWords(window *[ohqcTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	if t, off, ok := scanForOHQCWordsInStack(window, targets); ok {
		return t, off, true
	}
	return scanForOHQCWordsInRegs(window, targets)
}

func scanForOHQCWordsInStack(window *[ohqcTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i := 0; i < ohqcStackWords; i++ {
		w := window[i]
		if w == 0 || w == ohqcResidueSentinel {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
			if m32, ok := matchWord32On32Bit(w, t); ok {
				return m32, i * 8, true
			}
		}
	}
	return 0, 0, false
}

func scanForOHQCWordsInRegs(window *[ohqcTotalWords]uint64, targets []uint64) (uint64, int, bool) {
	for i := ohqcStackWords; i < len(window); i++ {
		w := window[i]
		if w == 0 {
			continue
		}
		for _, t := range targets {
			if t != 0 && w == t {
				return t, i * 8, true
			}
		}
	}
	return 0, 0, false
}

// TestFusedKernelsLeaveNoSecretInFrame verifies that every hardware-accelerated
// and software-fallback primitive in ohqc wipes its vector registers, scratch
// GPRs, and stack frame slots before returning across all supported tiers.
func TestFusedKernelsLeaveNoSecretInFrame(t *testing.T) {
	if raceEnabled {
		t.Skip("skipping raw stack/register frame inspection under -race instrumentation")
	}
	res := new([ohqcTotalWords]uint64)

	t.Run("NegativeControl_Stack", func(t *testing.T) {
		const canary = uint64(0xCAFEBABE13579BDF)
		idx := 3
		written := captureOHQCFrameAndRegResidue(func() {
			leakyOHQCFrame(canary, idx)
		}, res)
		runtime.KeepAlive(ohqcSink)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		if _, _, found := scanForOHQCWordsInStack(res, []uint64{canary}); !found {
			t.Fatal("negative control failed: stack canary written to callee frame was not observed in stack window")
		}
	})

	t.Run("NegativeControl_SIMDAndGPR", func(t *testing.T) {
		if !hasSIMDRegProbe {
			t.Skip("register probe assembly not active on this build target")
		}
		const mask = uint64(0x5555555555555555)
		const secret = uint64(0xFEEDFACECAFEBEEF)
		masked := secret ^ mask
		written := captureOHQCFrameAndRegResidue(func() {
			dirtySIMDRegForTest(masked)
		}, res)
		if written == 0 {
			t.Fatal("negative control failed: no stack words were written inside the probe window")
		}
		if _, _, found := scanForOHQCWordsInRegs(res, []uint64{secret}); !found {
			t.Fatal("negative control failed: register canary left in SIMD/GPR was not observed by post-RET register dump")
		}
	})

	testOHQCArchAsmNegativeControls(t, res)

	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			// 1. Direct architecture assembly kernels
			if tier != "purego" {
				testOHQCArchAsmKernels(t, tier, res)
			}

			// 2. Dispatched OrigamiPermute512 & Keccak-f[1600]
			origSt := new([8]uint64)
			workSt := new([8]uint64)
			for i := 0; i < 8; i++ {
				origSt[i] = uint64(0x13579BDF2468ACE0) ^ (uint64(i+1) * 0x9E3779B97F4A7C15)
			}
			*workSt = *origSt
			if written := captureOHQCFrameAndRegResidue(func() {
				dispatchOrigamiPermute512(workSt)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchOrigamiPermute512: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(origSt[:], workSt[:])); found {
				t.Fatalf("[%s] dispatchOrigamiPermute512 leaked word %#016x at offset %d", tier, word, off)
			}

			origKeccak := new([25]uint64)
			workKeccak := new([25]uint64)
			for i := 0; i < 25; i++ {
				origKeccak[i] = uint64(0x21436587A9CBED0F) ^ (uint64(i+3) * 0xBF58476D1CE4E5B9)
			}
			*workKeccak = *origKeccak
			if written := captureOHQCFrameAndRegResidue(func() {
				dispatchKeccakF1600(workKeccak)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchKeccakF1600: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(origKeccak[:], workKeccak[:])); found {
				t.Fatalf("[%s] dispatchKeccakF1600 leaked word %#016x at offset %d", tier, word, off)
			}

			// 3. Dispatched PolyMulMod, RSEncode, FHT128Decode, and RSDecodeCT
			polyA := new([277]uint64)
			polyB := new([277]uint64)
			polyOut := new([277]uint64)
			for i := 0; i < 277; i++ {
				polyA[i] = uint64(0x3141592653589793) ^ (uint64(i+1) * 0x94D049BB133111EB)
				polyB[i] = uint64(0x2718281828459045) ^ (uint64(i+5) * 0xD1B54A32D192ED03)
			}
			polyA[276] &= 0x1f
			polyB[276] &= 0x1f
			if written := captureOHQCFrameAndRegResidue(func() {
				dispatchPolyMulMod(polyOut[:], polyA[:], polyB[:], 277, 17669)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchPolyMulMod: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, u64SliceToNonZeroWords(polyA[:16], polyB[:16], polyOut[:16])); found {
				t.Fatalf("[%s] dispatchPolyMulMod leaked word %#016x at offset %d", tier, word, off)
			}

			rsMsg := new([16]byte)
			rsCW := new([46]byte)
			rsDec := new([16]byte)
			for i := 0; i < 16; i++ {
				rsMsg[i] = byte(0x37 + i*13)
			}
			if written := captureOHQCFrameAndRegResidue(func() {
				dispatchRSEncode(rsCW[:], rsMsg[:], 46, 16, 15, rsGen15[:])
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchRSEncode: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(rsMsg[:], rsCW[:])); found {
				t.Fatalf("[%s] dispatchRSEncode leaked word %#016x at offset %d", tier, word, off)
			}

			rmWords := new([276]uint64)
			fhtRX := new([46]byte)
			fhtMargins := new([46]uint16)
			encodeRSRMIntoWords(rmWords[:], rsMsg[:], &specOHQC1, rsCW[:])
			if written := captureOHQCFrameAndRegResidue(func() {
				dispatchFHT128Decode(fhtRX[:], fhtMargins[:], rmWords[:], 46, 3)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchFHT128Decode: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(fhtRX[:])); found {
				t.Fatalf("[%s] dispatchFHT128Decode leaked word %#016x at offset %d", tier, word, off)
			}

			if written := captureOHQCFrameAndRegResidue(func() {
				_ = dispatchRSDecodeCT(rsDec[:], rsCW[:], 46, 16, 15)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchRSDecodeCT: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(rsCW[:], rsDec[:])); found {
				t.Fatalf("[%s] dispatchRSDecodeCT leaked word %#016x at offset %d", tier, word, off)
			}

			gmdDec := new([16]byte)
			if written := captureOHQCFrameAndRegResidue(func() {
				_ = dispatchGMDRSDecodeCT(gmdDec[:], fhtRX[:], fhtMargins[:], rmWords[:], 46, 16, 15, 3, rsGen15[:], nil)
			}, res); written == 0 {
				t.Fatalf("[%s] dispatchGMDRSDecodeCT: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(fhtRX[:], gmdDec[:])); found {
				t.Fatalf("[%s] dispatchGMDRSDecodeCT leaked word %#016x at offset %d", tier, word, off)
			}

			// 4. OrigamiDerive, OrigamiAONT / OrigamiAONTInv, and KEM Encaps / Decaps
			seed := new([32]byte)
			ctx := new([16]byte)
			drvOut := new([64]byte)
			for i := range seed {
				seed[i] = byte(0x41 + i*5)
			}
			for i := range ctx {
				ctx[i] = byte(0x73 + i*7)
			}
			if written := captureOHQCFrameAndRegResidue(func() {
				OrigamiDerive(drvOut[:], "OHQC-ZEROIZE", seed[:], ctx[:])
			}, res); written == 0 {
				t.Fatalf("[%s] OrigamiDerive: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(seed[:], ctx[:], drvOut[:])); found {
				t.Fatalf("[%s] OrigamiDerive leaked word %#016x at offset %d", tier, word, off)
			}

			aontIn := new([32]byte)
			aontMid := new([32]byte)
			aontOut := new([32]byte)
			pkDig := new([32]byte)
			salt := new([16]byte)
			for i := 0; i < 32; i++ {
				aontIn[i] = byte(0x23 + i*7)
				pkDig[i] = byte(0x59 + i*3)
			}
			for i := 0; i < 16; i++ {
				salt[i] = byte(0xA5 + i*11)
			}
			if written := captureOHQCFrameAndRegResidue(func() {
				_ = OrigamiAONT(aontMid[:], aontIn[:], "OHQC-5", pkDig, salt)
			}, res); written == 0 {
				t.Fatalf("[%s] OrigamiAONT: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(aontIn[:], aontMid[:])); found {
				t.Fatalf("[%s] OrigamiAONT leaked word %#016x at offset %d", tier, word, off)
			}
			if written := captureOHQCFrameAndRegResidue(func() {
				_ = OrigamiAONTInv(aontOut[:], aontMid[:], "OHQC-5", pkDig, salt)
			}, res); written == 0 {
				t.Fatalf("[%s] OrigamiAONTInv: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(aontMid[:], aontOut[:])); found {
				t.Fatalf("[%s] OrigamiAONTInv leaked word %#016x at offset %d", tier, word, off)
			}

			// 5. Full OHQC-1 KeyGen / EncapsDerand / Decaps secret zeroization
			dkSeed := new([32]byte)
			coins := new([32]byte)
			for i := 0; i < 32; i++ {
				dkSeed[i] = byte(0x6B + i*5)
				coins[i] = byte(0x9D + i*3)
			}
			var sk *ExpandedSecretKey1
			if written := captureOHQCFrameAndRegResidue(func() {
				sk = ExpandSecretKey1(dkSeed)
			}, res); written == 0 {
				t.Fatalf("[%s] ExpandSecretKey1: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(dkSeed[:], sk.z[:], sk.blindSeed[:])); found {
				t.Fatalf("[%s] ExpandSecretKey1 leaked secret word %#016x at offset %d", tier, word, off)
			}

			pk := sk.PublicKey()
			ctOut := new([OHQC1CiphertextSize]byte)
			ssEnc := new([SharedSecretSize]byte)
			if written := captureOHQCFrameAndRegResidue(func() {
				pk.EncapsDerandInto(ctOut, ssEnc, coins)
			}, res); written == 0 {
				t.Fatalf("[%s] EncapsDerandInto: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(coins[:16], ssEnc[:])); found {
				t.Fatalf("[%s] EncapsDerandInto leaked secret word %#016x at offset %d", tier, word, off)
			}

			ssDec := new([SharedSecretSize]byte)
			if written := captureOHQCFrameAndRegResidue(func() {
				if err := sk.DecapsInto(ssDec, ctOut[:]); err != nil {
					t.Errorf("DecapsInto failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsInto: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(coins[:16], sk.z[:], sk.blindSeed[:], ssDec[:])); found {
				t.Fatalf("[%s] DecapsInto leaked secret word %#016x at offset %d", tier, word, off)
			}

			// Also verify value-returning Decaps leaves zero internal secret key/message residue
			ssVal := new([SharedSecretSize]byte)
			if written := captureOHQCFrameAndRegResidue(func() {
				var err error
				*ssVal, err = sk.Decaps(ctOut[:])
				if err != nil {
					t.Errorf("Decaps failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] Decaps: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(coins[:16], sk.z[:], sk.blindSeed[:])); found {
				t.Fatalf("[%s] Decaps leaked internal secret word %#016x at offset %d", tier, word, off)
			}

			// 6. Polymorphic slice-returning wrappers leave zero ss / dkSeed copies on stack or SIMD regs
			var pkSlice, dkSlice []byte
			if written := captureOHQCFrameAndRegResidue(func() {
				var err error
				pkSlice, dkSlice, err = KeyGenDerand(OHQC1, dkSeed[:])
				if err != nil {
					t.Errorf("KeyGenDerand failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] KeyGenDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(dkSlice)); found {
				t.Fatalf("[%s] KeyGenDerand leaked dkSeed word %#016x at offset %d", tier, word, off)
			}

			polyPK, err := ParsePublicKey(OHQC1, pkSlice)
			if err != nil {
				t.Fatalf("ParsePublicKey: %v", err)
			}
			var polyCT, polySSEnc []byte
			if written := captureOHQCFrameAndRegResidue(func() {
				var err error
				polyCT, polySSEnc, err = polyPK.EncapsDerand(coins[:])
				if err != nil {
					t.Errorf("polyPK.EncapsDerand failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] polyPK.EncapsDerand: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(coins[:16], polySSEnc)); found {
				t.Fatalf("[%s] polyPK.EncapsDerand leaked ss/coins word %#016x at offset %d", tier, word, off)
			}

			polySK, err := ExpandSecretKey(OHQC1, dkSlice)
			if err != nil {
				t.Fatalf("ExpandSecretKey: %v", err)
			}
			var polySSDec []byte
			if written := captureOHQCFrameAndRegResidue(func() {
				var err error
				polySSDec, err = polySK.Decaps(polyCT)
				if err != nil {
					t.Errorf("polySK.Decaps failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] polySK.Decaps: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(coins[:16], sk.z[:], sk.blindSeed[:], polySSDec)); found {
				t.Fatalf("[%s] polySK.Decaps leaked ss/secret word %#016x at offset %d", tier, word, off)
			}
			polySK.Close()

			var seedSSDec []byte
			if written := captureOHQCFrameAndRegResidue(func() {
				var err error
				seedSSDec, err = DecapsFromSeed(OHQC1, dkSlice, polyCT)
				if err != nil {
					t.Errorf("DecapsFromSeed failed: %v", err)
				}
			}, res); written == 0 {
				t.Fatalf("[%s] DecapsFromSeed: probe missed stack window", tier)
			}
			if word, off, found := scanForOHQCWords(res, bytesToNonZeroWords(dkSlice, coins[:16], sk.z[:], sk.blindSeed[:], seedSSDec)); found {
				t.Fatalf("[%s] DecapsFromSeed leaked ss/secret word %#016x at offset %d", tier, word, off)
			}

			sk.Close()
		})
	}
}

//go:noinline
func syncPreemptSafePoint(depth int) int {
	if depth <= 0 {
		return 0
	}
	return syncPreemptSafePoint(depth-1) + 1
}

func TestFreshGoroutineStackNoSplitDuringWipe(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	}
	prev := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prev)
	runtime.GC()
	origTier := Tier()
	defer func() {
		stackWipeSPHook.Store(nil)
		_ = SetTier(origTier)
	}()

	var seed [32]byte
	seed[0] = 0x5A
	var coins [OHQC5CoinsSize]byte
	coins[0] = 0xA5
	pk5Raw, dk5Seed := KeyGenDerand5(&seed)
	pk5, err := ParsePublicKey5(pk5Raw[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5: %v", err)
	}
	sk5 := ExpandSecretKey5(&dk5Seed)
	defer sk5.Close()
	ct5, _ := pk5.EncapsDerand(&coins)

	checkFreshGoroutine := func(t *testing.T, tier, name string, fn func()) {
		t.Helper()
		var spBefore, spAfter uintptr
		var seenBefore, seenAfter bool
		hook := func(isWipe bool, sp uintptr) {
			if !isWipe {
				if !seenBefore {
					spBefore = sp
					seenBefore = true
				}
			} else {
				spAfter = sp
				seenAfter = true
			}
		}
		stackWipeSPHook.Store(&hook)
		var ready, release atomic.Bool
		var ms runtime.MemStats
		done := make(chan struct{})
		go func() {
			defer close(done)
			ready.Store(true)
			for !release.Load() {
				_ = syncPreemptSafePoint(1)
			}
			fn()
		}()
		for !ready.Load() {
			runtime.Gosched()
		}
		runtime.ReadMemStats(&ms)
		release.Store(true)
		<-done
		stackWipeSPHook.Store(nil)
		if !seenBefore || !seenAfter {
			t.Fatalf("[%s] %s: missing stackWipeSPHook observation (before=%v after=%v)", tier, name, seenBefore, seenAfter)
		}
		if spBefore != spAfter {
			t.Fatalf("[%s] %s: stack split occurred between preGrowSoftwareStack (%#x) and wipeSoftwareStack (%#x)", tier, name, spBefore, spAfter)
		}
	}

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		checkFreshGoroutine(t, tier, "OrigamiDerive", func() {
			var out [128]byte
			OrigamiDerive(out[:], "OHQC-PREGROW", seed[:], coins[:16])
		})
		checkFreshGoroutine(t, tier, "OrigamiAONT", func() {
			var dst, m, pkd [32]byte
			var salt [16]byte
			_ = OrigamiAONT(dst[:], m[:], "OHQC-5", &pkd, &salt)
		})
		checkFreshGoroutine(t, tier, "OrigamiAONTInv", func() {
			var dst, mp, pkd [32]byte
			var salt [16]byte
			_ = OrigamiAONTInv(dst[:], mp[:], "OHQC-5", &pkd, &salt)
		})
		checkFreshGoroutine(t, tier, "KeyGenDerand5", func() {
			_, _ = KeyGenDerand5(&seed)
		})
		checkFreshGoroutine(t, tier, "ExpandSecretKey5", func() {
			s := ExpandSecretKey5(&dk5Seed)
			s.Close()
		})
		checkFreshGoroutine(t, tier, "PublicKey5.EncapsDerand", func() {
			_, _ = pk5.EncapsDerand(&coins)
		})
		checkFreshGoroutine(t, tier, "ExpandedSecretKey5.Decaps", func() {
			_, _ = sk5.Decaps(ct5[:])
		})
		checkFreshGoroutine(t, tier, "DecapsFromSeed5", func() {
			_, _ = DecapsFromSeed5(&dk5Seed, ct5[:])
		})
	}
}
