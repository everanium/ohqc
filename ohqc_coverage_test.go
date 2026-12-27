package ohqc

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPublicAPIWrappersAndEdgeCases(t *testing.T) {
	defer func() { _ = SetTier("auto") }()

	// 1. ParamSet metadata & invalid ParamSet branches
	for _, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
		if !ps.Valid() {
			t.Fatalf("%v should be valid", ps)
		}
		if ps.String() == "" || strings.HasPrefix(ps.String(), "ParamSet(") {
			t.Fatalf("unexpected String() = %q", ps.String())
		}
		if ps.PublicKeySize() <= 0 || ps.CiphertextSize() <= 0 || ps.CoinsSize() <= 0 || ps.MessageSize() <= 0 {
			t.Fatalf("unexpected sizes for %v", ps)
		}
		if ps.SecretKeySeedSize() != SecretKeySeedSize || ps.SharedSecretSize() != SharedSecretSize {
			t.Fatalf("unexpected seed/ss size for %v", ps)
		}
	}
	badPS := ParamSet(99)
	if badPS.Valid() || badPS.String() != "ParamSet(99)" {
		t.Fatalf("unexpected invalid ParamSet behavior: %v / %q", badPS.Valid(), badPS.String())
	}
	if badPS.PublicKeySize() != 0 || badPS.CiphertextSize() != 0 || badPS.CoinsSize() != 0 ||
		badPS.MessageSize() != 0 || badPS.SecretKeySeedSize() != 0 || badPS.SharedSecretSize() != 0 {
		t.Fatalf("invalid ParamSet sizes must be 0")
	}

	// 2. Tier dispatch, SetTierCode, applyEnvTier, and feature matrix branches
	origPCL, origAVX2, origAVX512, origARM := hasPCLMUL, hasAVX2, hasAVX512, hasARM64
	origCode := atomic.LoadInt32(&activeTierCode)
	defer func() {
		hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = origPCL, origAVX2, origAVX512, origARM
		atomic.StoreInt32(&activeTierCode, origCode)
		_ = SetTier("auto")
	}()

	for _, id := range []TierID{TierAuto, TierPureGo, TierPCLMUL, TierAVX2, TierAVX512, TierARM64, TierID(99)} {
		_ = SetTierCode(id)
	}

	// Exercise setTierLocked auto cascade and unsupported-feature guards
	hasAVX512, hasAVX2, hasPCLMUL, hasARM64 = false, true, true, false
	_ = SetTier("auto")
	if err := SetTier("avx512"); err == nil {
		t.Fatalf("expected avx512 error when disabled")
	}
	hasAVX2 = false
	_ = SetTier("auto")
	if err := SetTier("avx2"); err == nil {
		t.Fatalf("expected avx2 error when disabled")
	}
	hasPCLMUL = false
	_ = SetTier("auto")
	if err := SetTier("pclmul"); err == nil {
		t.Fatalf("expected pclmul error when disabled")
	}
	hasARM64 = true
	_ = SetTier("auto")
	_ = AvailableTiers()
	_ = Tier()
	_ = SetTier("arm64")
	hasARM64 = false
	_ = SetTier("auto")
	if err := SetTier("arm64"); err == nil {
		t.Fatalf("expected arm64 error when disabled")
	}
	hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = origPCL, origAVX2, origAVX512, origARM
	_ = SetTier("auto")

	t.Setenv("OHQC_FORCE_TIER", "purego")
	applyEnvTier()
	if Tier() != "purego" {
		t.Fatalf("expected purego from env, got %s", Tier())
	}
	t.Setenv("OHQC_FORCE_TIER", "invalid-tier-xyz")
	applyEnvTier()
	t.Setenv("OHQC_FORCE_TIER", "")
	_ = SetTier("auto")

	// 3. Strongly-typed OHQC-1, OHQC-3, OHQC-5 non-Into wrappers
	var seed [SecretKeySeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	pk1Raw, dk1 := KeyGenDerand1(&seed)
	pk1Parsed, err := ParsePublicKey1(pk1Raw[:])
	if err != nil {
		t.Fatalf("ParsePublicKey1: %v", err)
	}
	var coins1 [OHQC1CoinsSize]byte
	ct1d, ss1d := pk1Parsed.EncapsDerand(&coins1)
	ss1Seed, err := DecapsFromSeed1(&dk1, ct1d[:])
	if err != nil || ss1Seed != ss1d {
		t.Fatalf("DecapsFromSeed1 mismatch: %v", err)
	}
	sk1 := ExpandSecretKey1(&dk1)
	if !bytes.Equal(sk1.PublicKeyBytes(), pk1Raw[:]) {
		t.Fatalf("sk1.PublicKeyBytes mismatch")
	}
	sk1.Close()

	pk3Raw, dk3 := KeyGenDerand3(&seed)
	pk3Parsed, err := ParsePublicKey3(pk3Raw[:])
	if err != nil {
		t.Fatalf("ParsePublicKey3: %v", err)
	}
	var coins3 [OHQC3CoinsSize]byte
	ct3d, ss3d := pk3Parsed.EncapsDerand(&coins3)
	sk3 := ExpandSecretKey3(&dk3)
	if !bytes.Equal(sk3.PublicKeyBytes(), pk3Raw[:]) {
		t.Fatalf("sk3.PublicKeyBytes mismatch")
	}
	ss3Dec, err := sk3.Decaps(ct3d[:])
	if err != nil || ss3Dec != ss3d {
		t.Fatalf("sk3.Decaps mismatch: %v", err)
	}
	sk3.Close()

	pk5Raw, dk5 := KeyGenDerand5(&seed)
	sk5 := ExpandSecretKey5(&dk5)
	if !bytes.Equal(sk5.PublicKeyBytes(), pk5Raw[:]) {
		t.Fatalf("sk5.PublicKeyBytes mismatch")
	}
	sk5.Close()

	// 4. Polymorphic ParamSet API across OHQC1, OHQC3, OHQC5 + error branches
	for _, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
		pkBytes, dkBytes, err := KeyGenDerand(ps, seed[:])
		if err != nil {
			t.Fatalf("KeyGenDerand(%v): %v", ps, err)
		}
		pub, err := ParsePublicKey(ps, pkBytes)
		if err != nil {
			t.Fatalf("ParsePublicKey(%v): %v", ps, err)
		}
		if pub.ParamSet() != ps || !bytes.Equal(pub.Bytes(), pkBytes) {
			t.Fatalf("PublicKey metadata mismatch for %v", ps)
		}
		coins := make([]byte, ps.CoinsSize())
		ct, ss, err := pub.EncapsDerand(coins)
		if err != nil {
			t.Fatalf("pub.EncapsDerand(%v): %v", ps, err)
		}
		if _, _, err := pub.EncapsDerand(coins[:1]); err == nil {
			t.Fatalf("expected error on short coins for %v", ps)
		}

		ctR, ssR, err := Encaps(ps, pkBytes)
		if err != nil || len(ctR) != ps.CiphertextSize() || len(ssR) != SharedSecretSize {
			t.Fatalf("Encaps(%v): %v", ps, err)
		}

		sk, err := ExpandSecretKey(ps, dkBytes)
		if err != nil {
			t.Fatalf("ExpandSecretKey(%v): %v", ps, err)
		}
		if sk.ParamSet() != ps || !bytes.Equal(sk.PublicKey().Bytes(), pkBytes) {
			t.Fatalf("ExpandedSecretKey metadata mismatch for %v", ps)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil || !bytes.Equal(ssDec, ss) {
			t.Fatalf("sk.Decaps(%v) mismatch: %v", ps, err)
		}
		sk.Close()
	}

	// Polymorphic invalid-input guards
	var emptyPub PublicKey
	if emptyPub.Bytes() != nil {
		t.Fatalf("expected nil Bytes on zero PublicKey")
	}
	if _, _, err := emptyPub.Encaps(); err == nil {
		t.Fatalf("expected error on zero PublicKey.Encaps")
	}
	if _, _, err := emptyPub.EncapsDerand(nil); err == nil {
		t.Fatalf("expected error on zero PublicKey.EncapsDerand")
	}
	var emptySK ExpandedSecretKey
	if emptySK.PublicKey() != nil {
		t.Fatalf("expected nil PublicKey on zero ExpandedSecretKey")
	}
	if _, err := emptySK.Decaps(nil); err == nil {
		t.Fatalf("expected error on zero ExpandedSecretKey.Decaps")
	}
	if _, err := ParsePublicKey(badPS, nil); err == nil {
		t.Fatalf("expected error on ParsePublicKey(badPS)")
	}
	if _, err := ParsePublicKey(OHQC1, []byte{1}); err == nil {
		t.Fatalf("expected error on short ParsePublicKey(OHQC1)")
	}
	if _, err := ParsePublicKey(OHQC3, []byte{1}); err == nil {
		t.Fatalf("expected error on short ParsePublicKey(OHQC3)")
	}
	if _, err := ParsePublicKey(OHQC5, []byte{1}); err == nil {
		t.Fatalf("expected error on short ParsePublicKey(OHQC5)")
	}
	if _, err := ExpandSecretKey(OHQC1, []byte{1}); err == nil {
		t.Fatalf("expected error on short seed ExpandSecretKey")
	}
	if _, err := ExpandSecretKey(badPS, seed[:]); err == nil {
		t.Fatalf("expected error on badPS ExpandSecretKey")
	}
	if _, _, err := KeyGen(badPS); err == nil {
		t.Fatalf("expected error on KeyGen(badPS)")
	}
	if _, _, err := KeyGenDerand(badPS, seed[:]); err == nil {
		t.Fatalf("expected error on KeyGenDerand(badPS)")
	}
	if _, _, err := KeyGenDerand(OHQC1, []byte{1}); err == nil {
		t.Fatalf("expected error on short seed KeyGenDerand")
	}
	if _, _, err := Encaps(badPS, nil); err == nil {
		t.Fatalf("expected error on Encaps(badPS)")
	}
	if _, _, err := Encaps(OHQC1, []byte{1}); err == nil {
		t.Fatalf("expected error on short pk Encaps")
	}
	if _, _, err := EncapsDerand(badPS, nil, nil); err == nil {
		t.Fatalf("expected error on EncapsDerand(badPS)")
	}
	if _, _, err := EncapsDerand(OHQC1, []byte{1}, nil); err == nil {
		t.Fatalf("expected error on short pk EncapsDerand")
	}
	if _, _, err := EncapsDerand(OHQC1, pk1Raw[:], []byte{1}); err == nil {
		t.Fatalf("expected error on short coins EncapsDerand")
	}
	if _, err := DecapsFromSeed(badPS, nil, nil); err == nil {
		t.Fatalf("expected error on DecapsFromSeed(badPS)")
	}
	if _, err := DecapsFromSeed(OHQC1, []byte{1}, nil); err == nil {
		t.Fatalf("expected error on short seed DecapsFromSeed")
	}
	if _, err := DecapsFromSeed(OHQC1, seed[:], []byte{1}); err == nil {
		t.Fatalf("expected error on short ct DecapsFromSeed")
	}

	// 5. OrigamiDerive large transcript fallback, OrigamiAONT nil guards, and pure-Go polyMul edge lengths
	largeCtx := make([]byte, 20000)
	var out [32]byte
	OrigamiDerive(out[:], "test-large", seed[:], largeCtx)

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatalf("expected panic on >255B domainTag")
			}
		}()
		OrigamiDerive(out[:], strings.Repeat("d", 256), seed[:], nil)
	}()

	var pkDig [32]byte
	var salt [16]byte
	if err := OrigamiAONT(out[:16], out[:16], "OHQC-1", &pkDig, nil); err == nil {
		t.Fatalf("expected error on nil salt in OrigamiAONT")
	}
	if err := OrigamiAONTInv(out[:16], out[:16], "OHQC-1", &pkDig, nil); err == nil {
		t.Fatalf("expected error on nil salt in OrigamiAONTInv")
	}
	if err := origamiAONTInvBytes(out[:8], out[:16], []byte("OHQC-1"), &pkDig, salt[:]); err == nil {
		t.Fatalf("expected error on short dst in origamiAONTInvBytes")
	}

	// Exercise pure-Go polynomial multiplication sizes (<=16 schoolbook, power-of-2 Karatsuba, >960 heap fallback, r==0 cyclic reduce)
	for _, tc := range []struct{ w, n int }{{4, 256}, {7, 448}, {32, 2048}, {970, 62017}} {
		a := make([]uint64, tc.w)
		b := make([]uint64, tc.w)
		c := make([]uint64, tc.w)
		a[0], b[0] = 3, 5
		polyMulModPureGo(c, a, b, tc.w, tc.n)
		if c[0] != 15 {
			t.Fatalf("polyMulModPureGo(%d,%d) got c[0]=%d, want 15", tc.w, tc.n, c[0])
		}
	}

	// Exercise division-free Knuth Batcher sort across edge, non-power-of-two, duplicate, RS block, and OHQC-M weight lengths
	for _, n := range []int{0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 46, 56, 66, 67, 73, 75, 76, 90, 100, 101, 109, 114, 116, 131, 132, 141, 149, 150, 152} {
		arr := make([]uint32, n)
		st := uint32(0x9E3779B9) ^ uint32(n*257)
		for i := 0; i < n; i++ {
			st ^= st << 13
			st ^= st >> 17
			st ^= st << 5
			arr[i] = st % uint32(n/2+1)
		}
		batcherSortU32CT(arr)
		for i := 1; i < n; i++ {
			if arr[i-1] > arr[i] {
				t.Fatalf("batcherSortU32CT(n=%d) not sorted at %d: %d > %d", n, i, arr[i-1], arr[i])
			}
		}
		for i := 0; i < n; i++ {
			arr[i] = uint32(n - 1 - i)
		}
		batcherSortU32CT(arr)
		for i := 0; i < n; i++ {
			if arr[i] != uint32(i) {
				t.Fatalf("batcherSortU32CT(reverse n=%d) got arr[%d]=%d, want %d", n, i, arr[i], i)
			}
		}
	}
	if _, err := DecapsFromSeed1(&dk1, []byte{1}); err == nil {
		t.Fatalf("expected error on short ct in DecapsFromSeed1")
	}
	if _, err := DecapsFromSeed3(&dk3, []byte{1}); err == nil {
		t.Fatalf("expected error on short ct in DecapsFromSeed3")
	}
	if _, err := DecapsFromSeed5(&dk5, []byte{1}); err == nil {
		t.Fatalf("expected error on short ct in DecapsFromSeed5")
	}

	pk1R, dk1R, err := KeyGen1()
	if err != nil {
		t.Fatalf("KeyGen1: %v", err)
	}
	pub1R, err := ParsePublicKey1(pk1R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey1: %v", err)
	}
	ct1R, ss1R, err := pub1R.Encaps()
	if err != nil {
		t.Fatalf("pub1R.Encaps: %v", err)
	}
	ss1DecR, err := DecapsFromSeed1(&dk1R, ct1R[:])
	if err != nil || ss1DecR != ss1R {
		t.Fatalf("DecapsFromSeed1 roundtrip mismatch: %v", err)
	}

	pk3R, dk3R, err := KeyGen3()
	if err != nil {
		t.Fatalf("KeyGen3: %v", err)
	}
	pub3R, err := ParsePublicKey3(pk3R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey3: %v", err)
	}
	ct3R, ss3R, err := pub3R.Encaps()
	if err != nil {
		t.Fatalf("pub3R.Encaps: %v", err)
	}
	ss3DecR, err := DecapsFromSeed3(&dk3R, ct3R[:])
	if err != nil || ss3DecR != ss3R {
		t.Fatalf("DecapsFromSeed3 roundtrip mismatch: %v", err)
	}

	pk5R, dk5R, err := KeyGen5()
	if err != nil {
		t.Fatalf("KeyGen5: %v", err)
	}
	pub5R, err := ParsePublicKey5(pk5R[:])
	if err != nil {
		t.Fatalf("ParsePublicKey5: %v", err)
	}
	ct5R, ss5R, err := pub5R.Encaps()
	if err != nil {
		t.Fatalf("pub5R.Encaps: %v", err)
	}
	ss5DecR, err := DecapsFromSeed5(&dk5R, ct5R[:])
	if err != nil || ss5DecR != ss5R {
		t.Fatalf("DecapsFromSeed5 roundtrip mismatch: %v", err)
	}

	for _, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
		pkP, dkP, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("KeyGen(%v): %v", ps, err)
		}
		pubP, err := ParsePublicKey(ps, pkP)
		if err != nil {
			t.Fatalf("ParsePublicKey(%v): %v", ps, err)
		}
		ctP, ssP, err := pubP.Encaps()
		if err != nil {
			t.Fatalf("pubP.Encaps(%v): %v", ps, err)
		}
		ssDecP, err := DecapsFromSeed(ps, dkP, ctP)
		if err != nil || !bytes.Equal(ssDecP, ssP) {
			t.Fatalf("DecapsFromSeed(%v) roundtrip mismatch: %v", ps, err)
		}
	}
}
