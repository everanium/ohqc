package ohqc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"math/bits"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
)

var raceEnabled = func() bool {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-race" && s.Value == "true" {
				return true
			}
		}
	}
	return false
}()

func TestVersionAndConstants(t *testing.T) {
	if Version != "0.2.0" || VersionMajor != 0 || VersionMinor != 2 || VersionPatch != 0 {
		t.Fatalf("unexpected version %s (%d.%d.%d)", Version, VersionMajor, VersionMinor, VersionPatch)
	}
	if SecretKeySeedSize != 32 || SharedSecretSize != 32 || SaltSize != 16 {
		t.Fatalf("unexpected common sizes: %d, %d, %d", SecretKeySeedSize, SharedSecretSize, SaltSize)
	}
	if OHQC1PublicKeySize != 2241 || OHQC1CiphertextSize != 4433 || OHQC1CoinsSize != 32 || OHQC1MessageSize != 16 {
		t.Fatalf("unexpected OHQC-1 sizes")
	}
	if OHQC3PublicKeySize != 4514 || OHQC3CiphertextSize != 8978 || OHQC3CoinsSize != 40 || OHQC3MessageSize != 24 {
		t.Fatalf("unexpected OHQC-3 sizes")
	}
	if OHQC5PublicKeySize != 7237 || OHQC5CiphertextSize != 14421 || OHQC5CoinsSize != 48 || OHQC5MessageSize != 32 {
		t.Fatalf("unexpected OHQC-5 sizes")
	}
	if OHQC1Omega != 73 || OHQC1OmegaR != 76 || OHQC1OmegaE != 76 {
		t.Fatalf("unexpected OHQC-1 weights: %d, %d, %d", OHQC1Omega, OHQC1OmegaR, OHQC1OmegaE)
	}
	if OHQC3Omega != 109 || OHQC3OmegaR != 116 || OHQC3OmegaE != 116 {
		t.Fatalf("unexpected OHQC-3 weights: %d, %d, %d", OHQC3Omega, OHQC3OmegaR, OHQC3OmegaE)
	}
	if OHQC5Omega != 141 || OHQC5OmegaR != 152 || OHQC5OmegaE != 152 {
		t.Fatalf("unexpected OHQC-5 weights: %d, %d, %d", OHQC5Omega, OHQC5OmegaR, OHQC5OmegaE)
	}
	for _, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
		if !ps.Valid() || ps.SecretKeySeedSize() != 32 || ps.SharedSecretSize() != 32 {
			t.Fatalf("invalid ParamSet metadata for %v", ps)
		}
	}
	if ParamSet(99).Valid() || ParamSet(99).PublicKeySize() != 0 || ParamSet(99).CiphertextSize() != 0 ||
		ParamSet(99).CoinsSize() != 0 || ParamSet(99).MessageSize() != 0 ||
		ParamSet(99).SecretKeySeedSize() != 0 || ParamSet(99).SharedSecretSize() != 0 {
		t.Fatal("expected invalid ParamSet(99) metadata to return false/0")
	}
}

func TestOrigamiConstantsAndRSGeneratorsDerivation(t *testing.T) {
	// Verify roundConst, tstepConst, tau1D, tauPair match SHAKE256("OHQC-ORIGAMI-CONSTANTS-V1")
	const bufLen = (origamiRounds*8*3 + origamiRounds) * 8
	var buf [bufLen]byte
	shake256Into(buf[:], []byte("OHQC-ORIGAMI-CONSTANTS-V1"))
	off := 0
	for i := 0; i < origamiRounds*8; i++ {
		rc := binary.LittleEndian.Uint64(buf[off : off+8])
		off += 8
		tc := binary.LittleEndian.Uint64(buf[off:off+8]) | 5
		off += 8
		t1 := (binary.LittleEndian.Uint64(buf[off:off+8]) & 0x3fffffffffffffff) | 0x4000000000000000
		off += 8
		if roundConst[i] != rc || tstepConst[i] != tc || tau1D[i] != t1 {
			t.Fatalf("origami constant mismatch at index %d", i)
		}
	}
	for r := 0; r < origamiRounds; r++ {
		tp := (binary.LittleEndian.Uint64(buf[off:off+8]) & 0x3fffffffffffffff) | 0x4000000000000000
		off += 8
		if tauPair[r] != tp {
			t.Fatalf("tauPair mismatch at round %d", r)
		}
	}

	// Verify RS generator polynomials g(X) = prod_(j=1..2*delta) (X + 0x03^j)
	checkGen := func(delta int, want []byte) {
		g := []byte{1}
		root := byte(1)
		for j := 1; j <= 2*delta; j++ {
			root = GF256Mul(root, 0x03)
			ng := make([]byte, len(g)+1)
			for i, c := range g {
				ng[i] ^= GF256Mul(c, root)
				ng[i+1] ^= c
			}
			g = ng
		}
		if !bytes.Equal(g, want) {
			t.Fatalf("RS generator mismatch for delta=%d: got %x, want %x", delta, g, want)
		}
	}
	checkGen(15, rsGen15[:])
	checkGen(16, rsGen16[:])
	checkGen(29, rsGen29[:])
}

func TestTierControlAndSelfTest(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()
	if len(tiers) == 0 || tiers[0] != "purego" {
		t.Fatalf("AvailableTiers() must begin with purego, got %v", tiers)
	}

	if err := SetTier("nonexistent-tier"); err == nil {
		t.Fatal("expected error for unknown tier")
	}
	if err := SetTierCode(TierID(999)); err == nil {
		t.Fatal("expected error for unknown TierID")
	}

	for _, alias := range []string{"purego", "purec", "scalar", "gpr"} {
		if err := SetTier(alias); err != nil || Tier() != "purego" || TierCode() != TierPureGo {
			t.Fatalf("SetTier(%q) failed: tier=%s err=%v", alias, Tier(), err)
		}
	}
	if UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() must be false in purego tier")
	}

	for _, tier := range tiers {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		if got := Tier(); got != tier {
			t.Fatalf("Tier() = %s, want %s", got, tier)
		}
		if err := SelfTest(); err != nil {
			t.Fatalf("[%s] SelfTest() failed: %v", tier, err)
		}
	}

	if err := SetTierCode(TierAuto); err != nil {
		t.Fatalf("SetTierCode(TierAuto): %v", err)
	}
	if (hasPCLMUL || hasAVX2 || hasAVX512 || hasARM64) && !UseHardwareAcceleration() {
		t.Fatal("UseHardwareAcceleration() must be true when hardware tier is active")
	}
}

type kemKATVector struct {
	index           int
	dkSeedHex       string
	coinsHex        string
	pkSHA256        string
	pkHead32Hex     string
	pkTail16Hex     string
	ctSHA256        string
	ctHead32Hex     string
	ctTail16Hex     string
	ssHex           string
	ssTamperUHex    string
	ssNonCanonUHex  string
	ssTamperSaltHex string
}

var embeddedKEMKATs = map[ParamSet][]kemKATVector{
	OHQC1: {
		{
			index:           0,
			dkSeedHex:       "d848685473143a1922e2467bf1ea79144f77f7c41a666be2446875f6c455800f",
			coinsHex:        "528d04971565572b81a75a2b783da4f5715df198763935e2409c41671b9d65b7",
			pkSHA256:        "1e8956351f163644b4d0a2d0f9e1d9a5c92219a08edbb031a6638042141e5c23",
			pkHead32Hex:     "c5604fa13dc5a08abda09155530dc7d7a3c528534760b08ea82e176670234869",
			pkTail16Hex:     "84bf6f6ade7df104dc1e15a344f74510",
			ctSHA256:        "c597d87e1dbbc25c2e0a391233231384e03b82d6c5ef5e7cfd9c5886c14b7e89",
			ctHead32Hex:     "0a70daf862b9d05c15d077277da33474a3e80c6dcdcd150cecf255c848bd5504",
			ctTail16Hex:     "715df198763935e2409c41671b9d65b7",
			ssHex:           "8bf9b4c2ddb6f0747e2ddcbacdeab52fb29277f9c1915186f3a42933d160b53c",
			ssTamperUHex:    "0b9bba759bca00260b4233efd52258ba73cd19d812d79e4faf4b793e314594a8",
			ssNonCanonUHex:  "a62541577154e32b5c90a57a0a5514e00f799d6f82b4c8c170b5fdd9b97a5f94",
			ssTamperSaltHex: "9d3ed2dc9d1add4e66905dd799b288ac59439de21e97b124eb39148261e5533c",
		},
		{
			index:           1,
			dkSeedHex:       "82b669728595fea794b4a217208a7bf67fd02efb24c51769d92a090d28e0c73c",
			coinsHex:        "f91c8083291b7c2100087b1954d6a4a1d181dccd0d31d9a96abdbbb9f937e9e3",
			pkSHA256:        "90a314376af6a0d898f7952a3505137cfb863bbc3ef2f03a740203c5bf9a516f",
			pkHead32Hex:     "9b060342790f6f420d549c89ba2e6749832605312d72f14877f1c49ced727440",
			pkTail16Hex:     "abc4a246414801a0d64fe6846a9ce406",
			ctSHA256:        "1e72b0e025889bdf1f58a6525af9edc82552e90c751d065e145a0cf4be293e49",
			ctHead32Hex:     "bbc5c38a4c23aa2adc186ec9741959089402c675390f0d998eee04a2bbfb4593",
			ctTail16Hex:     "d181dccd0d31d9a96abdbbb9f937e9e3",
			ssHex:           "3d0c5cb55e621cc0049dc472ec021907db0dfc46d2ea7550af44699d5577599f",
			ssTamperUHex:    "2652bf35f1dcfac6507ab4aa968ff57d75ada156de309b532b7767d354d4c7ed",
			ssNonCanonUHex:  "7b70f0a560336fafe95e969ec1b1a34799a017ff8013df8f9ef967da27586599",
			ssTamperSaltHex: "bed1006c12bb4d822b3dc3b0365a78e5bcd4d3f5005221b4654e30276426fc4b",
		},
	},
	OHQC3: {
		{
			index:           0,
			dkSeedHex:       "32106fe12d3df4ecf128f30eb841f80a0ca7e24b90974d425efc8334b70beefe",
			coinsHex:        "8241ccf3d177a33423bf79285d3b690fb87c05d88ddf973a4569fcba8c64c45a5896587a97edbbea",
			pkSHA256:        "e95cf9f83ca14358f92ba4c98f4a7c8032d12879cc59a104621e20dc6fdcb92e",
			pkHead32Hex:     "eb6daa7250298987bbdab4d3f30788f552f11555121bf7fa82b1de7f28ccac10",
			pkTail16Hex:     "fca42815e55019fa3762ea2e31c2dd00",
			ctSHA256:        "919ca443b2efa5b3ed32d886adf450fa689ce9457b9ae26e652eba9c0b00001b",
			ctHead32Hex:     "2e6e94aed5fea656610036fdbd2f466c36169b00aa518af7f453167efe859720",
			ctTail16Hex:     "4569fcba8c64c45a5896587a97edbbea",
			ssHex:           "d4780a48c87be192e74f17c9ef8359b5a000020e051ba0c09801678ed9c6eb65",
			ssTamperUHex:    "b81bbd355eff733a533e2509d7ef0457d09596f6f29ba4853a1d1b6c2b7827e0",
			ssNonCanonUHex:  "6714eeea3f38c29a0c48660d44ea29d3fbca53fa46297616f9277f7403f6a54f",
			ssTamperSaltHex: "359686772d289f42abdf1d042d3ca111c391ba354e365fd4ed53cb127951ea45",
		},
		{
			index:           1,
			dkSeedHex:       "c6052e1bcd00bb57fc5d695094b16ebed29be3d2cb679f53f1bf638e09bcd898",
			coinsHex:        "77e45db87a7113bfbc20d17aa25667691fe3011d0abc7f41a751d15ff9d0d484b89a86ef99d2555b",
			pkSHA256:        "db593a3733e9d6278634406e774ea0e4f3b8a5ef9773cb0c6ca8e2afbd6fb4fc",
			pkHead32Hex:     "6238e2e12c883189507c07cf5e0f24afae302a64a5943ff1ea6e3a763e70f4e6",
			pkTail16Hex:     "000620a5a8f233f32231fcdf8c318500",
			ctSHA256:        "f10c6e61272b1b77ff9e360a1dbc523d5d80537eb6266dc6ec30711ece335673",
			ctHead32Hex:     "5030f1ece6d4a038825306de8df59b46ef38c3aabe99873a2423be871310791d",
			ctTail16Hex:     "a751d15ff9d0d484b89a86ef99d2555b",
			ssHex:           "b6be0dad4df9d313f3df6988289dca1fa5bad9070536793648c78e3382bcfe65",
			ssTamperUHex:    "e57b5b2f0b4725299ca67f74be4e16f67173f40f1d486eb73971b2f366bf6523",
			ssNonCanonUHex:  "d7262f962b3d4e74cdbdee569e73cd420d1c2de94358865441fe3196c9d5e5f7",
			ssTamperSaltHex: "69c4ae96a568c77d22651b90d2a721054237dbf6da6f9b6733120c2549a7ac07",
		},
	},
	OHQC5: {
		{
			index:           0,
			dkSeedHex:       "738ced9be9d82c3df843fec91dddb319c02168d674078af10c9dd29ad2eb5bbe",
			coinsHex:        "ff052b2dedd9909af2d3d004a8ff4229bbec16253fb51a5a1d7e7fd5f7e735f73bf664121e222be9536a204f089c3c0b",
			pkSHA256:        "e39a96e81ee5da39f6c4eba4eb252242f327faa51b2d95fc135ed2811f7521da",
			pkHead32Hex:     "5bab3efb3b2db58325e16eab8cdf732b636b61528e5e4ad12d95edf9f4264bcf",
			pkTail16Hex:     "c42d1432536e72a6ea209dc52de18c18",
			ctSHA256:        "11b27d073e164cc3934fe62f9168aef0a4b8deb70b3f44a6178e3df8fb26bc09",
			ctHead32Hex:     "60d37272695a7cacb21eb4fa13313639e5b3da0b97407006de58bfbb7d058c99",
			ctTail16Hex:     "3bf664121e222be9536a204f089c3c0b",
			ssHex:           "65245ecf4f10fc41b75142d81190319f50271a0aef67ca2d6fa3f51d25e2913a",
			ssTamperUHex:    "60015cc3bf8d589116880482b422a90dd2b4d6da38768f4de384d9c6fee36897",
			ssNonCanonUHex:  "3cf6103cc68b461251ef542640df41164fbb8defe4e1d34cbfae90db845932a9",
			ssTamperSaltHex: "c47a0bc642836a2ffaa5e1f450be0695bf71297341f6c540f1e6268d1327f7ea",
		},
		{
			index:           1,
			dkSeedHex:       "47b3e3994927cee515d9353273575ad25642552e79d5ad4ba038be5b6499b110",
			coinsHex:        "b5f6a395571d4d7c7ecfd2b10b24169364d8491ad32e7857cf63314d0116ac074fe9511eabf42c472edb21d50321c4f8",
			pkSHA256:        "f85888b16fead7c75548dc4694d3f8268e13acb43ec074615bbf4cb891066d86",
			pkHead32Hex:     "b12454ea0d40d816c91f8e525bfe73351adb8a7c16b5e56534571d7196a7dc84",
			pkTail16Hex:     "4623ae50c1c934378d0991f2df16de0f",
			ctSHA256:        "821a00d12407f328737ff87968ff487d78be47a14385ce0aae452f4f89618dad",
			ctHead32Hex:     "9c36ac0873bbe2eebd839fb8f16f39126a3f95286d328a05570141348d3a5684",
			ctTail16Hex:     "4fe9511eabf42c472edb21d50321c4f8",
			ssHex:           "388e2bbb902352ccf8ffb1b0904657cb6926655163f1bb8db18012dcf5148826",
			ssTamperUHex:    "c5b97ab24e8da8574370ca2f7640d259b14d99629b749b58edbc7ad55cb19dcd",
			ssNonCanonUHex:  "c13670a71e8390937839895f5c3fb1c14ceb08dbd4ed739ecf521b2117d21346",
			ssTamperSaltHex: "10c3eb00d8535062c9c1021464e2ad0ef5cafabdab8c92aac5915fec2aa70be0",
		},
	},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestCanonicalKATVectorsAcrossTiers(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	wantDrvSeed := mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	wantDrvCtx := mustHex(t, "6465666768696a6b6c6d6e6f70717273")
	wantDrvOut := mustHex(t, "02eb4a41a831cbbf254edbd7a8c0555143f68418490b4b190d70326165f7c9fa1244966f08e876cd0705815bff23a769df6cfd3fb6dd3561737fb2b63d50623f")

	for _, tier := range AvailableTiers() {
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}

			// 1. OrigamiPermute512 KAT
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
				t.Fatalf("[%s] OrigamiPermute512 KAT mismatch: got %#x", tier, st)
			}
			OrigamiPermute512Inv(&st)
			if st != stIn {
				t.Fatalf("[%s] OrigamiPermute512Inv mismatch: got %#x", tier, st)
			}

			// 2. OrigamiDerive KAT
			gotDrv := make([]byte, 64)
			OrigamiDerive(gotDrv, "OHQC-KAT-DOM", wantDrvSeed, wantDrvCtx)
			if !bytes.Equal(gotDrv, wantDrvOut) {
				t.Fatalf("[%s] OrigamiDerive KAT mismatch:\n got: %x\nwant: %x", tier, gotDrv, wantDrvOut)
			}

			// 3. KEM KAT vectors for OHQC-1, OHQC-3, OHQC-5
			for _, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
				spec, _ := getSpec(ps)
				for _, v := range embeddedKEMKATs[ps] {
					dkSeed := mustHex(t, v.dkSeedHex)
					coins := mustHex(t, v.coinsHex)
					wantSS := mustHex(t, v.ssHex)
					wantTamperU := mustHex(t, v.ssTamperUHex)
					wantNonCanonU := mustHex(t, v.ssNonCanonUHex)
					wantTamperSalt := mustHex(t, v.ssTamperSaltHex)

					pkBytes, gotDK, err := KeyGenDerand(ps, dkSeed)
					if err != nil {
						t.Fatalf("[%s] %s #%d KeyGenDerand: %v", tier, ps, v.index, err)
					}
					if !bytes.Equal(gotDK, dkSeed) {
						t.Fatalf("[%s] %s #%d dkSeed mismatch", tier, ps, v.index)
					}
					if gotHash := sha256Hex(pkBytes); gotHash != v.pkSHA256 {
						t.Fatalf("[%s] %s #%d pk SHA-256 = %s, want %s", tier, ps, v.index, gotHash, v.pkSHA256)
					}
					if hex.EncodeToString(pkBytes[:32]) != v.pkHead32Hex {
						t.Fatalf("[%s] %s #%d pk head32 mismatch", tier, ps, v.index)
					}
					if hex.EncodeToString(pkBytes[len(pkBytes)-16:]) != v.pkTail16Hex {
						t.Fatalf("[%s] %s #%d pk tail16 mismatch", tier, ps, v.index)
					}

					ctBytes, ssEnc, err := EncapsDerand(ps, pkBytes, coins)
					if err != nil {
						t.Fatalf("[%s] %s #%d EncapsDerand: %v", tier, ps, v.index, err)
					}
					if gotHash := sha256Hex(ctBytes); gotHash != v.ctSHA256 {
						t.Fatalf("[%s] %s #%d ct SHA-256 = %s, want %s", tier, ps, v.index, gotHash, v.ctSHA256)
					}
					if hex.EncodeToString(ctBytes[:32]) != v.ctHead32Hex {
						t.Fatalf("[%s] %s #%d ct head32 mismatch", tier, ps, v.index)
					}
					if hex.EncodeToString(ctBytes[len(ctBytes)-16:]) != v.ctTail16Hex {
						t.Fatalf("[%s] %s #%d ct tail16 mismatch", tier, ps, v.index)
					}
					if !bytes.Equal(ssEnc, wantSS) {
						t.Fatalf("[%s] %s #%d ssEnc = %x, want %x", tier, ps, v.index, ssEnc, wantSS)
					}

					sk, err := ExpandSecretKey(ps, dkSeed)
					if err != nil {
						t.Fatalf("[%s] %s #%d ExpandSecretKey: %v", tier, ps, v.index, err)
					}
					ssDec, err := sk.Decaps(ctBytes)
					if err != nil || !bytes.Equal(ssDec, wantSS) {
						t.Fatalf("[%s] %s #%d Decaps = %x (err=%v), want %x", tier, ps, v.index, ssDec, err, wantSS)
					}

					ssFromSeed, err := DecapsFromSeed(ps, dkSeed, ctBytes)
					if err != nil || !bytes.Equal(ssFromSeed, wantSS) {
						t.Fatalf("[%s] %s #%d DecapsFromSeed = %x (err=%v), want %x", tier, ps, v.index, ssFromSeed, err, wantSS)
					}

					// Tamper 1: flip bit 0 of u
					ctTamperU := append([]byte(nil), ctBytes...)
					ctTamperU[0] ^= 0x01
					ssGot, err := sk.Decaps(ctTamperU)
					if err != nil || !bytes.Equal(ssGot, wantTamperU) {
						t.Fatalf("[%s] %s #%d tamper u: got %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantTamperU)
					}

					// Tamper 2: non-canonical bit 0x80 in last byte of u
					ctNonCanon := append([]byte(nil), ctBytes...)
					ctNonCanon[spec.uBytes-1] ^= 0x80
					ssGot, err = sk.Decaps(ctNonCanon)
					if err != nil || !bytes.Equal(ssGot, wantNonCanonU) {
						t.Fatalf("[%s] %s #%d non-canonical u: got %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantNonCanonU)
					}

					// Tamper 3: flip bit 0 of last byte of salt
					ctTamperSalt := append([]byte(nil), ctBytes...)
					ctTamperSalt[len(ctTamperSalt)-1] ^= 0x01
					ssGot, err = sk.Decaps(ctTamperSalt)
					if err != nil || !bytes.Equal(ssGot, wantTamperSalt) {
						t.Fatalf("[%s] %s #%d tamper salt: got %x (err=%v), want %x", tier, ps, v.index, ssGot, err, wantTamperSalt)
					}

					sk.Close()
				}
			}
		})
	}
}

// polyMulReferenceSchoolbook computes exact carry-less multiplication mod (X^n - 1)
// bit-by-bit as an independent mathematical oracle verifying zero overflow.
func polyMulReferenceSchoolbook(a, b []uint64, wCount, nBits int) []uint64 {
	prod := make([]uint64, 2*wCount)
	for bi := 0; bi < nBits; bi++ {
		if ((b[bi>>6] >> uint(bi&63)) & 1) == 0 {
			continue
		}
		wordShift := bi >> 6
		bitShift := uint(bi & 63)
		if bitShift == 0 {
			for i := 0; i < wCount; i++ {
				prod[i+wordShift] ^= a[i]
			}
		} else {
			for i := 0; i < wCount; i++ {
				prod[i+wordShift] ^= a[i] << bitShift
				prod[i+wordShift+1] ^= a[i] >> (64 - bitShift)
			}
		}
	}
	out := make([]uint64, wCount)
	cyclicReduceModXnMinus1(out, prod, wCount, nBits)
	return out
}

func TestPolyMulModFullDegreeNoOverflow(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		for _, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
			spec, _ := getSpec(ps)
			a := make([]uint64, spec.w)
			b := make([]uint64, spec.w)
			// Test 1: All-ones full-degree polynomials (worst-case degree 2n - 2 and dense carries)
			for i := 0; i < spec.w; i++ {
				a[i] = 0xffffffffffffffff
				b[i] = 0xffffffffffffffff
			}
			a[spec.w-1] &= spec.topMask
			b[spec.w-1] &= spec.topMask

			got := make([]uint64, spec.w)
			dispatchPolyMulMod(got, a, b, spec.w, spec.n)
			want := polyMulReferenceSchoolbook(a, b, spec.w, spec.n)
			for i := 0; i < spec.w; i++ {
				if got[i] != want[i] {
					t.Fatalf("[%s] %s all-ones polyMul mismatch at word %d: got %#x, want %#x", tier, ps, i, got[i], want[i])
				}
			}

			// Test 2: Pseudorandom dense full-degree polynomials with top bit (n - 1) forced to 1
			var rawA, rawB [7208]byte
			shake256Into(rawA[:spec.w*8], []byte("POLY-TEST-A"), spec.nameBytes)
			shake256Into(rawB[:spec.w*8], []byte("POLY-TEST-B"), spec.nameBytes)
			for i := 0; i < spec.w; i++ {
				a[i] = binary.LittleEndian.Uint64(rawA[i*8 : i*8+8])
				b[i] = binary.LittleEndian.Uint64(rawB[i*8 : i*8+8])
			}
			a[spec.w-1] = (a[spec.w-1] & spec.topMask) | (uint64(1) << (spec.topBits - 1))
			b[spec.w-1] = (b[spec.w-1] & spec.topMask) | (uint64(1) << (spec.topBits - 1))

			dispatchPolyMulMod(got, a, b, spec.w, spec.n)
			want = polyMulReferenceSchoolbook(a, b, spec.w, spec.n)
			for i := 0; i < spec.w; i++ {
				if got[i] != want[i] {
					t.Fatalf("[%s] %s dense random polyMul mismatch at word %d: got %#x, want %#x", tier, ps, i, got[i], want[i])
				}
			}
		}
	}
}

func TestStrictCanonicalityTampersAndRSFailure(t *testing.T) {
	for _, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
		spec, _ := getSpec(ps)
		pkBytes, dkSeed, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("%s KeyGen: %v", ps, err)
		}

		// 1. Every unused high bit in pkBytes[last] MUST be rejected by ParsePublicKey and Encaps
		for bit := uint(spec.n & 7); bit < 8; bit++ {
			badPK := append([]byte(nil), pkBytes...)
			badPK[len(badPK)-1] ^= byte(1 << bit)
			if _, err := ParsePublicKey(ps, badPK); err != ErrInvalidPublicKey {
				t.Fatalf("%s non-canonical pk bit %d: got err=%v, want ErrInvalidPublicKey", ps, bit, err)
			}
			if _, _, err := Encaps(ps, badPK); err != ErrInvalidPublicKey {
				t.Fatalf("%s Encaps on non-canonical pk bit %d: got err=%v, want ErrInvalidPublicKey", ps, bit, err)
			}
		}

		// Wrong lengths
		if _, err := ParsePublicKey(ps, pkBytes[:len(pkBytes)-1]); err != ErrInvalidPublicKey {
			t.Fatalf("%s truncated pk not rejected: %v", ps, err)
		}

		sk, err := ExpandSecretKey(ps, dkSeed)
		if err != nil {
			t.Fatalf("%s ExpandSecretKey: %v", ps, err)
		}
		ct, ss, err := sk.PublicKey().Encaps()
		if err != nil {
			t.Fatalf("%s Encaps: %v", ps, err)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil || !bytes.Equal(ssDec, ss) {
			t.Fatalf("%s clean Decaps mismatch", ps)
		}

		// Wrong ct length
		if _, err := sk.Decaps(ct[:len(ct)-1]); err != ErrInvalidCiphertext {
			t.Fatalf("%s truncated ct should return ErrInvalidCiphertext, got %v", ps, err)
		}

		// 2. Every unused high bit in uRaw[uBytes-1] triggers implicit rejection
		for bit := uint(spec.n & 7); bit < 8; bit++ {
			badCT := append([]byte(nil), ct...)
			badCT[spec.uBytes-1] ^= byte(1 << bit)
			rejSS, err := sk.Decaps(badCT)
			if err != nil {
				t.Fatalf("%s non-canonical ct bit %d returned error %v", ps, bit, err)
			}
			if bytes.Equal(rejSS, ss) {
				t.Fatalf("%s non-canonical ct bit %d collided with real shared secret", ps, bit)
			}
		}

		// 3. Bit-flip in v triggers implicit rejection
		badV := append([]byte(nil), ct...)
		badV[spec.uBytes+7] ^= 0xff
		badV[spec.uBytes+8] ^= 0xff
		// Flip an entire RM block so the decoded RS codeword changes and FO re-encrypt mismatches v
		for bIdx := 0; bIdx < spec.mDup*16; bIdx++ {
			badV[spec.uBytes+bIdx] ^= 0xff
		}
		rejV, err := sk.Decaps(badV)
		if err != nil || bytes.Equal(rejV, ss) {
			t.Fatalf("%s tampered v failed implicit rejection", ps)
		}

		// Even a single bit flip in v (which RS+RM corrects back to m!) MUST be rejected by FO re-encryption check!
		singleBitV := append([]byte(nil), ct...)
		singleBitV[spec.uBytes] ^= 0x01
		rejSingleV, err := sk.Decaps(singleBitV)
		if err != nil || bytes.Equal(rejSingleV, ss) {
			t.Fatalf("%s single-bit tampered v was NOT rejected by FO re-encryption!", ps)
		}

		// 4. Corrupt > delta RS symbols directly (testing rsOk == 0 path)
		corruptRSCT := append([]byte(nil), ct...)
		for sym := 0; sym <= spec.delta+2; sym++ {
			base := spec.uBytes + sym*spec.mDup*16
			for bIdx := 0; bIdx < spec.mDup*16; bIdx++ {
				corruptRSCT[base+bIdx] ^= 0xff
			}
		}
		rejRS, err := sk.Decaps(corruptRSCT)
		if err != nil || bytes.Equal(rejRS, ss) {
			t.Fatalf("%s >delta RS corruption failed implicit rejection", ps)
		}

		// 5. Direct RS decoder test: <= delta errors succeed (1), > delta errors fail or do not collide
		msg := make([]byte, spec.k)
		for i := range msg {
			msg[i] = byte(0x51 + i*7)
		}
		cw := make([]byte, spec.n1)
		dispatchRSEncode(cw, msg, spec.n1, spec.k, spec.delta, spec.rsGen)
		rx := append([]byte(nil), cw...)
		for e := 0; e < spec.delta; e++ {
			rx[e] ^= byte(0xA5 + e)
		}
		decMsg := make([]byte, spec.k)
		if ok := dispatchRSDecodeCT(decMsg, rx, spec.n1, spec.k, spec.delta); ok != 1 || !bytes.Equal(decMsg, msg) {
			t.Fatalf("%s RSDecodeCT failed at exact delta=%d errors (ok=%d)", ps, spec.delta, ok)
		}
		rxTooMany := append([]byte(nil), cw...)
		for e := 0; e <= spec.delta+1; e++ {
			rxTooMany[spec.n1-1-e] ^= byte(0x3C + 3*e)
		}
		if ok := dispatchRSDecodeCT(decMsg, rxTooMany, spec.n1, spec.k, spec.delta); ok != 0 {
			t.Fatalf("%s RSDecodeCT returned ok=1 with %d (> delta=%d) errors", ps, spec.delta+2, spec.delta)
		}

		sk.Close()
		if _, err := sk.Decaps(ct); err != ErrClosed {
			t.Fatalf("%s Decaps after Close() returned %v, want ErrClosed", ps, err)
		}
	}
}

func TestUnconditionalFOReencryptionInvariant(t *testing.T) {
	countReencrypts.Store(true)
	defer countReencrypts.Store(false)

	for _, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
		spec, _ := getSpec(ps)
		_, dkSeed, err := KeyGen(ps)
		if err != nil {
			t.Fatalf("%s KeyGen: %v", ps, err)
		}
		sk, err := ExpandSecretKey(ps, dkSeed)
		if err != nil {
			t.Fatalf("%s ExpandSecretKey: %v", ps, err)
		}
		ctValid, _, err := sk.PublicKey().Encaps()
		if err != nil {
			t.Fatalf("%s Encaps: %v", ps, err)
		}

		ctU := append([]byte(nil), ctValid...)
		ctU[0] ^= 0x01

		ctNonCanon := append([]byte(nil), ctValid...)
		ctNonCanon[spec.uBytes-1] ^= spec.unusedMask

		ctSingleV := append([]byte(nil), ctValid...)
		ctSingleV[spec.uBytes] ^= 0x01

		ctCorruptRS := append([]byte(nil), ctValid...)
		for i := 0; i < spec.vBytes; i++ {
			ctCorruptRS[spec.uBytes+i] ^= byte(0x5A + (i & 0xFF))
		}

		ctSalt := append([]byte(nil), ctValid...)
		ctSalt[len(ctSalt)-1] ^= 0x80

		cases := []struct {
			name string
			ct   []byte
		}{
			{"valid", ctValid},
			{"tamper_u", ctU},
			{"noncanon_u", ctNonCanon},
			{"single_bit_v", ctSingleV},
			{"corrupt_rs_v", ctCorruptRS},
			{"tamper_salt", ctSalt},
		}

		for _, tc := range cases {
			before := reencryptCalls.Load()
			if _, err := sk.Decaps(tc.ct); err != nil {
				t.Fatalf("%s/%s Decaps error: %v", ps, tc.name, err)
			}
			deltaCalls := reencryptCalls.Load() - before
			if deltaCalls != 1 {
				t.Fatalf("%s/%s executed %d re-encryptions, want unconditionally 1", ps, tc.name, deltaCalls)
			}
		}
		sk.Close()
	}
}

func TestOrigamiAONTBijectionAndAvalanche(t *testing.T) {
	var pkDig [32]byte
	var salt [16]byte
	_, _ = rand.Read(pkDig[:])
	_, _ = rand.Read(salt[:])

	if err := OrigamiAONT(make([]byte, 16), make([]byte, 15), "OHQC-1", &pkDig, &salt); err != ErrInvalidAONTInput {
		t.Fatalf("expected ErrInvalidAONTInput on bad length, got %v", err)
	}
	if err := OrigamiAONT(make([]byte, 8), make([]byte, 16), "OHQC-1", &pkDig, &salt); err != ErrInvalidAONTInput {
		t.Fatalf("expected ErrInvalidAONTInput on short dst, got %v", err)
	}
	if err := OrigamiAONT(make([]byte, 16), make([]byte, 16), "OHQC-1", nil, &salt); err != ErrInvalidAONTInput {
		t.Fatalf("expected ErrInvalidAONTInput on nil pkDigest, got %v", err)
	}
	if err := OrigamiAONTInv(make([]byte, 16), make([]byte, 16), "OHQC-1", &pkDig, nil); err != ErrInvalidAONTInput {
		t.Fatalf("expected ErrInvalidAONTInput on nil salt, got %v", err)
	}

	for _, tc := range []struct {
		tag  string
		size int
	}{
		{"OHQC-1", 16},
		{"OHQC-3", 24},
		{"OHQC-5", 32},
	} {
		m := make([]byte, tc.size)
		_, _ = rand.Read(m)
		mp := make([]byte, tc.size)
		rec := make([]byte, tc.size)
		if err := OrigamiAONT(mp, m, tc.tag, &pkDig, &salt); err != nil {
			t.Fatalf("%s OrigamiAONT: %v", tc.tag, err)
		}
		if err := OrigamiAONTInv(rec, mp, tc.tag, &pkDig, &salt); err != nil {
			t.Fatalf("%s OrigamiAONTInv: %v", tc.tag, err)
		}
		if !bytes.Equal(rec, m) {
			t.Fatalf("%s OrigamiAONT roundtrip mismatch", tc.tag)
		}

		// Flip 1 bit of mp -> verify full-block diffusion across recovered words
		mpFlip := append([]byte(nil), mp...)
		mpFlip[0] ^= 0x01
		recFlip := make([]byte, tc.size)
		_ = OrigamiAONTInv(recFlip, mpFlip, tc.tag, &pkDig, &salt)
		diffBits := 0
		for i := 0; i < tc.size; i++ {
			diffBits += bits.OnesCount8(rec[i] ^ recFlip[i])
		}
		if diffBits < tc.size*2 {
			t.Fatalf("%s insufficient AONT inverse diffusion: %d/%d bits changed", tc.tag, diffBits, tc.size*8)
		}
	}
}

func TestStronglyTypedAPIsAndConcurrency(t *testing.T) {
	// Typed roundtrips for 1, 3, 5
	pk1Bytes, dk1, err := KeyGen1()
	if err != nil {
		t.Fatalf("KeyGen1: %v", err)
	}
	pk1, err := ParsePublicKey1(pk1Bytes[:])
	if err != nil || !bytes.Equal(pk1.Bytes(), pk1Bytes[:]) {
		t.Fatalf("ParsePublicKey1 failed: %v", err)
	}
	sk1 := ExpandSecretKey1(&dk1)
	if !bytes.Equal(sk1.PublicKeyBytes(), pk1Bytes[:]) {
		t.Fatal("sk1.PublicKeyBytes mismatch")
	}

	pk3Bytes, dk3, err := KeyGen3()
	if err != nil {
		t.Fatalf("KeyGen3: %v", err)
	}
	pk3, err := ParsePublicKey3(pk3Bytes[:])
	if err != nil || !bytes.Equal(pk3.Bytes(), pk3Bytes[:]) {
		t.Fatalf("ParsePublicKey3 failed: %v", err)
	}
	sk3 := ExpandSecretKey3(&dk3)
	ct3, ss3, err := pk3.Encaps()
	if err != nil {
		t.Fatalf("pk3.Encaps: %v", err)
	}
	dec3, err := DecapsFromSeed3(&dk3, ct3[:])
	if err != nil || dec3 != ss3 {
		t.Fatalf("DecapsFromSeed3 mismatch")
	}
	sk3.Close()

	pk5Bytes, dk5, err := KeyGen5()
	if err != nil {
		t.Fatalf("KeyGen5: %v", err)
	}
	pk5, err := ParsePublicKey5(pk5Bytes[:])
	if err != nil || !bytes.Equal(pk5.Bytes(), pk5Bytes[:]) {
		t.Fatalf("ParsePublicKey5 failed: %v", err)
	}
	ct5, ss5, err := pk5.Encaps()
	if err != nil {
		t.Fatalf("pk5.Encaps: %v", err)
	}
	dec5, err := DecapsFromSeed5(&dk5, ct5[:])
	if err != nil || dec5 != ss5 {
		t.Fatalf("DecapsFromSeed5 mismatch")
	}

	// Concurrent shared-handle Encaps + Decaps under -race
	workers := 8
	iters := 4
	if raceEnabled {
		workers = 4
		iters = 2
	}
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				ct, ssEnc, err := pk1.Encaps()
				if err != nil {
					errCh <- err
					return
				}
				ssDec, err := sk1.Decaps(ct[:])
				if err != nil {
					errCh <- err
					return
				}
				if ssDec != ssEnc {
					t.Errorf("concurrent OHQC-1 Decaps mismatch")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent worker error: %v", err)
	}

	// Concurrent Decaps racing with Close() must never trigger data race or panic
	ctFixed, _, err := pk1.Encaps()
	if err != nil {
		t.Fatalf("Encaps: %v", err)
	}
	var closeWG sync.WaitGroup
	for g := 0; g < 4; g++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			for i := 0; i < 4; i++ {
				_, _ = sk1.Decaps(ctFixed[:])
			}
		}()
	}
	closeWG.Add(1)
	go func() {
		defer closeWG.Done()
		sk1.Close()
	}()
	closeWG.Wait()
}

func TestPrimitiveNonAffinity(t *testing.T) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	for _, tier := range AvailableTiers() {
		tier := tier
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%q): %v", tier, err)
			}

			// 1. OrigamiPermute512: f(a) ^ f(b) ^ f(c) ^ f(a^b^c) != 0
			aSt := [8]uint64{0x0123456789abcdef, 0x1111222233334444, 0x5555666677778888, 0x9999aaaabbbbcccc, 1, 2, 3, 4}
			bSt := [8]uint64{0xfedcba9876543210, 0xdeadbeefcafebabe, 0x0f1e2d3c4b5a6978, 0x8796a5b4c3d2e1f0, 5, 6, 7, 8}
			cSt := [8]uint64{0x9e3779b97f4a7c15, 0xbf58476d1ce4e5b9, 0x94d049bb133111eb, 0xd1b54a32d192ed03, 9, 10, 11, 12}
			var abcSt [8]uint64
			for i := 0; i < 8; i++ {
				abcSt[i] = aSt[i] ^ bSt[i] ^ cSt[i]
			}
			OrigamiPermute512(&aSt)
			OrigamiPermute512(&bSt)
			OrigamiPermute512(&cSt)
			OrigamiPermute512(&abcSt)
			var diffPerm uint64
			for i := 0; i < 8; i++ {
				diffPerm |= aSt[i] ^ bSt[i] ^ cSt[i] ^ abcSt[i]
			}
			if diffPerm == 0 {
				t.Fatalf("[%s] OrigamiPermute512 failed first-order non-affinity check", tier)
			}

			// 2. OrigamiDerive (300B output exercising multi-block counter squeeze) on seed and ctx
			seedA := make([]byte, 48)
			seedB := make([]byte, 48)
			seedC := make([]byte, 48)
			seedABC := make([]byte, 48)
			for i := 0; i < 48; i++ {
				seedA[i] = byte(0x13 + i*3)
				seedB[i] = byte(0x57 + i*11)
				seedC[i] = byte(0xA9 + i*17)
				seedABC[i] = seedA[i] ^ seedB[i] ^ seedC[i]
			}
			fixedCtx := []byte("non-affinity-context-bytes")
			outA := make([]byte, 300)
			outB := make([]byte, 300)
			outC := make([]byte, 300)
			outABC := make([]byte, 300)
			OrigamiDerive(outA, "NONAFF-SEED", seedA, fixedCtx)
			OrigamiDerive(outB, "NONAFF-SEED", seedB, fixedCtx)
			OrigamiDerive(outC, "NONAFF-SEED", seedC, fixedCtx)
			OrigamiDerive(outABC, "NONAFF-SEED", seedABC, fixedCtx)
			var diffDeriveSeed byte
			for i := range outA {
				diffDeriveSeed |= outA[i] ^ outB[i] ^ outC[i] ^ outABC[i]
			}
			if diffDeriveSeed == 0 {
				t.Fatalf("[%s] OrigamiDerive(seed) failed first-order non-affinity check", tier)
			}

			OrigamiDerive(outA, "NONAFF-CTX", fixedCtx, seedA)
			OrigamiDerive(outB, "NONAFF-CTX", fixedCtx, seedB)
			OrigamiDerive(outC, "NONAFF-CTX", fixedCtx, seedC)
			OrigamiDerive(outABC, "NONAFF-CTX", fixedCtx, seedABC)
			var diffDeriveCtx byte
			for i := range outA {
				diffDeriveCtx |= outA[i] ^ outB[i] ^ outC[i] ^ outABC[i]
			}
			if diffDeriveCtx == 0 {
				t.Fatalf("[%s] OrigamiDerive(ctx) failed first-order non-affinity check", tier)
			}

			// 3. OrigamiAONT across all shipped payload sizes (16, 24, 32 bytes)
			var pkDigest [32]byte
			var salt [16]byte
			for i := range pkDigest {
				pkDigest[i] = byte(0x21 + i*5)
			}
			for i := range salt {
				salt[i] = byte(0x83 + i*7)
			}
			for _, mLen := range []int{16, 24, 32} {
				mA := make([]byte, mLen)
				mB := make([]byte, mLen)
				mC := make([]byte, mLen)
				mABC := make([]byte, mLen)
				for i := 0; i < mLen; i++ {
					mA[i] = byte(0x19 + i*5)
					mB[i] = byte(0x6C + i*13)
					mC[i] = byte(0xD4 + i*19)
					mABC[i] = mA[i] ^ mB[i] ^ mC[i]
				}
				yA := make([]byte, mLen)
				yB := make([]byte, mLen)
				yC := make([]byte, mLen)
				yABC := make([]byte, mLen)
				if err := OrigamiAONT(yA, mA, "OHQC-AONT-TEST", &pkDigest, &salt); err != nil {
					t.Fatalf("OrigamiAONT(%d): %v", mLen, err)
				}
				if err := OrigamiAONT(yB, mB, "OHQC-AONT-TEST", &pkDigest, &salt); err != nil {
					t.Fatalf("OrigamiAONT(%d): %v", mLen, err)
				}
				if err := OrigamiAONT(yC, mC, "OHQC-AONT-TEST", &pkDigest, &salt); err != nil {
					t.Fatalf("OrigamiAONT(%d): %v", mLen, err)
				}
				if err := OrigamiAONT(yABC, mABC, "OHQC-AONT-TEST", &pkDigest, &salt); err != nil {
					t.Fatalf("OrigamiAONT(%d): %v", mLen, err)
				}
				var diffAONT byte
				for i := 0; i < mLen; i++ {
					diffAONT |= yA[i] ^ yB[i] ^ yC[i] ^ yABC[i]
				}
				if diffAONT == 0 {
					t.Fatalf("[%s] OrigamiAONT(%d B) failed first-order non-affinity check", tier, mLen)
				}
			}

			// 4. origamiAccInto on uBytes and vBytes (multi-block 96B inputs)
			rho := [8]uint64{0x1122334455667788, 0x99aabbccddeeff00, 0x13579bdf2468ace0, 0xfdb97531eca86420, 3, 5, 7, 11}
			uA := make([]byte, 96)
			uB := make([]byte, 96)
			uC := make([]byte, 96)
			uABC := make([]byte, 96)
			fixedV := make([]byte, 80)
			for i := 0; i < 96; i++ {
				uA[i] = byte(0x07 + i*3)
				uB[i] = byte(0x5B + i*9)
				uC[i] = byte(0xE1 + i*15)
				uABC[i] = uA[i] ^ uB[i] ^ uC[i]
			}
			for i := range fixedV {
				fixedV[i] = byte(0x3C + i)
			}
			var tA, tB, tC, tABC [64]byte
			origamiAccInto(&tA, uA, fixedV, &rho)
			origamiAccInto(&tB, uB, fixedV, &rho)
			origamiAccInto(&tC, uC, fixedV, &rho)
			origamiAccInto(&tABC, uABC, fixedV, &rho)
			var diffAccU byte
			for i := 0; i < 64; i++ {
				diffAccU |= tA[i] ^ tB[i] ^ tC[i] ^ tABC[i]
			}
			if diffAccU == 0 {
				t.Fatalf("[%s] origamiAccInto(uBytes) failed first-order non-affinity check", tier)
			}

			origamiAccInto(&tA, fixedV, uA, &rho)
			origamiAccInto(&tB, fixedV, uB, &rho)
			origamiAccInto(&tC, fixedV, uC, &rho)
			origamiAccInto(&tABC, fixedV, uABC, &rho)
			var diffAccV byte
			for i := 0; i < 64; i++ {
				diffAccV |= tA[i] ^ tB[i] ^ tC[i] ^ tABC[i]
			}
			if diffAccV == 0 {
				t.Fatalf("[%s] origamiAccInto(vBytes) failed first-order non-affinity check", tier)
			}
		})
	}
}

func TestOrigamiFramingAndRateBoundaries(t *testing.T) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	outLens := []int{0, 1, 31, 32, 33, 64, 127, 128, 129, 136, 137, 255, 256, 257, 300}
	inLens := []int{0, 1, 31, 32, 33, 64, 136, 137}

	if err := SetTier("purego"); err != nil {
		t.Fatalf("SetTier(purego): %v", err)
	}
	seedRef := make([]byte, 140)
	ctxRef := make([]byte, 140)
	for i := range seedRef {
		seedRef[i] = byte(0x29 + i*7)
		ctxRef[i] = byte(0x91 + i*13)
	}
	refOutputs := make([][]byte, len(outLens))
	for idx, n := range outLens {
		buf := make([]byte, n)
		OrigamiDerive(buf, "BOUNDARY-OUT", seedRef[:65], ctxRef[:65])
		refOutputs[idx] = buf
	}

	rho := [8]uint64{0x243f6a8885a308d3, 0x13198a2e03707344, 0xa4093822299f31d0, 0x082efa98ec4e6c89, 1, 2, 3, 4}
	refAccTags := make([][64]byte, len(inLens))
	for idx, n := range inLens {
		origamiAccInto(&refAccTags[idx], seedRef[:n], ctxRef[:137-n], &rho)
	}

	for _, tier := range AvailableTiers() {
		tier := tier
		t.Run("tier="+tier, func(t *testing.T) {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%q): %v", tier, err)
			}

			// 1. Boundary-shift (dom, seed, ctx) splits on OrigamiDerive
			d1 := make([]byte, 64)
			d2 := make([]byte, 64)
			d3 := make([]byte, 64)
			OrigamiDerive(d1, "AB", []byte("CD"), []byte("EF"))
			OrigamiDerive(d2, "A", []byte("BCD"), []byte("EF"))
			OrigamiDerive(d3, "AB", []byte("C"), []byte("DEF"))
			if bytes.Equal(d1, d2) || bytes.Equal(d1, d3) || bytes.Equal(d2, d3) {
				t.Fatalf("[%s] OrigamiDerive collided across (dom, seed, ctx) boundary shifts", tier)
			}

			// Boundary-shift (uBytes, vBytes) splits on origamiAccInto
			var acc1, acc2 [64]byte
			origamiAccInto(&acc1, seedRef[:40], seedRef[40:90], &rho)
			origamiAccInto(&acc2, seedRef[:32], seedRef[32:90], &rho)
			if acc1 == acc2 {
				t.Fatalf("[%s] origamiAccInto collided across (uBytes, vBytes) boundary shift", tier)
			}

			// 2. Chunk-swaps (32B Origami rate & 136B SHAKE256 rate)
			c32A := bytes.Repeat([]byte{0xAA}, 32)
			c32B := bytes.Repeat([]byte{0x55}, 32)
			swap1 := append(append([]byte{}, c32A...), c32B...)
			swap2 := append(append([]byte{}, c32B...), c32A...)
			OrigamiDerive(d1, "CHUNK32", swap1, []byte("ctx"))
			OrigamiDerive(d2, "CHUNK32", swap2, []byte("ctx"))
			if bytes.Equal(d1, d2) {
				t.Fatalf("[%s] OrigamiDerive collided on 32B chunk swap", tier)
			}
			origamiAccInto(&acc1, swap1, c32A, &rho)
			origamiAccInto(&acc2, swap2, c32A, &rho)
			if acc1 == acc2 {
				t.Fatalf("[%s] origamiAccInto collided on 32B chunk swap", tier)
			}

			c136A := bytes.Repeat([]byte{0x3C}, 136)
			c136B := bytes.Repeat([]byte{0xC3}, 136)
			kSwap1 := append(append([]byte{}, c136A...), c136B...)
			kSwap2 := append(append([]byte{}, c136B...), c136A...)
			OrigamiDerive(d1, "CHUNK136", []byte("seed"), kSwap1)
			OrigamiDerive(d2, "CHUNK136", []byte("seed"), kSwap2)
			if bytes.Equal(d1, d2) {
				t.Fatalf("[%s] OrigamiDerive collided on 136B chunk swap", tier)
			}

			// 3. Trailing 0x00 extensions on dom, seed, ctx, uBytes, vBytes
			OrigamiDerive(d1, "DOM", []byte{1, 2, 3}, []byte{4, 5})
			OrigamiDerive(d2, "DOM\x00", []byte{1, 2, 3}, []byte{4, 5})
			if bytes.Equal(d1, d2) {
				t.Fatalf("[%s] OrigamiDerive collided on trailing 0x00 in dom", tier)
			}
			OrigamiDerive(d2, "DOM", []byte{1, 2, 3, 0}, []byte{4, 5})
			if bytes.Equal(d1, d2) {
				t.Fatalf("[%s] OrigamiDerive collided on trailing 0x00 in seed", tier)
			}
			OrigamiDerive(d2, "DOM", []byte{1, 2, 3}, []byte{4, 5, 0})
			if bytes.Equal(d1, d2) {
				t.Fatalf("[%s] OrigamiDerive collided on trailing 0x00 in ctx", tier)
			}
			origamiAccInto(&acc1, []byte{1, 2, 3}, []byte{4, 5}, &rho)
			origamiAccInto(&acc2, []byte{1, 2, 3, 0}, []byte{4, 5}, &rho)
			if acc1 == acc2 {
				t.Fatalf("[%s] origamiAccInto collided on trailing 0x00 in uBytes", tier)
			}
			origamiAccInto(&acc2, []byte{1, 2, 3}, []byte{4, 5, 0}, &rho)
			if acc1 == acc2 {
				t.Fatalf("[%s] origamiAccInto collided on trailing 0x00 in vBytes", tier)
			}

			// 4. Rate-boundary output & input lengths + cross-tier parity against purego
			for idx, n := range outLens {
				got := make([]byte, n)
				OrigamiDerive(got, "BOUNDARY-OUT", seedRef[:65], ctxRef[:65])
				if !bytes.Equal(got, refOutputs[idx]) {
					t.Fatalf("[%s] OrigamiDerive output mismatch at len=%d", tier, n)
				}
			}
			for idx, n := range inLens {
				var gotTag [64]byte
				origamiAccInto(&gotTag, seedRef[:n], ctxRef[:137-n], &rho)
				if gotTag != refAccTags[idx] {
					t.Fatalf("[%s] origamiAccInto mismatch at input boundary len=%d", tier, n)
				}
				// Also test OrigamiDerive at rate-boundary input lengths
				dIn1 := make([]byte, 65)
				dIn2 := make([]byte, 65)
				OrigamiDerive(dIn1, "IN-RATE", seedRef[:n], ctxRef[:137-n])
				OrigamiDerive(dIn2, "IN-RATE", append(append([]byte{}, seedRef[:n]...), 0x00), ctxRef[:137-n])
				if bytes.Equal(dIn1, dIn2) {
					t.Fatalf("[%s] OrigamiDerive collided on 0x00 extension at input len=%d", tier, n)
				}
			}
		})
	}
}

func BenchmarkKeyGen(b *testing.B) {
	b.Run("OHQC-1", func(b *testing.B) {
		var seed [32]byte
		seed[0] = 1
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = KeyGenDerand1(&seed)
		}
	})
	b.Run("OHQC-3", func(b *testing.B) {
		var seed [32]byte
		seed[0] = 3
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = KeyGenDerand3(&seed)
		}
	})
	b.Run("OHQC-5", func(b *testing.B) {
		var seed [32]byte
		seed[0] = 5
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = KeyGenDerand5(&seed)
		}
	})
}

func BenchmarkEncaps(b *testing.B) {
	b.Run("OHQC-1", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC1CoinsSize]byte
		pk, _ := KeyGenDerand1(&seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(OHQC1, pk[:], coins[:])
		}
	})
	b.Run("OHQC-3", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC3CoinsSize]byte
		pk, _ := KeyGenDerand3(&seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(OHQC3, pk[:], coins[:])
		}
	})
	b.Run("OHQC-5", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC5CoinsSize]byte
		pk, _ := KeyGenDerand5(&seed)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _, _ = EncapsDerand(OHQC5, pk[:], coins[:])
		}
	})
}

func BenchmarkEncapsPK(b *testing.B) {
	b.Run("OHQC-1", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC1CoinsSize]byte
		sk := ExpandSecretKey1(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = pk.EncapsDerand(&coins)
		}
	})
	b.Run("OHQC-3", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC3CoinsSize]byte
		sk := ExpandSecretKey3(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = pk.EncapsDerand(&coins)
		}
	})
	b.Run("OHQC-5", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC5CoinsSize]byte
		sk := ExpandSecretKey5(&seed)
		defer sk.Close()
		pk := sk.PublicKey()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = pk.EncapsDerand(&coins)
		}
	})
}

func BenchmarkDecaps(b *testing.B) {
	b.Run("OHQC-1", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC1CoinsSize]byte
		sk := ExpandSecretKey1(&seed)
		defer sk.Close()
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = sk.Decaps(ct[:])
		}
	})
	b.Run("OHQC-3", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC3CoinsSize]byte
		sk := ExpandSecretKey3(&seed)
		defer sk.Close()
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = sk.Decaps(ct[:])
		}
	})
	b.Run("OHQC-5", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC5CoinsSize]byte
		sk := ExpandSecretKey5(&seed)
		defer sk.Close()
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = sk.Decaps(ct[:])
		}
	})
}

func BenchmarkDecapsSeed(b *testing.B) {
	b.Run("OHQC-1", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC1CoinsSize]byte
		sk := ExpandSecretKey1(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed1(&seed, ct[:])
		}
	})
	b.Run("OHQC-3", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC3CoinsSize]byte
		sk := ExpandSecretKey3(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed3(&seed, ct[:])
		}
	})
	b.Run("OHQC-5", func(b *testing.B) {
		var seed [32]byte
		var coins [OHQC5CoinsSize]byte
		sk := ExpandSecretKey5(&seed)
		ct, _ := sk.PublicKey().EncapsDerand(&coins)
		sk.Close()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = DecapsFromSeed5(&seed, ct[:])
		}
	})
}

func BenchmarkOrigamiPermute512(b *testing.B) {
	var st [8]uint64
	st[0] = 0x0123456789abcdef
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		OrigamiPermute512(&st)
	}
}

func BenchmarkPolyMulMod(b *testing.B) {
	for _, spec := range []*paramSpec{&specOHQC1, &specOHQC3, &specOHQC5} {
		spec := spec
		b.Run(spec.name, func(b *testing.B) {
			a := make([]uint64, spec.w)
			c := make([]uint64, spec.w)
			out := make([]uint64, spec.w)
			for i := 0; i < spec.w; i++ {
				a[i] = uint64(i+1) * 0x9e3779b97f4a7c15
				c[i] = uint64(i+3) * 0xbf58476d1ce4e5b9
			}
			a[spec.w-1] &= spec.topMask
			c[spec.w-1] &= spec.topMask
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dispatchPolyMulMod(out, a, c, spec.w, spec.n)
			}
		})
	}
}

func BenchmarkFHT128Decode(b *testing.B) {
	for _, spec := range []*paramSpec{&specOHQC1, &specOHQC3, &specOHQC5} {
		spec := spec
		b.Run(spec.name, func(b *testing.B) {
			msg := make([]byte, spec.k)
			cw := make([]byte, spec.n1)
			vWords := make([]uint64, spec.vWords)
			rx := make([]byte, spec.n1)
			margins := make([]uint16, spec.n1)
			encodeRSRMIntoWords(vWords, msg, spec, cw)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dispatchFHT128Decode(rx, margins, vWords, spec.n1, spec.mDup)
			}
		})
	}
}

func BenchmarkGMDRSDecodeCT(b *testing.B) {
	for _, spec := range []*paramSpec{&specOHQC1, &specOHQC3, &specOHQC5} {
		spec := spec
		b.Run(spec.name, func(b *testing.B) {
			msg := make([]byte, spec.k)
			cw := make([]byte, spec.n1)
			vWords := make([]uint64, spec.vWords)
			rx := make([]byte, spec.n1)
			margins := make([]uint16, spec.n1)
			dec := make([]byte, spec.k)
			for i := range msg {
				msg[i] = byte(i + 1)
			}
			encodeRSRMIntoWords(vWords, msg, spec, cw)
			vWords[0] ^= 0x0000FFFFFFFFFFFF
			vWords[spec.mDup*2*(spec.n1/2)] ^= 0x00FFFFFFFFFFFFFF
			dispatchFHT128Decode(rx, margins, vWords, spec.n1, spec.mDup)
			sc := acquireKEMScratch()
			defer releaseKEMScratch(sc, spec)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = dispatchGMDRSDecodeCT(dec, rx, margins, vWords, spec.n1, spec.k, spec.delta, spec.mDup, spec.rsGen, sc)
			}
		})
	}
}

func BenchmarkRSDecodeCT(b *testing.B) {
	for _, spec := range []*paramSpec{&specOHQC1, &specOHQC3, &specOHQC5} {
		spec := spec
		b.Run(spec.name, func(b *testing.B) {
			msg := make([]byte, spec.k)
			cw := make([]byte, spec.n1)
			dec := make([]byte, spec.k)
			for i := range msg {
				msg[i] = byte(i + 1)
			}
			dispatchRSEncode(cw, msg, spec.n1, spec.k, spec.delta, spec.rsGen)
			cw[0] ^= 0x5A
			cw[spec.n1/2] ^= 0xA5
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = dispatchRSDecodeCT(dec, cw, spec.n1, spec.k, spec.delta)
			}
		})
	}
}

func BenchmarkScatterSupport(b *testing.B) {
	for _, spec := range []*paramSpec{&specOHQC1, &specOHQC3, &specOHQC5} {
		spec := spec
		b.Run(spec.name, func(b *testing.B) {
			words := make([]uint64, spec.w)
			wIdx := make([]uint32, spec.omegaR)
			bm := make([]uint64, spec.omegaR)
			for k := 0; k < spec.omegaR; k++ {
				wIdx[k] = uint32((k * (spec.w - 1)) / spec.omegaR)
				bm[k] = uint64(1) << uint(k&63)
			}
			sc := acquireKEMScratch()
			defer releaseKEMScratch(sc, spec)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dispatchScatterSupportCT(words, wIdx, bm, sc)
			}
		})
	}
}

func TestFHT128SyndromeTieBreakCosetEquivarianceAndTierParity(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()
	partners := []byte{
		0x01, 0x02, 0x03, 0x04, 0x07, 0x08, 0x0F, 0x10,
		0x15, 0x1F, 0x20, 0x2A, 0x33, 0x3F, 0x40, 0x55,
		0x69, 0x7E, 0x7F, 0x80, 0x81, 0x82, 0x96, 0xAA,
		0xC0, 0xCC, 0xD5, 0xE1, 0xF0, 0xFE, 0xFF,
	}

	var cw0, cw1 [256]uint64
	for b := 0; b < 256; b++ {
		cw0[b], cw1[b] = rm17EncodeByteCT(byte(b))
	}

	for _, mDup := range []int{2, 3, 5, 7} {
		var errPatterns [][]uint64
		var expectZeroMargin []bool

		// 1. Forced exact two-way ties (and val == 0 antipodal ties when mDup is even)
		// taking half of the support bits of c_delta across the mDup repetitions.
		for pIdx, delta := range partners {
			if delta == 0x80 && mDup%2 != 0 {
				continue
			}
			d0, d1 := cw0[delta], cw1[delta]
			var supp []int
			for rep := 0; rep < mDup; rep++ {
				for bit := 0; bit < 64; bit++ {
					if (d0>>uint(bit))&1 != 0 {
						supp = append(supp, rep*128+bit)
					}
				}
				for bit := 0; bit < 64; bit++ {
					if (d1>>uint(bit))&1 != 0 {
						supp = append(supp, rep*128+64+bit)
					}
				}
			}
			e := make([]uint64, 2*mDup)
			half := len(supp) / 2
			shufRng := uint64(0xD1B54A32D192ED03) ^ uint64(pIdx*257+mDup)
			for i := len(supp) - 1; i > 0; i-- {
				shufRng ^= shufRng << 13
				shufRng ^= shufRng >> 7
				shufRng ^= shufRng << 17
				j := int(shufRng % uint64(i+1))
				supp[i], supp[j] = supp[j], supp[i]
			}
			for _, idx := range supp[:half] {
				e[idx/64] |= uint64(1) << uint(idx%64)
			}
			errPatterns = append(errPatterns, e)
			expectZeroMargin = append(expectZeroMargin, delta != 0x80)
		}

		// 2. High-noise pseudo-random patterns (exercising multi-way ties and all 128 Walsh lanes).
		rng := uint64(0x9E3779B97F4A7C15) ^ uint64(mDup)
		nextU64 := func() uint64 {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			return rng
		}
		for k := 0; k < 96; k++ {
			e := make([]uint64, 2*mDup)
			for w := range e {
				// Density ~3/8 to ~1/2 produces frequent 2-way, 4-way, and zero-correlation ties.
				r0 := nextU64()
				r1 := nextU64()
				m := r0 & r1
				if k%2 == 1 {
					r2 := nextU64()
					r3 := nextU64()
					m |= r2 & r3
				}
				e[w] = m
			}
			errPatterns = append(errPatterns, e)
			expectZeroMargin = append(expectZeroMargin, false)
		}

		vWords := make([]uint64, 256*2*mDup)
		rxRef := make([]byte, 256)
		rxGot := make([]byte, 256)
		marginsRef := make([]uint16, 256)
		marginsGot := make([]uint16, 256)

		for eIdx, e := range errPatterns {
			for b := 0; b < 256; b++ {
				base := b * 2 * mDup
				for rep := 0; rep < mDup; rep++ {
					vWords[base+2*rep] = cw0[b] ^ e[2*rep]
					vWords[base+2*rep+1] = cw1[b] ^ e[2*rep+1]
				}
			}

			if err := SetTier("purego"); err != nil {
				t.Fatalf("SetTier(purego): %v", err)
			}
			dispatchFHT128Decode(rxRef, marginsRef, vWords, 256, mDup)

			// Forced non-antipodal two-way tie patterns must produce margin == 0.
			if expectZeroMargin[eIdx] && marginsRef[0] != 0 {
				t.Fatalf("mDup=%d forced-tie pattern=%d expected margin 0, got %d", mDup, eIdx, marginsRef[0])
			}

			// Verify exact coset equivariance of rx AND exact coset invariance of soft margins
			// across all 256 codewords b in 0..255:
			//   Decode(c_b ^ e) == b ^ Decode(e)
			//   Margin(c_b ^ e) == Margin(e)
			d0 := rxRef[0]
			m0 := marginsRef[0]
			for b := 0; b < 256; b++ {
				want := byte(b) ^ d0
				if rxRef[b] != want {
					t.Fatalf("mDup=%d pattern=%d b=%#02x: rx coset equivariance violated: got %#02x, want %#02x (d0=%#02x)",
						mDup, eIdx, b, rxRef[b], want, d0)
				}
				if marginsRef[b] != m0 {
					t.Fatalf("mDup=%d pattern=%d b=%#02x: margin coset invariance violated: got %d, want %d",
						mDup, eIdx, b, marginsRef[b], m0)
				}
			}

			// Verify bit-for-bit parity of BOTH rxOut and marginsOut across every available SIMD tier.
			for _, tier := range tiers {
				if tier == "purego" {
					continue
				}
				if err := SetTier(tier); err != nil {
					t.Fatalf("SetTier(%s): %v", tier, err)
				}
				clear(rxGot)
				clear(marginsGot)
				dispatchFHT128Decode(rxGot, marginsGot, vWords, 256, mDup)
				for b := 0; b < 256; b++ {
					if rxGot[b] != rxRef[b] || marginsGot[b] != marginsRef[b] {
						t.Fatalf("mDup=%d pattern=%d tier=%s b=%#02x: mismatch got (rx=%#02x, margin=%d), purego (rx=%#02x, margin=%d)",
							mDup, eIdx, tier, b, rxGot[b], marginsGot[b], rxRef[b], marginsRef[b])
					}
				}
			}
		}
	}
}

func TestScatterSupportButterflyParityAndBoundaries(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	tiers := AvailableTiers()
	sc := acquireKEMScratch()
	defer releaseKEMScratch(sc, nil)

	checkCase := func(label string, wCount int, wIdx []uint32, bitMask []uint64) {
		t.Helper()
		want := make([]uint64, wCount)
		scatterSupportDirectSweepPureGo(want, wIdx, bitMask)

		gotPure := make([]uint64, wCount)
		for i := range gotPure {
			gotPure[i] = 0xDEADBEEFCAFEBABE
		}
		scatterSupportCTPureGo(gotPure, wIdx, bitMask, nil)
		for i := 0; i < wCount; i++ {
			if gotPure[i] != want[i] {
				t.Fatalf("%s [purego nil-sc] word %d/%d mismatch: got %#016x, want %#016x", label, i, wCount, gotPure[i], want[i])
			}
		}

		for _, tier := range tiers {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}
			got := make([]uint64, wCount)
			for i := range got {
				got[i] = 0xA5A5A5A55A5A5A5A
			}
			dispatchScatterSupportCT(got, wIdx, bitMask, sc)
			for i := 0; i < wCount; i++ {
				if got[i] != want[i] {
					t.Fatalf("%s [tier=%s] word %d/%d mismatch: got %#016x, want %#016x", label, tier, i, wCount, got[i], want[i])
				}
			}
		}
	}

	// 1. Boundary sizes and fallback windows (wCount <= 32, logN=9/10 transitions, wCount > 1024, omega == 0).
	for _, wCount := range []int{1, 3, 4, 15, 16, 31, 32, 33, 277, 511, 512, 513, 561, 901, 1024, 1025} {
		checkCase("empty_omega", wCount, nil, nil)
		// Single bit 0 of word 0
		checkCase("bit0_word0", wCount, []uint32{0}, []uint64{1})
		// Top bit 63 of word wCount-1
		checkCase("topbit_lastword", wCount, []uint32{uint32(wCount - 1)}, []uint64{uint64(1) << 63})
		// Both extremes + all 64 bits colliding in middle word
		mid := uint32(wCount / 2)
		wIdx := make([]uint32, 0, 66)
		bm := make([]uint64, 0, 66)
		wIdx = append(wIdx, 0)
		bm = append(bm, 1)
		for b := uint(0); b < 64; b++ {
			wIdx = append(wIdx, mid)
			bm = append(bm, uint64(1)<<b)
		}
		wIdx = append(wIdx, uint32(wCount-1))
		bm = append(bm, uint64(1)<<63)
		checkCase("extremes_and_64way_mid_collision", wCount, wIdx, bm)
	}

	// 2. Heavy multi-bit collisions (all entries in word 0, all in word wCount-1, and clustered bursts)
	for _, wCount := range []int{277, 561, 901} {
		for _, targetWord := range []uint32{0, 1, 255, 256, uint32(wCount / 2), uint32(wCount - 1)} {
			if int(targetWord) >= wCount {
				continue
			}
			wIdx := make([]uint32, 150)
			bm := make([]uint64, 150)
			for k := 0; k < 150; k++ {
				wIdx[k] = targetWord
				bm[k] = uint64(1) << uint(k&63)
			}
			checkCase("all150_same_word", wCount, wIdx, bm)
		}
	}

	// 3. 500 pseudo-random sorted support vectors across OHQC-1/3/5 dimensions and omega up to 256 (+ >256 fallback).
	rng := uint64(0x243F6A8885A308D3)
	nextRand := func() uint64 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return rng
	}
	dims := []struct {
		nBits  int
		wCount int
		omegas []int
	}{
		{17669, 277, []int{66, 67, 73, 75, 76}},
		{35851, 561, []int{100, 101, 109, 114, 116}},
		{57637, 901, []int{131, 132, 141, 149, 150, 152, 256, 260}},
	}
	for trial := 0; trial < 500; trial++ {
		d := dims[trial%len(dims)]
		om := d.omegas[(trial/len(dims))%len(d.omegas)]
		pos := make([]uint32, om)
		for k := 0; k < om; k++ {
			m := uint32(d.nBits - om + k)
			r := uint32(nextRand() % uint64(m+1))
			for j := 0; j < k; j++ {
				if pos[j] == r {
					r = m
					break
				}
			}
			pos[k] = r
		}
		batcherSortU32CT(pos)
		wIdx := make([]uint32, om)
		bm := make([]uint64, om)
		for k := 0; k < om; k++ {
			wIdx[k] = pos[k] >> 6
			bm[k] = uint64(1) << (pos[k] & 63)
		}
		checkCase("random_sorted", d.wCount, wIdx, bm)
	}
}

func TestPureGoKernelAndTierBranches(t *testing.T) {
	// 1. PureGo scatter, Karatsuba, schoolbook, and scalar helper boundary branches.
	scatterSupportCTPureGo(nil, nil, nil, nil)
	z8 := make([]uint64, 8)
	z8[0] = 0xFF
	scatterSupportCTPureGo(z8, nil, nil, nil)
	if z8[0] != 0 {
		t.Fatalf("omega=0 failed to clear output slice")
	}

	batcherSortU32CT(nil)
	one := []uint32{99}
	batcherSortU32CT(one)
	if one[0] != 99 {
		t.Fatalf("batcherSortU32CT single-element mutated value")
	}

	dstBytes := make([]byte, 8)
	if got := copyBytesScalar(dstBytes, []byte{0xAA, 0xBB, 0xCC}); got != 3 || dstBytes[0] != 0xAA || dstBytes[2] != 0xCC {
		t.Fatalf("copyBytesScalar short-src mismatch: got=%d dst=%x", got, dstBytes)
	}

	// Odd n > 5 branch in karatsubaMulRec.
	var kDst [14]uint64
	kA := [7]uint64{3, 0, 0, 0, 0, 0, 1}
	kB := [7]uint64{2, 0, 0, 0, 0, 0, 0}
	var kWS [64]uint64
	karatsubaMulRec(kDst[:], kA[:], kB[:], 7, kWS[:])
	if kDst[0] != 6 || kDst[6] != 2 {
		t.Fatalf("karatsubaMulRec(n=7) mismatch: %x", kDst)
	}

	// polyMulModPureGo: wCount <= 16 (r == 0 and r != 0) and m > 960 (wCount = 961).
	{
		a2 := [2]uint64{1, 1}
		b2 := [2]uint64{0, 1}
		var out2 [2]uint64
		polyMulModPureGo(out2[:], a2[:], b2[:], 2, 128)
		if out2[0] != 1 || out2[1] != 1 {
			t.Fatalf("polyMulModPureGo(wCount=2, nBits=128) mismatch: %x", out2)
		}

		a3 := [3]uint64{3, 0, 1}
		b3 := [3]uint64{2, 0, 0}
		var out3 [3]uint64
		polyMulModPureGo(out3[:], a3[:], b3[:], 3, 131)
		if out3[0] != 6 || out3[2] != 2 {
			t.Fatalf("polyMulModPureGo(wCount=3, nBits=131) mismatch: %x", out3)
		}

		aLarge := make([]uint64, 961)
		bLarge := make([]uint64, 961)
		outLarge := make([]uint64, 961)
		aLarge[0], aLarge[960] = 5, 1
		bLarge[0] = 2
		polyMulModPureGo(outLarge, aLarge, bLarge, 961, 961*64-3)
		if outLarge[0] != 10 || outLarge[960] != 2 {
			t.Fatalf("polyMulModPureGo(wCount=961) mismatch: [0]=%x [960]=%x", outLarge[0], outLarge[960])
		}

		// sampleFixedWeightScratch with omega > 160 fallback path.
		sc := acquireKEMScratch()
		defer releaseKEMScratch(sc, nil)
		fwWords := make([]uint64, 277)
		sampleFixedWeightScratch(fwWords, "OHQC-test-fw", []byte("seed"), []byte("ctx"), 17669, 165, 277, sc)
	}

	// 2. White-box Tier/SetTier/AvailableTiers flag combinations (purego-visible).
	origTier := Tier()
	origP, orig2, orig512, origARM := hasPCLMUL, hasAVX2, hasAVX512, hasARM64
	defer func() {
		hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = origP, orig2, orig512, origARM
		_ = SetTier(origTier)
	}()

	hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = true, true, true, true
	if av := AvailableTiers(); len(av) != 5 {
		t.Fatalf("AvailableTiers all-true len = %d, want 5", len(av))
	}
	for _, tc := range []struct {
		p, a2, a512, arm bool
		req              string
		wantName         string
		wantCode         TierID
	}{
		{false, false, true, false, "auto", "avx512", TierAVX512},
		{false, true, false, false, "auto", "avx2", TierAVX2},
		{true, false, false, false, "auto", "pclmul", TierPCLMUL},
		{false, false, false, true, "auto", "arm64", TierARM64},
		{false, false, false, false, "auto", "purego", TierPureGo},
		{false, false, true, false, "avx512", "avx512", TierAVX512},
		{false, true, false, false, "avx2", "avx2", TierAVX2},
		{true, false, false, false, "pclmul", "pclmul", TierPCLMUL},
		{false, false, false, true, "arm64", "arm64", TierARM64},
	} {
		hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = tc.p, tc.a2, tc.a512, tc.arm
		if err := SetTier(tc.req); err != nil {
			t.Fatalf("SetTier(%q) failed: %v", tc.req, err)
		}
		if Tier() != tc.wantName || TierCode() != tc.wantCode {
			t.Fatalf("Tier()=(%q,%v), want (%q,%v)", Tier(), TierCode(), tc.wantName, tc.wantCode)
		}
	}
	hasPCLMUL, hasAVX2, hasAVX512, hasARM64 = false, false, false, false
	for _, unsupported := range []string{"avx512", "avx2", "pclmul", "arm64"} {
		if err := SetTier(unsupported); err == nil {
			t.Fatalf("expected error for unsupported tier %q", unsupported)
		}
	}
}

func TestFloyd320AndSWARPopcntCT(t *testing.T) {
	// 1. Exhaustive edge & random checks on popcnt64CT vs bits.OnesCount64.
	for b := uint(0); b < 64; b++ {
		if got := popcnt64CT(uint64(1) << b); got != 1 {
			t.Fatalf("popcnt64CT(1<<%d) = %d, want 1", b, got)
		}
		if got := popcnt64CT(^(uint64(1) << b)); got != 63 {
			t.Fatalf("popcnt64CT(^(1<<%d)) = %d, want 63", b, got)
		}
	}
	if popcnt64CT(0) != 0 || popcnt64CT(^uint64(0)) != 64 {
		t.Fatal("popcnt64CT(0 / ^0) failed")
	}
	rng := uint64(0x9E3779B97F4A7C15)
	for i := 0; i < 4096; i++ {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		want := uint32(bits.OnesCount64(rng))
		if got := popcnt64CT(rng); got != want {
			t.Fatalf("popcnt64CT(%#016x) = %d, want %d", rng, got, want)
		}
	}

	// 2. Exact math/big verification of multiplyHigh320: floor(u320 * m / 2^320).
	checkMul320 := func(u [5]uint64, m uint64) {
		t.Helper()
		uBig := new(big.Int)
		for i := 4; i >= 0; i-- {
			uBig.Lsh(uBig, 64)
			uBig.Or(uBig, new(big.Int).SetUint64(u[i]))
		}
		prod := new(big.Int).Mul(uBig, new(big.Int).SetUint64(m))
		prod.Rsh(prod, 320)
		want := prod.Uint64()
		var raw [40]byte
		for i := 0; i < 5; i++ {
			binary.LittleEndian.PutUint64(raw[i*8:i*8+8], u[i])
		}
		got := multiplyHigh320(raw[:], m)
		if got != want {
			t.Fatalf("multiplyHigh320(%#x, m=%d) = %d, want %d", u, m, got, want)
		}
	}

	for _, m := range []uint64{0, 1, 2, 17597, 17669, 35851, 57637, ^uint64(0)} {
		checkMul320([5]uint64{0, 0, 0, 0, 0}, m)
		checkMul320([5]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}, m)
		checkMul320([5]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), 0}, m)
		checkMul320([5]uint64{1, ^uint64(0), ^uint64(0), ^uint64(0), 0x7FFFFFFFFFFFFFFF}, m)
	}
	for i := 0; i < 1024; i++ {
		var u [5]uint64
		for j := 0; j < 5; j++ {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			u[j] = rng
		}
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		m := (rng % 57638) + 1
		checkMul320(u, m)
	}
}

// flipNearTieRMBlock corrupts an mDup-repeated RM(1,7) block toward a distinct
// partner byte c_(orig ^ partner) by flipping ceil((64*mDup)/2) + extra bits of
// the difference support so the block decodes to orig ^ partner with small margin.
func flipNearTieRMBlock(blockWords []uint64, mDup int, partner byte, extra int) {
	d0, d1 := rm17EncodeByteCT(partner)
	var supp []int
	for rep := 0; rep < mDup; rep++ {
		for bit := 0; bit < 64; bit++ {
			if (d0>>uint(bit))&1 != 0 {
				supp = append(supp, rep*128+bit)
			}
		}
		for bit := 0; bit < 64; bit++ {
			if (d1>>uint(bit))&1 != 0 {
				supp = append(supp, rep*128+64+bit)
			}
		}
	}
	need := len(supp)/2 + 1 + extra
	if need > len(supp) {
		need = len(supp)
	}
	for _, idx := range supp[:need] {
		blockWords[idx/64] ^= uint64(1) << uint(idx%64)
	}
}

func TestGMDRSBeyondHardRadiusRescueAcrossTiers(t *testing.T) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	suites := []struct {
		spec      *paramSpec
		errCounts []int
	}{
		{&specOHQC1, []int{16, 20, 24, 28, 30}},
		{&specOHQC3, []int{17, 22, 26, 30, 32}},
		{&specOHQC5, []int{30, 36, 44, 52, 58}},
	}

	tiers := AvailableTiers()
	for _, su := range suites {
		spec := su.spec
		msg := make([]byte, spec.k)
		for i := range msg {
			msg[i] = byte(0x27 + i*13)
		}

		for _, nErr := range su.errCounts {
			cw := make([]byte, spec.n1)
			wWords := make([]uint64, spec.vWords)
			encodeRSRMIntoWords(wWords, msg, spec, cw)

			// Corrupt nErr > delta blocks with low-margin near-tie RM errors while leaving
			// the remaining n1 - nErr blocks clean (high margin = 64*mDup).
			for e := 0; e < nErr; e++ {
				sym := (e * 7) % spec.n1
				// Ensure distinct symbol indices: use deterministic step coprime to n1.
				switch spec.n1 {
				case 46:
					sym = (e * 5) % 46
				case 56:
					sym = (e * 3) % 56
				case 90:
					sym = (e * 7) % 90
				}
				partner := byte(1 + (e % 254))
				base := sym * 2 * spec.mDup
				flipNearTieRMBlock(wWords[base:base+2*spec.mDup], spec.mDup, partner, e%3)
			}

			rxRef := make([]byte, spec.n1)
			marginsRef := make([]uint16, spec.n1)
			if err := SetTier("purego"); err != nil {
				t.Fatalf("SetTier(purego): %v", err)
			}
			dispatchFHT128Decode(rxRef, marginsRef, wWords, spec.n1, spec.mDup)

			// Verify that hard-decision RS actually sees nErr > delta symbol errors and fails!
			actualSymErrs := 0
			for u := 0; u < spec.n1; u++ {
				if rxRef[u] != cw[u] {
					actualSymErrs++
				}
			}
			if actualSymErrs != nErr {
				t.Fatalf("%s nErr=%d: expected %d corrupted FHT symbols, got %d", spec.name, nErr, nErr, actualSymErrs)
			}
			hardDec := make([]byte, spec.k)
			if hardOk := dispatchRSDecodeCT(hardDec, rxRef, spec.n1, spec.k, spec.delta); hardOk != 0 && bytes.Equal(hardDec, msg) {
				t.Fatalf("%s nErr=%d (> delta=%d): hard-decision RS unexpectedly recovered msg", spec.name, nErr, spec.delta)
			}

			// Verify Soft-Margin GMD-RS rescues the exact message across every available tier!
			for _, tier := range tiers {
				if err := SetTier(tier); err != nil {
					t.Fatalf("SetTier(%s): %v", tier, err)
				}
				rx := make([]byte, spec.n1)
				margins := make([]uint16, spec.n1)
				dispatchFHT128Decode(rx, margins, wWords, spec.n1, spec.mDup)
				if !bytes.Equal(rx, rxRef) {
					t.Fatalf("[%s] %s nErr=%d FHT rx mismatch vs purego", tier, spec.name, nErr)
				}
				for u := 0; u < spec.n1; u++ {
					if margins[u] != marginsRef[u] {
						t.Fatalf("[%s] %s nErr=%d FHT margin[%d] mismatch: got %d, want %d", tier, spec.name, nErr, u, margins[u], marginsRef[u])
					}
				}
				dec := make([]byte, spec.k)
				ok := dispatchGMDRSDecodeCT(dec, rx, margins, wWords, spec.n1, spec.k, spec.delta, spec.mDup, spec.rsGen, nil)
				if ok != 1 || !bytes.Equal(dec, msg) {
					t.Fatalf("[%s] %s nErr=%d: GMD-RS failed to rescue message (ok=%d, got=%x, want=%x)",
						tier, spec.name, nErr, ok, dec, msg)
				}
			}
		}
	}
}

func TestGMDRSHighErasureInterpolationAndMiscorrectionImmunity(t *testing.T) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	tiers := AvailableTiers()
	for _, spec := range []*paramSpec{&specOHQC1, &specOHQC3, &specOHQC5} {
		msg := make([]byte, spec.k)
		for i := range msg {
			msg[i] = byte(0x91 + i*17)
		}
		twoD := 2 * spec.delta

		// Case A: Pure-erasure s = twoD (30, 32, 58) interpolation where 2*delta blocks
		// have exact Walsh peak ties (margin == 0) and wrong hard decisions, while the
		// remaining k blocks are clean. Only s == twoD can recover msg!
		cw := make([]byte, spec.n1)
		wWords := make([]uint64, spec.vWords)
		encodeRSRMIntoWords(wWords, msg, spec, cw)
		for e := 0; e < twoD; e++ {
			sym := (e * 3) % spec.n1
			if spec.n1 == 56 {
				sym = (e * 5) % 56
			} else if spec.n1 == 90 {
				sym = (e * 7) % 90
			}
			base := sym * 2 * spec.mDup
			// Flip enough bits toward partner 0xFF (antipodal complement, support 128*mDup) so rx flips with low margin 2.
			flipNearTieRMBlock(wWords[base:base+2*spec.mDup], spec.mDup, 0xFF, 0)
		}
		for _, tier := range tiers {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}
			rx := make([]byte, spec.n1)
			margins := make([]uint16, spec.n1)
			dec := make([]byte, spec.k)
			dispatchFHT128Decode(rx, margins, wWords, spec.n1, spec.mDup)
			ok := dispatchGMDRSDecodeCT(dec, rx, margins, wWords, spec.n1, spec.k, spec.delta, spec.mDup, spec.rsGen, nil)
			if ok != 1 || !bytes.Equal(dec, msg) {
				t.Fatalf("[%s] %s pure-erasure s=twoD=%d failed (ok=%d)", tier, spec.name, twoD, ok)
			}
		}

		// Case B: Miscorrection immunity via concatenated Hamming distance d_H(w, Encode(mp^(s))).
		// Construct a word where:
		//  - 1 block (symbol 0) is strongly flipped to a valid RM codeword c_(cw[0] ^ 0x55) (maximal margin 64*mDup!),
		//    so symbol 0 sorts into the TOP-k1 highest-margin retained set at s = twoD!
		//  - twoD other blocks (symbols 1..twoD) have moderate noise that does NOT flip their RM peak (0 symbol errors,
		//    lower margin < 64*mDup), so symbols 1..twoD are the ones erased at s = twoD!
		// At s = 0 (1 RS symbol error <= delta), BM decodes to the TRUE message `msg` (distance ~ 128*mDup + small noise).
		// At s = twoD, erasing symbols 1..twoD interpolates a valid-RS FALSE message `m_false != msg` through corrupted symbol 0!
		// Concatenated Hamming distance d_H(w, Encode(mp^(s))) MUST select `msg` and reject `m_false` across every tier!
		encodeRSRMIntoWords(wWords, msg, spec, cw)
		// Strongly flip symbol 0 to exact RM codeword cw[0] ^ 0x55 (distance 64*mDup, margin remains max = 64*mDup!):
		p0, p1 := rm17EncodeByteCT(0x55)
		for rep := 0; rep < spec.mDup; rep++ {
			wWords[2*rep] ^= p0
			wWords[2*rep+1] ^= p1
		}
		// Add 6 bits of noise to symbols 1..twoD so their margins drop below 64*mDup without changing their hard decision:
		for sym := 1; sym <= twoD; sym++ {
			base := sym * 2 * spec.mDup
			wWords[base] ^= 0x3F
		}

		for _, tier := range tiers {
			if err := SetTier(tier); err != nil {
				t.Fatalf("SetTier(%s): %v", tier, err)
			}
			rx := make([]byte, spec.n1)
			margins := make([]uint16, spec.n1)
			dec := make([]byte, spec.k)
			dispatchFHT128Decode(rx, margins, wWords, spec.n1, spec.mDup)
			if rx[0] != (cw[0] ^ 0x55) {
				t.Fatalf("[%s] %s expected symbol 0 hard error", tier, spec.name)
			}
			ok := dispatchGMDRSDecodeCT(dec, rx, margins, wWords, spec.n1, spec.k, spec.delta, spec.mDup, spec.rsGen, nil)
			if ok != 1 || !bytes.Equal(dec, msg) {
				t.Fatalf("[%s] %s miscorrection immunity failed (ok=%d, got=%x, want=%x)", tier, spec.name, ok, dec, msg)
			}
		}
	}
}

func TestGMDRSCosetEquivarianceDifferentialAcrossTiers(t *testing.T) {
	origTier := Tier()
	defer func() { _ = SetTier(origTier) }()

	tiers := AvailableTiers()
	rng := uint64(0x6A09E667F3BCC908)
	nextU64 := func() uint64 {
		rng ^= rng << 13
		rng ^= rng >> 7
		rng ^= rng << 17
		return rng
	}

	numPatterns := 18
	if raceEnabled {
		numPatterns = 6
	}

	for _, spec := range []*paramSpec{&specOHQC1, &specOHQC3, &specOHQC5} {
		zeroMsg := make([]byte, spec.k)
		zeroCW := make([]byte, spec.n1)
		zeroWords := make([]uint64, spec.vWords)
		encodeRSRMIntoWords(zeroWords, zeroMsg, spec, zeroCW)

		for pat := 0; pat < numPatterns; pat++ {
			eWords := make([]uint64, spec.vWords)

			switch pat % 3 {
			case 0:
				// Regime 0: Beyond-hard-radius rescue + forced margin==0 Walsh peak ties on multiple blocks.
				nTies := spec.delta + 4 + (pat % 6)
				for j := 0; j < nTies && j < spec.n1; j++ {
					sym := (j*7 + pat) % spec.n1
					partner := byte(1 + ((j*19 + pat) % 254))
					d0, d1 := rm17EncodeByteCT(partner)
					var supp []int
					for rep := 0; rep < spec.mDup; rep++ {
						for bit := 0; bit < 64; bit++ {
							if (d0>>uint(bit))&1 != 0 {
								supp = append(supp, rep*128+bit)
							}
						}
						for bit := 0; bit < 64; bit++ {
							if (d1>>uint(bit))&1 != 0 {
								supp = append(supp, rep*128+64+bit)
							}
						}
					}
					// Exact half-support produces margin == 0 ties; half+1 flips peak with margin == 2.
					take := len(supp) / 2
					if j%2 == 1 {
						take++
					}
					for _, idx := range supp[:take] {
						eWords[sym*2*spec.mDup+idx/64] |= uint64(1) << uint(idx%64)
					}
				}
			case 1:
				// Regime 1: Dense adversarial noise beyond unique decoding radius (exercising multi-way ties,
				// zero-correlation Walsh lanes, trial failures, and tie-breaking).
				for w := range eWords {
					r0 := nextU64()
					r1 := nextU64()
					if pat%2 == 0 {
						eWords[w] = r0 & r1
					} else {
						eWords[w] = r0 ^ (r1 & nextU64())
					}
				}
			default:
				// Regime 2: Clustered high-weight block corruptions around twoD erasures + light background bit flips.
				for sym := 0; sym < spec.n1; sym++ {
					base := sym * 2 * spec.mDup
					if sym < 2*spec.delta-(pat%5) {
						partner := byte(0x01 + ((sym*29 + pat) & 0xFE))
						flipNearTieRMBlock(eWords[base:base+2*spec.mDup], spec.mDup, partner, sym%2)
					} else {
						bit := int(nextU64() % uint64(128*spec.mDup))
						eWords[base+bit/64] ^= uint64(1) << uint(bit%64)
					}
				}
			}

			// Decode noise alone: (ok0, dec0) = Decode_GMD(eWords)
			if err := SetTier("purego"); err != nil {
				t.Fatalf("SetTier(purego): %v", err)
			}
			rx0 := make([]byte, spec.n1)
			mg0 := make([]uint16, spec.n1)
			dec0 := make([]byte, spec.k)
			dispatchFHT128Decode(rx0, mg0, eWords, spec.n1, spec.mDup)
			ok0 := dispatchGMDRSDecodeCT(dec0, rx0, mg0, eWords, spec.n1, spec.k, spec.delta, spec.mDup, spec.rsGen, nil)

			// Pick a non-trivial random message m and form w = Encode(m) ^ eWords.
			msg := make([]byte, spec.k)
			for i := range msg {
				msg[i] = byte(nextU64())
			}
			cw := make([]byte, spec.n1)
			wWords := make([]uint64, spec.vWords)
			encodeRSRMIntoWords(wWords, msg, spec, cw)
			for i := range wWords {
				wWords[i] ^= eWords[i]
			}

			// Verify across EVERY tier:
			//   1) rx(Encode(m) ^ e') == RS(m) ^ rx(e')
			//   2) margin(Encode(m) ^ e') == margin(e')
			//   3) ok(Encode(m) ^ e') == ok(e')
			//   4) When ok0 == 1: Decode_GMD(Encode(m) ^ e') == m ^ Decode_GMD(e')
			//      When ok0 == 0: Decode_GMD(Encode(m) ^ e') == 0 (since bestMsg stays zeroed!)
			wantDec := make([]byte, spec.k)
			if ok0 == 1 {
				for i := 0; i < spec.k; i++ {
					wantDec[i] = msg[i] ^ dec0[i]
				}
			}

			for _, tier := range tiers {
				if err := SetTier(tier); err != nil {
					t.Fatalf("SetTier(%s): %v", tier, err)
				}
				rx := make([]byte, spec.n1)
				mg := make([]uint16, spec.n1)
				dec := make([]byte, spec.k)
				dispatchFHT128Decode(rx, mg, wWords, spec.n1, spec.mDup)
				for u := 0; u < spec.n1; u++ {
					if rx[u] != (cw[u] ^ rx0[u]) {
						t.Fatalf("[%s] %s pat=%d sym=%d: FHT rx coset equivariance violated: got %#02x, want %#02x",
							tier, spec.name, pat, u, rx[u], cw[u]^rx0[u])
					}
					if mg[u] != mg0[u] {
						t.Fatalf("[%s] %s pat=%d sym=%d: FHT margin coset invariance violated: got %d, want %d",
							tier, spec.name, pat, u, mg[u], mg0[u])
					}
				}
				ok := dispatchGMDRSDecodeCT(dec, rx, mg, wWords, spec.n1, spec.k, spec.delta, spec.mDup, spec.rsGen, nil)
				if ok != ok0 {
					t.Fatalf("[%s] %s pat=%d: GMD-RS ok coset invariance violated: got %d, want %d",
						tier, spec.name, pat, ok, ok0)
				}
				if !bytes.Equal(dec, wantDec) {
					t.Fatalf("[%s] %s pat=%d (ok=%d): GMD-RS coset equivariance violated:\n got: %x\nwant: %x",
						tier, spec.name, pat, ok, dec, wantDec)
				}
			}
		}
	}
}

func TestFHT128LargeMDupFallbackParity(t *testing.T) {
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	const (
		n1   = 4
		mDup = 64
	)
	vWords := make([]uint64, 2*n1*mDup)
	syms := [n1]byte{0x00, 0x5A, 0xA5, 0xFF}
	for u := 0; u < n1; u++ {
		w0, w1 := rm17EncodeByteCT(syms[u])
		for rep := 0; rep < mDup; rep++ {
			off := 2 * (u*mDup + rep)
			vWords[off] = w0
			vWords[off+1] = w1
		}
	}
	vWords[0] ^= 0x0000FFFF0000FFFF

	if err := SetTier("purego"); err != nil {
		t.Fatalf("SetTier(purego): %v", err)
	}
	var wantRX [n1]byte
	var wantMargins [n1]uint16
	dispatchFHT128Decode(wantRX[:], wantMargins[:], vWords, n1, mDup)
	if wantRX != syms {
		t.Fatalf("purego mDup=64 decoded %x, want %x", wantRX, syms)
	}

	for _, tier := range AvailableTiers() {
		if err := SetTier(tier); err != nil {
			t.Fatalf("SetTier(%s): %v", tier, err)
		}
		var gotRX [n1]byte
		var gotMargins [n1]uint16
		dispatchFHT128Decode(gotRX[:], gotMargins[:], vWords, n1, mDup)
		if gotRX != wantRX || gotMargins != wantMargins {
			t.Fatalf("[%s] mDup=64 fallback mismatch: got (%x, %v), want (%x, %v)",
				tier, gotRX, gotMargins, wantRX, wantMargins)
		}
	}
}

func computeAVX2ParityTranscriptDigest(t *testing.T) string {
	t.Helper()
	h := sha256.New()
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(0x31 + i*7)
	}
	for idx, ps := range []ParamSet{OHQC1, OHQC3, OHQC5} {
		seed[0] ^= byte(idx + 1)
		pk, dk, err := KeyGenDerand(ps, seed[:])
		if err != nil {
			t.Fatalf("KeyGenDerand(%v): %v", ps, err)
		}
		coins := make([]byte, ps.CoinsSize())
		for i := range coins {
			coins[i] = byte(0xA5 ^ (i * 13))
		}
		ct, ssEnc, err := EncapsDerand(ps, pk, coins)
		if err != nil {
			t.Fatalf("EncapsDerand(%v): %v", ps, err)
		}
		ssDec, err := DecapsFromSeed(ps, dk, ct)
		if err != nil || !bytes.Equal(ssDec, ssEnc) {
			t.Fatalf("DecapsFromSeed(%v) failed: err=%v", ps, err)
		}
		h.Write(pk)
		h.Write(ct)
		h.Write(ssDec)
	}

	// Beyond-hard-radius Soft-Margin GMD-RS rescue trials across OHQC-1, OHQC-3, OHQC-5
	for _, tc := range []struct {
		spec       *paramSpec
		rescueErrs int
	}{
		{&specOHQC1, 20},
		{&specOHQC3, 22},
		{&specOHQC5, 38},
	} {
		spec := tc.spec
		msg := make([]byte, spec.k)
		for i := range msg {
			msg[i] = byte(0x5C + i*11)
		}
		cw := make([]byte, spec.n1)
		wWords := make([]uint64, spec.vWords)
		encodeRSRMIntoWords(wWords, msg, spec, cw)
		// Corrupt rescueErrs > delta blocks just past half distance (low margin), leaving remaining blocks clean
		p0, p1 := rm17EncodeByteCT(0x01)
		nFlip := (64 * spec.mDup) / 2 + 2
		for blk := 0; blk < tc.rescueErrs; blk++ {
			flipped := 0
			base := blk * 2 * spec.mDup
			for rep := 0; rep < spec.mDup && flipped < nFlip; rep++ {
				for bit := 0; bit < 64 && flipped < nFlip; bit++ {
					if (p0>>uint(bit))&1 != 0 {
						wWords[base+2*rep] ^= uint64(1) << uint(bit)
						flipped++
					}
				}
				for bit := 0; bit < 64 && flipped < nFlip; bit++ {
					if (p1>>uint(bit))&1 != 0 {
						wWords[base+2*rep+1] ^= uint64(1) << uint(bit)
						flipped++
					}
				}
			}
		}
		rx := make([]byte, spec.n1)
		margins := make([]uint16, spec.n1)
		dec := make([]byte, spec.k)
		dispatchFHT128Decode(rx, margins, wWords, spec.n1, spec.mDup)
		ok := dispatchGMDRSDecodeCT(dec, rx, margins, wWords, spec.n1, spec.k, spec.delta, spec.mDup, spec.rsGen, nil)
		if ok != 1 || !bytes.Equal(dec, msg) {
			t.Fatalf("%s beyond-hard GMD-RS rescue failed (ok=%d)", spec.name, ok)
		}
		h.Write(rx)
		h.Write(dec)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestAVX2DisableSubfeatEnvParity(t *testing.T) {
	if os.Getenv("OHQC_SUBFEAT_PARITY_CHILD") == "1" {
		if err := SetTier("avx2"); err != nil {
			t.Fatalf("child SetTier(avx2): %v", err)
		}
		t.Logf("AVX2_PARITY_DIGEST=%s", computeAVX2ParityTranscriptDigest(t))
		return
	}
	if !hasAVX2 {
		t.Skip("host CPU lacks AVX2")
	}
	orig := Tier()
	defer func() { _ = SetTier(orig) }()

	if err := SetTier("avx2"); err != nil {
		t.Fatalf("SetTier(avx2): %v", err)
	}
	wantDigest := computeAVX2ParityTranscriptDigest(t)

	cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestAVX2DisableSubfeatEnvParity$")
	cmd.Env = append(os.Environ(),
		"OHQC_SUBFEAT_PARITY_CHILD=1",
		"OHQC_DISABLE_AVX2_SUBFEAT=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("OHQC_DISABLE_AVX2_SUBFEAT=1 child failed: %v\n%s", err, string(out))
	}
	const prefix = "AVX2_PARITY_DIGEST="
	var gotDigest string
	for _, line := range strings.Split(string(out), "\n") {
		if idx := strings.Index(line, prefix); idx >= 0 {
			gotDigest = strings.TrimSpace(line[idx+len(prefix):])
			break
		}
	}
	if gotDigest == "" {
		t.Fatalf("missing %s in child output:\n%s", prefix, string(out))
	}
	if gotDigest != wantDigest {
		t.Fatalf("OHQC_DISABLE_AVX2_SUBFEAT=1 vs default AVX2 digest mismatch:\n got: %s\nwant: %s", gotDigest, wantDigest)
	}
}
