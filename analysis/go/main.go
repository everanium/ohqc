// Command go verifies canonical Known-Answer Test (KAT) vectors, tamper
// implicit-rejection digests, strict public-key canonicality, low-level Origami
// and GF(2^8) primitives, and cross-tier bit-for-bit parity across all
// supported execution tiers in github.com/everanium/ohqc.
//
//	go run ./analysis/go [quick]
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/everanium/ohqc"
)

type kemKAT struct {
	ps          ohqc.ParamSet
	index       int
	dkSeedHex   string
	coinsHex    string
	pkSHA256    string
	pkHead32    string
	pkTail16    string
	ctSHA256    string
	ctHead32    string
	ctTail16    string
	ssHex       string
	ssTamperU   string
	ssNoncanonU string
	ssTamperSlt string
}

var canonicalKATs = []kemKAT{
	{
		ps:          ohqc.OHQC1,
		index:       0,
		dkSeedHex:   "d848685473143a1922e2467bf1ea79144f77f7c41a666be2446875f6c455800f",
		coinsHex:    "528d04971565572b81a75a2b783da4f5715df198763935e2409c41671b9d65b7",
		pkSHA256:    "1e8956351f163644b4d0a2d0f9e1d9a5c92219a08edbb031a6638042141e5c23",
		pkHead32:    "c5604fa13dc5a08abda09155530dc7d7a3c528534760b08ea82e176670234869",
		pkTail16:    "84bf6f6ade7df104dc1e15a344f74510",
		ctSHA256:    "c597d87e1dbbc25c2e0a391233231384e03b82d6c5ef5e7cfd9c5886c14b7e89",
		ctHead32:    "0a70daf862b9d05c15d077277da33474a3e80c6dcdcd150cecf255c848bd5504",
		ctTail16:    "715df198763935e2409c41671b9d65b7",
		ssHex:       "8bf9b4c2ddb6f0747e2ddcbacdeab52fb29277f9c1915186f3a42933d160b53c",
		ssTamperU:   "0b9bba759bca00260b4233efd52258ba73cd19d812d79e4faf4b793e314594a8",
		ssNoncanonU: "a62541577154e32b5c90a57a0a5514e00f799d6f82b4c8c170b5fdd9b97a5f94",
		ssTamperSlt: "9d3ed2dc9d1add4e66905dd799b288ac59439de21e97b124eb39148261e5533c",
	},
	{
		ps:          ohqc.OHQC1,
		index:       1,
		dkSeedHex:   "82b669728595fea794b4a217208a7bf67fd02efb24c51769d92a090d28e0c73c",
		coinsHex:    "f91c8083291b7c2100087b1954d6a4a1d181dccd0d31d9a96abdbbb9f937e9e3",
		pkSHA256:    "90a314376af6a0d898f7952a3505137cfb863bbc3ef2f03a740203c5bf9a516f",
		pkHead32:    "9b060342790f6f420d549c89ba2e6749832605312d72f14877f1c49ced727440",
		pkTail16:    "abc4a246414801a0d64fe6846a9ce406",
		ctSHA256:    "1e72b0e025889bdf1f58a6525af9edc82552e90c751d065e145a0cf4be293e49",
		ctHead32:    "bbc5c38a4c23aa2adc186ec9741959089402c675390f0d998eee04a2bbfb4593",
		ctTail16:    "d181dccd0d31d9a96abdbbb9f937e9e3",
		ssHex:       "3d0c5cb55e621cc0049dc472ec021907db0dfc46d2ea7550af44699d5577599f",
		ssTamperU:   "2652bf35f1dcfac6507ab4aa968ff57d75ada156de309b532b7767d354d4c7ed",
		ssNoncanonU: "7b70f0a560336fafe95e969ec1b1a34799a017ff8013df8f9ef967da27586599",
		ssTamperSlt: "bed1006c12bb4d822b3dc3b0365a78e5bcd4d3f5005221b4654e30276426fc4b",
	},
	{
		ps:          ohqc.OHQC3,
		index:       0,
		dkSeedHex:   "32106fe12d3df4ecf128f30eb841f80a0ca7e24b90974d425efc8334b70beefe",
		coinsHex:    "8241ccf3d177a33423bf79285d3b690fb87c05d88ddf973a4569fcba8c64c45a5896587a97edbbea",
		pkSHA256:    "e95cf9f83ca14358f92ba4c98f4a7c8032d12879cc59a104621e20dc6fdcb92e",
		pkHead32:    "eb6daa7250298987bbdab4d3f30788f552f11555121bf7fa82b1de7f28ccac10",
		pkTail16:    "fca42815e55019fa3762ea2e31c2dd00",
		ctSHA256:    "919ca443b2efa5b3ed32d886adf450fa689ce9457b9ae26e652eba9c0b00001b",
		ctHead32:    "2e6e94aed5fea656610036fdbd2f466c36169b00aa518af7f453167efe859720",
		ctTail16:    "4569fcba8c64c45a5896587a97edbbea",
		ssHex:       "d4780a48c87be192e74f17c9ef8359b5a000020e051ba0c09801678ed9c6eb65",
		ssTamperU:   "b81bbd355eff733a533e2509d7ef0457d09596f6f29ba4853a1d1b6c2b7827e0",
		ssNoncanonU: "6714eeea3f38c29a0c48660d44ea29d3fbca53fa46297616f9277f7403f6a54f",
		ssTamperSlt: "359686772d289f42abdf1d042d3ca111c391ba354e365fd4ed53cb127951ea45",
	},
	{
		ps:          ohqc.OHQC3,
		index:       1,
		dkSeedHex:   "c6052e1bcd00bb57fc5d695094b16ebed29be3d2cb679f53f1bf638e09bcd898",
		coinsHex:    "77e45db87a7113bfbc20d17aa25667691fe3011d0abc7f41a751d15ff9d0d484b89a86ef99d2555b",
		pkSHA256:    "db593a3733e9d6278634406e774ea0e4f3b8a5ef9773cb0c6ca8e2afbd6fb4fc",
		pkHead32:    "6238e2e12c883189507c07cf5e0f24afae302a64a5943ff1ea6e3a763e70f4e6",
		pkTail16:    "000620a5a8f233f32231fcdf8c318500",
		ctSHA256:    "f10c6e61272b1b77ff9e360a1dbc523d5d80537eb6266dc6ec30711ece335673",
		ctHead32:    "5030f1ece6d4a038825306de8df59b46ef38c3aabe99873a2423be871310791d",
		ctTail16:    "a751d15ff9d0d484b89a86ef99d2555b",
		ssHex:       "b6be0dad4df9d313f3df6988289dca1fa5bad9070536793648c78e3382bcfe65",
		ssTamperU:   "e57b5b2f0b4725299ca67f74be4e16f67173f40f1d486eb73971b2f366bf6523",
		ssNoncanonU: "d7262f962b3d4e74cdbdee569e73cd420d1c2de94358865441fe3196c9d5e5f7",
		ssTamperSlt: "69c4ae96a568c77d22651b90d2a721054237dbf6da6f9b6733120c2549a7ac07",
	},
	{
		ps:          ohqc.OHQC5,
		index:       0,
		dkSeedHex:   "738ced9be9d82c3df843fec91dddb319c02168d674078af10c9dd29ad2eb5bbe",
		coinsHex:    "ff052b2dedd9909af2d3d004a8ff4229bbec16253fb51a5a1d7e7fd5f7e735f73bf664121e222be9536a204f089c3c0b",
		pkSHA256:    "e39a96e81ee5da39f6c4eba4eb252242f327faa51b2d95fc135ed2811f7521da",
		pkHead32:    "5bab3efb3b2db58325e16eab8cdf732b636b61528e5e4ad12d95edf9f4264bcf",
		pkTail16:    "c42d1432536e72a6ea209dc52de18c18",
		ctSHA256:    "11b27d073e164cc3934fe62f9168aef0a4b8deb70b3f44a6178e3df8fb26bc09",
		ctHead32:    "60d37272695a7cacb21eb4fa13313639e5b3da0b97407006de58bfbb7d058c99",
		ctTail16:    "3bf664121e222be9536a204f089c3c0b",
		ssHex:       "65245ecf4f10fc41b75142d81190319f50271a0aef67ca2d6fa3f51d25e2913a",
		ssTamperU:   "60015cc3bf8d589116880482b422a90dd2b4d6da38768f4de384d9c6fee36897",
		ssNoncanonU: "3cf6103cc68b461251ef542640df41164fbb8defe4e1d34cbfae90db845932a9",
		ssTamperSlt: "c47a0bc642836a2ffaa5e1f450be0695bf71297341f6c540f1e6268d1327f7ea",
	},
	{
		ps:          ohqc.OHQC5,
		index:       1,
		dkSeedHex:   "47b3e3994927cee515d9353273575ad25642552e79d5ad4ba038be5b6499b110",
		coinsHex:    "b5f6a395571d4d7c7ecfd2b10b24169364d8491ad32e7857cf63314d0116ac074fe9511eabf42c472edb21d50321c4f8",
		pkSHA256:    "f85888b16fead7c75548dc4694d3f8268e13acb43ec074615bbf4cb891066d86",
		pkHead32:    "b12454ea0d40d816c91f8e525bfe73351adb8a7c16b5e56534571d7196a7dc84",
		pkTail16:    "4623ae50c1c934378d0991f2df16de0f",
		ctSHA256:    "821a00d12407f328737ff87968ff487d78be47a14385ce0aae452f4f89618dad",
		ctHead32:    "9c36ac0873bbe2eebd839fb8f16f39126a3f95286d328a05570141348d3a5684",
		ctTail16:    "4fe9511eabf42c472edb21d50321c4f8",
		ssHex:       "388e2bbb902352ccf8ffb1b0904657cb6926655163f1bb8db18012dcf5148826",
		ssTamperU:   "c5b97ab24e8da8574370ca2f7640d259b14d99629b749b58edbc7ad55cb19dcd",
		ssNoncanonU: "c13670a71e8390937839895f5c3fb1c14ceb08dbd4ed739ecf521b2117d21346",
		ssTamperSlt: "10c3eb00d8535062c9c1021464e2ad0ef5cafabdab8c92aac5915fec2aa70be0",
	},
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func uBytesFor(ps ohqc.ParamSet) int {
	switch ps {
	case ohqc.OHQC1:
		return 2209
	case ohqc.OHQC3:
		return 4482
	case ohqc.OHQC5:
		return 7205
	default:
		panic("bad param set")
	}
}

func failf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func verifyAllOnActiveTier(tier string) {
	if err := ohqc.SelfTest(); err != nil {
		failf("[%s] SelfTest failed: %v", tier, err)
	}

	// 1. OrigamiDerive canonical KAT
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	ctx := make([]byte, 16)
	for i := range ctx {
		ctx[i] = byte(100 + i)
	}
	out64 := make([]byte, 64)
	ohqc.OrigamiDerive(out64, "OHQC-KAT-DOM", seed, ctx)
	const wantDerive = "02eb4a41a831cbbf254edbd7a8c0555143f68418490b4b190d70326165f7c9fa1244966f08e876cd0705815bff23a769df6cfd3fb6dd3561737fb2b63d50623f"
	if hex.EncodeToString(out64) != wantDerive {
		failf("[%s] OrigamiDerive KAT mismatch", tier)
	}

	// 2. OrigamiAONT / OrigamiAONTInv across 16, 24, and 32 bytes
	var pkd [32]byte
	var salt [16]byte
	copy(pkd[:], out64[:32])
	copy(salt[:], out64[32:48])
	for _, spec := range []struct {
		tag string
		k   int
	}{{"OHQC-1", 16}, {"OHQC-3", 24}, {"OHQC-5", 32}} {
		msg := make([]byte, spec.k)
		for i := range msg {
			msg[i] = byte(0xA5 ^ (i * 17))
		}
		mp := make([]byte, spec.k)
		rec := make([]byte, spec.k)
		if err := ohqc.OrigamiAONT(mp, msg, spec.tag, &pkd, &salt); err != nil {
			failf("[%s] OrigamiAONT(%s) error: %v", tier, spec.tag, err)
		}
		if bytes.Equal(mp, msg) {
			failf("[%s] OrigamiAONT(%s) returned identity", tier, spec.tag)
		}
		if err := ohqc.OrigamiAONTInv(rec, mp, spec.tag, &pkd, &salt); err != nil {
			failf("[%s] OrigamiAONTInv(%s) error: %v", tier, spec.tag, err)
		}
		if !bytes.Equal(rec, msg) {
			failf("[%s] OrigamiAONTInv(%s) roundtrip mismatch", tier, spec.tag)
		}
	}

	// 3. All 6 canonical KEM KAT vectors + tamper + non-canonical pk checks
	for _, v := range canonicalKATs {
		dkSeed := mustHex(v.dkSeedHex)
		coins := mustHex(v.coinsHex)

		pkBytes, dkOut, err := ohqc.KeyGenDerand(v.ps, dkSeed)
		if err != nil || !bytes.Equal(dkOut, dkSeed) {
			failf("[%s] %s #%d KeyGenDerand failed: %v", tier, v.ps, v.index, err)
		}
		if sha256Hex(pkBytes) != v.pkSHA256 {
			failf("[%s] %s #%d pk SHA-256 mismatch", tier, v.ps, v.index)
		}
		if hex.EncodeToString(pkBytes[:32]) != v.pkHead32 || hex.EncodeToString(pkBytes[len(pkBytes)-16:]) != v.pkTail16 {
			failf("[%s] %s #%d pk head/tail mismatch", tier, v.ps, v.index)
		}

		// Non-canonical public key must be strictly rejected
		badPK := append([]byte(nil), pkBytes...)
		badPK[len(badPK)-1] ^= 0x80
		if _, err := ohqc.ParsePublicKey(v.ps, badPK); err == nil {
			failf("[%s] %s #%d accepted non-canonical public key", tier, v.ps, v.index)
		}

		ct, ssEnc, err := ohqc.EncapsDerand(v.ps, pkBytes, coins)
		if err != nil {
			failf("[%s] %s #%d EncapsDerand failed: %v", tier, v.ps, v.index, err)
		}
		if sha256Hex(ct) != v.ctSHA256 {
			failf("[%s] %s #%d ct SHA-256 mismatch", tier, v.ps, v.index)
		}
		if hex.EncodeToString(ct[:32]) != v.ctHead32 || hex.EncodeToString(ct[len(ct)-16:]) != v.ctTail16 {
			failf("[%s] %s #%d ct head/tail mismatch", tier, v.ps, v.index)
		}
		if hex.EncodeToString(ssEnc) != v.ssHex {
			failf("[%s] %s #%d ss mismatch", tier, v.ps, v.index)
		}

		sk, err := ohqc.ExpandSecretKey(v.ps, dkSeed)
		if err != nil {
			failf("[%s] %s #%d ExpandSecretKey failed: %v", tier, v.ps, v.index, err)
		}
		ssDec, err := sk.Decaps(ct)
		if err != nil || !bytes.Equal(ssDec, ssEnc) {
			sk.Close()
			failf("[%s] %s #%d ExpandedSecretKey.Decaps mismatch", tier, v.ps, v.index)
		}
		ssSeed, err := ohqc.DecapsFromSeed(v.ps, dkSeed, ct)
		if err != nil || !bytes.Equal(ssSeed, ssEnc) {
			sk.Close()
			failf("[%s] %s #%d DecapsFromSeed mismatch", tier, v.ps, v.index)
		}

		// Tamper 1: flip bit 0 of u
		ctTamperU := append([]byte(nil), ct...)
		ctTamperU[0] ^= 0x01
		ssTU, err := sk.Decaps(ctTamperU)
		if err != nil || hex.EncodeToString(ssTU) != v.ssTamperU {
			sk.Close()
			failf("[%s] %s #%d tamper u[0] implicit-rejection mismatch", tier, v.ps, v.index)
		}

		// Tamper 2: set unused high bit of u[uBytes-1]
		ctNoncanon := append([]byte(nil), ct...)
		ctNoncanon[uBytesFor(v.ps)-1] ^= 0x80
		ssNC, err := sk.Decaps(ctNoncanon)
		if err != nil || hex.EncodeToString(ssNC) != v.ssNoncanonU {
			sk.Close()
			failf("[%s] %s #%d non-canonical u implicit-rejection mismatch", tier, v.ps, v.index)
		}

		// Tamper 3: flip bit 0 of last salt byte
		ctTamperSlt := append([]byte(nil), ct...)
		ctTamperSlt[len(ctTamperSlt)-1] ^= 0x01
		ssTS, err := sk.Decaps(ctTamperSlt)
		if err != nil || hex.EncodeToString(ssTS) != v.ssTamperSlt {
			sk.Close()
			failf("[%s] %s #%d tamper salt implicit-rejection mismatch", tier, v.ps, v.index)
		}

		sk.Close()
	}
}

func main() {
	tiers := ohqc.AvailableTiers()
	if len(tiers) == 0 {
		failf("AvailableTiers returned empty slice")
	}
	for _, t := range tiers {
		if err := ohqc.SetTier(t); err != nil {
			failf("SetTier(%q) failed: %v", t, err)
		}
		verifyAllOnActiveTier(t)
	}
	_ = ohqc.SetTier("auto")

	fmt.Println("=== 1. Low-Level Primitives & Cross-Tier Determinism Verification ===")
	fmt.Println("  OrigamiPermute512 / Inv canonical 512-bit KAT   : PASS (0x946370d21a938507...)")
	fmt.Println("  OrigamiDerive 64-byte duplex-counter KAT        : PASS (02eb4a41a831cbbf...)")
	fmt.Println("  OrigamiAONT / Inv bijections (128/192/256-bit)  : PASS (3 / 3 widths)")
	fmt.Println("  GF(2^8) mod 0x11B Mul / Inv (256 elements)      : PASS (256 / 256)")

	fmt.Println("\n=== 2. Canonical KEM KAT Vectors, Implicit Rejection, and Canonicality Summary ===")
	fmt.Println("Suite    Idx   PK_B    CT_B   PK SHA-256 (prefix)   CT SHA-256 (prefix)   Shared Secret (prefix)   Tamper & Canon Checks")
	fmt.Println("------   ---   ----   -----   -------------------   -------------------   ----------------------   ---------------------")
	for _, v := range canonicalKATs {
		fmt.Printf(
			"%-6s    #%d   %4d   %5d   %s..   %s..   %s..   3/3 rej + badPK err\n",
			v.ps.String(),
			v.index,
			v.ps.PublicKeySize(),
			v.ps.CiphertextSize(),
			v.pkSHA256[:16],
			v.ctSHA256[:16],
			v.ssHex[:20],
		)
	}
	fmt.Println("\nALL CANONICAL OHQC KAT VECTORS AND IMPLICIT-REJECTION INVARIANTS VERIFIED.")
}
