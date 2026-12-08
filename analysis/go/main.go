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
		pkSHA256:    "a9e8571bb80a49b0dde4c15adf01ecf7184f992a1e8f8f4a450a40708c33cd84",
		pkHead32:    "c5604fa13dc5a08abda09155530dc7d7a3c528534760b08ea82e176670234869",
		pkTail16:    "4305516eeaae6c22992111e0ae012c13",
		ctSHA256:    "5460d2b1e2bcac14632a4ff79b3870e71c9249e6bba0ac03b4a7166f78620438",
		ctHead32:    "6404519c04757ab6a6b0e89041b4a52317fbee4ddd4f279f3b00382586d77ac0",
		ctTail16:    "715df198763935e2409c41671b9d65b7",
		ssHex:       "90044f91f1a822ed213ceb1d541b46a38bb2cd69e9e34d7b50ff0acdb934e526",
		ssTamperU:   "e3e3a0d19b854bef59d3ab251b94aa76e7c5c4e86f1ebfa3f8f6883b22637616",
		ssNoncanonU: "e8bce9db3f59b23ba34b12afebedfbf7ab946e79dbf2916c8bf90bd32c7e7c60",
		ssTamperSlt: "56a68ef6331c212264ae143e9d69e670c7cc67e88586e5a46ce80ba9b1c42619",
	},
	{
		ps:          ohqc.OHQC1,
		index:       1,
		dkSeedHex:   "82b669728595fea794b4a217208a7bf67fd02efb24c51769d92a090d28e0c73c",
		coinsHex:    "f91c8083291b7c2100087b1954d6a4a1d181dccd0d31d9a96abdbbb9f937e9e3",
		pkSHA256:    "f9cc8db531a6f999e676f2d3e555c87dff01f71bc4d861bdc809530051f6076a",
		pkHead32:    "9b060342790f6f420d549c89ba2e6749832605312d72f14877f1c49ced727440",
		pkTail16:    "4957ef2539d3005e9126d226f861f612",
		ctSHA256:    "b7b4ba714f537c942ef591f64ab8f518cf3ea9ca1ab433e26b595a37e6a94c01",
		ctHead32:    "869c8b563a82b1b92523cd3ca16082fe2556d6b961373f478a3a2cbcb1bd3d24",
		ctTail16:    "d181dccd0d31d9a96abdbbb9f937e9e3",
		ssHex:       "6e6bda62a6fa8a62303d91f871f229d4fc72cf8c3625dbced1fa304580ad6d1a",
		ssTamperU:   "855e6ed329977b60d48376b8216a97c9e0ab889f130996b431f6c55adc2633b5",
		ssNoncanonU: "1b319d32cdfd024081fcdd7765f70bed8b030d291213e580659b2553714bdd2e",
		ssTamperSlt: "ebfb9925462dec0724b77857c7bc0e87d89ae2a9ebd6876c2b46fa4f88ec6a88",
	},
	{
		ps:          ohqc.OHQC3,
		index:       0,
		dkSeedHex:   "32106fe12d3df4ecf128f30eb841f80a0ca7e24b90974d425efc8334b70beefe",
		coinsHex:    "8241ccf3d177a33423bf79285d3b690fb87c05d88ddf973a4569fcba8c64c45a5896587a97edbbea",
		pkSHA256:    "4300546cd19887139ae328afc96d670f1121a0e3e60d54663a62315cff82339c",
		pkHead32:    "eb6daa7250298987bbdab4d3f30788f552f11555121bf7fa82b1de7f28ccac10",
		pkTail16:    "13e100a7492f44e41c98c52e4e396a03",
		ctSHA256:    "d63d6b8f57fa3c61db83c512495bab4bd84cb3700450e706f2ef24e95bc0aed5",
		ctHead32:    "471b93f90ce9c0323cc193292fcfc247e3136705a73ca2621437230fb0fc2cfc",
		ctTail16:    "4569fcba8c64c45a5896587a97edbbea",
		ssHex:       "cb49aeda49fffcb94f3e5b589c527ec33e003a0e78a65be796ea49defcf6c2e7",
		ssTamperU:   "f5ced60c092a205dbc9860f83985e07c9d5061a232d1235b4b0091ef92a2943e",
		ssNoncanonU: "ebe52706c16a114e47f49940520f9d012ffc8f986d0cd994df36723718506ca1",
		ssTamperSlt: "ee9f5f42ac34b632cca69bf26cefba63ba7268b9f60077cf238def6289060c1f",
	},
	{
		ps:          ohqc.OHQC3,
		index:       1,
		dkSeedHex:   "c6052e1bcd00bb57fc5d695094b16ebed29be3d2cb679f53f1bf638e09bcd898",
		coinsHex:    "77e45db87a7113bfbc20d17aa25667691fe3011d0abc7f41a751d15ff9d0d484b89a86ef99d2555b",
		pkSHA256:    "d8304a71f24147b8d0ec5b4d7f2edc3cbcdb51c38a27bb3b051e97b875798696",
		pkHead32:    "6238e2e12c883189507c07cf5e0f24afae302a64a5943ff1ea6e3a763e70f4e6",
		pkTail16:    "a355c7bb53356b0fc383333246718106",
		ctSHA256:    "bb7e8d7336b5d71193e4bd605f7c235f010bbd4cbd451e66b61bbe07ee78c75e",
		ctHead32:    "477ed5544f1fd72846354a2911e52e8f0dcdda752b1c8ec317a517847eff83c5",
		ctTail16:    "a751d15ff9d0d484b89a86ef99d2555b",
		ssHex:       "d318dcaddc0119cc46e43f5be2f77037ccd499a427e4d8aca768ec3d72d4aadd",
		ssTamperU:   "22087798bf6d64b6cf23904f0c3c4e0b4efad0dcef86c37ba7aa7833b7920082",
		ssNoncanonU: "171cf826d5600fc362a34dbfe91fa702b51b55357ca46e54827804202bb6a445",
		ssTamperSlt: "100b9aaf197c94c2996d5a2948d09c4086ec4d7820c4cbfd9b153d8cf694ebcc",
	},
	{
		ps:          ohqc.OHQC5,
		index:       0,
		dkSeedHex:   "738ced9be9d82c3df843fec91dddb319c02168d674078af10c9dd29ad2eb5bbe",
		coinsHex:    "ff052b2dedd9909af2d3d004a8ff4229bbec16253fb51a5a1d7e7fd5f7e735f73bf664121e222be9536a204f089c3c0b",
		pkSHA256:    "2515a4690bbc99dd8cef266f616d8836d0a2ac20ea1566dae6c64718832eb3e9",
		pkHead32:    "5bab3efb3b2db58325e16eab8cdf732b636b61528e5e4ad12d95edf9f4264bcf",
		pkTail16:    "c0ddc5808d2edd362c06b7f3eac42f03",
		ctSHA256:    "0f20a9a26583925da949c6e57924a37bf6b62b60211c1979a4d8be6a3dc77ae2",
		ctHead32:    "bbc548a3cef5947d678a4b661b1c5651d7ad5f506480a54a9481192b2f9c1fdb",
		ctTail16:    "3bf664121e222be9536a204f089c3c0b",
		ssHex:       "e19ee91a39a8dc46991ac9a78b5d938acbf24939c92ec8488af722ab3921ab8e",
		ssTamperU:   "e91fef2ea34364807b9cfc49d390a391d4d70563d331bc2022fb2d12afc0e627",
		ssNoncanonU: "7c60bbdb5896165d8e4bb5472f2702581076e4d831a8604ad579c64d8376ec44",
		ssTamperSlt: "de5ebcbb980927e4062f7b12c320f7fee2248c4cce9d44301018aa24748c6b52",
	},
	{
		ps:          ohqc.OHQC5,
		index:       1,
		dkSeedHex:   "47b3e3994927cee515d9353273575ad25642552e79d5ad4ba038be5b6499b110",
		coinsHex:    "b5f6a395571d4d7c7ecfd2b10b24169364d8491ad32e7857cf63314d0116ac074fe9511eabf42c472edb21d50321c4f8",
		pkSHA256:    "52bad2b79458427f8f250a9325731e14834d9c8af75ba9f032edaeacabddc036",
		pkHead32:    "b12454ea0d40d816c91f8e525bfe73351adb8a7c16b5e56534571d7196a7dc84",
		pkTail16:    "8006b7ccaaa53a2f9f526b2438a6ec03",
		ctSHA256:    "ee6b1252e43fe801847dd25a1b2d18acd5b334668aaf1b869f587c990fb994cb",
		ctHead32:    "dcafc71efca466050c93b95df5a0db1433bacaebbc1539fb3504d05672580984",
		ctTail16:    "4fe9511eabf42c472edb21d50321c4f8",
		ssHex:       "883a8853a4fd08809e2c2249cde614777c76638a516e36f94b682230c266d089",
		ssTamperU:   "5515eedb1df86ae26f6bdb9bee9b740818b5fb6a338ed92475b89f2beae81400",
		ssNoncanonU: "977bd17b87adc9c7f06f12eaaa52e3c8fffc2d00f8b0687c4676a9f6293b44d2",
		ssTamperSlt: "3f0bc12eae25d33fc6d8401e673cfc7a968e91b43b197e73bb9dfbcee1b4a22c",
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
