//go:build (!amd64 && !arm64) || purego

package ohqc

func dispatchOrigamiPermute512(state *[8]uint64) {
	origamiPermute512PureGo(state)
}

func dispatchOrigamiPermute512Raw(state *[8]uint64) {
	origamiPermute512Body(state)
}

func dispatchOrigamiAbsorbBlocks256(state *[8]uint64, data []byte, nBlocks int) {
	origamiAbsorbBlocks256PureGo(state, data, nBlocks)
}

func dispatchOrigamiCounterXOR(state *[8]uint64, dst []byte, startCtr uint64, nBlocks int) {
	origamiCounterXORBlocksPureGo(state, dst, startCtr, nBlocks)
}

func dispatchScatterSupportCT(words []uint64, wIdx []uint32, bitMask []uint64, sc *kemScratch) {
	scatterSupportCTPureGo(words, wIdx, bitMask, sc)
}

func dispatchPolyMulMod(out, a, b []uint64, wCount, nBits int) {
	polyMulModPureGo(out, a, b, wCount, nBits)
}

func dispatchFHT128Decode(rxOut []byte, marginsOut []uint16, vWords []uint64, n1, mDup int) {
	fht128DecodePureGo(rxOut, marginsOut, vWords, n1, mDup)
}

func dispatchRSEncode(cwOut, msg []byte, n1, k, delta int, genPoly []byte) {
	rsEncodePureGo(cwOut, msg, n1, k, delta, genPoly)
}

func dispatchRSDecodeCT(msgOut, rx []byte, n1, k, delta int) uint32 {
	return rsDecodeCTPureGo(msgOut, rx, n1, k, delta)
}

func dispatchGMDRSDecodeCT(msgOut, rx []byte, margins []uint16, wWords []uint64, n1, k, delta, mDup int, genPoly []byte, sc *kemScratch) uint32 {
	return gmdRSDecodeCTPureGo(msgOut, rx, margins, wWords, n1, k, delta, mDup, genPoly, sc)
}

func dispatchKeccakF1600(state *[25]uint64) {
	keccakF1600PureGo(state)
}

func dispatchKeccakF1600Raw(state *[25]uint64) {
	keccakF1600Body(state)
}

func wipePureGoKernelStack() {
	wipeKernelStack()
}
