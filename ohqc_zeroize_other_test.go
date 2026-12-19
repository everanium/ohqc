//go:build (!amd64 && !arm64) || purego

package ohqc

import (
	"runtime"
	"runtime/debug"
	"testing"
	"unsafe"
)

const (
	hasSIMDRegProbe     = false
	ohqcResidueGap      = 1 << 10
	ohqcResiduePad      = 2 << 10
	ohqcResidueWindow   = 32 << 10
	ohqcResidueSentinel = uint64(0x5A5A5A5A5A5A5A5A)
	ohqcSIMDWords       = 96
	ohqcStackWords      = ohqcResidueWindow / 8
	ohqcTotalWords      = ohqcStackWords + ohqcSIMDWords
)

func dirtySIMDRegForTest(masked uint64) {
	_ = masked
}

//go:noinline
func ohqcResidueGrow(i int) byte {
	var pad [4 * ohqcResidueWindow]byte
	pad[i] = 1
	return pad[(i+1)%len(pad)]
}

//go:noinline
//go:nocheckptr
func ohqcResidueProbe(fn func(), res []uint64) {
	var anchor uint64
	top := unsafe.Pointer(uintptr(unsafe.Add(unsafe.Pointer(&anchor), -ohqcResidueGap)) &^ 7)
	for i := range res {
		*(*uint64)(unsafe.Add(top, -8*(i+1))) = ohqcResidueSentinel
	}
	ohqcResidueDeep(fn, 0)
	for i := range res {
		res[i] = *(*uint64)(unsafe.Add(top, -8*(i+1)))
	}
}

//go:noinline
func ohqcResidueDeep(fn func(), i int) byte {
	var pad [ohqcResiduePad]byte
	pad[i] = 1
	fn()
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
		clear(dst[ohqcStackWords:])
		ohqcResidueProbe(call, dst[:ohqcStackWords])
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
	_ = t
	_ = tier
	_ = res
}
