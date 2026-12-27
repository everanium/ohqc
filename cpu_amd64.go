//go:build amd64 && !purego

package ohqc

import (
	"os"

	"golang.org/x/sys/cpu"
)

var (
	hasVPCLMUL256 bool
	hasGFNI       bool
)

func cpuid(eaxArg, ecxArg uint32) (eax, ebx, ecx, edx uint32)

func probeCPU() (pclmul, avx2, avx512, arm64 bool) {
	pclmul = cpu.X86.HasSSE41 && cpu.X86.HasPCLMULQDQ
	avx2 = pclmul && cpu.X86.HasAVX && cpu.X86.HasAVX2 && cpu.X86.HasBMI1
	var rawVPCLMUL256, rawGFNI bool
	if avx2 {
		_, _, ecx7, _ := cpuid(7, 0)
		rawVPCLMUL256 = ecx7&(1<<10) != 0
		rawGFNI = ecx7&(1<<8) != 0
		if disable := os.Getenv("OHQC_DISABLE_AVX2_SUBFEAT"); disable == "" || disable == "0" {
			hasVPCLMUL256 = rawVPCLMUL256
			hasGFNI = rawGFNI
		}
	}
	avx512 = avx2 &&
		cpu.X86.HasPOPCNT &&
		cpu.X86.HasAVX512 &&
		cpu.X86.HasAVX512F &&
		cpu.X86.HasAVX512BW &&
		cpu.X86.HasAVX512DQ &&
		cpu.X86.HasAVX512VL &&
		cpu.X86.HasAVX512VPCLMULQDQ &&
		cpu.X86.HasAVX512GFNI &&
		rawVPCLMUL256 &&
		rawGFNI
	return
}
