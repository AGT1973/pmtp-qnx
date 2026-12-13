# PMTP-QNX Makefile (QNX Neutrino 8.0 x86_64 / aarch64le + Linux Host Verification)
CXX_QNX ?= qcc
CXX_HOST ?= g++
CXXFLAGS_COMMON = -std=gnu++20 -D_QNX_SOURCE -O3 -Wall -Wextra -Iinclude

.PHONY: all qnx_x86_64 qnx_aarch64 host clean

all: qnx_x86_64

qnx_x86_64:
	@mkdir -p build
	$(CXX_QNX) -Vgcc_ntox86_64 $(CXXFLAGS_COMMON) src/pmtp_qnx_bench.cpp -o build/pmtp_qnx_bench_x86_64 -lm

qnx_aarch64:
	@mkdir -p build
	$(CXX_QNX) -Vgcc_ntoaarch64le $(CXXFLAGS_COMMON) src/pmtp_qnx_bench.cpp -o build/pmtp_qnx_bench_aarch64 -lm

host:
	@mkdir -p build
	$(CXX_HOST) $(CXXFLAGS_COMMON) src/pmtp_qnx_bench.cpp -o build/pmtp_qnx_bench_host -lm -lpthread

clean:
	rm -rf build
