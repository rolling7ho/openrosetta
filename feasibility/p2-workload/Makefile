# Stage P2 Workload & ABI Probe Makefile
CLANGXX = clang++
SWIFTC = swiftc
BIN = bin

all: $(BIN)/exp016_cpp_unwind $(BIN)/exp016_swift_x86_64.o $(BIN)/exp016_swift_arm64.o

$(BIN):
	mkdir -p $(BIN)

$(BIN)/exp016_cpp_unwind: exp016_cpp_unwind.cpp exp016_cpp_trampoline_arm64.S | $(BIN)
	$(CLANGXX) -O2 -arch arm64 -std=c++20 exp016_cpp_unwind.cpp exp016_cpp_trampoline_arm64.S -o $@
	codesign -f -s - $@

$(BIN)/exp016_swift_x86_64.o: exp016_swift_abi.swift | $(BIN)
	$(SWIFTC) -O -parse-as-library -target x86_64-apple-macos15 -emit-object exp016_swift_abi.swift -o $@

$(BIN)/exp016_swift_arm64.o: exp016_swift_abi.swift | $(BIN)
	$(SWIFTC) -O -parse-as-library -target arm64-apple-macos15 -emit-object exp016_swift_abi.swift -o $@

clean:
	rm -rf $(BIN)

.PHONY: all clean
