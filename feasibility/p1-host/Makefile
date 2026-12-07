CC := clang
BIN := bin
CFLAGS := -O2 -Wall -Wextra -Werror -std=c11
OBJCFLAGS := -O2 -Wall -Wextra -Werror -fobjc-arc

.PHONY: all clean exp001 exp002 exp003 exp004 exp005 exp006 exp012 exp013 exp014

all: $(BIN) exp001 exp002 exp003 exp004 exp005 exp006 exp012 exp013 exp014

$(BIN):
	mkdir -p $(BIN)

exp001: $(BIN)/exp001_adhoc $(BIN)/exp001_hr_jit

exp002: $(BIN)/exp002_adhoc $(BIN)/exp002_hr_jit

exp003: $(BIN)/libexp003_aot_stub.dylib $(BIN)/exp003_adhoc $(BIN)/exp003_hr_jit $(BIN)/exp003_hr_jit_unsigned

exp004: $(BIN)/exp004_arm64 $(BIN)/exp004_x86_64

exp005: $(BIN)/exp005_adhoc $(BIN)/exp005_hr_jit

exp006: $(BIN)/exp006_adhoc $(BIN)/exp006_hr_jit

exp012: $(BIN)/libexp012_guest.dylib $(BIN)/exp012_guest_x86_64 $(BIN)/exp012_adhoc $(BIN)/exp012_hr_jit

exp013: $(BIN)/exp013_adhoc $(BIN)/exp013_hr_jit

exp014: $(BIN)/exp014_x86_child $(BIN)/exp014_arm64_grandchild $(BIN)/exp014_adhoc $(BIN)/exp014_hr_jit $(BIN)/Exp014Host.app $(BIN)/Exp014Target.app

$(BIN)/exp014_x86_child: exp014_x86_child.c | $(BIN)
	$(CC) -arch x86_64 $(CFLAGS) exp014_x86_child.c -o $@
	codesign -f -s - $@

$(BIN)/exp014_arm64_grandchild: exp014_arm64_grandchild.c | $(BIN)
	$(CC) $(CFLAGS) exp014_arm64_grandchild.c -o $@
	codesign -f -s - $@

$(BIN)/exp014_adhoc: exp014_launcher.m common_stats.h | $(BIN)
	$(CC) $(OBJCFLAGS) -framework Foundation -framework AppKit exp014_launcher.m -o $@
	codesign -f -s - $@

$(BIN)/exp014_hr_jit: exp014_launcher.m common_stats.h entitlements/allow-jit.plist | $(BIN)
	$(CC) $(OBJCFLAGS) -framework Foundation -framework AppKit exp014_launcher.m -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit.plist $@

$(BIN)/Exp014Host.app: $(BIN)/exp014_adhoc $(BIN)/exp014_x86_child | $(BIN)
	rm -rf $@
	mkdir -p $@/Contents/MacOS $@/Contents/Resources
	cp $(BIN)/exp014_adhoc $@/Contents/MacOS/exp014_host
	cp $(BIN)/exp014_x86_child $@/Contents/Resources/guest_payload_x86_64
	printf '%s\n' \
	  '<?xml version="1.0" encoding="UTF-8"?>' \
	  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
	  '<plist version="1.0"><dict>' \
	  '<key>CFBundleExecutable</key><string>exp014_host</string>' \
	  '<key>CFBundleIdentifier</key><string>com.openrosetta.exp014.host</string>' \
	  '<key>CFBundleName</key><string>Exp014Host</string>' \
	  '<key>CFBundlePackageType</key><string>APPL</string>' \
	  '<key>LSUIElement</key><true/>' \
	  '</dict></plist>' > $@/Contents/Info.plist
	codesign -f -s - --deep $@

$(BIN)/Exp014Target.app: $(BIN)/exp014_x86_child | $(BIN)
	rm -rf $@
	mkdir -p $@/Contents/MacOS
	cp $(BIN)/exp014_x86_child $@/Contents/MacOS/target_bin
	printf '%s\n' \
	  '<?xml version="1.0" encoding="UTF-8"?>' \
	  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
	  '<plist version="1.0"><dict>' \
	  '<key>CFBundleExecutable</key><string>target_bin</string>' \
	  '<key>CFBundleIdentifier</key><string>com.openrosetta.exp014.target</string>' \
	  '<key>CFBundleName</key><string>Exp014Target</string>' \
	  '<key>CFBundlePackageType</key><string>APPL</string>' \
	  '</dict></plist>' > $@/Contents/Info.plist
	codesign -f -s - --deep $@

$(BIN)/exp013_adhoc: exp013_abi_thunk.m exp013_trampolines_arm64.S common_stats.h | $(BIN)
	$(CC) $(OBJCFLAGS) -framework Foundation -framework CoreGraphics exp013_abi_thunk.m exp013_trampolines_arm64.S -o $@
	codesign -f -s - $@

$(BIN)/exp013_hr_jit: exp013_abi_thunk.m exp013_trampolines_arm64.S common_stats.h entitlements/allow-jit.plist | $(BIN)
	$(CC) $(OBJCFLAGS) -framework Foundation -framework CoreGraphics exp013_abi_thunk.m exp013_trampolines_arm64.S -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit.plist $@

$(BIN)/libexp012_guest.dylib: exp012_guest_lib.c | $(BIN)
	$(CC) -arch x86_64 $(CFLAGS) -shared -install_name @rpath/libexp012_guest.dylib exp012_guest_lib.c -o $@
	codesign -f -s - $@

$(BIN)/exp012_guest_x86_64: exp012_guest_app.c $(BIN)/libexp012_guest.dylib | $(BIN)
	$(CC) -arch x86_64 $(CFLAGS) -Wl,-rpath,@executable_path exp012_guest_app.c $(BIN)/libexp012_guest.dylib -o $@
	codesign -f -s - $@

$(BIN)/exp012_adhoc: exp012_macho_loader.c | $(BIN)
	$(CC) $(CFLAGS) exp012_macho_loader.c -o $@
	codesign -f -s - $@

$(BIN)/exp012_hr_jit: exp012_macho_loader.c entitlements/allow-jit.plist | $(BIN)
	$(CC) $(CFLAGS) exp012_macho_loader.c -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit.plist $@

$(BIN)/exp006_adhoc: exp006_x18_survival.m exp006_worker_arm64.S | $(BIN)
	$(CC) $(OBJCFLAGS) -framework Metal -framework Foundation exp006_x18_survival.m exp006_worker_arm64.S -o $@
	codesign -f -s - $@

$(BIN)/exp006_hr_jit: exp006_x18_survival.m exp006_worker_arm64.S entitlements/allow-jit.plist | $(BIN)
	$(CC) $(OBJCFLAGS) -framework Metal -framework Foundation exp006_x18_survival.m exp006_worker_arm64.S -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit.plist $@

$(BIN)/exp005_adhoc: exp005_metal_g32.m | $(BIN)
	$(CC) $(OBJCFLAGS) -framework Metal -framework Foundation exp005_metal_g32.m -o $@
	codesign -f -s - $@

$(BIN)/exp005_hr_jit: exp005_metal_g32.m entitlements/allow-jit.plist | $(BIN)
	$(CC) $(OBJCFLAGS) -framework Metal -framework Foundation exp005_metal_g32.m -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit.plist $@

$(BIN)/exp004_arm64: exp004_tso_bench.c exp004_kernels_arm64.S common_stats.h | $(BIN)
	$(CC) $(CFLAGS) -c exp004_tso_bench.c -o $(BIN)/exp004_tso_bench.o
	$(CC) $(CFLAGS) -march=armv8.9-a+rcpc3 -c exp004_kernels_arm64.S -o $(BIN)/exp004_kernels_arm64.o
	$(CC) $(CFLAGS) $(BIN)/exp004_tso_bench.o $(BIN)/exp004_kernels_arm64.o -o $@
	codesign -f -s - $@

$(BIN)/exp004_x86_64: exp004_x86_control.c common_stats.h | $(BIN)
	$(CC) -arch x86_64 $(CFLAGS) exp004_x86_control.c -o $@
	codesign -f -s - $@

$(BIN)/libexp003_aot_stub.dylib: exp003_aot_stub.c | $(BIN)
	$(CC) $(CFLAGS) -shared -fPIC exp003_aot_stub.c -o $@
	codesign -f -s - $@

$(BIN)/exp003_adhoc: exp003_map_jit.c common_stats.h | $(BIN)
	$(CC) $(CFLAGS) exp003_map_jit.c -o $@
	codesign -f -s - $@

$(BIN)/exp003_hr_jit: exp003_map_jit.c common_stats.h entitlements/allow-jit.plist | $(BIN)
	$(CC) $(CFLAGS) exp003_map_jit.c -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit.plist $@

$(BIN)/exp003_hr_jit_unsigned: exp003_map_jit.c common_stats.h entitlements/allow-jit-unsigned.plist | $(BIN)
	$(CC) $(CFLAGS) exp003_map_jit.c -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit-unsigned.plist $@

$(BIN)/exp002_adhoc: exp002_faults.c common_stats.h | $(BIN)
	$(CC) $(CFLAGS) exp002_faults.c -o $@
	codesign -f -s - $@

$(BIN)/exp002_hr_jit: exp002_faults.c common_stats.h entitlements/allow-jit.plist | $(BIN)
	$(CC) $(CFLAGS) exp002_faults.c -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit.plist $@

$(BIN)/exp001_adhoc: exp001_g32_base.c common_stats.h | $(BIN)
	$(CC) $(CFLAGS) exp001_g32_base.c -o $@
	codesign -f -s - $@

$(BIN)/exp001_hr_jit: exp001_g32_base.c common_stats.h entitlements/allow-jit.plist | $(BIN)
	$(CC) $(CFLAGS) exp001_g32_base.c -o $@
	codesign -f -s - -o runtime --entitlements entitlements/allow-jit.plist $@

clean:
	rm -rf $(BIN)
