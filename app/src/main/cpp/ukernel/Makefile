# android-ukernel — 一键构建/测试 (宿主开发; 目标产物见 build_android.sh)
CC      ?= gcc
CFLAGS  ?= -O2
WARN     = -Wall -Wextra
SRC      = src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c src/uk_x86.c
BIN      = build/ukernel
ASAN_BIN = build/ukernel-asan

.PHONY: all build test asan fuzz security policies clean help
all: build
help:
	@echo "make build    宿主构建 build/ukernel"
	@echo "make test     构建 + 完整回归 tests/run_tests.sh"
	@echo "make asan     ASan/UBSan 构建 + 自检 + 全部示例"
	@echo "make security 安全回归 PoC (tests/security_regression.py)"
	@echo "make fuzz     确定性模糊回归 (tests/fuzz_regression.py)"
	@echo "make policies 重新生成 12 代 UKP 策略到 build/policies"
	@echo "make clean    删除宿主构建产物 (保留打包的 arm64 产物)"

build: $(BIN)
$(BIN): $(SRC) src/uk_arm64.h src/uk_x86.h src/uk_arm64_int.h src/uk_profiles.h src/uk_f_slice.inc src/uk_sock.inc src/uk_f_exec.inc src/uk_terminal.inc src/uk_rootfs_boot.inc src/uk_hwbridge.h src/uk_hwbridge.inc src/uk_ukl.inc src/uk_android17.inc src/uk_ukl_tag.inc src/uk_hal.inc src/uk_zygote.inc src/uk_persist.inc src/uk_netview.inc src/uk_gpu_host.h src/uk_gpu_host.inc src/uk_gpu_abi2.h src/uk_gpu_abi2.inc src/uk_gpu_spv2.inc src/uk_devvirt.h src/uk_devvirt.inc src/uk_vgpu.h src/uk_vgpu.inc src/uk_sys_extra.inc src/uk_init.inc src/uk_selinux.h src/uk_selinux.inc src/uk_selinux_core.inc src/uk_khash.inc src/uk_avb.inc src/uk_identity_attestation.inc src/uk_selinux_api.inc src/uk_selinux_api_policy.inc profiles.json
	mkdir -p build
	python3 tools/gen_profiles.py profiles.json src/uk_profiles.h
	$(CC) -std=c99 $(CFLAGS) $(WARN) -DUK_WITH_X86 -pthread -Isrc -o $@ $(SRC) -lm -pthread

policies:
	mkdir -p build/policies
	python3 tools/ukp_pack.py --all policies/android_base.cil -o build/policies
	python3 tools/ukp_pack.py --api 37 --no-inject -o build/policies/guest_distro.ukp policies/guest_distro.cil

test: build policies asan
	python3 tests/syscall_semantics.py $(BIN)
	python3 tests/arm64_phase2_check.py $(BIN)
	python3 tests/vm_asm_strict.py $(BIN)
	python3 tests/ukl_verifier_check.py
	python3 tests/block_boundary_check.py
	python3 tests/seccomp_profile_check.py
	python3 tests/vertical_slice_check.py
	python3 tests/elf_matrix_check.py $(BIN)
	python3 tools/syscall_desc.py
	python3 tools/gen_bridge_stubs.py --selftest
	python3 tools/ukp_surface.py --matrix policies --check
	python3 tools/capstone_oracle_diff.py
	python3 tests/arm64_phase3_check.py $(BIN)
	python3 tests/syscall_phase3_check.py $(BIN)
	python3 tests/elf_phase3_check.py $(BIN)
	UK_BIN=$(BIN) python3 tests/elf_loader_rb9_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase1_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase2_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase3_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase4_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase5_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase6_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase7_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase8_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase9_check.py
	UK_BIN=$(BIN) python3 tests/rb9_loader_fix_phase10_check.py
	python3 tests/binder_equivalence_check.py
	python3 tests/ukp_equivalence_check.py
	python3 tests/deterministic_replay_check.py
	python3 tests/release_engineering_check.py
	python3 tests/security_phase3_check.py $(BIN) --asan $(ASAN_BIN)
	python3 tests/weak_memory_phase4_check.py $(BIN)
	python3 tests/thread_clone_futex_phase5_check.py $(BIN)
	python3 tests/binder_phase4_check.py
	python3 tests/boot_chain_phase4_check.py
	python3 tests/android_bootloader_phase1_check.py
	python3 tests/android_bootloader_phase2_check.py
	python3 tests/android_init_boot_complete_phase1_check.py
	python3 tests/android_init_boot_complete_phase2_check.py
	python3 tests/android_init_boot_complete_phase3_check.py
	python3 tests/android_init_boot_complete_phase4_check.py
	python3 tests/android_init_boot_complete_phase5_check.py
	python3 tests/android_init_boot_complete_phase6_check.py
	python3 tests/android_init_boot_complete_phase7_check.py
	python3 tests/android_init_boot_complete_phase8_check.py
	python3 tests/android_init_boot_complete_phase9_check.py
	python3 tests/android_init_boot_complete_phase10_check.py
	python3 tests/android_init_boot_complete_phase11_check.py
	python3 tests/android_init_boot_complete_phase12_check.py
	python3 tests/android_init_boot_complete_phase13_check.py
	python3 tests/android_init_boot_complete_phase14_check.py
	python3 tests/android_init_boot_complete_phase15_check.py
	python3 tests/android_init_boot_complete_phase16_check.py
	python3 tests/android_init_boot_complete_phase17_check.py
	python3 tests/android_init_boot_complete_phase18_check.py
	python3 tests/android_init_boot_complete_phase19_check.py
	python3 tests/android_init_boot_complete_phase20_check.py
	python3 tests/android_init_boot_complete_phase21_check.py
	python3 tests/android_init_boot_complete_phase22_check.py
	python3 tests/android_init_boot_complete_phase23_check.py
	python3 tests/android_init_boot_complete_phase24_check.py
	python3 tests/android_init_boot_complete_phase25_check.py
	python3 tests/android_init_boot_complete_phase26_check.py
	python3 tests/android_init_boot_complete_phase27_check.py
	python3 tests/android_init_boot_complete_phase28_check.py
	python3 tests/android_init_boot_complete_phase29_check.py
	python3 tests/android_init_boot_complete_phase30_check.py
	python3 tests/android_init_boot_complete_phase31_check.py
	python3 tests/android_init_boot_complete_phase32_check.py
	python3 tests/android_init_boot_complete_phase33_check.py
	python3 tests/android_init_boot_complete_phase34_check.py
	python3 tests/android_init_boot_complete_phase35_check.py
	python3 tests/android_init_boot_complete_phase36_check.py
	python3 tests/android_init_boot_complete_phase37_check.py
	python3 tests/android_init_boot_complete_phase38_check.py
	python3 tests/android_init_boot_complete_phase39_check.py
	python3 tests/android_init_boot_complete_phase40_check.py
	python3 tests/android_init_boot_complete_phase41_check.py
	python3 tests/android_init_boot_complete_phase42_check.py
	python3 tests/android_init_boot_complete_phase43_check.py
	python3 tests/android_init_boot_complete_phase44_check.py
	python3 tests/android_init_boot_complete_phase45_check.py
	python3 tests/android_init_boot_complete_phase46_check.py
	python3 tests/android_init_boot_complete_phase47_check.py
	python3 tests/android_init_boot_complete_phase48_check.py
	python3 tests/android_init_boot_complete_phase49_check.py
	python3 tests/android_init_boot_complete_phase50_check.py
	python3 tests/android_init_boot_complete_phase51_check.py
	python3 tests/android_init_boot_complete_phase52_check.py
	python3 tests/android_init_boot_complete_phase53_check.py
	python3 tests/android_init_boot_complete_phase54_check.py
	python3 tests/android_init_boot_complete_phase55_check.py
	python3 tests/android_init_boot_complete_phase56_check.py
	python3 tests/android_init_boot_complete_phase57_check.py
	python3 tests/android_init_boot_complete_phase58_check.py
	python3 tests/android_init_boot_complete_phase59_check.py
	python3 tests/android_init_boot_complete_phase60_check.py
	python3 tests/android_init_boot_complete_phase61_check.py
	python3 tests/android_init_boot_complete_phase62_check.py
	python3 tests/android_init_boot_complete_phase63_check.py
	python3 tests/android_init_boot_complete_phase64_check.py
	python3 tests/android_init_boot_complete_phase65_check.py
	python3 tests/android_init_boot_complete_phase66_check.py
	python3 tests/android_init_boot_complete_phase67_check.py
	python3 tests/android_init_boot_complete_phase68_check.py
	python3 tests/android_init_boot_complete_phase69_check.py
	python3 tests/android_init_boot_complete_phase70_check.py
	python3 tests/android_init_boot_complete_phase71_check.py
	python3 tests/android_init_boot_complete_phase72_check.py
	python3 tests/android_init_boot_complete_phase73_check.py
	python3 tests/android_init_boot_complete_phase74_check.py
	python3 tests/android_init_boot_complete_phase75_check.py
	python3 tests/android_init_boot_complete_phase76_check.py
	python3 tests/android_init_boot_complete_phase77_check.py
	python3 tests/android_init_boot_complete_phase78_check.py
	python3 tests/android_init_boot_complete_phase79_check.py
	python3 tests/android_init_boot_complete_phase80_check.py
	python3 tests/android_init_boot_complete_phase81_check.py
	python3 tests/android_init_boot_complete_phase82_check.py
	python3 tests/android_init_boot_complete_phase83_check.py
	python3 tests/android_init_boot_complete_phase84_check.py
	python3 tests/android_init_boot_complete_phase85_check.py
	python3 tests/android_init_boot_complete_phase86_check.py
	python3 tests/android_init_boot_complete_phase87_check.py
	python3 tests/android_init_boot_complete_phase88_check.py
	python3 tests/android_init_boot_complete_phase89_check.py
	python3 tests/android_init_boot_complete_phase90_check.py
	python3 tests/android_init_boot_complete_phase91_check.py
	python3 tests/android_init_boot_complete_phase92_check.py
	python3 tests/android_init_boot_complete_phase93_check.py
	python3 tests/android_init_boot_module_build_guide_phase1_check.py
	python3 tests/android_init_boot_module_build_guide_phase2_check.py
	python3 tests/android_init_boot_module_build_guide_phase3_check.py
	python3 tests/android_init_boot_module_build_guide_phase4_check.py
	python3 tests/android_init_boot_module_build_guide_phase5_check.py
	python3 tests/android_init_boot_module_build_guide_phase6_check.py
	python3 tests/android_init_boot_module_build_guide_phase7_check.py
	python3 tests/android_init_boot_module_build_guide_phase8_check.py
	python3 tests/android_init_boot_module_build_guide_phase9_check.py
	python3 tests/android_init_boot_module_build_guide_phase10_check.py
	python3 tests/android_init_boot_module_build_guide_phase11_check.py
	python3 tests/android_init_boot_module_build_guide_phase12_check.py
	python3 tests/android_init_boot_module_build_guide_phase13_check.py
	python3 tests/android_init_boot_module_build_guide_phase14_check.py
	python3 tests/android_init_boot_module_build_guide_phase15_check.py
	python3 tests/android_init_boot_module_build_guide_phase16_check.py
	python3 tests/android_init_boot_module_build_guide_phase17_check.py
	python3 tests/android_init_boot_module_build_guide_phase18_check.py
	python3 tests/android_init_boot_module_build_guide_phase19_check.py
	python3 tests/android_init_boot_module_build_guide_phase20_check.py
	python3 tests/android_init_boot_module_build_guide_phase21_check.py
	python3 tests/android_init_boot_module_build_guide_phase22_check.py
	python3 tests/android_init_boot_module_build_guide_phase23_check.py
	python3 tests/android_init_boot_module_build_guide_phase24_check.py
	python3 tests/android_init_boot_module_build_guide_phase25_check.py
	python3 tests/android_init_boot_module_build_guide_phase26_check.py
	python3 tests/android_init_boot_module_build_guide_phase27_check.py
	python3 tests/android_init_boot_module_build_guide_phase28_check.py
	python3 tests/android_init_boot_module_build_guide_phase29_check.py
	python3 tests/android_init_boot_module_build_guide_phase30_check.py
	python3 tests/android_init_boot_module_build_guide_phase31_check.py
	python3 tests/android_init_boot_module_build_guide_phase32_check.py
	python3 tests/android_init_boot_module_build_guide_phase33_check.py
	python3 tests/android_init_boot_module_build_guide_phase34_check.py
	python3 tests/android_init_boot_module_build_guide_phase35_check.py
	python3 tests/android_init_boot_module_build_guide_phase36_check.py
	python3 tests/android_init_boot_module_build_guide_phase37_check.py
	python3 tests/android_init_boot_module_build_guide_phase38_check.py
	python3 tests/android_init_boot_module_build_guide_phase39_check.py
	python3 tests/android_init_boot_module_build_guide_phase40_check.py
	python3 tests/android_init_boot_module_build_guide_phase41_check.py
	python3 tests/android_init_boot_module_build_guide_phase42_check.py
	python3 tests/android_init_boot_module_build_guide_phase43_check.py
	python3 tests/android_init_boot_module_build_guide_phase44_check.py
	python3 tests/android_init_boot_module_build_guide_phase45_check.py
	python3 tests/android_init_boot_module_build_guide_phase46_check.py
	python3 tests/android_init_boot_module_build_guide_phase47_check.py
	python3 tests/android_init_boot_module_build_guide_phase48_check.py
	python3 tests/android_init_boot_module_build_guide_phase49_check.py
	python3 tests/android_init_boot_module_build_guide_phase50_check.py
	python3 tests/android_init_boot_module_build_guide_phase51_check.py
	python3 tests/android_init_boot_module_build_guide_phase52_check.py
	python3 tests/android_init_boot_module_build_guide_phase53_check.py
	python3 tests/android_init_boot_module_build_guide_phase54_check.py
	python3 tests/android_init_boot_module_build_guide_phase55_check.py
	python3 tests/android_init_boot_module_build_guide_phase56_check.py
	python3 tests/android_init_boot_module_build_guide_phase57_check.py
	python3 tests/android_init_boot_module_build_guide_phase58_check.py
	python3 tests/android_init_boot_module_build_guide_phase59_check.py
	python3 tests/android_init_boot_module_build_guide_phase60_check.py
	python3 tests/android_init_boot_module_build_guide_phase61_check.py
	python3 tests/android_init_boot_module_build_guide_phase62_check.py
	python3 tests/android_init_boot_module_build_guide_phase63_check.py
	python3 tests/android_init_boot_module_build_guide_phase64_check.py
	python3 tests/android_init_boot_module_build_guide_phase65_check.py
	python3 tests/android_init_boot_module_build_guide_phase66_check.py
	python3 tests/android_init_boot_module_build_guide_phase67_check.py
	python3 tests/android_init_boot_module_build_guide_phase68_check.py
	python3 tests/android_init_boot_module_build_guide_phase69_check.py
	python3 tests/android_init_boot_module_build_guide_phase70_check.py
	python3 tests/android_init_boot_module_build_guide_phase71_check.py
	python3 tests/android_init_boot_module_build_guide_phase72_check.py
	python3 tests/android_init_boot_module_build_guide_phase73_check.py
	python3 tests/android_init_boot_module_build_guide_phase74_check.py
	python3 tests/android_init_boot_module_build_guide_phase75_check.py
	python3 tests/android_init_boot_module_build_guide_phase76_check.py
	python3 tests/android_init_boot_module_build_guide_phase77_check.py
	python3 tests/android_init_boot_module_build_guide_phase78_check.py
	python3 tests/android_init_boot_module_build_guide_phase79_check.py
	python3 tests/android_init_boot_module_build_guide_phase80_check.py
	python3 tests/android_init_boot_module_build_guide_phase81_check.py
	python3 tests/android_init_boot_module_build_guide_phase82_check.py
	python3 tests/android_init_boot_module_build_guide_phase83_check.py
	python3 tests/android_init_boot_module_build_guide_phase84_check.py
	python3 tests/android_init_boot_module_build_guide_phase85_check.py
	python3 tests/android_init_boot_module_build_guide_phase86_check.py
	python3 tests/android_init_boot_module_build_guide_phase87_check.py
	python3 tests/android_init_boot_module_build_guide_phase88_check.py
	python3 tests/android_init_boot_module_build_guide_phase89_check.py
	python3 tests/android_init_boot_module_build_guide_phase90_check.py
	python3 tests/android_init_boot_module_build_guide_phase91_check.py
	python3 tests/android_init_boot_module_build_guide_phase92_check.py
	python3 tests/android_init_boot_module_build_guide_phase93_check.py
	python3 tests/android_init_boot_module_build_guide_phase94_check.py
	python3 tests/android_init_boot_module_build_guide_phase95_check.py
	python3 tests/android_init_boot_module_build_guide_phase96_check.py
	python3 tests/android_init_boot_module_build_guide_phase97_check.py
	python3 tests/android_init_boot_module_build_guide_phase98_check.py
	python3 tests/android_init_boot_module_build_guide_phase99_check.py
	python3 tests/android_bootloader_phase3_check.py
	python3 tests/android_bootloader_phase4_check.py
	python3 tests/android_bootloader_phase5_check.py
	python3 tests/android_bootloader_phase6_check.py
	python3 tests/android_bootloader_phase7_check.py
	python3 tests/android_bootloader_phase8_check.py
	python3 tests/android_bootloader_phase9_check.py
	python3 tests/android_bootloader_phase10_check.py
	python3 tests/android_bootloader_phase11_check.py
	python3 tests/android_bootloader_phase12_check.py
	python3 tests/android_bootloader_phase13_check.py
	python3 tests/android_root_complete_phase1_check.py
	python3 tests/android_root_complete_phase2_check.py
	python3 tests/android_root_complete_phase3_check.py
	python3 tests/android_root_complete_phase4_check.py
	python3 tests/android_root_complete_phase5_check.py
	python3 tests/android_root_complete_phase6_check.py
	python3 tests/android_root_complete_phase7_check.py
	python3 tests/android_root_complete_phase8_check.py
	python3 tests/android_root_complete_phase9_check.py
	python3 tests/android_root_complete_phase10_check.py
	python3 tests/android_root_complete_phase11_check.py
	python3 tests/android_root_complete_phase12_check.py
	python3 tests/android_root_complete_phase13_check.py
	python3 tests/android_root_complete_phase14_check.py
	python3 tests/android_root_complete_phase15_check.py
	python3 tests/android_root_complete_phase16_check.py
	python3 tests/android_root_complete_phase17_check.py
	python3 tests/android_root_complete_phase18_check.py
	python3 tests/android_root_complete_phase19_check.py
	python3 tests/android_root_complete_phase20_check.py
	python3 tests/android_root_complete_phase21_check.py
	python3 tests/android_root_complete_phase22_check.py
	python3 tests/android_root_complete_phase23_check.py
	python3 tests/android_root_complete_phase24_check.py
	python3 tests/android_root_complete_phase25_check.py
	python3 tests/android_root_complete_phase26_check.py
	python3 tests/android_root_complete_phase27_check.py
	python3 tests/android_root_complete_phase28_check.py
	python3 tests/android_root_complete_phase29_check.py
	python3 tests/android_root_complete_phase30_check.py
	python3 tests/android_root_complete_phase31_check.py
	python3 tests/android_root_complete_phase32_check.py
	python3 tests/android_root_complete_phase33_check.py
	python3 tests/android_root_complete_phase34_check.py
	python3 tests/android_root_complete_phase35_check.py
	python3 tests/android_root_complete_phase36_check.py
	python3 tests/android_root_complete_phase37_check.py
	python3 tests/android_root_complete_phase38_check.py
	python3 tests/android_root_complete_phase39_check.py
	python3 tests/android_root_complete_phase40_check.py
	python3 tests/android_root_complete_phase41_check.py
	python3 tests/android_root_complete_phase42_check.py
	python3 tests/android_root_complete_phase43_check.py
	python3 tests/android_root_complete_phase44_check.py
	python3 tests/android_root_complete_phase45_check.py
	python3 tests/android_root_complete_phase46_check.py
	python3 tests/android_root_complete_phase47_check.py
	python3 tests/android_root_complete_phase48_check.py
	python3 tests/android_root_complete_phase49_check.py
	python3 tests/android_root_complete_phase50_check.py
	python3 tests/android_root_complete_phase51_check.py
	python3 tests/android_root_complete_phase52_check.py
	python3 tests/android_root_complete_phase53_check.py
	python3 tests/android_root_complete_phase54_check.py
	python3 tests/android_root_complete_phase55_check.py
	python3 tests/android_root_complete_phase56_check.py
	python3 tests/android_root_complete_phase57_check.py
	python3 tests/android_root_complete_phase58_check.py
	python3 tests/android_root_complete_phase59_check.py
	python3 tests/android_root_complete_phase60_check.py
	python3 tests/android_root_complete_phase61_check.py
	python3 tests/android_root_complete_phase62_check.py
	python3 tests/android_root_complete_phase63_check.py
	python3 tests/android_root_complete_phase64_check.py
	python3 tests/android_root_complete_phase65_check.py
	python3 tests/android_root_complete_phase66_check.py
	python3 tests/android_root_complete_phase67_check.py
	python3 tests/android_root_complete_phase68_check.py
	python3 tests/android_root_complete_phase69_check.py
	python3 tests/android_root_complete_phase70_check.py
	python3 tests/android_root_complete_phase71_check.py
	python3 tests/android_root_complete_phase72_check.py
	python3 tests/android_root_complete_phase73_check.py
	python3 tests/android_root_complete_phase74_check.py
	python3 tests/android_root_complete_phase75_check.py
	python3 tests/android_root_complete_phase76_check.py
	python3 tests/android_root_complete_phase77_check.py
	python3 tests/android_root_complete_phase78_check.py
	python3 tests/android_root_complete_phase79_check.py
	python3 tests/android_root_complete_phase80_check.py
	python3 tests/android_root_complete_phase81_check.py
	python3 tests/android_root_complete_phase82_check.py
	python3 tests/android_root_complete_phase83_check.py
	python3 tests/android_root_complete_phase84_check.py
	python3 tests/android_root_complete_phase85_check.py
	python3 tests/android_root_complete_phase86_check.py
	python3 tests/android_root_complete_phase87_check.py
	python3 tests/android_root_complete_phase88_check.py
	python3 tests/android_root_complete_phase89_check.py
	python3 tests/android_root_complete_phase90_check.py
	python3 tests/android_root_complete_phase91_check.py
	python3 tests/android_root_complete_phase92_check.py
	python3 tests/android_bootloader_phase14_check.py
	python3 tests/android_bootloader_phase15_check.py
	python3 tests/android_bootloader_phase16_check.py
	python3 tests/android_bootloader_phase17_check.py
	python3 tests/android_bootloader_phase18_check.py
	python3 tests/android_bootloader_phase19_check.py
	python3 tests/android_bootloader_phase20_check.py
	python3 tests/android_bootloader_phase21_check.py
	python3 tests/android_bootloader_phase22_check.py
	python3 tests/android_bootloader_phase23_check.py
	python3 tests/android_bootloader_phase24_check.py
	python3 tests/android_bootloader_phase25_check.py
	python3 tests/android_bootloader_phase26_check.py
	python3 tests/android_bootloader_phase27_check.py
	python3 tests/android_bootloader_phase28_check.py
	python3 tests/android_bootloader_phase29_check.py
	python3 tests/android_bootloader_phase30_check.py
	python3 tests/android_bootloader_phase31_check.py
	python3 tests/android_bootloader_phase32_check.py
	python3 tests/android_bootloader_phase33_check.py
	python3 tests/android_bootloader_phase34_check.py
	python3 tests/android_bootloader_phase35_check.py
	python3 tests/android_bootloader_phase36_check.py
	python3 tests/android_bootloader_phase37_check.py
	python3 tests/android_bootloader_phase38_check.py
	python3 tests/android_bootloader_phase39_check.py
	python3 tests/android_bootloader_phase40_check.py
	python3 tests/android_bootloader_phase41_check.py
	python3 tests/android_bootloader_phase42_check.py
	python3 tests/android_bootloader_phase43_check.py
	python3 tests/android_bootloader_phase44_check.py
	python3 tests/android_bootloader_phase45_check.py
	python3 tests/android_bootloader_phase46_check.py
	python3 tests/android_bootloader_phase47_check.py
	python3 tests/android_bootloader_phase48_check.py
	python3 tests/android_bootloader_phase49_check.py
	python3 tests/android_bootloader_phase50_check.py
	python3 tests/android_bootloader_phase51_check.py
	python3 tests/android_bootloader_phase52_check.py
	python3 tests/android_bootloader_phase53_check.py
	python3 tests/android_bootloader_phase54_check.py
	python3 tests/android_bootloader_phase55_check.py
	python3 tests/android_bootloader_phase56_check.py
	python3 tests/android_bootloader_phase57_check.py
	python3 tests/android_bootloader_phase58_check.py
	python3 tests/android_partitions_phase1_check.py
	python3 tests/android_partitions_phase2_check.py
	python3 tests/android_partitions_phase3_check.py
	python3 tests/android_partitions_phase4_check.py
	python3 tests/selinux_exec_mechanism_phase1_check.py
	python3 tests/selinux_exec_mechanism_phase2_check.py
	python3 tests/selinux_exec_mechanism_phase3_check.py
	python3 tests/selinux_exec_mechanism_phase4_check.py
	python3 tests/selinux_exec_mechanism_phase5_check.py
	python3 tests/selinux_exec_mechanism_phase6_check.py
	python3 tests/selinux_exec_mechanism_phase7_check.py
	python3 tests/selinux_exec_mechanism_phase8_check.py
	python3 tests/selinux_exec_mechanism_phase9_check.py
	python3 tests/selinux_exec_mechanism_phase10_check.py
	python3 tests/selinux_exec_mechanism_phase11_check.py
	python3 tests/selinux_exec_mechanism_phase12_check.py
	python3 tests/selinux_exec_mechanism_phase13_check.py
	python3 tests/selinux_exec_mechanism_phase14_check.py
	python3 tests/selinux_exec_mechanism_phase15_check.py
	python3 tests/selinux_exec_mechanism_phase16_check.py
	python3 tests/selinux_exec_mechanism_phase17_check.py
	python3 tests/selinux_exec_mechanism_phase18_check.py
	python3 tests/selinux_exec_mechanism_phase19_check.py
	python3 tests/selinux_exec_mechanism_phase20_check.py
	python3 tests/selinux_exec_mechanism_phase21_check.py
	python3 tests/selinux_exec_mechanism_phase22_check.py
	python3 tests/selinux_exec_mechanism_phase23_check.py
	python3 tests/selinux_exec_mechanism_phase24_check.py
	python3 tests/selinux_exec_mechanism_phase25_check.py
	python3 tests/selinux_exec_mechanism_phase26_check.py
	python3 tests/selinux_exec_mechanism_phase27_check.py
	python3 tests/selinux_exec_mechanism_phase28_check.py
	python3 tests/selinux_exec_mechanism_phase29_check.py
	python3 tests/selinux_exec_mechanism_phase30_check.py
	python3 tests/selinux_exec_mechanism_phase31_check.py
	python3 tests/selinux_exec_mechanism_phase32_check.py
	python3 tests/selinux_exec_mechanism_phase33_check.py
	python3 tests/selinux_exec_mechanism_phase34_check.py
	python3 tests/selinux_exec_mechanism_phase35_check.py
	python3 tests/selinux_exec_mechanism_phase36_check.py
	python3 tests/selinux_exec_mechanism_phase37_check.py
	python3 tests/selinux_exec_mechanism_phase38_check.py
	python3 tests/selinux_exec_mechanism_phase39_check.py
	python3 tests/selinux_exec_mechanism_phase40_check.py
	python3 tests/selinux_exec_mechanism_phase41_check.py
	python3 tests/selinux_exec_mechanism_phase42_check.py
	python3 tests/android_partitions_phase5_check.py
	python3 tests/android_partitions_phase6_check.py
	python3 tests/android_partitions_phase7_check.py
	python3 tests/android_partitions_phase8_check.py
	python3 tests/android_partitions_phase9_check.py
	python3 tests/android_partitions_phase10_check.py
	python3 tests/android_partitions_phase11_check.py
	python3 tests/android_partitions_phase12_check.py
	python3 tests/android_partitions_phase13_check.py
	python3 tests/android_partitions_phase14_check.py
	python3 tests/android_partitions_phase15_check.py
	python3 tests/android_partitions_phase16_check.py
	python3 tests/android_partitions_phase17_check.py
	python3 tests/android_partitions_phase18_check.py
	python3 tests/android_partitions_phase19_check.py
	python3 tests/android_partitions_phase20_check.py
	python3 tests/android_partitions_phase21_check.py
	python3 tests/android_partitions_phase22_check.py
	python3 tests/android_partitions_phase23_check.py
	python3 tests/android_partitions_phase24_check.py
	python3 tests/android_partitions_phase25_check.py
	python3 tests/android_partitions_phase26_check.py
	python3 tests/android_partitions_phase27_check.py
	python3 tests/android_partitions_phase28_check.py
	python3 tests/android_partitions_phase29_check.py
	python3 tests/android_partitions_phase30_check.py
	python3 tests/android_partitions_phase31_check.py
	python3 tests/android_partitions_phase32_check.py
	python3 tests/android_partitions_phase33_check.py
	python3 tests/android_partitions_phase34_check.py
	python3 tests/android_partitions_phase35_check.py
	python3 tests/android_partitions_phase36_check.py
	python3 tests/android_partitions_phase37_check.py
	python3 tests/android_partitions_phase38_check.py
	python3 tests/android_partitions_phase39_check.py
	python3 tests/fs_net_time_phase4_check.py
	python3 tests/input_display_phase4_check.py
	python3 tests/surface_compositor_phase1_check.py
	python3 tests/surface_compositor_phase2_check.py
	python3 tests/surface_compositor_phase3_check.py
	python3 tests/surface_compositor_phase4_check.py
	python3 tests/surface_compositor_phase5_check.py
	python3 tests/surface_compositor_phase6_check.py
	python3 tests/surface_compositor_phase7_check.py
	python3 tests/surface_compositor_phase8_check.py
	python3 tests/surface_compositor_phase9_check.py
	python3 tests/surface_compositor_phase10_check.py
	python3 tests/surface_compositor_phase11_check.py
	python3 tests/surface_compositor_phase12_check.py
	python3 tests/surface_compositor_phase13_check.py
	python3 tests/surface_compositor_phase14_check.py
	python3 tests/surface_compositor_phase15_check.py
	python3 tests/surface_compositor_phase16_check.py
	python3 tests/surface_compositor_phase17_check.py
	python3 tests/surface_compositor_phase18_check.py
	python3 tests/surface_compositor_phase19_check.py
	python3 tests/pocketnt_own_phase1_check.py
	python3 tests/pocketnt_own_phase2_check.py
	python3 tests/pocketnt_own_phase3_check.py
	python3 tests/pocketnt_own_phase4_check.py
	python3 tests/pocketnt_own_phase5_check.py
	python3 tests/pocketnt_own_phase6_check.py
	python3 tests/pocketnt_own_phase7_check.py
	python3 tests/pocketnt_own_phase8_check.py
	python3 tests/pocketnt_own_phase9_check.py
	python3 tests/start_app_own_phase1_check.py
	python3 tests/start_app_own_phase2_check.py
	python3 tests/start_app_own_phase3_check.py
	python3 tests/start_app_own_phase4_check.py
	python3 tests/start_app_own_phase5_check.py
	python3 tests/start_app_own_phase6_check.py
	python3 tests/start_app_own_phase7_check.py
	python3 tests/start_app_own_phase8_check.py
	python3 tests/start_app_own_phase9_check.py
	python3 tests/start_app_own_phase10_check.py
	python3 tests/start_app_own_phase11_check.py
	python3 tests/adb_shell_identity_auth_phase1_check.py
	python3 tests/adb_shell_identity_auth_phase2_check.py
	python3 tests/adb_shell_identity_auth_phase3_check.py
	python3 tests/adb_shell_identity_auth_phase4_check.py
	python3 tests/adb_shell_identity_auth_phase5_check.py
	python3 tests/adb_shell_identity_auth_phase6_check.py
	python3 tests/adb_shell_protocol_phase1_check.py
	python3 tests/adb_shell_protocol_phase2_check.py
	python3 tests/adb_shell_protocol_phase3_check.py
	python3 tests/adb_shell_protocol_phase4_check.py
	python3 tests/adb_shell_protocol_phase5_check.py
	python3 tests/adb_shell_sync_debug_phase1_check.py
	python3 tests/adb_shell_sync_debug_phase2_check.py
	python3 tests/adb_shell_sync_debug_phase3_check.py
	python3 tests/adb_shell_sync_debug_phase4_check.py
	python3 tests/adb_shell_sync_debug_phase5_check.py
	python3 tests/adb_shell_exec_commands_phase1_check.py
	python3 tests/adb_shell_exec_commands_phase2_check.py
	python3 tests/adb_shell_exec_commands_phase3_check.py
	python3 tests/adb_shell_exec_commands_phase4_check.py
	python3 tests/opaldesk_own_phase1_check.py
	python3 tests/opaldesk_own_phase2_check.py
	python3 tests/opaldesk_own_phase3_check.py
	python3 tests/opaldesk_own_phase4_check.py
	python3 tests/opaldesk_own_phase5_check.py
	python3 tests/opaldesk_own_phase6_check.py
	python3 tests/opaldesk_own_phase7_check.py
	python3 tests/opaldesk_own_phase8_check.py
	python3 tests/opaldesk_own_phase9_check.py
	python3 tests/surface_compositor_phase20_check.py
	python3 tests/surface_compositor_phase21_check.py
	python3 tests/surface_compositor_phase22_check.py
	python3 tests/surface_compositor_phase23_check.py
	python3 tests/peripheral_phase4_check.py
	python3 tests/runtime_phase5_check.py $(BIN)
	python3 tests/sve_phase4_check.py
	python3 tests/sve_phase5_check.py
	python3 tests/checkjni_phase4_check.py
	python3 tests/sepolicy_phase4_check.py
	python3 tests/sepolicy_mapping_phase5_check.py
	python3 tests/selinux_policy_phase19_check.py
	python3 tests/selinux_policy_phase20_check.py
	python3 tests/selinux_policy_phase21_check.py
	python3 tests/selinux_policy_phase22_check.py
	python3 tests/selinux_policy_phase23_check.py
	python3 tests/selinux_policy_phase24_check.py
	python3 tests/selinux_policy_phase25_check.py
	python3 tests/selinux_policy_phase26_check.py
	python3 tests/selinux_policy_phase27_check.py
	python3 tests/selinux_policy_phase28_check.py
	python3 tests/selinux_policy_phase29_check.py
	python3 tests/selinux_policy_phase30_check.py
	python3 tests/selinux_policy_phase31_check.py
	python3 tests/selinux_policy_phase32_check.py
	python3 tests/selinux_policy_phase33_check.py
	python3 tests/selinux_policy_phase34_check.py
	python3 tests/selinux_policy_phase35_check.py
	python3 tests/selinux_policy_phase36_check.py
	python3 tests/selinux_policy_phase37_check.py
	python3 tests/selinux_policy_phase38_check.py
	python3 tests/selinux_policy_phase39_check.py
	python3 tests/selinux_policy_phase40_check.py
	python3 tests/selinux_policy_phase41_check.py
	python3 tests/selinux_policy_phase42_check.py
	python3 tests/selinux_policy_phase43_check.py
	python3 tests/selinux_policy_phase44_check.py
	python3 tests/selinux_policy_phase45_check.py
	python3 tests/selinux_policy_phase46_check.py
	python3 tests/selinux_policy_phase47_check.py
	python3 tests/selinux_policy_phase48_check.py
	python3 tests/selinux_policy_phase49_check.py
	python3 tests/selinux_policy_phase50_check.py
	python3 tests/selinux_policy_phase51_check.py
	python3 tests/selinux_policy_phase52_check.py
	python3 tests/selinux_policy_phase53_check.py
	python3 tests/selinux_policy_phase54_check.py
	python3 tests/selinux_policy_phase55_check.py
	python3 tests/selinux_policy_phase56_check.py
	python3 tests/selinux_policy_phase57_check.py
	python3 tests/selinux_policy_phase58_check.py
	python3 tests/selinux_policy_phase59_check.py
	python3 tests/selinux_policy_phase60_check.py
	python3 tests/selinux_policy_phase61_check.py
	python3 tests/selinux_policy_phase62_check.py
	python3 tests/selinux_policy_phase63_check.py
	python3 tests/selinux_policy_phase64_check.py
	python3 tests/selinux_policy_phase65_check.py
	python3 tests/selinux_policy_phase66_check.py
	python3 tests/selinux_policy_phase67_check.py
	python3 tests/selinux_policy_phase68_check.py
	python3 tests/selinux_policy_phase69_check.py
	python3 tests/selinux_policy_phase70_check.py
	python3 tests/selinux_policy_phase71_check.py
	python3 tests/selinux_policy_phase72_check.py
	python3 tests/selinux_policy_phase73_check.py
	python3 tests/selinux_policy_phase74_check.py
	python3 tests/selinux_policy_phase75_check.py
	python3 tests/selinux_policy_phase76_check.py
	python3 tests/selinux_policy_phase77_check.py
	python3 tests/selinux_policy_phase78_check.py
	python3 tests/selinux_policy_phase79_check.py
	python3 tests/selinux_policy_phase80_check.py
	python3 tests/selinux_policy_phase81_check.py
	python3 tests/selinux_policy_phase82_check.py
	python3 tests/selinux_policy_phase83_check.py
	python3 tests/selinux_policy_phase84_check.py
	python3 tests/selinux_policy_phase85_check.py
	python3 tests/selinux_policy_phase86_check.py
	python3 tests/selinux_policy_phase87_check.py
	python3 tests/selinux_policy_phase88_check.py
	python3 tests/selinux_policy_phase89_check.py
	python3 tests/selinux_policy_phase90_check.py
	python3 tests/selinux_policy_phase91_check.py
	python3 tests/selinux_policy_phase92_check.py
	python3 tests/selinux_policy_phase93_check.py
	python3 tests/selinux_policy_phase94_check.py
	python3 tests/selinux_policy_phase95_check.py
	python3 tests/selinux_policy_phase96_check.py
	python3 tests/selinux_policy_phase97_check.py
	python3 tests/selinux_policy_phase98_check.py
	python3 tests/selinux_policy_phase99_check.py
	python3 tests/selinux_policy_phase100_check.py
	python3 tests/selinux_policy_phase101_check.py
	python3 tests/selinux_policy_phase102_check.py
	python3 tests/selinux_policy_phase103_check.py
	python3 tests/selinux_policy_phase104_check.py
	python3 tests/selinux_policy_phase105_check.py
	python3 tests/selinux_policy_phase106_check.py
	python3 tests/selinux_policy_phase107_check.py
	python3 tests/selinux_policy_phase108_check.py
	python3 tests/selinux_policy_phase109_check.py
	python3 tests/selinux_policy_phase110_check.py
	python3 tests/selinux_policy_phase111_check.py
	python3 tests/selinux_policy_phase112_check.py
	python3 tests/selinux_policy_phase113_check.py
	python3 tests/selinux_policy_phase114_check.py
	python3 tests/selinux_policy_phase115_check.py
	python3 tests/selinux_policy_phase116_check.py
	python3 tests/selinux_policy_phase117_check.py
	python3 tests/selinux_policy_phase118_check.py
	python3 tests/selinux_policy_phase119_check.py
	python3 tests/selinux_policy_phase120_check.py
	python3 tests/selinux_policy_phase121_check.py
	python3 tests/selinux_policy_phase122_check.py
	python3 tests/selinux_policy_phase123_check.py
	python3 tests/selinux_policy_phase124_check.py
	python3 tests/selinux_policy_phase125_check.py
	python3 tests/selinux_policy_phase126_check.py
	python3 tests/selinux_policy_phase127_check.py
	python3 tests/selinux_policy_phase128_check.py
	python3 tests/selinux_policy_phase129_check.py
	python3 tests/selinux_policy_phase130_check.py
	python3 tests/selinux_policy_phase131_check.py
	python3 tests/selinux_policy_phase132_check.py
	python3 tests/selinux_policy_phase133_check.py
	python3 tests/selinux_policy_phase134_check.py
	python3 tests/selinux_policy_phase135_check.py
	python3 tests/selinux_policy_phase136_check.py
	python3 tests/selinux_policy_phase137_check.py
	python3 tests/selinux_policy_phase138_check.py
	python3 tests/selinux_policy_phase139_check.py
	python3 tests/selinux_policy_phase140_check.py
	python3 tests/selinux_policy_phase141_check.py
	python3 tests/selinux_policy_phase142_check.py
	python3 tests/selinux_policy_phase143_check.py
	python3 tests/selinux_policy_phase144_check.py
	python3 tests/selinux_policy_phase145_check.py
	python3 tests/selinux_policy_phase146_check.py
	python3 tests/selinux_phase19_check.py $(BIN)
	python3 tests/selinux_phase20_check.py $(BIN)
	python3 tests/selinux_phase21_check.py $(BIN)
	python3 tests/selinux_phase22_check.py $(BIN)
	python3 tests/selinux_phase23_check.py $(BIN)
	python3 tests/selinux_phase24_check.py $(BIN)
	python3 tests/selinux_phase25_check.py $(BIN)
	python3 tests/selinux_phase26_check.py $(BIN)
	python3 tests/selinux_phase27_check.py $(BIN)
	python3 tests/selinux_phase28_check.py $(BIN)
	python3 tests/selinux_phase29_check.py $(BIN)
	python3 tests/selinux_phase30_check.py $(BIN)
	python3 tests/selinux_phase31_check.py $(BIN)
	python3 tests/selinux_phase32_check.py $(BIN)
	python3 tests/selinux_phase33_check.py $(BIN)
	python3 tests/selinux_phase34_check.py $(BIN)
	python3 tests/selinux_phase35_check.py $(BIN)
	python3 tests/selinux_phase36_check.py $(BIN)
	python3 tests/selinux_phase37_check.py $(BIN)
	python3 tests/selinux_phase38_check.py $(BIN)
	python3 tests/selinux_phase39_check.py $(BIN)
	python3 tests/selinux_phase40_check.py $(BIN)
	python3 tests/selinux_phase41_check.py $(BIN)
	python3 tests/selinux_phase42_check.py $(BIN)
	python3 tests/selinux_phase43_check.py $(BIN)
	python3 tests/selinux_phase44_check.py $(BIN)
	python3 tests/selinux_phase45_check.py $(BIN)
	python3 tests/selinux_phase46_check.py $(BIN)
	python3 tests/selinux_phase47_check.py $(BIN)
	python3 tests/selinux_phase48_check.py $(BIN)
	python3 tests/selinux_phase49_check.py $(BIN)
	python3 tests/selinux_phase50_check.py $(BIN)
	python3 tests/selinux_phase51_check.py $(BIN)
	python3 tests/selinux_phase52_check.py $(BIN)
	python3 tests/selinux_phase53_check.py $(BIN)
	python3 tests/selinux_phase54_check.py $(BIN)
	python3 tests/selinux_phase55_check.py $(BIN)
	python3 tests/selinux_phase56_check.py $(BIN)
	python3 tests/selinux_phase57_check.py $(BIN)
	python3 tests/selinux_phase58_check.py $(BIN)
	python3 tests/selinux_phase59_check.py $(BIN)
	python3 tests/selinux_phase60_check.py $(BIN)
	python3 tests/selinux_phase61_check.py $(BIN)
	python3 tests/selinux_phase62_check.py $(BIN)
	python3 tests/selinux_phase63_check.py $(BIN)
	python3 tests/selinux_phase64_check.py $(BIN)
	python3 tests/selinux_phase65_check.py $(BIN)
	python3 tests/selinux_phase66_check.py $(BIN)
	python3 tests/selinux_phase67_check.py $(BIN)
	python3 tests/selinux_phase68_check.py $(BIN)
	python3 tests/selinux_phase69_check.py $(BIN)
	python3 tests/selinux_phase70_check.py $(BIN)
	python3 tests/selinux_phase71_check.py $(BIN)
	python3 tests/selinux_phase72_check.py $(BIN)
	python3 tests/selinux_phase73_check.py $(BIN)
	python3 tests/selinux_phase74_check.py $(BIN)
	python3 tests/selinux_phase75_check.py $(BIN)
	python3 tests/selinux_phase76_check.py $(BIN)
	python3 tests/selinux_phase77_check.py $(BIN)
	python3 tests/selinux_phase78_check.py $(BIN)
	python3 tests/selinux_phase79_check.py $(BIN)
	python3 tests/selinux_phase80_check.py $(BIN)
	python3 tests/selinux_phase81_check.py $(BIN)
	python3 tests/selinux_phase82_check.py $(BIN)
	python3 tests/selinux_phase83_check.py $(BIN)
	python3 tests/selinux_phase84_check.py $(BIN)
	python3 tests/selinux_phase85_check.py $(BIN)
	python3 tests/selinux_phase86_check.py $(BIN)
	python3 tests/selinux_phase87_check.py $(BIN)
	python3 tests/selinux_phase88_check.py $(BIN)
	python3 tests/selinux_phase89_check.py $(BIN)
	python3 tests/selinux_phase90_check.py $(BIN)
	python3 tests/selinux_phase91_check.py $(BIN)
	python3 tests/selinux_phase92_check.py $(BIN)
	python3 tests/selinux_phase93_check.py $(BIN)
	python3 tests/selinux_phase94_check.py $(BIN)
	python3 tests/selinux_phase95_check.py $(BIN)
	python3 tests/selinux_phase96_check.py $(BIN)
	python3 tests/selinux_phase97_check.py $(BIN)
	python3 tests/selinux_phase98_check.py $(BIN)
	python3 tests/selinux_phase99_check.py $(BIN)
	python3 tests/selinux_phase100_check.py $(BIN)
	python3 tests/selinux_phase101_check.py $(BIN)
	python3 tests/selinux_phase102_check.py $(BIN)
	python3 tests/selinux_phase103_check.py $(BIN)
	python3 tests/selinux_phase104_check.py $(BIN)
	python3 tests/selinux_phase105_check.py $(BIN)
	python3 tests/selinux_phase106_check.py $(BIN)
	python3 tests/selinux_phase107_check.py $(BIN)
	python3 tests/selinux_phase108_check.py $(BIN)
	python3 tests/selinux_phase109_check.py $(BIN)
	python3 tests/selinux_phase110_check.py $(BIN)
	python3 tests/selinux_phase111_check.py $(BIN)
	python3 tests/selinux_phase112_check.py $(BIN)
	python3 tests/selinux_phase113_check.py $(BIN)
	python3 tests/selinux_phase114_check.py $(BIN)
	python3 tests/selinux_phase115_check.py $(BIN)
	python3 tests/selinux_phase116_check.py $(BIN)
	python3 tests/selinux_phase117_check.py $(BIN)
	python3 tests/selinux_phase118_check.py $(BIN)
	python3 tests/selinux_phase119_check.py $(BIN)
	python3 tests/selinux_phase120_check.py $(BIN)
	python3 tests/selinux_phase121_check.py $(BIN)
	python3 tests/selinux_phase122_check.py $(BIN)
	python3 tests/selinux_phase123_check.py $(BIN)
	python3 tests/selinux_phase124_check.py $(BIN)
	python3 tests/selinux_phase125_check.py $(BIN)
	python3 tests/selinux_phase126_check.py $(BIN)
	python3 tests/selinux_phase127_check.py $(BIN)
	python3 tests/selinux_phase128_check.py $(BIN)
	python3 tests/selinux_phase129_check.py $(BIN)
	python3 tests/selinux_phase130_check.py $(BIN)
	python3 tests/selinux_phase131_check.py $(BIN)
	python3 tests/selinux_phase132_check.py $(BIN)
	python3 tests/selinux_phase133_check.py $(BIN)
	python3 tests/selinux_phase134_check.py $(BIN)
	python3 tests/selinux_phase135_check.py $(BIN)
	python3 tests/selinux_phase136_check.py $(BIN)
	python3 tests/selinux_phase137_check.py $(BIN)
	python3 tests/selinux_phase138_check.py $(BIN)
	python3 tests/selinux_phase139_check.py $(BIN)
	python3 tests/selinux_phase140_check.py $(BIN)
	python3 tests/selinux_phase141_check.py $(BIN)
	python3 tests/selinux_phase142_check.py $(BIN)
	python3 tests/selinux_phase143_check.py $(BIN)
	python3 tests/selinux_phase144_check.py $(BIN)
	python3 tests/selinux_phase145_check.py $(BIN)
	python3 tests/selinux_phase146_check.py $(BIN)
	python3 tests/selinux_phase147_check.py $(BIN)
	python3 tests/selinux_phase148_check.py $(BIN)
	python3 tests/selinux_phase149_check.py $(BIN)
	python3 tests/selinux_phase150_check.py $(BIN)
	python3 tests/selinux_phase151_check.py $(BIN)
	python3 tests/selinux_phase152_check.py $(BIN)
	python3 tests/selinux_phase153_check.py $(BIN)
	python3 tests/selinux_phase154_check.py $(BIN)
	python3 tests/selinux_phase155_check.py $(BIN)
	python3 tests/selinux_phase156_check.py $(BIN)
	python3 tests/selinux_phase157_check.py $(BIN)
	python3 tests/selinux_phase158_check.py $(BIN)
	python3 tests/selinux_phase159_check.py $(BIN)
	python3 tests/selinux_phase160_check.py $(BIN)
	python3 tests/selinux_phase161_check.py $(BIN)
	python3 tests/selinux_phase162_check.py $(BIN)
	python3 tests/selinux_phase163_check.py $(BIN)
	python3 tests/selinux_phase164_check.py $(BIN)
	python3 tests/selinux_phase165_check.py $(BIN)
	python3 tests/selinux_phase166_check.py $(BIN)
	python3 tests/selinux_phase167_check.py $(BIN)
	python3 tests/selinux_phase168_check.py $(BIN)
	python3 tests/selinux_phase169_check.py $(BIN)
	python3 tests/selinux_phase170_check.py $(BIN)
	python3 tests/selinux_phase171_check.py $(BIN)
	python3 tests/selinux_phase172_check.py $(BIN)
	python3 tests/selinux_phase173_check.py $(BIN)
	python3 tests/selinux_phase174_check.py $(BIN)
	python3 tests/selinux_phase175_check.py $(BIN)
	python3 tests/selinux_phase176_check.py $(BIN)
	python3 tests/selinux_phase177_check.py $(BIN)
	python3 tests/selinux_phase178_check.py $(BIN)
	python3 tests/selinux_phase179_check.py $(BIN)
	python3 tests/selinux_phase180_check.py $(BIN)
	python3 tests/selinux_phase181_check.py $(BIN)
	python3 tests/selinux_phase182_check.py $(BIN)
	python3 tests/selinux_phase183_check.py $(BIN)
	python3 tests/selinux_phase184_check.py $(BIN)
	python3 tests/selinux_phase185_check.py $(BIN)
	python3 tests/selinux_phase186_check.py $(BIN)
	python3 tests/selinux_phase187_check.py $(BIN)
	python3 tests/selinux_phase188_check.py $(BIN)
	python3 tests/selinux_phase189_check.py $(BIN)
	python3 tests/selinux_phase190_check.py $(BIN)
	python3 tests/selinux_phase191_check.py $(BIN)
	python3 tests/selinux_phase192_check.py $(BIN)
	python3 tests/selinux_phase193_check.py $(BIN)
	python3 tests/selinux_phase194_check.py $(BIN)
	python3 tests/selinux_phase195_check.py $(BIN)
	python3 tests/selinux_phase196_check.py $(BIN)
	python3 tests/selinux_phase197_check.py $(BIN)
	python3 tests/selinux_phase198_check.py $(BIN)
	python3 tests/selinux_phase199_check.py $(BIN)
	python3 tests/selinux_phase200_check.py $(BIN)
	python3 tests/selinux_phase201_check.py $(BIN)
	python3 tests/selinux_phase202_check.py $(BIN)
	python3 tests/selinux_phase203_check.py $(BIN)
	python3 tests/selinux_phase204_check.py $(BIN)
	python3 tests/selinux_phase205_check.py $(BIN)
	python3 tests/selinux_phase206_check.py $(BIN)
	python3 tests/selinux_phase207_check.py $(BIN)
	python3 tests/selinux_phase208_check.py $(BIN)
	python3 tests/selinux_phase209_check.py $(BIN)
	python3 tests/selinux_phase210_check.py $(BIN)
	python3 tests/selinux_phase211_check.py $(BIN)
	python3 tests/selinux_phase212_check.py $(BIN)
	python3 tests/selinux_phase213_check.py $(BIN)
	python3 tests/selinux_phase214_check.py $(BIN)
	python3 tests/selinux_phase215_check.py $(BIN)
	python3 tests/selinux_phase216_check.py $(BIN)
	python3 tests/selinux_phase217_check.py $(BIN)
	python3 tests/selinux_phase218_check.py $(BIN)
	python3 tests/selinux_phase219_check.py $(BIN)
	python3 tests/selinux_phase220_check.py $(BIN)
	python3 tests/selinux_phase221_check.py $(BIN)
	python3 tests/selinux_phase222_check.py $(BIN)
	python3 tests/selinux_phase223_check.py $(BIN)
	python3 tests/selinux_phase224_check.py $(BIN)
	python3 tests/selinux_phase225_check.py $(BIN)
	python3 tests/selinux_phase226_check.py $(BIN)
	python3 tests/selinux_phase227_check.py $(BIN)
	python3 tests/selinux_phase228_check.py $(BIN)
	python3 tests/selinux_phase229_check.py $(BIN)
	python3 tests/selinux_phase230_check.py $(BIN)
	python3 tests/selinux_phase231_check.py $(BIN)
	python3 tests/selinux_phase232_check.py $(BIN)
	python3 tests/selinux_phase233_check.py $(BIN)
	python3 tests/selinux_phase234_check.py $(BIN)
	python3 tests/selinux_phase235_check.py $(BIN)
	python3 tests/selinux_phase236_check.py $(BIN)
	python3 tests/selinux_phase237_check.py $(BIN)
	python3 tests/selinux_phase238_check.py $(BIN)
	python3 tests/selinux_phase239_check.py $(BIN)
	python3 tests/selinux_phase240_check.py $(BIN)
	python3 tests/selinux_phase241_check.py $(BIN)
	python3 tests/selinux_phase242_check.py $(BIN)
	python3 tests/selinux_phase243_check.py $(BIN)
	python3 tests/selinux_phase244_check.py $(BIN)
	python3 tests/selinux_phase245_check.py $(BIN)
	python3 tests/selinux_phase246_check.py $(BIN)
	python3 tests/selinux_phase247_check.py $(BIN)
	python3 tests/selinux_phase248_check.py $(BIN)
	python3 tests/selinux_phase249_check.py $(BIN)
	python3 tests/selinux_phase250_check.py $(BIN)
	python3 tests/selinux_phase251_check.py $(BIN)
	python3 tests/selinux_phase252_check.py $(BIN)
	python3 tests/selinux_phase253_check.py $(BIN)
	python3 tests/selinux_phase254_check.py $(BIN)
	python3 tests/selinux_phase255_check.py $(BIN)
	python3 tests/selinux_phase256_check.py $(BIN)
	python3 tests/selinux_phase257_check.py $(BIN)
	python3 tests/selinux_phase258_check.py $(BIN)
	python3 tests/selinux_phase259_check.py $(BIN)
	python3 tests/selinux_phase260_check.py $(BIN)
	python3 tests/selinux_phase261_check.py $(BIN)
	python3 tests/selinux_phase262_check.py $(BIN)
	python3 tests/selinux_phase263_check.py $(BIN)
	python3 tests/selinux_phase264_check.py $(BIN)
	python3 tests/selinux_phase265_check.py $(BIN)
	python3 tests/selinux_phase266_check.py $(BIN)
	python3 tests/selinux_phase267_check.py $(BIN)
	python3 tests/selinux_phase268_check.py $(BIN)
	python3 tests/selinux_phase269_check.py $(BIN)
	python3 tests/selinux_phase270_check.py $(BIN)
	python3 tests/selinux_phase271_check.py $(BIN)
	python3 tests/selinux_phase272_check.py $(BIN)
	python3 tests/selinux_phase273_check.py $(BIN)
	python3 tests/selinux_phase274_check.py $(BIN)
	python3 tests/selinux_phase275_check.py $(BIN)
	python3 tests/selinux_phase276_check.py $(BIN)
	python3 tests/selinux_phase277_check.py $(BIN)
	python3 tests/selinux_phase278_check.py $(BIN)
	python3 tests/selinux_phase279_check.py $(BIN)
	python3 tests/selinux_phase280_check.py $(BIN)
	python3 tests/selinux_phase281_check.py $(BIN)
	python3 tests/selinux_phase282_check.py $(BIN)
	python3 tests/selinux_phase283_check.py $(BIN)
	python3 tests/selinux_phase284_check.py $(BIN)
	python3 tests/selinux_phase285_check.py $(BIN)
	python3 tests/selinux_phase286_check.py $(BIN)
	python3 tests/selinux_phase287_check.py $(BIN)
	python3 tests/selinux_phase288_check.py $(BIN)
	python3 tests/selinux_phase289_check.py $(BIN)
	python3 tests/selinux_phase290_check.py $(BIN)
	python3 tests/selinux_phase291_check.py $(BIN)
	python3 tests/selinux_phase292_check.py $(BIN)
	python3 tests/selinux_phase293_check.py $(BIN)
	python3 tests/selinux_phase294_check.py $(BIN)
	python3 tests/selinux_phase295_check.py $(BIN)
	python3 tests/selinux_phase296_check.py $(BIN)
	python3 tests/selinux_phase297_check.py $(BIN)
	python3 tests/selinux_phase298_check.py $(BIN)
	python3 tests/selinux_phase299_check.py $(BIN)
	python3 tests/selinux_phase300_check.py $(BIN)
	python3 tests/selinux_phase301_check.py $(BIN)
	python3 tests/selinux_phase302_check.py $(BIN)
	python3 tests/selinux_phase303_check.py $(BIN)
	python3 tests/selinux_phase304_check.py $(BIN)
	python3 tests/selinux_phase305_check.py $(BIN)
	python3 tests/selinux_phase306_check.py $(BIN)
	python3 tests/selinux_phase307_check.py $(BIN)
	python3 tests/selinux_phase308_check.py $(BIN)
	python3 tests/selinux_phase309_check.py $(BIN)
	python3 tests/selinux_phase310_check.py $(BIN)
	python3 tests/selinux_phase311_check.py $(BIN)
	python3 tests/selinux_phase312_check.py $(BIN)
	python3 tests/selinux_phase313_check.py $(BIN)
	python3 tests/selinux_phase314_check.py $(BIN)
	python3 tests/selinux_phase315_check.py $(BIN)
	python3 tests/selinux_phase316_check.py $(BIN)
	python3 tests/selinux_phase317_check.py $(BIN)
	python3 tests/selinux_phase318_check.py $(BIN)
	python3 tests/selinux_phase319_check.py $(BIN)
	python3 tests/selinux_phase320_check.py $(BIN)
	python3 tests/selinux_phase321_check.py $(BIN)
	python3 tests/selinux_phase322_check.py $(BIN)
	python3 tests/selinux_phase323_check.py $(BIN)
	python3 tests/selinux_phase324_check.py $(BIN)
	python3 tests/selinux_phase325_check.py $(BIN)
	python3 tests/selinux_phase326_check.py $(BIN)
	python3 tests/selinux_phase327_check.py $(BIN)
	UK_BIN=$(BIN) python3 tests/cve_phase1_check.py
	python3 tests/cve_phase2_check.py
	python3 tests/cve_phase3_check.py
	python3 tests/cve_phase4_check.py
	python3 tests/cve_phase5_check.py
	python3 tests/cve_phase6_check.py
	python3 tests/cve_phase7_check.py
	python3 tests/cve_phase8_check.py
	python3 tests/cve_phase9_check.py
	python3 tests/cve_phase10_check.py
	python3 tests/cve_phase11_check.py
	python3 tests/cve_phase12_check.py
	python3 tests/cve_phase13_check.py
	python3 tests/cve_phase14_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase15_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase16_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase17_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase18_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase19_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase20_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase21_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase22_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase23_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase24_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase25_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase26_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase27_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase28_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase29_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase30_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase31_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase32_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase1_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase2_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase3_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase4_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase5_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase6_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase7_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase8_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase9_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase10_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase11_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase12_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase13_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase14_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase15_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase16_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase17_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase18_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase19_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase20_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase21_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase22_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase23_check.py
	UK_BIN=$(BIN) python3 tests/android_avb_signing_phase24_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase33_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase34_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase35_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase36_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase37_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase38_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase39_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase40_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase41_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase42_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase43_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase44_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase45_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase46_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase47_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase48_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase49_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase50_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase51_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase52_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase53_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase54_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase55_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase56_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase57_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase58_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase59_check.py
	UK_BIN=$(BIN) python3 tests/cve_phase60_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase1_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase2_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase3_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase4_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase5_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase6_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase7_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase8_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase9_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase10_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase11_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase12_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase13_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase14_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase15_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase16_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase17_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase18_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase19_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase20_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase21_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase22_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase23_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase24_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase25_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase26_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase27_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase28_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase29_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase30_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase31_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase32_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase33_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase34_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase35_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase36_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase37_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase38_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase39_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase40_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase41_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase42_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase43_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase44_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase45_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase46_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase47_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase48_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase49_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase50_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase51_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase52_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase53_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase54_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase55_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase56_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase57_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase58_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase59_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase60_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase61_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase62_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase63_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase64_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase65_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase66_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase67_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase68_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase69_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase70_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase71_check.py
	UK_BIN=$(BIN) python3 tests/selinux_core_phase72_check.py
	python3 tests/disasm_phase5_check.py $(BIN)
	python3 tests/decode_coverage_phase19_check.py $(BIN)
	python3 tests/decode_phase20_check.py
	python3 tests/decode_phase21_check.py
	python3 tests/decode_phase22_check.py
	python3 tests/decode_phase23_check.py
	python3 tests/decode_phase24_check.py
	python3 tests/decode_phase25_check.py
	python3 tests/decode_phase26_check.py
	python3 tests/decode_phase27_check.py
	python3 tests/decode_phase28_check.py
	python3 tests/decode_phase29_check.py
	python3 tests/decode_phase30_check.py
	python3 tests/decode_phase31_check.py
	python3 tests/decode_phase32_check.py
	python3 tests/decode_phase33_check.py
	python3 tests/decode_phase34_check.py
	python3 tests/decode_phase35_check.py
	python3 tests/decode_phase36_check.py
	python3 tests/decode_phase37_check.py
	python3 tests/decode_phase38_check.py
	python3 tests/decode_phase39_check.py
	python3 tests/decode_phase40_check.py
	python3 tests/decode_phase41_check.py
	python3 tests/decode_phase42_check.py
	python3 tests/decode_phase43_check.py
	python3 tests/decode_phase44_check.py
	python3 tests/decode_phase45_check.py
	python3 tests/decode_phase46_check.py
	python3 tests/decode_phase47_check.py
	python3 tests/decode_phase48_check.py
	python3 tests/decode_phase49_check.py
	python3 tests/decode_phase50_check.py
	python3 tests/decode_phase51_check.py
	python3 tests/decode_phase52_check.py
	python3 tests/decode_phase53_check.py
	python3 tests/decode_phase54_check.py
	python3 tests/decode_phase55_check.py
	python3 tests/decode_phase56_check.py
	python3 tests/decode_phase57_check.py
	python3 tests/decode_phase58_check.py
	python3 tests/decode_phase59_check.py
	python3 tests/decode_phase60_check.py
	python3 tests/decode_phase61_check.py
	python3 tests/decode_phase62_check.py
	python3 tests/decode_phase63_check.py
	python3 tests/decode_phase64_check.py
	python3 tests/decode_phase65_check.py
	python3 tests/decode_phase66_check.py
	python3 tests/decode_phase67_check.py
	python3 tests/decode_phase68_check.py
	python3 tests/decode_phase69_check.py
	python3 tests/decode_phase70_check.py
	python3 tests/decode_phase71_check.py
	python3 tests/decode_phase72_check.py
	python3 tests/decode_phase73_check.py
	python3 tests/decode_phase74_check.py
	python3 tests/decode_phase75_check.py
	python3 tests/decode_phase76_check.py
	python3 tests/decode_phase77_check.py
	python3 tests/decode_phase78_check.py
	python3 tests/decode_phase79_check.py
	python3 tests/decode_phase80_check.py
	python3 tests/decode_phase81_check.py
	python3 tests/decode_phase82_check.py
	python3 tests/decode_phase83_check.py
	python3 tests/decode_phase84_check.py
	python3 tests/decode_phase85_check.py
	python3 tests/decode_phase86_check.py
	python3 tests/decode_phase87_check.py
	python3 tests/decode_phase88_check.py
	python3 tests/decode_phase89_check.py
	python3 tests/decode_phase90_check.py
	python3 tests/decode_phase91_check.py
	python3 tests/decode_phase92_check.py
	python3 tests/decode_phase93_check.py
	python3 tests/decode_phase94_check.py
	python3 tests/decode_phase95_check.py
	python3 tests/decode_phase96_check.py
	python3 tests/decode_phase97_check.py
	python3 tests/decode_phase98_check.py
	python3 tests/decode_phase99_check.py
	python3 tests/decode_phase100_check.py
	python3 tests/decode_phase101_check.py
	python3 tests/decode_phase102_check.py
	python3 tests/decode_phase103_check.py
	python3 tests/decode_phase104_check.py
	python3 tests/decode_phase105_check.py
	python3 tests/decode_phase106_check.py
	python3 tests/decode_phase107_check.py
	python3 tests/decode_phase108_check.py
	python3 tests/decode_phase109_check.py
	python3 tests/decode_phase110_check.py
	python3 tests/decode_phase111_check.py
	python3 tests/decode_phase112_check.py
	python3 tests/decode_phase113_check.py
	python3 tests/decode_phase114_check.py
	python3 tests/decode_phase115_check.py
	python3 tests/decode_phase116_check.py
	python3 tests/decode_phase117_check.py
	python3 tests/decode_phase118_check.py
	python3 tests/decode_phase119_check.py
	python3 tests/decode_phase120_check.py
	python3 tests/decode_phase121_check.py
	python3 tests/decode_phase122_check.py
	python3 tests/decode_phase123_check.py
	python3 tests/decode_phase124_check.py
	python3 tests/decode_phase125_check.py
	python3 tests/decode_phase126_check.py
	python3 tests/decode_phase127_check.py
	python3 tests/decode_phase128_check.py
	python3 tests/decode_phase129_check.py
	python3 tests/decode_phase130_check.py
	python3 tests/decode_phase131_check.py
	python3 tests/decode_phase132_check.py
	python3 tests/decode_phase133_check.py
	python3 tests/decode_phase134_check.py
	python3 tests/decode_phase135_check.py
	python3 tests/decode_phase136_check.py
	python3 tests/decode_phase137_check.py
	python3 tests/decode_phase138_check.py
	python3 tests/decode_phase139_check.py
	python3 tests/decode_phase140_check.py
	python3 tests/decode_phase141_check.py
	python3 tests/decode_phase142_check.py
	python3 tests/decode_phase143_check.py
	python3 tests/decode_phase144_check.py
	python3 tests/decode_phase145_check.py
	python3 tests/decode_phase146_check.py
	python3 tests/decode_phase147_check.py
	python3 tests/decode_phase148_check.py
	python3 tests/decode_phase149_check.py
	python3 tests/decode_phase150_check.py
	python3 tests/decode_phase151_check.py
	python3 tests/decode_phase152_check.py
	python3 tests/decode_phase153_check.py
	python3 tests/decode_phase154_check.py
	python3 tests/decode_phase155_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix2_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix3_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix4_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix5_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix6_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix7_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix8_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix9_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix10_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix11_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix12_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix13_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix14_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix15_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix16_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix17_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix18_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix19_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix20_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix21_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix22_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix23_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix24_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix25_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix26_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix27_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix28_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix29_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix30_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix31_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix32_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix33_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix34_check.py
	UK_BIN=$(BIN) python3 tests/addp_asm_dispatch_fix35_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix2_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix3_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix4_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix5_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix6_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix7_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix8_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix9_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix10_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix11_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix12_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix13_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix14_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix15_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix16_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix17_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix18_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix19_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix20_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix21_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix22_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix23_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix24_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix25_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix26_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix27_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix28_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix29_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix30_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix31_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix32_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix33_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix34_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix35_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix36_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix37_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix38_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix39_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix40_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix41_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix42_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix43_check.py
	UK_BIN=$(BIN) python3 tests/uqxtn2_sm4ekey_fix44_check.py
	UK_BIN=$(BIN) python3 tests/s0_fix_phase20_check.py
	python3 tests/aarch64_isa_phase19_check.py
	python3 tests/aarch64_isa_phase20_check.py
	python3 tests/aarch64_isa_phase21_check.py
	python3 tests/aarch64_isa_phase22_check.py
	python3 tests/aarch64_isa_phase23_check.py
	python3 tests/aarch64_isa_phase24_check.py
	python3 tests/aarch64_isa_phase25_check.py
	python3 tests/aarch64_isa_phase26_check.py
	python3 tests/aarch64_isa_phase27_check.py
	python3 tests/aarch64_isa_phase28_check.py
	python3 tests/aarch64_isa_phase29_check.py
	python3 tests/aarch64_isa_phase30_check.py
	python3 tests/aarch64_isa_phase31_check.py
	python3 tests/aarch64_isa_phase32_check.py
	python3 tests/aarch64_isa_phase33_check.py
	python3 tests/aarch64_isa_phase34_check.py
	python3 tests/aarch64_isa_phase35_check.py
	python3 tests/aarch64_isa_phase36_check.py
	python3 tests/aarch64_isa_phase37_check.py
	python3 tests/aarch64_isa_phase38_check.py
	python3 tests/aarch64_isa_phase39_check.py
	python3 tests/aarch64_isa_phase40_check.py
	python3 tests/aarch64_isa_phase41_check.py
	python3 tests/aarch64_isa_phase42_check.py
	python3 tests/aarch64_isa_phase43_check.py
	python3 tests/aarch64_isa_phase44_check.py
	python3 tests/aarch64_isa_phase45_check.py
	python3 tests/aarch64_isa_phase46_check.py
	python3 tests/aarch64_isa_phase47_check.py
	python3 tests/aarch64_isa_phase48_check.py
	python3 tests/aarch64_isa_phase49_check.py
	python3 tests/aarch64_isa_phase50_check.py
	python3 tests/aarch64_isa_phase51_check.py
	python3 tests/aarch64_isa_phase52_check.py
	python3 tests/aarch64_isa_phase53_check.py
	python3 tests/aarch64_isa_phase54_check.py
	python3 tests/aarch64_isa_phase55_check.py
	python3 tests/aarch64_isa_phase56_check.py
	python3 tests/aarch64_isa_phase57_check.py
	python3 tests/aarch64_isa_phase58_check.py
	python3 tests/aarch64_isa_phase59_check.py
	python3 tests/aarch64_isa_phase60_check.py
	python3 tests/aarch64_isa_phase61_check.py
	python3 tests/aarch64_isa_phase62_check.py
	python3 tests/aarch64_isa_phase63_check.py
	python3 tests/aarch64_isa_phase64_check.py
	python3 tests/aarch64_isa_phase65_check.py
	python3 tests/aarch64_isa_phase66_check.py
	python3 tests/aarch64_isa_phase67_check.py
	python3 tests/aarch64_isa_phase68_check.py
	python3 tests/aarch64_isa_phase69_check.py
	python3 tests/aarch64_isa_phase70_check.py
	python3 tests/aarch64_isa_phase71_check.py
	python3 tests/aarch64_isa_phase72_check.py
	python3 tests/aarch64_isa_phase73_check.py
	python3 tests/aarch64_isa_phase74_check.py
	python3 tests/aarch64_isa_phase75_check.py
	python3 tests/aarch64_isa_phase76_check.py
	python3 tests/aarch64_isa_phase77_check.py
	python3 tests/aarch64_isa_phase78_check.py
	python3 tests/aarch64_isa_phase79_check.py
	python3 tests/aarch64_isa_phase80_check.py
	python3 tests/aarch64_isa_phase81_check.py
	python3 tests/aarch64_isa_phase82_check.py
	python3 tests/aarch64_isa_phase83_check.py
	python3 tests/aarch64_isa_phase84_check.py
	python3 tests/aarch64_isa_phase85_check.py
	python3 tests/aarch64_isa_phase86_check.py
	python3 tests/aarch64_isa_phase87_check.py
	python3 tests/aarch64_isa_phase88_check.py
	python3 tests/aarch64_isa_phase89_check.py
	python3 tests/aarch64_isa_phase90_check.py
	python3 tests/aarch64_isa_phase91_check.py
	python3 tests/aarch64_isa_phase92_check.py
	python3 tests/aarch64_isa_phase93_check.py
	python3 tests/aarch64_isa_phase94_check.py
	python3 tests/aarch64_isa_phase95_check.py
	python3 tests/aarch64_isa_phase96_check.py
	python3 tests/aarch64_isa_phase97_check.py
	python3 tests/aarch64_isa_phase98_check.py
	python3 tests/aarch64_isa_phase99_check.py
	python3 tests/aarch64_isa_phase100_check.py
	python3 tests/aarch64_isa_phase101_check.py
	python3 tests/aarch64_isa_phase102_check.py
	python3 tests/aarch64_isa_phase103_check.py
	python3 tests/aarch64_isa_phase104_check.py
	python3 tests/aarch64_isa_phase105_check.py
	python3 tests/aarch64_isa_phase106_check.py
	python3 tests/aarch64_isa_phase107_check.py
	python3 tests/aarch64_isa_phase108_check.py
	python3 tests/aarch64_isa_phase109_check.py
	python3 tests/aarch64_isa_phase110_check.py
	python3 tests/aarch64_isa_phase111_check.py
	python3 tests/aarch64_isa_phase112_check.py
	python3 tests/aarch64_isa_phase113_check.py
	python3 tests/aarch64_isa_phase114_check.py
	python3 tests/aarch64_isa_phase115_check.py
	python3 tests/aarch64_isa_phase116_check.py
	python3 tests/aarch64_isa_phase117_check.py
	python3 tests/aarch64_isa_phase118_check.py
	python3 tests/aarch64_isa_phase119_check.py
	python3 tests/aarch64_isa_phase120_check.py
	python3 tests/aarch64_isa_phase121_check.py
	python3 tests/aarch64_isa_phase122_check.py
	python3 tests/aarch64_isa_phase123_check.py
	python3 tests/aarch64_isa_phase124_check.py
	python3 tests/aarch64_isa_phase125_check.py
	python3 tests/aarch64_isa_phase126_check.py
	python3 tests/aarch64_isa_phase127_check.py
	python3 tests/aarch64_isa_phase128_check.py
	python3 tests/aarch64_isa_phase129_check.py
	python3 tests/aarch64_isa_phase130_check.py
	python3 tests/aarch64_isa_phase131_check.py
	python3 tests/aarch64_isa_phase132_check.py
	python3 tests/aarch64_isa_phase133_check.py
	python3 tests/aarch64_isa_phase134_check.py
	python3 tests/aarch64_isa_phase135_check.py
	python3 tests/aarch64_isa_phase136_check.py
	python3 tests/aarch64_isa_phase137_check.py
	python3 tests/oracle_license_phase5_check.py
	python3 tools/gap_audit_phase4.py --quick --out /tmp/gap-audit-check.md
	python3 tests/ukl_freeze_phase5_check.py
	python3 tests/ukl_freeze_phase6_check.py
	python3 tests/terminal_distro_phase5_check.py $(BIN)
	python3 tests/proot_talloc_phase18_check.py
	python3 tests/binder_versions_phase5_check.py
	python3 tests/hwsm_vintf_phase5_check.py
	python3 tests/gap_audit_phase5_check.py
	python3 tests/ukp_finding_phase5_check.py $(BIN)
	python3 tests/pty_phase5_check.py $(BIN)
	python3 tests/distro_profile_phase5_check.py
	python3 tests/hwbridge_phase5_check.py $(BIN)
	python3 tests/gpu_passthrough_phase6_check.py
	python3 tests/spec_authority_phase5_check.py
	python3 tests/android_terminal_phase5_check.py $(BIN)
	python3 tests/distro_fork_phase6_check.py $(BIN)
	python3 tests/binder_diff_phase6_check.py
	python3 tests/evidence_pack_phase6_check.py
	python3 tests/evidence_pack_phase17_check.py
	python3 tests/android_pin_phase6_check.py
	python3 tests/gap_audit_phase6_check.py
	python3 tests/apk_phase6_check.py
	python3 tests/module_docs_consistency_phase2_check.py
	python3 tests/module_docs_consistency_phase3_check.py
	python3 tests/module_docs_consistency_phase4_check.py
	python3 tests/module_docs_consistency_phase5_check.py
	python3 tests/module_docs_consistency_phase6_check.py
	python3 tests/module_docs_consistency_phase7_check.py
	python3 tests/module_docs_consistency_phase8_check.py
	python3 tests/module_docs_consistency_phase9_check.py
	python3 tests/module_docs_consistency_phase10_check.py
	python3 tests/module_docs_consistency_phase11_check.py
	python3 tests/module_docs_consistency_phase12_check.py
	python3 tests/module_docs_consistency_phase13_check.py
	python3 tests/module_docs_consistency_phase14_check.py
	python3 tests/module_docs_consistency_phase15_check.py
	python3 tests/module_docs_consistency_phase16_check.py
	python3 tests/module_docs_consistency_phase17_check.py
	python3 tests/module_docs_consistency_phase18_check.py
	python3 tests/module_docs_consistency_phase19_check.py
	python3 tests/module_docs_consistency_phase20_check.py
	python3 tests/module_docs_consistency_phase21_check.py
	python3 tests/module_docs_consistency_phase22_check.py
	python3 tests/module_docs_consistency_phase23_check.py
	python3 tests/module_docs_consistency_phase24_check.py
	python3 tests/module_docs_consistency_phase25_check.py
	python3 tests/module_docs_consistency_phase26_check.py
	python3 tests/module_docs_consistency_phase27_check.py
	python3 tests/module_docs_consistency_phase28_check.py
	python3 tests/module_docs_consistency_phase29_check.py
	python3 tests/module_docs_consistency_phase30_check.py
	python3 tests/module_docs_consistency_phase31_check.py
	python3 tests/android17_env_phase6_check.py $(BIN)
	python3 tests/gap_audit_phase7_check.py
	python3 tests/ukl_freeze_phase7_check.py
	python3 tests/android17_env_phase7_check.py $(BIN)
	python3 tests/fork_gpg_gpu_phase7_check.py $(BIN)
	python3 tests/ukl_freeze_phase8_check.py
	python3 tests/android17_env_phase8_check.py $(BIN)
	python3 tests/fork_regs_phase8_check.py $(BIN)
	python3 tests/gap_audit_phase8_check.py
	python3 tests/zygote_phase9_check.py $(BIN)
	python3 tests/hal_phase9_check.py $(BIN)
	python3 tests/sigreturn_phase9_check.py $(BIN)
	python3 tests/ukl_s1_phase9_check.py
	python3 tests/run_tests_phase10_check.py $(BIN)
	python3 tests/zygote_phase10_check.py $(BIN)
	python3 tests/hal_phase10_check.py $(BIN)
	python3 tests/ukl_s1_phase10_check.py
	python3 tests/zygote_phase11_check.py $(BIN)
	python3 tests/zygote_phase12_check.py $(BIN)
	python3 tests/hal_phase11_check.py $(BIN)
	python3 tests/hal_phase12_check.py $(BIN)
	python3 tests/ukl_s1_phase11_check.py
	python3 tests/ukl_s1_phase12_check.py
	python3 tests/android17_phase11_check.py $(BIN)
	python3 tests/android17_phase12_check.py $(BIN)
	python3 tests/android17_phase13_check.py $(BIN)
	python3 tests/zygote_phase13_check.py $(BIN)
	python3 tests/hal_phase13_check.py $(BIN)
	python3 tests/ukl_s1_phase13_check.py
	python3 tests/android17_phase14_check.py $(BIN)
	python3 tests/zygote_phase14_check.py $(BIN)
	python3 tests/hal_phase14_check.py $(BIN)
	python3 tests/ukl_s1_phase14_check.py
	python3 tests/seltran_shell_phase15_check.py $(BIN)
	python3 tests/seltran_s0_sync_phase1_check.py
	python3 tests/seltran_s0_sync_phase2_check.py
	python3 tests/seltran_s0_sync_phase3_check.py
	python3 tests/seltran_s0_sync_phase4_check.py
	python3 tests/seltran_s0_sync_phase5_check.py
	python3 tests/seltran_s0_sync_phase6_check.py
	python3 tests/seltran_s0_sync_phase7_check.py
	python3 tests/seltran_s0_sync_phase8_check.py
	python3 tests/seltran_s0_sync_phase9_check.py
	python3 tests/seltran_s0_sync_phase10_check.py
	python3 tests/seltran_s0_sync_phase11_check.py
	python3 tests/seltran_s0_sync_phase12_check.py
	python3 tests/seltran_s0_sync_phase13_check.py
	python3 tests/seltran_s0_sync_phase14_check.py
	python3 tests/seltran_s0_sync_phase15_check.py
	python3 tests/seltran_s0_sync_phase16_check.py
	python3 tests/module_jni_contract_phase1_check.py
	python3 tests/module_jni_contract_phase2_check.py
	python3 tests/module_jni_contract_phase3_check.py
	python3 tests/module_jni_contract_phase4_check.py
	python3 tests/module_jni_contract_phase5_check.py
	python3 tests/module_jni_contract_phase6_check.py
	python3 tests/module_jni_contract_phase7_check.py
	python3 tests/module_jni_contract_phase8_check.py
	python3 tests/module_jni_contract_phase9_check.py
	python3 tests/module_jni_contract_phase10_check.py
	python3 tests/module_jni_contract_phase11_check.py
	python3 tests/module_jni_contract_phase12_check.py
	python3 tests/module_jni_contract_phase13_check.py
	python3 tests/module_jni_contract_phase14_check.py
	python3 tests/module_jni_contract_phase15_check.py
	python3 tests/native_phase15_check.py $(BIN)
	python3 tests/android17_phase15_check.py $(BIN)
	python3 tests/hal_phase15_check.py $(BIN)
	python3 tests/ukl_s1_phase15_check.py
	python3 tests/x86_phase15_check.py $(BIN)
	python3 tests/tmux_phase15_check.py $(BIN)
	python3 tests/bugfix_phase15_check.py $(BIN)
	python3 tests/real_seccomp_fix_check.py $(BIN)
	python3 tests/x86_phase16_check.py $(BIN)
	python3 tests/x86_phase17_check.py $(BIN)
	python3 tests/android17_phase16_check.py $(BIN)
	python3 tests/android_binder_aidl_phase1_check.py $(BIN)
	python3 tests/android_binder_aidl_phase2_check.py $(BIN)
	python3 tests/android_binder_aidl_phase3_check.py $(BIN)
	python3 tests/android_binder_aidl_phase4_check.py $(BIN)
	python3 tests/android_binder_aidl_phase5_check.py $(BIN)
	python3 tests/android_binder_aidl_phase6_check.py $(BIN)
	python3 tests/android_binder_aidl_phase7_check.py $(BIN)
	python3 tests/android_binder_aidl_phase8_check.py $(BIN)
	python3 tests/android_binder_aidl_phase9_check.py $(BIN)
	python3 tests/android_binder_aidl_phase10_check.py $(BIN)
	python3 tests/android_binder_aidl_phase11_check.py $(BIN)
	python3 tests/android_binder_aidl_phase12_check.py $(BIN)
	python3 tests/android_binder_aidl_phase13_check.py $(BIN)
	python3 tests/android_binder_aidl_phase14_check.py $(BIN)
	python3 tests/android_binder_aidl_phase15_check.py $(BIN)
	python3 tests/android_binder_aidl_phase16_check.py $(BIN)
	python3 tests/android_binder_aidl_phase17_check.py $(BIN)
	python3 tests/android_binder_aidl_phase18_check.py $(BIN)
	python3 tests/android_binder_aidl_phase19_check.py $(BIN)
	python3 tests/android_binder_aidl_phase20_check.py $(BIN)
	python3 tests/android_binder_aidl_phase21_check.py $(BIN)
	python3 tests/android_binder_aidl_phase22_check.py $(BIN)
	python3 tests/android_binder_aidl_phase23_check.py $(BIN)
	python3 tests/android_binder_aidl_phase24_check.py $(BIN)
	python3 tests/android_binder_aidl_phase25_check.py $(BIN)
	python3 tests/android_binder_aidl_phase26_check.py $(BIN)
	python3 tests/android_binder_aidl_phase27_check.py $(BIN)
	python3 tests/android_binder_aidl_phase28_check.py $(BIN)
	python3 tests/android_binder_aidl_phase29_check.py $(BIN)
	python3 tests/android_binder_aidl_phase30_check.py $(BIN)
	python3 tests/android_binder_aidl_phase31_check.py $(BIN)
	python3 tests/android_binder_aidl_phase32_check.py $(BIN)
	python3 tests/android_binder_aidl_phase33_check.py $(BIN)
	python3 tests/android_binder_aidl_phase34_check.py $(BIN)
	python3 tests/android_binder_aidl_phase35_check.py $(BIN)
	python3 tests/android_binder_aidl_phase36_check.py $(BIN)
	python3 tests/chip_phase16_check.py
	python3 tests/chip_phase17_check.py
	python3 tests/arm64_phase17_check.py
	python3 tests/ukl_s1_phase16_check.py
	python3 tests/ukl_s1_phase17_check.py
	python3 tests/x86_phase18_check.py $(BIN)
	python3 tests/x86_evex_sha_mmx_phase19_check.py $(BIN)
	python3 tests/x86_evex2_phase19_check.py $(BIN)
	python3 tests/x86_phase20_check.py $(BIN)
	python3 tests/x86_phase21_check.py $(BIN)
	python3 tests/x86_phase22_check.py $(BIN)
	python3 tests/x86_phase23_check.py $(BIN)
	python3 tests/x86_phase24_check.py $(BIN)
	python3 tests/x86_phase25_check.py $(BIN)
	python3 tests/x86_phase26_check.py $(BIN)
	python3 tests/x86_phase27_check.py $(BIN)
	python3 tests/x86_phase28_check.py $(BIN)
	python3 tests/x86_phase29_check.py $(BIN)
	python3 tests/x86_phase30_check.py $(BIN)
	python3 tests/x86_phase31_check.py $(BIN)
	python3 tests/x86_phase32_check.py $(BIN)
	python3 tests/x86_phase33_check.py $(BIN)
	python3 tests/x86_phase34_check.py $(BIN)
	python3 tests/x86_phase35_check.py $(BIN)
	python3 tests/x86_phase36_check.py $(BIN)
	python3 tests/x86_phase37_check.py $(BIN)
	python3 tests/x86_phase38_check.py $(BIN)
	python3 tests/x86_phase39_check.py $(BIN)
	python3 tests/x86_phase40_check.py $(BIN)
	python3 tests/x86_phase41_check.py $(BIN)
	python3 tests/x86_phase42_check.py $(BIN)
	python3 tests/x86_phase43_check.py $(BIN)
	python3 tests/x86_phase44_check.py $(BIN)
	python3 tests/x86_phase45_check.py $(BIN)
	python3 tests/x86_phase46_check.py $(BIN)
	python3 tests/x86_phase47_check.py $(BIN)
	python3 tests/x86_phase48_check.py $(BIN)
	python3 tests/x86_phase49_check.py $(BIN)
	python3 tests/x86_phase50_check.py $(BIN)
	python3 tests/x86_phase51_check.py $(BIN)
	python3 tests/x86_phase52_check.py $(BIN)
	python3 tests/x86_phase53_check.py $(BIN)
	python3 tests/x86_phase54_check.py $(BIN)
	python3 tests/x86_phase55_check.py $(BIN)
	python3 tests/x86_phase56_check.py $(BIN)
	python3 tests/x86_phase57_check.py $(BIN)
	python3 tests/x86_phase58_check.py $(BIN)
	python3 tests/x86_phase59_check.py $(BIN)
	python3 tests/x86_phase60_check.py $(BIN)
	python3 tests/x86_phase61_check.py $(BIN)
	python3 tests/x86_phase62_check.py $(BIN)
	python3 tests/x86_phase63_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix2_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix3_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix4_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix5_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix6_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix7_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix8_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix9_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix10_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix11_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix12_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix13_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix14_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix15_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix16_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix17_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix18_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix19_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix20_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix21_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix22_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix23_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix24_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix25_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix26_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix27_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix28_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix29_check.py $(BIN)
	python3 tests/x86dis_elf_illegal_diag_fix30_check.py $(BIN)
	python3 tests/x86_phase64_check.py $(BIN)
	python3 tests/x86_phase65_check.py $(BIN)
	python3 tests/x86_phase66_check.py $(BIN)
	python3 tests/x86_phase67_check.py $(BIN)
	python3 tests/x86_phase68_check.py $(BIN)
	python3 tests/x86_phase69_check.py $(BIN)
	python3 tests/x86_phase70_check.py $(BIN)
	python3 tests/x86_phase71_check.py $(BIN)
	python3 tests/x86_phase72_check.py $(BIN)
	python3 tests/x86_phase73_check.py $(BIN)
	python3 tests/x86_phase74_check.py $(BIN)
	python3 tests/x86_phase75_check.py $(BIN)
	python3 tests/x86_phase76_check.py $(BIN)
	python3 tests/x86_phase77_check.py $(BIN)
	python3 tests/x86_translator_fix_check.py $(BIN)
	python3 tests/x86_translator_fix2_check.py $(BIN)
	python3 tests/x86_translator_fix3_check.py $(BIN)
	python3 tests/x86_translator_fix4_check.py $(BIN)
	python3 tests/x86_translator_fix5_check.py $(BIN)
	python3 tests/x86_translator_fix6_check.py $(BIN)
	python3 tests/x86_translator_fix7_check.py $(BIN)
	python3 tests/x86_translator_fix8_check.py $(BIN)
	python3 tests/x86_translator_fix9_check.py $(BIN)
	python3 tests/x86_translator_fix10_check.py $(BIN)
	python3 tests/x86_translator_fix11_check.py $(BIN)
	python3 tests/x86_translator_fix12_check.py $(BIN)
	python3 tests/x86_translator_fix13_check.py $(BIN)
	python3 tests/x86_translator_fix14_check.py $(BIN)
	python3 tests/x86_translator_fix15_check.py $(BIN)
	python3 tests/x86_translator_fix16_check.py $(BIN)
	python3 tests/x86_translator_fix17_check.py $(BIN)
	python3 tests/x86_translator_fix18_check.py $(BIN)
	python3 tests/x86_translator_fix19_check.py $(BIN)
	python3 tests/x86_translator_fix20_check.py $(BIN)
	python3 tests/x86_translator_fix21_check.py $(BIN)
	python3 tests/x86_translator_fix22_check.py $(BIN)
	python3 tests/x86_translator_fix23_check.py $(BIN)
	python3 tests/x86_translator_fix24_check.py $(BIN)
	python3 tests/x86_translator_fix25_check.py $(BIN)
	python3 tests/x86_translator_fix26_check.py $(BIN)
	python3 tests/x86_translator_fix27_check.py $(BIN)
	python3 tests/x86_translator_fix28_check.py $(BIN)
	python3 tests/x86_translator_fix29_check.py $(BIN)
	python3 tests/x86_translator_fix30_check.py $(BIN)
	python3 tests/x86_translator_fix31_check.py $(BIN)
	python3 tests/x86_translator_fix32_check.py $(BIN)
	python3 tests/x86_translator_fix33_check.py $(BIN)
	python3 tests/x86_translator_fix34_check.py $(BIN)
	python3 tests/x86_translator_fix35_check.py $(BIN)
	python3 tests/x86_translator_fix36_check.py $(BIN)
	python3 tests/x86_translator_fix37_check.py $(BIN)
	python3 tests/x86_translator_fix38_check.py $(BIN)
	python3 tests/x86_translator_fix39_check.py $(BIN)
	python3 tests/x86_translator_fix40_check.py $(BIN)
	python3 tests/x86_translator_fix41_check.py $(BIN)
	python3 tests/x86_translator_fix42_check.py $(BIN)
	python3 tests/x86_translator_fix43_check.py $(BIN)
	python3 tests/x86_translator_fix44_check.py $(BIN)
	python3 tests/x86_translator_fix45_check.py $(BIN)
	python3 tests/x86_translator_fix46_check.py $(BIN)
	python3 tests/x86_translator_fix47_check.py $(BIN)
	python3 tests/x86_translator_fix48_check.py $(BIN)
	python3 tests/x86_translator_fix49_check.py $(BIN)
	python3 tests/x86_reserve_fix_check.py $(BIN)
	python3 tests/arm64_phase18_check.py
	python3 tests/arm64v8a_machine_phase19_check.py
	python3 tests/arm64v8a_machine_phase20_check.py
	python3 tests/arm64v8a_machine_phase21_check.py
	python3 tests/arm64v8a_machine_phase22_check.py
	python3 tests/arm64v8a_machine_phase23_check.py
	python3 tests/arm64v8a_machine_phase24_check.py
	python3 tests/arm64v8a_machine_phase25_check.py
	python3 tests/arm64v8a_machine_phase26_check.py
	python3 tests/arm64v8a_machine_phase27_check.py
	python3 tests/arm64v8a_machine_phase28_check.py
	python3 tests/arm64v8a_machine_phase29_check.py
	python3 tests/arm64v8a_machine_phase30_check.py
	python3 tests/arm64v8a_machine_phase31_check.py
	python3 tests/arm64v8a_machine_phase32_check.py
	python3 tests/arm64v8a_machine_phase33_check.py
	python3 tests/arm64v8a_machine_phase34_check.py
	python3 tests/arm64v8a_machine_phase35_check.py
	python3 tests/arm64v8a_machine_phase36_check.py
	python3 tests/arm64v8a_machine_phase37_check.py
	python3 tests/arm64v8a_machine_phase38_check.py
	python3 tests/arm64v8a_machine_phase39_check.py
	python3 tests/arm64v8a_machine_phase40_check.py
	python3 tests/arm64v8a_machine_phase41_check.py
	python3 tests/arm64v8a_machine_phase42_check.py
	python3 tests/arm64v8a_machine_phase43_check.py
	python3 tests/arm64v8a_machine_phase44_check.py
	python3 tests/arm64v8a_machine_phase45_check.py
	python3 tests/arm64v8a_machine_phase46_check.py
	python3 tests/arm64v8a_machine_phase47_check.py
	python3 tests/arm64v8a_machine_phase48_check.py
	python3 tests/arm64v8a_machine_phase49_check.py
	python3 tests/arm64v8a_machine_phase50_check.py
	python3 tests/arm64v8a_machine_phase51_check.py
	python3 tests/arm64v8a_machine_phase52_check.py
	python3 tests/arm64v8a_machine_phase53_check.py
	python3 tests/arm64v8a_machine_phase54_check.py
	python3 tests/arm64v8a_machine_phase55_check.py
	python3 tests/arm64v8a_machine_phase56_check.py
	python3 tests/arm64v8a_machine_phase57_check.py
	python3 tests/arm64v8a_machine_phase58_check.py
	python3 tests/arm64v8a_machine_phase59_check.py
	python3 tests/arm64v8a_machine_phase60_check.py
	python3 tests/arm64v8a_machine_phase61_check.py
	python3 tests/arm64v8a_machine_phase62_check.py
	python3 tests/arm64v8a_machine_phase63_check.py
	python3 tests/arm64v8a_machine_phase64_check.py
	python3 tests/arm64v8a_machine_phase65_check.py
	python3 tests/arm64v8a_machine_phase66_check.py
	python3 tests/arm64v8a_machine_phase67_check.py
	python3 tests/arm64v8a_machine_phase68_check.py
	python3 tests/arm64v8a_machine_phase69_check.py
	python3 tests/arm64v8a_machine_phase70_check.py
	python3 tests/arm64v8a_machine_phase71_check.py
	python3 tests/guest_cpuinfo_profile_check.py
	python3 tests/arm_insn_extension_phase1_check.py
	python3 tests/arm_insn_extension_phase2_check.py $(BIN)
	python3 tests/arm_insn_extension_phase3_check.py
	python3 tests/arm64v8a_machine_phase72_check.py
	python3 tests/arm64v8a_machine_phase73_check.py
	python3 tests/arm64v8a_machine_phase74_check.py
	python3 tests/arm64v8a_machine_phase75_check.py
	python3 tests/arm64v8a_machine_phase76_check.py
	python3 tests/arm64v8a_machine_phase77_check.py
	python3 tests/arm64v8a_machine_phase78_check.py
	python3 tests/arm64v8a_machine_phase79_check.py
	python3 tests/arm64v8a_machine_phase80_check.py
	python3 tests/arm64v8a_machine_phase81_check.py
	python3 tests/arm64v8a_machine_phase82_check.py
	python3 tests/arm64v8a_machine_phase83_check.py
	python3 tests/arm64v8a_machine_phase84_check.py
	python3 tests/arm64v8a_machine_phase85_check.py
	python3 tests/arm64v8a_machine_phase86_check.py
	python3 tests/arm64v8a_machine_phase87_check.py
	python3 tests/arm64v8a_machine_phase88_check.py
	python3 tests/arm64v8a_machine_phase89_check.py
	python3 tests/arm64v8a_machine_phase90_check.py
	python3 tests/arm64v8a_machine_phase91_check.py
	python3 tests/arm64v8a_machine_phase92_check.py
	python3 tests/arm64v8a_machine_phase93_check.py
	python3 tests/arm64v8a_machine_phase94_check.py
	python3 tests/arm64v8a_machine_phase95_check.py
	python3 tests/arm64v8a_machine_phase96_check.py
	python3 tests/arm64v8a_machine_phase97_check.py
	python3 tests/arm64v8a_machine_phase98_check.py
	python3 tests/arm64v8a_machine_phase99_check.py
	python3 tests/arm64v8a_machine_phase100_check.py
	python3 tests/arm64v8a_machine_phase101_check.py
	python3 tests/arm64v8a_machine_phase102_check.py
	python3 tests/arm64v8a_machine_phase103_check.py
	python3 tests/arm64v8a_machine_phase104_check.py
	python3 tests/arm64v8a_machine_phase105_check.py
	python3 tests/arm64v8a_machine_phase106_check.py
	python3 tests/arm64v8a_machine_phase107_check.py
	python3 tests/arm64v8a_machine_phase108_check.py
	python3 tests/arm64v8a_machine_phase109_check.py
	python3 tests/arm64v8a_machine_phase110_check.py
	python3 tests/arm64v8a_machine_phase111_check.py
	python3 tests/arm64v8a_machine_phase112_check.py
	python3 tests/arm64v8a_machine_phase113_check.py
	python3 tests/arm64v8a_machine_phase114_check.py
	python3 tests/arm64v8a_machine_phase115_check.py
	python3 tests/arm64v8a_machine_phase116_check.py
	python3 tests/arm64v8a_machine_phase117_check.py
	python3 tests/arm64v8a_machine_phase118_check.py
	python3 tests/arm64v8a_machine_phase119_check.py
	python3 tests/arm64v8a_machine_phase120_check.py
	python3 tests/arm64v8a_machine_phase121_check.py
	python3 tests/arm64v8a_machine_phase122_check.py
	python3 tests/arm64v8a_machine_phase123_check.py
	python3 tests/arm64v8a_machine_phase124_check.py
	python3 tests/arm64v8a_machine_phase125_check.py
	python3 tests/arm64v8a_machine_phase126_check.py
	python3 tests/arm64v8a_machine_phase127_check.py
	python3 tests/arm64v8a_machine_phase128_check.py
	python3 tests/arm64v8a_machine_phase129_check.py
	python3 tests/arm64v8a_machine_phase130_check.py
	python3 tests/arm64v8a_machine_phase131_check.py
	python3 tests/arm64v8a_machine_phase132_check.py
	python3 tests/arm64v8a_machine_phase133_check.py
	python3 tests/arm64v8a_machine_phase134_check.py
	python3 tests/distro_fulluse_phase18_check.py
	python3 tests/ukl_s1_phase18_check.py
	python3 tests/bash_fortify_phase18_check.py $(BIN)
	python3 tests/distro_complete_phase18_check.py
	python3 tests/gpu_accel_phase18_check.py
	python3 tests/gpu_abi2_phase19_check.py
	python3 tests/mem_expand_phase19_check.py
	python3 tests/devvirt_phase19_check.py
	python3 tests/devvirt_phase20_check.py
	python3 tests/devvirt_phase21_check.py
	python3 tests/devvirt_phase22_check.py
	python3 tests/device_hal_phase1_check.py
	python3 tests/device_hal_phase2_check.py
	python3 tests/device_hal_phase3_check.py
	python3 tests/device_hal_phase4_check.py
	python3 tests/device_hal_phase5_check.py
	python3 tests/device_hal_phase6_check.py
	python3 tests/device_hal_phase7_check.py
	python3 tests/device_hal_phase8_check.py
	python3 tests/device_hal_phase9_check.py
	python3 tests/device_hal_phase10_check.py
	python3 tests/device_hal_phase11_check.py
	python3 tests/device_hal_phase12_check.py
	python3 tests/device_hal_phase13_check.py
	python3 tests/device_hal_phase14_check.py
	python3 tests/device_hal_phase15_check.py
	python3 tests/device_hal_phase16_check.py
	python3 tests/device_hal_phase17_check.py
	python3 tests/device_hal_phase18_check.py
	python3 tests/device_hal_phase19_check.py
	python3 tests/device_hal_phase20_check.py
	python3 tests/device_hal_phase21_check.py
	python3 tests/device_hal_phase22_check.py
	python3 tests/device_hal_phase23_check.py
	python3 tests/device_hal_phase24_check.py
	python3 tests/distro_bash_complete_check.py
	python3 tests/distro_net_check.py
	python3 tests/distro_persist_check.py
	python3 tests/persist_terminal_jni_check.py
	UK_BIN=$(BIN) python3 tests/name_encode_check.py
	python3 tests/acceptance_v708_check.py
	python3 tests/acceptance_v709_check.py
	python3 tests/distro_netview_check.py
	python3 tests/debian13_distro_phase1_check.py
	python3 tests/debian13_distro_phase2_check.py
	python3 tests/debian13_distro_phase3_check.py
	python3 tests/debian13_distro_phase4_check.py
	python3 tests/arm64_neon_mem_check.py
	python3 tests/distro_closure_phase19_check.py
	python3 tests/distro_netlink_epoll_phase19_check.py
	python3 tests/distro_gpu_closure_phase19_check.py
	python3 tests/distro_toolchain_jobctl_phase19_check.py
	python3 tests/distro_phase20_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat2_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat3_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat4_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat5_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat6_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat7_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat8_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat9_check.py
	UK_BIN=$(BIN) python3 tests/glibc_gcc_compat10_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase21_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase22_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase23_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase24_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase25_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase26_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase27_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase28_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase29_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase30_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase31_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase32_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase33_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase34_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase35_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase36_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase37_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase38_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase39_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase40_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase41_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase42_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase43_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase44_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase45_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase46_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase47_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase48_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase49_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase50_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase51_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase52_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase53_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase54_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase55_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase56_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase57_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase58_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase59_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase60_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase61_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase62_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase1_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase2_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase3_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase4_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase5_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase6_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase7_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase8_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase9_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase10_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase11_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase12_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase13_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase14_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase15_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase16_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase17_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase18_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase19_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase20_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase21_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase22_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase23_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase24_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase25_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase26_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase27_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase28_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase29_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase30_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase31_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase32_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase33_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase34_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase35_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase36_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase37_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase38_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase39_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase40_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase41_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase42_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase43_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase44_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase45_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase46_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase47_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase48_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase49_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase50_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase51_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase52_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase53_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase54_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase55_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase56_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase57_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase58_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase59_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase60_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase61_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase62_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase63_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase64_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase65_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase66_check.py
	UK_BIN=$(BIN) python3 tests/guest_phase67_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase1_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase2_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase3_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase4_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase5_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase6_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase7_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase8_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase9_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase10_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase11_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase12_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase13_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase14_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase15_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase16_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase17_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase18_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase19_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase20_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase21_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase22_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase23_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase24_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase25_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase26_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase27_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase28_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase29_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase30_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase31_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase32_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase33_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase34_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase35_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase36_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase37_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase38_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase39_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase40_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase41_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase42_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase43_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase44_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase45_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase46_check.py
	UK_BIN=$(BIN) python3 tests/android_real_kernel_phase47_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase2_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase3_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase4_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase5_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase6_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase7_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase8_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase9_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase10_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase11_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase12_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase13_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase14_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase15_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase16_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase17_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase18_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase19_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase20_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase21_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase22_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase23_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase24_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase25_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase26_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase27_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase28_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase29_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase30_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase31_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase32_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase33_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase34_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase35_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase36_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase37_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase38_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase39_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase40_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase41_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase42_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase43_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase44_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase45_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase46_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase47_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase48_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase49_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase50_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase51_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase52_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase53_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase54_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase55_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase56_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase57_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase58_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase59_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase60_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase61_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase62_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase63_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase64_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase65_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase66_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase67_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase68_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_phase69_check.py
	UK_BIN=$(BIN) python3 tests/glibc_version_regression_fix_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix2_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix3_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix4_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix5_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix6_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix7_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix8_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix9_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix10_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix11_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix12_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix13_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix14_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix15_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix16_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix17_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix18_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix19_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix20_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix21_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix22_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix23_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix24_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix25_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix26_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix27_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix28_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix29_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix30_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix31_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix32_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix33_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix34_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix35_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix36_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix37_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix38_check.py
	UK_BIN=$(BIN) python3 tests/rootfs_boot_xbit_fix39_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase1_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase2_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase3_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase4_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase5_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase6_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase7_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase8_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase9_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase10_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase11_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase12_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase13_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase14_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase15_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase16_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase17_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase18_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase19_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase20_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase21_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase22_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase23_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase24_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase25_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase26_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase27_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase28_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase29_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase1_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase2_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase3_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase4_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase5_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase6_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase7_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase8_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase9_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase10_check.py
	UK_BIN=$(BIN) python3 tests/boot_chain_e2e_phase11_check.py
	UK_BIN=$(BIN) python3 tests/external_report_bugs_phase1_check.py
	UK_BIN=$(BIN) python3 tests/external_report_bugs_phase2_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase30_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase31_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase32_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase33_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase34_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase35_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase36_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase37_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase38_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase39_check.py
	UK_BIN=$(BIN) python3 tests/init_boot_phase40_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase1_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase2_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase3_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase4_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase5_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase6_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase7_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase8_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase9_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase10_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase11_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase12_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase13_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase14_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase15_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase16_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase17_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase18_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase19_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase20_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase21_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase22_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase23_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase24_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase25_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase26_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase27_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase28_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase29_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase30_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase31_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase32_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase33_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase34_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase35_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase36_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase37_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase38_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase39_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase40_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase41_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase42_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase43_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase44_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase45_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase46_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase47_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase48_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase49_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase50_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase51_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase52_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase53_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase54_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase55_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase56_check.py
	UK_BIN=$(BIN) python3 tests/linux_kernel_phase57_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase63_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase1_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase2_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase3_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase4_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase5_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase6_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase7_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase8_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase9_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase10_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase11_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase12_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase13_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase14_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase15_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase16_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase17_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase18_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase19_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase20_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase21_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase22_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase23_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase24_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase25_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase26_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase27_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase28_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase29_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase30_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase31_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase32_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase33_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase34_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase35_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase36_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase37_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase38_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase39_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase40_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase41_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase42_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase43_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase44_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase45_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase46_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase47_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase48_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase49_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase50_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase51_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase52_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase53_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase54_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase55_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase56_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase57_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase58_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase59_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase60_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase61_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase62_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase63_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase64_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase65_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase66_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase67_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase68_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase69_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase70_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase71_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase72_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase73_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase74_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase75_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase76_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase77_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase78_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase79_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase80_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase81_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase82_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase83_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase84_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase85_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase86_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase87_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase88_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase89_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase90_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase91_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase92_check.py
	UK_BIN=$(BIN) python3 tests/intercept_coverage_phase93_check.py
	UK_BIN=$(BIN) python3 tests/channel_routing_check.py
	UK_BIN=$(BIN) python3 tests/idroid_own_phase1_check.py
	python3 tests/idroid_own_phase2_check.py
	python3 tests/idroid_own_phase3_check.py
	python3 tests/idroid_own_phase4_check.py
	python3 tests/idroid_own_phase5_check.py
	python3 tests/idroid_own_phase6_check.py
	python3 tests/idroid_own_phase7_check.py
	python3 tests/idroid_own_phase8_check.py
	python3 tests/idroid_own_phase9_check.py
	python3 tests/idroid_own_phase10_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase1_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase2_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase3_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase4_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase5_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase6_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase7_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase8_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase9_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase10_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase11_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase12_check.py
	UK_BIN=$(BIN) python3 tests/machine_direct_channel_phase13_check.py
	UK_BIN=$(BIN) python3 tests/exec_surface_separation_check.py
	UK_BIN=$(BIN) python3 tests/native_fallback_stats_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix2_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix3_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix4_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix5_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix6_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix7_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix8_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix9_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix10_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix11_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix12_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix13_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix14_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix15_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix16_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix17_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix18_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix19_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix20_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix21_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix22_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix23_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix24_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix25_check.py
	UK_BIN=$(BIN) python3 tests/native_stats_fix26_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase64_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase65_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase66_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase67_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase68_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase69_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase70_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase71_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase72_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase73_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase74_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase75_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase76_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase77_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase78_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase79_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase80_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase81_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase82_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase83_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase84_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase85_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase86_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase87_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase88_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase89_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase90_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase91_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase92_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase93_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase94_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase95_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase96_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase97_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase98_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase99_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase100_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase101_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase102_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase103_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase104_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase105_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase106_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase107_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase108_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase109_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase110_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase111_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase112_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase113_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase114_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase115_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase116_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase117_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase118_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase119_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase120_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase121_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase122_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase123_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase124_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase125_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase126_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase127_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase128_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase129_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase130_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase131_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase132_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase133_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase134_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase135_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase136_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase137_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase138_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase139_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase140_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase141_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase142_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase143_check.py
	UK_BIN=$(BIN) python3 tests/exec_path_fix_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init2_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init3_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init4_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init5_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init6_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init7_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init8_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init9_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init10_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init11_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init12_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init13_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init14_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init15_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init16_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init17_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init18_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init19_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init20_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init21_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init22_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init23_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init24_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init25_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init26_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init27_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init28_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init29_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init30_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init31_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init32_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init33_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init34_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init35_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init36_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init37_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init38_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init39_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init40_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init41_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init42_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init43_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init44_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init45_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init46_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init47_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init48_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init49_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init50_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init51_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init52_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init53_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init54_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init55_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init56_check.py
	UK_BIN=$(BIN) python3 tests/direct_exec_init57_check.py
	UK_BIN=$(BIN) python3 tests/subprocess_fd_fix_check.py
	UK_BIN=$(BIN) python3 tests/shell_exitcode_cli_fix_check.py
	UK_BIN=$(BIN) python3 tests/exec_exitcode_elf_diag_check.py
	UK_BIN=$(BIN) python3 tests/rseq_timeout_fix_check.py
	UK_BIN=$(BIN) python3 tests/apt_realdevice_phase1_check.py
	UK_BIN=$(BIN) python3 tests/apt_realdevice_phase2_check.py
	UK_BIN=$(BIN) python3 tests/apt_realdevice_phase3_check.py
	UK_BIN=$(BIN) python3 tests/apt_realdevice_phase4_check.py
	UK_BIN=$(BIN) python3 tests/apt_keyring_stubborn_phase1_check.py
	UK_BIN=$(BIN) python3 tests/venv_stubborn_phase1_check.py
	python3 tests/init_jobctl_toolchain_phase19_check.py
	python3 tests/init_jobctl_toolchain_phase20_check.py
	python3 tests/init_jobctl_toolchain_phase21_check.py
	python3 tests/init_jobctl_toolchain_phase22_check.py
	python3 tests/init_jobctl_toolchain_phase23_check.py
	python3 tests/init_jobctl_toolchain_phase24_check.py
	python3 tests/init_jobctl_toolchain_phase25_check.py
	python3 tests/init_jobctl_toolchain_phase26_check.py
	python3 tests/init_jobctl_toolchain_phase27_check.py
	python3 tests/init_jobctl_toolchain_phase28_check.py
	python3 tests/init_jobctl_toolchain_phase29_check.py
	python3 tests/init_jobctl_toolchain_phase30_check.py
	python3 tests/init_jobctl_toolchain_phase31_check.py
	python3 tests/init_jobctl_toolchain_phase32_check.py
	python3 tests/init_jobctl_toolchain_phase33_check.py
	python3 tests/mm_uaf_fork_orphan_check.py
	python3 tests/init_jobctl_toolchain_phase34_check.py
	python3 tests/init_jobctl_toolchain_phase35_check.py
	python3 tests/init_jobctl_toolchain_phase36_check.py
	python3 tests/init_jobctl_toolchain_phase37_check.py
	python3 tests/init_jobctl_toolchain_phase38_check.py
	python3 tests/init_jobctl_toolchain_phase39_check.py
	python3 tests/init_jobctl_toolchain_phase40_check.py
	python3 tests/init_jobctl_toolchain_phase41_check.py
	python3 tests/init_jobctl_toolchain_phase42_check.py
	python3 tests/init_jobctl_toolchain_phase43_check.py
	python3 tests/init_jobctl_toolchain_phase44_check.py
	python3 tests/init_jobctl_toolchain_phase45_check.py
	python3 tests/init_jobctl_toolchain_phase46_check.py
	python3 tests/init_jobctl_toolchain_phase47_check.py
	python3 tests/init_jobctl_toolchain_phase48_check.py
	python3 tests/init_jobctl_toolchain_phase49_check.py
	python3 tests/init_jobctl_toolchain_phase50_check.py
	python3 tests/init_jobctl_toolchain_phase51_check.py
	python3 tests/init_jobctl_toolchain_phase52_check.py
	python3 tests/init_jobctl_toolchain_phase53_check.py
	python3 tests/init_jobctl_toolchain_phase54_check.py
	python3 tests/init_jobctl_toolchain_phase55_check.py
	python3 tests/init_jobctl_toolchain_phase56_check.py
	python3 tests/init_jobctl_toolchain_phase57_check.py
	python3 tests/init_jobctl_toolchain_phase58_check.py
	python3 tests/init_jobctl_toolchain_phase59_check.py
	python3 tests/init_jobctl_toolchain_phase60_check.py
	python3 tests/init_jobctl_toolchain_phase61_check.py
	python3 tests/init_jobctl_toolchain_phase62_check.py
	python3 tests/init_jobctl_toolchain_phase63_check.py
	python3 tests/init_jobctl_toolchain_phase64_check.py
	python3 tests/distro_pkg_phase19_check.py
	python3 tests/arch_routing_phase19_check.py
	python3 tests/syscall_extra_phase19_check.py
	python3 tests/syscall_fail_phase20_check.py
	python3 tests/syscall_fail_phase21_check.py
	python3 tests/syscall_fail_phase22_check.py
	python3 tests/syscall_fail_phase23_check.py
	python3 tests/syscall_fail_phase24_check.py
	python3 tests/syscall_fail_phase25_check.py
	python3 tests/syscall_fail_phase26_check.py
	python3 tests/syscall_fail_phase27_check.py
	python3 tests/syscall_fail_phase28_check.py
	python3 tests/syscall_fail_phase29_check.py
	python3 tests/syscall_fail_phase30_check.py
	python3 tests/syscall_fail_phase31_check.py
	python3 tests/syscall_fail_phase32_check.py
	python3 tests/syscall_fail_phase33_check.py
	python3 tests/syscall_fail_phase34_check.py
	python3 tests/syscall_fail_phase35_check.py
	python3 tests/syscall_fail_phase36_check.py
	python3 tests/syscall_fail_phase37_check.py
	python3 tests/syscall_fail_phase38_check.py
	python3 tests/syscall_fail_phase39_check.py
	python3 tests/syscall_fail_phase40_check.py
	python3 tests/syscall_fail_phase41_check.py
	python3 tests/syscall_fail_phase42_check.py
	python3 tests/syscall_fail_phase43_check.py
	python3 tests/syscall_fail_phase44_check.py
	python3 tests/syscall_fail_phase45_check.py
	python3 tests/syscall_fail_phase46_check.py
	python3 tests/syscall_fail_phase47_check.py
	python3 tests/syscall_fail_phase48_check.py
	python3 tests/syscall_fail_phase49_check.py
	python3 tests/syscall_fail_phase50_check.py
	python3 tests/syscall_fail_phase51_check.py
	python3 tests/syscall_fail_phase52_check.py
	python3 tests/syscall_fail_phase53_check.py
	python3 tests/syscall_fail_phase54_check.py
	python3 tests/syscall_fail_phase55_check.py
	python3 tests/syscall_fail_phase56_check.py
	python3 tests/syscall_fail_phase57_check.py
	python3 tests/syscall_fail_phase58_check.py
	python3 tests/syscall_fail_phase59_check.py
	python3 tests/syscall_fail_phase60_check.py
	python3 tests/syscall_fail_phase61_check.py
	python3 tests/syscall_fail_phase62_check.py
	python3 tests/syscall_fail_phase63_check.py
	python3 tests/syscall_fail_phase64_check.py
	python3 tests/syscall_fail_phase65_check.py
	python3 tests/syscall_fail_phase66_check.py
	python3 tests/syscall_fail_phase67_check.py
	python3 tests/syscall_fail_phase68_check.py
	python3 tests/syscall_fail_phase69_check.py
	python3 tests/syscall_fail_phase70_check.py
	python3 tests/syscall_fail_phase71_check.py
	python3 tests/syscall_fail_phase72_check.py
	python3 tests/syscall_fail_phase73_check.py
	python3 tests/syscall_fail_phase74_check.py
	python3 tests/vgpu_phase19_check.py
	python3 tests/gpu_wsi_drm_vsync_phase19_check.py
	python3 tests/gpu_phase20_check.py
	python3 tests/gpu_phase21_check.py
	python3 tests/gpu_phase22_check.py
	python3 tests/gpu_phase23_check.py
	python3 tests/gpu_phase24_check.py
	python3 tests/gpu_phase25_check.py
	python3 tests/gpu_phase26_check.py
	python3 tests/gpu_phase27_check.py
	python3 tests/gpu_phase28_check.py
	python3 tests/gpu_phase29_check.py
	python3 tests/gpu_phase30_check.py
	python3 tests/gpu_phase31_check.py
	python3 tests/gpu_phase32_check.py
	python3 tests/gpu_phase33_check.py
	python3 tests/gpu_phase34_check.py
	python3 tests/gpu_phase35_check.py
	python3 tests/gpu_phase36_check.py
	python3 tests/gpu_phase37_check.py
	python3 tests/gpu_phase38_check.py
	python3 tests/gpu_phase39_check.py
	python3 tests/gpu_phase40_check.py
	python3 tests/gpu_phase41_check.py
	python3 tests/gpu_phase42_check.py
	python3 tests/gpu_phase43_check.py
	python3 tests/gpu_phase44_check.py
	python3 tests/gpu_phase45_check.py
	python3 tests/gpu_phase46_check.py
	python3 tests/gpu_phase47_check.py
	python3 tests/gpu_phase48_check.py
	python3 tests/gpu_phase49_check.py
	python3 tests/gpu_phase50_check.py
	python3 tests/gpu_phase51_check.py
	python3 tests/gpu_phase52_check.py
	python3 tests/gpu_phase53_check.py
	python3 tests/gpu_phase54_check.py
	python3 tests/gpu_phase55_check.py
	python3 tests/gpu_phase56_check.py
	python3 tests/gpu_phase57_check.py
	python3 tests/gpu_phase58_check.py
	python3 tests/gpu_phase59_check.py
	python3 tests/gpu_phase60_check.py
	python3 tests/gpu_phase61_check.py
	python3 tests/gpu_phase62_check.py
	python3 tests/gpu_phase63_check.py
	python3 tests/gpu_phase64_check.py
	python3 tests/gpu_phase65_check.py
	python3 tests/gpu_phase66_check.py
	python3 tests/gpu_phase67_check.py
	python3 tests/gpu_phase68_check.py
	python3 tests/gpu_phase69_check.py
	python3 tests/gpu_phase70_check.py
	python3 tests/gpu_phase71_check.py
	python3 tests/gpu_phase72_check.py
	python3 tests/gpu_phase73_check.py
	python3 tests/gpu_phase74_check.py
	python3 tests/gpu_phase75_check.py
	python3 tests/gpu_phase76_check.py
	python3 tests/gpu_phase77_check.py
	python3 tests/gpu_phase78_check.py
	python3 tests/gpu_phase79_check.py
	python3 tests/gpu_phase80_check.py
	python3 tests/gpu_phase81_check.py
	python3 tests/gpu_phase82_check.py
	python3 tests/gpu_phase83_check.py
	python3 tests/gpu_phase84_check.py
	python3 tests/gpu_phase85_check.py
	python3 tests/gpu_phase86_check.py
	python3 tests/gpu_phase87_check.py
	python3 tests/gpu_phase88_check.py
	python3 tests/gpu_phase89_check.py
	python3 tests/gpu_phase90_check.py
	python3 tests/gpu_phase91_check.py
	python3 tests/gpu_phase92_check.py
	python3 tests/gpu_phase93_check.py
	python3 tests/gpu_phase94_check.py
	python3 tests/gpu_phase95_check.py
	python3 tests/gpu_phase96_check.py
	python3 tests/gpu_phase97_check.py
	python3 tests/gpu_phase98_check.py
	python3 tests/gpu_phase99_check.py
	python3 tests/gpu_phase100_check.py
	python3 tests/gpu_phase101_check.py
	python3 tests/gpu_phase102_check.py
	python3 tests/gpu_phase103_check.py
	python3 tests/gpu_phase104_check.py
	python3 tests/gpu_phase105_check.py
	python3 tests/gpu_phase106_check.py
	python3 tests/gpu_phase107_check.py
	python3 tests/gpu_phase108_check.py
	python3 tests/gpu_phase109_check.py
	python3 tests/gpu_phase110_check.py
	python3 tests/gpu_phase111_check.py
	python3 tests/gpu_phase112_check.py
	python3 tests/gpu_phase113_check.py
	python3 tests/gpu_phase114_check.py
	python3 tests/gpu_phase115_check.py
	python3 tests/gpu_phase116_check.py
	python3 tests/gpu_phase117_check.py
	python3 tests/gpu_phase118_check.py
	python3 tests/gpu_phase119_check.py
	python3 tests/gpu_phase120_check.py
	python3 tests/gpu_phase121_check.py
	python3 tests/gpu_phase122_check.py
	python3 tests/gpu_phase123_check.py
	python3 tests/gpu_phase124_check.py
	python3 tests/gpu_phase125_check.py
	python3 tests/gpu_phase126_check.py
	python3 tests/gpu_phase127_check.py
	python3 tests/gpu_phase128_check.py
	python3 tests/gpu_phase129_check.py
	python3 tests/gpu_phase130_check.py
	python3 tests/gpu_phase131_check.py
	python3 tests/gpu_phase132_check.py
	python3 tests/gpu_phase133_check.py
	python3 tests/gpu_phase134_check.py
	python3 tests/gpu_phase135_check.py
	python3 tests/gpu_phase136_check.py
	python3 tests/gpu_phase137_check.py
	python3 tests/gpu_phase138_check.py
	python3 tests/gpu_phase139_check.py
	python3 tests/gpu_phase140_check.py
	python3 tests/gpu_phase141_check.py
	python3 tests/gpu_phase142_check.py
	python3 tests/gpu_phase143_check.py
	python3 tests/gpu_phase144_check.py
	python3 tests/gpu_phase145_check.py
	python3 tests/gpu_phase146_check.py
	python3 tests/gpu_phase147_check.py
	python3 tests/gpu_phase148_check.py
	python3 tests/gpu_phase149_check.py
	python3 tests/gpu_phase150_check.py
	python3 tests/gpu_phase151_check.py
	python3 tests/gpu_phase152_check.py
	python3 tests/gpu_phase153_check.py
	python3 tests/gpu_phase154_check.py
	python3 tests/gpu_phase155_check.py
	python3 tests/gpu_phase156_check.py
	python3 tests/gpu_phase157_check.py
	python3 tests/gpu_phase158_check.py
	python3 tests/gpu_phase159_check.py
	python3 tests/gpu_phase160_check.py
	python3 tests/gpu_phase161_check.py
	python3 tests/gpu_phase162_check.py
	python3 tests/gpu_phase163_check.py
	python3 tests/gpu_phase164_check.py
	python3 tests/gpu_phase165_check.py
	python3 tests/gpu_phase166_check.py
	python3 tests/gpu_phase167_check.py
	python3 tests/gpu_phase168_check.py
	python3 tests/gpu_phase169_check.py
	python3 tests/gpu_phase170_check.py
	python3 tests/gpu_phase171_check.py
	python3 tests/gpu_phase172_check.py
	python3 tests/gpu_phase173_check.py
	python3 tests/gpu_phase174_check.py
	python3 tests/gpu_phase175_check.py
	python3 tests/gpu_phase176_check.py
	python3 tests/gpu_phase177_check.py
	python3 tests/gpu_phase178_check.py
	python3 tests/gpu_phase179_check.py
	python3 tests/gpu_phase180_check.py
	python3 tests/gpu_phase181_check.py
	python3 tests/gpu_phase182_check.py
	python3 tests/gpu_phase183_check.py
	python3 tests/perf_jit_cache_phase1_check.py
	python3 tests/perf_jit_cache_phase2_check.py
	python3 tests/perf_jit_cache_phase3_check.py
	python3 tests/perf_jit_cache_phase4_check.py
	python3 tests/perf_jit_cache_phase5_check.py
	python3 tests/perf_jit_cache_phase6_check.py
	python3 tests/perf_jit_cache_phase7_check.py
	python3 tests/perf_jit_cache_phase8_check.py
	python3 tests/perf_jit_cache_phase9_check.py
	python3 tests/perf_jit_cache_phase10_check.py
	python3 tests/perf_jit_cache_phase11_check.py
	python3 tests/perf_jit_cache_phase12_check.py
	python3 tests/perf_jit_cache_phase13_check.py
	python3 tests/perf_jit_cache_phase14_check.py
	python3 tests/perf_jit_cache_phase15_check.py
	python3 tests/gpu_render_phase1_check.py
	python3 tests/gpu_render_phase2_check.py
	python3 tests/gpu_render_phase3_check.py
	python3 tests/gpu_render_phase4_check.py
	python3 tests/gpu_render_phase5_check.py
	python3 tests/gpu_render_phase6_check.py
	python3 tests/gpu_render_phase7_check.py
	python3 tests/gpu_render_phase8_check.py
	python3 tests/gpu_render_phase9_check.py
	python3 tests/gpu_render_phase10_check.py
	python3 tests/gpu_render_phase11_check.py
	python3 tests/gpu_render_phase12_check.py
	python3 tests/gpu_render_phase13_check.py
	python3 tests/gpu_render_phase14_check.py
	python3 tests/gpu_render_phase15_check.py
	python3 tests/gpu_render_phase16_check.py
	python3 tests/gpu_render_phase17_check.py
	python3 tests/gpu_render_phase18_check.py
	python3 tests/gpu_render_phase19_check.py
	python3 tests/gpu_render_phase20_check.py
	python3 tests/gpu_render_phase21_check.py
	python3 tests/gpu_render_phase22_check.py
	python3 tests/gpu_render_phase23_check.py
	python3 tests/gpu_render_phase24_check.py
	python3 tests/gpu_render_phase25_check.py
	python3 tests/gpu_render_phase26_check.py
	python3 tests/gpu_render_phase27_check.py
	python3 tests/gpu_render_phase28_check.py
	python3 tests/kernel_hash_phase19_check.py $(BIN)
	python3 tests/android_completeness_phase1_check.py $(BIN)
	python3 tests/android_completeness_phase2_check.py $(BIN)
	python3 tests/android_completeness_phase3_check.py $(BIN)
	python3 tests/android_completeness_phase4_check.py $(BIN)
	python3 tests/android_completeness_phase5_check.py $(BIN)
	python3 tests/android_completeness_phase6_check.py $(BIN)
	python3 tests/android_completeness_phase7_check.py $(BIN)
	python3 tests/android_completeness_phase8_check.py $(BIN)
	python3 tests/android_completeness_phase9_check.py $(BIN)
	python3 tests/android_completeness_phase10_check.py $(BIN)
	python3 tests/android_completeness_phase11_check.py $(BIN)
	python3 tests/android_completeness_phase12_check.py $(BIN)
	python3 tests/android_completeness_phase13_check.py $(BIN)
	python3 tests/android_completeness_phase14_check.py $(BIN)
	python3 tests/android_completeness_phase15_check.py $(BIN)
	python3 tests/android_completeness_phase16_check.py $(BIN)
	python3 tests/android_completeness_phase17_check.py $(BIN)
	python3 tests/android_completeness_phase18_check.py $(BIN)
	python3 tests/android_completeness_phase19_check.py $(BIN)
	python3 tests/android_completeness_phase20_check.py $(BIN)
	python3 tests/android_completeness_phase21_check.py $(BIN)
	python3 tests/android_completeness_phase22_check.py $(BIN)
	python3 tests/android_completeness_phase23_check.py $(BIN)
	python3 tests/android_completeness_phase24_check.py $(BIN)
	python3 tests/android_completeness_phase25_check.py $(BIN)
	python3 tests/android_completeness_phase26_check.py $(BIN)
	python3 tests/android_completeness_phase27_check.py $(BIN)
	python3 tests/android_completeness_phase28_check.py $(BIN)
	python3 tests/android_completeness_phase29_check.py $(BIN)
	python3 tests/android_completeness_phase30_check.py $(BIN)
	python3 tests/android_completeness_phase31_check.py $(BIN)
	python3 tests/android_completeness_phase32_check.py $(BIN)
	python3 tests/android_completeness_phase33_check.py $(BIN)
	python3 tests/android_completeness_phase34_check.py $(BIN)
	python3 tests/android_completeness_phase35_check.py $(BIN)
	python3 tests/android_completeness_phase36_check.py $(BIN)
	python3 tests/android_completeness_phase37_check.py $(BIN)
	python3 tests/android_completeness_phase38_check.py $(BIN)
	python3 tests/android_completeness_phase39_check.py $(BIN)
	python3 tests/android_completeness_phase40_check.py $(BIN)
	python3 tests/android_completeness_phase41_check.py $(BIN)
	python3 tests/android_completeness_phase42_check.py $(BIN)
	python3 tests/android_completeness_phase43_check.py $(BIN)
	python3 tests/android_completeness_phase44_check.py $(BIN)
	python3 tests/android_completeness_phase45_check.py $(BIN)
	python3 tests/android_completeness_phase46_check.py $(BIN)
	python3 tests/android_completeness_phase47_check.py $(BIN)
	python3 tests/android_completeness_phase48_check.py $(BIN)
	python3 tests/android_completeness_phase49_check.py $(BIN)
	python3 tests/android_completeness_phase50_check.py $(BIN)
	python3 tests/android_completeness_phase51_check.py $(BIN)
	python3 tests/android_completeness_phase52_check.py $(BIN)
	python3 tests/android_completeness_phase53_check.py $(BIN)
	python3 tests/android_completeness_phase54_check.py $(BIN)
	python3 tests/android_completeness_phase55_check.py $(BIN)
	python3 tests/android_completeness_phase56_check.py $(BIN)
	python3 tests/android_completeness_phase57_check.py $(BIN)
	python3 tests/android_completeness_phase58_check.py $(BIN)
	python3 tests/android_completeness_phase59_check.py $(BIN)
	python3 tests/android_completeness_phase60_check.py $(BIN)
	python3 tests/android_completeness_phase61_check.py $(BIN)
	python3 tests/android_completeness_phase62_check.py $(BIN)
	python3 tests/android_framework_art_phase1_check.py
	python3 tests/android_framework_art_phase2_check.py
	python3 tests/android_framework_art_phase3_check.py
	python3 tests/android_framework_art_phase4_check.py
	python3 tests/android_framework_art_phase5_check.py
	python3 tests/android_framework_art_phase6_check.py
	python3 tests/android_framework_art_phase7_check.py
	python3 tests/android_framework_art_phase8_check.py
	python3 tests/android_framework_art_phase9_check.py
	python3 tests/android_framework_art_phase10_check.py
	python3 tests/android_framework_art_phase11_check.py
	python3 tests/android_framework_art_phase12_check.py
	python3 tests/android_framework_art_phase13_check.py
	python3 tests/android_framework_art_phase14_check.py
	python3 tests/android_framework_art_phase15_check.py
	python3 tests/android_framework_art_phase16_check.py
	python3 tests/android_framework_art_phase17_check.py
	python3 tests/android_framework_art_phase18_check.py
	python3 tests/android_framework_art_phase19_check.py
	python3 tests/android_framework_art_phase20_check.py
	python3 tests/android_framework_art_phase21_check.py
	python3 tests/android_framework_art_phase22_check.py
	python3 tests/android_framework_art_phase23_check.py
	python3 tests/android_framework_art_phase24_check.py
	python3 tests/android_framework_art_phase25_check.py
	python3 tests/android_framework_art_phase26_check.py
	python3 tests/android_framework_art_phase27_check.py
	python3 tests/android_framework_art_phase28_check.py
	python3 tests/android_framework_art_phase29_check.py
	python3 tests/module_delivery_16kb_phase1_check.py
	python3 tests/module_delivery_16kb_phase2_check.py
	python3 tests/module_delivery_16kb_phase3_check.py
	python3 tests/module_delivery_16kb_phase4_check.py
	python3 tests/android_identity_attestation_phase1_check.py $(BIN)
	python3 tests/android_identity_attestation_phase2_check.py $(BIN)
	python3 tests/android_identity_attestation_phase3_check.py $(BIN)
	python3 tests/android_identity_attestation_phase4_check.py $(BIN)
	python3 tests/android_identity_attestation_phase5_check.py $(BIN)
	python3 tests/android_identity_attestation_phase6_check.py $(BIN)
	python3 tests/android_identity_attestation_phase7_check.py $(BIN)
	python3 tests/android_identity_attestation_phase8_check.py $(BIN)
	python3 tests/android_identity_attestation_phase9_check.py $(BIN)
	python3 tests/android_identity_attestation_phase10_check.py $(BIN)
	python3 tests/android_identity_attestation_phase11_check.py $(BIN)
	python3 tests/android_identity_attestation_phase12_check.py $(BIN)
	python3 tests/android_identity_attestation_phase13_check.py $(BIN)
	python3 tests/android_identity_attestation_phase14_check.py $(BIN)
	python3 tests/android_identity_attestation_phase15_check.py $(BIN)
	python3 tests/android_identity_attestation_phase16_check.py $(BIN)
	python3 tests/android_identity_attestation_phase17_check.py $(BIN)
	python3 tests/android_identity_attestation_phase18_check.py $(BIN)
	python3 tests/android_identity_attestation_phase19_check.py $(BIN)
	python3 tests/android_identity_attestation_phase20_check.py $(BIN)
	python3 tests/android_identity_attestation_phase21_check.py $(BIN)
	python3 tests/android_identity_attestation_phase22_check.py $(BIN)
	python3 tests/selinux_api_phase1_check.py $(BIN)
	python3 tests/selinux_api_phase2_check.py $(BIN)
	python3 tests/selinux_api_phase3_check.py $(BIN)
	python3 tests/selinux_api_phase4_check.py $(BIN)
	python3 tests/selinux_api_phase5_check.py $(BIN)
	python3 tests/selinux_api_phase6_check.py $(BIN)
	python3 tests/selinux_api_phase7_check.py $(BIN)
	python3 tests/selinux_api_phase8_check.py $(BIN)
	python3 tests/selinux_api_phase9_check.py $(BIN)
	python3 tests/selinux_api_phase10_check.py $(BIN)
	python3 tests/selinux_api_phase11_check.py $(BIN)
	python3 tests/selinux_api_phase12_check.py $(BIN)
	python3 tests/selinux_api_phase13_check.py $(BIN)
	python3 tests/selinux_api_phase14_check.py $(BIN)
	python3 tests/selinux_api_phase15_check.py $(BIN)
	python3 tests/selinux_api_phase16_check.py $(BIN)
	python3 tests/selinux_api_phase17_check.py $(BIN)
	python3 tests/selinux_api_phase18_check.py $(BIN)
	python3 tests/selinux_api_phase19_check.py $(BIN)
	python3 tests/selinux_api_phase20_check.py $(BIN)
	python3 tests/selinux_api_phase21_check.py $(BIN)
	python3 tests/selinux_api_phase22_check.py $(BIN)
	python3 tests/selinux_api_phase23_check.py $(BIN)
	python3 tests/selinux_api_phase24_check.py $(BIN)
	python3 tests/selinux_api_phase25_check.py $(BIN)
	python3 tests/selinux_api_phase26_check.py $(BIN)
	python3 tests/selinux_api_phase27_check.py $(BIN)
	python3 tests/selinux_api_phase28_check.py $(BIN)
	python3 tests/selinux_api_phase29_check.py $(BIN)
	python3 tests/selinux_api_phase30_check.py $(BIN)
	python3 tests/selinux_api_phase31_check.py $(BIN)
	python3 tests/selinux_api_phase32_check.py $(BIN)
	python3 tests/selinux_api_phase33_check.py $(BIN)
	python3 tests/selinux_api_phase34_check.py $(BIN)
	python3 tests/selinux_api_phase35_check.py $(BIN)
	python3 tests/selinux_api_phase36_check.py $(BIN)
	python3 tests/selinux_api_phase37_check.py $(BIN)
	python3 tests/selinux_api_phase38_check.py $(BIN)
	python3 tests/selinux_api_phase39_check.py $(BIN)
	python3 tests/selinux_api_phase40_check.py $(BIN)
	python3 tests/selinux_api_phase41_check.py $(BIN)
	python3 tests/selinux_api_phase42_check.py $(BIN)
	python3 tests/selinux_api_phase43_check.py $(BIN)
	python3 tests/selinux_api_phase44_check.py $(BIN)
	python3 tests/selinux_api_phase45_check.py $(BIN)
	python3 tests/selinux_api_phase46_check.py $(BIN)
	python3 tests/selinux_api_phase47_check.py $(BIN)
	python3 tests/selinux_api_phase48_check.py $(BIN)
	python3 tests/selinux_api_phase49_check.py $(BIN)
	python3 tests/selinux_api_phase50_check.py $(BIN)
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase1_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase2_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase3_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase4_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase5_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase6_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase7_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase8_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase9_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase10_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase11_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase12_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase13_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase14_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase15_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase16_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase17_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase18_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase19_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase20_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase21_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase22_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase23_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase24_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase25_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase26_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase27_check.py
	UK_BIN=$(BIN) python3 tests/rw_delete_retention_phase28_check.py
	python3 tests/guest_abe_phase21_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase19_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase20_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase21_check.py
	python3 tests/guest_abe_phase25_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase25_check.py
	python3 tests/guest_abe_phase26_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase26_check.py
	python3 tests/guest_abe_phase27_check.py
	python3 tests/guest_abe_phase28_check.py
	python3 tests/guest_abe_phase29_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase27_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase28_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase29_check.py
	python3 tests/guest_abe_phase30_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase30_check.py
	python3 tests/guest_abe_phase31_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase31_check.py
	python3 tests/guest_abe_phase32_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase32_check.py
	python3 tests/guest_abe_phase33_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase33_check.py
	python3 tests/guest_abe_phase34_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase34_check.py
	python3 tests/apt_store_perf_check.py $(BIN)
	python3 tests/rb1_watchdog_phase1_check.py $(BIN)
	python3 tests/rb1_watchdog_phase2_check.py $(BIN)
	python3 tests/rb1_watchdog_phase3_check.py $(BIN)
	python3 tests/rb1_watchdog_phase4_check.py $(BIN)
	python3 tests/rb1_watchdog_phase5_check.py $(BIN)
	python3 tests/rb1_watchdog_phase6_check.py $(BIN)
	python3 tests/rb1_watchdog_phase7_check.py $(BIN)
	python3 tests/rb1_watchdog_phase8_check.py $(BIN)
	python3 tests/rb1_watchdog_phase9_check.py $(BIN)
	python3 tests/rb1_watchdog_phase10_check.py $(BIN)
	python3 tests/rb1_watchdog_phase11_check.py $(BIN)
	python3 tests/module_embed_api_phase1_check.py
	python3 tests/module_embed_api_phase2_check.py
	python3 tests/module_embed_api_phase3_check.py
	python3 tests/module_embed_api_phase4_check.py
	python3 tests/module_embed_api_phase5_check.py
	UK_BIN=$(BIN) python3 tests/ukl_am1_phase21_check.py
	UK_BIN=$(BIN) python3 tests/realdevice_ukl_string_phase1_check.py
	UK_BIN=$(BIN) python3 tests/alpine_symlink_dn1_check.py
	python3 tests/arm64_elf_check.py tests/arm64_elf_exec.elf exec
	python3 tests/arm64_elf_check.py tests/arm64_elf_pie.elf pie
	python3 tests/finding_ratchet_phase19_check.py
	sh tests/run_tests.sh $(BIN)

asan:
	mkdir -p build
	$(CC) -std=c99 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
	    -DUK_WITH_X86 -pthread -Isrc -o $(ASAN_BIN) $(SRC) -lm -pthread
	$(ASAN_BIN) --selftest
	@for f in examples/*.ukl; do \
	  timeout 10 $(ASAN_BIN) --api 37 "$$f" >/dev/null 2>&1 || \
	  [ "$$f" = examples/exec_demo.ukl ] || { echo "ASAN FAIL $$f"; exit 1; }; done
	@for f in examples/*.s; do case "$$f" in \
	  *arm64_elf_exec.s|*arm64_elf_pie.s|*arm64_svc_trap.s) continue;; esac; \
	  timeout 10 $(ASAN_BIN) --api 37 --arm64 "$$f" >/dev/null 2>&1 || \
	  { echo "ASAN FAIL $$f"; exit 1; }; done
	@echo "ASan/UBSan: selftest + examples OK"

security: build asan
	python3 tests/security_regression.py $(BIN)
	python3 tests/boundary_regression.py $(ASAN_BIN)
	python3 tests/test_jni_hardening.py
	python3 tests/security_phase3_check.py $(BIN) --asan $(ASAN_BIN)
	python3 tests/security_mutation_phase4_check.py

fuzz: asan
	python3 tests/fuzz_regression.py $(ASAN_BIN)
	python3 tests/fuzz_differential_phase1_check.py $(BIN)
	python3 tests/fuzz_differential_phase2_check.py $(BIN)

clean:
	rm -f $(BIN) $(ASAN_BIN) build/ukernel-fresh
	rm -rf build/testtmp
