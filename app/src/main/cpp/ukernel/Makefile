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
$(BIN): $(SRC) src/uk_arm64.h src/uk_x86.h src/uk_arm64_int.h src/uk_profiles.h src/uk_f_slice.inc src/uk_sock.inc src/uk_f_exec.inc src/uk_terminal.inc src/uk_hwbridge.h src/uk_hwbridge.inc src/uk_ukl.inc src/uk_android17.inc src/uk_ukl_tag.inc src/uk_hal.inc src/uk_zygote.inc src/uk_persist.inc src/uk_netview.inc src/uk_gpu_host.h src/uk_gpu_host.inc src/uk_gpu_abi2.h src/uk_gpu_abi2.inc src/uk_gpu_spv2.inc src/uk_devvirt.h src/uk_devvirt.inc src/uk_vgpu.h src/uk_vgpu.inc src/uk_sys_extra.inc src/uk_init.inc src/uk_selinux.h src/uk_selinux.inc src/uk_khash.inc profiles.json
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
	python3 tests/binder_equivalence_check.py
	python3 tests/ukp_equivalence_check.py
	python3 tests/deterministic_replay_check.py
	python3 tests/release_engineering_check.py
	python3 tests/security_phase3_check.py $(BIN) --asan $(ASAN_BIN)
	python3 tests/weak_memory_phase4_check.py $(BIN)
	python3 tests/thread_clone_futex_phase5_check.py $(BIN)
	python3 tests/binder_phase4_check.py
	python3 tests/boot_chain_phase4_check.py
	python3 tests/fs_net_time_phase4_check.py
	python3 tests/input_display_phase4_check.py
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
	python3 tests/native_phase15_check.py $(BIN)
	python3 tests/android17_phase15_check.py $(BIN)
	python3 tests/hal_phase15_check.py $(BIN)
	python3 tests/ukl_s1_phase15_check.py
	python3 tests/x86_phase15_check.py $(BIN)
	python3 tests/tmux_phase15_check.py $(BIN)
	python3 tests/bugfix_phase15_check.py $(BIN)
	python3 tests/x86_phase16_check.py $(BIN)
	python3 tests/x86_phase17_check.py $(BIN)
	python3 tests/android17_phase16_check.py $(BIN)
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
	python3 tests/distro_bash_complete_check.py
	python3 tests/distro_net_check.py
	python3 tests/distro_persist_check.py
	python3 tests/distro_netview_check.py
	python3 tests/arm64_neon_mem_check.py
	python3 tests/distro_closure_phase19_check.py
	python3 tests/distro_netlink_epoll_phase19_check.py
	python3 tests/distro_gpu_closure_phase19_check.py
	python3 tests/distro_toolchain_jobctl_phase19_check.py
	python3 tests/distro_phase20_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase21_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase22_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase23_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase24_check.py
	UK_BIN=$(BIN) python3 tests/distro_phase25_check.py
	python3 tests/init_jobctl_toolchain_phase19_check.py
	python3 tests/init_jobctl_toolchain_phase20_check.py
	python3 tests/init_jobctl_toolchain_phase21_check.py
	python3 tests/init_jobctl_toolchain_phase22_check.py
	python3 tests/init_jobctl_toolchain_phase23_check.py
	python3 tests/init_jobctl_toolchain_phase24_check.py
	python3 tests/init_jobctl_toolchain_phase25_check.py
	python3 tests/distro_pkg_phase19_check.py
	python3 tests/arch_routing_phase19_check.py
	python3 tests/syscall_extra_phase19_check.py
	python3 tests/syscall_fail_phase20_check.py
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
	python3 tests/kernel_hash_phase19_check.py $(BIN)
	python3 tests/guest_abe_phase20_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase19_check.py
	UK_BIN=$(BIN) python3 tests/coordinator_phase20_check.py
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

clean:
	rm -f $(BIN) $(ASAN_BIN) build/ukernel-fresh
	rm -rf build/testtmp
