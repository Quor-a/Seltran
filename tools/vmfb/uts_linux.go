//go:build linux

package main

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

func cstr(b []int8) string {
	var sb strings.Builder
	for _, c := range b {
		if c == 0 {
			break
		}
		sb.WriteByte(byte(c))
	}
	return sb.String()
}

// guestKernel 是 guest 看到的 uname —— 在 gVisor 里这是 sentry 的版本号，
// 不是宿主内核，恰好能证明「guest 跑在自己的内核上」。
func guestKernel() string {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return "UNKNOWN"
	}
	return cstr(u.Sysname[:]) + " " + cstr(u.Release[:])
}

// probeBinder 直接对 /dev/binder 发一次 BINDER_VERSION，验证 sentry 里的
// binder 驱动是否真的在位。这是「Android 能不能起」的第一道硬门槛：
// 打不开或 ioctl 失败，后面的 servicemanager / zygote 全都不用谈。
func probeBinder() string {
	fd, err := syscall.Open("/dev/binder", syscall.O_RDWR, 0)
	if err != nil {
		switch err {
		case syscall.ENOENT:
			return "BINDER MISSING: /dev/binder not present"
		case syscall.ENODEV:
			return "BINDER NO DRIVER: ENODEV"
		}
		return "BINDER OPEN FAIL: " + err.Error()
	}
	defer syscall.Close(fd)

	const binderVersion = 0xc0046209 // _IOWR('b', 9, struct binder_version)
	var ver int32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(binderVersion), uintptr(unsafe.Pointer(&ver)))
	if errno != 0 {
		return "BINDER IOCTL FAIL: " + errno.Error()
	}
	return fmt.Sprintf("BINDER OK proto=%d", ver)
}
