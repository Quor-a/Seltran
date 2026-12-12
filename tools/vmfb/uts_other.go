//go:build !linux

package main

// 非 Linux 目标只用于在开发机上验证帧协议，uname 和 binder 都没有意义。
func guestKernel() string { return "DEV HOST" }

func probeBinder() string { return "BINDER N/A (dev host)" }
