//go:build !linux

package main

import "syscall"

// childAttributes runs the proxy with credential (nil keeps the current user).
func childAttributes(credential *syscall.Credential) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: credential}
}
