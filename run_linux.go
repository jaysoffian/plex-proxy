package main

import "syscall"

// childAttributes runs the proxy with credential (nil keeps the current user)
// and has the kernel stop it if this process dies without doing so itself.
func childAttributes(credential *syscall.Credential) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: credential, Pdeathsig: syscall.SIGTERM}
}
