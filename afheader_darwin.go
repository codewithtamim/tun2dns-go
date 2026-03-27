// afheader_darwin.go
//go:build darwin || freebsd || openbsd

package tun2dns

func needsAFHeader() bool { return true }
