//go:build !linux

package app

func inspectNfqws2Stall(string, string, int) nfqws2StallIdentity { return nfqws2StallIdentity{} }
