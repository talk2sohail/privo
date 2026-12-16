//go:build !linux && !darwin

package store

func checkLocalFS(string) error { return nil }
