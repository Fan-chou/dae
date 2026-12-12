// SPDX-License-Identifier: AGPL-3.0-only
package cmd

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSysdumpArchive(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "routing.txt"), []byte("routes"), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "dump.tar.gz")
	if err := createTarGz(src, output); err != nil {
		t.Fatal(err)
	}
	if err := createTarGz(src, output); err == nil {
		t.Fatal("overwrote existing dump")
	}
	f, err := os.Open(output)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil || h.Name != "routing.txt" {
		t.Fatalf("header=%v err=%v", h, err)
	}
	body, err := io.ReadAll(tr)
	if err != nil || string(body) != "routes" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	if _, err = tr.Next(); err != io.EOF {
		t.Fatal(err)
	}
	if _, err = io.Copy(io.Discard, gz); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkSysdumpArchive(b *testing.B) {
	src := b.TempDir()
	data := []byte(strings.Repeat("default via 192.0.2.1 dev eth0\n", 512))
	for _, name := range []string{"routing.txt", "interfaces.txt", "sysctl.txt", "nftables.txt"} {
		if err := os.WriteFile(filepath.Join(src, name), data, 0600); err != nil {
			b.Fatal(err)
		}
	}
	dst := filepath.Join(b.TempDir(), "dump.tar.gz")
	for b.Loop() {
		if err := createTarGz(src, dst); err != nil {
			b.Fatal(err)
		}
		if err := os.Remove(dst); err != nil {
			b.Fatal(err)
		}
	}
}
