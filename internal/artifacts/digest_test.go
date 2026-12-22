package artifacts

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestComputeDigest_KnownVectors(t *testing.T) {
	// A linear congruential generator gives the same 20,000 bytes everywhere.
	generated := make([]byte, 20_000)
	state := uint32(1)
	for i := range generated {
		state = state*1103515245 + 12345
		generated[i] = byte(state >> 16)
	}

	tests := []struct {
		name   string
		data   []byte
		sha256 string
		md5    string
		ssdeep string
	}{
		{
			name:   "abc",
			data:   []byte("abc"),
			sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
			md5:    "900150983cd24fb0d6963f7d28e17f72",
			ssdeep: "3:uG:uG",
		},
		{
			name:   "published ssdeep example",
			data:   []byte("Also called fuzzy hashes, Ctph can match inputs that have homologies."),
			sha256: "981303d3cad6784e9c67bdbcafe2a1102fc50b32cd99f42b25d6ab13370f40f0",
			md5:    "cc23063af924c12cf93aae2b2794f871",
			ssdeep: "3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C",
		},
		{
			name:   "generated",
			data:   generated,
			sha256: "46e65df89db25fdfe63dfdd66dbd9dd29d835636279f6f9a6fc7b93c9b01a843",
			ssdeep: "384:xD/5kIQXbCQ7d2AxNL73U3WhNnB6/+mSObyiT7hevd/o9GPpjBrfqegZx9ceI:x1k3XbCQOWPnBsbZhe1+0hBriFHK",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeDigest(tt.data)
			assert.Equal(t, tt.sha256, got.SHA256)
			if tt.md5 != "" {
				assert.Equal(t, tt.md5, got.MD5)
			}
			assert.Equal(t, tt.ssdeep, got.SSDeep)
			assert.Equal(t, int64(len(tt.data)), got.Size)
		})
	}
}

func TestSniffMimeType(t *testing.T) {
	tests := map[string]string{
		"\x7fELF\x02\x01\x01":           "application/x-elf",
		"MZ\x90\x00":                    "application/vnd.microsoft.portable-executable",
		"\x1f\x8b\x08\x00":              "application/x-gzip",
		"PK\x03\x04abcd":                "application/zip",
		"#!/bin/sh\necho hi\n":          "text/x-shellscript",
		"#!/usr/bin/env python3\npass":  "text/x-python",
		"#!/usr/bin/perl\n1;":           "text/x-perl",
		"#!/usr/bin/php\n":              "text/x-php",
		"#!/opt/unknown\n":              "text/plain",
		"<?php echo 1;":                 "text/x-php",
		"<html><body></body></html>":    "text/html",
		"just some text":                "text/plain",
		"\x00\x01\x02\x03\xff\xfe\x00z": "application/octet-stream",
	}
	for data, want := range tests {
		assert.Equal(t, want, sniffMimeType([]byte(data)), "%q", data)
	}
}
