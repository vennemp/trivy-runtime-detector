package parser

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestParseNodeVersionHeader(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantVer string
		wantErr bool
	}{
		{
			name:    "standard node 22 header",
			content: "#define NODE_MAJOR_VERSION 22\n#define NODE_MINOR_VERSION 14\n#define NODE_PATCH_VERSION 0\n",
			wantVer: "22.14.0",
		},
		{
			name:    "missing patch ignored",
			content: "#define NODE_MAJOR_VERSION 22\n#define NODE_MINOR_VERSION 14\n",
		},
		{
			name:    "invalid numeric define",
			content: "#define NODE_MAJOR_VERSION abc\n#define NODE_MINOR_VERSION 1\n#define NODE_PATCH_VERSION 0\n",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseNodeVersionHeader(strings.NewReader(tt.content))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantVer == "" {
				if got != nil {
					t.Fatalf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil || got.Version != tt.wantVer || got.Source != "header" {
				t.Fatalf("got %+v, want version=%q source=header", got, tt.wantVer)
			}
		})
	}
}

func buildSyntheticELF(rodata []byte) []byte {
	shstrtab := []byte("\x00.shstrtab\x00.rodata\x00")
	const ehdrSize, shdrSize = 64, 64
	shstrOff := uint64(ehdrSize)
	rodataOff := shstrOff + uint64(len(shstrtab))
	shoff := rodataOff + uint64(len(rodata))

	var buf bytes.Buffer
	ehdr := make([]byte, ehdrSize)
	copy(ehdr[0:4], "\x7fELF")
	ehdr[4] = 2
	ehdr[5] = 1
	ehdr[6] = 1
	binary.LittleEndian.PutUint16(ehdr[16:18], 2)
	binary.LittleEndian.PutUint16(ehdr[18:20], 62)
	binary.LittleEndian.PutUint32(ehdr[20:24], 1)
	binary.LittleEndian.PutUint64(ehdr[40:48], shoff)
	binary.LittleEndian.PutUint16(ehdr[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(ehdr[58:60], shdrSize)
	binary.LittleEndian.PutUint16(ehdr[60:62], 3)
	binary.LittleEndian.PutUint16(ehdr[62:64], 1)
	buf.Write(ehdr)
	buf.Write(shstrtab)
	buf.Write(rodata)

	buf.Write(make([]byte, shdrSize))

	sh1 := make([]byte, shdrSize)
	binary.LittleEndian.PutUint32(sh1[0:4], 1)
	binary.LittleEndian.PutUint32(sh1[4:8], 3)
	binary.LittleEndian.PutUint64(sh1[24:32], shstrOff)
	binary.LittleEndian.PutUint64(sh1[32:40], uint64(len(shstrtab)))
	buf.Write(sh1)

	sh2 := make([]byte, shdrSize)
	binary.LittleEndian.PutUint32(sh2[0:4], 11)
	binary.LittleEndian.PutUint32(sh2[4:8], 1)
	binary.LittleEndian.PutUint64(sh2[24:32], rodataOff)
	binary.LittleEndian.PutUint64(sh2[32:40], uint64(len(rodata)))
	buf.Write(sh2)
	return buf.Bytes()
}

func TestParseNodeELFBinary(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		wantVer string
	}{
		{name: "release version", data: buildSyntheticELF([]byte("foo\x00node.js/v22.14.0\x00bar\x00")), wantVer: "22.14.0"},
		{name: "prerelease version", data: buildSyntheticELF([]byte("\x00node.js/v24.0.0-rc.1\x00")), wantVer: "24.0.0-rc.1"},
		{name: "duplicate identical strings", data: buildSyntheticELF([]byte("node.js/v20.19.1\x00x\x00node.js/v20.19.1\x00")), wantVer: "20.19.1"},
		{name: "conflicting strings rejected", data: buildSyntheticELF([]byte("node.js/v20.19.1\x00node.js/v22.14.0\x00"))},
		{name: "non-ELF ignored", data: []byte("#!/bin/sh\necho node.js/v22.14.0\n")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseNodeELFBinary(bytes.NewReader(tt.data))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantVer == "" {
				if got != nil {
					t.Fatalf("expected nil, got %+v", got)
				}
				return
			}
			if got == nil || got.Version != tt.wantVer || got.Source != "binary" {
				t.Fatalf("got %+v, want version=%q source=binary", got, tt.wantVer)
			}
		})
	}
}
