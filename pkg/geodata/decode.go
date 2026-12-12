/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

// Modified from https://github.com/v2fly/v2ray-core/blob/42b166760b2ba8d984e514b830fcd44e23728e43/infra/conf/geodata/memconservative

package geodata

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"google.golang.org/protobuf/encoding/protowire"
)

var (
	errFailedToReadBytes            = errors.New("failed to read bytes")
	errFailedToReadExpectedLenBytes = errors.New("failed to read expected length of bytes")
	errInvalidGeodataFile           = errors.New("invalid geodata file")
	errInvalidGeodataVarintLength   = errors.New("invalid geodata varint length")
	errCodeNotFound                 = errors.New("code not found")
)

// maxGeoEntryLength bounds a single varint-declared record length so that a
// corrupted or hostile .dat file cannot request a huge allocation.
const maxGeoEntryLength = 1 << 28 // 256 MiB

func emitBytes(f io.ReadSeeker, code string) ([]byte, error) {
	// Bound reads by the actual file size before allocating a declared entry.
	start, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, errFailedToReadBytes
	}
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, errFailedToReadBytes
	}
	if _, err = f.Seek(start, io.SeekStart); err != nil {
		return nil, errFailedToReadBytes
	}
	r := bufio.NewReaderSize(f, 32<<10)
	pos := start
	for pos < end {
		tag, err := r.ReadByte()
		if err != nil {
			return nil, errFailedToReadBytes
		}
		if tag != 0x0a {
			return nil, errInvalidGeodataFile
		}
		header, _ := r.Peek(binary.MaxVarintLen64)
		size, n := protowire.ConsumeVarint(header)
		if n < 0 || size > maxGeoEntryLength {
			return nil, errInvalidGeodataVarintLength
		}
		_, _ = r.Discard(n)
		pos += int64(1 + n)
		if int64(size) > end-pos {
			return nil, errFailedToReadExpectedLenBytes
		}
		if size < 2 {
			return nil, errInvalidGeodataFile
		}
		// Peek keeps the country-code field in the result without rewinding.
		prefix, err := r.Peek(min(int(size), 1+binary.MaxVarintLen64))
		if err != nil || prefix[0] != 0x0a {
			return nil, errInvalidGeodataFile
		}
		length, n := protowire.ConsumeVarint(prefix[1:])
		if n < 0 || length > size || 1+n+int(length) > int(size) {
			return nil, errInvalidGeodataVarintLength
		}
		keyEnd := 1 + n + int(length)
		// Unusually long codes fall back to the general protobuf decoder.
		key, err := r.Peek(keyEnd)
		if err != nil {
			return nil, errInvalidGeodataFile
		}
		if bytes.EqualFold(key[1+n:], []byte(code)) {
			data := make([]byte, size)
			if _, err := io.ReadFull(r, data); err != nil {
				return nil, errFailedToReadExpectedLenBytes
			}
			return data, nil
		}
		pos += int64(size)
		if int(size) <= r.Size() {
			if _, err := r.Discard(int(size)); err != nil {
				return nil, errFailedToReadExpectedLenBytes
			}
		} else {
			if _, err := f.Seek(pos, io.SeekStart); err != nil {
				return nil, errFailedToReadBytes
			}
			r.Reset(f)
		}
	}
	return nil, errCodeNotFound
}

func Decode(filename, code string) ([]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %v: %w", filename, err)
	}
	defer func() { _ = f.Close() }()

	geoBytes, err := emitBytes(f, code)
	if err != nil {
		return nil, err
	}
	return geoBytes, nil
}
