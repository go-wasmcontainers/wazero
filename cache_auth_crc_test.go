package wazero_test

import "hash/crc32"

// castagnoli is the checksum wazevo stores after the native code.
func castagnoli(b []byte) uint32 {
	return crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))
}
