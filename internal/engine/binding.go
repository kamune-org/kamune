package engine

import "encoding/binary"

const valueADVersion = 1

// Bind a value to its bucket path and key. Frame all counts and lengths
// as big-endian uint32 values so no two paths have the same encoding.
func valueAD(path [][]byte, key []byte) []byte {
	n := 1 + 4 + 4 + len(key)
	for _, name := range path {
		n += 4 + len(name)
	}
	ad := make([]byte, 0, n)
	ad = append(ad, valueADVersion)
	ad = binary.BigEndian.AppendUint32(ad, uint32(len(path)))
	for _, name := range path {
		ad = binary.BigEndian.AppendUint32(ad, uint32(len(name)))
		ad = append(ad, name...)
	}
	ad = binary.BigEndian.AppendUint32(ad, uint32(len(key)))
	return append(ad, key...)
}
