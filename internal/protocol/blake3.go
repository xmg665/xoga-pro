package protocol

import "encoding/binary"

// Pure-Go, zero-allocation implementation of the official BLAKE3 cryptographic hash and
// DeriveKey mode (spec sections 2.1, 2.2, and 5.1) with full multi-chunk Merkle parent chaining.

var blake3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var blake3MsgPerm = [16]uint8{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

const (
	b3BlockLen = 64
	b3ChunkLen = 1024

	b3ChunkStart        = 1 << 0
	b3ChunkEnd          = 1 << 1
	b3Parent            = 1 << 2
	b3Root              = 1 << 3
	b3KeyedHash         = 1 << 4
	b3DeriveKeyContext  = 1 << 5
	b3DeriveKeyMaterial = 1 << 6
)

// blake3Sum256 computes the standard 32-byte BLAKE3 digest of data for any input length.
func blake3Sum256(data []byte) [32]byte {
	var sum [32]byte
	root := b3TreeRootOutput(blake3IV, data, 0)
	words := blake3Compress(root.inputCV, root.block, 0, root.blockLen, root.flags|b3Root)
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(sum[i*4:], words[i])
	}
	return sum
}

// blake3Hash computes a plain BLAKE3 XOF hash of data and writes len(out) bytes to out.
// Used for SS-2022 EIH identity hashing per SIP022: `BLAKE3::hash(uPSK)[0..16]`.
func blake3Hash(_ string, data []byte, out []byte) {
	b3TreeRootOutput(blake3IV, data, 0).rootBytes(out)
}

// blake3KeyedHash computes a keyed BLAKE3 XOF hash of data under key and writes len(out) bytes.
func blake3KeyedHash(key [32]byte, data []byte, out []byte) {
	var keyWords [8]uint32
	for i := 0; i < 8; i++ {
		keyWords[i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	b3TreeRootOutput(keyWords, data, b3KeyedHash).rootBytes(out)
}

// blake3DeriveKey derives len(out) bytes using BLAKE3 derive_key(context, keyMaterial)
// for arbitrary context, keyMaterial, and output lengths.
func blake3DeriveKey(context string, keyMaterial []byte, out []byte) {
	ctxCV := b3TreeRootOutput(blake3IV, []byte(context), b3DeriveKeyContext).rootChainingValue()
	b3TreeRootOutput(ctxCV, keyMaterial, b3DeriveKeyMaterial).rootBytes(out)
}

type b3Output struct {
	inputCV  [8]uint32
	block    [16]uint32
	counter  uint64
	blockLen uint32
	flags    uint32
}

func (o b3Output) chainingValue() [8]uint32 {
	full := blake3Compress(o.inputCV, o.block, o.counter, o.blockLen, o.flags)
	var cv [8]uint32
	copy(cv[:], full[:8])
	return cv
}

func (o b3Output) rootChainingValue() [8]uint32 {
	full := blake3Compress(o.inputCV, o.block, 0, o.blockLen, o.flags|b3Root)
	var cv [8]uint32
	copy(cv[:], full[:8])
	return cv
}

func (o b3Output) rootBytes(out []byte) {
	var blockCounter uint64
	for len(out) > 0 {
		words := blake3Compress(o.inputCV, o.block, blockCounter, o.blockLen, o.flags|b3Root)
		var raw [b3BlockLen]byte
		for i := 0; i < 16; i++ {
			binary.LittleEndian.PutUint32(raw[i*4:], words[i])
		}
		n := copy(out, raw[:])
		out = out[n:]
		blockCounter++
	}
}

func b3ParentOutput(leftCV, rightCV [8]uint32, keyWords [8]uint32, baseFlags uint32) b3Output {
	var block [16]uint32
	copy(block[0:8], leftCV[:])
	copy(block[8:16], rightCV[:])
	return b3Output{
		inputCV:  keyWords,
		block:    block,
		counter:  0,
		blockLen: b3BlockLen,
		flags:    baseFlags | b3Parent,
	}
}

func b3ChunkOutput(keyWords [8]uint32, chunk []byte, chunkCounter uint64, baseFlags uint32) b3Output {
	if len(chunk) == 0 {
		return b3Output{
			inputCV:  keyWords,
			counter:  chunkCounter,
			blockLen: 0,
			flags:    baseFlags | b3ChunkStart | b3ChunkEnd,
		}
	}
	cv := keyWords
	offset := 0
	blockIdx := 0
	for offset < len(chunk) {
		blockLen := len(chunk) - offset
		if blockLen > b3BlockLen {
			blockLen = b3BlockLen
		}
		var words [16]uint32
		if blockLen == b3BlockLen {
			blk := chunk[offset : offset+b3BlockLen]
			for i := 0; i < 16; i++ {
				words[i] = binary.LittleEndian.Uint32(blk[i*4:])
			}
		} else {
			var rawBlock [b3BlockLen]byte
			copy(rawBlock[:], chunk[offset:offset+blockLen])
			for i := 0; i < 16; i++ {
				words[i] = binary.LittleEndian.Uint32(rawBlock[i*4:])
			}
		}
		flags := baseFlags
		if blockIdx == 0 {
			flags |= b3ChunkStart
		}
		if offset+blockLen >= len(chunk) {
			flags |= b3ChunkEnd
			return b3Output{
				inputCV:  cv,
				block:    words,
				counter:  chunkCounter,
				blockLen: uint32(blockLen),
				flags:    flags,
			}
		}
		st := blake3Compress(cv, words, chunkCounter, b3BlockLen, flags)
		copy(cv[:], st[:8])
		offset += b3BlockLen
		blockIdx++
	}
	panic("unreachable")
}

func b3TreeRootOutput(keyWords [8]uint32, data []byte, baseFlags uint32) b3Output {
	if len(data) <= b3ChunkLen {
		return b3ChunkOutput(keyWords, data, 0, baseFlags)
	}
	var cvStack [54][8]uint32
	stackLen := 0
	var chunkCounter uint64

	for len(data) > b3ChunkLen {
		newCV := b3ChunkOutput(keyWords, data[:b3ChunkLen], chunkCounter, baseFlags).chainingValue()
		data = data[b3ChunkLen:]
		chunkCounter++
		totalChunks := chunkCounter
		for totalChunks&1 == 0 {
			stackLen--
			newCV = b3ParentOutput(cvStack[stackLen], newCV, keyWords, baseFlags).chainingValue()
			totalChunks >>= 1
		}
		cvStack[stackLen] = newCV
		stackLen++
	}

	out := b3ChunkOutput(keyWords, data, chunkCounter, baseFlags)
	for stackLen > 0 {
		stackLen--
		out = b3ParentOutput(cvStack[stackLen], out.chainingValue(), keyWords, baseFlags)
	}
	return out
}

func blake3Compress(cv [8]uint32, m [16]uint32, counter uint64, blockLen uint32, flags uint32) [16]uint32 {
	v := [16]uint32{
		cv[0], cv[1], cv[2], cv[3],
		cv[4], cv[5], cv[6], cv[7],
		blake3IV[0], blake3IV[1], blake3IV[2], blake3IV[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}

	round := func() {
		b3G(&v, 0, 4, 8, 12, m[0], m[1])
		b3G(&v, 1, 5, 9, 13, m[2], m[3])
		b3G(&v, 2, 6, 10, 14, m[4], m[5])
		b3G(&v, 3, 7, 11, 15, m[6], m[7])
		b3G(&v, 0, 5, 10, 15, m[8], m[9])
		b3G(&v, 1, 6, 11, 12, m[10], m[11])
		b3G(&v, 2, 7, 8, 13, m[12], m[13])
		b3G(&v, 3, 4, 9, 14, m[14], m[15])
	}

	for r := 0; r < 7; r++ {
		round()
		if r < 6 {
			var permuted [16]uint32
			for i := 0; i < 16; i++ {
				permuted[i] = m[blake3MsgPerm[i]]
			}
			m = permuted
		}
	}

	for i := 0; i < 8; i++ {
		v[i] ^= v[i+8]
		v[i+8] ^= cv[i]
	}
	return v
}

func b3G(v *[16]uint32, a, b, c, d int, mx, my uint32) {
	v[a] = v[a] + v[b] + mx
	v[d] = rotr32(v[d]^v[a], 16)
	v[c] = v[c] + v[d]
	v[b] = rotr32(v[b]^v[c], 12)
	v[a] = v[a] + v[b] + my
	v[d] = rotr32(v[d]^v[a], 8)
	v[c] = v[c] + v[d]
	v[b] = rotr32(v[b]^v[c], 7)
}

func rotr32(x uint32, n uint) uint32 {
	return (x >> n) | (x << (32 - n))
}
