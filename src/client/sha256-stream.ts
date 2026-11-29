/**
 * Incremental SHA-256 for streaming checksums in the browser.
 *
 * WebCrypto's `subtle.digest` only works on a complete ArrayBuffer, which
 * forces callers to load whole files into memory. This module computes the
 * digest incrementally as chunks flow through, keeping memory usage constant
 * regardless of file size.
 *
 * Self-contained on purpose (no third-party dependency) so it is easy for
 * upstream to review and adopt. Verification vectors:
 *   ""    -> e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
 *   "abc" -> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
 */

const K = new Uint32Array([
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export type StreamingSha256 = {
	/** Feed the next chunk of plaintext bytes into the digest. */
	update(data: Uint8Array): void;
	/** Finalize and return the digest as a lowercase hex string. */
	hex(): string;
};

export function createSha256(): StreamingSha256 {
	const h = new Uint32Array([
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	]);
	const w = new Uint32Array(64);
	const block = new Uint8Array(64);
	let blockLen = 0;
	let totalLen = 0;

	const processBlock = () => {
		for (let i = 0; i < 16; i++) {
			const j = i * 4;
			w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
		}
		for (let i = 16; i < 64; i++) {
			const w15 = w[i - 15];
			const w2 = w[i - 2];
			const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
			const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
			w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
		}
		let a = h[0], b = h[1], c = h[2], d = h[3];
		let e = h[4], f = h[5], g = h[6], hh = h[7];
		for (let i = 0; i < 64; i++) {
			const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
			const ch = (e & f) ^ (~e & g);
			const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
			const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const t2 = (S0 + maj) >>> 0;
			hh = g; g = f; f = e;
			e = (d + t1) >>> 0;
			d = c; c = b; b = a;
			a = (t1 + t2) >>> 0;
		}
		h[0] = (h[0] + a) >>> 0;
		h[1] = (h[1] + b) >>> 0;
		h[2] = (h[2] + c) >>> 0;
		h[3] = (h[3] + d) >>> 0;
		h[4] = (h[4] + e) >>> 0;
		h[5] = (h[5] + f) >>> 0;
		h[6] = (h[6] + g) >>> 0;
		h[7] = (h[7] + hh) >>> 0;
		blockLen = 0;
	};

	return {
		update(data: Uint8Array) {
			if (!data || data.byteLength === 0) return;
			totalLen += data.byteLength;
			let pos = 0;
			if (blockLen > 0) {
				const take = Math.min(64 - blockLen, data.byteLength);
				block.set(data.subarray(0, take), blockLen);
				blockLen += take;
				pos = take;
				if (blockLen === 64) processBlock();
			}
			while (pos + 64 <= data.byteLength) {
				block.set(data.subarray(pos, pos + 64));
				processBlock();
				pos += 64;
			}
			if (pos < data.byteLength) {
				block.set(data.subarray(pos));
				blockLen = data.byteLength - pos;
			}
		},
		hex() {
			// Total length in bits, split into the high/low 32-bit words.
			// totalLen may exceed 2^32 bytes, so avoid relying on 32-bit shifts.
			const bitHi = Math.floor(totalLen / 0x20000000) >>> 0; // 2^29 = 2^32 / 8
			const bitLo = (totalLen % 0x20000000) * 8;

			const final = new Uint8Array(blockLen < 56 ? 64 : 128);
			final.set(block.subarray(0, blockLen));
			final[blockLen] = 0x80;
			const view = new DataView(final.buffer);
			view.setUint32(final.length - 8, bitHi);
			view.setUint32(final.length - 4, bitLo);

			for (let off = 0; off < final.length; off += 64) {
				block.set(final.subarray(off, off + 64));
				processBlock();
			}

			let out = "";
			for (let i = 0; i < 8; i++) {
				out += h[i].toString(16).padStart(8, "0");
			}
			return out;
		},
	};
}
