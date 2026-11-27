/* SPDX-License-Identifier: LGPL-2.1
 *
 * Based on Paul Hsieh's (LGPG 2.1) hash function
 * From: http://www.azillionmonkeys.com/qed/hash.html
 *
 * Specialised to only handle 32-bit inputs.
 */
static __always_inline
__u32 SuperFastHash32(__u32 word, __u32 initval) {
	__u32 hash = initval;
	__u32 tmp;

	/* One iteration of the main loop */
	hash  += word & 0xffff;
	tmp    = ((word >> 16) << 11) ^ hash;
	hash   = (hash << 16) ^ tmp;
	hash  += hash >> 11;

	/* Force "avalanching" of final 127 bits */
	hash ^= hash << 3;
	hash += hash >> 5;
	hash ^= hash << 4;
	hash += hash >> 17;
	hash ^= hash << 25;
	hash += hash >> 6;

	return hash;
}
