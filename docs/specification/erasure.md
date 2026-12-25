# Specification: the erasure code

The requirements of the erasure code of atomos's S3 -- `atomos-erasure`
(roadmap M23.9; the research s3-placement §7.4 and §8) -- each once, with a
stable identifier that is never reused (CONTRIBUTING §7a). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-ERASURE-<n>`. The code is the format every blob of the S3
is kept in, across servers, for as long as the blob exists: a parity byte
computed otherwise than the definition, or a shard made again wrongly,
loses or silently corrupts that data, so the code's requirements are
critical; its speed is major.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-ERASURE-12 | When it encodes a stripe, the erasure codec shall write its parity shards alone and leave the k data shards, which are the data itself, as they were. | M23.9 | in force | functional | critical | test: partition, property |
| REQ-ERASURE-13 | The erasure codec shall make parity shard 0 of every code the exclusive or of its k data shards. | M23.9 | in force | functional | critical | test: partition, exhaustive |
| REQ-ERASURE-14 | When any k of the k + m shards of a stripe are present, the erasure codec shall make every other shard of it again, bit for bit. | M23.9 | in force | functional | critical | test: exhaustive, property, differential |
| REQ-ERASURE-15 | The erasure codec shall compute parity shard j of a code of k data shards from k and j alone, so that the parity shards of (k, m) are the first m of (k, m + 1)'s. | M23.9 | in force | functional | critical | test: exhaustive, metamorphic |
| REQ-ERASURE-16 | The erasure codec shall compute codec 1, `atomos_erasure::Codec::CauchyReedSolomon` -- over GF(2^8) of the polynomial 0x11d, the Cauchy matrix whose entry for parity row j and data shard i is `1 / (x_j xor y_i)`, with `x_j = k + j` as an integer (at most 255) and `y_i = i`; its column i multiplied by `k xor i`, so that parity row 0 is all ones, and each row by the nonzero element c that makes the bits set in the products `c * e * 2^b`, over the row's entries e and b from 0 to 7, fewest, the smallest such c where several do; applied to blocks of 4096 bytes, eight packets of 512 bytes, bit b of a block's symbol s being bit `s mod 8` of byte `s div 8` of packet b, and parity symbol s of shard j the field's sum over i of row j's coefficient i times data shard i's symbol s -- every coefficient and byte as its golden vectors keep them, for as long as data coded by it exists. | M23.9 | in force | functional | critical | test: exhaustive, differential |
| REQ-ERASURE-17 | If a code is asked with no data shard, no parity shard or more than 256 shards in all, then the erasure codec shall refuse it, naming both counts. | M23.9 | in force | functional | critical | test: decision-table, boundary, exhaustive, property |
| REQ-ERASURE-18 | If a blob's record names a codec by an identifier this build does not know, then the erasure codec shall refuse it, naming the identifier. | M23.9 | in force | functional | critical | test: exhaustive, property |
| REQ-ERASURE-19 | If the shards handed to an encoding or a reconstruction are other than the count it takes, of a length no multiple of the codec's block of 4096 bytes, or of a length unlike the first one's, then the erasure codec shall refuse them before it writes a byte, naming the count, the length or the shard. | M23.9 | in force | functional | critical | test: partition, boundary, property |
| REQ-ERASURE-20 | If a reconstruction names other than k present shards, a shard beyond the code, its present shards out of increasing order or one twice, or a wanted shard twice, then the erasure codec shall refuse it, naming the count or the index. | M23.9 | in force | functional | critical | test: partition, boundary, property |
| REQ-ERASURE-21 | The erasure codec shall encode an 8+2 stripe of 256 KiB cells at no less than 3.1 GB of data a second of its thread's own time, on a build VM. | M23.9; [0379](../measurements/0379-the-erasure-codec-s-packet-and-speed.md) | in force | performance.time-behaviour | major | test: scenario |
| REQ-ERASURE-22 | The erasure codec shall make two lost data shards of an 8+2 stripe of 256 KiB cells again, a decoder made for each stripe, at no less than 3.1 GB of data a second of its thread's own time, on a build VM. | M23.9; [0379](../measurements/0379-the-erasure-codec-s-packet-and-speed.md) | in force | performance.time-behaviour | major | test: scenario |
| REQ-ERASURE-23 | The erasure codec shall make a decoder of an 8+2 code for any two lost shards in at most 20 microseconds of its thread's own time, on a build VM. | M23.9; [0379](../measurements/0379-the-erasure-codec-s-packet-and-speed.md) | in force | performance.time-behaviour | major | test: scenario |
