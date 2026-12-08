Hardware: Intel(R) Xeon(R) Processor, 8 logical CPUs; Linux-6.12.113+-x86_64-with-glibc2.41; Python 3.13.5; pqcrypto 1.0.0 (Rust bindings); single-threaded Python process, no parallelism; 2026-12-07.

| Scheme | Pubkey B | Sig B | Keygen ms | Sign ms | Verify ms | Verify vs BIP-340 Schnorr |
|---|---:|---:|---:|---:|---:|---:|
| BIP-340 Schnorr (coincurve) | 32 | 64 | – | – | 0.027 | 1.0 |
| ML-DSA-44 | 1312 | 2420 | 0.125 | 6.167 | 0.110 | 4.1 |
| ML-DSA-65 | 1952 | 3309 | 0.215 | 8.270 | 0.172 | 6.4 |
| SLH-DSA-SHA2-128s | 32 | 7856 | 32.086 | 252.210 | 0.275 | 10.2 |
| SLH-DSA-SHA2-128f | 32 | 17088 | 0.525 | 12.712 | 0.821 | 30.4 |

v0.3 note: benchmarks are plain FIPS signing (no context string). #2395 requires the context `"BIP360+"`, which adds
only a short prefix to the hashed input, so the timings are representative for #2395 verification too. Rerun with
`python tools/bench_pq.py --runs 30`.
