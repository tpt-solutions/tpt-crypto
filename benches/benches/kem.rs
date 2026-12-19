//! ML-KEM benchmarks, tracking the `tpt-crypto-kem` rows of `benches/BUDGET.md`
//! (keygen / encaps / decaps for the 768 and 1024 parameter sets).

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use tpt_crypto_core::CryptoRng;
use tpt_crypto_kem::ml_kem::{decapsulate, encapsulate, keygen};
use tpt_crypto_kem::{MlKem1024, MlKem768};

/// A cheap deterministic `CryptoRng` for benchmarking (not for production use).
struct BenchRng(u64);

impl CryptoRng for BenchRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            // xorshift64*
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            *b = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as u8;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), tpt_crypto_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

fn kem(c: &mut Criterion) {
    let mut g = c.benchmark_group("ml-kem");
    g.throughput(Throughput::Elements(1));

    {
        let mut rng = BenchRng(0x9E37_79B9_7F4A_7C15);
        let (pk, sk) = keygen::<MlKem768>(&mut rng);

        g.bench_function("ml-kem-768/keygen", |b| {
            let mut r = BenchRng(1);
            b.iter(|| core::hint::black_box(keygen::<MlKem768>(&mut r)))
        });

        g.bench_function("ml-kem-768/encaps", |b| {
            let mut r = BenchRng(2);
            b.iter(|| core::hint::black_box(encapsulate::<MlKem768>(&pk, &mut r).unwrap()))
        });

        let (ss, ct) = encapsulate::<MlKem768>(&pk, &mut rng).unwrap();
        let _ = ss;
        let ct_bytes = ct.as_bytes().to_vec();
        g.bench_function("ml-kem-768/decaps", |b| {
            b.iter(|| core::hint::black_box(decapsulate::<MlKem768>(&sk, &ct_bytes)))
        });
    }

    {
        g.bench_function("ml-kem-1024/keygen", |b| {
            let mut r = BenchRng(3);
            b.iter(|| core::hint::black_box(keygen::<MlKem1024>(&mut r)))
        });
    }

    g.finish();
}

/// Hybrid X-Wing (X25519 + ML-KEM-768) and HPKE base-mode benchmarks.
fn hybrid_and_hpke(c: &mut Criterion) {
    use tpt_crypto_curve::X25519;
    use tpt_crypto_kem::hpke::{setup_base_receiver, setup_base_sender, AeadAlgorithm};
    use tpt_crypto_kem::xwing;

    let mut g = c.benchmark_group("hybrid");
    g.throughput(Throughput::Elements(1));

    {
        let mut rng = BenchRng(0xC0FF_EE00_1234_5678);
        let (pk, sk) = xwing::keygen(&mut rng);
        g.bench_function("xwing/keygen", |b| {
            let mut r = BenchRng(4);
            b.iter(|| core::hint::black_box(xwing::keygen(&mut r)))
        });
        g.bench_function("xwing/encaps", |b| {
            let mut r = BenchRng(5);
            b.iter(|| core::hint::black_box(xwing::encapsulate(&pk, &mut r).unwrap()))
        });
        let (_ss, ct) = xwing::encapsulate(&pk, &mut rng).unwrap();
        g.bench_function("xwing/decaps", |b| {
            b.iter(|| core::hint::black_box(xwing::decapsulate(&sk, &ct)))
        });
    }

    {
        // Receiver's X25519 key pair for HPKE base mode.
        let sk_r = [0x42u8; 32];
        let pk_r = X25519::diffie_hellman(&sk_r, &X25519::BASE);
        let plaintext = [0x5Au8; 1024];
        g.bench_function("hpke-base-chacha20poly1305/setup+seal-1kb", |b| {
            let mut r = BenchRng(6);
            b.iter(|| {
                let (enc, mut ctx) =
                    setup_base_sender(AeadAlgorithm::ChaCha20Poly1305, &pk_r, b"bench", &mut r)
                        .unwrap();
                let ct = ctx.seal(b"", &plaintext).unwrap();
                core::hint::black_box((enc, ct))
            })
        });
        let mut r = BenchRng(7);
        let (enc, _) =
            setup_base_sender(AeadAlgorithm::ChaCha20Poly1305, &pk_r, b"bench", &mut r).unwrap();
        g.bench_function("hpke-base-chacha20poly1305/setup-receiver", |b| {
            b.iter(|| {
                core::hint::black_box(
                    setup_base_receiver(AeadAlgorithm::ChaCha20Poly1305, &enc, &sk_r, b"bench")
                        .unwrap(),
                )
            })
        });
    }

    g.finish();
}

criterion_group!(benches, kem, hybrid_and_hpke);
criterion_main!(benches);
