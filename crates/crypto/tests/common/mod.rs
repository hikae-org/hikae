//! Helpers shared by the tests.

use std::convert::Infallible;

use hikae_crypto::rand_core::{TryCryptoRng, TryRng};
use hikae_crypto::*;

/// Hands out the given bytes in order and panics when they run out.
pub struct GivenBytes(pub Vec<u8>);

impl TryRng for GivenBytes {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unimplemented!()
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unimplemented!()
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        out.copy_from_slice(&self.0.drain(..out.len()).collect::<Vec<_>>());
        Ok(())
    }
}

impl TryCryptoRng for GivenBytes {}

/// A device with its public keys, which take a while to compute.
pub struct Device {
    pub secret: DeviceSecret,
    pub public: DevicePublic,
}

impl Device {
    /// The seeds of the Ed25519, ML-DSA-65 and X-Wing keys, 32 bytes each.
    pub fn from_seeds(seeds: Vec<u8>) -> Self {
        assert_eq!(seeds.len(), 96);
        let secret = DeviceSecret::generate(&mut GivenBytes(seeds));
        let public = secret.public();
        Self { secret, public }
    }
}
