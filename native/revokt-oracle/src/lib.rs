// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
//! Test oracle over the upstream Rust crates (spec §3, §9.2): the `revokt-oracle` CLI (`main.rs`) and, in process, the
//! cdylib's exports ([`ffi`]) for the Panama binding (spec §9.1 "Harness", #118). Both answer from the same code: the
//! CLI writes each reply as a line, the exports hand back the same reply as a status code and the bytes after the status
//! word.

pub mod canon;
pub mod ffi;
pub mod locate;
mod walk;
pub mod x509;

#[cfg(test)]
#[path = "test/support.rs"]
mod test_support;

/// xorshift64*: deterministic, dependency-free; the seed is recorded in the corpus record.
pub struct Rng(pub u64);

impl Rng {
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}
