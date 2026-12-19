//! Skróty, HMAC i blok AES dla SNMPv3 przez Windows CNG (pseudo-uchwyty, Windows 10+).
//! Bez kluczy w plikach: wszystko w pamięci, bufory z hasłami są zerowane.
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
}

impl Hash {
    pub fn len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
        }
    }
    fn plain(self) -> BCRYPT_ALG_HANDLE {
        match self {
            Hash::Sha1 => BCRYPT_SHA1_ALG_HANDLE,
            Hash::Sha256 => BCRYPT_SHA256_ALG_HANDLE,
        }
    }
    fn keyed(self) -> BCRYPT_ALG_HANDLE {
        match self {
            Hash::Sha1 => BCRYPT_HMAC_SHA1_ALG_HANDLE,
            Hash::Sha256 => BCRYPT_HMAC_SHA256_ALG_HANDLE,
        }
    }
}

struct HashHandle(BCRYPT_HASH_HANDLE);
impl Drop for HashHandle {
    fn drop(&mut self) {
        // SAFETY: the guard owns a handle returned by a successful BCryptCreateHash.
        unsafe {
            BCryptDestroyHash(self.0);
        }
    }
}

struct KeyHandle(BCRYPT_KEY_HANDLE);
impl Drop for KeyHandle {
    fn drop(&mut self) {
        // SAFETY: the guard owns a handle returned by a successful BCryptGenerateSymmetricKey.
        unsafe {
            BCryptDestroyKey(self.0);
        }
    }
}

fn len32(n: usize) -> Option<u32> {
    u32::try_from(n).ok()
}

/// Skrót z kilku części, liczony przyrostowo.
pub fn digest(hash: Hash, parts: &[&[u8]]) -> Option<Vec<u8>> {
    let mut h = null_mut();
    // SAFETY: pseudo-handle algorithm, CNG allocates the hash object itself.
    if unsafe { BCryptCreateHash(hash.plain(), &mut h, null_mut(), 0, null(), 0, 0) } < 0 {
        return None;
    }
    let h = HashHandle(h);
    for part in parts {
        // SAFETY: the slice is valid for its length during the call.
        if unsafe { BCryptHashData(h.0, part.as_ptr(), len32(part.len())?, 0) } < 0 {
            return None;
        }
    }
    let mut out = vec![0u8; hash.len()];
    // SAFETY: the output buffer has exactly the digest length.
    if unsafe { BCryptFinishHash(h.0, out.as_mut_ptr(), len32(out.len())?, 0) } < 0 {
        return None;
    }
    Some(out)
}

pub fn hmac(hash: Hash, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; hash.len()];
    // SAFETY: key, data and output buffers are valid for the given lengths.
    let status = unsafe {
        BCryptHash(
            hash.keyed(),
            key.as_ptr(),
            len32(key.len())?,
            data.as_ptr(),
            len32(data.len())?,
            out.as_mut_ptr(),
            len32(out.len())?,
        )
    };
    (status >= 0).then_some(out)
}

/// Szyfr blokowy AES-128 w trybie ECB (jeden blok na raz); CFB składa się z tego wyżej.
pub struct Aes128(KeyHandle);

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Option<Self> {
        let mut k = null_mut();
        // SAFETY: CNG copies the 16-byte secret into its own key object.
        let status = unsafe {
            BCryptGenerateSymmetricKey(
                BCRYPT_AES_ECB_ALG_HANDLE,
                &mut k,
                null_mut(),
                0,
                key.as_ptr(),
                16,
                0,
            )
        };
        (status >= 0).then(|| Self(KeyHandle(k)))
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> Option<[u8; 16]> {
        let mut out = [0u8; 16];
        let mut written = 0u32;
        // SAFETY: one full block in and out, no padding, ECB needs no IV.
        let status = unsafe {
            BCryptEncrypt(
                self.0.0,
                block.as_ptr(),
                16,
                null(),
                null_mut(),
                0,
                out.as_mut_ptr(),
                16,
                &mut written,
                0,
            )
        };
        (status >= 0 && written == 16).then_some(out)
    }
}
