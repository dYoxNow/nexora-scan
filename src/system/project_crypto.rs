//! Windows CNG. The envelope authenticates the version and salt as associated data.
use anyhow::{Result, ensure};
use std::ptr::null_mut;
use windows_sys::Win32::Security::Cryptography::*;
use zeroize::Zeroizing;

pub(crate) const MAGIC: &[u8; 8] = b"NEXORA\x01\0";
const HEADER: usize = 52; // magic, salt, nonce, authentication tag
pub(crate) struct Key {
    salt: [u8; 16],
    secret: Zeroizing<[u8; 32]>,
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    // SAFETY: CNG writes exactly N bytes, using the system RNG.
    ensure!(
        unsafe {
            BCryptGenRandom(
                null_mut(),
                bytes.as_mut_ptr(),
                N.try_into()?,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } >= 0,
        "Błąd generatora losowego Windows."
    );
    Ok(bytes)
}
struct Handle(BCRYPT_KEY_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this guard uniquely owns the successful CNG key allocation.
        unsafe {
            BCryptDestroyKey(self.0);
        }
    }
}
impl Key {
    fn derive(password: &str, salt: [u8; 16]) -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; 32]);
        // SAFETY: all buffers and their checked lengths live for the call.
        ensure!(
            unsafe {
                BCryptDeriveKeyPBKDF2(
                    BCRYPT_HMAC_SHA256_ALG_HANDLE,
                    password.as_ptr(),
                    password.len().try_into()?,
                    salt.as_ptr(),
                    16,
                    600_000,
                    secret.as_mut_ptr(),
                    32,
                    0,
                )
            } >= 0,
            "Nie udało się utworzyć klucza."
        );
        Ok(Self { salt, secret })
    }
    pub(crate) fn validate_password(password: &str) -> Result<()> {
        ensure!(
            password.chars().count() >= 8
                && password.chars().any(char::is_alphabetic)
                && password.chars().any(|c| c.is_ascii_digit())
                && password
                    .chars()
                    .any(|c| !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control()),
            "Hasło musi mieć co najmniej 8 znaków, w tym literę, cyfrę i znak specjalny."
        );
        Ok(())
    }
    pub(super) fn for_vault(pin: &str, salt: Option<[u8; 16]>) -> Result<Self> {
        let salt = match salt {
            Some(s) => s,
            None => random()?,
        };
        let input = Zeroizing::new(format!("Nexora/vault/v1/{pin}"));
        Self::derive(&input, salt)
    }
    pub fn new(password: &str) -> Result<Self> {
        Self::validate_password(password)?;
        Self::derive(password, random()?)
    }
    pub fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0; HEADER + plain.len()];
        let (header, body) = out.split_at_mut(HEADER);
        header[..8].copy_from_slice(MAGIC);
        header[8..24].copy_from_slice(&self.salt);
        header[24..36].copy_from_slice(&random::<12>()?);
        self.crypt(header, plain, body, true)?;
        Ok(out)
    }
    pub fn unlock(data: &mut [u8], password: &str) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        ensure!(
            data.starts_with(MAGIC) && data.len() > HEADER,
            "Nieprawidłowy nagłówek projektu."
        );
        let key = Self::derive(password, data[8..24].try_into()?)?;
        let plain = key.decode(data)?;
        Ok((key, plain))
    }
    pub fn decode(&self, data: &mut [u8]) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(
            data.len() > HEADER && data.starts_with(MAGIC) && data[8..24] == self.salt,
            "Nieprawidłowy nagłówek projektu."
        );
        let (header, body) = data.split_at_mut(HEADER);
        let mut plain = Zeroizing::new(vec![0; body.len()]);
        self.crypt(header, body, &mut plain, false)?;
        Ok(plain)
    }
    fn crypt(
        &self,
        header: &mut [u8],
        input: &[u8],
        output: &mut [u8],
        encrypt: bool,
    ) -> Result<()> {
        let mut raw = null_mut();
        // SAFETY: the provider manages its own object buffer and copies the key.
        ensure!(
            unsafe {
                BCryptGenerateSymmetricKey(
                    BCRYPT_AES_GCM_ALG_HANDLE,
                    &mut raw,
                    null_mut(),
                    0,
                    self.secret.as_ptr(),
                    32,
                    0,
                )
            } >= 0,
            "Windows nie udostępnia AES-GCM."
        );
        let key = Handle(raw);
        let (aad, rest) = header.split_at_mut(24);
        let (nonce, tag) = rest.split_at_mut(12);
        let mut info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: 1,
            pbNonce: nonce.as_mut_ptr(),
            cbNonce: 12,
            pbAuthData: aad.as_mut_ptr(),
            cbAuthData: 24,
            pbTag: tag.as_mut_ptr(),
            cbTag: 16,
            ..Default::default()
        };
        let mut written = 0;
        let op = if encrypt {
            BCryptEncrypt
        } else {
            BCryptDecrypt
        };
        // SAFETY: disjoint slices cover all input, output and authentication data.
        let status = unsafe {
            op(
                key.0,
                input.as_ptr(),
                input.len().try_into()?,
                (&raw mut info).cast(),
                null_mut(),
                0,
                output.as_mut_ptr(),
                output.len().try_into()?,
                &mut written,
                0,
            )
        };
        ensure!(
            status >= 0 && written as usize == output.len(),
            if encrypt {
                "Nie można zaszyfrować projektu."
            } else {
                "Nieprawidłowe hasło lub uszkodzony projekt."
            }
        );
        Ok(())
    }
}
