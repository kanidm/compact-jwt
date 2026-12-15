use crate::{
    JwtError, KID_LEN,
    compact::{JweAlg, JweCompact, JweCompactInner, JweProtectedHeader},
    jwe::Jwe,
    traits::*,
};
use crypto_glue::{aes256::Aes256Key, hkdf_s256::HkdfSha256, hmac_s256::HmacSha256Key, rand};
use std::fmt;

const CTX_NONCE_LEN: usize = 16;

/// A JWE outer encipher and decipher for HKDF-S256 key derivation.
#[derive(Clone)]
pub struct JweHkdfS256Encipher {
    kid: Option<String>,
    hkdf: HkdfSha256,
}

impl fmt::Debug for JweHkdfS256Encipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kid = self.kid.clone().unwrap_or_else(|| self.get_kid());

        f.debug_struct("JweHkdfS256Encipher")
            .field("kid", &kid)
            .finish()
    }
}

impl JweHkdfS256Encipher {
    /// Create a Jwe HKDF encipher from an existing HMAC SHA-256 key
    pub fn from_prk(key: &HmacSha256Key) -> Result<Self, JwtError> {
        let hkdf = HkdfSha256::from_prk(key.as_slice()).map_err(|_err| {
            debug!("Invalid hkdf_sha256 key length");
            JwtError::CryptoError
        })?;
        Ok(Self { kid: None, hkdf })
    }

    /// Create a Jwe HKDF encipher from an initial key material and optional salt.
    pub fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> Self {
        let (_, hkdf) = HkdfSha256::extract(salt, ikm);
        Self { kid: None, hkdf }
    }

    fn nonce(&self) -> Vec<u8> {
        let mut nonce = vec![0; CTX_NONCE_LEN];
        rand::fill(&mut nonce);
        nonce
    }

    fn set_header_alg(&self, hdr: &mut JweProtectedHeader) -> Result<(), JwtError> {
        hdr.alg = JweAlg::HKDF_S256;
        // KeyID is an option, so only embeds if present.
        hdr.kid = self.kid.clone();
        Ok(())
    }

    /// Get the key id for the key derivation key.
    pub fn get_kid(&self) -> String {
        let mut hashout = [0; KID_LEN / 2];

        // Allowed because we control the input buffer size, and we know it's always less than
        // 256 * 255
        #[allow(clippy::expect_used)]
        self.hkdf
            .expand(b"key identifier", &mut hashout)
            .expect("Invalid static buffer length");

        // No need to truncate, already the right size.
        hex::encode(hashout)
    }

    /// Set the key identifier for this wrapping key.
    pub fn set_kid(&mut self, kid: Option<String>) {
        self.kid = kid;
    }

    /// Enable or disable the embeddidng of a key id during encryption
    pub fn set_sign_option_embed_kid(&mut self, value: bool) {
        if value {
            if self.kid.is_none() {
                self.kid = Some(self.get_kid());
            }
        } else {
            self.kid = None
        }
    }

    fn expand(&self, context: &[u8], nonce: &[u8]) -> Result<Aes256Key, JwtError> {
        let mut aes_key = Aes256Key::default();
        self.hkdf
            .expand_multi_info(&[context, nonce], aes_key.as_mut_slice())
            .map_err(|_err| {
                debug!("Unable to extract sufficient bytes for key");
                JwtError::CryptoError
            })?;
        Ok(aes_key)
    }

    /// Given a JWE, encipher its content to a compact form.
    pub fn encipher<E: JweEncipherInnerA256>(
        &self,
        jwe: &Jwe,
        context: &[u8],
    ) -> Result<JweCompact, JwtError> {
        let mut header = jwe.header.clone();
        self.set_header_alg(&mut header)?;

        let nonce = self.nonce();

        let aes_key = self.expand(context, &nonce)?;

        let jwe_inner = E::encipher(header, &aes_key, jwe)?;

        let JweCompactInner {
            header,
            hdr_b64,
            iv,
            ciphertext,
            authentication_tag,
        } = jwe_inner;

        Ok(JweCompact {
            header,
            hdr_b64,
            content_enc_key: nonce,
            iv,
            ciphertext,
            authentication_tag,
        })
    }

    /// Given a JWE in compact form, decipher and authenticate its content.
    pub fn decipher(&self, jwec: &JweCompact, context: &[u8]) -> Result<Jwe, JwtError> {
        let aes_key = self.expand(context, &jwec.content_enc_key)?;

        let payload = jwec.header.enc.decipher_inner_a256(aes_key, jwec)?;

        Ok(Jwe {
            header: jwec.header.clone(),
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::JweHkdfS256Encipher;
    use crate::{JweCompact, crypto::JweA256GCMEncipher, jwe::JweBuilder};
    use crypto_glue::hmac_s256;
    use std::str::FromStr;

    #[test]
    fn hkdfs256_ikm_outer_a256gcm_inner() {
        let _ = tracing_subscriber::fmt::try_init();

        let input = vec![1; 256];
        let jweb = JweBuilder::from(input.clone()).build();

        let jwe_hkdfs256 = JweHkdfS256Encipher::extract(None, b"initial key material");

        let kid = jwe_hkdfs256.get_kid();
        assert_eq!("9b88122c0212", kid.as_str());

        let jwe_encrypted = jwe_hkdfs256
            .encipher::<JweA256GCMEncipher>(&jweb, b"context")
            .expect("Unable to encrypt.");

        let decrypted = jwe_hkdfs256
            .decipher(&jwe_encrypted, b"context")
            .expect("Unable to decrypt.");

        assert_eq!(decrypted.payload(), input);
    }

    #[test]
    fn hkdfs256_prk_outer_a256gcm_inner() {
        let _ = tracing_subscriber::fmt::try_init();

        let input = vec![1; 256];
        let jweb = JweBuilder::from(input.clone()).build();

        let prk = hmac_s256::new_key();

        let jwe_hkdfs256 = JweHkdfS256Encipher::from_prk(&prk).expect("Invalid PRK");

        let jwe_encrypted = jwe_hkdfs256
            .encipher::<JweA256GCMEncipher>(&jweb, b"context")
            .expect("Unable to encrypt.");

        let decrypted = jwe_hkdfs256
            .decipher(&jwe_encrypted, b"context")
            .expect("Unable to decrypt.");

        assert_eq!(decrypted.payload(), input);
    }

    #[test]
    fn hkdfs256_test_vectors() {
        const EXPAND_KEY: &str = "cd4663cfb35c450440add3e4d17accba3bb6a3ac404c3f051f41492fea27d346";
        const TEST_JWE: &str = "eyJhbGciOiJYLUhLREYtUzI1NiIsImVuYyI6IkEyNTZHQ00ifQ.aOmeg6qKlwwh8VtiK8I_fw.GZBv61jGRd_5-CPs.DLy86cX_inU.bxnifQkoDKxSKBu7aqyWXQ";

        let _ = tracing_subscriber::fmt::try_init();

        let jwe_hkdfs256 = JweHkdfS256Encipher::extract(None, b"test");

        // Given a known context and nonce, assert that the key expansion works as expected.
        let aes_key = jwe_hkdfs256
            .expand(b"context", b"nonce")
            .expect("Failed to expand key");

        let hex_aes_key = hex::encode(&aes_key);
        assert_eq!(EXPAND_KEY, &hex_aes_key);

        // Given a known object, assert we can decrypt it.
        let jwe_encrypted = JweCompact::from_str(TEST_JWE).expect("Invalid jwe compact");

        let decrypted = jwe_hkdfs256
            .decipher(&jwe_encrypted, b"context")
            .expect("Unable to decrypt.");

        let input = vec![1; 8];
        assert_eq!(decrypted.payload(), input);
    }
}
