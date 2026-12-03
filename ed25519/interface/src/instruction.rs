#[cfg(feature = "codama")]
use codama_macros::codama;
pub use spl_programmatic_signer_core::instruction::AccountIndex;
use wincode::{SchemaRead, SchemaWrite};

/// A message signature from an authority, tagged with the scheme that produced it.
///
/// The tag lets one program verify signatures from different schemes in the same message, so a
/// new scheme is a new variant rather than a change to the `Execute` wire format. Only Ed25519 is
/// supported today.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
pub enum SchemeSignature {
    /// A 64-byte Ed25519 signature, verified against the authority's address as the public key.
    Ed25519(solana_signature::Signature),
}

/// Message signature from an authority in [`Instruction::Execute`].
#[cfg_attr(
    feature = "codama",
    codama(export(CodamaType)),
    codama(type = struct(
        field("account_index", number(u8)),
        field("signature", enum(variant("ed25519", tuple(fixed_size(bytes, 64))))),
    ))
)]
pub type AuthoritySignature =
    spl_programmatic_signer_core::instruction::AuthoritySignature<SchemeSignature>;

/// Instructions supported by the SPL Ed25519 Programmatic Signer program.
pub type Instruction = spl_programmatic_signer_core::instruction::Instruction<SchemeSignature>;

#[cfg(test)]
mod tests {
    use {super::SchemeSignature, solana_signature::Signature};

    #[test]
    fn ed25519_signature_is_tag_zero_then_64_bytes() {
        let signature = SchemeSignature::Ed25519(Signature::from([7; 64]));
        let bytes = wincode::serialize(&signature).unwrap();

        assert_eq!(bytes.len(), 65);
        assert_eq!(bytes[0], 0);
        assert_eq!(&bytes[1..], &[7; 64]);
        assert_eq!(
            wincode::deserialize_exact::<SchemeSignature>(&bytes).unwrap(),
            signature
        );
    }

    #[test]
    fn rejects_unknown_scheme_tag() {
        let mut bytes = [0; 65];
        bytes[0] = 1;
        assert!(wincode::deserialize_exact::<SchemeSignature>(&bytes).is_err());
    }
}
