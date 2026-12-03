use {
    pinocchio::{AccountView, ProgramResult},
    spl_ed25519_programmatic_signer_interface::instruction::SchemeSignature,
    spl_programmatic_signer_core::{error::Error, scheme::SignatureScheme},
};

/// [`SignatureScheme`] that dispatches each [`SchemeSignature`] to the verifier for its scheme.
///
/// Only Ed25519 is supported today. A scheme added later must check that the authority account is
/// an identity registered for that scheme, so a relayer cannot pick a different scheme for an
/// authority than the one its key belongs to.
pub struct Schemes;

impl SignatureScheme for Schemes {
    type Signature = SchemeSignature;

    fn verify(
        authority: &AccountView,
        signature: &Self::Signature,
        message_bytes: &[u8],
    ) -> ProgramResult {
        match signature {
            // The Ed25519 public key is the authority's address, so the account itself is not
            // read. Strict verification rejects any address off the curve, such as a PDA.
            SchemeSignature::Ed25519(signature) => brine_ed25519::verify_strict(
                authority.address(),
                signature.as_array(),
                &[message_bytes],
            )
            .map_err(|_| Error::InvalidSignature.into()),
        }
    }
}
