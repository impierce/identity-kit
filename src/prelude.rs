//! The commonly used types and traits of each layer, for glob import.
//!
//! The crate has two layers (see the [crate documentation](crate)). This module is the lower
//! layer's prelude: DIDs and DID documents, JOSE keys and signatures, key stores, the signing
//! party, DID resolution and the methods the enabled features provide. [`credentials`] is the upper
//! layer's: verifiable credentials as JWTs, SD-JWT VCs and domain linkage.
//!
//! ```
//! use identity_kit::prelude::*;
//!
//! let did = Did::parse("did:example:123")?;
//! let url = did.join("#key-1")?;
//! assert_eq!(url.fragment(), Some("key-1"));
//! # Ok::<(), DidError>(())
//! ```

pub use crate::did::{
    Context, Did, DidDocument, DidDocumentBuilder, DidError, DidMethod, DidUrl, DidUrlReference,
    DocumentMetadata, MethodRef, MethodType, OneOrMany, ResolutionError, ResolutionErrorKind,
    ResolutionMetadata, ResolutionOptions, ResolutionResult, Service, ServiceEndpoint, Uri,
    VerificationMaterial, VerificationMethod, VerificationRelationship,
};
pub use crate::identity::{Identifier, Identity, IdentityError, IdentityKind, KeyStoreIdentity};
pub use crate::jose::{
    CertifiedSigner, CompactJws, DefaultVerifier, Jwk, JwsAlgorithm, JwsHeader, JwsVerifier,
    JwtClaims, KeyType, Signer, encode_compact,
};
#[cfg(feature = "jwe")]
#[cfg_attr(docsrs, doc(cfg(feature = "jwe")))]
pub use crate::jose::{CompactJwe, EcdhKey, JweAlgorithm, JweDecrypter, JweEncryption, JweHeader};
#[cfg(feature = "in-memory")]
#[cfg_attr(docsrs, doc(cfg(feature = "in-memory")))]
pub use crate::keys::InMemoryKeyStore;
pub use crate::keys::{KeyId, KeySigner, KeySpec, KeyStore, KeyStoreCapabilities, KeyStoreError};
#[cfg(feature = "software")]
#[cfg_attr(docsrs, doc(cfg(feature = "software")))]
pub use crate::keys::{SoftwareKeyStore, SoftwareKeyStoreOptions};
#[cfg(feature = "did-jwk")]
#[cfg_attr(docsrs, doc(cfg(feature = "did-jwk")))]
pub use crate::methods::DidJwk;
#[cfg(feature = "did-key")]
#[cfg_attr(docsrs, doc(cfg(feature = "did-key")))]
pub use crate::methods::DidKey;
#[cfg(feature = "did-web")]
#[cfg_attr(docsrs, doc(cfg(feature = "did-web")))]
pub use crate::methods::DidWeb;
#[cfg(feature = "jwks")]
#[cfg_attr(docsrs, doc(cfg(feature = "jwks")))]
pub use crate::resolver::JwksResolver;
pub use crate::resolver::{
    CompositeKeyResolver, DereferenceError, Dereferenced, DidProducer, DidResolver, DocumentCache,
    DocumentKeyResolver, Hosting, JwkResolver, JwtValidationError, JwtValidationOptions,
    JwtValidator, KeyReference, KeyReferenceError, KeyResolutionError, KeyResolver, KeyRole,
    MethodCapabilities, ProduceError, Resolver, ResolverBuilder,
};
#[cfg(feature = "x509")]
#[cfg_attr(docsrs, doc(cfg(feature = "x509")))]
pub use crate::resolver::{X509Certificate, X509Resolver};

/// The upper layer's prelude: credentials and presentations as JWTs (feature `vc`), SD-JWT
/// VCs (feature `sd-jwt`), domain linkage (feature `domain-linkage`) and linked presentations
/// (feature `linked-vp`).
///
/// It does not repeat the lower layer; import both.
///
/// ```
/// use identity_kit::prelude::*;
/// use identity_kit::prelude::credentials::*;
///
/// let holder = Did::parse("did:example:holder")?;
/// let subject = Subject::new(holder);
/// assert_eq!(subject.id.as_ref().map(Uri::as_str), Some("did:example:holder"));
/// # Ok::<(), DidError>(())
/// ```
#[cfg(feature = "vc")]
#[cfg_attr(docsrs, doc(cfg(feature = "vc")))]
pub mod credentials {
    #[cfg(feature = "domain-linkage")]
    #[cfg_attr(docsrs, doc(cfg(feature = "domain-linkage")))]
    pub use crate::domain_linkage::{
        DomainLinkageClient, DomainLinkageConfiguration, DomainLinkageCredentialBuilder,
        DomainLinkageError, DomainLinkageReport, DomainLinkageValidator, LinkedDid,
        LinkedDomainReport, LinkedDomainsService, UnverifiedLinkage,
    };
    #[cfg(feature = "linked-vp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "linked-vp")))]
    #[expect(deprecated, reason = "kept for the deprecated VCDM 1.1 JWT profile")]
    pub use crate::linked_vp::LinkedPresentationBuilder;
    #[cfg(feature = "linked-vp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "linked-vp")))]
    pub use crate::linked_vp::{
        LinkedPresentationReport, LinkedVpClient, LinkedVpError, LinkedVpService,
        LinkedVpValidationOptions, LinkedVpValidator,
    };
    #[cfg(feature = "mdoc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mdoc")))]
    pub use crate::mdoc::{
        DeviceResponse, IssuerSigned, MdocBuilder, MdocError, MdocValidationError,
        MdocValidationOptions, MdocValidator, SessionTranscript, ValidityInfo,
    };
    #[cfg(feature = "sd-jwt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sd-jwt")))]
    pub use crate::sd_jwt_vc::{
        Disclosure, HashAlgorithm, KeyBinding, KeyBindingOptions, KeyBindingPolicy, Processed,
        SdJwt, SdJwtBuilder, SdJwtCredentialV2, SdJwtCredentialV2Builder, SdJwtCredentialV2Error,
        SdJwtCredentialValidator, SdJwtError, SdJwtValidationError, SdJwtValidationOptions,
        SdJwtVc, SdJwtVcBuilder, SdJwtVcClaims, SdJwtVcError, TypeMetadata,
        ValidatedSdJwtCredentialV2, ValidatedSdJwtVc,
    };
    #[cfg(feature = "status-list")]
    #[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
    pub use crate::status_list::{Status, StatusList, StatusListToken};
    pub use crate::vc::validation::{
        CredentialStatus, CredentialValidationOptions, DecodedCredentialV2, DecodedPresentationV2,
        FailFast, JwtCredentialValidator, JwtPresentationValidator, PresentationValidationOptions,
        PresentedCredentialV2, StatusCheck, StatusPolicy, SubjectHolderRelationship, TimeOptions,
        ValidationError,
    };
    #[expect(deprecated, reason = "kept for the deprecated VCDM 1.1 JWT profile")]
    pub use crate::vc::validation::{DecodedCredential, DecodedPresentation};
    pub use crate::vc::{
        ClaimPath, CredentialError, CredentialV2, EnvelopedVc, EnvelopedVp, Jwt, JwtClaims, Party,
        PresentationV2, Subject, Timestamp,
    };
    #[expect(deprecated, reason = "kept for the deprecated VCDM 1.1 JWT profile")]
    pub use crate::vc::{Credential, Presentation};
}
