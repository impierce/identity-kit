//! X.509 certificates built by hand for the tests: a few DER helpers, and certification
//! authorities with Ed25519 keys that certify the keys of [`super`].

use identity_kit::jose::CertifiedSigner;

use super::{Ed25519Signer, Es256Signer};

/// DER: a tag, the length and the content.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    match content.len() {
        length @ 0..0x80 => der.push(u8::try_from(length).unwrap()),
        length @ 0x80..0x100 => der.extend([0x81, u8::try_from(length).unwrap()]),
        length => {
            der.push(0x82);
            der.extend(u16::try_from(length).unwrap().to_be_bytes());
        }
    }
    der.extend_from_slice(content);
    der
}

pub(crate) fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

pub(crate) fn bit_string(bytes: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0][..], bytes].concat())
}

/// The name `CN=<common_name>`.
pub(crate) fn name(common_name: &str) -> Vec<u8> {
    let attribute = sequence(&[
        &[0x06, 0x03, 0x55, 0x04, 0x03],
        &tlv(0x0c, common_name.as_bytes()),
    ]);
    sequence(&[&tlv(0x31, &attribute)])
}

/// The empty name: a subject identified by its alternative names alone (RFC 5280 §4.1.2.6).
pub(crate) fn no_name() -> Vec<u8> {
    sequence(&[])
}

/// `id-Ed25519` (RFC 8410), as a signature algorithm and as the algorithm of a key.
pub(crate) const ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// The `basicConstraints` extension of a CA, critical.
pub(crate) fn basic_constraints() -> Vec<u8> {
    sequence(&[
        &[0x06, 0x03, 0x55, 0x1d, 0x13],
        &[0x01, 0x01, 0xff],
        &tlv(0x04, &sequence(&[&[0x01, 0x01, 0xff]])),
    ])
}

/// The `subjectAltName` extension with `dns_names`, critical as it is for an empty subject.
pub(crate) fn subject_alt_name(dns_names: &[&str]) -> Vec<u8> {
    let names: Vec<Vec<u8>> = dns_names
        .iter()
        .map(|dns_name| tlv(0x82, dns_name.as_bytes()))
        .collect();
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    sequence(&[
        &[0x06, 0x03, 0x55, 0x1d, 0x11],
        &[0x01, 0x01, 0xff],
        &tlv(0x04, &sequence(&names)),
    ])
}

pub(crate) fn ed25519_spki(key: &ed25519_dalek::SigningKey) -> Vec<u8> {
    sequence(&[ED25519, &bit_string(key.verifying_key().as_bytes())])
}

/// The `SubjectPublicKeyInfo` of the RFC 7515 A.3 key.
pub(crate) fn es256_spki() -> Vec<u8> {
    let point = Es256Signer::rfc7515_a3()
        .key
        .verifying_key()
        .to_sec1_point(false);
    sequence(&[
        // `id-ecPublicKey` with the curve `prime256v1`.
        &sequence(&[
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        ]),
        &bit_string(point.as_bytes()),
    ])
}

/// A certification authority: the seed of its Ed25519 key and its name.
pub(crate) struct Ca {
    pub(crate) seed: u8,
    pub(crate) name: &'static str,
}

/// The root most tests trust.
pub(crate) const ROOT: Ca = Ca {
    seed: 42,
    name: "Example Root",
};

impl Ca {
    pub(crate) fn key(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[self.seed; 32])
    }

    /// A version 3 certificate this CA issues to `subject`, a DER name, for `subject_key` (a
    /// `SubjectPublicKeyInfo`) with `extensions`, valid from 2020 to 2049.
    pub(crate) fn issue(
        &self,
        serial: u8,
        subject: &[u8],
        subject_key: &[u8],
        extensions: &[Vec<u8>],
    ) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let validity = sequence(&[&tlv(0x17, b"200101000000Z"), &tlv(0x17, b"491231235959Z")]);
        let mut parts = vec![
            // `[0] EXPLICIT INTEGER 2`: version 3.
            vec![0xa0, 0x03, 0x02, 0x01, 0x02],
            tlv(0x02, &[serial]),
            ED25519.to_vec(),
            name(self.name),
            validity,
            subject.to_vec(),
            subject_key.to_vec(),
        ];
        if !extensions.is_empty() {
            let extensions: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
            parts.push(tlv(0xa3, &sequence(&extensions)));
        }
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let tbs = sequence(&parts);
        let signature = self.key().sign(&tbs).to_bytes();
        sequence(&[&tbs, ED25519, &bit_string(&signature)])
    }

    /// The certificate this CA issues to the CA `subject`.
    pub(crate) fn certify(&self, serial: u8, subject: &Ca) -> Vec<u8> {
        self.issue(
            serial,
            &name(subject.name),
            &ed25519_spki(&subject.key()),
            &[basic_constraints()],
        )
    }

    /// This CA's self-signed certificate, as a trust anchor.
    pub(crate) fn root(&self) -> Vec<u8> {
        self.certify(1, self)
    }

    /// The RFC 7515 A.3 key, which signs ES256, certified for `subject`, with `chain` after
    /// the leaf.
    pub(crate) fn es256_signer(
        &self,
        serial: u8,
        subject: &str,
        chain: &[Vec<u8>],
    ) -> CertifiedSigner<Es256Signer> {
        let leaf = self.issue(serial, &name(subject), &es256_spki(), &[]);
        CertifiedSigner::new(
            Es256Signer::rfc7515_a3(),
            [vec![leaf], chain.to_vec()].concat(),
        )
    }

    /// The RFC 8037 key, which signs EdDSA, certified for `subject`, with `chain` after the
    /// leaf.
    pub(crate) fn eddsa_signer(
        &self,
        serial: u8,
        subject: &str,
        chain: &[Vec<u8>],
    ) -> CertifiedSigner<Ed25519Signer> {
        let signer = Ed25519Signer::rfc8037();
        let leaf = self.issue(serial, &name(subject), &ed25519_spki(&signer.key), &[]);
        CertifiedSigner::new(signer, [vec![leaf], chain.to_vec()].concat())
    }
}
