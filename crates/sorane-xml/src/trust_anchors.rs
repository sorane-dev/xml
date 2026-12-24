// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pinned Japanese public-document root CA certificates and optional presets
//! bundled for explicit offline certificate-path verification.

/// A pinned public CA certificate bundled for explicit offline verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicTrustAnchor {
    /// Stable ASCII identifier.
    pub id: &'static str,
    /// Human-readable Japanese label.
    pub label: &'static str,
    /// Official CA certificate download URL.
    pub source_url: &'static str,
    /// Official published fingerprint reference URL.
    pub fingerprint_source_url: &'static str,
    /// Lowercase hex SHA-256 digest of `der`.
    pub sha256: &'static str,
    /// Raw X.509 DER certificate bytes.
    pub der: &'static [u8],
}

/// Named group of pinned CA anchors and optional intermediate certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicTrustPreset {
    /// Stable ASCII preset identifier.
    pub id: &'static str,
    /// Human-readable Japanese preset label.
    pub label: &'static str,
    /// Whether this preset is recommended to be enabled by default.
    pub default_enabled: bool,
    /// Root / trust anchor certificates.
    pub anchors: &'static [PublicTrustAnchor],
    /// Accompanying intermediate CA certificates.
    pub intermediates: &'static [PublicTrustAnchor],
}

#[cfg(feature = "jp-trust-anchors")]
const GPKI_JGCA_ROOT_2023_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/gpki-jgca-root-2023.der");
#[cfg(feature = "jp-trust-anchors")]
const GPKI_OSCA_2024_DER: &[u8] = include_bytes!("../assets/trust_anchors/gpki-osca-2024.der");
#[cfg(feature = "jp-trust-anchors")]
const GPKI_OSCA_2019_DER: &[u8] = include_bytes!("../assets/trust_anchors/gpki-osca-2019.der");
#[cfg(feature = "jp-trust-anchors")]
const LGPKI_ORG_R2_2023_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/lgpki-organization-r2-2023.der");
#[cfg(feature = "jp-trust-anchors")]
const LGPKI_ORG_R2_2018_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/lgpki-organization-r2-2018.der");

#[cfg(feature = "jp-trust-anchors")]
const GPKI_JGCA_OSSUBCA_2023_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/gpki-jgca-ossubca-2023.der");
#[cfg(feature = "jp-trust-anchors")]
const GPKI_JGCA_OSUBCA_2024_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/gpki-jgca-osubca-2024.der");

#[cfg(feature = "jp-trust-anchors")]
const MOJ_CRCA_ROOT_2026_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/moj-crca-root-2026.der");
#[cfg(feature = "jp-trust-anchors")]
const MOJ_CRCA_ROOT_2025_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/moj-crca-root-2025.der");
#[cfg(feature = "jp-trust-anchors")]
const MOJ_CRCA_ROOT_2022_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/moj-crca-root-2022.der");

#[cfg(feature = "jp-trust-anchors")]
const JPKI_SIGN_CA_2023_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/jpki-sign-ca-2023.der");
#[cfg(feature = "jp-trust-anchors")]
const JPKI_SIGN_CA_2019_DER: &[u8] =
    include_bytes!("../assets/trust_anchors/jpki-sign-ca-2019.der");

#[cfg(feature = "jp-trust-anchors")]
const JP_PUBLIC_ANCHORS: &[PublicTrustAnchor] = &[
    PublicTrustAnchor {
        id: "gpki-jgca-root-2023",
        label: "日本政府ルート認証局（GPKI JGCA 2023）",
        source_url: "https://www.gpki.go.jp/jgca/jgrootca.cer",
        fingerprint_source_url: "https://www.gpki.go.jp/selfcert/finger_print.html",
        sha256: "d7a5514d93f7d53bd27de2051f8e1ff71ca0ac78facfe46a8bcca4589984ae64",
        der: GPKI_JGCA_ROOT_2023_DER,
    },
    PublicTrustAnchor {
        id: "gpki-osca-2024",
        label: "GPKI 官職認証局 2024",
        source_url: "https://www.gpki.go.jp/osca/OSCAroot.der",
        fingerprint_source_url: "https://www.gpki.go.jp/selfcert/finger_print.html",
        sha256: "b54db5ab375147951e0e51b6230559d96edb535e7f1180e5ef4319e2ed6d0c1c",
        der: GPKI_OSCA_2024_DER,
    },
    PublicTrustAnchor {
        id: "gpki-osca-2019",
        label: "GPKI 官職認証局 2019",
        source_url: "https://www.gpki.go.jp/osca/OSCAroot_1.der",
        fingerprint_source_url: "https://www.gpki.go.jp/selfcert/finger_print.html",
        sha256: "fa6336bbc778ca241a59facf07470123426556046c3cbff08ab860b281f55763",
        der: GPKI_OSCA_2019_DER,
    },
    PublicTrustAnchor {
        id: "lgpki-organization-r2-2023",
        label: "LGPKI 組織認証局 R2（2023年鍵更新後）",
        source_url: "https://www.lgpki.go.jp/CAInfo/ocar2ver2.cer",
        fingerprint_source_url: "https://www.lgpki.go.jp/CAInfo/install.htm",
        sha256: "ca137029c6ccceac815684de4243aab411d430eee64ee6f694e451d92ca8b9ed",
        der: LGPKI_ORG_R2_2023_DER,
    },
    PublicTrustAnchor {
        id: "lgpki-organization-r2-2018",
        label: "LGPKI 組織認証局 R2（2023年鍵更新前）",
        source_url: "https://www.lgpki.go.jp/CAInfo/ocar2.cer",
        fingerprint_source_url: "https://www.lgpki.go.jp/CAInfo/install.htm",
        sha256: "d606a5337882906fadec3d2930bc699e5c8ae0f435a6f8e3fd49e2e59b3624d0",
        der: LGPKI_ORG_R2_2018_DER,
    },
];

#[cfg(feature = "jp-trust-anchors")]
const JP_PUBLIC_INTERMEDIATES: &[PublicTrustAnchor] = &[
    PublicTrustAnchor {
        id: "gpki-jgca-ossubca-2023",
        label: "GPKI 官職サブ認証局（2023）",
        source_url: "https://www.gpki.go.jp/jgca/ossubca.cer",
        fingerprint_source_url: "https://www.gpki.go.jp/selfcert/finger_print.html",
        sha256: "fad90eb633099ecf2bf227d0e4a71cd95773e68b21b6f436508d425b39901275",
        der: GPKI_JGCA_OSSUBCA_2023_DER,
    },
    PublicTrustAnchor {
        id: "gpki-jgca-osubca-2024",
        label: "GPKI 組織サブ認証局（2024）",
        source_url: "https://www.gpki.go.jp/jgca/osubca.cer",
        fingerprint_source_url: "https://www.gpki.go.jp/selfcert/finger_print.html",
        sha256: "dabbb7dd7c1186d9cf677b559c29de50fa3dda252bfb6b134a95659444a01458",
        der: GPKI_JGCA_OSUBCA_2024_DER,
    },
];

#[cfg(feature = "jp-trust-anchors")]
const MOJ_CRCA_ANCHORS: &[PublicTrustAnchor] = &[
    PublicTrustAnchor {
        id: "moj-crca-root-2026",
        label: "登記官証明書（2026年）",
        source_url: "https://crca1.moj.go.jp/root2026.cer",
        fingerprint_source_url: "https://crca1.moj.go.jp/toukikan.html",
        sha256: "79938cd7bd6495b41c25630cc9e2d0d5163e64da98733a019a9c4d5381977bc9",
        der: MOJ_CRCA_ROOT_2026_DER,
    },
    PublicTrustAnchor {
        id: "moj-crca-root-2025",
        label: "登記官証明書（2025年）",
        source_url: "https://crca1.moj.go.jp/root2025.cer",
        fingerprint_source_url: "https://crca1.moj.go.jp/toukikan.html",
        sha256: "9121bc3e5ce952adf63a747512975c31a494f84152175eeaab4aa052fc475f4d",
        der: MOJ_CRCA_ROOT_2025_DER,
    },
    PublicTrustAnchor {
        id: "moj-crca-root-2022",
        label: "登記官証明書（2022年）",
        source_url: "https://crca1.moj.go.jp/root2022.cer",
        fingerprint_source_url: "https://crca1.moj.go.jp/toukikan.html",
        sha256: "7ae6e59d3fd23765125f1620cdac24c9dd4fcadaec4c50c8fd2f9fe60c9afac8",
        der: MOJ_CRCA_ROOT_2022_DER,
    },
];

#[cfg(feature = "jp-trust-anchors")]
const JPKI_SIGN_ANCHORS: &[PublicTrustAnchor] = &[
    PublicTrustAnchor {
        id: "jpki-sign-ca-2023",
        label: "JPKI 署名用認証局（2023年）",
        source_url: "https://www.jpki.go.jp/ca/pdf/signca03.cer",
        fingerprint_source_url: "https://www.jpki.go.jp/ca/pdf/sign_fingerprint.pdf",
        sha256: "d227f6cde11d35c5252178f106f843d24651944975413b539fa2fb68dbfa365f",
        der: JPKI_SIGN_CA_2023_DER,
    },
    PublicTrustAnchor {
        id: "jpki-sign-ca-2019",
        label: "JPKI 署名用認証局（2019年）",
        source_url: "https://www.jpki.go.jp/ca/pdf/signca02.cer",
        fingerprint_source_url: "https://www.jpki.go.jp/ca/pdf/sign_fingerprint.pdf",
        sha256: "79679c33e4cc9319440f1ad120a597ff1844e2ef217063adb176966fd5e6fbeb",
        der: JPKI_SIGN_CA_2019_DER,
    },
];

#[cfg(feature = "jp-trust-anchors")]
const ALL_PRESETS: &[PublicTrustPreset] = &[
    PublicTrustPreset {
        id: "jp-public-documents",
        label: "公文書（GPKI・日本政府ルートCA・LGPKI）",
        default_enabled: true,
        anchors: JP_PUBLIC_ANCHORS,
        intermediates: JP_PUBLIC_INTERMEDIATES,
    },
    PublicTrustPreset {
        id: "jp-moj-crca",
        label: "商業登記電子証明書（法務省 電子認証登記所）",
        default_enabled: false,
        anchors: MOJ_CRCA_ANCHORS,
        intermediates: &[],
    },
    PublicTrustPreset {
        id: "jp-jpki-sign",
        label: "マイナンバーカード署名用（JPKI）",
        default_enabled: false,
        anchors: JPKI_SIGN_ANCHORS,
        intermediates: &[],
    },
];

#[cfg(not(feature = "jp-trust-anchors"))]
const JP_PUBLIC_ANCHORS: &[PublicTrustAnchor] = &[];
#[cfg(not(feature = "jp-trust-anchors"))]
const JP_PUBLIC_INTERMEDIATES: &[PublicTrustAnchor] = &[];
#[cfg(not(feature = "jp-trust-anchors"))]
const MOJ_CRCA_ANCHORS: &[PublicTrustAnchor] = &[];
#[cfg(not(feature = "jp-trust-anchors"))]
const JPKI_SIGN_ANCHORS: &[PublicTrustAnchor] = &[];
#[cfg(not(feature = "jp-trust-anchors"))]
const ALL_PRESETS: &[PublicTrustPreset] = &[];

/// Return the default bundled Japanese public-document CA roots (GPKI JGCA/OSCA & LGPKI).
///
/// Returns an empty slice when the `jp-trust-anchors` feature is disabled.
pub fn jp_public_document_anchors() -> &'static [PublicTrustAnchor] {
    JP_PUBLIC_ANCHORS
}

/// Return the default bundled Japanese public-document intermediate CA certificates (GPKI JGCA).
///
/// Returns an empty slice when the `jp-trust-anchors` feature is disabled.
pub fn jp_public_document_intermediates() -> &'static [PublicTrustAnchor] {
    JP_PUBLIC_INTERMEDIATES
}

/// Return optional MOJ Commercial Registration CA registrar certificates (2022/2025/2026).
///
/// Returns an empty slice when the `jp-trust-anchors` feature is disabled.
pub fn moj_commercial_registration_anchors() -> &'static [PublicTrustAnchor] {
    MOJ_CRCA_ANCHORS
}

/// Return optional JPKI My Number Card signing CA certificates (2019/2023).
///
/// Returns an empty slice when the `jp-trust-anchors` feature is disabled.
pub fn jpki_signing_anchors() -> &'static [PublicTrustAnchor] {
    JPKI_SIGN_ANCHORS
}

/// Return all bundled Japanese CA trust presets (default and optional).
///
/// Returns an empty slice when the `jp-trust-anchors` feature is disabled.
pub fn all_trust_presets() -> &'static [PublicTrustPreset] {
    ALL_PRESETS
}

/// Return raw DER bytes for all default Japanese public-document CA roots.
pub fn jp_public_document_anchor_ders() -> Vec<Vec<u8>> {
    JP_PUBLIC_ANCHORS.iter().map(|a| a.der.to_vec()).collect()
}

/// Return raw DER bytes for all default Japanese public-document intermediate CAs.
pub fn jp_public_document_intermediate_ders() -> Vec<Vec<u8>> {
    JP_PUBLIC_INTERMEDIATES
        .iter()
        .map(|a| a.der.to_vec())
        .collect()
}

#[cfg(all(test, not(feature = "jp-trust-anchors")))]
mod tests {
    use super::*;

    #[test]
    fn trust_anchors_are_empty_without_feature() {
        assert!(all_trust_presets().is_empty());
        assert!(jp_public_document_anchors().is_empty());
        assert!(jp_public_document_intermediates().is_empty());
        assert!(moj_commercial_registration_anchors().is_empty());
        assert!(jpki_signing_anchors().is_empty());
        assert!(jp_public_document_anchor_ders().is_empty());
        assert!(jp_public_document_intermediate_ders().is_empty());
    }
}
