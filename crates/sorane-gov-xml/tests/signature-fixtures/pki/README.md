# Offline certificate path fixtures

The files describe a synthetic three-certificate document-signing path generated with OpenSSL. The root and intermediate are CA certificates with certificate- and CRL-signing key usage. The leaf has digital signature key usage and the RFC 9336 document-signing EKU. The TLS-only certificate uses the same public key with server authentication as its only EKU.

xmlsec1 generated signed.xml with the signer certificate. The intermediate is included in KeyInfo. The root is an independent input. The method is RSA-SHA256 with Canonical XML 1.0 and an enveloped reference.

The CRLs and direct issuer OCSP responses cover the signer before and after revocation. The root CRL covers the intermediate. time.txt records the fixed UTC verification time in Unix seconds. The fixtures contain public test data.

The two XAdES documents both have matching XMLDSig signatures and signed references. Their KeyInfo contains two certificates that share a public key. The signed SigningCertificateV2 digest identifies the intended leaf in xades-bound.xml and an unrelated certificate in xades-mismatch.xml.
