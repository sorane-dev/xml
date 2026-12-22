# XMLDSig fixtures

These fixtures contain synthetic notices and a self-issued test certificate. They exercise XMLDSig integrity independently of certificate trust.

- inclusive-enveloped.xml was signed with xmlsec1 using RSA-SHA256 and Inclusive C14N 1.0. Its empty URI covers the document with the containing signature removed.
- exclusive-id-fragment.xml was canonicalized with libxml2 and signed with OpenSSL. SignedInfo uses Exclusive C14N 1.0 and an inclusive prefix list. Its reference uses Inclusive C14N 1.0 and a percent-encoded Japanese ID.
