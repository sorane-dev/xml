// SPDX-License-Identifier: MIT OR Apache-2.0

export type ByteInput = Uint8Array | ArrayBuffer | ArrayBufferView | string;
export type PdfVariant = "full" | "compact";

export interface InitPdfOptions {
  variant?: PdfVariant;
  moduleUrl?: string | URL;
  wasmUrl?: string | URL;
  wasmBytes?: BufferSource;
}

export interface PdfRenderOptions extends InitPdfOptions {
  maxPages?: number;
}

export interface PdfAuditOptions {
  max_bytes?: number;
}

export interface PdfDisarmOptions {
  strict?: boolean;
}

export interface PdfAttachmentOptions {
  filename: string;
  mime_type?: string;
  description?: string;
  relationship?: "alternative" | "data" | "source" | "supplement" | "unspecified";
  creation_date_unix?: number;
  mod_date_unix?: number;
}

export interface PdfTrustVerificationOptions {
  trustAnchors: ByteInput[];
  intermediates?: ByteInput[];
  crls?: ByteInput[];
  ocspResponses?: ByteInput[];
  verificationTimeUnixSeconds?: number;
  requireRevocation?: boolean;
}

export interface PdfVisibleSignatureOptions {
  page_number: number;
  rect: [number, number, number, number];
  title?: string;
  lines?: string[];
}

export interface PadesSignOptions {
  digest_algorithm?: "sha256" | "sha384" | "sha512" | "sha3-256" | "sha3-384" | "sha3-512";
  signature_algorithm?:
    | "ecdsa-sha256"
    | "ecdsa-sha384"
    | "ecdsa-sha512"
    | "rsa-pkcs1v15-sha256"
    | "rsa-pkcs1v15-sha384"
    | "rsa-pkcs1v15-sha512"
    | "ml-dsa-44"
    | "ml-dsa-65"
    | "ml-dsa-87";
  field_name?: string;
  signer_name?: string;
  reason?: string;
  location?: string;
  signing_time_unix_seconds?: number;
  doc_mdp_permission?: 1 | 2 | 3;
  reserved_contents_bytes?: number;
  include_algorithm_protection?: boolean;
  include_ess_issuer_serial?: boolean;
  visible_signature?: PdfVisibleSignatureOptions;
  chainCertsDer?: ByteInput[];
}

export interface PreparedPadesSignatureHandle {
  signedAttrsDer(): Uint8Array;
  byteRange(): number[];
  finalize(signatureDer: ByteInput, signatureTimestampTokenDer?: ByteInput): Uint8Array;
  free(): void;
}

export interface WebCryptoPadesSignParams {
  privateKey: CryptoKey;
  signerCertDer: ByteInput;
  chainCertsDer?: ByteInput[];
  hash?: "SHA-256" | "SHA-384" | "SHA-512";
  signatureTimestampTokenDer?: ByteInput;
  subtle?: SubtleCrypto;
  signOptions?: PadesSignOptions;
}

export interface PdfDssVriEntry {
  signature_sha1_hex: string;
  certs_base64?: string[];
  crls_base64?: string[];
  ocsps_base64?: string[];
}

export interface PdfDssInput {
  certs?: ByteInput[];
  crls?: ByteInput[];
  ocsps?: ByteInput[];
  vri?: PdfDssVriEntry[];
}

export interface PdfDocTimestampOptions {
  field_name?: string;
  reserved_contents_bytes?: number;
}

export interface PreparedDocTimestampHandle {
  byteRange(): number[];
  timestampReqDer(digestAlgorithm?: string): Uint8Array;
  finalize(timestampTokenDer: ByteInput): Uint8Array;
  free(): void;
}

export function initPdf(options?: InitPdfOptions): Promise<Record<string, unknown>>;

export function inspectPdfJson(input: ByteInput, options?: InitPdfOptions): Promise<string>;
export function inspectPdf(input: ByteInput, options?: InitPdfOptions): Promise<unknown>;

export function renderPdfPageSvg(
  input: ByteInput,
  pageNumber: number,
  options?: InitPdfOptions,
): Promise<string>;
export function renderPdfPagesSvgJson(
  input: ByteInput,
  options?: PdfRenderOptions,
): Promise<string>;
export function renderPdfPagesSvg(
  input: ByteInput,
  options?: PdfRenderOptions,
): Promise<unknown[]>;
export function renderPdfPagesHtml(
  input: ByteInput,
  options?: PdfRenderOptions,
): Promise<string>;

export function auditPdfSecurityJson(
  input: ByteInput,
  options?: InitPdfOptions & { audit?: PdfAuditOptions | string },
): Promise<string>;
export function auditPdfSecurity(
  input: ByteInput,
  options?: InitPdfOptions & { audit?: PdfAuditOptions | string },
): Promise<unknown>;

export function disarmPdfJson(
  input: ByteInput,
  options?: InitPdfOptions & { disarm?: PdfDisarmOptions | string },
): Promise<string>;
export function disarmPdfBytes(
  input: ByteInput,
  options?: InitPdfOptions & { disarm?: PdfDisarmOptions | string },
): Promise<Uint8Array>;

export function embedPdfAttachment(
  pdfBytes: ByteInput,
  payload: ByteInput,
  attachmentOptions: PdfAttachmentOptions | string,
  options?: InitPdfOptions,
): Promise<Uint8Array>;
export function embedPdfXmp(
  pdfBytes: ByteInput,
  xmpBytes: ByteInput,
  options?: InitPdfOptions,
): Promise<Uint8Array>;
export function embedPdfA3Hybrid(
  pdfBytes: ByteInput,
  payload: ByteInput,
  attachmentOptions: PdfAttachmentOptions | string,
  options?: InitPdfOptions & { xmp?: ByteInput },
): Promise<Uint8Array>;

export function trustPresets(options?: InitPdfOptions): Promise<unknown[]>;
export function ecdsaP1363ToDer(
  rawSignature: ByteInput,
  options?: InitPdfOptions,
): Promise<Uint8Array>;

export function verifyPdfSignaturesJson(
  input: Exclude<ByteInput, string>,
  options?: InitPdfOptions & { trust?: PdfTrustVerificationOptions },
): Promise<string>;
export function verifyPdfSignatures(
  input: Exclude<ByteInput, string>,
  options?: InitPdfOptions & { trust?: PdfTrustVerificationOptions },
): Promise<unknown[]>;

export function preparePadesSignature(
  pdfBytes: ByteInput,
  signerCertDer: ByteInput,
  signOptions?: PadesSignOptions,
  options?: InitPdfOptions & { chainCertsDer?: ByteInput[] },
): Promise<PreparedPadesSignatureHandle>;

export function signPdfPadesWebCrypto(
  pdfBytes: ByteInput,
  params: WebCryptoPadesSignParams,
  options?: InitPdfOptions,
): Promise<Uint8Array>;

export function appendPdfDss(
  pdfBytes: ByteInput,
  dss: PdfDssInput,
  options?: InitPdfOptions,
): Promise<Uint8Array>;

export function preparePdfDocTimestamp(
  pdfBytes: ByteInput,
  docTsOptions?: PdfDocTimestampOptions,
  options?: InitPdfOptions,
): Promise<PreparedDocTimestampHandle>;
