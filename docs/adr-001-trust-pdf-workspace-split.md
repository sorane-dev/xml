# ADR-001: `sorane-trust`・`sorane-pdf`・`sorane-xml` の3クレート分割と段階的リポジトリ分離計画

- **ステータス**: Accepted（Phase 1 完了 / Phase 2: `sorane-dev/trust`・`sorane-dev/pdf` 抽出完了、crates.io 公開後の最終切替待ち）
- **対象リポジトリ**: `sorane-dev/xml`
- **関連文書**: [v1.0 Stability & SemVer Policy](v1-stability-policy.md), [アーキテクチャ・セキュリティ設計書](architecture-and-security-design.md)

---

## 1. 背景と動機（Context）

`sorane-xml` はもともと `sorane-dev/mark` から「小さく焦点を絞ったサプライチェーンと独立したリリースサイクル」を目的に切り出された。その後、公文書ビューア（`viewer.html` / `viewer-strict`）の実務要件（e-Gov ZIP 添付 PDF、官報級 PDF、PDF/A-3 ハイブリッドインボイス、PAdES-LTA、PQC 電子署名）に応える過程で、クレート内に次の3つの異質なドメインが同居する状態になった。

1. **電子署名・PKI トラスト基盤（約 3,250 行 + CA トラストアンカー 60 KB）**
   - X.509 証明書解析、パス検証・失効確認（CRL/OCSP）、CMS SignedData、RFC 3161 タイムスタンプ、PQC（ML-DSA / SLH-DSA）、LTV エビデンスバンドル、日本公的 CA プリセット（GPKI / LGPKI / MOJ CRCA / JPKI）。
   - XML にも PDF にも依存しない純粋な暗号・トラスト層である。
2. **PDF エンジン・監査・CDR・PAdES 検証（約 7,367 行 + Adobe-Japan1 CMap 84 KB）**
   - Pure-Rust PDF 解析、テキスト抽出、CFF 1.0 グリフ描画、CCITT Group 4 FAX デコード、Adobe-Japan1 CMap、縦書き対応 Strict-CSP-safe SVG レンダラ、PDF セキュリティ監査（Shadow Attack 検知含む）、PDF CDR、PAdES 検証。
3. **XML・XSLT・公文書フォーマット・統合ビューア（約 56,000 行）**
   - XML セキュリティ監査（XXE/XInclude/XSLT/XSW）、XML/SVG/ZIP CDR、Pure-Rust XSLT 1.0、XMLDSig / XAdES、国際・日本公文書 46 フォーマット IR、3D/地理空間エクスポート、統合公文書ビューア。

一方、エコシステム全体で見ると、`sorane-dev/typeset` は **組版・PDF/A・PDF/UA 生成（Authoring）** に専念すべきであり、PAdES 電子署名付与や PDF 後処理を `typeset` に組み込むのは責務違反になる。生成済み PDF への PAdES 署名付与・LTA 延長・PDF/A-3 添付・閲覧・監査を担う **独立した PDF スタック** と、XMLDSig/XAdES・PAdES の双方から共有できる **独立した PKI トラスト基盤** を切り出すことで、エコシステム全体の責務が1対1で整理される。

---

## 2. 決定事項（Decision）

いきなり別リポジトリを作成してリリースリレーや破壊的変更のコストを負うのではなく、**2段階の分離戦略**を採る。

- **Phase 1（本ワークスペース内での 3 クレート分割）**
  - `sorane-dev/xml` の Cargo workspace 内に以下 3 クレートを構成する：
    - `crates/sorane-trust`
    - `crates/sorane-pdf`
    - `crates/sorane-xml`
  - すべての依存境界をコンパイラレベルで強制し、`sorane-xml` の v1.x 公開 API（Rust / Wasm / JSON Schema / Viewer）を **破壊的変更ゼロ** で維持する。
- **Phase 2（独立リポジトリへの移管）**
  - クレート境界・API・テストフィクスチャ・公開準備が十分に熟した時点で、`crates/sorane-trust` を `sorane-dev/trust`、`crates/sorane-pdf` を `sorane-dev/pdf` へそれぞれ切り出し、crates.io 経由で依存する。

---

## 3. アーキテクチャと依存グラフ

```mermaid
flowchart TB
  trust["sorane-trust\n(X.509 / PKI / CMS / RFC 3161 / PQC / LTV / JP Trust Anchors)"]
  pdf["sorane-pdf\n(PDF Parser / SVG Renderer / Audit / CDR / PAdES)"]
  xml["sorane-xml\n(XML Audit / CDR / XSLT 1.0 / XMLDSig & XAdES / 46 Formats / Viewer)"]
  typeset["sorane-typeset\n(別リポ: 純粋な組版・PDF/A・PDF/UA 生成)"]
  sites["sorane-sites\n(別リポ: 配信・パイプライン統合)"]

  pdf -->|"optional: pades"| trust
  xml -->|"always (core) / optional: signature-verification"| trust
  xml -->|"optional: pdf / pdf-signature-verification"| pdf
  sites -.-> typeset
  sites -.-> pdf
  sites -.-> xml
```

### 厳守する依存ルール（Invariants）
1. **`sorane-trust` は XML（`roxmltree` / `bergshamra-*`）にも PDF（`lopdf`）にも一切依存しない。**
2. **`sorane-pdf` は `sorane-xml` に一切依存しない。**（XFA や PDF 埋込 XML の再帰監査は、抽出バイト列またはコールバック経由で上位の `sorane-xml` が注入する。）
3. **3 クレートすべてで `#![forbid(unsafe_code)]` および `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]` を維持する。**
4. **3 クレートすべてが `wasm32-unknown-unknown` ターゲットでネットワーク I/O なし（Sans-IO）にビルド・実行できる。**

---

## 4. クレート別責務・Feature 設計

### 4.1 `crates/sorane-trust`
| 区分 | 内容 |
| --- | --- |
| **コア（`default-features = false`）** | `TrustError`、`X509CertSummary`、`parse_x509_der`、SHA-256 ユーティリティ、`LtvEvidenceBundle`、`LtvUpgradeRequest`（汎用）、`build_sha256_timestamp_req_der`、トラストアンカー型（`PublicTrustAnchor`, `PublicTrustPreset`） |
| **`jp-trust-anchors` feature** | 日本公的 CA バンドル（GPKI / LGPKI / MOJ CRCA / JPKI、`assets/trust_anchors/`） |
| **`verification` feature** | `certval` / `cms` / `x509-cert` / `rsa` / `sha2` / `sha3` / `der` / `hex` による X.509 パス検証・失効確認（CRL/OCSP）、CMS SignedData 検証、RFC 3161 タイムスタンプ検証、`SignatureCheck`, `SignerTrust`, `SignatureValidation`, `VerifyOptions` |
| **`experimental-pqc` feature** | `certval/pqc` による ML-DSA / SLH-DSA 検証 |

### 4.2 `crates/sorane-pdf`
| 区分 | 内容 |
| --- | --- |
| **コア（`default`）** | `PdfError`、`is_pdf_bytes`、`PdfInspection`、`PdfEmbeddedFile`、`PdfRenderedPage`、`inspect_pdf`、テキスト抽出、CFF 1.0 / CCITT G4 / Adobe-Japan1 CMap（`assets/cmap/`）、Strict-CSP-safe SVG レンダラ（`render_pdf_page_svg`, `render_pdf_pages_svg`, `render_pdf_pages_html`）、PDF セキュリティ監査（`PdfSecurityAuditReport` / `PdfFindingCode` + XFA・埋込 XML 抽出フック）、Shadow Attack 判定（`classify_post_signature_bytes`）、PDF CDR（`PdfDisarmOptions` / `DisarmedPdf` / `disarm_pdf`） |
| **`pades` feature** | `sorane-trust/verification` に依存し、`verify_pdf_signatures`、`PdfSignatureVerification`、`PdfCoverage`、`PdfLtvInfo`、`PdfRevisionPostUpdate` を提供 |
| **`experimental-pqc` feature** | `sorane-trust/experimental-pqc` を有効化 |

### 4.3 `crates/sorane-xml`（v1.x 互換ファサード + XML ドメイン）
- `sorane-trust` に依存し、`x509`, `trust_anchors`, `ltv_bundle`（XML 内証明書/署名値ハッシュ抽出を付加）, `signature::{certificate, cms, pki, timestamp, SignatureCheck, SignerTrust, SignatureValidation, VerifyOptions}` を再エクスポート。
- `pdf` feature で `sorane-pdf` に依存し、`pdf::{inspect_pdf, render_pdf_*, PdfInspection, PdfEmbeddedFile, PdfRenderedPage}` を再エクスポート、`inspect_pdf_document`（`GovDocument` IR 変換 + XMP XML 解析）を提供。
- `security_audit::audit_pdf_security*` と `disarm::disarm_pdf` は `sorane-pdf` の監査・CDR 実装を呼び出しつつ、XFA / 埋込 XML に対して `audit_xml_security_with_options` を適用し、既存の `XmlSecurityAuditReport` / `DisarmReport` 型へマッピングして **v1.x SemVer 契約を 100% 維持** する。
- `pdf-signature-verification` feature で `sorane-pdf/pades` を有効化し、`signature::pdf::*` およびクレートルートの `verify_pdf_signatures` 等を再エクスポート。

---

## 5. 型境界と互換性戦略

1. **エラー型**
   - `sorane-trust::TrustError`、`sorane-pdf::PdfError`（`From<TrustError>` を実装）、`sorane-xml::GovXmlError`（`From<TrustError>`, `From<PdfError>` を実装）。
   - `sorane-xml` の公開シグネチャはすべて従来どおり `Result<_, GovXmlError>`（別名 `XmlError`）を維持する。
2. **共有 IR 型**
   - `X509CertSummary` は `sorane-trust` に正本を移し、`sorane_xml::ir::X509CertSummary` および `sorane_xml::X509CertSummary` として再エクスポートする（同一型のため JSON シリアライズ・型互換性ともに完全一致）。
3. **監査・CDR 型の分離**
   - `sorane-pdf` 側は XML/ZIP 固有オプション（`XmlParseOptions`, `allow_nested_zip` 等）を持たないクリーンな型を定義し、`sorane-xml` 側で既存 v1 型へ変換する。
   - これにより、将来 `sorane-pdf` を単独公開した際に XML の概念が一切漏れ出さない。
4. **パッケージング互換性**
   - ワークスペース内依存には `version` と `path` の両方を記述し、`cargo package --locked -p <crate> --no-verify` が全クレートで通る状態を保つ。

---

## 6. 今後の高機能化ロードマップ（Phase 1 完了後）

### `sorane-trust`
- Sans-IO CMS SignedData **生成**（ESS `signing-certificate-v2`、署名属性・非署名属性）
- 外部鍵プロバイダ（ローカル鍵 / HSM・PKCS#11 / Cloud KMS / WebCrypto）を抽象化する `CmsSigner` トレイト
- RFC 3161 タイムスタンプ要求・検証の強化（SHA-384 / SHA-512 / SHA-3）

### `sorane-pdf`
- **PAdES 署名付与**：PDF 増分更新（Incremental Update）による `/ByteRange`・`/Contents` 埋込、PAdES-B-B / B-T / B-LT / B-LTA（`/DSS`・`/VRI`・`DocTimeStamp` 追記）、可視署名外観ストリーム `/AP` 生成
- **PDF/A-3 ハイブリッド文書操作**：`sorane-typeset` 生成 PDF への JP PINT / Factur-X / ZUGFeRD XML および XMP 埋込
- **Pure-Rust レンダラ強化**：TrueType / OpenType アウトライン、JPEG2000 / JBIG2、透明・Shading、単独 CLI（`sorane-pdf`）および単独 Wasm パッケージ（`@sorane/pdf`）

---

## 7. Phase 2（独立リポジトリ切り出し）の完了条件と切替手順

独立リポジトリとして以下2つを作成・初期化済み：
- [`sorane-dev/trust`](https://github.com/sorane-dev/trust)（初期抽出コミット `8387bde` — 独立 CI・crates.io Trusted Publishing ワークフロー完備）
- [`sorane-dev/pdf`](https://github.com/sorane-dev/pdf)（初期抽出コミット `ad799b8` — `sorane-pdf` クレート / CLI / `@sorane/pdf` Wasm・独立 CI・crates.io Trusted Publishing ワークフロー完備）

### Exit Criteria 進捗
- [x] `sorane-trust`・`sorane-pdf`・`sorane-xml` の各クレートが独立したユニットテスト・ドキュメント・`clippy -D warnings`・`wasm32-unknown-unknown` ビルド・`cargo package` を通過している
- [x] `sorane-trust`（Sans-IO CMS 署名・RFC 3161）および `sorane-pdf`（PAdES B-B/T/LT/LTA 署名・可視署名・PDF/A-3 埋込・Shading/Indexed レンダラ・単独 CLI・`@sorane/pdf` Wasm + WebCrypto）の公開 API が成熟し、独立リポジトリ `sorane-dev/trust` / `sorane-dev/pdf` へ切り出し済み
- [x] `crates/sorane-xml/wasm/viewer/assemble.mjs` がワークスペース外クレート（`cargo metadata` 経由）からのアセット解決に対応済み
- [ ] **最終切替（crates.io 公開後）**：
  1. `sorane-dev/trust` の `crates-io` 環境で Trusted Publishing を有効化し、`v0.1.0` タグで `sorane-trust 0.1.0` を crates.io へ公開する
  2. `sorane-dev/pdf/Cargo.toml` の `sorane-trust` 依存から `git` / `rev` を外して crates.io の `sorane-trust = "0.1.0"` に切り替え、`v0.1.0` タグで `sorane-pdf 0.1.0` を crates.io へ公開する
  3. `sorane-dev/xml` の `crates/sorane-xml/Cargo.toml` から `path = "../sorane-trust"` / `path = "../sorane-pdf"` を外し、`crates/sorane-trust` と `crates/sorane-pdf` を本ワークスペースから削除する（これにより `sorane-xml` の `publish.yml` を一切壊さず完全分離が完了する）
