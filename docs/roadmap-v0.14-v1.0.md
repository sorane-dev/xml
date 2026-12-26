---
title: soraneXML 改善ロードマップ & アーキテクチャ設計（v0.14 – v1.0）
description: 政府系 XML フォーマット拡充、行政事務標準文字（MJ+/IVS）＆文選明朝ハイブリッド配信設計、XXE ゼロトラスト・ブラウザ側レンダリング＋サーバー連携プロトコル群の全体設計。
lang: ja
section: Guides
---

# soraneXML 改善ロードマップ & アーキテクチャ設計（v0.14 – v1.0）

本書は、`sorane-xml`（Rust クレート / CLI / `@sorane/xml` WebAssembly / 公文書ビューア）の `v0.13.0` 以降の拡張計画および技術契約を定義します。

## 基本設計原則

1. **Zero-Trust / XXE 構造的排除**：未検証の XML・XSL・ZIP はサーバー側の汎用 XML/XSLT パーサに渡さず、ブラウザ側 Web Worker（Pure Rust + WASM、`#![forbid(unsafe_code)]`）で監査・検証・レンダリング・CDR 無害化を実行する。
2. **文書本文の非送信（Metadata-Only Server Cooperation）**：サーバー連携機能（失効照会・フォントサブセット・公式 XSL 補完・LTV タイムスタンプ・監査ログ）は、原則として文書本文を送らず**ハッシュ・様式 ID・出現 IVS コードポイント集合・監査サマリのみ**を通信し、返却されたバイナリ（CRL/OCSP/WOFF2/XSL）はクライアント側で暗号学的・SRI 検証する。
3. **単一 `viewer.html` の軽快さ維持**：オフライン単一ファイル版 `viewer.html` は `connect-src 'none'` と軽量サイズを維持し、ネットワーク連携・静的フォントチャンク配信は Strict-CSP 分割版（`viewer-strict`）およびオプトインフラグで提供する。

---

## バッチ 1（v0.14）：政府系 XML 拡充・失効プロキシ v2・Embeddable Viewer SDK

### 1.1 新規・強化する政府系 XML フォーマット

| Priority | Handler ID | `DocKind` | Fence languages | 対象フォーマット |
| ---: | --- | --- | --- | --- |
| 105 | `tax-cert-poa` | `TaxCertificateOrPoa` | `tax-cert`, `etax-poa` | 国税庁 電子納税証明書 XML（その1〜その4）および電子委任状 XML（委任者・受任者・委任範囲・有効期限） |
| 214 | `fhir-document`（強化） | `FhirDocument` | `fhir-xml`, `jp-fhir`, `jp-clins` | 厚労省 電子カルテ情報共有サービス（JP-CLINS：診療情報提供書・退院時サマリー・健診結果報告書・6情報プロファイル検出＆構造化） |
| 225 | `political-funds` | `PoliticalFundsReport` | `seijishikin`, `political-funds` | 総務省 政治資金収支報告書・政治資金監査報告書 XML（2027年1月オンライン提出義務化対応：団体情報・収支総括・寄附/パーティー/支出明細テーブル抽出） |
| 268 | `vehicle-inspection` | `VehicleInspectionCert` | `shakensho-xml`, `oss-xml` | 国交省 電子車検証「車検証情報取込みファイル」XML（自動車登録番号・車台番号・有効期間満了日・所有者/使用者・諸元） |
| 278 | `estat-sdmx` | `EstatSdmx` | `sdmx-xml`, `estat-xml` | 総務省統計局 e-Stat API XML および SDMX-ML 2.1 / 3.0 統計データセット |
| 395 | `jp-social-insurance` | `SocialInsuranceNotice` | `nenkin-xml`, `hellowork-xml`, `shaho-xml` | 日本年金機構・ハローワーク主要公文書 XML（資格取得/喪失確認通知書・算定基礎/月額変更決定通知書・保険料納入告知額通知書・雇用保険離職票の専用構造化 IR） |

### 1.2 同一オリジン失効・信頼プロキシ v2（`examples/revocation-proxy/worker.mjs`）

`POST /api/revocation` の後方互換性を保ちつつ、以下を拡張します。

- **リクエスト**（既存の `certificates_sha256` に任意フィールドを追加）：
  ```json
  {
    "certificates_sha256": ["<64-hex>"],
    "ocsp_requests": [
      { "issuer_key_hash": "<hex>", "issuer_name_hash": "<hex>", "serial_hex": "<hex>", "responder_hint": "<allowlisted-id>" }
    ],
    "aia_issuers": ["<allowlisted-issuer-id>"],
    "include_signed_time": true
  }
  ```
- **レスポンス**：
  ```json
  {
    "crls": ["<base64-der>"],
    "ocsp_responses": ["<base64-der>"],
    "intermediates": ["<base64-der>"],
    "server_time": { "unix_seconds": 1798243200, "iso8601": "2026-12-26T00:00:00Z" }
  }
  ```
- **セキュリティ不変条件**：
  - 全 URL はオペレータ設定の明示ホワイトリスト（マップ/ID 解決）経由のみ取得（任意 URL をクライアントから受け付けず SSRF を構造的に防止）。
  - `redirect: "error"`、サイズ上限（CRL 16 MiB、OCSP 64 KiB、中間証明書 64 KiB）を厳格適用。
  - 取得した DER はクライアント側 Rust/WASM が必ず暗号検証する。

### 1.3 Embeddable Viewer SDK（`crates/sorane-xml/wasm/viewer/sdk/`）

既存ポータル・SaaS が `<iframe sandbox>` 経由で `viewer-strict` を安全に組み込むための双方向 `postMessage` プロトコルと ES Module + TypeScript 型定義（`embed-sdk.mjs` / `embed-sdk.d.mts`）を提供します。

- **親 → ビューア**：`sorane:load`（`ArrayBuffer` Transferable、ファイル名、任意オプション）、`sorane:select-document`、`sorane:disarm`、`sorane:set-redaction`、`sorane:print`、`sorane:set-theme`
- **ビューア → 親**：`sorane:ready`、`sorane:loaded`（検証ステータス・SHA-256・文書一覧・監査サマリ・IVS/PII 検出件数）、`sorane:disarmed`、`sorane:error`
- **オリジン検証**：`data-embed-parent-origin` で許可された親オリジンのみ受理し、未指定時は Embeddable リスナーを無効化（デフォルト安全）。

---

## バッチ 2（v0.15）：行政事務標準文字（IVS）ハイブリッド配信・XSL カタログ・PII 墨塗り・2レーン連携

### 2.1 行政事務標準文字（MJ+ / IVS）＆文選明朝 全文統一ハイブリッド配信アーキテクチャ

外字・IVS 部分だけを別フォントで切り替えると混植により字形・骨格・太さが不揃いになるため、**文書全体の文字を文選明朝へ統一適用する**前提で設計します。その上で単一 `viewer.html` の軽快さを保ちつつ、サイト版（`viewer-strict` / `sorane.dev`）で静的 WOFF2 チャンク同梱と動的 `sorane-font` サブセット API の両方を**単一の Font Provider インターフェース**で切り替えます。

1. **共通コア（Rust `sorane-xml::ivs` + WASM）**
   - 文書内の IVS（`U+E0100`〜`U+E01EF`）、SVS（`U+FE00`〜`U+FE0F`）、および CJK 拡張漢字（Extension B–I / 互換漢字）を走査し、詳細パネル表示用の出現一覧（`IvsAnalysis`）を抽出。
   - あわせて、`sorane-font` の `Coverage` モデルと互換な**全文文字カバレッジ（`DocumentFontCoverage`：文書全体の全ユニーク基底文字＋全 IVS シーケンス）**を HTML / プレーンテキストから抽出（`<style>` / `<script>` / タグは除外）。
   - 混植を招く部分的な `<span>` フォント切替は行わず、プレビュー iframe 全体へ統一 `font-family: "Bunsen Mincho", "文選明朝", ...` を適用。[`print-fit.mjs`](file:///home/antigravity/sorane-dev/xml/crates/sorane-xml/wasm/viewer/modules/print-fit.mjs) のプレビュー iframe CSP に `font-src data:;` を許可し、印刷 / PDF 保存まで確実に反映。
2. **統一 Font Provider 契約（`modules/font-provider.mjs`）**
   - **ローカル優先（常時）**：`local("Bunsen Mincho")`, `local("文選明朝")`, `local("IPAmjMincho")` を全文に優先適用し、オフライン `viewer.html` では手元 `.woff2`/`.ttf`/`.otf` の選択・ドロップ読込で文書全体を文選明朝へ統一可能。
   - **静的 WOFF2 チャンク同梱モード（`--font-bundle /fonts/bunsen-manifest.json`）**：
     - 文選明朝**全体**を「頻度帯＋基底文字グループ単位（ASCII/仮名・常用漢字チャンク群・JIS第2〜4水準/MJ+チャンク群）」で事前分割し、各基底文字に紐づく **全 IVS（`cmap` format 14）を同一チャンクに同梱**したマニフェスト形式を採用：
       ```json
       {
         "family": "Bunsen Mincho",
         "version": "1.0",
         "chunks": [
           { "id": "kana-ascii", "url": "/fonts/bunsen-00.woff2", "sha384": "sha384-...", "unicode_range": "U+0020-007E, U+3000-30FF", "bases": [] },
           { "id": "kanji-01", "url": "/fonts/bunsen-01.woff2", "sha384": "sha384-...", "unicode_range": "U+4E00-5200", "bases": ["8FBA", "9AD9"] }
         ]
       }
       ```
     - ビューアは `DocumentFontCoverage`（全文の出現文字）をカバーするチャンクだけを取得し、SHA-384 検証後に `@font-face`（`unicode-range` 付き `data:font/woff2;base64,...`）として iframe 全体へ注入。
   - **動的全文＋IVS サブセット API モード（`--font-proxy /api/font-subset`）**：
     - 文書全体のユニーク文字＋IVS シーケンスのソート済み配列（一般的な公文書で 300〜1,200 字程度）を同一オリジンへ POST：
       ```json
       { "family": "bunsen-mincho", "codepoints": ["3042", "4E00"], "sequences": ["8FBA-E0101", "9AD9"], "scope": "full_document" }
       ```
     - サーバー側（`sorane-font`）が生成した全文統一用の極小 WOFF2（通常 40〜150 KB）を検証して単一 `@font-face` として iframe 全体へ注入。
   - **任意単一ファイル埋込（`build.sh --embed-font <path.woff2>`）**：閉域網（LGWAN）向けに明示指定した場合のみ `viewer.html` へ同梱可能。デフォルトは非同梱で軽量維持。

### 2.2 様式 ID → 署名付き公式 XSL / `xml_view` 自動補完（`--xsl-catalog`）

- ブラウザ側が XML のルート名・名前空間・様式 ID（`VR`・`TEG*` 等）のみを抽出し、同一オリジンのカタログ（`GET /api/xsl-catalog/manifest.json`）と照合。
- 一致した公式 `.xsl` または `xml_view` v2 JSON を **SHA-384 ハッシュ検証付き**で取得し、XML 本体を一切送信せずにブラウザ内 XSLT レンダリング／構造化表示を補完。

### 2.3 クライアント側 PII 検出・墨塗り閲覧＆仮名化（`sorane-xml::pii`）

- 公文書 IR（`GovDocument`）および XML テキストからマイナンバー（12桁＋チェックディジット検証）、基礎年金番号、法人番号、電話番号、メールアドレス、口座番号、住所/氏名フィールド（`source_path` ヒューリスティック）を検出。
- **墨塗り表示（Redaction）**：プレビュー・印刷 HTML 上の PII をワンクリックでマスキング。
- **仮名化エクスポート（Pseudonymization）**：AI（WebMCP `get_document_markdown` / `query_document_fields`）や外部システムへ渡す前に決定的なトークン（`[MYNUMBER_1]` 等）へ置換するオプションを提供。

### 2.4 2レーン・ゼロトラスト取込リファレンス（`examples/two-lane-ingestion/`）

- **Lane A（原本証跡レーン）**：原本 XML/ZIP を XML パースせず SHA-256 照合・WORM 保管（検証は隔離された `sorane-xml` Rust ワーカーまたはブラウザ＋サーバー再検証）。
- **Lane B（業務取込レーン）**：クライアント CDR マニフェストを検証しつつ、サーバー側でも `sorane-xml` で再無害化（`disarm_xml` / `disarm_zip`）＋ハッシュ照合し、安全な構造化 JSON IR のみを業務 DB へ投入。

---

## バッチ 3（v1.0 視野）：ゼロアップロード LTV 証跡・セマンティック XML Diff・ゼロコンテンツ監査テレメトリ

1. **ゼロアップロード LTV 証跡バンドル（`ltv_bundle`）**
   - 原本の SHA-256・`SignatureValue` ダイジェスト・証明書ハッシュのみを抽出し、同一オリジンの TSA/失効プロキシから RFC 3161 タイムスタンプトークン＋CRL/OCSP を取得 → 検証可能な自己完結型 LTV 証跡 JSON バンドルをクライアント側で生成・再検証。
2. **セマンティック XML Diff（`sorane-xml::diff` / CLI `diff` / WASM `diff_xml_json`）**
   - 2 つの XML 文書（例：改正前後法令 XML、修正申告前後 e-Tax XML、変更前後登記 XML）を `GovDocument` IR および正規化要素パス（`canonical_element_path`）レベルで意味的に比較し、追加・削除・変更箇所を JSON / Markdown / HTML 差分で出力。
3. **ゼロコンテンツ監査テレメトリフック（`--audit-telemetry`）**
   - 文書本文を一切含まない `{ sha256, doc_kind, verification_status, audit_safe, sarif_summary, timestamp }` のみを同一オリジン SIEM エンドポイントへ任意送信。

---

## 検証・品質ゲート

各バッチ完了時に以下をすべてグリーンに保つこと：
- `cargo test --workspace --all-features` および `--no-default-features` ビルド
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo fmt --check`
- `node scripts/test-viewer-assemble.mjs` / `test-xml-wasm.mjs` / 新規プロキシ・SDK・フォントプロバイダ単体テスト
