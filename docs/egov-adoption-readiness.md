---
title: e-Gov・行政ポータル向け公文書ビューア導入ガイド（Adoption Readiness）
description: e-Gov公文書ビューアとの比較、日本行政様式XSLT 1.0互換マトリクス、XAdES/PAdES-LTVオフライン検証、Strict-CSP分割配備と同一オリジン失効プロキシ契約、JIS X 8341-3:2016 AA適合チェックリスト、CycloneDX 1.6 SBOM運用ガバナンス。
lang: ja
section: Guides
---

# e-Gov・行政ポータル向け公文書ビューア導入ガイド

本書は、`sorane-xml`（単一HTMLオフライン版 `viewer.html` および Strict-CSP 分割配備版 `viewer-strict`）を、e-Gov 公文書ビューアや自治体・府省ポータル・LGWAN 端末へ公式採用・組み込みする際の技術比較、互換性マトリクス、セキュリティ・アクセシビリティ適合チェックリスト、および運用ガバナンス手順をまとめたものです。

## 1. e-Gov 公式「公文書ビューア」との比較

| 比較項目 | e-Gov 公式「公文書ビューア」（2026年3月公開） | `sorane-xml` 公文書ビューア |
| --- | --- | --- |
| 処理方式 | ブラウザから e-Gov サーバへ XML/XSL を送信し、サーバ側で変換 | **100% クライアント完結（Pure Rust + WebAssembly）**。ファイルは外部送信されない |
| 入力操作 | ZIP 解凍後に XML と XSL を複数選択して送信 | **ZIP 直接投入（入れ子 ZIP 対応）**、**XML+XSL 複数選択**、**解凍済みフォルダ選択・ドロップ**のすべてに対応 |
| ポップアップ制御 | 複数文書を別タブで開くためポップアップブロック解除が必要 | 単一画面のプルダウン切替＋鑑 XML からのインパッケージ遷移（ポップアップ不要） |
| 電子署名検証 | 別の「署名検証」ページへ再アップロードが必要 | **閲覧と同時にワンストップ検証**（XMLDSig / XAdES-B/T/C/XL/A / e-Gov ZIP / PDF PAdES `/DSS`） |
| 長期署名（LTV） | 別途検証ツールが必要 | XAdES `<CertificateValues>` / `<RevocationValues>` / `<ArchiveTimeStamp>` および PDF `/DSS` をオフライン抽出して時刻・失効を評価 |
| セキュリティ検査・無害化 | 変換のみ | 文書と添付ファイルの静的監査、CDR による再構築（SARIF / JSON 出力） |
| 閉域網（LGWAN）・オフライン | インターネット接続・サーバ稼働が前提 | 単一 `viewer.html` を端末に置くだけで完全オフライン動作（`connect-src 'none'`） |
| 印刷・PDF 保存 | ブラウザ標準印刷に依存 | **A4 自動調整（縦/横の自動判定＋幅に応じた縮小）**、A4 縦/横固定、原寸を選択可能 |
| 大容量 XML 対応 | サーバ側制約に依存 | 署名検証上限 **16 MiB**（C14N 32 MiB、e-Gov ZIP 64 MiB、PDF 32 MiB） |

## 2. XSLT 1.0 互換性マトリクス（日本の行政様式向け）

`sorane-xml` の Pure Rust XSLT 1.0 エンジン（`PureRustXslt1Engine`）は、日本の公文書様式で頻出する以下の構文を自動テスト（`crates/sorane-xml/tests/egov_official_xslt_compat.rs`・`xslt_realworld_corpus.rs`）で継続検証しています。

| 様式・パターン | 主な使用機能 | 対応状況 | テスト根拠 |
| --- | --- | --- | --- |
| 日本年金機構（社会保険通知書等） | `Shift_JIS` / `CP932`、`xsl:key` / `key()`、`document('')` 内部コード表参照、`format-number()`、`substring()`、`<pre>` 固定幅折り返し補正、Quirks モード維持 | 対応済み | `jps_shift_jis_form_with_key_document_self_format_number_and_pre_wrap` |
| ハローワーク（雇用保険通知書等） | `msxsl:node-set()` / `exsl:node-set()`、`xsl:sort`、`translate()` 全角半角正規化 | 対応済み | `hellowork_msxsl_and_exsl_node_set_with_translate_renders_cleanly` |
| e-Gov 公文書鑑（`DOC`）＋入れ子 ZIP | `DOC` / `FRONT` / `BODY` 鑑構造、入れ子 ZIP 展開、添付リンクの `data-sorane-package-href` 書き換え | 対応済み | `egov_cover_nested_zip_and_include_traversal_protection` |
| 複数スタイルシート構成 | `xsl:include` / `xsl:import`、テンプレート優先度、`xsl:apply-imports`、パストラバーサル（`../`）遮断 | 対応済み | `egov_cover_nested_zip_and_include_traversal_protection` / `xslt_sandbox_hardening.rs` |
| 法務省・商業登記・国税・地方税 | e-Tax / eLTAX / 登記事項 XML・XSLT・独自スタイルシート | 対応済み | `realworld_egov_and_moj_form_xsl_renders_cleanly_through_sandbox` |
| セキュリティ防御 | 変換時の外部通信の制限、リンクの検査、ステップ数・再帰・出力バイトの上限 | 対応済み | `xslt_sandbox_hardening.rs` |

## 3. 長期署名（XAdES / PAdES-LTV）検証マトリクス

| 形式・プロファイル | 検出対象 | オフライン検証動作 |
| --- | --- | --- |
| XAdES-B / XAdES-T / XAdES-C | `SignedProperties`、`SigningCertificateV2`、`SignatureTimeStamp`、`Complete*Refs` | 署名値・参照ダイジェスト・署名者証明書結合・RFC 3161 タイムスタンプ印影を検証 |
| XAdES-XL / XAdES-A | `CertificateValues`、`RevocationValues`（`CRLValues` / `OCSPValues`）、`TimeStampValidationData`、`ArchiveTimeStamp`（v1.3.2 / v1.4.1） | 内包証明書・CRL・OCSP をサイズ・件数上限付きで抽出し、`CertificateValidator` / `TimestampValidator` に供給して暗号学的に検証 |
| PAdES-B / PAdES-T | `ETSI.CAdES.detached` / `adbe.pkcs7.detached`、CMS 署名タイムスタンプ、`ETSI.RFC3161` 文書タイムスタンプ | ByteRange・Contents バインディング・改訂範囲（`CurrentRevision` / `EarlierRevision`）を検証 |
| PAdES-LT / PAdES-LTA | カタログ `/DSS`（`/Certs`・`/CRLs`・`/OCSPs`・`/VRI`）＋文書タイムスタンプ | `/DSS` ストリームを上限付きで抽出し、外部 CRL 未指定でも署名時点の失効検証（`RevocationStatus::Good` / `Revoked`）をオフライン完了 |

## 4. Strict-CSP 配備（政府クラウド / ISMAP ポータル向け）

政府共通プラットフォームや ISMAP 準拠ポータルなど、`'unsafe-inline'` を禁止する厳格な CSP 環境では、分割配備ビルドを使用します。

### 4.1 ビルドコマンド

```bash
# Strict-CSP 分割ビルド（'unsafe-inline' ゼロ・SRI sha384 付き）
crates/sorane-xml/wasm/viewer/build.sh --strict-csp target/viewer-strict

# 同一オリジンの失効情報（CRL/OCSP）プロキシを有効にする場合（任意）
crates/sorane-xml/wasm/viewer/build.sh --strict-csp --revocation-proxy /api/revocation target/viewer-portal
```

出力ディレクトリには以下が生成されます。

- `index.html`（`data-viewer-mode="strict-csp"`、`<link>` / `<script>` に `integrity="sha384-..."` 付与）
- `viewer.css`、`viewer.mjs`、`worker.js`、`sorane_xml.js`、`sorane_xml_bg.wasm`
- `public-trust.json`、`licenses.txt`、`manifest.json`、`SHA256SUMS.txt`

一般閲覧用には、連携オプションを付けずに生成した `target/viewer-strict` を使います。`manifest.json` の `webmcp` は `false`、プロキシ、フォント、様式カタログ、監査送信、埋め込み先に関する設定はすべて `null` です。ブラウザのエージェントに文書内容の読み取りを許可する場合は、[連携版のビルド方法](gov-xml-guide.md#webmcp-browser-agent-tools)に従い、配布先を分けます。

文書内のウェブリンクを選ぶと、ビューアが宛先を表示します。利用者が確認してから別タブで開きます。ZIP 内の文書や添付 PDF もビューア内で切り替えて表示します。原本 PDF の保存は「詳細」パネル内の「無害化（CDR）・エクスポート」から行えます。直接描画できない PDF の場合のみ、画面中央に別タブ表示・原本保存の案内を表示します。

### 4.2 静的配信の HTTP レスポンスヘッダ

以下は専用の配信元で、ページを単独で開く場合の例です。ログイン用の Cookie を共有せず、版ごとにファイル一式を配置し、切り替え前に `SHA256SUMS.txt` と承認済みの配布記録を照合します。`public-trust.json` は配布時に整形し直さず、ビルド時のバイト列を保ちます。

**画面用の応答**（`index.html`）

```http
Content-Security-Policy: default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'self'; style-src 'self' blob:; font-src data:; img-src data:; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

**処理用の応答**（`worker.js`）

```http
Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'none'; base-uri 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Resource-Policy: same-origin
```

[`frame-ancestors`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors) は HTTP 応答ヘッダで設定します。別のページへの埋め込みが必要な場合だけ、許可する親のオリジンを明示し、ビルドの `--embed-parent-origin` と合わせます。[Worker の CSP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy#csp_in_workers) は `worker.js` の応答に設定します。JavaScript は `text/javascript`、Wasm は `application/wasm` で配信します。

### 4.3 任意・同一オリジン失効情報プロキシ API 契約

単一ファイル版 `viewer.html` は `connect-src 'none'` を設定し、文書の処理にネットワーク接続を必要としません。確認後に別タブで開くリンク先への通信は別途発生します。ポータル配備で最新 CRL/OCSP のオンライン取得を提供したい場合のみ、`--revocation-proxy /api/revocation` を指定します。

- ビューアは `url.origin === window.location.origin` を厳格に検証し、クロスオリジン URL は無視します。
- 利用者が「ポータル経由で最新の失効情報（CRL/OCSP）を取得」ボタンを押した場合のみ、文書本体ではなく証明書の SHA-256 フィンガープリントのみを送信します。
- **リクエスト**: `POST /api/revocation` (`Content-Type: application/json`)
  ```json
  { "certificates_sha256": ["<lowercase-hex-sha256>"] }
  ```
- **レスポンス**: `200 OK` (`Content-Type: application/json`)
  ```json
  { "crls": ["<base64-der-crl>"], "ocsp_responses": ["<base64-der-ocsp>"] }
  ```
- 返却された CRL / OCSP は必ずクライアント側 Rust エンジンで署名・発行者・有効期限を暗号学的に検証するため、プロキシが改ざん応答を返しても信頼判定を偽装できません。

## 5. アクセシビリティ適合チェックリスト（JIS X 8341-3:2016 AA / WCAG 2.1 AA）

デジタル庁デザインシステム（DADS v2）トークンに基づき、以下の項目を実装・検証しています。

| 達成基準 | 実装内容 |
| --- | --- |
| 1.4.3 コントラスト（最低限） | DADS v2 カラートークン（`--color-key-900: #0017c1` 等）により本文・ボタン・ステータスチップで 4.5:1 以上を確保 |
| 1.4.1 色の使用 | 検証ステータス（正常・注意・失敗）を色だけでなく SVG アイコン形状と明示テキスト（「詳細」「問題点の表示」）で区別 |
| 2.1.1 キーボード / 2.4.7 フォーカスの可視化 | 全ボタン・入力・詳細パネルの Esc 閉じ＋フォーカス復帰（`#toggle-details`）、DADS 準拠の黒＋黄二重フォーカスリング |
| 2.4.1 ブロックスキップ | ページ先頭に「本文へスキップ」（`.skip-link` → `#drop-zone`）を配置 |
| 2.3.3 / モーション低減 | `@media (prefers-reduced-motion: reduce)` でトランジション・アニメーションを無効化 |
| 高コントラストモード | `@media (forced-colors: active)` でボタン・フォーカス・バッジ・アラートの枠線とシステムカラーを明示 |
| 4.1.3 ステータスメッセージ | `#status`（`role="status" aria-live="polite"`）および `#disarm-result` / `#revocation-proxy-status` で支援技術へ進捗を通知 |

## 6. 信頼アンカー・SBOM・サプライチェーン運用ガバナンス

1. **信頼アンカー更新管理**: [`sorane-dev/trust`](https://github.com/sorane-dev/trust) の `assets/trust_anchors/public-documents.json` で管理される各証明書は公式配布 URL・公表フィンガープリント URL・SHA-256 と紐付けて管理され、ビルド時に自動検証されます。
2. **SBOM（CycloneDX 1.6 JSON）生成**: `node scripts/generate-sbom.mjs --package sorane-xml --features local-viewer --target wasm32-unknown-unknown target/sorane-xml.cdx.json` により、公文書ビューアの実依存クレート（`sorane-mark` 等の無関係なワークスペース依存を除外）とライセンス一覧をゼロ外部依存で生成し、GitHub Release に自動添付します。
3. **配布物完全性検証**: リリース成果物（バイナリ、`viewer.html`、Strict-CSP アーカイブ、SBOM）はすべて `SHA256SUMS.txt` と併せて公開され、脆弱性報告窓口および対応方針は [`SECURITY.md`](../SECURITY.md) に定めています。
