---
title: soraneXML アーキテクチャ・セキュリティ設計書（Design Doc）
description: sorane-xml が依存する Pure Rust パーサー・暗号エコシステムの構成、クリーンルーム XSLT 1.0 エンジンの内部設計、および Xalan-J・Xerces・libxml2/libxslt 等と比較した構造的安全性と多層防御の整理。
lang: ja
section: Guides
---

# soraneXML アーキテクチャ・セキュリティ設計書（Design Doc）

本書は、`sorane-xml`（Rust クレート / CLI / `@sorane/xml` WebAssembly / 公文書ビューア）がどのようなパーサーやエコシステムの上に成り立っているのか、また **Xalan-J（Java）** や **`libxml2` / `libxslt`（C）** といった従来型の汎用 XML/XSLT 処理系と比べて**なぜ・どのように安全なのか**を設計原則と実装根拠（定数・モジュール）に沿って整理した設計ドキュメントです。

---

## 1. 背景と設計原則

日本の公文書（e-Gov・e-Tax・eLTAX・法務局・マイナポータル等）や国際標準 XML（ISO 20022・UBL/Peppol・FHIR・XBRL 等）の閲覧・検証は、歴史的に以下のリスクを抱えてきました。

- サーバ側で汎用 XML/XSLT エンジン（Xalan-J / Xerces / `libxml2` / `libxslt` 等）に未検証の入力を直接渡す構成による **RCE（任意コード実行）・XXE・SSRF・メモリ破壊**。
- マイナンバーや納税・社会保険情報などの機微な公文書原本を、変換のためだけに外部サーバへアップロードする必要がある運用上のリスク。
- 変換後の HTML に含まれるスクリプトや mXSS 誘発要素によるブラウザ側での二次被害。

`sorane-xml` はこれらに対し、以下の 4 つの原則で設計されています。

1. **能力の構造的排除（Capability-less by Design）**
   危険な機能（ホスト言語呼び出し・OS コマンド実行・外部ネットワーク取得・ファイルシステム参照・外部 DTD 展開）を「設定で塞ぐ」のではなく、**そもそもエンジンにその能力を実装しない**。
2. **100% Pure Rust・ゼロ `unsafe`・最小サプライチェーン**
   C/C++ ネイティブライブラリ（`libxml2`, `libxslt`, `OpenSSL`, `zlib` 等）や JVM ランタイムに一切依存せず、クレート内 `unsafe` コードを持たない Pure Rust で完結させる。
3. **全レイヤの定量バウンディング（Bounded Processing）**
   XML・XSLT・ZIP・PDF・ASN.1/CMS・証明書パスのすべてに明示的なサイズ・件数・深さ・ステップ数の上限を組み込み、リソース枯渇攻撃（DoS）を設計段階で封じる。
4. **クライアント完結サンドボックス＋多層防御（Defense-in-Depth）**
   処理全体を WebAssembly としてブラウザの Web Worker（ファイルシステムもネットワーク権限も持たない環境）で完結させ、変換結果も専用 HTML サニタイザ＋`<iframe sandbox>`＋Strict-CSP で多層隔離する。

---

## 2. アーキテクチャ全体像と依存エコシステム

```mermaid
flowchart TD
    Input["未検証入力<br/>(XML / XSL / ZIP / PDF)"]
    subgraph Wasm["Pure Rust + WebAssembly (Web Worker / unsafe 0件)"]
        Audit["静的セキュリティ監査<br/>src/security_audit/"]
        Decode["文字コード判定・復号<br/>encoding_rs (UTF-8/16, CP932, EUC-JP, ISO-2022-JP)"]
        XmlParse["XML 1.0 パース (allow_dtd=false)<br/>roxmltree + src/xml_util.rs"]
        ZipRead["有界 ZIP 展開<br/>miniz_oxide + src/zip.rs"]
        PdfCore["PDF 解析・Pure-Rust SVG 描画<br/>lopdf + src/pdf/"]
        Xslt["クリーンルーム XSLT 1.0 / XPath 1.0<br/>src/xslt/ (メモリ内 ResourceResolver)"]
        Sig["電子署名・PKI 検証<br/>bergshamra + RustCrypto + certval"]
        Sanitize["HTML サニタイザ / CDR 無害化<br/>src/sandbox.rs + src/disarm/"]
    end
    Frame["表示隔離<br/>&lt;iframe sandbox&gt; + Strict-CSP"]

    Input --> Audit
    Input --> ZipRead
    Input --> PdfCore
    Input --> Decode --> XmlParse
    ZipRead --> Decode
    XmlParse --> Xslt --> Sanitize --> Frame
    XmlParse --> Sig
    PdfCore --> Sig
    PdfCore --> Frame
```

### レイヤ別の採用クレートと役割

依存クレートは [`crates/sorane-xml/Cargo.toml`](../crates/sorane-xml/Cargo.toml) で feature ごとに分離されており、最小構成（`default-features = false`）では XML 監査・パースのみを極小依存で利用できます。

| レイヤ | 採用クレート / 実装 | 役割と選定理由 |
| --- | --- | --- |
| **XML パース** | `roxmltree` + `encoding_rs`（Mozilla 製） | 読み取り専用・ゼロコピー指向の Pure Rust XML 1.0 パーサー（`src/xml_util.rs`）。外部 DTD 取得機能自体を持たず、ノード数上限（`nodes_limit`）をネイティブに強制可能。日本の行政 XML で頻出する `Shift_JIS` / `CP932` / `EUC-JP` / `ISO-2022-JP` / `UTF-16` は `encoding_rs` で安全に復号し、`UTF-7` 等の危険なエンコーディングは拒否する。 |
| **XSLT 1.0 / XPath 1.0** | **クリーンルーム独自実装**（`src/xslt/`） | `libxslt` や `Xalan` をラップせず、XPath の字句解析・構文解析・評価器（`src/xslt/xpath/`）、スタイルシートコンパイラ・実行ランタイム（`src/xslt/engine/`）、HTML/XML/Text シリアライザ（`src/xslt/serialize.rs`）を Pure Rust で実装（`PureRustXslt1Engine`）。 |
| **電子署名・C14N・PKI** | `bergshamra-c14n` / `bergshamra-xml` + **RustCrypto**（`rsa`, `sha2`, `sha3`, `der`, `x509-cert`, `cms`, `pem-rfc7468`, `ml-dsa`, `slh-dsa`）+ `certval` | XML 正規化（C14N 1.0/1.1・Exclusive C14N）、XMLDSig/XAdES（B/T/C/XL/A）、RFC 3161 タイムスタンプ、PAdES（`/DSS` 含む）、X.509 パス・失効検証（CRL/OCSP）、および耐量子署名（ML-DSA-65 / SLH-DSA）を OpenSSL なしで Pure Rust 完結。 |
| **ZIP アーカイブ** | `miniz_oxide` + `src/zip.rs` | Pure Rust の DEFLATE 展開器の上に、Zip-Slip（パストラバーサル）拒否・入れ子 ZIP 対応・展開サイズ上限を強制する独自リーダーを構築。 |
| **PDF 解析・描画** | `lopdf` + `src/pdf/` | Pure Rust の PDF オブジェクトパーサー `lopdf` の上に、ブラウザ PDF プラグインや外部フォントに依存しない Pure-Rust ベクター/SVG ページ描画と PAdES 検証・CDR 無害化を実装。 |
| **出力隔離・CDR** | `src/sandbox.rs` + `src/disarm/` | XSLT 生成 HTML のサニタイズ（XSS/mXSS 対策・Quirks モード保持）、および XML・SVG・ZIP・PDF の再構築無害化（CDR）を内蔵。 |
| **WebAssembly 橋渡し** | `wasm-bindgen` + `js-sys` | ブラウザの Web Worker 内で動作する Wasm モジュールを生成。単一 HTML オフライン版（`viewer.html`）と Strict-CSP 分割配備版（`viewer-strict`）の両方をビルド可能。 |

---

## 3. Xalan-J・Xerces・`libxml2`/`libxslt` との安全性比較

従来の代表的な XML/XSLT 処理系と `sorane-xml` の攻撃面（Attack Surface）を比較すると、以下の通り構造的な差があります。

| 脅威カテゴリ | Xalan-J + Xerces（Java / JVM） | `libxml2` / `libxslt`（C） | `sorane-xml`（Pure Rust + Wasm） |
| --- | --- | --- | --- |
| **拡張関数・コード生成による RCE** | Java 拡張関数（`xalan/java` 経由の `Runtime.exec` 等）や XSLTC バイトコード生成が存在。設定漏れや CVE（例: CVE-2022-34169）が即 RCE に直結 | EXSLT 拡張やホスト側コールバック登録次第で危険化 | **能力自体が存在しない**。ホスト呼び出し・リフレクション・動的コード生成なし |
| **XXE / 外部 DTD / Billion Laughs** | Xerces のデフォルト設定や複数ファクトリ間の設定不備で頻発 | パーサーオプション（`XML_PARSE_NOENT` / `NONET` 等）の指定漏れで発生 | **`roxmltree` を常に `allow_dtd: false` で実行**。外部取得・内部 DTD サブセットを遮断 |
| **XSLT 経由の SSRF・ローカルファイル読取** | `document('http://...')` や `file://`、`xsl:include` の URI 解決を明示的に無効化しないと危険 | `document()` や `xsl:include` がネットワーク・FS を参照し得る | **外部 `document()` は常に無効**（同一文書内 `document('')` のみ対応）。`xsl:include`/`import` はメモリ内 `ResourceResolver`＋相対パス正規化のみで FS/HTTP 不可 |
| **メモリ安全性（BOF / UAF 等）** | JVM により原則メモリ安全 | C 実装のため長年にわたりヒープ破壊・UAF 系 CVE が継続発生 | **Pure Rust（`unsafe` 0 件）＋ Wasm 線形メモリ**でメモリ破壊を構造的に排除 |
| **DoS（無限再帰・CPU/メモリ枯渇）** | 外部からのスレッド監視・タイムアウト・ヒープ制限が別途必要 | 一部上限はあるが XSLT ステップ数制御は限定的 | **全レイヤに標準ハードリミット内蔵**（XML バイト/ノード/深さ、XSLT 深さ/ステップ/出力、ZIP/PDF/ASN.1 上限） |
| **出力 HTML の XSS / mXSS** | 変換器は生の HTML を返すだけで別途サニタイザが必要 | 変換器は生の HTML を返すだけで別途サニタイザが必要 | **`src/sandbox.rs` による専用サニタイザ＋`<iframe sandbox>`＋Strict-CSP を統合** |
| **実行境界・情報漏洩リスク** | サーバ側 JVM 実行が多く、侵害時にサーバ権限・社内網・他利用者の機密文書へ波及 | サーバ側プロセス実行が多く、侵害時の影響範囲が大きい | **クライアント側 Wasm + Web Worker で完結**。原本をサーバへ送信せず、仮に未知バグがあってもサーバ侵害や横展開が起きない |

### なぜ「設定で塞ぐ」アプローチでは不十分なのか

Xalan-J や Xerces でも、`FEATURE_SECURE_PROCESSING` や `disallow-doctype-decl` などのプロパティを正しく組み合わせれば多くの攻撃を防げます。しかし実運用では以下の課題が繰り返されてきました。

- `DocumentBuilderFactory`・`SAXParserFactory`・`TransformerFactory`・`SchemaFactory` など API ごとに別々のフラグ設定が必要で、1 箇所でも漏れると XXE や SSRF が復活する。
- Java ランタイムや依存ライブラリのバージョン差異により、特定のセキュリティフラグが無視される・別経路でバイパスされる事例が繰り返し発生している。
- そもそも「強力な汎用機能（Java クラス呼び出し、外部 URL 取得、任意ファイル読取）」が実装内に残っている限り、パーサーやコンパイラのバグが RCE に昇格するリスクを消せない。

`sorane-xml` は **「最初から機能が存在しない（Zero Capability）」＋「デフォルト安全（Secure by Default）」** を取ることで、利用側の設定ミスによって安全性が崩壊する構造そのものを断ち切っています。

---

## 4. 多層防御（Defense-in-Depth）の実装と定量リミット

`sorane-xml` は単一の防御層に頼らず、入力から表示までを 5 段階で防御します。

### 第 1 層：静的セキュリティ監査（`src/security_audit/`）
パースや変換に先立ち（または並行して）、XXE・内部 DTD・XInclude・危険な XSLT 拡張要素・外部 `document()`・XSW（XML Signature Wrapping）・Zip-Slip・PDF の `/JavaScript` / `/Launch` / `/URI` アクションなどを構造化レポート（JSON / SARIF）として検出します。

### 第 2 層：有界パーシング・エンコーディング検証（`src/xml_util.rs`, `src/zip.rs`, `src/pdf/mod.rs`）
- **XML（`src/xml_util.rs`）**:
  - 最大サイズ `DEFAULT_MAX_XML_BYTES`: **16 MiB**（PLATEAU ストリーミング解析のみ専用上限 128 MiB）
  - 最大ノード数 `DEFAULT_MAX_XML_NODES`: **65,536**
  - 最大ネスト深さ `DEFAULT_MAX_XML_DEPTH`: **128**
  - `ParsingOptions { allow_dtd: false, nodes_limit }` を常に適用。`DoctypePolicy::StripExternal`（外部のみの `<!DOCTYPE>` を除去し内部サブセット `[` は拒否）または `DoctypePolicy::RejectAll`（全 `<!DOCTYPE>` 拒否）を選択可能。
  - `UTF-7` などブラウザ／パーサー間で解釈差を生む危険なエンコーディングを拒否。
- **ZIP（`src/zip.rs`）**:
  - 最大エントリ数 `MAX_ZIP_ENTRIES`: **256**
  - 単一エントリ展開上限 `MAX_ENTRY_BYTES`: **16 MiB**
  - 合計展開上限 `MAX_TOTAL_BYTES`: **64 MiB**
  - 絶対パス・`..`・制御文字を含むエントリパス（Zip-Slip）を拒否。
- **PDF（`src/pdf/mod.rs`, `src/signature/pdf.rs`）**:
  - 入力上限 `MAX_PDF_INSPECT_BYTES` / `MAX_PDF_SIGNATURE_INPUT_BYTES`: **32 MiB**
  - ストリーム展開上限 `MAX_PDF_STREAM_BYTES`: **24 MiB**（署名検証時 **16 MiB**）
  - 埋込ファイル数上限 `MAX_EMBEDDED_FILES`: **32**、署名数上限 `MAX_SIGNATURES`: **16**、ページ数上限 `MAX_PAGES`: **4,096**
- **電子署名・ASN.1 / PKI（`src/signature/`）**:
  - XML 署名入力上限 **16 MiB**、C14N 単一上限 **32 MiB** / 合計 **64 MiB**、参照数上限 **64**
  - CMS 上限 `MAX_CMS_BYTES`: **1 MiB**、ASN.1 深さ上限 `MAX_ASN1_DEPTH`: **32**、ASN.1 ノード数上限 **16,384**
  - 中間証明書上限 **8**、単一証明書上限 **64 KiB**、失効証跡上限 **16 MiB**

### 第 3 層：クリーンルーム XSLT 1.0 サンドボックス（`src/xslt/`）
- デフォルト制限（`XsltOptions`）:
  - 再帰・インクルード深さ `max_depth`: **64**
  - 命令評価ステップ `max_steps`: **200,000**
  - シリアライズ出力上限 `max_output_bytes`: **8 MiB**
  - 外部 `document()` 関数 `allow_document_fn`: **`false`**
- `xsl:include` / `xsl:import` は [`normalize_rel_path`](../crates/sorane-xml/src/xslt/mod.rs) で相対パスを正規化し、URI スキーム（`http:` / `https:` / `file:` / `data:` 等）・先頭 `/`・ルート外への `..` 脱出・制御文字を拒否したうえで、ホストが明示的に渡したメモリ内 `ResourceResolver`（ZIP 内エントリ等）からのみ読み込む。
- これらの防御は [`crates/sorane-xml/tests/xslt_sandbox_hardening.rs`](../crates/sorane-xml/tests/xslt_sandbox_hardening.rs) で継続的に回帰テストされている。

### 第 4 層：出力 HTML サニタイズ & CDR 無害化（`src/sandbox.rs`, `src/disarm/`）
- XSLT が出力した HTML から、能動コンテンツおよび mXSS（Mutation XSS）パーサー切替を引き起こすタグ群（`script`, `iframe`, `object`, `applet`, `noscript`, `template`, `foreignobject`, `math`, `svg`, `frame`, `frameset`, `portal`, `animate`, `set`, `handler`, `listener`, `noframes`, `noembed`, `xmp` 等）を内容ごと削除。
- `on*` イベントハンドラ、`javascript:` / `vbscript:` 等の危険 URL、外部画像参照を除去（安全なラスタ `data:image/*` のみオプション許可）。
- 外部システムや AI 連携向けに原本を無害化して再出力したい場合は、CDR モジュール（`disarm_xml` / `disarm_svg` / `disarm_zip` / `disarm_pdf`）がプロファイル（`gov_document` / `strict` / `ai_ingest`）に従ってファイル自体を再構築する。

### 第 5 層：ブラウザ実行隔離（`crates/sorane-xml/wasm/viewer/`）
- すべての解析・検証・変換は **Web Worker 内の Wasm** で実行し、UI スレッドと分離（タイムアウト時は Worker ごと強制終了可能）。
- 文書プレビューは `<iframe sandbox="allow-same-origin allow-modals">` に隔離して表示。
- 単一 HTML オフライン版（`viewer.html`）は `connect-src 'none'` でネットワーク通信を全面禁止。Strict-CSP 分割配備版（`viewer-strict`）は `'unsafe-inline'` ゼロ・SHA-384 SRI・`SHA256SUMS.txt`・`frame-ancestors 'none'` に対応し、ポータル連携時もハッシュ等のメタデータのみを送受信する設計としている。

---

## 5. トレードオフと非目標（Non-Goals）

安全性を最優先するため、`sorane-xml` は以下を意図的に**非目標**としています。

- **XSLT 2.0 / 3.0 のフル実装や汎用スクリプト拡張**: 日本の公文書様式（e-Gov・年金機構・ハローワーク・国税・法務省等）で実用される XSLT 1.0 + 主要拡張（`msxsl:node-set()` / `exsl:node-set()`、`xsl:key` / `key()`、`document('')`、`format-number()` 等）に注力し、攻撃面を広げる拡張機構は実装しない。
- **外部ネットワーク上の DTD / スキーマ / XSL の自動取得**: ネットワーク越しの自動解決は SSRF と情報漏洩の温床となるため行わない（ポータルで公式 XSL を補完したい場合は、管理者が SHA-384 で署名した静的カタログを同一オリジン配信する明示オプトイン方式を採用）。
- **C ライブラリ経由のフル機能 PDF レンダラ**: ブラウザ内蔵 PDF プラグインや C++ 製 PDF エンジンへの依存を避け、Pure Rust による軽量・安全な SVG ページ描画を基本とする（暗号化 PDF 等の非対応ファイルのみフォールバック案内を提供）。

---

## 6. 関連ドキュメント

- [`sorane-xml` 利用ガイド（一般・公文書 XML 対応）](gov-xml-guide.md)
- [e-Gov・行政ポータル向け公文書ビューア導入ガイド（Adoption Readiness）](egov-adoption-readiness.md)
- [改善ロードマップ & ブラウザ×サーバー連携アーキテクチャ設計（v0.14–v1.0）](roadmap-v0.14-v1.0.md)
- [v1.0 Stability & SemVer Policy](v1-stability-policy.md)
- [Security Policy & Supply-Chain Governance](../SECURITY.md)
