# ADR-003: 電子申請添付ファイル向け OOXML 処理基盤（`sorane-ooxml`）およびブラウザ→サーバー・レンダリング連携設計

- **ステータス**: Accepted（Phase 1〜3・JSON Schema・CLI・`viewer-strict`・OMML・DrawingML グラフ・ZIP 内 OOXML 添付・Lane C `ir-json` 実装完了）
- **対象リポジトリ**: `sorane-dev/xml`（将来的に `sorane-dev/ooxml` へ分離可能）
- **関連文書**: [ADR-001: 3クレート分割と独立リポジトリ化](adr-001-trust-pdf-workspace-split.md), [改善ロードマップ & ブラウザ×サーバー連携アーキテクチャ設計](roadmap-v0.14-v1.0.md), [Zero-Trust Two-Lane Document Ingestion](../examples/two-lane-ingestion/README.md)

---

## 1. 背景と動機（Context）

電子申請ポータル・自治体手続き・補助金申請等の実務では、申請データ本体（XML / JSON）に加え、申請者が作成した **OOXML 添付ファイル（`.docx` / `.xlsx` / `.pptx`）** や PDF・画像を受け付ける必要がある。従来、こうした添付ファイルの閲覧・印刷・無害化には商用サーバー変換製品（Antenna House OSDC 等）やヘッドレス LibreOffice が用いられてきたが、以下の課題がある。

1. **ライセンス・運用負荷**: サーバーコア数/台数課金、OS・ネイティブ依存ライブラリ（GCC / .NET / フォント / ヘッドレスプロセス管理）の保守コスト。
2. **攻撃面の広さ**: 未検証の Office 文書には VBA マクロ、外部テンプレート取得（SSRF / CVE-2017-0199 型）、DDE フィールド、OLE/ActiveX 埋込、XXE、Zip Slip / ZIP 爆弾、Excel の空セル爆弾（`XFD1048576` 書式設定等）といった脅威が含まれる。
3. **ブラウザ完結チェックとサーバー再検証の断絶**: 申請者ブラウザ側で提出前チェック・プレビューを行いつつ、サーバー側でも同一ロジックで再検証・保管できる純 Rust / Wasm 実装が存在しない。

一方、電子申請の添付ファイル処理では **旧バイナリ形式（`.doc`/`.xls`/`.ppt`）や MS Office と 1mm 単位で一致するページ分割（フルレンダリング）は不要** であり、求められるのは以下である。

- 安全なセキュリティ監査・受付ゲート（マクロ・暗号化・外部参照・DDE・OLE・XXE・変更履歴・非表示シートの検出）
- 情報の欠落なく安全に審査できる **Strict-CSP HTML5 / CSS Paged Media / SVG** への決定的変換、および未描画オブジェクト（EMF/WMF/OLE/SmartArt/数式未キャッシュ等）の明示
- 長期保存・印刷用 PDF 化が必要な場合の `sorane-typeset`（PDF/A-2b・PDF/UA-1）および `sorane-pdf`（PDF/A-3・PAdES）との連携
- 将来的な **ブラウザ側レンダリング結果のサーバー提供** をゼロトラストかつ安全に成立させるプロトコル基盤

---

## 2. 決定事項（Decision）

### 2.1 クレート配置と段階的分離（ADR-001 準拠）

[ADR-001](adr-001-trust-pdf-workspace-split.md) と同じ **2段階分離戦略** を採る。

- **Phase 1（本ワークスペース内での独立クレート新設）**
  - `crates/sorane-ooxml` をワークスペースメンバーとして新設する（`MIT OR Apache-2.0`、完全クリーンルーム実装。`AGPL-3.0-only` リポジトリからのコード流用は禁止）。
  - `sorane-xml` はオプショナル feature `ooxml`（デフォルト OFF）経由で `sorane-ooxml` に依存し、`GovDocument` IR 変換・PII スキャン連携・将来の CLI / Wasm ビューア統合を提供する。
- **Phase 2（成熟後の独立リポジトリ切り出し）**
  - 公開 API・JSON スキーマ・回帰コーパスが成熟した時点で、`sorane-dev/ooxml` へ切り出し crates.io 経由の依存へ移行する。

### 2.2 依存グラフと不変条件

```mermaid
flowchart TB
  ooxml["sorane-ooxml\n(OPC ZIP / OOXML Audit / Inspect / RenderEnvelope / HTML & SVG Renderer)"]
  xml["sorane-xml\n(optional feature: ooxml)"]
  typeset["sorane-typeset\n(別リポ: CSS Paged Media -> PDF/A・PDF/UA)"]
  pdf["sorane-pdf\n(別リポ: PDF Audit / SVG / PDF/A-3 / PAdES)"]

  xml -->|"optional: ooxml"| ooxml
  xml -->|"optional: pdf"| pdf
  ooxml -.->|"Strict-CSP HTML + @page CSS / SVG"| typeset
  typeset -.->|"生成済み PDF"| pdf
```

1. **`sorane-ooxml` は `sorane-xml`・`sorane-pdf`・`sorane-trust` のいずれにも逆依存しない**（`roxmltree` / `miniz_oxide` / `serde` / `sha2` / `hex` / `encoding_rs` 等の最小 Pure Rust 依存のみ）。
2. **`#![forbid(unsafe_code)]` および `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`** を厳守する。
3. **Sans-IO・`wasm32-unknown-unknown` 互換・決定論的出力**（`BTreeMap` による決定順序、現在時刻・乱数・OS フォント非依存）を保証する。
4. **明示的バジェット（Bounded Parsing）**: OPC エントリ数、単一エントリ解凍サイズ、累積解凍サイズ、XML ノード数、Excel のシートあたり行数・列数・総セル数、抽出テキスト文字数に明示的上限を設ける。

---

## 3. ブラウザ→サーバー・レンダリング結果提供プロトコル設計

将来的にブラウザ側 Wasm（またはビューア）で生成したレンダリング結果をサーバーへ提供する機能について、**すり替え攻撃（Split-View / Content Spoofing）** および **クライアント側サニタイズ回避による XSS / 悪性データ注入** を構造的に防ぐため、以下の設計を Phase 1 の時点から型契約（`RenderEnvelope`）として固定する。

### 3.1 3レーン保管モデル（Two-Lane Ingestion の拡張）

既存の [Two-Lane Ingestion](../examples/two-lane-ingestion/README.md)（Lane A: 原本 WORM / Lane B: 無害化業務 IR）に **Lane C（Presentation / Render Store）** を追加する。

- **Lane A（原本証跡 — WORM）**: 申請者が提出した原本バイト列を改変せず `input_sha256` キーで保全。
- **Lane B（業務データ — Clean IR）**: サーバー側で監査・構造抽出したメタデータ・テキスト・診断情報のみを DB / 検索 / AI へ投入。
- **Lane C（表示キャッシュ・提出レンダリング — Presentation Store）**: レンダリング結果（優先順: ① Strict-CSP HTML / SVG → ② サムネイル PNG/WebP → ③ `sorane-typeset` PDF/A）を **`RenderEnvelope`** と **`RenderTrustState`** 付きで保管。

### 3.2 `RenderEnvelope` と 3 つの信頼モード（`CODE-RUST-04` 準拠）

出力の暗号学的整合性（SHA-256）と信頼状態（`trust_state`）は決して単一の真偽値に潰さず分離する。

| モード | `RenderTrustState` | 想定ユースケース | サーバー側の必須処理 |
| :--- | :--- | :--- | :--- |
| **モード A（主軸）: 申請者提出 ＋ サーバー決定論的再検証** | `client_supplied` → 検証成功後に `server_verified`（不一致は `verification_mismatch` で審査ブロック） | 申請者ブラウザが原本（Lane A）＋ Pure Rust Wasm 出力（Strict-CSP HTML / SVG / IR）＋ `RenderEnvelope` を送信 | 1. 受信時に必ずサーバー側サニタイズ（HTML/SVG CDR）を再適用（クライアント無条件信頼禁止）<br>2. 同期または非同期ワーカー（同一 Rust/Wasm エンジン・同一オプション）が原本から再レンダリングし、`input_sha256`・`output.sha256`・再計算ハッシュの一致を検証 |
| **モード B: 認証済み職員ブラウザのキャッシュ登録** | `staff_cached` | 申請者は原本のみ提出。初回閲覧した認証済み職員ブラウザが生成した HTML/SVG や Canvas サムネイル（PNG/WebP）をキャッシュ登録 | 職員権限検証 ＋ HTML/SVG サニタイズ（ラスタ画像は必ず再エンコード）＋ `input_sha256` 紐付け |
| **モード C: 「見たまま提出」申請者署名正本** | `applicant_signed_render` | 申請者がブラウザでレンダリング結果（HTML/SVG または将来的に `sorane-typeset` Wasm PDF/A）を目視確認し、レンダリング結果自体へ確定同意／電子署名（WebCrypto PAdES 等） | 署名済みレンダリング結果を Lane A の正本として受理し、元 Office ファイルは参考添付扱い |

### 3.3 決定論性の境界と出力形式の優先順

1. **優先 1（決定論的 — モード A 主対象）**: `sorane-ooxml` が生成する **Strict-CSP HTML5（`@page` CSS 付）**、**Strict-CSP SVG**、および **構造化 IR JSON**。OS・フォント非依存のためサーバー再検証で SHA-256 完全一致が成立する。
2. **優先 2（非決定論的または環境依存 — モード B/C 中心）**: ブラウザ Canvas 等で生成した **サムネイル画像（PNG/WebP）**。`deterministic: false` を明記し、サーバー側で必ず再エンコードする。
3. **優先 3（将来拡張）**: `sorane-typeset` Wasm による **PDF/A** 出力。フォントバンドル（SHA-384 固定）と決定論的組版条件を共有することでモード A・モード C の双方へ展開可能。

### 3.4 Embeddable Viewer SDK（将来拡張）の `postMessage` 契約

`viewer-strict` の Embeddable SDK（[roadmap-v0.14-v1.0.md](roadmap-v0.14-v1.0.md)）へ以下を追加予定：

- **親 → ビューア**: `sorane:export-render`（`{ format: "strict-csp-html" | "strict-csp-svg" | "ir-json", include_envelope: true }`）
- **ビューア → 親**: `sorane:render-exported`（`{ envelope: RenderEnvelope, payload: ArrayBuffer }`）

---

## 4. 段階的実装ロードマップ

| Phase | 対象範囲 | 完了条件 |
| :--- | :--- | :--- |
| **Phase 1（今回着手）** | **OPC 基盤 ＋ OOXML セキュリティ監査 ＋ 構造・テキスト・メディア抽出 ＋ `RenderEnvelope` 契約** | ・CFB 暗号化 OOXML（`EncryptedPackage`）と通常 OPC ZIP の識別<br>・Zip Slip / 重複エントリ / ZIP 爆弾 / CRC32 検証<br>・VBA マクロ / 外部リレーション（テンプレート・外部リンク・OLE・ハイパーリンク区別）/ DDE / ActiveX / 内包 XML の XXE・DTD・XInclude 検出<br>・変更履歴 / コメント / 非表示シート・行列 / 非表示スライド / EMF・WMF・VML の診断検出<br>・DOCX / XLSX（空セル上限付）/ PPTX のメタデータ・本文・シート/スライド要約・メディア実体スニッフ抽出<br>・`RenderEnvelope` 型およびモード A 決定論的照合ヘルパ<br>・`sorane-xml` optional feature `ooxml`（`GovDocument` IR 変換） |
| **Phase 2** | **DOCX / XLSX → Strict-CSP HTML5 + CSS Paged Media レンダラ** | ・スタイル継承・表（結合/罫線/背景）・埋込安全画像・未描画プレースホルダ出力<br>・`sorane-typeset` 経由での PDF/A 出力確認、モード A のブラウザ↔サーバー同一ハッシュ E2E テスト |
| **Phase 3** | **PPTX → Strict-CSP SVG レンダラ ＋ ビューア / SDK 統合** | ・スライド固定 `viewBox` SVG・主要 DrawingML 図形/基本グラフ・OMML→MathML<br>・`viewer-strict` / Embeddable SDK `sorane:export-render` 連携および Two-Lane + Lane C リファレンスサーバー |

---

## 5. セキュリティ不変条件（チェックリスト）

- **クライアント提出レンダリング結果の無条件信頼禁止**: サーバーは `RenderEnvelope` の `audit_summary` やサニタイズ済み主張を信頼せず、必ずサーバー側サニタイズ（およびモード A では原本からの再レンダリング・ハッシュ一致検証）を行う。
- **未描画要素の沈黙禁止**: EMF/WMF/VML/OLE/SmartArt/未キャッシュ数式セル等が存在する場合、審査員の見落としを防ぐため必ず `unrendered_objects` および出力内プレースホルダとして明示する。
- **暗号化 OOXML の明示的拒否**: パスワード保護された CFB `EncryptedPackage` は壊れた ZIP と誤認せず `OoxmlError::EncryptedPackage` / `OoxmlFindingCode::EncryptedOoxml` として報告し、電子申請ゲートで申請者へ解除を案内できるようにする。
- **汎用 ZIP CDR との責務分離**: OOXML 原本を再パック配布するのではなく、原本は Lane A に保全し、閲覧・庁内持ち込みには無害化済み表現（Lane B IR / Lane C HTML・SVG・PDF/A）を用いる。
