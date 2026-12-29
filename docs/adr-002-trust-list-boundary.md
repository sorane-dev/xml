# ADR-002: ETSI トラストリスト（TSL / LOTL）における `sorane-trust` と `sorane-xml` の責務境界

- **ステータス**: Accepted
- **対象リポジトリ**: `sorane-dev/trust`, `sorane-dev/xml`
- **関連文書**: [ADR-001: 3クレート分割と独立リポジトリ化](adr-001-trust-pdf-workspace-split.md)

---

## 1. 背景（Context）

ETSI TS 119 612 のトラストリスト（`<TrustServiceStatusList>` / TSL・LOTL）は、**XML スキーマ** と **PKI トラストアンカー配信・XAdES 署名検証** の両方に跨がる規格である。また eIDAS 2.0 以降では、XML 形式の ETSI TS 119 612 に加えて JSON/JAdES 形式の ETSI TS 119 602（LoTE: List of Trusted Entities）も併存する。

一方で [ADR-001](adr-001-trust-pdf-workspace-split.md) の不変条件 1 により、**`sorane-trust` は XML（`roxmltree` / `bergshamra-*`）にも PDF（`lopdf`）にも一切依存してはならない**。

---

## 2. 決定事項（Decision）

トラストリストの責務を **フォーマット非依存のトラストモデル（`sorane-trust`）** と **XML 構文解析・XAdES 検証・IR 変換（`sorane-xml`）** に明確に分離する。

```mermaid
flowchart LR
  tslXml["ETSI TS 119 612 XML\n(TSL / LOTL)"] --> xml["sorane-xml\nformats::etsi_trust"]
  loteJson["ETSI TS 119 602 JSON\n(将来の LoTE 等)"] --> jsonConsumer["JSON / JAdES パーサ"]
  xml -->|"XAdES 検証 (Enveloped XMLDSig)\n+ DER 証明書抽出 / GovDocument IR"| trust["sorane-trust\ntrust_list::TrustListSnapshot\npki::CertificateValidationOptions"]
  jsonConsumer -->|"JAdES 検証 + DER 抽出"| trust
```

### 各クレートの責務

| クレート | 担う責務 | 担わない責務 |
| --- | --- | --- |
| **`sorane-trust`** | フォーマット非依存の `trust_list` モデル（`TrustListSnapshot`, `TrustServiceRecord`, `TrustServiceCategory`, `TrustServiceState`, `TrustListPointer`）、ETSI サービス種別・ステータス URI 正規化、有効（active）CA / TSA 証明書の DER 抽出、`CertificateValidationOptions` 生成 | XML パース（`roxmltree`）、XAdES 署名検証、HTML/Markdown 帳票化 |
| **`sorane-xml`** | ETSI TS 119 612 XML（`<TrustServiceStatusList>`）および ETSI ASiC-E/S XML（`<XAdESSignatures>`, `<ASiCManifest>`）の検出・解析・`GovDocument` IR 生成、内蔵 `<X509Certificate>` の `sorane_trust::parse_x509_base64` 検査、Enveloped XAdES 署名検証、型付き抽出（`EtsiTrustList` / `granted_ca_ders()` / `granted_tsa_ders()`） | ネットワーク取得（Sans-IO 維持）、汎用 PKI パス検証アルゴリズムの再実装 |

---

## 3. リリース互換性と段階的統合

1. **`sorane-trust 0.1.0` 依存フェーズ（現行 `sorane-xml`）**
   - `sorane-xml` は crates.io 公開済みの `sorane-trust 0.1.0` に依存しているため、`formats::etsi_trust::EtsiTrustList` から直接 `Vec<Vec<u8>>`（DER 証明書配列）を返し、`sorane_trust::pki::CertificateValidationOptions::new(time, ders)` へ即座に渡せる設計とする。
2. **`sorane-trust 0.2.0` 以降**
   - `sorane-dev/trust` に追加した `sorane_trust::trust_list::TrustListSnapshot` を `0.2.0` で公開後、`sorane-xml` に `From<&EtsiTrustList> for sorane_trust::TrustListSnapshot` を追加することで、XML（TS 119 612）と JSON（TS 119 602）の双方から同一の `TrustListSnapshot` 経由で `CertificateValidationOptions` を構築できる。

---

## 4. セキュリティ不変条件

- **未検証 TSL の自動信頼禁止**：`parse_etsi_trust_list` は構造抽出のみを行い、抽出した DER 証明書を自動的に検証器へ登録しない。呼び出し側は、EU Official Journal 等から得た LOTL 署名者証明書で TSL XML 自身の XAdES 署名を検証し、`NextUpdate` 期限を確認した上で `CertificateValidationOptions` に渡すこと。
- **オフライン・Sans-IO 維持**：`PointersToOtherTSL` に含まれる URL はメタデータとして報告するのみで、クレート内部から HTTP 取得は一切行わない。
