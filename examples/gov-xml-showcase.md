---
title: 日本の公文書 XML レンダリング ショーケース (sorane-gov-xml)
description: e-Gov・e-Tax・電子的控除証明書・登記完了証・JP PINT・HL7 FHIR・ISO 20022/全銀・気象庁防災・e-Gov 法令 XML および xml_view v2 の実行可能サンプル集。
lang: ja
author: soraneMark Team
date: 2026-12-22
updated: 2026-12-22
---

# 日本の公文書 XML レンダリング ショーケース

本サンプルは、コンパニオンクレート [`sorane-gov-xml`](../docs/gov-xml-guide.md) の `GovXmlFenceRenderer` を有効にしてレンダリングすると、各 XML フェンスを構造化テーブル・サマリー SVG・Markdown IR・折りたたみ元 XML ソースとして安全に表示します。既定の `sorane-mark` 単体でも、通常の XML/JSON コードブロックとして診断ゼロで表示されます。

## 1. e-Gov 通知書 (`egov-xml source=full`)

`source=full` を付けると、構造化テーブルの下に元の XML を `<details>` で折りたたみ表示します。

```egov-xml source=full
<?xml version="1.0" encoding="UTF-8"?>
<公文書>
  <通知書名称>資格取得確認および標準報酬決定通知書（サンプル）</通知書名称>
  <発行機関>日本年金機構（架空データ）</発行機関>
  <通知日>2026-12-22</通知日>
  <整理番号>EGOV-2026-0001</整理番号>
</公文書>
```

## 2. 国税庁 e-Tax 申告データ (`etax`)

国税庁名前空間の XML 申告データ（`.xtx` 相当）を自動識別します。

```etax
<?xml version="1.0" encoding="UTF-8"?>
<DATA xmlns="http://xml.e-tax.nta.go.jp/XSD/shotoku" VR="1.0">
  <IT>
    <ZEIMUSHO>架空税務署</ZEIMUSHO>
    <NOZEISYA_NM>そらね 太郎</NOZEISYA_NM>
    <SHINKOKU_NEN>2026</SHINKOKU_NEN>
  </IT>
</DATA>
```

## 3. 電子的控除証明書 (`tax-deduction`)

`TEG800` 等の生命保険料控除証明書や住宅ローン控除・支払調書 XML を `tax-deduction-cert` として優先ディスパッチします。

```tax-deduction
<?xml version="1.0" encoding="UTF-8"?>
<TEG800 xmlns="http://xml.e-tax.nta.go.jp/XSD/kyotsu" VR="1.0">
  <syomeisyoNo>LIFE-2026-001</syomeisyoNo>
  <支払者名称>架空生命保険株式会社</支払者名称>
  <契約者氏名>そらね 太郎</契約者氏名>
  <koujoGaku>50000</koujoGaku>
</TEG800>
```

## 4. 法務省 登記完了証 (`moj-touki`)

不動産登記・商業登記の完了証や申請情報から不動産表示・当事者・添付情報を抽出します。

```moj-touki
<?xml version="1.0" encoding="UTF-8"?>
<登記完了証 xmlns="https://www.touki-kyoutaku-online.moj.go.jp/schema/touki">
  <登記完了証名称>登記完了証（不動産登記）</登記完了証名称>
  <申請受付年月日>令和8年12月10日</申請受付年月日>
  <申請受付番号>12345</申請受付番号>
  <登記の目的>所有権移転</登記の目的>
  <不動産の表示>
    <不動産>
      <不動産番号>0101000012345</不動産番号>
      <所在>東京都千代田区霞が関一丁目</所在>
      <地番>1番1</地番>
      <地目>宅地</地目>
    </不動産>
  </不動産の表示>
  <申請人>
    <区分>登記権利者</区分>
    <氏名>法務 花子</氏名>
    <住所>東京都港区赤坂1-1-1</住所>
  </申請人>
</登記完了証>
```

## 5. JP PINT / UBL 2.1 インボイス (`jp-pint layout=svg`)

`layout=svg` を指定すると、構造化サマリーを `<figure class="sorane-gov-svg">` の静的 SVG として埋め込みます。

```jp-pint layout=svg
<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:peppol:pint:billing-1@jp-1</cbc:CustomizationID>
  <cbc:ID>INV-2026-0099</cbc:ID>
  <cbc:IssueDate>2026-12-22</cbc:IssueDate>
  <cbc:DocumentCurrencyCode>JPY</cbc:DocumentCurrencyCode>
</Invoice>
```

## 6. HL7 FHIR R4 / JP Core 医療文書 (`fhir-xml`)

`Bundle` 配下の `Composition`・`Patient`・`Organization`・`MedicationRequest`・`Observation` をテーブル化します。

```fhir-xml
<?xml version="1.0" encoding="UTF-8"?>
<Bundle xmlns="http://hl7.org/fhir">
  <type value="document"/>
  <timestamp value="2026-12-22T09:00:00+09:00"/>
  <entry>
    <resource>
      <Composition>
        <title value="処方箋（サンプル）"/>
        <section>
          <title value="処方指示"/>
          <text><div xmlns="http://www.w3.org/1999/xhtml"><p>内服薬1剤</p></div></text>
        </section>
      </Composition>
    </resource>
  </entry>
  <entry>
    <resource>
      <Patient>
        <name><text value="そらね 花子"/></name>
        <gender value="female"/>
        <birthDate value="1990-05-15"/>
      </Patient>
    </resource>
  </entry>
  <entry>
    <resource>
      <Organization>
        <name value="そらね総合クリニック"/>
      </Organization>
    </resource>
  </entry>
  <entry>
    <resource>
      <MedicationRequest>
        <status value="active"/>
        <medicationCodeableConcept>
          <coding><code value="123456789"/><display value="架空錠 10mg"/></coding>
        </medicationCodeableConcept>
        <dosageInstruction><text value="1日3回 毎食後 7日分"/></dosageInstruction>
      </MedicationRequest>
    </resource>
  </entry>
</Bundle>
```

## 7. ISO 20022 / 全銀 XML 振込指図 (`iso20022`)

全銀 EDI（ZEDI）互換の `pain.001` 電文から電文 ID・合計金額・明細テーブルを抽出します。

```iso20022
<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>ZEDI-20261222-001</MsgId>
      <CreDtTm>2026-12-22T10:00:00+09:00</CreDtTm>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>150000</CtrlSum>
      <InitgPty><Nm>ソラネ カブシキガイシャ</Nm></InitgPty>
    </GrpHdr>
    <PmtInf>
      <ReqdExctnDt><Dt>2026-12-25</Dt></ReqdExctnDt>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>INV-2026-101</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="JPY">150000</InstdAmt></Amt>
        <Cdtr><Nm>カブシキガイシャ テスト商事</Nm></Cdtr>
        <RmtInf><Ustrd>請求書 INV-2026-101 決済</Ustrd></RmtInf>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>
```

## 8. 気象庁防災情報 XML (`jma-xml`)

気象庁防災情報 XML の制御ヘッダ・発表タイトル・本文要素を抽出します。

```jma-xml
<?xml version="1.0" encoding="UTF-8"?>
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/">
  <Control>
    <Title>気象特別警報・警報・注意報（サンプル）</Title>
    <DateTime>2026-12-22T12:00:00Z</DateTime>
    <PublishingOffice>架空気象台</PublishingOffice>
  </Control>
</Report>
```

## 9. e-Gov 標準法令 XML (`egov-law-xml layout=markdown`)

`sorane-mark` 組み込みの `egov-law` フェンスと衝突しないよう、`sorane-gov-xml` では `egov-law-xml` / `law-xml` を使用します。`layout=markdown` は抽出 IR を Markdown へ変換して再レンダリングします。

```egov-law-xml layout=markdown
<?xml version="1.0" encoding="UTF-8"?>
<Law Era="Reiwa" Year="8" Num="001" LawType="Act" PromulgateMonth="4" PromulgateDay="1" Lang="ja">
  <LawNum>令和八年法律第一号</LawNum>
  <LawBody>
    <LawTitle>架空デジタル行政手続モデル法</LawTitle>
    <MainProvision>
      <Article Num="1">
        <ArticleCaption>（目的）</ArticleCaption>
        <ArticleTitle>第一条</ArticleTitle>
        <Paragraph Num="1">
          <ParagraphSentence>
            <Sentence>この法律は、電子公文書の安全な閲覧及び保存を目的とする。</Sentence>
          </ParagraphSentence>
        </Paragraph>
      </Article>
    </MainProvision>
  </LawBody>
</Law>
```

## 10. 宣言的 `xml_view` v2 定義と汎用フォールバック (`gov-xml`)

独自の行政・業界 XML は、Rust コードを追加せずに JSON 定義（[xml-view.schema.json](../schemas/xml-view.schema.json)）を `FormatRegistry` に登録できます。

```json
{
  "version": 2,
  "id": "municipal-grant-notice",
  "title": "自治体補助金交付決定通知書",
  "root": { "names": ["GrantNotice"] },
  "entries": [
    { "kind": "field", "path": ["DecisionNo"], "label": "決定番号", "metadata": true },
    { "kind": "field", "path": ["GrantAmount"], "label": "交付決定額", "format": "jpy" }
  ]
}
```

定義未登録の XML でも `gov-xml` フェンスで汎用フォールバックが働き、タイトル・メタデータ・繰り返し要素の表を自動推定します。

```gov-xml
<?xml version="1.0" encoding="UTF-8"?>
<GrantNotice>
  <DecisionNo>GRANT-2026-042</DecisionNo>
  <GrantAmount>250000</GrantAmount>
</GrantNotice>
```

## 11. 法務省 登記所備付地図 XML (`moj-map layout=svg`)

`GM_Point` / `GM_Curve` / `GM_Surface` から筆ポリゴンと面積を抽出し、北を上に揃えた境界図 SVG（`preview_svg`）を生成します。

```moj-map layout=svg
<?xml version="1.0" encoding="UTF-8"?>
<地図 xmlns="http://www.moj.go.jp/MINJI/tizu/v1">
  <地図名>千代田区霞が関一丁目（サンプル）</地図名>
  <市区町村名>千代田区</市区町村名>
  <座標系>公共座標9系</座標系>
  <空間属性>
    <GM_Point id="P1"><GM_Point.position><DirectPosition><X>100</X><Y>200</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P2"><GM_Point.position><DirectPosition><X>100</X><Y>220</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P3"><GM_Point.position><DirectPosition><X>115</X><Y>220</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P4"><GM_Point.position><DirectPosition><X>115</X><Y>200</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Curve id="C1"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P1"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P3"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P4"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P1"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Surface id="S1"><GM_Surface.patch><GM_Polygon><GM_Polygon.boundary><GM_SurfaceBoundary><GM_SurfaceBoundary.exterior><GM_Ring><GM_CompositeCurve.generator idref="C1"/></GM_Ring></GM_SurfaceBoundary.exterior></GM_SurfaceBoundary></GM_Polygon.boundary></GM_Polygon></GM_Surface.patch></GM_Surface>
  </空間属性>
  <主題属性>
    <筆 id="H1"><大字名>霞が関</大字名><地番>1-1</地番><形状 idref="S1"/></筆>
  </主題属性>
</地図>
```

## 12. 金融庁 EDINET / XBRL 財務報告 XML (`edinet-xbrl`)

`jpdei_cor` の DEI メタデータと `context` / `unit` を解決し、主要財務項目を日本語ラベル・単位付きテーブルとして抽出します。

```edinet-xbrl
<?xml version="1.0" encoding="UTF-8"?>
<xbrli:xbrl
  xmlns:xbrli="http://www.xbrl.org/2003/instance"
  xmlns:iso4217="http://www.xbrl.org/2003/iso4217"
  xmlns:jpdei_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jpdei/2023-11-01/jpdei_cor"
  xmlns:jppfs_cor="http://disclosure.edinet-fsa.go.jp/taxonomy/jppfs/2023-11-01/jppfs_cor">
  <xbrli:context id="CYD">
    <xbrli:entity><xbrli:identifier scheme="http://disclosure.edinet-fsa.go.jp">E99999-000</xbrli:identifier></xbrli:entity>
    <xbrli:period><xbrli:startDate>2025-04-01</xbrli:startDate><xbrli:endDate>2026-03-31</xbrli:endDate></xbrli:period>
  </xbrli:context>
  <xbrli:unit id="JPY"><xbrli:measure>iso4217:JPY</xbrli:measure></xbrli:unit>
  <jpdei_cor:DocumentTypeDEI contextRef="CYD">有価証券報告書</jpdei_cor:DocumentTypeDEI>
  <jpdei_cor:FilerNameInJapaneseDEI contextRef="CYD">株式会社そらねホールディングス</jpdei_cor:FilerNameInJapaneseDEI>
  <jppfs_cor:NetSales contextRef="CYD" unitRef="JPY">1250000000</jppfs_cor:NetSales>
</xbrli:xbrl>
```

## 13. PMDA 電子添文 XML (`pmda-xml`)

医療用医薬品・医療機器の電子添文 `<PackIns>` から、改訂履歴・品目承認情報・警告/禁忌/効能効果等の主要セクションを抽出します。

```pmda-xml
<?xml version="1.0" encoding="UTF-8"?>
<PackIns xmlns="http://info.pmda.go.jp/namespace/prescription_drugs/package_insert">
  <PackageInsertNo>1234567890_1_01</PackageInsertNo>
  <ApprovalBrandName>ソラネ錠100mg</ApprovalBrandName>
  <GenericName><Detail>ソラネプロフェン</Detail></GenericName>
  <Warnings><Detail>重篤な肝障害に注意すること。</Detail></Warnings>
  <ContraIndications><Detail>本剤の成分に対し過敏症の既往歴のある患者</Detail></ContraIndications>
</PackIns>
```

## 14. 国土地理院 基盤地図情報 / 国土数値情報 GML (`gsi-gml layout=svg`)

```gsi-gml layout=svg
<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema" xmlns:gml="http://www.opengis.net/gml/3.2">
  <BldA gml:id="B1"><area><gml:Surface srsName="fguuid:jgd2011.bl"><gml:patches><gml:PolygonPatch><gml:exterior><gml:LinearRing>
    <gml:posList>35.6800 139.7600 35.6800 139.7610 35.6808 139.7610 35.6808 139.7600 35.6800 139.7600</gml:posList>
  </gml:LinearRing></gml:exterior></gml:PolygonPatch></gml:patches></gml:Surface></area></BldA>
  <ElevPt gml:id="E1"><alti>12.5</alti><pos><gml:Point><gml:pos>35.6804 139.7605</gml:pos></gml:Point></pos></ElevPt>
</Dataset>
```

## 15. PLATEAU / CityGML 3D都市モデル (`citygml layout=svg`)

```citygml layout=svg
<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0" xmlns:bldg="http://www.opengis.net/citygml/building/2.0" xmlns:gml="http://www.opengis.net/gml">
  <core:cityObjectMember>
    <bldg:Building gml:id="b1">
      <bldg:usage>401</bldg:usage>
      <bldg:measuredHeight>72.5</bldg:measuredHeight>
      <bldg:lod0FootPrint><gml:posList>35.6810 139.7610 0 35.6810 139.7620 0 35.6818 139.7620 0 35.6818 139.7610 0 35.6810 139.7610 0</gml:posList></bldg:lod0FootPrint>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>
```

## 16. 国交省 i-Construction J-LandXML (`landxml layout=svg`)

```landxml layout=svg
<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2" version="1.2">
  <Units><Metric linearUnit="meter"/></Units>
  <Alignments>
    <Alignment name="本線中心線" length="100.0">
      <CoordGeom><Line><Start>1000 2000</Start><End>1100 2000</End></Line></CoordGeom>
    </Alignment>
  </Alignments>
</LandXML>
```

## 17. 国交省 ボーリング柱状図 XML (`boring-xml layout=svg`)

```boring-xml layout=svg
<?xml version="1.0" encoding="UTF-8"?>
<ボーリング情報>
  <標題情報><調査名>サンプル地盤調査</調査名><ボーリング名>No.1</ボーリング名><総掘進長>15.0</総掘進長><孔内水位>2.0</孔内水位></標題情報>
  <柱状図情報>
    <工学的地質区分名><上端深度>0</上端深度><下端深度>5</下端深度><工学的地質区分名_地質名>盛土</工学的地質区分名_地質名></工学的地質区分名>
    <工学的地質区分名><上端深度>5</上端深度><下端深度>15</下端深度><工学的地質区分名_地質名>砂質シルト</工学的地質区分名_地質名></工学的地質区分名>
    <標準貫入試験><開始深度>3</開始深度><合計打撃回数>6</合計打撃回数></標準貫入試験>
    <標準貫入試験><開始深度>10</開始深度><合計打撃回数>18</合計打撃回数></標準貫入試験>
  </柱状図情報>
</ボーリング情報>
```

## 18. KML 2.2 地理空間 XML (`kml layout=svg`)

```kml layout=svg
<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="http://www.opengis.net/kml/2.2">
  <Document>
    <name>避難経路サンプル</name>
    <Placemark><name>避難所</name><Point><coordinates>139.7671,35.6812,0</coordinates></Point></Placemark>
    <Placemark><name>経路</name><LineString><coordinates>139.7600,35.6800 139.7671,35.6812</coordinates></LineString></Placemark>
  </Document>
</kml>
```
