// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Built-in offline sample documents for 1-click live demos in the public document viewer.
 * Zero network fetches, zero external assets, strict-CSP safe. All names/IDs are synthetic.
 */

const SAMPLE_POLITICAL_FUNDS_XML = `<?xml version="1.0" encoding="UTF-8"?>
<SYUSHI_HOUKOKUSYO xmlns="https://kyoudou.soumu.go.jp/schema/seijishikin">
  <報告年分>令和8年分</報告年分>
  <政治団体の名称>未来政策研究会（サンプル）</政治団体の名称>
  <政治団体の区分>国会議員関係政治団体（1号）</政治団体の区分>
  <代表者の氏名>佐藤一郎</代表者の氏名>
  <会計責任者の氏名>高橋二郎</会計責任者の氏名>
  <提出年月日>2027-03-15</提出年月日>
  <収入総額>15000000</収入総額>
  <前年からの繰越額>3000000</前年からの繰越額>
  <本年の収入額>12000000</本年の収入額>
  <支出総額>11000000</支出総額>
  <翌年への繰越額>4000000</翌年への繰越額>
  <寄附明細>
    <項目>個人からの寄附</項目>
    <寄附者氏名>田中三郎</寄附者氏名>
    <金額>100000</金額>
    <年月日>2026-06-10</年月日>
    <住所>東京都港区</住所>
  </寄附明細>
  <支出明細>
    <費目>組織活動費</費目>
    <支出先>霞が関印刷株式会社</支出先>
    <金額>250000</金額>
    <年月日>2026-07-01</年月日>
    <目的>広報資料印刷費</目的>
  </支出明細>
</SYUSHI_HOUKOKUSYO>
`;

const SAMPLE_MOJ_MAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<地図 xmlns="http://www.moj.go.jp/MINJI/tizu/v1">
  <地図名>霞が関一丁目サンプル図</地図名>
  <市区町村名>千代田区</市区町村名>
  <市区町村コード>13101</市区町村コード>
  <座標系>公共座標9系</座標系>
  <測地系判別>変換</測地系判別>
  <縮尺分母>500</縮尺分母>
  <空間属性>
    <GM_Point id="P1"><GM_Point.position><DirectPosition><X>100.0</X><Y>200.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P2"><GM_Point.position><DirectPosition><X>100.0</X><Y>220.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P3"><GM_Point.position><DirectPosition><X>110.0</X><Y>220.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P4"><GM_Point.position><DirectPosition><X>110.0</X><Y>200.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Curve id="C1"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P1"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Curve id="C2"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P3"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Curve id="C3"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P3"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.direct><X>110.0</X><Y>200.0</Y></GM_Position.direct></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Curve id="C4"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P4"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P1"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Surface id="S1"><GM_Surface.patch><GM_Polygon><GM_Polygon.boundary><GM_SurfaceBoundary><GM_SurfaceBoundary.exterior><GM_Ring><GM_CompositeCurve.generator idref="C1"/><GM_CompositeCurve.generator idref="C2"/><GM_CompositeCurve.generator idref="C3"/><GM_CompositeCurve.generator idref="C4"/></GM_Ring></GM_SurfaceBoundary.exterior></GM_SurfaceBoundary></GM_Polygon.boundary></GM_Polygon></GM_Surface.patch></GM_Surface>
    <GM_Point id="P5"><GM_Point.position><DirectPosition><X>100.0</X><Y>235.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Point id="P6"><GM_Point.position><DirectPosition><X>110.0</X><Y>235.0</Y></DirectPosition></GM_Point.position></GM_Point>
    <GM_Curve id="C5"><GM_Curve.segment><GM_LineStringSegment><GM_LineStringSegment.controlPoint><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P5"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P6"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P3"/></GM_Position.indirect></GM_PointArray.column><GM_PointArray.column><GM_Position.indirect><GM_PointRef idref="P2"/></GM_Position.indirect></GM_PointArray.column></GM_LineStringSegment.controlPoint></GM_LineStringSegment></GM_Curve.segment></GM_Curve>
    <GM_Surface id="S2"><GM_Surface.patch><GM_Polygon><GM_Polygon.boundary><GM_SurfaceBoundary><GM_SurfaceBoundary.exterior><GM_Ring><GM_CompositeCurve.generator idref="C5"/></GM_Ring></GM_SurfaceBoundary.exterior></GM_SurfaceBoundary></GM_Polygon.boundary></GM_Polygon></GM_Surface.patch></GM_Surface>
  </空間属性>
  <主題属性>
    <筆 id="H1"><大字名>霞が関</大字名><丁目名>一丁目</丁目名><地番>1-1</地番><精度区分>甲一</精度区分><座標値種別>図上測定</座標値種別><形状 idref="S1"/></筆>
    <筆 id="H2"><大字名>霞が関</大字名><丁目名>一丁目</丁目名><地番>1-2</地番><精度区分>甲一</精度区分><座標値種別>図上測定</座標値種別><形状 idref="S2"/></筆>
  </主題属性>
</地図>
`;

const SAMPLE_PII_IVS_NOTICE_XML = `<?xml version="1.0" encoding="UTF-8"?>
<Notice xmlns="https://sorane.dev/schema/sample-notice">
  <Title>資格取得確認通知書（PII墨塗り・IVS外字サンプル）</Title>
  <IssuedDate>2026-12-27</IssuedDate>
  <Issuer>空音市役所 住民課</Issuer>
  <Recipient>
    <Name>渡&#x8FBA;&#xE0101; &#x9AD9;&#xE0100;太郎</Name>
    <MyNumber>123456789018</MyNumber>
    <Email>watanabe.sample@example.go.jp</Email>
    <Phone>03-1234-5678</Phone>
    <Address>東京都千代田区霞が関1-1-1</Address>
  </Recipient>
  <Note>氏名に行政事務標準文字（IVS: U+8FBA-E0101, U+9AD9-E0100）およびチェックディジット適合ダミー個人番号を含みます。</Note>
</Notice>
`;

const SAMPLE_LAW_BEFORE_XML = `<?xml version="1.0" encoding="UTF-8"?>
<Law Era="Reiwa" Year="8" Num="001" LawType="Act" Lang="ja">
  <LawNum>令和八年法律第一号</LawNum>
  <LawBody>
    <LawTitle>デジタル公文書閲覧推進法（改正前サンプル）</LawTitle>
    <MainProvision>
      <Article Num="1">
        <ArticleCaption>（目的）</ArticleCaption>
        <ArticleTitle>第一条</ArticleTitle>
        <Paragraph Num="1">
          <ParagraphNum/>
          <ParagraphSentence>
            <Sentence>この法律は、行政機関が交付する電子公文書の安全な閲覧環境を整備することを目的とする。</Sentence>
          </ParagraphSentence>
        </Paragraph>
      </Article>
      <Article Num="2">
        <ArticleCaption>（保存期間）</ArticleCaption>
        <ArticleTitle>第二条</ArticleTitle>
        <Paragraph Num="1">
          <ParagraphNum/>
          <ParagraphSentence>
            <Sentence>電子公文書の検証証跡の標準保存期間は、五年とする。</Sentence>
          </ParagraphSentence>
        </Paragraph>
      </Article>
    </MainProvision>
  </LawBody>
</Law>
`;

const SAMPLE_LAW_AFTER_XML = `<?xml version="1.0" encoding="UTF-8"?>
<Law Era="Reiwa" Year="8" Num="001" LawType="Act" Lang="ja">
  <LawNum>令和八年法律第一号</LawNum>
  <LawBody>
    <LawTitle>デジタル公文書閲覧推進法（改正後サンプル）</LawTitle>
    <MainProvision>
      <Article Num="1">
        <ArticleCaption>（目的）</ArticleCaption>
        <ArticleTitle>第一条</ArticleTitle>
        <Paragraph Num="1">
          <ParagraphNum/>
          <ParagraphSentence>
            <Sentence>この法律は、行政機関が交付する電子公文書のクライアント完結型検証および安全な閲覧環境を整備することを目的とする。</Sentence>
          </ParagraphSentence>
        </Paragraph>
      </Article>
      <Article Num="2">
        <ArticleCaption>（保存期間）</ArticleCaption>
        <ArticleTitle>第二条</ArticleTitle>
        <Paragraph Num="1">
          <ParagraphNum/>
          <ParagraphSentence>
            <Sentence>電子公文書の長期署名（LTV）検証証跡の標準保存期間は、十年とする。</Sentence>
          </ParagraphSentence>
        </Paragraph>
      </Article>
    </MainProvision>
  </LawBody>
</Law>
`;

export const VIEWER_SAMPLE_DEMOS = [
  {
    id: "political-funds",
    label: "政治資金収支報告書 XML",
    filename: "sample-political-funds-2026.xml",
    xml: SAMPLE_POLITICAL_FUNDS_XML,
  },
  {
    id: "moj-map",
    label: "法務局地図 XML（筆界図）",
    filename: "sample-moj-map-kasumigaseki.xml",
    xml: SAMPLE_MOJ_MAP_XML,
  },
  {
    id: "pii-ivs-notice",
    label: "PII 墨塗り & IVS 外字デモ",
    filename: "sample-pii-ivs-notice.xml",
    xml: SAMPLE_PII_IVS_NOTICE_XML,
    enableRedaction: true,
    enableBunsenFont: true,
    openDetails: true,
  },
  {
    id: "law-diff",
    label: "改正前後 2 文書 Diff デモ",
    filename: "sample-law-before.xml",
    xml: SAMPLE_LAW_BEFORE_XML,
    compareFilename: "sample-law-after.xml",
    compareXml: SAMPLE_LAW_AFTER_XML,
    openDetails: true,
  },
];

export function getViewerSampleDemo(sampleId) {
  return VIEWER_SAMPLE_DEMOS.find((item) => item.id === sampleId) ?? null;
}

export function createSampleXmlFile(filename, xmlText) {
  return new File([xmlText], filename, { type: "application/xml" });
}
