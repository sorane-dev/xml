// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * Built-in offline sample documents for 1-click live demos in the public document viewer.
 * Zero network fetches, zero external assets, strict-CSP safe.
 *
 * Data sources:
 * - jma-disaster: Japan Meteorological Agency (JMA) Disaster Information XML (VXSE53, 2026-12-27),
 *   published under the JMA Terms of Use (Government of Japan Standard Terms of Use v2.0).
 * - moj-map: Ministry of Justice (MOJ) Registry Office Cadastral Map XML (13101-0100-6.xml, Chiyoda-ku, Tokyo),
 *   excerpted to Kioicho Block 1 (Tokyo Garden Terrace Kioicho / Kioicho 1-3 area, 54 parcels),
 *   published under the MOJ Cadastral Map Data Terms of Use (Government of Japan Standard Terms of Use v2.0).
 * - law-diff: Act on Establishment of the Digital Agency (令和三年法律第三十六号) before/after amendment
 *   (2026-10-01 vs 2026-11-02 enforcement), retrieved from Digital Agency e-Gov Law API v2
 *   (statutory law; exempt from copyright under Copyright Act Art. 13).
 * - pii-ivs-notice: Synthetic PII test data (required for legal/privacy compliance with Japan's My Number Act)
 *   combined with real Moji_Joho / MJ IVS variation sequences (U+845B-E0100, U+8FBA-E0101, U+9AD9-E0100).
 * - pqc-mldsa65-pdf: Synthetic self-issued ML-DSA-65 (FIPS 204 / RFC 9882) PAdES-T demo PDF with
 *   SHA3-512 RFC 3161 ML-DSA-65 timestamp and ML-DSA-65 CRL (generated via examples/generate_pqc_demo_pdfs.rs).
 */

const SAMPLE_JMA_DISASTER_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!-- 出典：気象庁 防災情報XMLフォーマット 情報提供ページ（https://www.data.jma.go.jp/developer/xml/data/20261227065046_0_VXSE53_010000.xml） -->
<Report xmlns="http://xml.kishou.go.jp/jmaxml1/" xmlns:jmx="http://xml.kishou.go.jp/jmaxml1/">
<Control>
<Title>震源・震度に関する情報</Title>
<DateTime>2026-12-27T06:50:46Z</DateTime>
<Status>通常</Status>
<EditorialOffice>気象庁本庁</EditorialOffice>
<PublishingOffice>気象庁</PublishingOffice>
</Control>
<Head xmlns="http://xml.kishou.go.jp/jmaxml1/informationBasis1/">
<Title>震源・震度情報</Title>
<ReportDateTime>2026-12-27T15:50:00+09:00</ReportDateTime>
<TargetDateTime>2026-12-27T15:50:00+09:00</TargetDateTime>
<EventID>20261227154803</EventID>
<InfoType>発表</InfoType>
<Serial>1</Serial>
<InfoKind>地震情報</InfoKind>
<InfoKindVersion>1.0_1</InfoKindVersion>
<Headline>
<Text>２７日１５時４８分ころ、地震がありました。</Text>
</Headline>
</Head>
<Body xmlns="http://xml.kishou.go.jp/jmaxml1/body/seismology1/" xmlns:jmx_eb="http://xml.kishou.go.jp/jmaxml1/elementBasis1/">
<Earthquake>
<OriginTime>2026-12-27T15:48:00+09:00</OriginTime>
<ArrivalTime>2026-12-27T15:48:00+09:00</ArrivalTime>
<Hypocenter>
<Area>
<Name>岩手県内陸南部</Name>
<Code type="震央地名">213</Code>
<jmx_eb:Coordinate description="北緯３９．３度　東経１４０．７度　深さ　１０ｋｍ" >+39.3+140.7-10000/</jmx_eb:Coordinate>
</Area>
</Hypocenter>
<jmx_eb:Magnitude type="Mj" description="Ｍ３．０">3.0</jmx_eb:Magnitude>
</Earthquake>
<Intensity>
<Observation>
<CodeDefine>
<Type xpath="Pref/Code">地震情報／都道府県等</Type>
<Type xpath="Pref/Area/Code">地震情報／細分区域</Type>
<Type xpath="Pref/Area/City/Code">気象・地震・火山情報／市町村等</Type>
<Type xpath="Pref/Area/City/IntensityStation/Code">震度観測点</Type>
</CodeDefine>
<MaxInt>1</MaxInt>
<Pref><Name>岩手県</Name><Code>03</Code><MaxInt>1</MaxInt>
<Area><Name>岩手県内陸南部</Name><Code>213</Code><MaxInt>1</MaxInt>
<City><Name>西和賀町</Name><Code>0336600</Code><MaxInt>1</MaxInt>
<IntensityStation><Name>西和賀町川尻＊</Name><Code>0336620</Code><Int>1</Int></IntensityStation>
</City>
</Area>
</Pref>
</Observation>
</Intensity>
<Comments>
<ForecastComment codeType="固定付加文">
<Text>この地震による津波の心配はありません。</Text>
<Code>0215</Code>
</ForecastComment>
<VarComment codeType="固定付加文">
<Text>＊印は気象庁以外の震度観測点についての情報です。</Text>
<Code>0262</Code>
</VarComment>
</Comments>
</Body>
</Report>
`;

const SAMPLE_MOJ_MAP_XML = `<?xml version="1.0" encoding="UTF-8"?><!-- 出典：「登記所備付地図データ東京都千代田区」（法務省）（https://front.geospatial.jp/moj-chizu-xml-readme/、13101-0100-6.xml）をもとに紀尾井町1番（東京ガーデンテラス紀尾井町・住居表示 紀尾井町1-3 所在街区）を抜粋して作成 --><地図 xmlns="http://www.moj.go.jp/MINJI/tizuxml" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:zmn="http://www.moj.go.jp/MINJI/tizuzumen" xsi:schemaLocation="http://www.moj.go.jp/MINJI/tizuxml tizuxml.xsd"><version>ver1.0</version><地図名>麹町・紀尾井町・平河町（紀尾井町1番）</地図名><市区町村コード>13101</市区町村コード><市区町村名>千代田区</市区町村名><座標系>任意座標系</座標系>
<空間属性><zmn:GM_Point id="P000000384"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3626.630</zmn:X><zmn:Y>-3012.076</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000385"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3612.434</zmn:X><zmn:Y>-3015.344</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000386"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3604.375</zmn:X><zmn:Y>-3017.116</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000387"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3593.589</zmn:X><zmn:Y>-3019.473</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000388"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3573.133</zmn:X><zmn:Y>-3024.178</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000465"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3524.916</zmn:X><zmn:Y>-3143.102</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000466"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3524.583</zmn:X><zmn:Y>-3143.189</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000467"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3537.027</zmn:X><zmn:Y>-3186.205</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000468"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3539.862</zmn:X><zmn:Y>-3196.304</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000501"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3540.500</zmn:X><zmn:Y>-3207.989</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000502"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3540.818</zmn:X><zmn:Y>-3217.183</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000522"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3639.897</zmn:X><zmn:Y>-3238.685</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000545"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3597.425</zmn:X><zmn:Y>-3195.898</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000546"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3617.059</zmn:X><zmn:Y>-3188.424</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000576"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3547.156</zmn:X><zmn:Y>-3137.949</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000577"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3540.014</zmn:X><zmn:Y>-3196.822</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000580"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3566.894</zmn:X><zmn:Y>-3133.346</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000581"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3576.171</zmn:X><zmn:Y>-3131.207</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000582"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3594.538</zmn:X><zmn:Y>-3126.955</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000583"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3591.453</zmn:X><zmn:Y>-3112.693</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000584"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3587.972</zmn:X><zmn:Y>-3096.488</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000585"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3583.401</zmn:X><zmn:Y>-3075.359</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000586"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3583.088</zmn:X><zmn:Y>-3073.710</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000587"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3580.202</zmn:X><zmn:Y>-3059.768</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000588"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3580.078</zmn:X><zmn:Y>-3058.900</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000589"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3578.613</zmn:X><zmn:Y>-3051.644</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000590"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3576.862</zmn:X><zmn:Y>-3042.926</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000591"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3619.388</zmn:X><zmn:Y>-3073.197</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000592"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3620.294</zmn:X><zmn:Y>-3076.032</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000593"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3620.781</zmn:X><zmn:Y>-3077.271</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000594"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3629.826</zmn:X><zmn:Y>-3075.395</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000595"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3640.767</zmn:X><zmn:Y>-3073.325</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000596"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3615.144</zmn:X><zmn:Y>-3158.178</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000597"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3630.577</zmn:X><zmn:Y>-3204.304</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000598"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3605.309</zmn:X><zmn:Y>-3163.668</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000637"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3607.287</zmn:X><zmn:Y>-3134.792</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000638"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3618.534</zmn:X><zmn:Y>-3132.331</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000639"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3622.616</zmn:X><zmn:Y>-3150.834</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000640"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3653.852</zmn:X><zmn:Y>-3143.285</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000641"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3660.651</zmn:X><zmn:Y>-3141.707</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000642"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3663.699</zmn:X><zmn:Y>-3151.919</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000643"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3659.605</zmn:X><zmn:Y>-3153.046</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000644"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3648.471</zmn:X><zmn:Y>-3156.340</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000645"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3617.496</zmn:X><zmn:Y>-3165.545</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000646"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3667.080</zmn:X><zmn:Y>-3163.540</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000647"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3672.109</zmn:X><zmn:Y>-3180.635</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000648"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3676.411</zmn:X><zmn:Y>-3194.994</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000649"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3682.382</zmn:X><zmn:Y>-3214.510</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000650"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3642.206</zmn:X><zmn:Y>-3237.268</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000651"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3702.892</zmn:X><zmn:Y>-3202.904</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000652"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3703.882</zmn:X><zmn:Y>-3202.375</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000653"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3706.525</zmn:X><zmn:Y>-3200.929</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000654"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3721.811</zmn:X><zmn:Y>-3190.187</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000655"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3723.044</zmn:X><zmn:Y>-3189.307</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000656"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3725.073</zmn:X><zmn:Y>-3187.895</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000657"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3731.920</zmn:X><zmn:Y>-3182.938</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000658"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3732.992</zmn:X><zmn:Y>-3182.435</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000659"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3742.093</zmn:X><zmn:Y>-3177.535</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000660"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3743.785</zmn:X><zmn:Y>-3176.609</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000661"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3760.646</zmn:X><zmn:Y>-3167.519</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000662"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3767.659</zmn:X><zmn:Y>-3163.696</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000663"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3769.100</zmn:X><zmn:Y>-3164.595</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000671"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3772.376</zmn:X><zmn:Y>-3163.655</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000672"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3788.158</zmn:X><zmn:Y>-3159.289</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000673"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3803.976</zmn:X><zmn:Y>-3155.769</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000674"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3815.487</zmn:X><zmn:Y>-3153.261</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000696"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3627.637</zmn:X><zmn:Y>-3130.219</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000697"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3655.221</zmn:X><zmn:Y>-3124.105</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000698"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3658.090</zmn:X><zmn:Y>-3123.469</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000699"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3659.389</zmn:X><zmn:Y>-3137.288</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000713"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3814.451</zmn:X><zmn:Y>-2965.007</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000714"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3810.062</zmn:X><zmn:Y>-2966.421</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000715"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3805.839</zmn:X><zmn:Y>-2967.688</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000716"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3797.171</zmn:X><zmn:Y>-2970.497</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000717"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3796.766</zmn:X><zmn:Y>-2968.904</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000718"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3789.315</zmn:X><zmn:Y>-2970.948</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000728"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3763.423</zmn:X><zmn:Y>-2978.500</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000729"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3752.512</zmn:X><zmn:Y>-2981.751</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000730"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3746.188</zmn:X><zmn:Y>-2985.102</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000731"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3734.302</zmn:X><zmn:Y>-2987.679</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000732"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3703.306</zmn:X><zmn:Y>-2994.410</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000733"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3692.789</zmn:X><zmn:Y>-2996.622</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000734"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3670.686</zmn:X><zmn:Y>-3001.784</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000735"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3648.652</zmn:X><zmn:Y>-3006.698</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000736"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3641.953</zmn:X><zmn:Y>-3008.182</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000737"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3647.922</zmn:X><zmn:Y>-3032.617</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000738"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3654.646</zmn:X><zmn:Y>-3059.511</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000739"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3656.653</zmn:X><zmn:Y>-3067.819</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000740"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3640.274</zmn:X><zmn:Y>-3071.443</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000741"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3658.371</zmn:X><zmn:Y>-3074.750</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000742"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3661.616</zmn:X><zmn:Y>-3086.475</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000743"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3658.003</zmn:X><zmn:Y>-3103.314</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000744"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3656.853</zmn:X><zmn:Y>-3108.943</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000745"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3654.361</zmn:X><zmn:Y>-3121.280</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000746"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3645.414</zmn:X><zmn:Y>-3090.879</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000747"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3641.017</zmn:X><zmn:Y>-3074.482</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000748"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3664.722</zmn:X><zmn:Y>-3105.351</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000749"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3662.631</zmn:X><zmn:Y>-3111.768</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000750"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3659.962</zmn:X><zmn:Y>-3119.918</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000751"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3658.726</zmn:X><zmn:Y>-3123.356</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000752"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3669.164</zmn:X><zmn:Y>-3111.284</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000753"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3669.198</zmn:X><zmn:Y>-3110.619</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000754"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3685.211</zmn:X><zmn:Y>-3134.708</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000755"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3691.860</zmn:X><zmn:Y>-3149.844</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000756"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3679.116</zmn:X><zmn:Y>-3156.873</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000757"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3663.547</zmn:X><zmn:Y>-3093.714</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000758"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3666.222</zmn:X><zmn:Y>-3104.652</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000759"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3665.437</zmn:X><zmn:Y>-3105.027</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000760"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3679.187</zmn:X><zmn:Y>-3157.053</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000761"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3684.748</zmn:X><zmn:Y>-3169.598</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000762"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3686.967</zmn:X><zmn:Y>-3168.382</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000763"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3694.413</zmn:X><zmn:Y>-3184.498</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000764"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3685.006</zmn:X><zmn:Y>-3190.072</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000765"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3654.772</zmn:X><zmn:Y>-3033.236</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000766"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3666.111</zmn:X><zmn:Y>-3081.365</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000767"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3667.257</zmn:X><zmn:Y>-3086.190</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000768"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3667.922</zmn:X><zmn:Y>-3089.012</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000769"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3669.025</zmn:X><zmn:Y>-3094.041</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000770"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3670.903</zmn:X><zmn:Y>-3102.489</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000771"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3669.576</zmn:X><zmn:Y>-3103.078</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000772"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3709.151</zmn:X><zmn:Y>-3022.857</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000773"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3693.907</zmn:X><zmn:Y>-3025.690</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000774"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3711.468</zmn:X><zmn:Y>-3034.168</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000775"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3719.270</zmn:X><zmn:Y>-3071.939</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000776"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3683.925</zmn:X><zmn:Y>-3096.571</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000777"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3684.833</zmn:X><zmn:Y>-3098.381</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000778"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3693.755</zmn:X><zmn:Y>-3118.370</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000779"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3690.437</zmn:X><zmn:Y>-3119.939</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000780"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3687.271</zmn:X><zmn:Y>-3128.760</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000781"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3692.762</zmn:X><zmn:Y>-3152.042</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000782"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3683.079</zmn:X><zmn:Y>-3157.162</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000783"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3697.219</zmn:X><zmn:Y>-3162.346</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000784"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3697.267</zmn:X><zmn:Y>-3162.609</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000785"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3688.055</zmn:X><zmn:Y>-3167.760</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000786"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3731.131</zmn:X><zmn:Y>-3069.870</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000787"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3733.157</zmn:X><zmn:Y>-3075.505</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000788"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3704.826</zmn:X><zmn:Y>-3080.051</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000789"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3723.819</zmn:X><zmn:Y>-3077.390</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000790"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3707.135</zmn:X><zmn:Y>-3080.833</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000791"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3674.950</zmn:X><zmn:Y>-3087.625</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000792"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3733.299</zmn:X><zmn:Y>-3075.868</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000793"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3733.666</zmn:X><zmn:Y>-3078.317</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000794"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3737.332</zmn:X><zmn:Y>-3102.008</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000795"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3729.601</zmn:X><zmn:Y>-3102.284</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000796"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3724.076</zmn:X><zmn:Y>-3110.486</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000797"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3709.397</zmn:X><zmn:Y>-3116.238</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000798"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3707.950</zmn:X><zmn:Y>-3112.086</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000799"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3707.689</zmn:X><zmn:Y>-3111.708</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000800"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3697.811</zmn:X><zmn:Y>-3093.284</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000801"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3695.716</zmn:X><zmn:Y>-3089.404</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000802"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3694.199</zmn:X><zmn:Y>-3181.169</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000803"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3705.217</zmn:X><zmn:Y>-3158.189</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000804"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3705.749</zmn:X><zmn:Y>-3158.557</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000805"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3712.333</zmn:X><zmn:Y>-3171.615</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000806"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3698.448</zmn:X><zmn:Y>-3128.906</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000807"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3702.390</zmn:X><zmn:Y>-3138.066</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000808"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3706.482</zmn:X><zmn:Y>-3147.625</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000809"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3710.097</zmn:X><zmn:Y>-3155.835</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000810"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3710.382</zmn:X><zmn:Y>-3155.706</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000811"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3711.928</zmn:X><zmn:Y>-3158.252</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000812"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3710.696</zmn:X><zmn:Y>-3164.710</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000813"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3719.984</zmn:X><zmn:Y>-3186.724</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000814"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3717.534</zmn:X><zmn:Y>-3181.748</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000815"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3705.542</zmn:X><zmn:Y>-3158.052</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000816"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3705.026</zmn:X><zmn:Y>-3157.991</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000817"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3721.110</zmn:X><zmn:Y>-3149.506</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000818"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3714.588</zmn:X><zmn:Y>-3153.048</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000819"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3718.611</zmn:X><zmn:Y>-3160.954</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000820"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3713.044</zmn:X><zmn:Y>-3163.781</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000821"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3712.684</zmn:X><zmn:Y>-3154.515</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000822"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3705.272</zmn:X><zmn:Y>-3144.359</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000823"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3730.480</zmn:X><zmn:Y>-3154.858</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000824"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3744.683</zmn:X><zmn:Y>-3101.763</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000825"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3738.233</zmn:X><zmn:Y>-3148.925</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000826"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3731.530</zmn:X><zmn:Y>-3152.537</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000827"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3762.688</zmn:X><zmn:Y>-3101.331</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000828"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3769.639</zmn:X><zmn:Y>-3101.235</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000829"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3771.033</zmn:X><zmn:Y>-3133.118</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000830"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3771.616</zmn:X><zmn:Y>-3147.685</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000831"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3742.358</zmn:X><zmn:Y>-3026.643</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000832"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3742.614</zmn:X><zmn:Y>-3027.836</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000833"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3725.555</zmn:X><zmn:Y>-3031.349</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000834"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3731.272</zmn:X><zmn:Y>-3033.411</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000835"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3735.222</zmn:X><zmn:Y>-3036.414</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000836"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3737.779</zmn:X><zmn:Y>-3039.203</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000837"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3739.833</zmn:X><zmn:Y>-3043.284</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000838"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3741.492</zmn:X><zmn:Y>-3049.023</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000839"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3741.928</zmn:X><zmn:Y>-3051.656</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000840"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3741.934</zmn:X><zmn:Y>-3052.545</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000841"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3741.661</zmn:X><zmn:Y>-3054.879</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000842"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3740.778</zmn:X><zmn:Y>-3058.562</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000843"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3739.559</zmn:X><zmn:Y>-3061.453</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000844"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3738.535</zmn:X><zmn:Y>-3063.073</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000845"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3737.023</zmn:X><zmn:Y>-3065.204</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000846"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3736.649</zmn:X><zmn:Y>-3065.698</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000847"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3734.029</zmn:X><zmn:Y>-3068.340</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000848"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3731.320</zmn:X><zmn:Y>-3069.837</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000849"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3751.069</zmn:X><zmn:Y>-3067.929</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000850"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3746.143</zmn:X><zmn:Y>-3072.808</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000851"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3738.110</zmn:X><zmn:Y>-3077.203</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000852"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3751.228</zmn:X><zmn:Y>-3067.745</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000853"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3769.447</zmn:X><zmn:Y>-3071.496</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000854"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3802.134</zmn:X><zmn:Y>-3077.970</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000855"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3802.084</zmn:X><zmn:Y>-3078.329</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000856"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3806.958</zmn:X><zmn:Y>-3101.413</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000857"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3806.767</zmn:X><zmn:Y>-3113.839</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000858"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3809.204</zmn:X><zmn:Y>-3124.741</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000859"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3812.380</zmn:X><zmn:Y>-3139.729</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000860"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3759.519</zmn:X><zmn:Y>-2996.513</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000861"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3757.979</zmn:X><zmn:Y>-3009.608</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000862"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3757.347</zmn:X><zmn:Y>-3023.660</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000863"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3756.503</zmn:X><zmn:Y>-3041.468</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000864"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3755.414</zmn:X><zmn:Y>-3050.649</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000865"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3753.466</zmn:X><zmn:Y>-3065.558</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000866"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3805.525</zmn:X><zmn:Y>-2968.095</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000867"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3783.535</zmn:X><zmn:Y>-2976.022</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000868"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3783.680</zmn:X><zmn:Y>-2976.615</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000869"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3784.267</zmn:X><zmn:Y>-2976.432</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000870"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3785.779</zmn:X><zmn:Y>-2981.151</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000871"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3801.182</zmn:X><zmn:Y>-2976.198</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000872"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3802.393</zmn:X><zmn:Y>-2975.823</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000873"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3801.873</zmn:X><zmn:Y>-2977.661</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000874"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3802.793</zmn:X><zmn:Y>-2978.035</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000875"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3797.044</zmn:X><zmn:Y>-3002.114</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000876"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3796.404</zmn:X><zmn:Y>-3008.849</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000877"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3796.333</zmn:X><zmn:Y>-3009.095</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000878"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3796.231</zmn:X><zmn:Y>-3012.172</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000879"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3796.550</zmn:X><zmn:Y>-3022.066</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000880"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3797.936</zmn:X><zmn:Y>-3038.502</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000881"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3800.159</zmn:X><zmn:Y>-3062.763</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000882"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3807.363</zmn:X><zmn:Y>-3079.038</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000883"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3807.655</zmn:X><zmn:Y>-3062.258</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000884"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3808.243</zmn:X><zmn:Y>-3029.126</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000885"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3808.548</zmn:X><zmn:Y>-3010.060</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000886"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3814.118</zmn:X><zmn:Y>-3008.741</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000887"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3817.572</zmn:X><zmn:Y>-3007.924</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000894"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3805.758</zmn:X><zmn:Y>-2969.175</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000895"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3799.854</zmn:X><zmn:Y>-2971.210</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000896"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3809.836</zmn:X><zmn:Y>-2980.362</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000897"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3804.966</zmn:X><zmn:Y>-3000.524</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000898"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3803.816</zmn:X><zmn:Y>-3009.367</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000899"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3805.094</zmn:X><zmn:Y>-3028.417</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000900"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3813.051</zmn:X><zmn:Y>-2981.445</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000901"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3808.187</zmn:X><zmn:Y>-3002.071</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000902"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3807.332</zmn:X><zmn:Y>-3010.396</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000903"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3815.650</zmn:X><zmn:Y>-2982.329</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000904"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3816.492</zmn:X><zmn:Y>-2994.684</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000905"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3816.277</zmn:X><zmn:Y>-2994.994</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000906"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3815.675</zmn:X><zmn:Y>-2997.657</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000907"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3815.487</zmn:X><zmn:Y>-2998.118</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000908"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3814.557</zmn:X><zmn:Y>-3002.816</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000000909"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3811.767</zmn:X><zmn:Y>-2972.850</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000004935"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3583.961</zmn:X><zmn:Y>-3021.688</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000005051"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3685.091</zmn:X><zmn:Y>-3190.022</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Point id="P000005052"><zmn:GM_Point.position><zmn:DirectPosition><zmn:X>-3692.812</zmn:X><zmn:Y>-3208.608</zmn:Y></zmn:DirectPosition></zmn:GM_Point.position></zmn:GM_Point><zmn:GM_Curve id="C000008305"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008305" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000546" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000545" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008306"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008306" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000545" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000502" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008307"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008307" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000502" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000501" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008308"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008308" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000501" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000577" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008309"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008309" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000577" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000468" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008310"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008310" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000468" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000467" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008311"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008311" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000467" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000598" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008312"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008312" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000598" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000546" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008313"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008313" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000765" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000773" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008314"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008314" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000773" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000772" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008315"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008315" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000772" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000774" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008316"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008316" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000774" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000775" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008317"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008317" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000775" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000766" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008318"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008318" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000766" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000765" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008319"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008319" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000593" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000592" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008320"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008320" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000592" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000591" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008321"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008321" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000591" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000386" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008322"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008322" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000386" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000385" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008323"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008323" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000385" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000384" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008324"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008324" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000384" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000740" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008325"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008325" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000740" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000595" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008326"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008326" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000595" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000594" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008327"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008327" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000594" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000593" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008328"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008328" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000643" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000644" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008329"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008329" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000644" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000645" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008330"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008330" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000645" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000596" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008331"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008331" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000596" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000637" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008332"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008332" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000637" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000638" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008333"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008333" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000638" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000639" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008334"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008334" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000639" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000640" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008335"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008335" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000640" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000641" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008336"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008336" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000641" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000642" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008337"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008337" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000642" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000643" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008338"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008338" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000753" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000754" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008339"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008339" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000754" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000755" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008340"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008340" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000755" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000756" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008341"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008341" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000756" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000646" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008342"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008342" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000646" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000642" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008343"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008343" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000642" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000641" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008344"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008344" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000641" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000699" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008345"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008345" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000699" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000698" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008346"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008346" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000698" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000751" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008347"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008347" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000751" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000750" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008348"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008348" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000750" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000749" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008349"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008349" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000749" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000752" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008350"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008350" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000752" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000753" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008351"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008351" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000779" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000780" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008352"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008352" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000780" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000754" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008353"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008353" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000754" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000753" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008354"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008354" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000753" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000771" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008355"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008355" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000771" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000770" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008356"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008356" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000770" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000776" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008357"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008357" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000776" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000777" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008358"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008358" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000777" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000778" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008359"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008359" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000778" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000779" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008360"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008360" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000799" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000778" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008361"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008361" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000778" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000777" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008362"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008362" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000777" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000800" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008363"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008363" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000800" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000799" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008364"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008364" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000793" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000794" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008365"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008365" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000794" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000795" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008366"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008366" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000795" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000796" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008367"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008367" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000796" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000797" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008368"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008368" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000797" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000798" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008369"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008369" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000798" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000799" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008370"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008370" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000799" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000800" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008371"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008371" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000800" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000801" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008372"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008372" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000801" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000769" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008373"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008373" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000769" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000768" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008374"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008374" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000768" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000791" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008375"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008375" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000791" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000790" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008376"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008376" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000790" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000789" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008377"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008377" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000789" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000787" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008378"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008378" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000787" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000792" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008379"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008379" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000792" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000793" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008380"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008380" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000860" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000728" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008381"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008381" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000728" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000718" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008382"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008382" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000718" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000717" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008383"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008383" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000717" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000716" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008384"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008384" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000716" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000715" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008385"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008385" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000715" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000714" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008386"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008386" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000714" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000866" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008387"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008387" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000866" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000867" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008388"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008388" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000867" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000868" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008389"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008389" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000868" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000869" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008390"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008390" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000869" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000870" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008391"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008391" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000870" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000871" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008392"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008392" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000871" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000872" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008393"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008393" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000872" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000873" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008394"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008394" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000873" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000874" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008395"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008395" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000874" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000875" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008396"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008396" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000875" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000876" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008397"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008397" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000876" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000877" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008398"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008398" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000877" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000878" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008399"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008399" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000878" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000879" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008400"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008400" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000879" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000880" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008401"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008401" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000880" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000881" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008402"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008402" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000881" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000854" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008403"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008403" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000854" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000853" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008404"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008404" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000853" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000852" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008405"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008405" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000852" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000865" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008406"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008406" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000865" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000864" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008407"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008407" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000864" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000863" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008408"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008408" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000863" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000862" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008409"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008409" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000862" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000861" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008410"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008410" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000861" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000860" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008411"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008411" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000830" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000671" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008412"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008412" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000671" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000663" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008413"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008413" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000663" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000662" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008414"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008414" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000662" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000661" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008415"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008415" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000661" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000660" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008416"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008416" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000660" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000826" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008417"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008417" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000826" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000825" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008418"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008418" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000825" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000824" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008419"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008419" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000824" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000827" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008420"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008420" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000827" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000828" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008421"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008421" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000828" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000829" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008422"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008422" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000829" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000830" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008423"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008423" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000824" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000825" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008424"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008424" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000825" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000826" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008425"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008425" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000826" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000660" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008426"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008426" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000660" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000659" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008427"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008427" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000659" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000823" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008428"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008428" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000823" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000819" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008429"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008429" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000819" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000818" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008430"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008430" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000818" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000817" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008431"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008431" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000817" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000797" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008432"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008432" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000797" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000796" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008433"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008433" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000796" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000795" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008434"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008434" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000795" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000794" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008435"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008435" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000794" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000824" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008436"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008436" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000819" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000820" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008437"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008437" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000820" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000656" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008438"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008438" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000656" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000655" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008439"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008439" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000655" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000812" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008440"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008440" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000812" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000811" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008441"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008441" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000811" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000821" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008442"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008442" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000821" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000810" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008443"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008443" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000810" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000822" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008444"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008444" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000822" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000807" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008445"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008445" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000807" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000806" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008446"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008446" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000806" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000778" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008447"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008447" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000778" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000799" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008448"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008448" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000799" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000798" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008449"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008449" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000798" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000797" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008450"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008450" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000797" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000817" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008451"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008451" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000817" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000818" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008452"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008452" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000818" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000819" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008453"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008453" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000656" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000820" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008454"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008454" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000820" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000819" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008455"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008455" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000819" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000823" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008456"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008456" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000823" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000659" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008457"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008457" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000659" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000658" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008458"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008458" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000658" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000657" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008459"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008459" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000657" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000656" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008460"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008460" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000808" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000809" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008461"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008461" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000809" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000810" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008462"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008462" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000810" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000811" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008463"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008463" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000811" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000812" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008464"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008464" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000812" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000655" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008465"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008465" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000655" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000654" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008466"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008466" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000654" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000813" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008467"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008467" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000813" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000814" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008468"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008468" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000814" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000805" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008469"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008469" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000805" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000804" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008470"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008470" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000804" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000815" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008471"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008471" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000815" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000803" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008472"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008472" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000803" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000816" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008473"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008473" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000816" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000783" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008474"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008474" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000783" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000781" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008475"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008475" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000781" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000755" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008476"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008476" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000755" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000754" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008477"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008477" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000754" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000780" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008478"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008478" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000780" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000779" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008479"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008479" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000779" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000778" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008480"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008480" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000778" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000806" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008481"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008481" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000806" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000807" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008482"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008482" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000807" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000808" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008483"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008483" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000652" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000802" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008484"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008484" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000802" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000805" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008485"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008485" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000805" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000814" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008486"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008486" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000814" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000813" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008487"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008487" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000813" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000654" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008488"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008488" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000654" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000653" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008489"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008489" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000653" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000652" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008490"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008490" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000802" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000652" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008491"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008491" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000652" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000651" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008492"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008492" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000651" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000763" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008493"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008493" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000763" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000762" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008494"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008494" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000762" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000761" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008495"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008495" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000761" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000760" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008496"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008496" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000760" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000782" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008497"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008497" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000782" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000781" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008498"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008498" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000781" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000783" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008499"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008499" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000783" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000784" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008500"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008500" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000784" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000785" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008501"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008501" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000785" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000802" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008502"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008502" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000648" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000649" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008503"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008503" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000649" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000650" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008504"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008504" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000650" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000597" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008505"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008505" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000597" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000645" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008506"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008506" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000645" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000644" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008507"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008507" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000644" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000643" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008508"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008508" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000643" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000642" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008509"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008509" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000642" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000646" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008510"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008510" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000646" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000647" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008511"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008511" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000647" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000648" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008512"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008512" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000384" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000736" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008513"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008513" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000736" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000737" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008514"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008514" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000737" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000738" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008515"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008515" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000738" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000739" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008516"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008516" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000739" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000740" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008517"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008517" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000740" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000384" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008518"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008518" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000862" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000831" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008519"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008519" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000831" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000731" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008520"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008520" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000731" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000730" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008521"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008521" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000730" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000729" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008522"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008522" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000729" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000728" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008523"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008523" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000728" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000860" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008524"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008524" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000860" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000861" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008525"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008525" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000861" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000862" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008526"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008526" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000755" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000781" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008527"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008527" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000781" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000782" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008528"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008528" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000782" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000760" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008529"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008529" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000760" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000756" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008530"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008530" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000756" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000755" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008531"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008531" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000698" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000697" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008532"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008532" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000697" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000745" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008533"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008533" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000745" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000744" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008534"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008534" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000744" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000748" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008535"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008535" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000748" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000749" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008536"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008536" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000749" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000750" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008537"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008537" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000750" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000751" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008538"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008538" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000751" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000698" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008539"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008539" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000748" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000744" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008540"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008540" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000744" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000743" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008541"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008541" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000743" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000742" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008542"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008542" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000742" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000757" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008543"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008543" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000757" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000758" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008544"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008544" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000758" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000759" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008545"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008545" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000759" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000748" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008546"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008546" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000748" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000759" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008547"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008547" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000759" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000753" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008548"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008548" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000753" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000752" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008549"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008549" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000752" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000749" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008550"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008550" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000749" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000748" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008551"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008551" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000771" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000753" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008552"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008552" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000753" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000759" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008553"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008553" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000759" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000758" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008554"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008554" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000758" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000771" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008555"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008555" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000769" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000770" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008556"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008556" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000770" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000771" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008557"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008557" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000771" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000758" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008558"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008558" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000758" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000757" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008559"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008559" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000757" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000742" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008560"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008560" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000742" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000741" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008561"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008561" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000741" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000739" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008562"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008562" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000739" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000738" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008563"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008563" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000738" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000737" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008564"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008564" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000737" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000736" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008565"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008565" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000736" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000735" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008566"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008566" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000735" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000765" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008567"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008567" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000765" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000766" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008568"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008568" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000766" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000767" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008569"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008569" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000767" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000768" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008570"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008570" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000768" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000769" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008571"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008571" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000772" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000732" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008572"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008572" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000732" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000731" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008573"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008573" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000731" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000831" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008574"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008574" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000831" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000832" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008575"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008575" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000832" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000833" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008576"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008576" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000833" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000774" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008577"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008577" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000774" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000772" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008578"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008578" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000843" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000842" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008579"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008579" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000842" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000841" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008580"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008580" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000841" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000840" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008581"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008581" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000840" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000839" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008582"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008582" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000839" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000838" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008583"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008583" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000838" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000837" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008584"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008584" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000837" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000836" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008585"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008585" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000836" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000835" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008586"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008586" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000835" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000834" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008587"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008587" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000834" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000833" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008588"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008588" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000833" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000832" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008589"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008589" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000832" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000849" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008590"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008590" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000849" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000850" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008591"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008591" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000850" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000851" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008592"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008592" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000851" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000793" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008593"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008593" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000793" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000792" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008594"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008594" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000792" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000787" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008595"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008595" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000787" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000786" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008596"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008596" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000786" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000848" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008597"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008597" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000848" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000847" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008598"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008598" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000847" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000846" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008599"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008599" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000846" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000845" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008600"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008600" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000845" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000844" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008601"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008601" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000844" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000843" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008602"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008602" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000766" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000775" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008603"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008603" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000775" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000786" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008604"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008604" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000786" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000787" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008605"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008605" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000787" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000788" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008606"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008606" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000788" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000767" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008607"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008607" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000767" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000766" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008608"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008608" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000765" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000735" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008609"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008609" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000735" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000734" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008610"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008610" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000734" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000733" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008611"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008611" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000733" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000732" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008612"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008612" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000732" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000772" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008613"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008613" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000772" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000773" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008614"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008614" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000773" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000765" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008615"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008615" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000838" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000839" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008616"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008616" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000839" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000840" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008617"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008617" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000840" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000841" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008618"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008618" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000841" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000842" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008619"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008619" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000842" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000843" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008620"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008620" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000843" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000844" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008621"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008621" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000844" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000845" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008622"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008622" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000845" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000846" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008623"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008623" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000846" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000847" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008624"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008624" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000847" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000848" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008625"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008625" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000848" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000786" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008626"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008626" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000786" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000775" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008627"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008627" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000775" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000774" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008628"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008628" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000774" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000833" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008629"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008629" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000833" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000834" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008630"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008630" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000834" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000835" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008631"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008631" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000835" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000836" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008632"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008632" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000836" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000837" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008633"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008633" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000837" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000838" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008634"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008634" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000769" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000801" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008635"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008635" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000801" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000800" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008636"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008636" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000800" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000777" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008637"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008637" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000777" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000776" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008638"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008638" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000776" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000770" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008639"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008639" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000770" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000769" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008640"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008640" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000768" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000767" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008641"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008641" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000767" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000788" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008642"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008642" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000788" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000787" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008643"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008643" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000787" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000789" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008644"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008644" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000789" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000790" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008645"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008645" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000790" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000791" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008646"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008646" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000791" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000768" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008647"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008647" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000785" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000784" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008648"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008648" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000784" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000803" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008649"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008649" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000803" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000804" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008650"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008650" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000804" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000805" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008651"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008651" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000805" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000802" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008652"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008652" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000802" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000785" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008653"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008653" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000853" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000854" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008654"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008654" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000854" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000855" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008655"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008655" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000855" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000856" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008656"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008656" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000856" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000857" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008657"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008657" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000857" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000858" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008658"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008658" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000858" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000859" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008659"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008659" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000859" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000674" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008660"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008660" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000674" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000673" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008661"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008661" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000673" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000672" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008662"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008662" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000672" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000671" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008663"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008663" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000671" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000830" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008664"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008664" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000830" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000829" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008665"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008665" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000829" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000828" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008666"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008666" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000828" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000827" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008667"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008667" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000827" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000824" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008668"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008668" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000824" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000794" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008669"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008669" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000794" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000793" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008670"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008670" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000793" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000851" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008671"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008671" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000851" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000850" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008672"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008672" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000850" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000849" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008673"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008673" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000849" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000852" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008674"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008674" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000852" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000853" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008675"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008675" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000849" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000832" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008676"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008676" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000832" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000831" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008677"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008677" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000831" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000862" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008678"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008678" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000862" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000863" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008679"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008679" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000863" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000864" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008680"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008680" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000864" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000865" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008681"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008681" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000865" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000852" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008682"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008682" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000852" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000849" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008683"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008683" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000745" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000746" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008684"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008684" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000746" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000747" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008685"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008685" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000747" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000595" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008686"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008686" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000595" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000740" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008687"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008687" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000740" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000739" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008688"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008688" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000739" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000741" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008689"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008689" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000741" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000742" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008690"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008690" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000742" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000743" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008691"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008691" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000743" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000744" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008692"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008692" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000744" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000745" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008693"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008693" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000640" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000639" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008694"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008694" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000639" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000638" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008695"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008695" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000638" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000696" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008696"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008696" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000696" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000697" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008697"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008697" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000697" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000698" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008698"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008698" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000698" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000699" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008699"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008699" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000699" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000641" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008700"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008700" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000641" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000640" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008701"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008701" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000810" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000821" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008702"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008702" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000821" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000811" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008703"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008703" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000811" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000810" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008704"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008704" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000822" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000810" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008705"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008705" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000810" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000809" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008706"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008706" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000809" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000808" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008707"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008707" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000808" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000807" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008708"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008708" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000807" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000822" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008709"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008709" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000816" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000803" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008710"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008710" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000803" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000784" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008711"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008711" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000784" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000783" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008712"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008712" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000783" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000816" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008713"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008713" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000803" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000815" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008714"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008714" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000815" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000804" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008715"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008715" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000804" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000803" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008716"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008716" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000876" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000875" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008717"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008717" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000875" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000874" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008718"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008718" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000874" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000896" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008719"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008719" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000896" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000897" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008720"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008720" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000897" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000898" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008721"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008721" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000898" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000899" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008722"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008722" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000899" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000883" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008723"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008723" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000883" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000882" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008724"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008724" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000882" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000854" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008725"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008725" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000854" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000881" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008726"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008726" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000881" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000880" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008727"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008727" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000880" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000879" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008728"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008728" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000879" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000878" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008729"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008729" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000878" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000877" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008730"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008730" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000877" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000876" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008731"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008731" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000901" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000902" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008732"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008732" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000902" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000884" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008733"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008733" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000884" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000883" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008734"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008734" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000883" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000899" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008735"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008735" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000899" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000898" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008736"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008736" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000898" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000897" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008737"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008737" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000897" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000896" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008738"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008738" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000896" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000900" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008739"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008739" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000900" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000901" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008740"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008740" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000905" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000906" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008741"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008741" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000906" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000907" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008742"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008742" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000907" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000908" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008743"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008743" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000908" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000886" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008744"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008744" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000886" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000885" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008745"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008745" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000885" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000884" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008746"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008746" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000884" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000902" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008747"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008747" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000902" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000901" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008748"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008748" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000901" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000900" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008749"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008749" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000900" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000903" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008750"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008750" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000903" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000904" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008751"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008751" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000904" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000905" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008752"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008752" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000887" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000886" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008753"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008753" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000886" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000908" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008754"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008754" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000908" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000907" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008755"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008755" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000907" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000906" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008756"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008756" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000906" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000905" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008757"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008757" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000905" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000904" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008758"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008758" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000904" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000887" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008759"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008759" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000869" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000868" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008760"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008760" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000868" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000867" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008761"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008761" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000867" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000866" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008762"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008762" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000866" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000894" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008763"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008763" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000894" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000895" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008764"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008764" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000895" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000871" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008765"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008765" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000871" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000870" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008766"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008766" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000870" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000869" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008767"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008767" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000871" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000895" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008768"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008768" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000895" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000894" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008769"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008769" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000894" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000866" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008770"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008770" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000866" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000714" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008771"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008771" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000714" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000909" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008772"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008772" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000909" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000872" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008773"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008773" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000872" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000871" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008774"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008774" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000900" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000896" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008775"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008775" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000896" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000874" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008776"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008776" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000874" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000873" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008777"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008777" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000873" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000872" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008778"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008778" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000872" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000909" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008779"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008779" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000909" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000714" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008780"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008780" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000714" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000713" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008781"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008781" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000713" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000903" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008782"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008782" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000903" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000900" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008783"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008783" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000882" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000856" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008784"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008784" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000856" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000855" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008785"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008785" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000855" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000854" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008786"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008786" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000854" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000882" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008787"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008787" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000004935" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000637" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008788"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008788" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000637" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000596" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008789"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008789" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000596" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000645" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008790"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008790" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000645" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000597" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008791"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008791" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000597" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000650" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008792"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008792" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000650" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000522" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008793"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008793" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000522" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000546" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008794"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008794" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000546" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000598" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008795"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008795" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000598" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000467" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008796"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008796" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000467" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000466" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008797"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008797" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000466" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000465" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008798"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008798" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000465" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000576" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008799"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008799" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000576" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000580" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008800"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008800" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000580" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000581" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008801"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008801" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000581" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000582" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008802"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008802" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000582" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000583" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008803"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008803" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000583" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000584" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008804"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008804" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000584" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000585" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008805"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008805" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000585" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000586" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008806"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008806" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000586" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000587" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008807"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008807" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000587" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000588" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008808"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008808" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000588" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000589" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008809"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008809" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000589" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000590" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008810"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008810" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000590" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000388" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008811"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008811" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000388" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000004935" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008812"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008812" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000387" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000386" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008813"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008813" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000386" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000591" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008814"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008814" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000591" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000592" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008815"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008815" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000592" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000593" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008816"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008816" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000593" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000594" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008817"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008817" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000594" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000595" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008818"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008818" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000595" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000747" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008819"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008819" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000747" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000746" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008820"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008820" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000746" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000745" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008821"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008821" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000745" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000697" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008822"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008822" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000697" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000696" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008823"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008823" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000696" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000638" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008824"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008824" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000638" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000637" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008825"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008825" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000637" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000004935" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000008826"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000008826" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000004935" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000387" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011927"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011927" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000764" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005051" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011928"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011928" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005051" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005052" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011929"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011929" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005052" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000649" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011930"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011930" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000649" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000648" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011931"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011931" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000648" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000764" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011956"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011956" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000764" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000648" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011957"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011957" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000648" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000647" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011958"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011958" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000647" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000646" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011959"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011959" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000646" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000756" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011960"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011960" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000756" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000760" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011961"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011961" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000760" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000761" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011962"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011962" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000761" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000762" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011963"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011963" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000762" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000763" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011964"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011964" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000763" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005051" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011965"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011965" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005051" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000764" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011975"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011975" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005051" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000763" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011976"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011976" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000763" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000651" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011977"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011977" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000000651" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005052" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Curve id="C000011978"><zmn:GM_OrientablePrimitive.orientation>+</zmn:GM_OrientablePrimitive.orientation><zmn:GM_OrientablePrimitive.primitive idref="C000011978" /><zmn:GM_Curve.segment><zmn:GM_LineString><zmn:GM_LineString.controlPoint><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005052" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column><zmn:GM_PointArray.column><zmn:GM_Position.indirect><zmn:GM_PointRef.point idref="P000005051" /></zmn:GM_Position.indirect></zmn:GM_PointArray.column></zmn:GM_LineString.controlPoint></zmn:GM_LineString></zmn:GM_Curve.segment></zmn:GM_Curve><zmn:GM_Surface id="F000001187"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008305" /><zmn:GM_CompositeCurve.generator idref="C000008306" /><zmn:GM_CompositeCurve.generator idref="C000008307" /><zmn:GM_CompositeCurve.generator idref="C000008308" /><zmn:GM_CompositeCurve.generator idref="C000008309" /><zmn:GM_CompositeCurve.generator idref="C000008310" /><zmn:GM_CompositeCurve.generator idref="C000008311" /><zmn:GM_CompositeCurve.generator idref="C000008312" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001188"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008313" /><zmn:GM_CompositeCurve.generator idref="C000008314" /><zmn:GM_CompositeCurve.generator idref="C000008315" /><zmn:GM_CompositeCurve.generator idref="C000008316" /><zmn:GM_CompositeCurve.generator idref="C000008317" /><zmn:GM_CompositeCurve.generator idref="C000008318" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001189"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008319" /><zmn:GM_CompositeCurve.generator idref="C000008320" /><zmn:GM_CompositeCurve.generator idref="C000008321" /><zmn:GM_CompositeCurve.generator idref="C000008322" /><zmn:GM_CompositeCurve.generator idref="C000008323" /><zmn:GM_CompositeCurve.generator idref="C000008324" /><zmn:GM_CompositeCurve.generator idref="C000008325" /><zmn:GM_CompositeCurve.generator idref="C000008326" /><zmn:GM_CompositeCurve.generator idref="C000008327" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001190"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008328" /><zmn:GM_CompositeCurve.generator idref="C000008329" /><zmn:GM_CompositeCurve.generator idref="C000008330" /><zmn:GM_CompositeCurve.generator idref="C000008331" /><zmn:GM_CompositeCurve.generator idref="C000008332" /><zmn:GM_CompositeCurve.generator idref="C000008333" /><zmn:GM_CompositeCurve.generator idref="C000008334" /><zmn:GM_CompositeCurve.generator idref="C000008335" /><zmn:GM_CompositeCurve.generator idref="C000008336" /><zmn:GM_CompositeCurve.generator idref="C000008337" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001191"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008338" /><zmn:GM_CompositeCurve.generator idref="C000008339" /><zmn:GM_CompositeCurve.generator idref="C000008340" /><zmn:GM_CompositeCurve.generator idref="C000008341" /><zmn:GM_CompositeCurve.generator idref="C000008342" /><zmn:GM_CompositeCurve.generator idref="C000008343" /><zmn:GM_CompositeCurve.generator idref="C000008344" /><zmn:GM_CompositeCurve.generator idref="C000008345" /><zmn:GM_CompositeCurve.generator idref="C000008346" /><zmn:GM_CompositeCurve.generator idref="C000008347" /><zmn:GM_CompositeCurve.generator idref="C000008348" /><zmn:GM_CompositeCurve.generator idref="C000008349" /><zmn:GM_CompositeCurve.generator idref="C000008350" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001192"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008351" /><zmn:GM_CompositeCurve.generator idref="C000008352" /><zmn:GM_CompositeCurve.generator idref="C000008353" /><zmn:GM_CompositeCurve.generator idref="C000008354" /><zmn:GM_CompositeCurve.generator idref="C000008355" /><zmn:GM_CompositeCurve.generator idref="C000008356" /><zmn:GM_CompositeCurve.generator idref="C000008357" /><zmn:GM_CompositeCurve.generator idref="C000008358" /><zmn:GM_CompositeCurve.generator idref="C000008359" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001193"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008360" /><zmn:GM_CompositeCurve.generator idref="C000008361" /><zmn:GM_CompositeCurve.generator idref="C000008362" /><zmn:GM_CompositeCurve.generator idref="C000008363" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001194"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008364" /><zmn:GM_CompositeCurve.generator idref="C000008365" /><zmn:GM_CompositeCurve.generator idref="C000008366" /><zmn:GM_CompositeCurve.generator idref="C000008367" /><zmn:GM_CompositeCurve.generator idref="C000008368" /><zmn:GM_CompositeCurve.generator idref="C000008369" /><zmn:GM_CompositeCurve.generator idref="C000008370" /><zmn:GM_CompositeCurve.generator idref="C000008371" /><zmn:GM_CompositeCurve.generator idref="C000008372" /><zmn:GM_CompositeCurve.generator idref="C000008373" /><zmn:GM_CompositeCurve.generator idref="C000008374" /><zmn:GM_CompositeCurve.generator idref="C000008375" /><zmn:GM_CompositeCurve.generator idref="C000008376" /><zmn:GM_CompositeCurve.generator idref="C000008377" /><zmn:GM_CompositeCurve.generator idref="C000008378" /><zmn:GM_CompositeCurve.generator idref="C000008379" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001195"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008380" /><zmn:GM_CompositeCurve.generator idref="C000008381" /><zmn:GM_CompositeCurve.generator idref="C000008382" /><zmn:GM_CompositeCurve.generator idref="C000008383" /><zmn:GM_CompositeCurve.generator idref="C000008384" /><zmn:GM_CompositeCurve.generator idref="C000008385" /><zmn:GM_CompositeCurve.generator idref="C000008386" /><zmn:GM_CompositeCurve.generator idref="C000008387" /><zmn:GM_CompositeCurve.generator idref="C000008388" /><zmn:GM_CompositeCurve.generator idref="C000008389" /><zmn:GM_CompositeCurve.generator idref="C000008390" /><zmn:GM_CompositeCurve.generator idref="C000008391" /><zmn:GM_CompositeCurve.generator idref="C000008392" /><zmn:GM_CompositeCurve.generator idref="C000008393" /><zmn:GM_CompositeCurve.generator idref="C000008394" /><zmn:GM_CompositeCurve.generator idref="C000008395" /><zmn:GM_CompositeCurve.generator idref="C000008396" /><zmn:GM_CompositeCurve.generator idref="C000008397" /><zmn:GM_CompositeCurve.generator idref="C000008398" /><zmn:GM_CompositeCurve.generator idref="C000008399" /><zmn:GM_CompositeCurve.generator idref="C000008400" /><zmn:GM_CompositeCurve.generator idref="C000008401" /><zmn:GM_CompositeCurve.generator idref="C000008402" /><zmn:GM_CompositeCurve.generator idref="C000008403" /><zmn:GM_CompositeCurve.generator idref="C000008404" /><zmn:GM_CompositeCurve.generator idref="C000008405" /><zmn:GM_CompositeCurve.generator idref="C000008406" /><zmn:GM_CompositeCurve.generator idref="C000008407" /><zmn:GM_CompositeCurve.generator idref="C000008408" /><zmn:GM_CompositeCurve.generator idref="C000008409" /><zmn:GM_CompositeCurve.generator idref="C000008410" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001196"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008411" /><zmn:GM_CompositeCurve.generator idref="C000008412" /><zmn:GM_CompositeCurve.generator idref="C000008413" /><zmn:GM_CompositeCurve.generator idref="C000008414" /><zmn:GM_CompositeCurve.generator idref="C000008415" /><zmn:GM_CompositeCurve.generator idref="C000008416" /><zmn:GM_CompositeCurve.generator idref="C000008417" /><zmn:GM_CompositeCurve.generator idref="C000008418" /><zmn:GM_CompositeCurve.generator idref="C000008419" /><zmn:GM_CompositeCurve.generator idref="C000008420" /><zmn:GM_CompositeCurve.generator idref="C000008421" /><zmn:GM_CompositeCurve.generator idref="C000008422" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001197"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008423" /><zmn:GM_CompositeCurve.generator idref="C000008424" /><zmn:GM_CompositeCurve.generator idref="C000008425" /><zmn:GM_CompositeCurve.generator idref="C000008426" /><zmn:GM_CompositeCurve.generator idref="C000008427" /><zmn:GM_CompositeCurve.generator idref="C000008428" /><zmn:GM_CompositeCurve.generator idref="C000008429" /><zmn:GM_CompositeCurve.generator idref="C000008430" /><zmn:GM_CompositeCurve.generator idref="C000008431" /><zmn:GM_CompositeCurve.generator idref="C000008432" /><zmn:GM_CompositeCurve.generator idref="C000008433" /><zmn:GM_CompositeCurve.generator idref="C000008434" /><zmn:GM_CompositeCurve.generator idref="C000008435" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001198"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008436" /><zmn:GM_CompositeCurve.generator idref="C000008437" /><zmn:GM_CompositeCurve.generator idref="C000008438" /><zmn:GM_CompositeCurve.generator idref="C000008439" /><zmn:GM_CompositeCurve.generator idref="C000008440" /><zmn:GM_CompositeCurve.generator idref="C000008441" /><zmn:GM_CompositeCurve.generator idref="C000008442" /><zmn:GM_CompositeCurve.generator idref="C000008443" /><zmn:GM_CompositeCurve.generator idref="C000008444" /><zmn:GM_CompositeCurve.generator idref="C000008445" /><zmn:GM_CompositeCurve.generator idref="C000008446" /><zmn:GM_CompositeCurve.generator idref="C000008447" /><zmn:GM_CompositeCurve.generator idref="C000008448" /><zmn:GM_CompositeCurve.generator idref="C000008449" /><zmn:GM_CompositeCurve.generator idref="C000008450" /><zmn:GM_CompositeCurve.generator idref="C000008451" /><zmn:GM_CompositeCurve.generator idref="C000008452" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001199"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008453" /><zmn:GM_CompositeCurve.generator idref="C000008454" /><zmn:GM_CompositeCurve.generator idref="C000008455" /><zmn:GM_CompositeCurve.generator idref="C000008456" /><zmn:GM_CompositeCurve.generator idref="C000008457" /><zmn:GM_CompositeCurve.generator idref="C000008458" /><zmn:GM_CompositeCurve.generator idref="C000008459" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001200"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008460" /><zmn:GM_CompositeCurve.generator idref="C000008461" /><zmn:GM_CompositeCurve.generator idref="C000008462" /><zmn:GM_CompositeCurve.generator idref="C000008463" /><zmn:GM_CompositeCurve.generator idref="C000008464" /><zmn:GM_CompositeCurve.generator idref="C000008465" /><zmn:GM_CompositeCurve.generator idref="C000008466" /><zmn:GM_CompositeCurve.generator idref="C000008467" /><zmn:GM_CompositeCurve.generator idref="C000008468" /><zmn:GM_CompositeCurve.generator idref="C000008469" /><zmn:GM_CompositeCurve.generator idref="C000008470" /><zmn:GM_CompositeCurve.generator idref="C000008471" /><zmn:GM_CompositeCurve.generator idref="C000008472" /><zmn:GM_CompositeCurve.generator idref="C000008473" /><zmn:GM_CompositeCurve.generator idref="C000008474" /><zmn:GM_CompositeCurve.generator idref="C000008475" /><zmn:GM_CompositeCurve.generator idref="C000008476" /><zmn:GM_CompositeCurve.generator idref="C000008477" /><zmn:GM_CompositeCurve.generator idref="C000008478" /><zmn:GM_CompositeCurve.generator idref="C000008479" /><zmn:GM_CompositeCurve.generator idref="C000008480" /><zmn:GM_CompositeCurve.generator idref="C000008481" /><zmn:GM_CompositeCurve.generator idref="C000008482" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001201"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008483" /><zmn:GM_CompositeCurve.generator idref="C000008484" /><zmn:GM_CompositeCurve.generator idref="C000008485" /><zmn:GM_CompositeCurve.generator idref="C000008486" /><zmn:GM_CompositeCurve.generator idref="C000008487" /><zmn:GM_CompositeCurve.generator idref="C000008488" /><zmn:GM_CompositeCurve.generator idref="C000008489" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001202"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008490" /><zmn:GM_CompositeCurve.generator idref="C000008491" /><zmn:GM_CompositeCurve.generator idref="C000008492" /><zmn:GM_CompositeCurve.generator idref="C000008493" /><zmn:GM_CompositeCurve.generator idref="C000008494" /><zmn:GM_CompositeCurve.generator idref="C000008495" /><zmn:GM_CompositeCurve.generator idref="C000008496" /><zmn:GM_CompositeCurve.generator idref="C000008497" /><zmn:GM_CompositeCurve.generator idref="C000008498" /><zmn:GM_CompositeCurve.generator idref="C000008499" /><zmn:GM_CompositeCurve.generator idref="C000008500" /><zmn:GM_CompositeCurve.generator idref="C000008501" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001203"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008502" /><zmn:GM_CompositeCurve.generator idref="C000008503" /><zmn:GM_CompositeCurve.generator idref="C000008504" /><zmn:GM_CompositeCurve.generator idref="C000008505" /><zmn:GM_CompositeCurve.generator idref="C000008506" /><zmn:GM_CompositeCurve.generator idref="C000008507" /><zmn:GM_CompositeCurve.generator idref="C000008508" /><zmn:GM_CompositeCurve.generator idref="C000008509" /><zmn:GM_CompositeCurve.generator idref="C000008510" /><zmn:GM_CompositeCurve.generator idref="C000008511" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001204"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008512" /><zmn:GM_CompositeCurve.generator idref="C000008513" /><zmn:GM_CompositeCurve.generator idref="C000008514" /><zmn:GM_CompositeCurve.generator idref="C000008515" /><zmn:GM_CompositeCurve.generator idref="C000008516" /><zmn:GM_CompositeCurve.generator idref="C000008517" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001205"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008518" /><zmn:GM_CompositeCurve.generator idref="C000008519" /><zmn:GM_CompositeCurve.generator idref="C000008520" /><zmn:GM_CompositeCurve.generator idref="C000008521" /><zmn:GM_CompositeCurve.generator idref="C000008522" /><zmn:GM_CompositeCurve.generator idref="C000008523" /><zmn:GM_CompositeCurve.generator idref="C000008524" /><zmn:GM_CompositeCurve.generator idref="C000008525" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001206"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008526" /><zmn:GM_CompositeCurve.generator idref="C000008527" /><zmn:GM_CompositeCurve.generator idref="C000008528" /><zmn:GM_CompositeCurve.generator idref="C000008529" /><zmn:GM_CompositeCurve.generator idref="C000008530" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001207"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008531" /><zmn:GM_CompositeCurve.generator idref="C000008532" /><zmn:GM_CompositeCurve.generator idref="C000008533" /><zmn:GM_CompositeCurve.generator idref="C000008534" /><zmn:GM_CompositeCurve.generator idref="C000008535" /><zmn:GM_CompositeCurve.generator idref="C000008536" /><zmn:GM_CompositeCurve.generator idref="C000008537" /><zmn:GM_CompositeCurve.generator idref="C000008538" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001208"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008539" /><zmn:GM_CompositeCurve.generator idref="C000008540" /><zmn:GM_CompositeCurve.generator idref="C000008541" /><zmn:GM_CompositeCurve.generator idref="C000008542" /><zmn:GM_CompositeCurve.generator idref="C000008543" /><zmn:GM_CompositeCurve.generator idref="C000008544" /><zmn:GM_CompositeCurve.generator idref="C000008545" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001209"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008546" /><zmn:GM_CompositeCurve.generator idref="C000008547" /><zmn:GM_CompositeCurve.generator idref="C000008548" /><zmn:GM_CompositeCurve.generator idref="C000008549" /><zmn:GM_CompositeCurve.generator idref="C000008550" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001210"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008551" /><zmn:GM_CompositeCurve.generator idref="C000008552" /><zmn:GM_CompositeCurve.generator idref="C000008553" /><zmn:GM_CompositeCurve.generator idref="C000008554" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001211"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008555" /><zmn:GM_CompositeCurve.generator idref="C000008556" /><zmn:GM_CompositeCurve.generator idref="C000008557" /><zmn:GM_CompositeCurve.generator idref="C000008558" /><zmn:GM_CompositeCurve.generator idref="C000008559" /><zmn:GM_CompositeCurve.generator idref="C000008560" /><zmn:GM_CompositeCurve.generator idref="C000008561" /><zmn:GM_CompositeCurve.generator idref="C000008562" /><zmn:GM_CompositeCurve.generator idref="C000008563" /><zmn:GM_CompositeCurve.generator idref="C000008564" /><zmn:GM_CompositeCurve.generator idref="C000008565" /><zmn:GM_CompositeCurve.generator idref="C000008566" /><zmn:GM_CompositeCurve.generator idref="C000008567" /><zmn:GM_CompositeCurve.generator idref="C000008568" /><zmn:GM_CompositeCurve.generator idref="C000008569" /><zmn:GM_CompositeCurve.generator idref="C000008570" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001212"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008571" /><zmn:GM_CompositeCurve.generator idref="C000008572" /><zmn:GM_CompositeCurve.generator idref="C000008573" /><zmn:GM_CompositeCurve.generator idref="C000008574" /><zmn:GM_CompositeCurve.generator idref="C000008575" /><zmn:GM_CompositeCurve.generator idref="C000008576" /><zmn:GM_CompositeCurve.generator idref="C000008577" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001213"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008578" /><zmn:GM_CompositeCurve.generator idref="C000008579" /><zmn:GM_CompositeCurve.generator idref="C000008580" /><zmn:GM_CompositeCurve.generator idref="C000008581" /><zmn:GM_CompositeCurve.generator idref="C000008582" /><zmn:GM_CompositeCurve.generator idref="C000008583" /><zmn:GM_CompositeCurve.generator idref="C000008584" /><zmn:GM_CompositeCurve.generator idref="C000008585" /><zmn:GM_CompositeCurve.generator idref="C000008586" /><zmn:GM_CompositeCurve.generator idref="C000008587" /><zmn:GM_CompositeCurve.generator idref="C000008588" /><zmn:GM_CompositeCurve.generator idref="C000008589" /><zmn:GM_CompositeCurve.generator idref="C000008590" /><zmn:GM_CompositeCurve.generator idref="C000008591" /><zmn:GM_CompositeCurve.generator idref="C000008592" /><zmn:GM_CompositeCurve.generator idref="C000008593" /><zmn:GM_CompositeCurve.generator idref="C000008594" /><zmn:GM_CompositeCurve.generator idref="C000008595" /><zmn:GM_CompositeCurve.generator idref="C000008596" /><zmn:GM_CompositeCurve.generator idref="C000008597" /><zmn:GM_CompositeCurve.generator idref="C000008598" /><zmn:GM_CompositeCurve.generator idref="C000008599" /><zmn:GM_CompositeCurve.generator idref="C000008600" /><zmn:GM_CompositeCurve.generator idref="C000008601" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001214"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008602" /><zmn:GM_CompositeCurve.generator idref="C000008603" /><zmn:GM_CompositeCurve.generator idref="C000008604" /><zmn:GM_CompositeCurve.generator idref="C000008605" /><zmn:GM_CompositeCurve.generator idref="C000008606" /><zmn:GM_CompositeCurve.generator idref="C000008607" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001215"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008608" /><zmn:GM_CompositeCurve.generator idref="C000008609" /><zmn:GM_CompositeCurve.generator idref="C000008610" /><zmn:GM_CompositeCurve.generator idref="C000008611" /><zmn:GM_CompositeCurve.generator idref="C000008612" /><zmn:GM_CompositeCurve.generator idref="C000008613" /><zmn:GM_CompositeCurve.generator idref="C000008614" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001216"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008615" /><zmn:GM_CompositeCurve.generator idref="C000008616" /><zmn:GM_CompositeCurve.generator idref="C000008617" /><zmn:GM_CompositeCurve.generator idref="C000008618" /><zmn:GM_CompositeCurve.generator idref="C000008619" /><zmn:GM_CompositeCurve.generator idref="C000008620" /><zmn:GM_CompositeCurve.generator idref="C000008621" /><zmn:GM_CompositeCurve.generator idref="C000008622" /><zmn:GM_CompositeCurve.generator idref="C000008623" /><zmn:GM_CompositeCurve.generator idref="C000008624" /><zmn:GM_CompositeCurve.generator idref="C000008625" /><zmn:GM_CompositeCurve.generator idref="C000008626" /><zmn:GM_CompositeCurve.generator idref="C000008627" /><zmn:GM_CompositeCurve.generator idref="C000008628" /><zmn:GM_CompositeCurve.generator idref="C000008629" /><zmn:GM_CompositeCurve.generator idref="C000008630" /><zmn:GM_CompositeCurve.generator idref="C000008631" /><zmn:GM_CompositeCurve.generator idref="C000008632" /><zmn:GM_CompositeCurve.generator idref="C000008633" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001217"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008634" /><zmn:GM_CompositeCurve.generator idref="C000008635" /><zmn:GM_CompositeCurve.generator idref="C000008636" /><zmn:GM_CompositeCurve.generator idref="C000008637" /><zmn:GM_CompositeCurve.generator idref="C000008638" /><zmn:GM_CompositeCurve.generator idref="C000008639" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001218"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008640" /><zmn:GM_CompositeCurve.generator idref="C000008641" /><zmn:GM_CompositeCurve.generator idref="C000008642" /><zmn:GM_CompositeCurve.generator idref="C000008643" /><zmn:GM_CompositeCurve.generator idref="C000008644" /><zmn:GM_CompositeCurve.generator idref="C000008645" /><zmn:GM_CompositeCurve.generator idref="C000008646" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001219"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008647" /><zmn:GM_CompositeCurve.generator idref="C000008648" /><zmn:GM_CompositeCurve.generator idref="C000008649" /><zmn:GM_CompositeCurve.generator idref="C000008650" /><zmn:GM_CompositeCurve.generator idref="C000008651" /><zmn:GM_CompositeCurve.generator idref="C000008652" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001220"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008653" /><zmn:GM_CompositeCurve.generator idref="C000008654" /><zmn:GM_CompositeCurve.generator idref="C000008655" /><zmn:GM_CompositeCurve.generator idref="C000008656" /><zmn:GM_CompositeCurve.generator idref="C000008657" /><zmn:GM_CompositeCurve.generator idref="C000008658" /><zmn:GM_CompositeCurve.generator idref="C000008659" /><zmn:GM_CompositeCurve.generator idref="C000008660" /><zmn:GM_CompositeCurve.generator idref="C000008661" /><zmn:GM_CompositeCurve.generator idref="C000008662" /><zmn:GM_CompositeCurve.generator idref="C000008663" /><zmn:GM_CompositeCurve.generator idref="C000008664" /><zmn:GM_CompositeCurve.generator idref="C000008665" /><zmn:GM_CompositeCurve.generator idref="C000008666" /><zmn:GM_CompositeCurve.generator idref="C000008667" /><zmn:GM_CompositeCurve.generator idref="C000008668" /><zmn:GM_CompositeCurve.generator idref="C000008669" /><zmn:GM_CompositeCurve.generator idref="C000008670" /><zmn:GM_CompositeCurve.generator idref="C000008671" /><zmn:GM_CompositeCurve.generator idref="C000008672" /><zmn:GM_CompositeCurve.generator idref="C000008673" /><zmn:GM_CompositeCurve.generator idref="C000008674" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001221"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008675" /><zmn:GM_CompositeCurve.generator idref="C000008676" /><zmn:GM_CompositeCurve.generator idref="C000008677" /><zmn:GM_CompositeCurve.generator idref="C000008678" /><zmn:GM_CompositeCurve.generator idref="C000008679" /><zmn:GM_CompositeCurve.generator idref="C000008680" /><zmn:GM_CompositeCurve.generator idref="C000008681" /><zmn:GM_CompositeCurve.generator idref="C000008682" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001222"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008683" /><zmn:GM_CompositeCurve.generator idref="C000008684" /><zmn:GM_CompositeCurve.generator idref="C000008685" /><zmn:GM_CompositeCurve.generator idref="C000008686" /><zmn:GM_CompositeCurve.generator idref="C000008687" /><zmn:GM_CompositeCurve.generator idref="C000008688" /><zmn:GM_CompositeCurve.generator idref="C000008689" /><zmn:GM_CompositeCurve.generator idref="C000008690" /><zmn:GM_CompositeCurve.generator idref="C000008691" /><zmn:GM_CompositeCurve.generator idref="C000008692" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001223"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008693" /><zmn:GM_CompositeCurve.generator idref="C000008694" /><zmn:GM_CompositeCurve.generator idref="C000008695" /><zmn:GM_CompositeCurve.generator idref="C000008696" /><zmn:GM_CompositeCurve.generator idref="C000008697" /><zmn:GM_CompositeCurve.generator idref="C000008698" /><zmn:GM_CompositeCurve.generator idref="C000008699" /><zmn:GM_CompositeCurve.generator idref="C000008700" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001224"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008701" /><zmn:GM_CompositeCurve.generator idref="C000008702" /><zmn:GM_CompositeCurve.generator idref="C000008703" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001225"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008704" /><zmn:GM_CompositeCurve.generator idref="C000008705" /><zmn:GM_CompositeCurve.generator idref="C000008706" /><zmn:GM_CompositeCurve.generator idref="C000008707" /><zmn:GM_CompositeCurve.generator idref="C000008708" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001226"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008709" /><zmn:GM_CompositeCurve.generator idref="C000008710" /><zmn:GM_CompositeCurve.generator idref="C000008711" /><zmn:GM_CompositeCurve.generator idref="C000008712" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001227"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008713" /><zmn:GM_CompositeCurve.generator idref="C000008714" /><zmn:GM_CompositeCurve.generator idref="C000008715" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001228"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008716" /><zmn:GM_CompositeCurve.generator idref="C000008717" /><zmn:GM_CompositeCurve.generator idref="C000008718" /><zmn:GM_CompositeCurve.generator idref="C000008719" /><zmn:GM_CompositeCurve.generator idref="C000008720" /><zmn:GM_CompositeCurve.generator idref="C000008721" /><zmn:GM_CompositeCurve.generator idref="C000008722" /><zmn:GM_CompositeCurve.generator idref="C000008723" /><zmn:GM_CompositeCurve.generator idref="C000008724" /><zmn:GM_CompositeCurve.generator idref="C000008725" /><zmn:GM_CompositeCurve.generator idref="C000008726" /><zmn:GM_CompositeCurve.generator idref="C000008727" /><zmn:GM_CompositeCurve.generator idref="C000008728" /><zmn:GM_CompositeCurve.generator idref="C000008729" /><zmn:GM_CompositeCurve.generator idref="C000008730" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001229"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008731" /><zmn:GM_CompositeCurve.generator idref="C000008732" /><zmn:GM_CompositeCurve.generator idref="C000008733" /><zmn:GM_CompositeCurve.generator idref="C000008734" /><zmn:GM_CompositeCurve.generator idref="C000008735" /><zmn:GM_CompositeCurve.generator idref="C000008736" /><zmn:GM_CompositeCurve.generator idref="C000008737" /><zmn:GM_CompositeCurve.generator idref="C000008738" /><zmn:GM_CompositeCurve.generator idref="C000008739" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001230"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008740" /><zmn:GM_CompositeCurve.generator idref="C000008741" /><zmn:GM_CompositeCurve.generator idref="C000008742" /><zmn:GM_CompositeCurve.generator idref="C000008743" /><zmn:GM_CompositeCurve.generator idref="C000008744" /><zmn:GM_CompositeCurve.generator idref="C000008745" /><zmn:GM_CompositeCurve.generator idref="C000008746" /><zmn:GM_CompositeCurve.generator idref="C000008747" /><zmn:GM_CompositeCurve.generator idref="C000008748" /><zmn:GM_CompositeCurve.generator idref="C000008749" /><zmn:GM_CompositeCurve.generator idref="C000008750" /><zmn:GM_CompositeCurve.generator idref="C000008751" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001231"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008752" /><zmn:GM_CompositeCurve.generator idref="C000008753" /><zmn:GM_CompositeCurve.generator idref="C000008754" /><zmn:GM_CompositeCurve.generator idref="C000008755" /><zmn:GM_CompositeCurve.generator idref="C000008756" /><zmn:GM_CompositeCurve.generator idref="C000008757" /><zmn:GM_CompositeCurve.generator idref="C000008758" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001232"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008759" /><zmn:GM_CompositeCurve.generator idref="C000008760" /><zmn:GM_CompositeCurve.generator idref="C000008761" /><zmn:GM_CompositeCurve.generator idref="C000008762" /><zmn:GM_CompositeCurve.generator idref="C000008763" /><zmn:GM_CompositeCurve.generator idref="C000008764" /><zmn:GM_CompositeCurve.generator idref="C000008765" /><zmn:GM_CompositeCurve.generator idref="C000008766" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001233"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008767" /><zmn:GM_CompositeCurve.generator idref="C000008768" /><zmn:GM_CompositeCurve.generator idref="C000008769" /><zmn:GM_CompositeCurve.generator idref="C000008770" /><zmn:GM_CompositeCurve.generator idref="C000008771" /><zmn:GM_CompositeCurve.generator idref="C000008772" /><zmn:GM_CompositeCurve.generator idref="C000008773" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001234"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008774" /><zmn:GM_CompositeCurve.generator idref="C000008775" /><zmn:GM_CompositeCurve.generator idref="C000008776" /><zmn:GM_CompositeCurve.generator idref="C000008777" /><zmn:GM_CompositeCurve.generator idref="C000008778" /><zmn:GM_CompositeCurve.generator idref="C000008779" /><zmn:GM_CompositeCurve.generator idref="C000008780" /><zmn:GM_CompositeCurve.generator idref="C000008781" /><zmn:GM_CompositeCurve.generator idref="C000008782" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001235"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008783" /><zmn:GM_CompositeCurve.generator idref="C000008784" /><zmn:GM_CompositeCurve.generator idref="C000008785" /><zmn:GM_CompositeCurve.generator idref="C000008786" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001236"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008787" /><zmn:GM_CompositeCurve.generator idref="C000008788" /><zmn:GM_CompositeCurve.generator idref="C000008789" /><zmn:GM_CompositeCurve.generator idref="C000008790" /><zmn:GM_CompositeCurve.generator idref="C000008791" /><zmn:GM_CompositeCurve.generator idref="C000008792" /><zmn:GM_CompositeCurve.generator idref="C000008793" /><zmn:GM_CompositeCurve.generator idref="C000008794" /><zmn:GM_CompositeCurve.generator idref="C000008795" /><zmn:GM_CompositeCurve.generator idref="C000008796" /><zmn:GM_CompositeCurve.generator idref="C000008797" /><zmn:GM_CompositeCurve.generator idref="C000008798" /><zmn:GM_CompositeCurve.generator idref="C000008799" /><zmn:GM_CompositeCurve.generator idref="C000008800" /><zmn:GM_CompositeCurve.generator idref="C000008801" /><zmn:GM_CompositeCurve.generator idref="C000008802" /><zmn:GM_CompositeCurve.generator idref="C000008803" /><zmn:GM_CompositeCurve.generator idref="C000008804" /><zmn:GM_CompositeCurve.generator idref="C000008805" /><zmn:GM_CompositeCurve.generator idref="C000008806" /><zmn:GM_CompositeCurve.generator idref="C000008807" /><zmn:GM_CompositeCurve.generator idref="C000008808" /><zmn:GM_CompositeCurve.generator idref="C000008809" /><zmn:GM_CompositeCurve.generator idref="C000008810" /><zmn:GM_CompositeCurve.generator idref="C000008811" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001237"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000008812" /><zmn:GM_CompositeCurve.generator idref="C000008813" /><zmn:GM_CompositeCurve.generator idref="C000008814" /><zmn:GM_CompositeCurve.generator idref="C000008815" /><zmn:GM_CompositeCurve.generator idref="C000008816" /><zmn:GM_CompositeCurve.generator idref="C000008817" /><zmn:GM_CompositeCurve.generator idref="C000008818" /><zmn:GM_CompositeCurve.generator idref="C000008819" /><zmn:GM_CompositeCurve.generator idref="C000008820" /><zmn:GM_CompositeCurve.generator idref="C000008821" /><zmn:GM_CompositeCurve.generator idref="C000008822" /><zmn:GM_CompositeCurve.generator idref="C000008823" /><zmn:GM_CompositeCurve.generator idref="C000008824" /><zmn:GM_CompositeCurve.generator idref="C000008825" /><zmn:GM_CompositeCurve.generator idref="C000008826" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001479"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000011927" /><zmn:GM_CompositeCurve.generator idref="C000011928" /><zmn:GM_CompositeCurve.generator idref="C000011929" /><zmn:GM_CompositeCurve.generator idref="C000011930" /><zmn:GM_CompositeCurve.generator idref="C000011931" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001481"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000011956" /><zmn:GM_CompositeCurve.generator idref="C000011957" /><zmn:GM_CompositeCurve.generator idref="C000011958" /><zmn:GM_CompositeCurve.generator idref="C000011959" /><zmn:GM_CompositeCurve.generator idref="C000011960" /><zmn:GM_CompositeCurve.generator idref="C000011961" /><zmn:GM_CompositeCurve.generator idref="C000011962" /><zmn:GM_CompositeCurve.generator idref="C000011963" /><zmn:GM_CompositeCurve.generator idref="C000011964" /><zmn:GM_CompositeCurve.generator idref="C000011965" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface><zmn:GM_Surface id="F000001483"><zmn:GM_Surface.patch><zmn:GM_Polygon><zmn:GM_Polygon.boundary><zmn:GM_SurfaceBoundary><zmn:GM_SurfaceBoundary.exterior><zmn:GM_Ring><zmn:GM_CompositeCurve.generator idref="C000011975" /><zmn:GM_CompositeCurve.generator idref="C000011976" /><zmn:GM_CompositeCurve.generator idref="C000011977" /><zmn:GM_CompositeCurve.generator idref="C000011978" /></zmn:GM_Ring></zmn:GM_SurfaceBoundary.exterior></zmn:GM_SurfaceBoundary></zmn:GM_Polygon.boundary></zmn:GM_Polygon></zmn:GM_Surface.patch></zmn:GM_Surface></空間属性>
<主題属性>
  <筆 id="H000001187"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-1</地番><形状 idref="F000001187" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001188"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-2</地番><形状 idref="F000001188" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001189"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-4</地番><形状 idref="F000001189" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001190"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-5</地番><形状 idref="F000001190" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001191"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-6</地番><形状 idref="F000001191" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001192"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-7</地番><形状 idref="F000001192" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001193"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-8</地番><形状 idref="F000001193" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001194"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-9</地番><形状 idref="F000001194" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001195"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-10</地番><形状 idref="F000001195" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001196"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-11</地番><形状 idref="F000001196" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001197"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-12</地番><形状 idref="F000001197" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001198"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-13</地番><形状 idref="F000001198" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001199"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-14</地番><形状 idref="F000001199" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001200"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-15</地番><形状 idref="F000001200" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001201"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-16</地番><形状 idref="F000001201" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001202"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-17</地番><形状 idref="F000001202" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001203"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-20</地番><形状 idref="F000001203" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001204"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-21</地番><形状 idref="F000001204" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001205"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-22</地番><形状 idref="F000001205" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001206"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-24</地番><形状 idref="F000001206" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001207"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-26</地番><形状 idref="F000001207" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001208"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-29</地番><形状 idref="F000001208" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001209"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-31</地番><形状 idref="F000001209" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001210"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-32</地番><形状 idref="F000001210" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001211"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-34</地番><形状 idref="F000001211" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001212"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-35</地番><形状 idref="F000001212" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001213"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-36</地番><形状 idref="F000001213" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001214"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-37</地番><形状 idref="F000001214" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001215"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-38</地番><形状 idref="F000001215" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001216"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-39</地番><形状 idref="F000001216" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001217"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-40</地番><形状 idref="F000001217" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001218"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-41</地番><形状 idref="F000001218" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001219"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-42</地番><形状 idref="F000001219" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001220"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-43</地番><形状 idref="F000001220" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001221"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-44</地番><形状 idref="F000001221" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001222"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-45</地番><形状 idref="F000001222" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001223"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-46</地番><形状 idref="F000001223" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001224"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-47</地番><形状 idref="F000001224" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001225"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-48</地番><形状 idref="F000001225" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001226"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-49</地番><形状 idref="F000001226" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001227"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-50</地番><形状 idref="F000001227" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001228"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-51</地番><形状 idref="F000001228" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001229"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-52</地番><形状 idref="F000001229" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001230"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-53</地番><形状 idref="F000001230" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001231"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-54</地番><形状 idref="F000001231" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001232"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-55</地番><形状 idref="F000001232" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001233"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-56</地番><形状 idref="F000001233" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001234"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-57</地番><形状 idref="F000001234" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001235"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-58</地番><形状 idref="F000001235" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001236"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-59</地番><形状 idref="F000001236" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001237"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-60</地番><形状 idref="F000001237" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001479"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-19</地番><形状 idref="F000001479" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001481"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-18</地番><形状 idref="F000001481" /><座標値種別>図上測量</座標値種別></筆>
  <筆 id="H000001483"><大字コード>024</大字コード><丁目コード>000</丁目コード><小字コード>0000</小字コード><予備コード>00</予備コード><大字名>紀尾井町</大字名><地番>1-25</地番><形状 idref="F000001483" /><座標値種別>図上測量</座標値種別></筆>
</主題属性>
</地図>
`;

const SAMPLE_PII_IVS_NOTICE_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!-- PII 墨塗り機能および行政事務標準文字（IVS）解析のオフライン検証用文書。法令（マイナンバー法・個人情報保護法）上、実在人物の個人番号・連絡先は使用できないため、個人情報欄のみチェックディジット適合の架空テストデータを使用しています。 -->
<Notice xmlns="https://sorane.dev/schema/sample-notice">
  <Title>資格取得確認通知書（PII墨塗りテスト・行政事務標準文字IVSデモ）</Title>
  <IssuedDate>2026-12-27</IssuedDate>
  <Issuer>東京都&#x845B;&#xE0100;飾区役所（IVS地名テスト）</Issuer>
  <Recipient>
    <Name>渡&#x8FBA;&#xE0101; &#x9AD9;&#xE0100;太郎（架空氏名）</Name>
    <MyNumber>123456789018</MyNumber>
    <Email>watanabe.test@example.go.jp</Email>
    <Phone>03-1234-5678</Phone>
    <Address>東京都&#x845B;&#xE0100;飾区立石5-13-1</Address>
  </Recipient>
  <Note>実在の行政事務標準文字（IVS: 葛&#xE0100;=U+845B-E0100, 辺&#xE0101;=U+8FBA-E0101, 髙&#xE0100;=U+9AD9-E0100）および PII 墨塗り検証用のチェックディジット適合ダミー個人番号（法的理由により架空値）を含みます。</Note>
</Notice>
`;

const SAMPLE_LAW_BEFORE_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!-- 出典：e-Gov法令検索（デジタル庁）デジタル庁設置法（令和三年法律第三十六号）2026年10月1日施行（改正前） / LawRevisionID: 503AC0000000036_20261001_507AC0000000043 -->
<Law Era="Reiwa" Lang="ja" LawType="Act" Num="036" PromulgateDay="19" PromulgateMonth="05" Year="03"><LawNum>令和三年法律第三十六号</LawNum><LawBody><LawTitle Abbrev="" AbbrevKana="" Kana="でじたるちょうせっちほう">デジタル庁設置法</LawTitle><TOC><TOCLabel>目次</TOCLabel><TOCChapter Num="1"><ChapterTitle>第一章　総則</ChapterTitle><ArticleRange>（第一条）</ArticleRange></TOCChapter><TOCChapter Num="2"><ChapterTitle>第二章　デジタル庁の設置並びに任務及び所掌事務</ChapterTitle><ArticleRange>（第二条―第四条）</ArticleRange></TOCChapter><TOCChapter Num="3"><ChapterTitle>第三章　組織</ChapterTitle><TOCSection Num="1"><SectionTitle>第一節　通則</SectionTitle><ArticleRange>（第五条）</ArticleRange></TOCSection><TOCSection Num="2"><SectionTitle>第二節　デジタル庁の長及びデジタル庁に置かれる特別な職</SectionTitle><ArticleRange>（第六条―第十二条）</ArticleRange></TOCSection><TOCSection Num="3"><SectionTitle>第三節　デジタル庁に置かれる職</SectionTitle><ArticleRange>（第十三条）</ArticleRange></TOCSection><TOCSection Num="4"><SectionTitle>第四節　デジタル社会推進会議</SectionTitle><ArticleRange>（第十四条・第十五条）</ArticleRange></TOCSection><TOCSection Num="5"><SectionTitle>第五節　雑則</SectionTitle><ArticleRange>（第十六条）</ArticleRange></TOCSection></TOCChapter><TOCChapter Num="4"><ChapterTitle>第四章　雑則</ChapterTitle><ArticleRange>（第十七条・第十八条）</ArticleRange></TOCChapter><TOCSupplProvision><SupplProvisionLabel>附則</SupplProvisionLabel></TOCSupplProvision></TOC><MainProvision><Chapter Num="1"><ChapterTitle>第一章　総則</ChapterTitle><Article Num="1"><ArticleCaption>（目的）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律は、デジタル庁の設置並びに任務及びこれを達成するため必要となる明確な範囲の所掌事務を定めるとともに、その所掌する行政事務を能率的に遂行するため必要な組織に関する事項を定めることを目的とする。</Sentence></ParagraphSentence></Paragraph></Article></Chapter><Chapter Num="2"><ChapterTitle>第二章　デジタル庁の設置並びに任務及び所掌事務</ChapterTitle><Article Num="2"><ArticleCaption>（設置）</ArticleCaption><ArticleTitle>第二条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣に、デジタル庁を置く。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="3"><ArticleCaption>（任務）</ArticleCaption><ArticleTitle>第三条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁は、次に掲げることを任務とする。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会形成基本法（令和三年法律第三十五号）第二章に定めるデジタル社会（同法第二条に規定するデジタル社会をいう。以下同じ。）の形成についての基本理念（次号において「基本理念」という。）にのっとり、デジタル社会の形成に関する内閣の事務を内閣官房と共に助けること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">基本理念にのっとり、デジタル社会の形成に関する行政事務の迅速かつ重点的な遂行を図ること。</Sentence></ItemSentence></Item></Paragraph></Article><Article Num="4"><ArticleCaption>（所掌事務）</ArticleCaption><ArticleTitle>第四条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁は、前条第一号の任務を達成するため、行政各部の施策の統一を図るために必要となる次に掲げる事務をつかさどる。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成のための施策に関する基本的な方針に関する企画及び立案並びに総合調整に関すること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">関係行政機関が講ずるデジタル社会の形成のための施策の実施の推進に関すること（サイバーセキュリティ基本法（平成二十六年法律第百四号）第二十五条第一項に掲げる事務のうちサイバーセキュリティに関する施策で重要なものの実施の推進に関するものを除く。）。</Sentence></ItemSentence></Item><Item Num="3"><ItemTitle>三</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">前二号に掲げるもののほか、デジタル社会の形成のための施策に関する企画及び立案並びに総合調整に関すること。</Sentence></ItemSentence></Item></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁は、前条第二号の任務を達成するため、次に掲げる事務をつかさどる。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成に関する重点計画（デジタル社会形成基本法第三十九条第一項に規定する重点計画をいう。）の作成及び推進に関すること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">官民データ活用推進基本計画（官民データ活用推進基本法（平成二十八年法律第百三号）第八条第一項に規定する官民データ活用推進基本計画をいう。）の作成及び推進に関すること。</Sentence></ItemSentence></Item><Item Num="3"><ItemTitle>三</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">行政手続における特定の個人又は法人その他の団体を識別するための番号、記号その他の符号の利用に関する総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="4"><ItemTitle>四</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">行政手続における特定の個人を識別するための番号の利用等に関する法律（平成二十五年法律第二十七号）第二条第五項に規定する個人番号、同条第七項に規定する個人番号カード、同条第八項に規定するカード代替電磁的記録及び同条第十六項に規定する法人番号の利用並びに同法第二十一条第一項の規定による情報提供ネットワークシステムの設置及び管理に関すること（他の府省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="5"><ItemTitle>五</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">公的給付の支給等の迅速かつ確実な実施のための預貯金口座の登録等に関する法律（令和三年法律第三十八号）の規定による公的給付支給等口座登録簿への登録及び特定公的給付の指定に関すること。</Sentence></ItemSentence></Item><Item Num="6"><ItemTitle>六</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">預貯金者の意思に基づく個人番号の利用による預貯金口座の管理等に関する法律（令和三年法律第三十九号）の規定による預貯金者の意思に基づく個人番号の利用による預貯金口座の管理及び災害時又は相続時における預貯金口座に関する情報の提供に関する制度に関すること（他の府省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="7"><ItemTitle>七</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報通信技術を用いた本人確認に関する総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="8"><ItemTitle>八</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報通信技術を用いた本人確認の信頼性の確保及び利用の促進を図る観点からの、商業登記法（昭和三十八年法律第百二十五号）第十二条の二第一項、第三項及び第八項の規定による証明に関すること。</Sentence></ItemSentence></Item><Item Num="9"><ItemTitle>九</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">電子署名及び認証業務に関する法律（平成十二年法律第百二号）第二条第一項に規定する電子署名に関すること（法務省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="10"><ItemTitle>十</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">電子署名等に係る地方公共団体情報システム機構の認証業務に関する法律（平成十四年法律第百五十三号）第十七条第四項に規定する署名検証者及び同法第三十六条第二項に規定する利用者証明検証者に関すること（総務省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="11"><ItemTitle>十一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">電子委任状の普及の促進に関する法律（平成二十九年法律第六十四号）第二条第一項に規定する電子委任状に関すること（総務省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="12"><ItemTitle>十二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">複数の国の行政機関、地方公共団体その他の公共機関及び民間事業者が利用する官民データ（官民データ活用推進基本法第二条第一項に規定する官民データをいう。）に係るデータの標準化（情報通信技術を活用した行政の推進等に関する法律（平成十四年法律第百五十一号）第四条第二項第五号イに規定するデータの標準化をいう。）に係る総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="13"><ItemTitle>十三</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">外部連携機能（情報通信技術を活用した行政の推進等に関する法律第四条第二項第五号ハに規定する外部連携機能をいう。）に関する総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="14"><ItemTitle>十四</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">公的基礎情報データベース（デジタル社会形成基本法第三十一条に規定する公的基礎情報データベースをいう。）の整備及び利用に関する総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="15"><ItemTitle>十五</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">国の行政機関、地方公共団体その他の公共機関及び公共分野の民間事業者の情報システムの整備及び管理の基本的な方針の作成及び推進に関すること。</Sentence></ItemSentence></Item><Item Num="16"><ItemTitle>十六</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報システム整備計画（情報通信技術を活用した行政の推進等に関する法律第四条第一項に規定する情報システム整備計画をいう。第十八号イ及びハにおいて同じ。）の作成及び推進に関すること。</Sentence></ItemSentence></Item><Item Num="17"><ItemTitle>十七</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システムの整備及び管理に関する行政各部の事業を統括し及び監理すること。</Sentence></ItemSentence></Item><Item Num="18"><ItemTitle>十八</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システム（国の安全等に関するものその他の政令で定めるものを除く。以下この号において同じ。）の整備及び管理に関する事業を、次に定めるところにより、実施すること。</Sentence></ItemSentence><Subitem1 Num="1"><Subitem1Title>イ</Subitem1Title><Subitem1Sentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システムの整備及び管理に関する事業に必要な予算を、第十五号の方針及び情報システム整備計画に基づき、一括して要求し、確保すること。</Sentence></Subitem1Sentence></Subitem1><Subitem1 Num="2"><Subitem1Title>ロ</Subitem1Title><Subitem1Sentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システムの整備及び管理に関する事業の実施に関する計画を定めること。</Sentence></Subitem1Sentence></Subitem1><Subitem1 Num="3"><Subitem1Title>ハ</Subitem1Title><Subitem1Sentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システムの整備及び管理に関する事業について、第十五号の方針及び情報システム整備計画に基づき当該事業の全部若しくは一部を自ら執行し、又は関係行政機関に、予算を配分するとともに、同号の方針及び情報システム整備計画並びにロの計画その他必要な事項を通知することにより、当該通知の内容に基づき当該事業の全部若しくは一部を当該事業に係る支出負担行為の実施計画に関する書類の作製を含め執行させること。</Sentence></Subitem1Sentence></Subitem1></Item><Item Num="19"><ItemTitle>十九</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">国の行政機関が共用する情報システムの整備及び管理に関すること。</Sentence></ItemSentence></Item><Item Num="20"><ItemTitle>二十</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報通信技術を活用した行政の推進等に関する法律第十三条第三項の規定による情報交換システムの整備及び管理に関すること。</Sentence></ItemSentence></Item><Item Num="21"><ItemTitle>二十一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報通信技術を活用した行政の推進等に関する法律第二十三条第二項に規定する共同利用クラウド・コンピューティング・サービスの共同利用に関すること。</Sentence></ItemSentence></Item><Item Num="22"><ItemTitle>二十二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成に関する関係行政機関の事務の調整に関すること。</Sentence></ItemSentence></Item><Item Num="23"><ItemTitle>二十三</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">所掌事務に係る国際協力に関すること。</Sentence></ItemSentence></Item><Item Num="24"><ItemTitle>二十四</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">前各号に掲げるもののほか、専らデジタル社会の形成を目的とする事務及び事業に関すること。</Sentence></ItemSentence></Item><Item Num="25"><ItemTitle>二十五</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">前各号に掲げるもののほか、法律（法律に基づく命令を含む。）に基づきデジタル庁に属させられた事務</Sentence></ItemSentence></Item></Paragraph></Article></Chapter><Chapter Num="3"><ChapterTitle>第三章　組織</ChapterTitle><Section Num="1"><SectionTitle>第一節　通則</SectionTitle><Article Num="5"><ArticleCaption>（組織の構成）</ArticleCaption><ArticleTitle>第五条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁の組織は、任務及びこれを達成するため必要となる明確な範囲の所掌事務を有する行政機関により系統的に構成され、かつ、デジタル社会の形成に関する内閣の課題に弾力的に対応できるものとしなければならない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁は、内閣の統轄の下に、その政策について、自ら評価し、企画及び立案を行い、並びに内閣府及び国家行政組織法（昭和二十三年法律第百二十号）第一条の国の行政機関と相互の調整を図るとともに、その相互の連絡を図り、全て、一体として、行政機能を発揮しなければならない。</Sentence></ParagraphSentence></Paragraph></Article></Section><Section Num="2"><SectionTitle>第二節　デジタル庁の長及びデジタル庁に置かれる特別な職</SectionTitle><Article Num="6"><ArticleCaption>（デジタル庁の長）</ArticleCaption><ArticleTitle>第六条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁の長は、内閣総理大臣とする。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁に係る事項についての内閣法（昭和二十二年法律第五号）にいう主任の大臣とし、第四条第二項に規定する事務を分担管理する。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="7"><ArticleCaption>（内閣総理大臣の権限）</ArticleCaption><ArticleTitle>第七条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁の事務を統括し、職員の服務について統督する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁に係る主任の行政事務について、法律又は政令の制定、改正又は廃止を必要と認めるときは、案をそなえて、閣議を求めなければならない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁に係る主任の行政事務について、法律若しくは政令を施行するため、又は法律若しくは政令の特別の委任に基づいて、デジタル庁の命令としてデジタル庁令を発することができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁令には、法律の委任がなければ、罰則を設け、又は義務を課し、若しくは国民の権利を制限する規定を設けることができない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁の所掌事務について、公示を必要とする場合においては、告示を発することができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁の所掌事務について、命令又は示達をするため、所管の諸機関及び職員に対し、訓令又は通達を発することができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="7"><ParagraphNum>７</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、第三条第二号の任務を遂行するため政策について行政機関相互の調整を図る必要があると認めるときは、その必要性を明らかにした上で、関係行政機関の長に対し、必要な資料の提出及び説明を求め、並びに当該関係行政機関の政策に関し意見を述べることができる。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="8"><ArticleCaption>（デジタル大臣）</ArticleCaption><ArticleTitle>第八条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル大臣を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、国務大臣をもって充てる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、内閣総理大臣を助け、デジタル庁の事務を統括し、職員の服務について統督する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、第四条第一項に規定する事務の遂行のため必要があると認めるときは、関係行政機関の長に対し、必要な資料の提出及び説明を求めることができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、第四条第一項に規定する事務の遂行のため特に必要があると認めるときは、関係行政機関の長に対し、勧告することができる。</Sentence><Sentence Num="2" WritingMode="vertical">この場合において、関係行政機関の長は、当該勧告を十分に尊重しなければならない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、前項の規定により関係行政機関の長に対し勧告したときは、当該関係行政機関の長に対し、その勧告に基づいてとった措置について報告を求めることができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="7"><ParagraphNum>７</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、第五項の規定により勧告した事項に関し特に必要があると認めるときは、内閣総理大臣に対し、当該事項について内閣法第六条の規定による措置がとられるよう意見を具申することができる。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="9"><ArticleCaption>（副大臣）</ArticleCaption><ArticleTitle>第九条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、副大臣一人を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、前項の副大臣のほか、他省の副大臣の職を占める者をもって充てられる副大臣を置くことができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">副大臣は、デジタル大臣の命を受け、政策及び企画をつかさどり、政務を処理する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">各副大臣の行う前項の職務の範囲については、デジタル大臣の定めるところによる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">副大臣の任免は、内閣総理大臣の申出により内閣が行い、天皇がこれを認証する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">副大臣は、内閣総辞職の場合においては、内閣総理大臣その他の国務大臣が全てその地位を失ったときに、これと同時にその地位を失う。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="10"><ArticleCaption>（大臣政務官）</ArticleCaption><ArticleTitle>第十条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、大臣政務官一人を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、前項の大臣政務官のほか、他省の大臣政務官の職を占める者をもって充てられる大臣政務官を置くことができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">大臣政務官は、デジタル大臣を助け、特定の政策及び企画に参画し、政務を処理する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">各大臣政務官の行う前項の職務の範囲については、デジタル大臣の定めるところによる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">大臣政務官の任免は、内閣総理大臣の申出により、内閣が行う。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">前条第六項の規定は、大臣政務官について準用する。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="11"><ArticleCaption>（デジタル監）</ArticleCaption><ArticleTitle>第十一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル監一人を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル監は、次に掲げる職務を行う。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル庁の所掌事務に関する重要事項に関し、デジタル大臣に進言し、及びデジタル大臣の命を受けて、デジタル大臣に意見を具申すること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣を助け、庁務を整理し、デジタル庁の各部局及び機関の事務を監督すること。</Sentence></ItemSentence></Item></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル監の任免は、内閣総理大臣の申出により、内閣が行う。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">国家公務員法（昭和二十二年法律第百二十号）第九十六条第一項、第九十八条第一項、第九十九条並びに第百条第一項及び第二項の規定は、デジタル監の服務について準用する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル監は、在任中、内閣総理大臣の許可がある場合を除き、報酬を得て他の職務に従事し、又は営利事業を営み、その他金銭上の利益を目的とする業務を行ってはならない。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="12"><ArticleCaption>（デジタル審議官）</ArticleCaption><ArticleTitle>第十二条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル審議官一人を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル審議官は、命を受け、デジタル庁の所掌事務に係る重要な政策に関する事務を総括整理する。</Sentence></ParagraphSentence></Paragraph></Article></Section><Section Num="3"><SectionTitle>第三節　デジタル庁に置かれる職</SectionTitle><Article Num="13"><ArticleTitle>第十三条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁には、その所掌事務の能率的な遂行のためその一部を所掌する職を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁には、前項の職のつかさどる職務の全部又は一部を助ける職を置くことができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">前二項の職の設置、職務及び定数は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article></Section><Section Num="4"><SectionTitle>第四節　デジタル社会推進会議</SectionTitle><Article Num="14"><ArticleCaption>（設置及び所掌事務）</ArticleCaption><ArticleTitle>第十四条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル社会推進会議（以下この節において「会議」という。）を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">会議は、次に掲げる事務をつかさどる。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成のための施策の実施を推進すること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成のための施策について必要な関係行政機関相互の調整をすること。</Sentence></ItemSentence></Item></Paragraph></Article><Article Num="15"><ArticleCaption>（組織）</ArticleCaption><ArticleTitle>第十五条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">会議は、議長、副議長及び議員をもって組織する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">議長は、内閣総理大臣をもって充てる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">副議長は、内閣官房長官及びデジタル大臣をもって充てる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">議員は、次に掲げる者をもって充てる。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">議長及び副議長以外の全ての国務大臣</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">内閣官房副長官、デジタル副大臣若しくは関係府省の副大臣、デジタル大臣政務官若しくは関係府省の大臣政務官又は国務大臣以外の関係行政機関の長のうちから、内閣総理大臣が任命する者</Sentence></ItemSentence></Item></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">会議に、幹事を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">幹事は、関係行政機関の職員のうちから、内閣総理大臣が任命する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="7"><ParagraphNum>７</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">幹事は、会議の所掌事務について、議長、副議長及び議員を助ける。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="8"><ParagraphNum>８</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">前各項に定めるもののほか、会議の組織及び運営に関し必要な事項は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article></Section><Section Num="5"><SectionTitle>第五節　雑則</SectionTitle><Article Num="16"><ArticleCaption>（政令への委任）</ArticleCaption><ArticleTitle>第十六条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">前各節に定めるもののほか、デジタル庁の組織に関し必要な事項は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article></Section></Chapter><Chapter Num="4"><ChapterTitle>第四章　雑則</ChapterTitle><Article Num="17"><ArticleCaption>（職員）</ArticleCaption><ArticleTitle>第十七条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル事務官、デジタル技官その他所要の職員を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル事務官は、命を受け、事務をつかさどる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル技官は、命を受け、技術をつかさどる。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="18"><ArticleCaption>（国会への報告等）</ArticleCaption><ArticleTitle>第十八条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">政府は、第十三条第三項の規定により政令で設置される同条第一項の職につき、その新設、改正及び廃止をしたときは、その状況を次の国会に報告しなければならない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">政府は、少なくとも毎年一回デジタル庁の組織の一覧表を官報で公示するものとする。</Sentence></ParagraphSentence></Paragraph></Article></Chapter></MainProvision><SupplProvision Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、令和三年九月一日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、附則第六十条の規定は、公布の日から施行する。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="59"><ArticleCaption>（罰則の適用に関する経過措置）</ArticleCaption><ArticleTitle>第五十九条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律の施行前にした行為に対する罰則の適用については、なお従前の例による。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="60"><ArticleCaption>（政令への委任）</ArticleCaption><ArticleTitle>第六十条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">附則第十五条、第十六条、第五十一条及び前三条に定めるもののほか、この法律の施行に関し必要な経過措置（罰則に関する経過措置を含む。）は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="61"><ArticleCaption>（検討）</ArticleCaption><ArticleTitle>第六十一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">政府は、この法律の施行後十年を経過した場合において、この法律の施行の状況及びデジタル社会の形成の状況を勘案し、デジタル庁の在り方について検討を加え、必要があると認めるときは、その結果に基づいて必要な措置を講ずるものとする。</Sentence></ParagraphSentence></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和三年五月一九日法律第三八号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">附則第十三条及び第十四条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">令和三年九月一日</Sentence></Column></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">第二章（第八条を除く。）並びに附則第七条（住民基本台帳法（昭和四十二年法律第八十一号）別表第一の十三の項の次に次のように加える改正規定を除く。）、第九条及び第十五条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日から起算して二年を超えない範囲内において政令で定める日</Sentence></Column></ItemSentence></Item></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和三年五月一九日法律第三九号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から起算して三年を超えない範囲内において政令で定める日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">略</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">附則第十一条及び第十二条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">令和三年九月一日</Sentence></Column></ItemSentence></Item></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和五年六月一六日法律第六三号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から起算して一年を超えない範囲内において政令で定める日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">第一条及び第二条の規定並びに附則第七条、第十九条及び第二十条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日</Sentence></Column></ItemSentence></Item></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和六年六月七日法律第四六号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から起算して一年三月を超えない範囲内において政令で定める日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">第一条の規定（デジタル社会形成基本法第二十二条の改正規定を除く。）並びに第三条中行政手続における特定の個人を識別するための番号の利用等に関する法律の目次の改正規定（「第六条」を「第六条の二」に改める部分に限る。次号において同じ。）及び同法第一章に一条を加える改正規定並びに附則第四条、第六条、第七条及び第十二条の規定並びに附則第十三条中デジタル庁設置法（令和三年法律第三十六号）第四条第二項第一号の改正規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日</Sentence></Column></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">第三条の規定（行政手続における特定の個人を識別するための番号の利用等に関する法律の目次の改正規定、同法第二条第七項の改正規定、同法第一章に一条を加える改正規定並びに同法第十六条にただし書及び各号を加える改正規定（同条ただし書に係る部分に限る。次号において同じ。）を除く。）並びに附則第八条から第十一条までの規定、附則第十三条中デジタル庁設置法第四条第二項第四号の改正規定及び附則第十五条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日から起算して一年を超えない範囲内において政令で定める日</Sentence></Column></ItemSentence></Item></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和七年一月八日法律第四号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から起算して二月を経過した日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次条の規定は、公布の日から施行する。</Sentence></ParagraphSentence></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和七年五月二三日法律第四三号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律は、重要電子計算機に対する不正な行為による被害の防止に関する法律（令和七年法律第四十二号）の施行の日から施行する。</Sentence></ParagraphSentence></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和八年七月一七日法律第六二号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、防災庁設置法（令和八年法律第六十一号）の施行の日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">附則第八条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日</Sentence></Column></ItemSentence></Item></Paragraph></Article><Article Num="8"><ArticleCaption>（政令への委任）</ArticleCaption><ArticleTitle>第八条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">附則第二条から前条までに定めるもののほか、この法律の施行に関し必要な経過措置（罰則に関する経過措置を含む。）は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article></SupplProvision></LawBody></Law>
`;

const SAMPLE_LAW_AFTER_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!-- 出典：e-Gov法令検索（デジタル庁）デジタル庁設置法（令和三年法律第三十六号）2026年11月2日施行（防災庁設置法施行に伴う改正後） / LawRevisionID: 503AC0000000036_20261102_508AC0000000062 -->
<Law Era="Reiwa" Lang="ja" LawType="Act" Num="036" PromulgateDay="19" PromulgateMonth="05" Year="03"><LawNum>令和三年法律第三十六号</LawNum><LawBody><LawTitle Abbrev="" AbbrevKana="" Kana="でじたるちょうせっちほう">デジタル庁設置法</LawTitle><TOC><TOCLabel>目次</TOCLabel><TOCChapter Num="1"><ChapterTitle>第一章　総則</ChapterTitle><ArticleRange>（第一条）</ArticleRange></TOCChapter><TOCChapter Num="2"><ChapterTitle>第二章　デジタル庁の設置並びに任務及び所掌事務</ChapterTitle><ArticleRange>（第二条―第四条）</ArticleRange></TOCChapter><TOCChapter Num="3"><ChapterTitle>第三章　組織</ChapterTitle><TOCSection Num="1"><SectionTitle>第一節　通則</SectionTitle><ArticleRange>（第五条）</ArticleRange></TOCSection><TOCSection Num="2"><SectionTitle>第二節　デジタル庁の長及びデジタル庁に置かれる特別な職</SectionTitle><ArticleRange>（第六条―第十二条）</ArticleRange></TOCSection><TOCSection Num="3"><SectionTitle>第三節　デジタル庁に置かれる職</SectionTitle><ArticleRange>（第十三条）</ArticleRange></TOCSection><TOCSection Num="4"><SectionTitle>第四節　デジタル社会推進会議</SectionTitle><ArticleRange>（第十四条・第十五条）</ArticleRange></TOCSection><TOCSection Num="5"><SectionTitle>第五節　雑則</SectionTitle><ArticleRange>（第十六条）</ArticleRange></TOCSection></TOCChapter><TOCChapter Num="4"><ChapterTitle>第四章　雑則</ChapterTitle><ArticleRange>（第十七条・第十八条）</ArticleRange></TOCChapter><TOCSupplProvision><SupplProvisionLabel>附則</SupplProvisionLabel></TOCSupplProvision></TOC><MainProvision><Chapter Num="1"><ChapterTitle>第一章　総則</ChapterTitle><Article Num="1"><ArticleCaption>（目的）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律は、デジタル庁の設置並びに任務及びこれを達成するため必要となる明確な範囲の所掌事務を定めるとともに、その所掌する行政事務を能率的に遂行するため必要な組織に関する事項を定めることを目的とする。</Sentence></ParagraphSentence></Paragraph></Article></Chapter><Chapter Num="2"><ChapterTitle>第二章　デジタル庁の設置並びに任務及び所掌事務</ChapterTitle><Article Num="2"><ArticleCaption>（設置）</ArticleCaption><ArticleTitle>第二条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣に、デジタル庁を置く。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="3"><ArticleCaption>（任務）</ArticleCaption><ArticleTitle>第三条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁は、次に掲げることを任務とする。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会形成基本法（令和三年法律第三十五号）第二章に定めるデジタル社会（同法第二条に規定するデジタル社会をいう。以下同じ。）の形成についての基本理念（次号において「基本理念」という。）にのっとり、デジタル社会の形成に関する内閣の事務を内閣官房と共に助けること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">基本理念にのっとり、デジタル社会の形成に関する行政事務の迅速かつ重点的な遂行を図ること。</Sentence></ItemSentence></Item></Paragraph></Article><Article Num="4"><ArticleCaption>（所掌事務）</ArticleCaption><ArticleTitle>第四条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁は、前条第一号の任務を達成するため、行政各部の施策の統一を図るために必要となる次に掲げる事務をつかさどる。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成のための施策に関する基本的な方針に関する企画及び立案並びに総合調整に関すること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">関係行政機関が講ずるデジタル社会の形成のための施策の実施の推進に関すること（サイバーセキュリティ基本法（平成二十六年法律第百四号）第二十五条第一項に掲げる事務のうちサイバーセキュリティに関する施策で重要なものの実施の推進に関するものを除く。）。</Sentence></ItemSentence></Item><Item Num="3"><ItemTitle>三</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">前二号に掲げるもののほか、デジタル社会の形成のための施策に関する企画及び立案並びに総合調整に関すること。</Sentence></ItemSentence></Item></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁は、前条第二号の任務を達成するため、次に掲げる事務をつかさどる。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成に関する重点計画（デジタル社会形成基本法第三十九条第一項に規定する重点計画をいう。）の作成及び推進に関すること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">官民データ活用推進基本計画（官民データ活用推進基本法（平成二十八年法律第百三号）第八条第一項に規定する官民データ活用推進基本計画をいう。）の作成及び推進に関すること。</Sentence></ItemSentence></Item><Item Num="3"><ItemTitle>三</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">行政手続における特定の個人又は法人その他の団体を識別するための番号、記号その他の符号の利用に関する総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="4"><ItemTitle>四</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">行政手続における特定の個人を識別するための番号の利用等に関する法律（平成二十五年法律第二十七号）第二条第五項に規定する個人番号、同条第七項に規定する個人番号カード、同条第八項に規定するカード代替電磁的記録及び同条第十六項に規定する法人番号の利用並びに同法第二十一条第一項の規定による情報提供ネットワークシステムの設置及び管理に関すること（他の府省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="5"><ItemTitle>五</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">公的給付の支給等の迅速かつ確実な実施のための預貯金口座の登録等に関する法律（令和三年法律第三十八号）の規定による公的給付支給等口座登録簿への登録及び特定公的給付の指定に関すること。</Sentence></ItemSentence></Item><Item Num="6"><ItemTitle>六</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">預貯金者の意思に基づく個人番号の利用による預貯金口座の管理等に関する法律（令和三年法律第三十九号）の規定による預貯金者の意思に基づく個人番号の利用による預貯金口座の管理及び災害時又は相続時における預貯金口座に関する情報の提供に関する制度に関すること（他の府省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="7"><ItemTitle>七</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報通信技術を用いた本人確認に関する総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="8"><ItemTitle>八</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報通信技術を用いた本人確認の信頼性の確保及び利用の促進を図る観点からの、商業登記法（昭和三十八年法律第百二十五号）第十二条の二第一項、第三項及び第八項の規定による証明に関すること。</Sentence></ItemSentence></Item><Item Num="9"><ItemTitle>九</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">電子署名及び認証業務に関する法律（平成十二年法律第百二号）第二条第一項に規定する電子署名に関すること（法務省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="10"><ItemTitle>十</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">電子署名等に係る地方公共団体情報システム機構の認証業務に関する法律（平成十四年法律第百五十三号）第十七条第四項に規定する署名検証者及び同法第三十六条第二項に規定する利用者証明検証者に関すること（総務省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="11"><ItemTitle>十一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">電子委任状の普及の促進に関する法律（平成二十九年法律第六十四号）第二条第一項に規定する電子委任状に関すること（総務省の所掌に属するものを除く。）。</Sentence></ItemSentence></Item><Item Num="12"><ItemTitle>十二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">複数の国の行政機関、地方公共団体その他の公共機関及び民間事業者が利用する官民データ（官民データ活用推進基本法第二条第一項に規定する官民データをいう。）に係るデータの標準化（情報通信技術を活用した行政の推進等に関する法律（平成十四年法律第百五十一号）第四条第二項第五号イに規定するデータの標準化をいう。）に係る総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="13"><ItemTitle>十三</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">外部連携機能（情報通信技術を活用した行政の推進等に関する法律第四条第二項第五号ハに規定する外部連携機能をいう。）に関する総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="14"><ItemTitle>十四</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">公的基礎情報データベース（デジタル社会形成基本法第三十一条に規定する公的基礎情報データベースをいう。）の整備及び利用に関する総合的かつ基本的な政策の企画及び立案並びに推進に関すること。</Sentence></ItemSentence></Item><Item Num="15"><ItemTitle>十五</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">国の行政機関、地方公共団体その他の公共機関及び公共分野の民間事業者の情報システムの整備及び管理の基本的な方針の作成及び推進に関すること。</Sentence></ItemSentence></Item><Item Num="16"><ItemTitle>十六</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報システム整備計画（情報通信技術を活用した行政の推進等に関する法律第四条第一項に規定する情報システム整備計画をいう。第十八号イ及びハにおいて同じ。）の作成及び推進に関すること。</Sentence></ItemSentence></Item><Item Num="17"><ItemTitle>十七</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システムの整備及び管理に関する行政各部の事業を統括し及び監理すること。</Sentence></ItemSentence></Item><Item Num="18"><ItemTitle>十八</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システム（国の安全等に関するものその他の政令で定めるものを除く。以下この号において同じ。）の整備及び管理に関する事業を、次に定めるところにより、実施すること。</Sentence></ItemSentence><Subitem1 Num="1"><Subitem1Title>イ</Subitem1Title><Subitem1Sentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システムの整備及び管理に関する事業に必要な予算を、第十五号の方針及び情報システム整備計画に基づき、一括して要求し、確保すること。</Sentence></Subitem1Sentence></Subitem1><Subitem1 Num="2"><Subitem1Title>ロ</Subitem1Title><Subitem1Sentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システムの整備及び管理に関する事業の実施に関する計画を定めること。</Sentence></Subitem1Sentence></Subitem1><Subitem1 Num="3"><Subitem1Title>ハ</Subitem1Title><Subitem1Sentence><Sentence Num="1" WritingMode="vertical">国の行政機関が行う情報システムの整備及び管理に関する事業について、第十五号の方針及び情報システム整備計画に基づき当該事業の全部若しくは一部を自ら執行し、又は関係行政機関に、予算を配分するとともに、同号の方針及び情報システム整備計画並びにロの計画その他必要な事項を通知することにより、当該通知の内容に基づき当該事業の全部若しくは一部を当該事業に係る支出負担行為の実施計画に関する書類の作製を含め執行させること。</Sentence></Subitem1Sentence></Subitem1></Item><Item Num="19"><ItemTitle>十九</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">国の行政機関が共用する情報システムの整備及び管理に関すること。</Sentence></ItemSentence></Item><Item Num="20"><ItemTitle>二十</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報通信技術を活用した行政の推進等に関する法律第十三条第三項の規定による情報交換システムの整備及び管理に関すること。</Sentence></ItemSentence></Item><Item Num="21"><ItemTitle>二十一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">情報通信技術を活用した行政の推進等に関する法律第二十三条第二項に規定する共同利用クラウド・コンピューティング・サービスの共同利用に関すること。</Sentence></ItemSentence></Item><Item Num="22"><ItemTitle>二十二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成に関する関係行政機関の事務の調整に関すること。</Sentence></ItemSentence></Item><Item Num="23"><ItemTitle>二十三</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">所掌事務に係る国際協力に関すること。</Sentence></ItemSentence></Item><Item Num="24"><ItemTitle>二十四</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">前各号に掲げるもののほか、専らデジタル社会の形成を目的とする事務及び事業に関すること。</Sentence></ItemSentence></Item><Item Num="25"><ItemTitle>二十五</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">前各号に掲げるもののほか、法律（法律に基づく命令を含む。）に基づきデジタル庁に属させられた事務</Sentence></ItemSentence></Item></Paragraph></Article></Chapter><Chapter Num="3"><ChapterTitle>第三章　組織</ChapterTitle><Section Num="1"><SectionTitle>第一節　通則</SectionTitle><Article Num="5"><ArticleCaption>（組織の構成）</ArticleCaption><ArticleTitle>第五条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁の組織は、任務及びこれを達成するため必要となる明確な範囲の所掌事務を有する行政機関により系統的に構成され、かつ、デジタル社会の形成に関する内閣の課題に弾力的に対応できるものとしなければならない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁は、内閣の統轄の下に、その政策について、自ら評価し、企画及び立案を行い、並びに内閣府、防災庁及び国家行政組織法（昭和二十三年法律第百二十号）第一条の国の行政機関と相互の調整を図るとともに、その相互の連絡を図り、全て、一体として、行政機能を発揮しなければならない。</Sentence></ParagraphSentence></Paragraph></Article></Section><Section Num="2"><SectionTitle>第二節　デジタル庁の長及びデジタル庁に置かれる特別な職</SectionTitle><Article Num="6"><ArticleCaption>（デジタル庁の長）</ArticleCaption><ArticleTitle>第六条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁の長は、内閣総理大臣とする。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁に係る事項についての内閣法（昭和二十二年法律第五号）にいう主任の大臣とし、第四条第二項に規定する事務を分担管理する。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="7"><ArticleCaption>（内閣総理大臣の権限）</ArticleCaption><ArticleTitle>第七条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁の事務を統括し、職員の服務について統督する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁に係る主任の行政事務について、法律又は政令の制定、改正又は廃止を必要と認めるときは、案をそなえて、閣議を求めなければならない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁に係る主任の行政事務について、法律若しくは政令を施行するため、又は法律若しくは政令の特別の委任に基づいて、デジタル庁の命令としてデジタル庁令を発することができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁令には、法律の委任がなければ、罰則を設け、又は義務を課し、若しくは国民の権利を制限する規定を設けることができない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁の所掌事務について、公示を必要とする場合においては、告示を発することができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、デジタル庁の所掌事務について、命令又は示達をするため、所管の諸機関及び職員に対し、訓令又は通達を発することができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="7"><ParagraphNum>７</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">内閣総理大臣は、第三条第二号の任務を遂行するため政策について行政機関相互の調整を図る必要があると認めるときは、その必要性を明らかにした上で、関係行政機関の長に対し、必要な資料の提出及び説明を求め、並びに当該関係行政機関の政策に関し意見を述べることができる。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="8"><ArticleCaption>（デジタル大臣）</ArticleCaption><ArticleTitle>第八条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル大臣を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、国務大臣をもって充てる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、内閣総理大臣を助け、デジタル庁の事務を統括し、職員の服務について統督する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、第四条第一項に規定する事務の遂行のため必要があると認めるときは、関係行政機関の長に対し、必要な資料の提出及び説明を求めることができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、第四条第一項に規定する事務の遂行のため特に必要があると認めるときは、関係行政機関の長に対し、勧告することができる。</Sentence><Sentence Num="2" WritingMode="vertical">この場合において、関係行政機関の長は、当該勧告を十分に尊重しなければならない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、前項の規定により関係行政機関の長に対し勧告したときは、当該関係行政機関の長に対し、その勧告に基づいてとった措置について報告を求めることができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="7"><ParagraphNum>７</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣は、第五項の規定により勧告した事項に関し特に必要があると認めるときは、内閣総理大臣に対し、当該事項について内閣法第六条の規定による措置がとられるよう意見を具申することができる。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="9"><ArticleCaption>（副大臣）</ArticleCaption><ArticleTitle>第九条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、副大臣一人を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、前項の副大臣のほか、防災庁又は他省の副大臣の職を占める者をもって充てられる副大臣を置くことができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">副大臣は、デジタル大臣の命を受け、政策及び企画をつかさどり、政務を処理する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">各副大臣の行う前項の職務の範囲については、デジタル大臣の定めるところによる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">副大臣の任免は、内閣総理大臣の申出により内閣が行い、天皇がこれを認証する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">副大臣は、内閣総辞職の場合においては、内閣総理大臣その他の国務大臣が全てその地位を失ったときに、これと同時にその地位を失う。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="10"><ArticleCaption>（大臣政務官）</ArticleCaption><ArticleTitle>第十条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、大臣政務官一人を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、前項の大臣政務官のほか、防災庁又は他省の大臣政務官の職を占める者をもって充てられる大臣政務官を置くことができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">大臣政務官は、デジタル大臣を助け、特定の政策及び企画に参画し、政務を処理する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">各大臣政務官の行う前項の職務の範囲については、デジタル大臣の定めるところによる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">大臣政務官の任免は、内閣総理大臣の申出により、内閣が行う。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">前条第六項の規定は、大臣政務官について準用する。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="11"><ArticleCaption>（デジタル監）</ArticleCaption><ArticleTitle>第十一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル監一人を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル監は、次に掲げる職務を行う。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル庁の所掌事務に関する重要事項に関し、デジタル大臣に進言し、及びデジタル大臣の命を受けて、デジタル大臣に意見を具申すること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル大臣を助け、庁務を整理し、デジタル庁の各部局及び機関の事務を監督すること。</Sentence></ItemSentence></Item></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル監の任免は、内閣総理大臣の申出により、内閣が行う。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">国家公務員法（昭和二十二年法律第百二十号）第九十六条第一項、第九十八条第一項、第九十九条並びに第百条第一項及び第二項の規定は、デジタル監の服務について準用する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル監は、在任中、内閣総理大臣の許可がある場合を除き、報酬を得て他の職務に従事し、又は営利事業を営み、その他金銭上の利益を目的とする業務を行ってはならない。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="12"><ArticleCaption>（デジタル審議官）</ArticleCaption><ArticleTitle>第十二条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル審議官一人を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル審議官は、命を受け、デジタル庁の所掌事務に係る重要な政策に関する事務を総括整理する。</Sentence></ParagraphSentence></Paragraph></Article></Section><Section Num="3"><SectionTitle>第三節　デジタル庁に置かれる職</SectionTitle><Article Num="13"><ArticleTitle>第十三条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁には、その所掌事務の能率的な遂行のためその一部を所掌する職を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁には、前項の職のつかさどる職務の全部又は一部を助ける職を置くことができる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">前二項の職の設置、職務及び定数は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article></Section><Section Num="4"><SectionTitle>第四節　デジタル社会推進会議</SectionTitle><Article Num="14"><ArticleCaption>（設置及び所掌事務）</ArticleCaption><ArticleTitle>第十四条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル社会推進会議（以下この節において「会議」という。）を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">会議は、次に掲げる事務をつかさどる。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成のための施策の実施を推進すること。</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">デジタル社会の形成のための施策について必要な関係行政機関相互の調整をすること。</Sentence></ItemSentence></Item></Paragraph></Article><Article Num="15"><ArticleCaption>（組織）</ArticleCaption><ArticleTitle>第十五条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">会議は、議長、副議長及び議員をもって組織する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">議長は、内閣総理大臣をもって充てる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">副議長は、内閣官房長官及びデジタル大臣をもって充てる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="4"><ParagraphNum>４</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">議員は、次に掲げる者をもって充てる。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">議長及び副議長以外の全ての国務大臣</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">内閣官房副長官、デジタル副大臣若しくは関係府省の副大臣（防災副大臣を含む。）、デジタル大臣政務官若しくは関係府省の大臣政務官（防災大臣政務官を含む。）又は国務大臣以外の関係行政機関の長のうちから、内閣総理大臣が任命する者</Sentence></ItemSentence></Item></Paragraph><Paragraph Num="5"><ParagraphNum>５</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">会議に、幹事を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="6"><ParagraphNum>６</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">幹事は、関係行政機関の職員のうちから、内閣総理大臣が任命する。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="7"><ParagraphNum>７</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">幹事は、会議の所掌事務について、議長、副議長及び議員を助ける。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="8"><ParagraphNum>８</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">前各項に定めるもののほか、会議の組織及び運営に関し必要な事項は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article></Section><Section Num="5"><SectionTitle>第五節　雑則</SectionTitle><Article Num="16"><ArticleCaption>（政令への委任）</ArticleCaption><ArticleTitle>第十六条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">前各節に定めるもののほか、デジタル庁の組織に関し必要な事項は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article></Section></Chapter><Chapter Num="4"><ChapterTitle>第四章　雑則</ChapterTitle><Article Num="17"><ArticleCaption>（職員）</ArticleCaption><ArticleTitle>第十七条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル庁に、デジタル事務官、デジタル技官その他所要の職員を置く。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル事務官は、命を受け、事務をつかさどる。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">デジタル技官は、命を受け、技術をつかさどる。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="18"><ArticleCaption>（国会への報告等）</ArticleCaption><ArticleTitle>第十八条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">政府は、第十三条第三項の規定により政令で設置される同条第一項の職につき、その新設、改正及び廃止をしたときは、その状況を次の国会に報告しなければならない。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">政府は、少なくとも毎年一回デジタル庁の組織の一覧表を官報で公示するものとする。</Sentence></ParagraphSentence></Paragraph></Article></Chapter></MainProvision><SupplProvision Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、令和三年九月一日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、附則第六十条の規定は、公布の日から施行する。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="59"><ArticleCaption>（罰則の適用に関する経過措置）</ArticleCaption><ArticleTitle>第五十九条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律の施行前にした行為に対する罰則の適用については、なお従前の例による。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="60"><ArticleCaption>（政令への委任）</ArticleCaption><ArticleTitle>第六十条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">附則第十五条、第十六条、第五十一条及び前三条に定めるもののほか、この法律の施行に関し必要な経過措置（罰則に関する経過措置を含む。）は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="61"><ArticleCaption>（検討）</ArticleCaption><ArticleTitle>第六十一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">政府は、この法律の施行後十年を経過した場合において、この法律の施行の状況及びデジタル社会の形成の状況を勘案し、デジタル庁の在り方について検討を加え、必要があると認めるときは、その結果に基づいて必要な措置を講ずるものとする。</Sentence></ParagraphSentence></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和三年五月一九日法律第三八号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">附則第十三条及び第十四条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">令和三年九月一日</Sentence></Column></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">第二章（第八条を除く。）並びに附則第七条（住民基本台帳法（昭和四十二年法律第八十一号）別表第一の十三の項の次に次のように加える改正規定を除く。）、第九条及び第十五条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日から起算して二年を超えない範囲内において政令で定める日</Sentence></Column></ItemSentence></Item></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和三年五月一九日法律第三九号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から起算して三年を超えない範囲内において政令で定める日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Sentence Num="1" WritingMode="vertical">略</Sentence></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">附則第十一条及び第十二条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">令和三年九月一日</Sentence></Column></ItemSentence></Item></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和五年六月一六日法律第六三号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から起算して一年を超えない範囲内において政令で定める日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">第一条及び第二条の規定並びに附則第七条、第十九条及び第二十条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日</Sentence></Column></ItemSentence></Item></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和六年六月七日法律第四六号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から起算して一年三月を超えない範囲内において政令で定める日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">第一条の規定（デジタル社会形成基本法第二十二条の改正規定を除く。）並びに第三条中行政手続における特定の個人を識別するための番号の利用等に関する法律の目次の改正規定（「第六条」を「第六条の二」に改める部分に限る。次号において同じ。）及び同法第一章に一条を加える改正規定並びに附則第四条、第六条、第七条及び第十二条の規定並びに附則第十三条中デジタル庁設置法（令和三年法律第三十六号）第四条第二項第一号の改正規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日</Sentence></Column></ItemSentence></Item><Item Num="2"><ItemTitle>二</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">第三条の規定（行政手続における特定の個人を識別するための番号の利用等に関する法律の目次の改正規定、同法第二条第七項の改正規定、同法第一章に一条を加える改正規定並びに同法第十六条にただし書及び各号を加える改正規定（同条ただし書に係る部分に限る。次号において同じ。）を除く。）並びに附則第八条から第十一条までの規定、附則第十三条中デジタル庁設置法第四条第二項第四号の改正規定及び附則第十五条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日から起算して一年を超えない範囲内において政令で定める日</Sentence></Column></ItemSentence></Item></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和七年一月八日法律第四号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、公布の日から起算して二月を経過した日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次条の規定は、公布の日から施行する。</Sentence></ParagraphSentence></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和七年五月二三日法律第四三号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律は、重要電子計算機に対する不正な行為による被害の防止に関する法律（令和七年法律第四十二号）の施行の日から施行する。</Sentence></ParagraphSentence></Paragraph></Article></SupplProvision><SupplProvision AmendLawNum="令和八年七月一七日法律第六二号" Extract="true"><SupplProvisionLabel>附　則</SupplProvisionLabel><Article Num="1"><ArticleCaption>（施行期日）</ArticleCaption><ArticleTitle>第一条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Function="main" Num="1" WritingMode="vertical">この法律は、防災庁設置法（令和八年法律第六十一号）の施行の日から施行する。</Sentence><Sentence Function="proviso" Num="2" WritingMode="vertical">ただし、次の各号に掲げる規定は、当該各号に定める日から施行する。</Sentence></ParagraphSentence><Item Num="1"><ItemTitle>一</ItemTitle><ItemSentence><Column Num="1"><Sentence Num="1" WritingMode="vertical">附則第八条の規定</Sentence></Column><Column Num="2"><Sentence Num="1" WritingMode="vertical">公布の日</Sentence></Column></ItemSentence></Item></Paragraph></Article><Article Num="2"><ArticleCaption>（処分等に関する経過措置）</ArticleCaption><ArticleTitle>第二条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律の施行前にこの法律による改正前のそれぞれの法律（これに基づく命令を含む。以下この条及び次条において「旧法令」という。）の規定により従前の国の機関がした認定等の処分又は通知その他の行為は、この法律の施行後は、この法律による改正後のそれぞれの法律（これに基づく命令を含む。以下この条及び次条において「新法令」という。）の相当規定により相当の国の機関がした認定等の処分又は通知その他の行為とみなす。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="2"><ParagraphNum>２</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律の施行の際現に旧法令の規定により従前の国の機関に対してされている申請、届出その他の行為は、この法律の施行後は、新法令の相当規定により相当の国の機関に対してされた申請、届出その他の行為とみなす。</Sentence></ParagraphSentence></Paragraph><Paragraph Num="3"><ParagraphNum>３</ParagraphNum><ParagraphSentence><Sentence Num="1" WritingMode="vertical">この法律の施行前に旧法令の規定により従前の国の機関に対して申請、届出その他の手続をしなければならない事項で、この法律の施行前に従前の国の機関に対してその手続がされていないものについては、この法律の施行後は、これを、新法令の相当規定により相当の国の機関に対してその手続がされていないものとみなして、新法令の規定を適用する。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="3"><ArticleCaption>（命令の効力に関する経過措置）</ArticleCaption><ArticleTitle>第三条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">旧法令の規定により発せられた内閣府設置法第七条第三項の内閣府令又は国家行政組織法第十二条第一項の省令は、この法律の施行後は、新法令の相当規定に基づいて発せられた相当の内閣府設置法第七条第三項の内閣府令、防災庁設置法第七条第三項の防災庁令又は国家行政組織法第十二条第一項の省令としての効力を有するものとする。</Sentence></ParagraphSentence></Paragraph></Article><Article Num="8"><ArticleCaption>（政令への委任）</ArticleCaption><ArticleTitle>第八条</ArticleTitle><Paragraph Num="1"><ParagraphNum /><ParagraphSentence><Sentence Num="1" WritingMode="vertical">附則第二条から前条までに定めるもののほか、この法律の施行に関し必要な経過措置（罰則に関する経過措置を含む。）は、政令で定める。</Sentence></ParagraphSentence></Paragraph></Article></SupplProvision></LawBody></Law>
`;


const SAMPLE_PLATEAU_KIOICHO_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!--
  出典: 国土交通省 Project PLATEAU「3D都市モデル（千代田区・2023年度 CityGML v4）」
  原データ: 13101_chiyoda-ku_pref_2023_citygml_2_op.zip / udx/bldg/53394518_bldg_6697_op.gml
  加工内容: 東京都千代田区紀尾井町および隣接する赤坂見附エリアの主要建築物 14 棟（LOD1/LOD2・地盤標高 10m〜30m・河川浸水/土砂災害リスク属性含む）を抜粋。
  利用条件: PLATEAU Site Policy「3. 著作権について」（CC BY 4.0 互換）に基づき出典を表示。
-->
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0" xmlns:bldg="http://www.opengis.net/citygml/building/2.0" xmlns:gml="http://www.opengis.net/gml" xmlns:gen="http://www.opengis.net/citygml/generics/2.0" xmlns:xAL="urn:oasis:names:tc:ciq:xsdschema:xAL:2.0" xmlns:uro="https://www.geospatial.jp/iur/uro/3.1" xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<gml:name>東京都千代田区紀尾井町・赤坂見附周辺 3D都市モデル（PLATEAU 53394518 抜粋）</gml:name>
<gml:boundedBy>
<gml:Envelope srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:lowerCorner>35.677086 139.734541 10.02</gml:lowerCorner>
<gml:upperCorner>35.682737 139.737648 169.80</gml:upperCorner>
</gml:Envelope>
</gml:boundedBy>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_19a0e08a-b378-4047-95d7-6ade98d18c66">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>1</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="町・丁目コード">
<gen:value>3</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13103001003</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">402</bldg:usage>
<bldg:measuredHeight uom="m">19.2</bldg:measuredHeight>
<bldg:storeysAboveGround>9</bldg:storeysAboveGround>
<bldg:storeysBelowGround>1</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6770860260361 139.7363461064162 0 35.67711630663934 139.73645123900047 0 35.67720343900065 139.73641357321065 0 35.6771731584538 139.73630855099833 0 35.6770860260361 139.7363461064162 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6770860260361 139.7363461064162 10.016 35.6771731584538 139.73630855099833 10.016 35.67720343900065 139.73641357321065 10.016 35.67711630663934 139.73645123900047 10.016 35.6770860260361 139.7363461064162 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6770860260361 139.7363461064162 10.016 35.67711630663934 139.73645123900047 10.016 35.67711630663934 139.73645123900047 29.259999999999998 35.6770860260361 139.7363461064162 29.259999999999998 35.6770860260361 139.7363461064162 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.67711630663934 139.73645123900047 10.016 35.67720343900065 139.73641357321065 10.016 35.67720343900065 139.73641357321065 29.259999999999998 35.67711630663934 139.73645123900047 29.259999999999998 35.67711630663934 139.73645123900047 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.67720343900065 139.73641357321065 10.016 35.6771731584538 139.73630855099833 10.016 35.6771731584538 139.73630855099833 29.259999999999998 35.67720343900065 139.73641357321065 29.259999999999998 35.67720343900065 139.73641357321065 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6771731584538 139.73630855099833 10.016 35.6770860260361 139.7363461064162 10.016 35.6770860260361 139.7363461064162 29.259999999999998 35.6771731584538 139.73630855099833 29.259999999999998 35.6771731584538 139.73630855099833 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6770860260361 139.7363461064162 29.259999999999998 35.67711630663934 139.73645123900047 29.259999999999998 35.67720343900065 139.73641357321065 29.259999999999998 35.6771731584538 139.73630855099833 29.259999999999998 35.6770860260361 139.7363461064162 29.259999999999998</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:lod2Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember xlink:href="#poly-f54d961b-3d26-45a4-b497-4cf18bcdca56"/>
<gml:surfaceMember xlink:href="#poly-595bd403-711f-456a-869b-943e51a6142e"/>
<gml:surfaceMember xlink:href="#poly-2becd653-9ce6-4c95-8455-d15c135d7f36"/>
<gml:surfaceMember xlink:href="#poly-2c1162a7-a473-40dc-a021-7e5fda81e426"/>
<gml:surfaceMember xlink:href="#poly-732897d7-953d-4f71-ae53-09287ccbd7e2"/>
<gml:surfaceMember xlink:href="#poly-3f169fdd-67a2-4822-a66d-e073b1589145"/>
<gml:surfaceMember xlink:href="#poly-791e39e9-6347-47cc-b73d-64303f3bcf1c"/>
<gml:surfaceMember xlink:href="#poly-494d8906-ffd7-462b-ad34-7d1e6cad4306"/>
<gml:surfaceMember xlink:href="#poly-de8b5197-e814-4a04-a7f0-4cdb018cf399"/>
<gml:surfaceMember xlink:href="#poly-ef739cff-9b7b-4a0c-9795-92de5779324e"/>
<gml:surfaceMember xlink:href="#poly-d3e5c43c-0867-4f0b-a8f5-ce1f94bb0d38"/>
<gml:surfaceMember xlink:href="#poly-87d869d4-aa4f-4cec-a7bc-3b5c33af5577"/>
<gml:surfaceMember xlink:href="#poly-c07e7ed7-9fff-4fb1-87a0-02bc549e65e7"/>
<gml:surfaceMember xlink:href="#poly-d3d3f3e8-da6c-42c2-85d3-d625d9424704"/>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod2Solid>
<bldg:boundedBy>
<bldg:GroundSurface gml:id="surface-f54d961b-3d26-45a4-b497-4cf18bcdca56">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-f54d961b-3d26-45a4-b497-4cf18bcdca56">
<gml:exterior>
<gml:LinearRing gml:id="linr-f54d961b-3d26-45a4-b497-4cf18bcdca56">
<gml:posList>35.67708602603608 139.73634610641622 10.016 35.677173158453776 139.73630855099833 10.016 35.677203439000635 139.73641357321063 10.016 35.67711630663935 139.73645123900044 10.016 35.67708602603608 139.73634610641622 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:GroundSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:RoofSurface gml:id="surface-595bd403-711f-456a-869b-943e51a6142e">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-595bd403-711f-456a-869b-943e51a6142e">
<gml:exterior>
<gml:LinearRing gml:id="linr-595bd403-711f-456a-869b-943e51a6142e">
<gml:posList>35.67711630663935 139.73645123900044 31.186 35.67711953592139 139.7364429828482 31.186 35.677092762473166 139.73635006420446 31.186 35.67708602603608 139.73634610641622 31.186 35.67711630663935 139.73645123900044 31.186</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:RoofSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:RoofSurface gml:id="surface-2becd653-9ce6-4c95-8455-d15c135d7f36">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-2becd653-9ce6-4c95-8455-d15c135d7f36">
<gml:exterior>
<gml:LinearRing gml:id="linr-2becd653-9ce6-4c95-8455-d15c135d7f36">
<gml:posList>35.67708602603608 139.73634610641622 31.186 35.677092762473166 139.73635006420446 31.186 35.67716993818581 139.7363167961034 31.186 35.677173158453776 139.73630855099833 31.186 35.67708602603608 139.73634610641622 31.186</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:RoofSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:RoofSurface gml:id="surface-2c1162a7-a473-40dc-a021-7e5fda81e426">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-2c1162a7-a473-40dc-a021-7e5fda81e426">
<gml:exterior>
<gml:LinearRing gml:id="linr-2c1162a7-a473-40dc-a021-7e5fda81e426">
<gml:posList>35.67719669355201 139.73640961542247 30.027 35.67716993818581 139.7363167961034 30.027 35.677092762473166 139.73635006420446 30.027 35.67711953592139 139.7364429828482 30.027 35.67719669355201 139.73640961542247 30.027</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:RoofSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:RoofSurface gml:id="surface-732897d7-953d-4f71-ae53-09287ccbd7e2">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-732897d7-953d-4f71-ae53-09287ccbd7e2">
<gml:exterior>
<gml:LinearRing gml:id="linr-732897d7-953d-4f71-ae53-09287ccbd7e2">
<gml:posList>35.677203439000635 139.73641357321063 31.186 35.67719669355201 139.73640961542247 31.186 35.67711953592139 139.7364429828482 31.186 35.67711630663935 139.73645123900044 31.186 35.677203439000635 139.73641357321063 31.186</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:RoofSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:RoofSurface gml:id="surface-3f169fdd-67a2-4822-a66d-e073b1589145">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-3f169fdd-67a2-4822-a66d-e073b1589145">
<gml:exterior>
<gml:LinearRing gml:id="linr-3f169fdd-67a2-4822-a66d-e073b1589145">
<gml:posList>35.677173158453776 139.73630855099833 31.186 35.67716993818581 139.7363167961034 31.186 35.67719669355201 139.73640961542247 31.186 35.677203439000635 139.73641357321063 31.186 35.677173158453776 139.73630855099833 31.186</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:RoofSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-791e39e9-6347-47cc-b73d-64303f3bcf1c">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-791e39e9-6347-47cc-b73d-64303f3bcf1c">
<gml:exterior>
<gml:LinearRing gml:id="linr-791e39e9-6347-47cc-b73d-64303f3bcf1c">
<gml:posList>35.67708602603608 139.73634610641622 10.016 35.67711630663935 139.73645123900044 10.016 35.67711630663935 139.73645123900044 31.186 35.67708602603608 139.73634610641622 31.186 35.67708602603608 139.73634610641622 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-494d8906-ffd7-462b-ad34-7d1e6cad4306">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-494d8906-ffd7-462b-ad34-7d1e6cad4306">
<gml:exterior>
<gml:LinearRing gml:id="linr-494d8906-ffd7-462b-ad34-7d1e6cad4306">
<gml:posList>35.67711953592139 139.7364429828482 31.186 35.67711953592139 139.7364429828482 30.027 35.677092762473166 139.73635006420446 30.027 35.677092762473166 139.73635006420446 31.186 35.67711953592139 139.7364429828482 31.186</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-de8b5197-e814-4a04-a7f0-4cdb018cf399">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-de8b5197-e814-4a04-a7f0-4cdb018cf399">
<gml:exterior>
<gml:LinearRing gml:id="linr-de8b5197-e814-4a04-a7f0-4cdb018cf399">
<gml:posList>35.677173158453776 139.73630855099833 10.016 35.67708602603608 139.73634610641622 10.016 35.67708602603608 139.73634610641622 31.186 35.677173158453776 139.73630855099833 31.186 35.677173158453776 139.73630855099833 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-ef739cff-9b7b-4a0c-9795-92de5779324e">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-ef739cff-9b7b-4a0c-9795-92de5779324e">
<gml:exterior>
<gml:LinearRing gml:id="linr-ef739cff-9b7b-4a0c-9795-92de5779324e">
<gml:posList>35.677092762473166 139.73635006420446 31.186 35.677092762473166 139.73635006420446 30.027 35.67716993818581 139.7363167961034 30.027 35.67716993818581 139.7363167961034 31.186 35.677092762473166 139.73635006420446 31.186</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-d3e5c43c-0867-4f0b-a8f5-ce1f94bb0d38">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-d3e5c43c-0867-4f0b-a8f5-ce1f94bb0d38">
<gml:exterior>
<gml:LinearRing gml:id="linr-d3e5c43c-0867-4f0b-a8f5-ce1f94bb0d38">
<gml:posList>35.67719669355201 139.73640961542247 31.186 35.67719669355201 139.73640961542247 30.027 35.67711953592139 139.7364429828482 30.027 35.67711953592139 139.7364429828482 31.186 35.67719669355201 139.73640961542247 31.186</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-87d869d4-aa4f-4cec-a7bc-3b5c33af5577">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-87d869d4-aa4f-4cec-a7bc-3b5c33af5577">
<gml:exterior>
<gml:LinearRing gml:id="linr-87d869d4-aa4f-4cec-a7bc-3b5c33af5577">
<gml:posList>35.67711630663935 139.73645123900044 10.016 35.677203439000635 139.73641357321063 10.016 35.677203439000635 139.73641357321063 31.186 35.67711630663935 139.73645123900044 31.186 35.67711630663935 139.73645123900044 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-c07e7ed7-9fff-4fb1-87a0-02bc549e65e7">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-c07e7ed7-9fff-4fb1-87a0-02bc549e65e7">
<gml:exterior>
<gml:LinearRing gml:id="linr-c07e7ed7-9fff-4fb1-87a0-02bc549e65e7">
<gml:posList>35.67716993818581 139.7363167961034 31.186 35.67716993818581 139.7363167961034 30.027 35.67719669355201 139.73640961542247 30.027 35.67719669355201 139.73640961542247 31.186 35.67716993818581 139.7363167961034 31.186</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-d3d3f3e8-da6c-42c2-85d3-d625d9424704">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-d3d3f3e8-da6c-42c2-85d3-d625d9424704">
<gml:exterior>
<gml:LinearRing gml:id="linr-d3d3f3e8-da6c-42c2-85d3-d625d9424704">
<gml:posList>35.677203439000635 139.73641357321063 10.016 35.677173158453776 139.73630855099833 10.016 35.677173158453776 139.73630855099833 31.186 35.677203439000635 139.73641357321063 31.186 35.677203439000635 139.73641357321063 10.016</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都港区赤坂三丁目</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13103-bldg-848</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13103</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">103.3833</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">10</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1242</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>80</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>500</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.04</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">1</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lodType codeSpace="../../codelists/Building_lodType.xml">2.2</uro:lodType>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:srcScaleLod2 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod2>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
<uro:publicSurveySrcDescLod2 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">012</uro:publicSurveySrcDescLod2>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_c7142eda-a0e4-4663-b47c-23c3819a170d">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>27</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="町・丁目コード">
<gen:value>1</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13103027001</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">412</bldg:usage>
<bldg:measuredHeight uom="m">158.7</bldg:measuredHeight>
<bldg:storeysAboveGround>30</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6776238077395 139.73526194073756 0 35.67796086096969 139.73496755960164 0 35.677712634087115 139.7345405558477 0 35.677375581798024 139.73483482739047 0 35.6776238077395 139.73526194073756 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6776238077395 139.73526194073756 11.11 35.677375581798024 139.73483482739047 11.11 35.677712634087115 139.7345405558477 11.11 35.67796086096969 139.73496755960164 11.11 35.6776238077395 139.73526194073756 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6776238077395 139.73526194073756 11.11 35.67796086096969 139.73496755960164 11.11 35.67796086096969 139.73496755960164 161.587 35.6776238077395 139.73526194073756 161.587 35.6776238077395 139.73526194073756 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.67796086096969 139.73496755960164 11.11 35.677712634087115 139.7345405558477 11.11 35.677712634087115 139.7345405558477 161.587 35.67796086096969 139.73496755960164 161.587 35.67796086096969 139.73496755960164 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.677712634087115 139.7345405558477 11.11 35.677375581798024 139.73483482739047 11.11 35.677375581798024 139.73483482739047 161.587 35.677712634087115 139.7345405558477 161.587 35.677712634087115 139.7345405558477 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.677375581798024 139.73483482739047 11.11 35.6776238077395 139.73526194073756 11.11 35.6776238077395 139.73526194073756 161.587 35.677375581798024 139.73483482739047 161.587 35.677375581798024 139.73483482739047 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6776238077395 139.73526194073756 161.587 35.67796086096969 139.73496755960164 161.587 35.677712634087115 139.7345405558477 161.587 35.677375581798024 139.73483482739047 161.587 35.6776238077395 139.73526194073756 161.587</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:lod2Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember xlink:href="#poly-48a93de3-f733-4f36-bcc6-de02c999fc41"/>
<gml:surfaceMember xlink:href="#poly-dec5e81c-8b19-48e8-be0b-0391efa2b68d"/>
<gml:surfaceMember xlink:href="#poly-da59f143-e89d-46f6-93c7-983e9cadd65e"/>
<gml:surfaceMember xlink:href="#poly-002030f3-9c28-462d-acf8-b69915f025f4"/>
<gml:surfaceMember xlink:href="#poly-d85f7733-7a6e-411e-8c79-cc6abae0de73"/>
<gml:surfaceMember xlink:href="#poly-14e78689-02c7-4ef4-be0e-0ba10dc24e19"/>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod2Solid>
<bldg:boundedBy>
<bldg:GroundSurface gml:id="surface-48a93de3-f733-4f36-bcc6-de02c999fc41">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-48a93de3-f733-4f36-bcc6-de02c999fc41">
<gml:exterior>
<gml:LinearRing gml:id="linr-48a93de3-f733-4f36-bcc6-de02c999fc41">
<gml:posList>35.677712634087094 139.7345405558477 11.11 35.67796086096969 139.7349675596016 11.11 35.67762380773951 139.73526194073756 11.11 35.67737558179803 139.73483482739047 11.11 35.677712634087094 139.7345405558477 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:GroundSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:RoofSurface gml:id="surface-dec5e81c-8b19-48e8-be0b-0391efa2b68d">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-dec5e81c-8b19-48e8-be0b-0391efa2b68d">
<gml:exterior>
<gml:LinearRing gml:id="linr-dec5e81c-8b19-48e8-be0b-0391efa2b68d">
<gml:posList>35.67796086096969 139.7349675596016 169.8 35.677712634087094 139.7345405558477 169.8 35.67737558179803 139.73483482739047 169.8 35.67762380773951 139.73526194073756 169.8 35.67796086096969 139.7349675596016 169.8</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:RoofSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-da59f143-e89d-46f6-93c7-983e9cadd65e">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-da59f143-e89d-46f6-93c7-983e9cadd65e">
<gml:exterior>
<gml:LinearRing gml:id="linr-da59f143-e89d-46f6-93c7-983e9cadd65e">
<gml:posList>35.677712634087094 139.7345405558477 11.11 35.67737558179803 139.73483482739047 11.11 35.67737558179803 139.73483482739047 169.8 35.677712634087094 139.7345405558477 169.8 35.677712634087094 139.7345405558477 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-002030f3-9c28-462d-acf8-b69915f025f4">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-002030f3-9c28-462d-acf8-b69915f025f4">
<gml:exterior>
<gml:LinearRing gml:id="linr-002030f3-9c28-462d-acf8-b69915f025f4">
<gml:posList>35.67796086096969 139.7349675596016 11.11 35.677712634087094 139.7345405558477 11.11 35.677712634087094 139.7345405558477 169.8 35.67796086096969 139.7349675596016 169.8 35.67796086096969 139.7349675596016 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-d85f7733-7a6e-411e-8c79-cc6abae0de73">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-d85f7733-7a6e-411e-8c79-cc6abae0de73">
<gml:exterior>
<gml:LinearRing gml:id="linr-d85f7733-7a6e-411e-8c79-cc6abae0de73">
<gml:posList>35.67737558179803 139.73483482739047 11.11 35.67762380773951 139.73526194073756 11.11 35.67762380773951 139.73526194073756 169.8 35.67737558179803 139.73483482739047 169.8 35.67737558179803 139.73483482739047 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:boundedBy>
<bldg:WallSurface gml:id="surface-14e78689-02c7-4ef4-be0e-0ba10dc24e19">
<bldg:lod2MultiSurface>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon gml:id="poly-14e78689-02c7-4ef4-be0e-0ba10dc24e19">
<gml:exterior>
<gml:LinearRing gml:id="linr-14e78689-02c7-4ef4-be0e-0ba10dc24e19">
<gml:posList>35.67762380773951 139.73526194073756 11.11 35.67796086096969 139.7349675596016 11.11 35.67796086096969 139.7349675596016 169.8 35.67762380773951 139.73526194073756 169.8 35.67762380773951 139.73526194073756 11.11</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod2MultiSurface>
</bldg:WallSurface>
</bldg:boundedBy>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都港区元赤坂一丁目</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13103-bldg-32045</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13103</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">1809.84755</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">10</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">211</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1320</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>80</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>700</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.03</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">1</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lodType codeSpace="../../codelists/Building_lodType.xml">2.0</uro:lodType>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:srcScaleLod2 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod2>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
<uro:publicSurveySrcDescLod2 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">012</uro:publicSurveySrcDescLod2>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_fb14be3f-f9c9-4505-8d78-a821d26d09f3">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">401</bldg:usage>
<bldg:measuredHeight uom="m">48.3</bldg:measuredHeight>
<bldg:storeysAboveGround>9</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246284413516 139.73764292346257 0 35.68256938505984 139.73764147049812 0 35.68272090330927 139.7376386380686 0 35.682717668366415 139.73742464295717 0 35.68273686720259 139.73742417806247 0 35.68273601168758 139.7373686078377 0 35.68271708326276 139.73736907242193 0 35.6827166117045 139.73734288932312 0 35.68264297098059 139.73734452424046 0 35.6826424932493 139.73731060760912 0 35.68235018394867 139.73731736562968 0 35.68235066114947 139.73735061926348 0 35.68228396088497 139.73735213537432 0 35.68228377303609 139.73734263440565 0 35.68225529017173 139.73734322091588 0 35.68225671899713 139.73743955685654 0 35.6822796133655 139.73743897706746 0 35.6822827544566 139.7376483310041 0 35.68246284413516 139.73764292346257 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246284413516 139.73764292346257 28.518156 35.6822827544566 139.7376483310041 28.518156 35.6822796133655 139.73743897706746 28.518156 35.68225671899713 139.73743955685654 28.518156 35.68225529017173 139.73734322091588 28.518156 35.68228377303609 139.73734263440565 28.518156 35.68228396088497 139.73735213537432 28.518156 35.68235066114947 139.73735061926348 28.518156 35.68235018394867 139.73731736562968 28.518156 35.6826424932493 139.73731060760912 28.518156 35.68264297098059 139.73734452424046 28.518156 35.6827166117045 139.73734288932312 28.518156 35.68271708326276 139.73736907242193 28.518156 35.68273601168758 139.7373686078377 28.518156 35.68273686720259 139.73742417806247 28.518156 35.682717668366415 139.73742464295717 28.518156 35.68272090330927 139.7376386380686 28.518156 35.68256938505984 139.73764147049812 28.518156 35.68246284413516 139.73764292346257 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246284413516 139.73764292346257 28.518156 35.68256938505984 139.73764147049812 28.518156 35.68256938505984 139.73764147049812 61.83 35.68246284413516 139.73764292346257 61.83 35.68246284413516 139.73764292346257 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68256938505984 139.73764147049812 28.518156 35.68272090330927 139.7376386380686 28.518156 35.68272090330927 139.7376386380686 61.83 35.68256938505984 139.73764147049812 61.83 35.68256938505984 139.73764147049812 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68272090330927 139.7376386380686 28.518156 35.682717668366415 139.73742464295717 28.518156 35.682717668366415 139.73742464295717 61.83 35.68272090330927 139.7376386380686 61.83 35.68272090330927 139.7376386380686 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.682717668366415 139.73742464295717 28.518156 35.68273686720259 139.73742417806247 28.518156 35.68273686720259 139.73742417806247 61.83 35.682717668366415 139.73742464295717 61.83 35.682717668366415 139.73742464295717 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68273686720259 139.73742417806247 28.518156 35.68273601168758 139.7373686078377 28.518156 35.68273601168758 139.7373686078377 61.83 35.68273686720259 139.73742417806247 61.83 35.68273686720259 139.73742417806247 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68273601168758 139.7373686078377 28.518156 35.68271708326276 139.73736907242193 28.518156 35.68271708326276 139.73736907242193 61.83 35.68273601168758 139.7373686078377 61.83 35.68273601168758 139.7373686078377 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68271708326276 139.73736907242193 28.518156 35.6827166117045 139.73734288932312 28.518156 35.6827166117045 139.73734288932312 61.83 35.68271708326276 139.73736907242193 61.83 35.68271708326276 139.73736907242193 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6827166117045 139.73734288932312 28.518156 35.68264297098059 139.73734452424046 28.518156 35.68264297098059 139.73734452424046 61.83 35.6827166117045 139.73734288932312 61.83 35.6827166117045 139.73734288932312 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68264297098059 139.73734452424046 28.518156 35.6826424932493 139.73731060760912 28.518156 35.6826424932493 139.73731060760912 61.83 35.68264297098059 139.73734452424046 61.83 35.68264297098059 139.73734452424046 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6826424932493 139.73731060760912 28.518156 35.68235018394867 139.73731736562968 28.518156 35.68235018394867 139.73731736562968 61.83 35.6826424932493 139.73731060760912 61.83 35.6826424932493 139.73731060760912 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68235018394867 139.73731736562968 28.518156 35.68235066114947 139.73735061926348 28.518156 35.68235066114947 139.73735061926348 61.83 35.68235018394867 139.73731736562968 61.83 35.68235018394867 139.73731736562968 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68235066114947 139.73735061926348 28.518156 35.68228396088497 139.73735213537432 28.518156 35.68228396088497 139.73735213537432 61.83 35.68235066114947 139.73735061926348 61.83 35.68235066114947 139.73735061926348 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68228396088497 139.73735213537432 28.518156 35.68228377303609 139.73734263440565 28.518156 35.68228377303609 139.73734263440565 61.83 35.68228396088497 139.73735213537432 61.83 35.68228396088497 139.73735213537432 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68228377303609 139.73734263440565 28.518156 35.68225529017173 139.73734322091588 28.518156 35.68225529017173 139.73734322091588 61.83 35.68228377303609 139.73734263440565 61.83 35.68228377303609 139.73734263440565 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68225529017173 139.73734322091588 28.518156 35.68225671899713 139.73743955685654 28.518156 35.68225671899713 139.73743955685654 61.83 35.68225529017173 139.73734322091588 61.83 35.68225529017173 139.73734322091588 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68225671899713 139.73743955685654 28.518156 35.6822796133655 139.73743897706746 28.518156 35.6822796133655 139.73743897706746 61.83 35.68225671899713 139.73743955685654 61.83 35.68225671899713 139.73743955685654 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6822796133655 139.73743897706746 28.518156 35.6822827544566 139.7376483310041 28.518156 35.6822827544566 139.7376483310041 61.83 35.6822796133655 139.73743897706746 61.83 35.6822796133655 139.73743897706746 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6822827544566 139.7376483310041 28.518156 35.68246284413516 139.73764292346257 28.518156 35.68246284413516 139.73764292346257 61.83 35.6822827544566 139.7376483310041 61.83 35.6822827544566 139.7376483310041 28.518156</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246284413516 139.73764292346257 61.83 35.68256938505984 139.73764147049812 61.83 35.68272090330927 139.7376386380686 61.83 35.682717668366415 139.73742464295717 61.83 35.68273686720259 139.73742417806247 61.83 35.68273601168758 139.7373686078377 61.83 35.68271708326276 139.73736907242193 61.83 35.6827166117045 139.73734288932312 61.83 35.68264297098059 139.73734452424046 61.83 35.6826424932493 139.73731060760912 61.83 35.68235018394867 139.73731736562968 61.83 35.68235066114947 139.73735061926348 61.83 35.68228396088497 139.73735213537432 61.83 35.68228377303609 139.73734263440565 61.83 35.68225529017173 139.73734322091588 61.83 35.68225671899713 139.73743955685654 61.83 35.6822796133655 139.73743897706746 61.83 35.6822827544566 139.7376483310041 61.83 35.68246284413516 139.73764292346257 61.83</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-5078</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">1431.72875</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1210</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>400</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.01</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_240e3056-ce3a-4646-958f-47688a8f9887">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="再開発等促進区を定める地区計画">
<gen:value>紀尾井町南地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">401</bldg:usage>
<bldg:measuredHeight uom="m">24.3</bldg:measuredHeight>
<bldg:storeysAboveGround>5</bldg:storeysAboveGround>
<bldg:storeysBelowGround>1</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.680093094323105 139.73679696588874 0 35.68019670304314 139.73673585827797 0 35.68012688389762 139.7365576341265 0 35.68002318513011 139.73661874202276 0 35.680093094323105 139.73679696588874 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.680093094323105 139.73679696588874 14.899957 35.68002318513011 139.73661874202276 14.899957 35.68012688389762 139.7365576341265 14.899957 35.68019670304314 139.73673585827797 14.899957 35.680093094323105 139.73679696588874 14.899957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.680093094323105 139.73679696588874 14.899957 35.68019670304314 139.73673585827797 14.899957 35.68019670304314 139.73673585827797 33.19 35.680093094323105 139.73679696588874 33.19 35.680093094323105 139.73679696588874 14.899957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68019670304314 139.73673585827797 14.899957 35.68012688389762 139.7365576341265 14.899957 35.68012688389762 139.7365576341265 33.19 35.68019670304314 139.73673585827797 33.19 35.68019670304314 139.73673585827797 14.899957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68012688389762 139.7365576341265 14.899957 35.68002318513011 139.73661874202276 14.899957 35.68002318513011 139.73661874202276 33.19 35.68012688389762 139.7365576341265 33.19 35.68012688389762 139.7365576341265 14.899957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68002318513011 139.73661874202276 14.899957 35.680093094323105 139.73679696588874 14.899957 35.680093094323105 139.73679696588874 33.19 35.68002318513011 139.73661874202276 33.19 35.68002318513011 139.73661874202276 14.899957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.680093094323105 139.73679696588874 33.19 35.68019670304314 139.73673585827797 33.19 35.68012688389762 139.7365576341265 33.19 35.68002318513011 139.73661874202276 33.19 35.680093094323105 139.73679696588874 33.19</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-4832</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">228.3879</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1210</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>300</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">20</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_dc3e37c3-dd1b-41b8-ae6f-856913179552">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">401</bldg:usage>
<bldg:measuredHeight uom="m">44</bldg:measuredHeight>
<bldg:storeysAboveGround>9</bldg:storeysAboveGround>
<bldg:storeysBelowGround>1</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68243399724842 139.73606443106002 0 35.68229911076021 139.73579049633472 0 35.682276900432164 139.7357453374626 0 35.68181927754498 139.73608362702512 0 35.68193032829912 139.73630931034043 0 35.68213614845969 139.7363553517804 0 35.682459547968705 139.7361163252902 0 35.68243399724842 139.73606443106002 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68243399724842 139.73606443106002 17.029957 35.682459547968705 139.7361163252902 17.029957 35.68213614845969 139.7363553517804 17.029957 35.68193032829912 139.73630931034043 17.029957 35.68181927754498 139.73608362702512 17.029957 35.682276900432164 139.7357453374626 17.029957 35.68229911076021 139.73579049633472 17.029957 35.68243399724842 139.73606443106002 17.029957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68243399724842 139.73606443106002 17.029957 35.68229911076021 139.73579049633472 17.029957 35.68229911076021 139.73579049633472 48.46 35.68243399724842 139.73606443106002 48.46 35.68243399724842 139.73606443106002 17.029957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68229911076021 139.73579049633472 17.029957 35.682276900432164 139.7357453374626 17.029957 35.682276900432164 139.7357453374626 48.46 35.68229911076021 139.73579049633472 48.46 35.68229911076021 139.73579049633472 17.029957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.682276900432164 139.7357453374626 17.029957 35.68181927754498 139.73608362702512 17.029957 35.68181927754498 139.73608362702512 48.46 35.682276900432164 139.7357453374626 48.46 35.682276900432164 139.7357453374626 17.029957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68181927754498 139.73608362702512 17.029957 35.68193032829912 139.73630931034043 17.029957 35.68193032829912 139.73630931034043 48.46 35.68181927754498 139.73608362702512 48.46 35.68181927754498 139.73608362702512 17.029957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68193032829912 139.73630931034043 17.029957 35.68213614845969 139.7363553517804 17.029957 35.68213614845969 139.7363553517804 48.46 35.68193032829912 139.73630931034043 48.46 35.68193032829912 139.73630931034043 17.029957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68213614845969 139.7363553517804 17.029957 35.682459547968705 139.7361163252902 17.029957 35.682459547968705 139.7361163252902 48.46 35.68213614845969 139.7363553517804 48.46 35.68213614845969 139.7363553517804 17.029957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.682459547968705 139.7361163252902 17.029957 35.68243399724842 139.73606443106002 17.029957 35.68243399724842 139.73606443106002 48.46 35.682459547968705 139.7361163252902 48.46 35.682459547968705 139.7361163252902 17.029957</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68243399724842 139.73606443106002 48.46 35.68229911076021 139.73579049633472 48.46 35.682276900432164 139.7357453374626 48.46 35.68181927754498 139.73608362702512 48.46 35.68193032829912 139.73630931034043 48.46 35.68213614845969 139.7363553517804 48.46 35.682459547968705 139.7361163252902 48.46 35.68243399724842 139.73606443106002 48.46</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-5014</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">2191.68265</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1210</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>400</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">2</uro:rank>
<uro:depth uom="m">1.83</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:LandSlideRiskAttribute>
<uro:description codeSpace="../../codelists/LandSlideRiskAttribute_description.xml">1</uro:description>
<uro:areaType codeSpace="../../codelists/LandSlideRiskAttribute_areaType.xml">2</uro:areaType>
</uro:LandSlideRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_8f26eb43-d100-48f3-8eec-bfde2cc6898d">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">401</bldg:usage>
<bldg:measuredHeight uom="m">122.9</bldg:measuredHeight>
<bldg:storeysAboveGround>26</bldg:storeysAboveGround>
<bldg:storeysBelowGround>4</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246455102375 139.73695772914613 0 35.68247116569441 139.7368884506994 0 35.68246949802794 139.73660739349077 0 35.6820260264594 139.736611243086 0 35.68202833496125 139.73701724931408 0 35.68246486608266 139.73701352078612 0 35.68246455102375 139.73695772914613 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246455102375 139.73695772914613 21.976657 35.68246486608266 139.73701352078612 21.976657 35.68202833496125 139.73701724931408 21.976657 35.6820260264594 139.736611243086 21.976657 35.68246949802794 139.73660739349077 21.976657 35.68247116569441 139.7368884506994 21.976657 35.68246455102375 139.73695772914613 21.976657</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246455102375 139.73695772914613 21.976657 35.68247116569441 139.7368884506994 21.976657 35.68247116569441 139.7368884506994 134.58 35.68246455102375 139.73695772914613 134.58 35.68246455102375 139.73695772914613 21.976657</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68247116569441 139.7368884506994 21.976657 35.68246949802794 139.73660739349077 21.976657 35.68246949802794 139.73660739349077 134.58 35.68247116569441 139.7368884506994 134.58 35.68247116569441 139.7368884506994 21.976657</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246949802794 139.73660739349077 21.976657 35.6820260264594 139.736611243086 21.976657 35.6820260264594 139.736611243086 134.58 35.68246949802794 139.73660739349077 134.58 35.68246949802794 139.73660739349077 21.976657</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6820260264594 139.736611243086 21.976657 35.68202833496125 139.73701724931408 21.976657 35.68202833496125 139.73701724931408 134.58 35.6820260264594 139.736611243086 134.58 35.6820260264594 139.736611243086 21.976657</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68202833496125 139.73701724931408 21.976657 35.68246486608266 139.73701352078612 21.976657 35.68246486608266 139.73701352078612 134.58 35.68202833496125 139.73701724931408 134.58 35.68202833496125 139.73701724931408 21.976657</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246486608266 139.73701352078612 21.976657 35.68246455102375 139.73695772914613 21.976657 35.68246455102375 139.73695772914613 134.58 35.68246486608266 139.73701352078612 134.58 35.68246486608266 139.73701352078612 21.976657</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68246455102375 139.73695772914613 134.58 35.68247116569441 139.7368884506994 134.58 35.68246949802794 139.73660739349077 134.58 35.6820260264594 139.736611243086 134.58 35.68202833496125 139.73701724931408 134.58 35.68246486608266 139.73701352078612 134.58 35.68246455102375 139.73695772914613 134.58</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-5046</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">1802.1209</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1210</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>400</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">2</uro:rank>
<uro:depth uom="m">2.2</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_7c9042bf-dec3-42a9-a77e-05d2c187c1a3">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">401</bldg:usage>
<bldg:measuredHeight uom="m">15.3</bldg:measuredHeight>
<bldg:storeysAboveGround>3</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681074929083024 139.737211067555 0 35.68115280167914 139.73720368264816 0 35.681149514216756 139.7371504364689 0 35.681071641623944 139.73715782142722 0 35.681074929083024 139.737211067555 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681074929083024 139.737211067555 29.919356 35.681071641623944 139.73715782142722 29.919356 35.681149514216756 139.7371504364689 29.919356 35.68115280167914 139.73720368264816 29.919356 35.681074929083024 139.737211067555 29.919356</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681074929083024 139.737211067555 29.919356 35.68115280167914 139.73720368264816 29.919356 35.68115280167914 139.73720368264816 42.06 35.681074929083024 139.737211067555 42.06 35.681074929083024 139.737211067555 29.919356</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68115280167914 139.73720368264816 29.919356 35.681149514216756 139.7371504364689 29.919356 35.681149514216756 139.7371504364689 42.06 35.68115280167914 139.73720368264816 42.06 35.68115280167914 139.73720368264816 29.919356</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681149514216756 139.7371504364689 29.919356 35.681071641623944 139.73715782142722 29.919356 35.681071641623944 139.73715782142722 42.06 35.681149514216756 139.7371504364689 42.06 35.681149514216756 139.7371504364689 29.919356</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681071641623944 139.73715782142722 29.919356 35.681074929083024 139.737211067555 29.919356 35.681074929083024 139.737211067555 42.06 35.681071641623944 139.73715782142722 42.06 35.681071641623944 139.73715782142722 29.919356</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681074929083024 139.737211067555 42.06 35.68115280167914 139.73720368264816 42.06 35.681149514216756 139.7371504364689 42.06 35.681071641623944 139.73715782142722 42.06 35.681074929083024 139.737211067555 42.06</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-4903</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">223.04751</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1210</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>400</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.08</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_6753887e-292e-4a1c-87d7-b8cc0cc7cfbd">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="説明注記">
<gen:value>トイレ</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3001</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">461</bldg:usage>
<bldg:measuredHeight uom="m">6.4</bldg:measuredHeight>
<bldg:storeysAboveGround>1</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68094401260879 139.73593090489626 0 35.68095320533729 139.735929347044 0 35.68094258427824 139.7358366696269 0 35.68088887001743 139.73584590456633 0 35.68090384373951 139.73597083594413 0 35.68094791432768 139.7359628280517 0 35.68094401260879 139.73593090489626 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68094401260879 139.73593090489626 13.359856 35.68094791432768 139.7359628280517 13.359856 35.68090384373951 139.73597083594413 13.359856 35.68088887001743 139.73584590456633 13.359856 35.68094258427824 139.7358366696269 13.359856 35.68095320533729 139.735929347044 13.359856 35.68094401260879 139.73593090489626 13.359856</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68094401260879 139.73593090489626 13.359856 35.68095320533729 139.735929347044 13.359856 35.68095320533729 139.735929347044 16.53 35.68094401260879 139.73593090489626 16.53 35.68094401260879 139.73593090489626 13.359856</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68095320533729 139.735929347044 13.359856 35.68094258427824 139.7358366696269 13.359856 35.68094258427824 139.7358366696269 16.53 35.68095320533729 139.735929347044 16.53 35.68095320533729 139.735929347044 13.359856</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68094258427824 139.7358366696269 13.359856 35.68088887001743 139.73584590456633 13.359856 35.68088887001743 139.73584590456633 16.53 35.68094258427824 139.7358366696269 16.53 35.68094258427824 139.7358366696269 13.359856</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68088887001743 139.73584590456633 13.359856 35.68090384373951 139.73597083594413 13.359856 35.68090384373951 139.73597083594413 16.53 35.68088887001743 139.73584590456633 16.53 35.68088887001743 139.73584590456633 13.359856</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68090384373951 139.73597083594413 13.359856 35.68094791432768 139.7359628280517 13.359856 35.68094791432768 139.7359628280517 16.53 35.68090384373951 139.73597083594413 16.53 35.68090384373951 139.73597083594413 13.359856</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68094791432768 139.7359628280517 13.359856 35.68094401260879 139.73593090489626 13.359856 35.68094401260879 139.73593090489626 16.53 35.68094791432768 139.7359628280517 16.53 35.68094791432768 139.7359628280517 13.359856</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68094401260879 139.73593090489626 16.53 35.68095320533729 139.735929347044 16.53 35.68094258427824 139.7358366696269 16.53 35.68088887001743 139.73584590456633 16.53 35.68090384373951 139.73597083594413 16.53 35.68094791432768 139.7359628280517 16.53 35.68094401260879 139.73593090489626 16.53</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-4880</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">65.26285</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">217</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">0</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>300</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.08</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">3</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">2</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">20</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_e6a125c2-19ba-4cb8-93e2-3bbb75b30141">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">412</bldg:usage>
<bldg:measuredHeight uom="m">19.2</bldg:measuredHeight>
<bldg:storeysAboveGround>6</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681865002585965 139.73735097995205 0 35.68189753985777 139.7373481790228 0 35.681892421071566 139.73725902903905 0 35.68172703087352 139.7372733685179 0 35.68173516555055 139.7374144394798 0 35.68186801858057 139.7374030116772 0 35.681865002585965 139.73735097995205 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681865002585965 139.73735097995205 29.749956 35.68186801858057 139.7374030116772 29.749956 35.68173516555055 139.7374144394798 29.749956 35.68172703087352 139.7372733685179 29.749956 35.681892421071566 139.73725902903905 29.749956 35.68189753985777 139.7373481790228 29.749956 35.681865002585965 139.73735097995205 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681865002585965 139.73735097995205 29.749956 35.68189753985777 139.7373481790228 29.749956 35.68189753985777 139.7373481790228 46.09 35.681865002585965 139.73735097995205 46.09 35.681865002585965 139.73735097995205 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68189753985777 139.7373481790228 29.749956 35.681892421071566 139.73725902903905 29.749956 35.681892421071566 139.73725902903905 46.09 35.68189753985777 139.7373481790228 46.09 35.68189753985777 139.7373481790228 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681892421071566 139.73725902903905 29.749956 35.68172703087352 139.7372733685179 29.749956 35.68172703087352 139.7372733685179 46.09 35.681892421071566 139.73725902903905 46.09 35.681892421071566 139.73725902903905 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68172703087352 139.7372733685179 29.749956 35.68173516555055 139.7374144394798 29.749956 35.68173516555055 139.7374144394798 46.09 35.68172703087352 139.7372733685179 46.09 35.68172703087352 139.7372733685179 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68173516555055 139.7374144394798 29.749956 35.68186801858057 139.7374030116772 29.749956 35.68186801858057 139.7374030116772 46.09 35.68173516555055 139.7374144394798 46.09 35.68173516555055 139.7374144394798 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68186801858057 139.7374030116772 29.749956 35.681865002585965 139.73735097995205 29.749956 35.681865002585965 139.73735097995205 46.09 35.68186801858057 139.7374030116772 46.09 35.68186801858057 139.7374030116772 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681865002585965 139.73735097995205 46.09 35.68189753985777 139.7373481790228 46.09 35.681892421071566 139.73725902903905 46.09 35.68172703087352 139.7372733685179 46.09 35.68173516555055 139.7374144394798 46.09 35.68186801858057 139.7374030116772 46.09 35.681865002585965 139.73735097995205 46.09</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-5005</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">206.88261</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">211</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1320</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>400</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.07</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">2</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_15b339d1-24fc-410f-988c-235a1dda20b8">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">412</bldg:usage>
<bldg:measuredHeight uom="m">28.5</bldg:measuredHeight>
<bldg:storeysAboveGround>7</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68111711308793 139.73687273520164 0 35.681607754472935 139.73679138521115 0 35.681584510178205 139.73658062112744 0 35.681093868935655 139.73666197238396 0 35.68111711308793 139.73687273520164 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68111711308793 139.73687273520164 29.749956 35.681093868935655 139.73666197238396 29.749956 35.681584510178205 139.73658062112744 29.749956 35.681607754472935 139.73679138521115 29.749956 35.68111711308793 139.73687273520164 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68111711308793 139.73687273520164 29.749956 35.681607754472935 139.73679138521115 29.749956 35.681607754472935 139.73679138521115 51.35 35.68111711308793 139.73687273520164 51.35 35.68111711308793 139.73687273520164 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681607754472935 139.73679138521115 29.749956 35.681584510178205 139.73658062112744 29.749956 35.681584510178205 139.73658062112744 51.35 35.681607754472935 139.73679138521115 51.35 35.681607754472935 139.73679138521115 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681584510178205 139.73658062112744 29.749956 35.681093868935655 139.73666197238396 29.749956 35.681093868935655 139.73666197238396 51.35 35.681584510178205 139.73658062112744 51.35 35.681584510178205 139.73658062112744 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681093868935655 139.73666197238396 29.749956 35.68111711308793 139.73687273520164 29.749956 35.68111711308793 139.73687273520164 51.35 35.681093868935655 139.73666197238396 51.35 35.681093868935655 139.73666197238396 29.749956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68111711308793 139.73687273520164 51.35 35.681607754472935 139.73679138521115 51.35 35.681584510178205 139.73658062112744 51.35 35.681093868935655 139.73666197238396 51.35 35.68111711308793 139.73687273520164 51.35</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-4910</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">1057.4288</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">211</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1320</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>300</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.11</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:LandSlideRiskAttribute>
<uro:description codeSpace="../../codelists/LandSlideRiskAttribute_description.xml">1</uro:description>
<uro:areaType codeSpace="../../codelists/LandSlideRiskAttribute_areaType.xml">1</uro:areaType>
</uro:LandSlideRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">20</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_2e3d0729-9972-4a42-b627-53710270e036">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3001</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">461</bldg:usage>
<bldg:measuredHeight uom="m">57.1</bldg:measuredHeight>
<bldg:storeysAboveGround>9999</bldg:storeysAboveGround>
<bldg:storeysBelowGround>9999</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.679224231135926 139.7358633957636 0 35.679276312390876 139.73584112698427 0 35.67918853877294 139.73553234640931 0 35.67913645757465 139.73555461536463 0 35.679224231135926 139.7358633957636 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.679224231135926 139.7358633957636 13.211256 35.67913645757465 139.73555461536463 13.211256 35.67918853877294 139.73553234640931 13.211256 35.679276312390876 139.73584112698427 13.211256 35.679224231135926 139.7358633957636 13.211256</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.679224231135926 139.7358633957636 13.211256 35.679276312390876 139.73584112698427 13.211256 35.679276312390876 139.73584112698427 22.9 35.679224231135926 139.7358633957636 22.9 35.679224231135926 139.7358633957636 13.211256</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.679276312390876 139.73584112698427 13.211256 35.67918853877294 139.73553234640931 13.211256 35.67918853877294 139.73553234640931 22.9 35.679276312390876 139.73584112698427 22.9 35.679276312390876 139.73584112698427 13.211256</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.67918853877294 139.73553234640931 13.211256 35.67913645757465 139.73555461536463 13.211256 35.67913645757465 139.73555461536463 22.9 35.67918853877294 139.73553234640931 22.9 35.67918853877294 139.73553234640931 13.211256</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.67913645757465 139.73555461536463 13.211256 35.679224231135926 139.7358633957636 13.211256 35.679224231135926 139.7358633957636 22.9 35.67913645757465 139.73555461536463 22.9 35.67913645757465 139.73555461536463 13.211256</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.679224231135926 139.7358633957636 22.9 35.679276312390876 139.73584112698427 22.9 35.67918853877294 139.73553234640931 22.9 35.67913645757465 139.73555461536463 22.9 35.679224231135926 139.7358633957636 22.9</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-4789</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">-9999</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1011</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">0</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>300</uro:specifiedFloorAreaRate>
<uro:surveyYear>0001</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:LandSlideRiskAttribute>
<uro:description codeSpace="../../codelists/LandSlideRiskAttribute_description.xml">1</uro:description>
<uro:areaType codeSpace="../../codelists/LandSlideRiskAttribute_areaType.xml">1</uro:areaType>
</uro:LandSlideRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">99</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">20</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_b87cd978-185c-40e3-8bce-6ede207bda1b">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">401</bldg:usage>
<bldg:measuredHeight uom="m">22.6</bldg:measuredHeight>
<bldg:storeysAboveGround>4</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68168330056472 139.73725607586027 0 35.681731161662455 139.73725391939755 0 35.68172310829634 139.73698933370844 0 35.681539776080164 139.73699772946773 0 35.68154597880268 139.73720232722837 0 35.68168145002519 139.73719619891298 0 35.68168330056472 139.73725607586027 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68168330056472 139.73725607586027 29.949956 35.68168145002519 139.73719619891298 29.949956 35.68154597880268 139.73720232722837 29.949956 35.681539776080164 139.73699772946773 29.949956 35.68172310829634 139.73698933370844 29.949956 35.681731161662455 139.73725391939755 29.949956 35.68168330056472 139.73725607586027 29.949956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68168330056472 139.73725607586027 29.949956 35.681731161662455 139.73725391939755 29.949956 35.681731161662455 139.73725391939755 43.28 35.68168330056472 139.73725607586027 43.28 35.68168330056472 139.73725607586027 29.949956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681731161662455 139.73725391939755 29.949956 35.68172310829634 139.73698933370844 29.949956 35.68172310829634 139.73698933370844 43.28 35.681731161662455 139.73725391939755 43.28 35.681731161662455 139.73725391939755 29.949956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68172310829634 139.73698933370844 29.949956 35.681539776080164 139.73699772946773 29.949956 35.681539776080164 139.73699772946773 43.28 35.68172310829634 139.73698933370844 43.28 35.68172310829634 139.73698933370844 29.949956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681539776080164 139.73699772946773 29.949956 35.68154597880268 139.73720232722837 29.949956 35.68154597880268 139.73720232722837 43.28 35.681539776080164 139.73699772946773 43.28 35.681539776080164 139.73699772946773 29.949956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68154597880268 139.73720232722837 29.949956 35.68168145002519 139.73719619891298 29.949956 35.68168145002519 139.73719619891298 43.28 35.68154597880268 139.73720232722837 43.28 35.68154597880268 139.73720232722837 29.949956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68168145002519 139.73719619891298 29.949956 35.68168330056472 139.73725607586027 29.949956 35.68168330056472 139.73725607586027 43.28 35.68168145002519 139.73719619891298 43.28 35.68168145002519 139.73719619891298 29.949956</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68168330056472 139.73725607586027 43.28 35.681731161662455 139.73725391939755 43.28 35.68172310829634 139.73698933370844 43.28 35.681539776080164 139.73699772946773 43.28 35.68154597880268 139.73720232722837 43.28 35.68168145002519 139.73719619891298 43.28 35.68168330056472 139.73725607586027 43.28</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-4980</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">406.1406</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1210</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>400</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.11</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_c09e96c6-3658-43c2-b9e9-ca74f44f4d2d">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">411</bldg:usage>
<bldg:measuredHeight uom="m">19.9</bldg:measuredHeight>
<bldg:storeysAboveGround>4</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68126440211525 139.7372170270561 0 35.68131054814198 139.73721177926447 0 35.681297520648734 139.73703922882117 0 35.68122857198675 139.73704704509043 0 35.68123330954645 139.73711012207846 0 35.68122096182935 139.7371114626336 0 35.681231529249736 139.73725109356366 0 35.681266679527404 139.73724707423037 0 35.68126440211525 139.7372170270561 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68126440211525 139.7372170270561 30.027456 35.681266679527404 139.73724707423037 30.027456 35.681231529249736 139.73725109356366 30.027456 35.68122096182935 139.7371114626336 30.027456 35.68123330954645 139.73711012207846 30.027456 35.68122857198675 139.73704704509043 30.027456 35.681297520648734 139.73703922882117 30.027456 35.68131054814198 139.73721177926447 30.027456 35.68126440211525 139.7372170270561 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68126440211525 139.7372170270561 30.027456 35.68131054814198 139.73721177926447 30.027456 35.68131054814198 139.73721177926447 44.09 35.68126440211525 139.7372170270561 44.09 35.68126440211525 139.7372170270561 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68131054814198 139.73721177926447 30.027456 35.681297520648734 139.73703922882117 30.027456 35.681297520648734 139.73703922882117 44.09 35.68131054814198 139.73721177926447 44.09 35.68131054814198 139.73721177926447 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681297520648734 139.73703922882117 30.027456 35.68122857198675 139.73704704509043 30.027456 35.68122857198675 139.73704704509043 44.09 35.681297520648734 139.73703922882117 44.09 35.681297520648734 139.73703922882117 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68122857198675 139.73704704509043 30.027456 35.68123330954645 139.73711012207846 30.027456 35.68123330954645 139.73711012207846 44.09 35.68122857198675 139.73704704509043 44.09 35.68122857198675 139.73704704509043 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68123330954645 139.73711012207846 30.027456 35.68122096182935 139.7371114626336 30.027456 35.68122096182935 139.7371114626336 44.09 35.68123330954645 139.73711012207846 44.09 35.68123330954645 139.73711012207846 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68122096182935 139.7371114626336 30.027456 35.681231529249736 139.73725109356366 30.027456 35.681231529249736 139.73725109356366 44.09 35.68122096182935 139.7371114626336 44.09 35.68122096182935 139.7371114626336 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681231529249736 139.73725109356366 30.027456 35.681266679527404 139.73724707423037 30.027456 35.681266679527404 139.73724707423037 44.09 35.681231529249736 139.73725109356366 44.09 35.681231529249736 139.73725109356366 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681266679527404 139.73724707423037 30.027456 35.68126440211525 139.7372170270561 30.027456 35.68126440211525 139.7372170270561 44.09 35.681266679527404 139.73724707423037 44.09 35.681266679527404 139.73724707423037 30.027456</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68126440211525 139.7372170270561 44.09 35.68131054814198 139.73721177926447 44.09 35.681297520648734 139.73703922882117 44.09 35.68122857198675 139.73704704509043 44.09 35.68123330954645 139.73711012207846 44.09 35.68122096182935 139.7371114626336 44.09 35.681231529249736 139.73725109356366 44.09 35.681266679527404 139.73724707423037 44.09 35.68126440211525 139.7372170270561 44.09</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-4935</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">144.921</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">211</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1310</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>400</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.07</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
<core:cityObjectMember>
<bldg:Building gml:id="bldg_350e7668-34f5-464c-94c6-7804d4242859">
<core:creationDate>2024-03-15</core:creationDate>
<gen:stringAttribute name="延べ面積換算係数">
<gen:value>1.00</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="大字・町コード">
<gen:value>35</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="13+区市町村コード+大字・町コード+町・丁目コード">
<gen:value>13101035000</gen:value>
</gen:stringAttribute>
<gen:stringAttribute name="地区計画">
<gen:value>紀尾井町地区</gen:value>
</gen:stringAttribute>
<bldg:class codeSpace="../../codelists/Building_class.xml">3002</bldg:class>
<bldg:usage codeSpace="../../codelists/Building_usage.xml">401</bldg:usage>
<bldg:measuredHeight uom="m">27.9</bldg:measuredHeight>
<bldg:storeysAboveGround>6</bldg:storeysAboveGround>
<bldg:storeysBelowGround>0</bldg:storeysBelowGround>
<bldg:lod0RoofEdge>
<gml:MultiSurface srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681164671266686 139.73728089215112 0 35.68118341889309 139.73727976490775 0 35.68118084294774 139.73721447580698 0 35.681071692086675 139.73722101439654 0 35.6810784987177 139.73739213562502 0 35.68116908223495 139.73738672427072 0 35.681164671266686 139.73728089215112 0</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:MultiSurface>
</bldg:lod0RoofEdge>
<bldg:lod1Solid>
<gml:Solid srsName="http://www.opengis.net/def/crs/EPSG/0/6697" srsDimension="3">
<gml:exterior>
<gml:CompositeSurface>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681164671266686 139.73728089215112 29.956457 35.68116908223495 139.73738672427072 29.956457 35.6810784987177 139.73739213562502 29.956457 35.681071692086675 139.73722101439654 29.956457 35.68118084294774 139.73721447580698 29.956457 35.68118341889309 139.73727976490775 29.956457 35.681164671266686 139.73728089215112 29.956457</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681164671266686 139.73728089215112 29.956457 35.68118341889309 139.73727976490775 29.956457 35.68118341889309 139.73727976490775 50.91 35.681164671266686 139.73728089215112 50.91 35.681164671266686 139.73728089215112 29.956457</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68118341889309 139.73727976490775 29.956457 35.68118084294774 139.73721447580698 29.956457 35.68118084294774 139.73721447580698 50.91 35.68118341889309 139.73727976490775 50.91 35.68118341889309 139.73727976490775 29.956457</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68118084294774 139.73721447580698 29.956457 35.681071692086675 139.73722101439654 29.956457 35.681071692086675 139.73722101439654 50.91 35.68118084294774 139.73721447580698 50.91 35.68118084294774 139.73721447580698 29.956457</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681071692086675 139.73722101439654 29.956457 35.6810784987177 139.73739213562502 29.956457 35.6810784987177 139.73739213562502 50.91 35.681071692086675 139.73722101439654 50.91 35.681071692086675 139.73722101439654 29.956457</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.6810784987177 139.73739213562502 29.956457 35.68116908223495 139.73738672427072 29.956457 35.68116908223495 139.73738672427072 50.91 35.6810784987177 139.73739213562502 50.91 35.6810784987177 139.73739213562502 29.956457</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.68116908223495 139.73738672427072 29.956457 35.681164671266686 139.73728089215112 29.956457 35.681164671266686 139.73728089215112 50.91 35.68116908223495 139.73738672427072 50.91 35.68116908223495 139.73738672427072 29.956457</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
<gml:surfaceMember>
<gml:Polygon>
<gml:exterior>
<gml:LinearRing>
<gml:posList>35.681164671266686 139.73728089215112 50.91 35.68118341889309 139.73727976490775 50.91 35.68118084294774 139.73721447580698 50.91 35.681071692086675 139.73722101439654 50.91 35.6810784987177 139.73739213562502 50.91 35.68116908223495 139.73738672427072 50.91 35.681164671266686 139.73728089215112 50.91</gml:posList>
</gml:LinearRing>
</gml:exterior>
</gml:Polygon>
</gml:surfaceMember>
</gml:CompositeSurface>
</gml:exterior>
</gml:Solid>
</bldg:lod1Solid>
<bldg:address>
<core:Address>
<core:xalAddress>
<xAL:AddressDetails>
<xAL:Country>
<xAL:CountryName>日本</xAL:CountryName>
<xAL:Locality>
<xAL:LocalityName Type="Town">東京都千代田区紀尾井町</xAL:LocalityName>
</xAL:Locality>
</xAL:Country>
</xAL:AddressDetails>
</core:xalAddress>
</core:Address>
</bldg:address>
<uro:buildingIDAttribute>
<uro:BuildingIDAttribute>
<uro:buildingID>13101-bldg-4902</uro:buildingID>
<uro:prefecture codeSpace="../../codelists/Common_localPublicAuthorities.xml">13</uro:prefecture>
<uro:city codeSpace="../../codelists/Common_localPublicAuthorities.xml">13101</uro:city>
</uro:BuildingIDAttribute>
</uro:buildingIDAttribute>
<uro:buildingDetailAttribute>
<uro:BuildingDetailAttribute>
<uro:buildingRoofEdgeArea uom="m2">168.1255</uro:buildingRoofEdgeArea>
<uro:fireproofStructureType codeSpace="../../codelists/BuildingDetailAttribute_fireproofStructureType.xml">1001</uro:fireproofStructureType>
<uro:urbanPlanType codeSpace="../../codelists/Common_urbanPlanType.xml">21</uro:urbanPlanType>
<uro:areaClassificationType codeSpace="../../codelists/Common_areaClassificationType.xml">22</uro:areaClassificationType>
<uro:districtsAndZonesType codeSpace="../../codelists/Common_districtsAndZonesType.xml">6</uro:districtsAndZonesType>
<uro:landUseType codeSpace="../../codelists/Common_landUseType.xml">212</uro:landUseType>
<uro:detailedUsage codeSpace="../../codelists/BuildingDetailAttribute_detailedUsage.xml">1210</uro:detailedUsage>
<uro:specifiedBuildingCoverageRate>60</uro:specifiedBuildingCoverageRate>
<uro:specifiedFloorAreaRate>400</uro:specifiedFloorAreaRate>
<uro:surveyYear>2021</uro:surveyYear>
</uro:BuildingDetailAttribute>
</uro:buildingDetailAttribute>
<uro:bldgDisasterRiskAttribute>
<uro:RiverFloodingRiskAttribute>
<uro:description codeSpace="../../codelists/RiverFloodingRiskAttribute_description.xml">10</uro:description>
<uro:rank codeSpace="../../codelists/RiverFloodingRiskAttribute_rank.xml">1</uro:rank>
<uro:depth uom="m">0.11</uro:depth>
<uro:adminType codeSpace="../../codelists/RiverFloodingRiskAttribute_adminType.xml">2</uro:adminType>
<uro:scale codeSpace="../../codelists/RiverFloodingRiskAttribute_scale.xml">2</uro:scale>
</uro:RiverFloodingRiskAttribute>
</uro:bldgDisasterRiskAttribute>
<uro:bldgDataQualityAttribute>
<uro:DataQualityAttribute>
<uro:geometrySrcDescLod0 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod0>
<uro:geometrySrcDescLod1 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">000</uro:geometrySrcDescLod1>
<uro:geometrySrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod2>
<uro:geometrySrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_geometrySrcDesc.xml">999</uro:geometrySrcDescLod3>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">201</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">000</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">023</uro:thematicSrcDesc>
<uro:thematicSrcDesc codeSpace="../../codelists/DataQualityAttribute_thematicSrcDesc.xml">400</uro:thematicSrcDesc>
<uro:appearanceSrcDescLod2 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod2>
<uro:appearanceSrcDescLod3 codeSpace="../../codelists/DataQualityAttribute_appearanceSrcDesc.xml">99</uro:appearanceSrcDescLod3>
<uro:lod1HeightType codeSpace="../../codelists/DataQualityAttribute_lod1HeightType.xml">2</uro:lod1HeightType>
<uro:publicSurveyDataQualityAttribute>
<uro:PublicSurveyDataQualityAttribute>
<uro:srcScaleLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod0>
<uro:srcScaleLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_srcScale.xml">1</uro:srcScaleLod1>
<uro:publicSurveySrcDescLod0 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod0>
<uro:publicSurveySrcDescLod1 codeSpace="../../codelists/PublicSurveyDataQualityAttribute_publicSurveySrcDesc.xml">023</uro:publicSurveySrcDescLod1>
</uro:PublicSurveyDataQualityAttribute>
</uro:publicSurveyDataQualityAttribute>
</uro:DataQualityAttribute>
</uro:bldgDataQualityAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">100</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key100.xml">11</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">101</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key101.xml">1</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">102</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key102.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">103</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key103.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">104</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key104.xml">0</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">105</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key105.xml">9</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
<uro:bldgKeyValuePairAttribute>
<uro:KeyValuePairAttribute>
<uro:key codeSpace="../../codelists/KeyValuePairAttribute_key.xml">106</uro:key>
<uro:codeValue codeSpace="../../codelists/KeyValuePairAttribute_key106.xml">10</uro:codeValue>
</uro:KeyValuePairAttribute>
</uro:bldgKeyValuePairAttribute>
</bldg:Building>
</core:cityObjectMember>
</core:CityModel>
`;

const SAMPLE_JLANDXML_KIOIZAKA_XML = `<?xml version="1.0" encoding="UTF-8"?>
<LandXML xmlns="http://www.landxml.org/schema/LandXML-1.2"
         version="1.2"
         date="2026-04-01"
         time="09:00:00">
  <Units>
    <Metric linearUnit="meter" areaUnit="squareMeter" volumeUnit="cubicMeter" angularUnit="decimal degrees"/>
  </Units>
  <CoordinateSystem horizontalDatum="JGD2011" verticalDatum="T.P." epsgCode="6677" name="平面直角座標系第IX系"/>
  <Project name="千代田区紀尾井町周辺 現況地形・道路線形モデル" desc="J-LandXML 1.2（現況地形TINは国土地理院 地理院タイル DEM5A z15/29103/12903 より作成）"/>
  <Application name="sorane-xml J-LandXML Sample" version="1.0" manufacturer="sorane.dev"/>
  <Alignments>
    <Alignment name="紀尾井坂計画中心線" length="315.00" staStart="0.00">
      <CoordGeom>
        <Line length="121.06">
          <Start>-35395.00 -8850.00</Start>
          <End>-35379.00 -8730.00</End>
        </Line>
        <Curve length="102.00" radius="180.00" rot="cw">
          <Start>-35379.00 -8730.00</Start>
          <Center>-35557.00 -8680.00</Center>
          <End>-35381.00 -8630.00</End>
        </Curve>
        <Line length="91.10">
          <Start>-35381.00 -8630.00</Start>
          <End>-35395.00 -8540.00</End>
        </Line>
      </CoordGeom>
      <Profile name="紀尾井坂縦断計画">
        <ProfAlign name="計画高 (FH)">
          <PVI>0.00 27.50</PVI>
          <ParaCurve length="100.00">155.00 18.47</ParaCurve>
          <PVI>315.00 5.04</PVI>
        </ProfAlign>
      </Profile>
    </Alignment>
  </Alignments>
  <Surfaces name="紀尾井町サーフェスモデル">
    <Surface name="現況地形TIN (国土地理院DEM5A)">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">-35240.00 -8850.00 31.32</P>
          <P id="2">-35240.00 -8819.00 31.72</P>
          <P id="3">-35240.00 -8788.00 31.88</P>
          <P id="4">-35240.00 -8757.00 31.94</P>
          <P id="5">-35240.00 -8726.00 31.69</P>
          <P id="6">-35240.00 -8695.00 31.18</P>
          <P id="7">-35240.00 -8664.00 30.33</P>
          <P id="8">-35240.00 -8633.00 29.24</P>
          <P id="9">-35240.00 -8602.00 28.62</P>
          <P id="10">-35240.00 -8571.00 22.31</P>
          <P id="11">-35240.00 -8540.00 17.79</P>
          <P id="12">-35271.00 -8850.00 30.17</P>
          <P id="13">-35271.00 -8819.00 31.15</P>
          <P id="14">-35271.00 -8788.00 31.47</P>
          <P id="15">-35271.00 -8757.00 31.73</P>
          <P id="16">-35271.00 -8726.00 31.61</P>
          <P id="17">-35271.00 -8695.00 31.26</P>
          <P id="18">-35271.00 -8664.00 29.86</P>
          <P id="19">-35271.00 -8633.00 28.94</P>
          <P id="20">-35271.00 -8602.00 27.39</P>
          <P id="21">-35271.00 -8571.00 27.38</P>
          <P id="22">-35271.00 -8540.00 28.11</P>
          <P id="23">-35302.00 -8850.00 28.79</P>
          <P id="24">-35302.00 -8819.00 29.49</P>
          <P id="25">-35302.00 -8788.00 30.28</P>
          <P id="26">-35302.00 -8757.00 30.91</P>
          <P id="27">-35302.00 -8726.00 30.93</P>
          <P id="28">-35302.00 -8695.00 31.10</P>
          <P id="29">-35302.00 -8664.00 28.93</P>
          <P id="30">-35302.00 -8633.00 28.11</P>
          <P id="31">-35302.00 -8602.00 21.78</P>
          <P id="32">-35302.00 -8571.00 7.25</P>
          <P id="33">-35302.00 -8540.00 9.51</P>
          <P id="34">-35333.00 -8850.00 27.94</P>
          <P id="35">-35333.00 -8819.00 28.99</P>
          <P id="36">-35333.00 -8788.00 29.51</P>
          <P id="37">-35333.00 -8757.00 30.49</P>
          <P id="38">-35333.00 -8726.00 30.45</P>
          <P id="39">-35333.00 -8695.00 29.87</P>
          <P id="40">-35333.00 -8664.00 28.79</P>
          <P id="41">-35333.00 -8633.00 27.29</P>
          <P id="42">-35333.00 -8602.00 24.06</P>
          <P id="43">-35333.00 -8571.00 3.85</P>
          <P id="44">-35333.00 -8540.00 3.87</P>
          <P id="45">-35364.00 -8850.00 27.30</P>
          <P id="46">-35364.00 -8819.00 27.68</P>
          <P id="47">-35364.00 -8788.00 29.08</P>
          <P id="48">-35364.00 -8757.00 30.29</P>
          <P id="49">-35364.00 -8726.00 30.36</P>
          <P id="50">-35364.00 -8695.00 29.49</P>
          <P id="51">-35364.00 -8664.00 29.09</P>
          <P id="52">-35364.00 -8633.00 26.88</P>
          <P id="53">-35364.00 -8602.00 26.44</P>
          <P id="54">-35364.00 -8571.00 4.32</P>
          <P id="55">-35364.00 -8540.00 3.87</P>
          <P id="56">-35395.00 -8850.00 26.30</P>
          <P id="57">-35395.00 -8819.00 26.63</P>
          <P id="58">-35395.00 -8788.00 28.38</P>
          <P id="59">-35395.00 -8757.00 28.36</P>
          <P id="60">-35395.00 -8726.00 28.49</P>
          <P id="61">-35395.00 -8695.00 28.40</P>
          <P id="62">-35395.00 -8664.00 28.28</P>
          <P id="63">-35395.00 -8633.00 26.63</P>
          <P id="64">-35395.00 -8602.00 26.62</P>
          <P id="65">-35395.00 -8571.00 9.82</P>
          <P id="66">-35395.00 -8540.00 3.84</P>
          <P id="67">-35426.00 -8850.00 25.41</P>
          <P id="68">-35426.00 -8819.00 25.20</P>
          <P id="69">-35426.00 -8788.00 27.67</P>
          <P id="70">-35426.00 -8757.00 28.41</P>
          <P id="71">-35426.00 -8726.00 28.82</P>
          <P id="72">-35426.00 -8695.00 28.78</P>
          <P id="73">-35426.00 -8664.00 28.19</P>
          <P id="74">-35426.00 -8633.00 26.78</P>
          <P id="75">-35426.00 -8602.00 26.29</P>
          <P id="76">-35426.00 -8571.00 17.95</P>
          <P id="77">-35426.00 -8540.00 3.88</P>
          <P id="78">-35457.00 -8850.00 24.29</P>
          <P id="79">-35457.00 -8819.00 24.13</P>
          <P id="80">-35457.00 -8788.00 28.07</P>
          <P id="81">-35457.00 -8757.00 29.00</P>
          <P id="82">-35457.00 -8726.00 28.85</P>
          <P id="83">-35457.00 -8695.00 28.85</P>
          <P id="84">-35457.00 -8664.00 28.59</P>
          <P id="85">-35457.00 -8633.00 27.26</P>
          <P id="86">-35457.00 -8602.00 26.00</P>
          <P id="87">-35457.00 -8571.00 25.19</P>
          <P id="88">-35457.00 -8540.00 7.00</P>
          <P id="89">-35488.00 -8850.00 23.56</P>
          <P id="90">-35488.00 -8819.00 23.64</P>
          <P id="91">-35488.00 -8788.00 26.99</P>
          <P id="92">-35488.00 -8757.00 28.78</P>
          <P id="93">-35488.00 -8726.00 28.94</P>
          <P id="94">-35488.00 -8695.00 28.95</P>
          <P id="95">-35488.00 -8664.00 28.85</P>
          <P id="96">-35488.00 -8633.00 27.84</P>
          <P id="97">-35488.00 -8602.00 25.80</P>
          <P id="98">-35488.00 -8571.00 25.53</P>
          <P id="99">-35488.00 -8540.00 15.79</P>
          <P id="100">-35519.00 -8850.00 22.81</P>
          <P id="101">-35519.00 -8819.00 22.82</P>
          <P id="102">-35519.00 -8788.00 26.44</P>
          <P id="103">-35519.00 -8757.00 28.77</P>
          <P id="104">-35519.00 -8726.00 29.05</P>
          <P id="105">-35519.00 -8695.00 28.95</P>
          <P id="106">-35519.00 -8664.00 28.84</P>
          <P id="107">-35519.00 -8633.00 28.53</P>
          <P id="108">-35519.00 -8602.00 26.78</P>
          <P id="109">-35519.00 -8571.00 25.21</P>
          <P id="110">-35519.00 -8540.00 24.74</P>
          <P id="111">-35550.00 -8850.00 22.03</P>
          <P id="112">-35550.00 -8819.00 17.28</P>
          <P id="113">-35550.00 -8788.00 23.49</P>
          <P id="114">-35550.00 -8757.00 28.36</P>
          <P id="115">-35550.00 -8726.00 28.85</P>
          <P id="116">-35550.00 -8695.00 28.88</P>
          <P id="117">-35550.00 -8664.00 28.77</P>
          <P id="118">-35550.00 -8633.00 28.54</P>
          <P id="119">-35550.00 -8602.00 24.23</P>
          <P id="120">-35550.00 -8571.00 24.98</P>
          <P id="121">-35550.00 -8540.00 24.19</P>
        </Pnts>
        <Faces>
          <F>1 12 2</F>
          <F>2 12 13</F>
          <F>2 13 3</F>
          <F>3 13 14</F>
          <F>3 14 4</F>
          <F>4 14 15</F>
          <F>4 15 5</F>
          <F>5 15 16</F>
          <F>5 16 6</F>
          <F>6 16 17</F>
          <F>6 17 7</F>
          <F>7 17 18</F>
          <F>7 18 8</F>
          <F>8 18 19</F>
          <F>8 19 9</F>
          <F>9 19 20</F>
          <F>9 20 10</F>
          <F>10 20 21</F>
          <F>10 21 11</F>
          <F>11 21 22</F>
          <F>12 23 13</F>
          <F>13 23 24</F>
          <F>13 24 14</F>
          <F>14 24 25</F>
          <F>14 25 15</F>
          <F>15 25 26</F>
          <F>15 26 16</F>
          <F>16 26 27</F>
          <F>16 27 17</F>
          <F>17 27 28</F>
          <F>17 28 18</F>
          <F>18 28 29</F>
          <F>18 29 19</F>
          <F>19 29 30</F>
          <F>19 30 20</F>
          <F>20 30 31</F>
          <F>20 31 21</F>
          <F>21 31 32</F>
          <F>21 32 22</F>
          <F>22 32 33</F>
          <F>23 34 24</F>
          <F>24 34 35</F>
          <F>24 35 25</F>
          <F>25 35 36</F>
          <F>25 36 26</F>
          <F>26 36 37</F>
          <F>26 37 27</F>
          <F>27 37 38</F>
          <F>27 38 28</F>
          <F>28 38 39</F>
          <F>28 39 29</F>
          <F>29 39 40</F>
          <F>29 40 30</F>
          <F>30 40 41</F>
          <F>30 41 31</F>
          <F>31 41 42</F>
          <F>31 42 32</F>
          <F>32 42 43</F>
          <F>32 43 33</F>
          <F>33 43 44</F>
          <F>34 45 35</F>
          <F>35 45 46</F>
          <F>35 46 36</F>
          <F>36 46 47</F>
          <F>36 47 37</F>
          <F>37 47 48</F>
          <F>37 48 38</F>
          <F>38 48 49</F>
          <F>38 49 39</F>
          <F>39 49 50</F>
          <F>39 50 40</F>
          <F>40 50 51</F>
          <F>40 51 41</F>
          <F>41 51 52</F>
          <F>41 52 42</F>
          <F>42 52 53</F>
          <F>42 53 43</F>
          <F>43 53 54</F>
          <F>43 54 44</F>
          <F>44 54 55</F>
          <F>45 56 46</F>
          <F>46 56 57</F>
          <F>46 57 47</F>
          <F>47 57 58</F>
          <F>47 58 48</F>
          <F>48 58 59</F>
          <F>48 59 49</F>
          <F>49 59 60</F>
          <F>49 60 50</F>
          <F>50 60 61</F>
          <F>50 61 51</F>
          <F>51 61 62</F>
          <F>51 62 52</F>
          <F>52 62 63</F>
          <F>52 63 53</F>
          <F>53 63 64</F>
          <F>53 64 54</F>
          <F>54 64 65</F>
          <F>54 65 55</F>
          <F>55 65 66</F>
          <F>56 67 57</F>
          <F>57 67 68</F>
          <F>57 68 58</F>
          <F>58 68 69</F>
          <F>58 69 59</F>
          <F>59 69 70</F>
          <F>59 70 60</F>
          <F>60 70 71</F>
          <F>60 71 61</F>
          <F>61 71 72</F>
          <F>61 72 62</F>
          <F>62 72 73</F>
          <F>62 73 63</F>
          <F>63 73 74</F>
          <F>63 74 64</F>
          <F>64 74 75</F>
          <F>64 75 65</F>
          <F>65 75 76</F>
          <F>65 76 66</F>
          <F>66 76 77</F>
          <F>67 78 68</F>
          <F>68 78 79</F>
          <F>68 79 69</F>
          <F>69 79 80</F>
          <F>69 80 70</F>
          <F>70 80 81</F>
          <F>70 81 71</F>
          <F>71 81 82</F>
          <F>71 82 72</F>
          <F>72 82 83</F>
          <F>72 83 73</F>
          <F>73 83 84</F>
          <F>73 84 74</F>
          <F>74 84 85</F>
          <F>74 85 75</F>
          <F>75 85 86</F>
          <F>75 86 76</F>
          <F>76 86 87</F>
          <F>76 87 77</F>
          <F>77 87 88</F>
          <F>78 89 79</F>
          <F>79 89 90</F>
          <F>79 90 80</F>
          <F>80 90 91</F>
          <F>80 91 81</F>
          <F>81 91 92</F>
          <F>81 92 82</F>
          <F>82 92 93</F>
          <F>82 93 83</F>
          <F>83 93 94</F>
          <F>83 94 84</F>
          <F>84 94 95</F>
          <F>84 95 85</F>
          <F>85 95 96</F>
          <F>85 96 86</F>
          <F>86 96 97</F>
          <F>86 97 87</F>
          <F>87 97 98</F>
          <F>87 98 88</F>
          <F>88 98 99</F>
          <F>89 100 90</F>
          <F>90 100 101</F>
          <F>90 101 91</F>
          <F>91 101 102</F>
          <F>91 102 92</F>
          <F>92 102 103</F>
          <F>92 103 93</F>
          <F>93 103 104</F>
          <F>93 104 94</F>
          <F>94 104 105</F>
          <F>94 105 95</F>
          <F>95 105 106</F>
          <F>95 106 96</F>
          <F>96 106 107</F>
          <F>96 107 97</F>
          <F>97 107 108</F>
          <F>97 108 98</F>
          <F>98 108 109</F>
          <F>98 109 99</F>
          <F>99 109 110</F>
          <F>100 111 101</F>
          <F>101 111 112</F>
          <F>101 112 102</F>
          <F>102 112 113</F>
          <F>102 113 103</F>
          <F>103 113 114</F>
          <F>103 114 104</F>
          <F>104 114 115</F>
          <F>104 115 105</F>
          <F>105 115 116</F>
          <F>105 116 106</F>
          <F>106 116 117</F>
          <F>106 117 107</F>
          <F>107 117 118</F>
          <F>107 118 108</F>
          <F>108 118 119</F>
          <F>108 119 109</F>
          <F>109 119 120</F>
          <F>109 120 110</F>
          <F>110 120 121</F>
        </Faces>
      </Definition>
    </Surface>
    <Surface name="計画路面・法面TIN">
      <Definition surfType="TIN">
        <Pnts>
          <P id="1">-35409.00 -8850.00 25.70</P>
          <P id="2">-35395.00 -8850.00 27.50</P>
          <P id="3">-35381.00 -8850.00 25.70</P>
          <P id="4">-35402.11 -8811.25 23.73</P>
          <P id="5">-35388.11 -8811.25 25.53</P>
          <P id="6">-35374.11 -8811.25 23.73</P>
          <P id="7">-35396.27 -8772.50 21.64</P>
          <P id="8">-35382.27 -8772.50 23.44</P>
          <P id="9">-35368.27 -8772.50 21.64</P>
          <P id="10">-35392.37 -8733.75 19.31</P>
          <P id="11">-35378.37 -8733.75 21.11</P>
          <P id="12">-35364.37 -8733.75 19.31</P>
          <P id="13">-35391.00 -8695.00 16.67</P>
          <P id="14">-35377.00 -8695.00 18.47</P>
          <P id="15">-35363.00 -8695.00 16.67</P>
          <P id="16">-35392.37 -8656.25 13.70</P>
          <P id="17">-35378.37 -8656.25 15.50</P>
          <P id="18">-35364.37 -8656.25 13.70</P>
          <P id="19">-35396.27 -8617.50 10.41</P>
          <P id="20">-35382.27 -8617.50 12.21</P>
          <P id="21">-35368.27 -8617.50 10.41</P>
          <P id="22">-35402.11 -8578.75 6.89</P>
          <P id="23">-35388.11 -8578.75 8.69</P>
          <P id="24">-35374.11 -8578.75 6.89</P>
          <P id="25">-35409.00 -8540.00 3.24</P>
          <P id="26">-35395.00 -8540.00 5.04</P>
          <P id="27">-35381.00 -8540.00 3.24</P>
        </Pnts>
        <Faces>
          <F>1 2 4</F>
          <F>2 5 4</F>
          <F>2 3 5</F>
          <F>3 6 5</F>
          <F>4 5 7</F>
          <F>5 8 7</F>
          <F>5 6 8</F>
          <F>6 9 8</F>
          <F>7 8 10</F>
          <F>8 11 10</F>
          <F>8 9 11</F>
          <F>9 12 11</F>
          <F>10 11 13</F>
          <F>11 14 13</F>
          <F>11 12 14</F>
          <F>12 15 14</F>
          <F>13 14 16</F>
          <F>14 17 16</F>
          <F>14 15 17</F>
          <F>15 18 17</F>
          <F>16 17 19</F>
          <F>17 20 19</F>
          <F>17 18 20</F>
          <F>18 21 20</F>
          <F>19 20 22</F>
          <F>20 23 22</F>
          <F>20 21 23</F>
          <F>21 24 23</F>
          <F>22 23 25</F>
          <F>23 26 25</F>
          <F>23 24 26</F>
          <F>24 27 26</F>
        </Faces>
      </Definition>
    </Surface>
  </Surfaces>
  <Feature code="J-LandXML" name="DRAWING_INFO">
    <Property label="基準" value="LandXML1.2に準じた3次元設計データ交換標準(案) J-LandXML"/>
    <Property label="現況地形出典" value="国土地理院 地理院タイル DEM5A (z15/29103/12903)"/>
    <Property label="工種" value="道路土工（現況地形＋計画路面）"/>
  </Feature>
</LandXML>
`;

const SAMPLE_GSI_DEM_FUJI_XML = `<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         gml:id="Dataset_Fuji_DEM10B">
  <gml:description>基盤地図情報 数値標高モデル（富士山山頂・お鉢周辺 / 出典：国土地理院 標高タイル DEM10B z14/14505/6469 32x32抜粋）</gml:description>
  <gml:name>FG-GML-5338-05-DEM10B (富士山山頂)</gml:name>
  <DEM gml:id="DEM_533805_FUJI">
    <fid>fgoid:10-5338-05-fuji</fid>
    <lfSpanFr gml:id="lf1"><gml:timePosition>2016-10-01</gml:timePosition></lfSpanFr>
    <devDate gml:id="dd1"><gml:timePosition>2024-04-01</gml:timePosition></devDate>
    <orgGILvl>25000</orgGILvl>
    <orgMDId>GSI-DEM10B-14-14505-6469</orgMDId>
    <type>10mメッシュ（標高）</type>
    <mesh>533805</mesh>
    <coverage gml:id="cov_fuji">
      <gml:boundedBy>
        <gml:Envelope srsName="fguuid:jgd2011.bl">
          <gml:lowerCorner>35.353216 138.713379</gml:lowerCorner>
          <gml:upperCorner>35.371135 138.735352</gml:upperCorner>
        </gml:Envelope>
      </gml:boundedBy>
      <gml:gridDomain>
        <gml:Grid dimension="2" gml:id="grid_fuji">
          <gml:limits>
            <gml:GridEnvelope>
              <gml:low>0 0</gml:low>
              <gml:high>31 31</gml:high>
            </gml:GridEnvelope>
          </gml:limits>
          <gml:axisName>x</gml:axisName>
          <gml:axisName>y</gml:axisName>
        </gml:Grid>
      </gml:gridDomain>
      <gml:rangeSet>
        <gml:DataBlock>
          <gml:rangeParameters/>
          <gml:tupleList>
地表面,2877.99
地表面,2902.69
地表面,2925.20
地表面,2951.37
地表面,2978.40
地表面,3026.73
地表面,3071.80
地表面,3111.59
地表面,3154.82
地表面,3187.45
地表面,3223.82
地表面,3250.33
地表面,3267.55
地表面,3286.33
地表面,3299.54
地表面,3309.61
地表面,3348.57
地表面,3371.23
地表面,3398.91
地表面,3441.23
地表面,3453.58
地表面,3456.12
地表面,3487.82
地表面,3495.08
地表面,3493.62
地表面,3501.32
地表面,3506.14
地表面,3490.24
地表面,3454.93
地表面,3424.09
地表面,3395.18
地表面,3368.63
地表面,2883.01
地表面,2918.90
地表面,2954.64
地表面,2979.50
地表面,3004.43
地表面,3030.29
地表面,3062.16
地表面,3112.09
地表面,3158.63
地表面,3199.33
地表面,3242.28
地表面,3273.45
地表面,3299.72
地表面,3318.72
地表面,3339.38
地表面,3349.43
地表面,3365.46
地表面,3405.99
地表面,3427.13
地表面,3460.52
地表面,3491.82
地表面,3497.75
地表面,3521.31
地表面,3537.26
地表面,3537.46
地表面,3543.18
地表面,3524.07
地表面,3487.94
地表面,3470.13
地表面,3447.44
地表面,3416.57
地表面,3392.73
地表面,2889.58
地表面,2928.91
地表面,2965.67
地表面,2998.76
地表面,3032.72
地表面,3059.70
地表面,3089.49
地表面,3116.97
地表面,3156.32
地表面,3205.01
地表面,3246.61
地表面,3285.71
地表面,3321.06
地表面,3347.14
地表面,3368.90
地表面,3387.85
地表面,3402.59
地表面,3420.08
地表面,3471.38
地表面,3500.45
地表面,3531.39
地表面,3537.97
地表面,3552.36
地表面,3576.57
地表面,3579.62
地表面,3570.33
地表面,3533.79
地表面,3503.11
地表面,3491.29
地表面,3466.86
地表面,3441.45
地表面,3419.13
地表面,2909.23
地表面,2941.02
地表面,2976.10
地表面,3011.92
地表面,3046.50
地表面,3082.73
地表面,3116.97
地表面,3151.09
地表面,3172.53
地表面,3198.68
地表面,3244.88
地表面,3291.34
地表面,3333.74
地表面,3370.00
地表面,3397.11
地表面,3420.52
地表面,3439.92
地表面,3449.55
地表面,3485.12
地表面,3521.34
地表面,3560.60
地表面,3585.17
地表面,3592.27
地表面,3610.29
地表面,3619.12
地表面,3596.67
地表面,3547.07
地表面,3523.91
地表面,3512.28
地表面,3491.17
地表面,3464.76
地表面,3446.90
地表面,2929.92
地表面,2957.70
地表面,2991.59
地表面,3023.62
地表面,3060.13
地表面,3096.27
地表面,3133.13
地表面,3169.79
地表面,3205.36
地表面,3231.36
地表面,3255.86
地表面,3290.14
地表面,3330.81
地表面,3376.23
地表面,3418.54
地表面,3448.87
地表面,3468.95
地表面,3485.13
地表面,3505.68
地表面,3537.52
地表面,3563.47
地表面,3600.12
地表面,3633.59
地表面,3639.58
地表面,3644.93
地表面,3611.29
地表面,3571.76
地表面,3552.00
地表面,3539.56
地表面,3518.24
地表面,3498.63
地表面,3476.18
地表面,2944.22
地表面,2977.39
地表面,3009.65
地表面,3039.19
地表面,3076.48
地表面,3113.16
地表面,3147.26
地表面,3183.49
地表面,3223.27
地表面,3260.05
地表面,3293.63
地表面,3316.27
地表面,3346.96
地表面,3384.93
地表面,3431.86
地表面,3467.92
地表面,3501.72
地表面,3521.53
地表面,3542.26
地表面,3564.30
地表面,3590.42
地表面,3619.58
地表面,3662.59
地表面,3677.89
地表面,3658.36
地表面,3626.63
地表面,3598.77
地表面,3584.97
地表面,3570.82
地表面,3548.62
地表面,3528.80
地表面,3507.91
地表面,2952.87
地表面,2990.93
地表面,3027.99
地表面,3062.57
地表面,3095.65
地表面,3129.50
地表面,3167.35
地表面,3202.40
地表面,3239.34
地表面,3277.31
地表面,3311.77
地表面,3349.41
地表面,3385.59
地表面,3411.16
地表面,3433.99
地表面,3480.84
地表面,3518.03
地表面,3550.14
地表面,3581.22
地表面,3598.48
地表面,3621.94
地表面,3641.24
地表面,3673.97
地表面,3708.93
地表面,3682.59
地表面,3652.48
地表面,3627.74
地表面,3619.81
地表面,3605.15
地表面,3583.64
地表面,3561.73
地表面,3542.87
地表面,2961.78
地表面,3004.96
地表面,3042.06
地表面,3078.51
地表面,3115.07
地表面,3150.14
地表面,3188.62
地表面,3228.72
地表面,3261.51
地表面,3295.68
地表面,3332.19
地表面,3371.90
地表面,3410.12
地表面,3438.81
地表面,3463.53
地表面,3491.61
地表面,3529.94
地表面,3566.59
地表面,3605.69
地表面,3637.18
地表面,3659.02
地表面,3677.67
地表面,3705.95
地表面,3740.52
地表面,3712.13
地表面,3680.79
地表面,3663.73
地表面,3658.76
地表面,3637.24
地表面,3618.29
地表面,3597.80
地表面,3574.47
地表面,2969.83
地表面,3013.41
地表面,3050.22
地表面,3090.60
地表面,3130.04
地表面,3171.53
地表面,3210.27
地表面,3251.95
地表面,3297.36
地表面,3315.89
地表面,3355.28
地表面,3395.38
地表面,3434.67
地表面,3465.26
地表面,3500.76
地表面,3512.58
地表面,3541.61
地表面,3578.55
地表面,3617.72
地表面,3656.77
地表面,3691.38
地表面,3715.20
地表面,3746.18
地表面,3748.46
地表面,3730.02
地表面,3708.32
地表面,3713.72
地表面,3709.28
地表面,3676.52
地表面,3657.55
地表面,3625.63
地表面,3593.41
地表面,2985.31
地表面,3019.90
地表面,3061.14
地表面,3101.49
地表面,3137.81
地表面,3183.24
地表面,3225.90
地表面,3275.95
地表面,3316.64
地表面,3356.75
地表面,3394.76
地表面,3426.53
地表面,3458.66
地表面,3484.47
地表面,3514.34
地表面,3550.84
地表面,3566.47
地表面,3600.11
地表面,3635.05
地表面,3678.94
地表面,3719.19
地表面,3698.86
地表面,3699.91
地表面,3710.15
地表面,3697.21
地表面,3688.45
地表面,3707.81
地表面,3721.83
地表面,3711.80
地表面,3673.41
地表面,3642.19
地表面,3611.00
地表面,2970.69
地表面,3012.25
地表面,3052.85
地表面,3093.51
地表面,3132.24
地表面,3172.64
地表面,3219.45
地表面,3256.03
地表面,3300.67
地表面,3341.88
地表面,3360.55
地表面,3405.47
地表面,3479.72
地表面,3501.61
地表面,3529.55
地表面,3570.67
地表面,3600.70
地表面,3621.37
地表面,3653.33
地表面,3689.74
地表面,3722.43
地表面,3690.11
地表面,3679.26
地表面,3695.01
地表面,3688.70
地表面,3678.57
地表面,3674.69
地表面,3697.55
地表面,3713.97
地表面,3694.39
地表面,3663.09
地表面,3636.53
地表面,2950.01
地表面,2991.85
地表面,3030.79
地表面,3072.88
地表面,3117.16
地表面,3161.82
地表面,3186.22
地表面,3230.53
地表面,3258.89
地表面,3285.22
地表面,3329.54
地表面,3379.17
地表面,3417.95
地表面,3451.60
地表面,3488.73
地表面,3552.70
地表面,3596.75
地表面,3645.95
地表面,3680.86
地表面,3706.15
地表面,3718.53
地表面,3691.62
地表面,3688.18
地表面,3687.21
地表面,3668.88
地表面,3607.06
地表面,3618.43
地表面,3636.73
地表面,3710.77
地表面,3716.22
地表面,3691.74
地表面,3658.41
地表面,2955.86
地表面,2999.63
地表面,3023.71
地表面,3056.14
地表面,3089.79
地表面,3109.11
地表面,3136.20
地表面,3171.64
地表面,3216.16
地表面,3259.47
地表面,3303.76
地表面,3336.08
地表面,3377.26
地表面,3429.16
地表面,3480.69
地表面,3545.95
地表面,3593.17
地表面,3653.30
地表面,3709.10
地表面,3729.40
地表面,3700.42
地表面,3687.28
地表面,3683.15
地表面,3614.28
地表面,3579.17
地表面,3571.02
地表面,3581.20
地表面,3599.80
地表面,3679.99
地表面,3714.84
地表面,3708.86
地表面,3669.40
地表面,2931.42
地表面,2955.49
地表面,2989.52
地表面,3024.03
地表面,3045.45
地表面,3080.55
地表面,3119.26
地表面,3156.49
地表面,3193.09
地表面,3228.30
地表面,3276.10
地表面,3336.62
地表面,3393.66
地表面,3447.60
地表面,3493.17
地表面,3541.08
地表面,3585.90
地表面,3638.71
地表面,3685.20
地表面,3730.15
地表面,3720.22
地表面,3696.49
地表面,3686.66
地表面,3596.98
地表面,3551.24
地表面,3547.18
地表面,3553.85
地表面,3576.24
地表面,3607.42
地表面,3656.39
地表面,3718.31
地表面,3684.59
地表面,2893.82
地表面,2927.02
地表面,2950.88
地表面,2985.96
地表面,3018.73
地表面,3054.66
地表面,3093.80
地表面,3127.29
地表面,3165.29
地表面,3207.96
地表面,3269.42
地表面,3343.45
地表面,3389.53
地表面,3445.27
地表面,3498.50
地表面,3545.21
地表面,3587.51
地表面,3620.75
地表面,3668.37
地表面,3720.18
地表面,3725.01
地表面,3705.71
地表面,3660.42
地表面,3577.02
地表面,3541.45
地表面,3537.70
地表面,3540.64
地表面,3573.74
地表面,3617.61
地表面,3658.44
地表面,3729.80
地表面,3695.55
地表面,2855.52
地表面,2890.98
地表面,2929.19
地表面,2961.83
地表面,2996.62
地表面,3032.43
地表面,3075.38
地表面,3123.24
地表面,3175.91
地表面,3224.47
地表面,3265.43
地表面,3303.30
地表面,3362.76
地表面,3434.81
地表面,3475.34
地表面,3516.93
地表面,3561.29
地表面,3607.92
地表面,3657.69
地表面,3730.66
地表面,3726.39
地表面,3689.59
地表面,3612.92
地表面,3573.71
地表面,3547.43
地表面,3540.59
地表面,3554.02
地表面,3576.13
地表面,3631.08
地表面,3711.81
地表面,3724.09
地表面,3699.44
地表面,2837.03
地表面,2873.64
地表面,2914.22
地表面,2954.06
地表面,2994.47
地表面,3037.20
地表面,3081.51
地表面,3137.60
地表面,3181.71
地表面,3236.02
地表面,3303.93
地表面,3358.86
地表面,3392.78
地表面,3445.02
地表面,3497.33
地表面,3533.91
地表面,3575.69
地表面,3642.10
地表面,3677.16
地表面,3734.63
地表面,3727.12
地表面,3681.76
地表面,3618.60
地表面,3584.74
地表面,3573.08
地表面,3566.78
地表面,3576.43
地表面,3601.17
地表面,3632.15
地表面,3658.08
地表面,3702.19
地表面,3671.81
地表面,2834.10
地表面,2885.95
地表面,2934.51
地表面,2978.80
地表面,3017.68
地表面,3053.13
地表面,3085.91
地表面,3134.76
地表面,3180.27
地表面,3216.53
地表面,3279.73
地表面,3335.31
地表面,3383.11
地表面,3483.16
地表面,3532.27
地表面,3580.47
地表面,3624.21
地表面,3664.76
地表面,3697.31
地表面,3750.95
地表面,3734.34
地表面,3695.60
地表面,3641.45
地表面,3622.29
地表面,3617.23
地表面,3602.74
地表面,3605.05
地表面,3621.29
地表面,3638.66
地表面,3713.30
地表面,3691.45
地表面,3654.06
地表面,2855.58
地表面,2903.03
地表面,2948.36
地表面,2998.17
地表面,3053.00
地表面,3100.72
地表面,3145.42
地表面,3192.95
地表面,3242.38
地表面,3277.09
地表面,3344.06
地表面,3399.54
地表面,3449.53
地表面,3490.08
地表面,3528.46
地表面,3562.10
地表面,3604.73
地表面,3653.56
地表面,3698.72
地表面,3745.15
地表面,3766.93
地表面,3718.25
地表面,3672.39
地表面,3667.88
地表面,3668.43
地表面,3641.11
地表面,3644.13
地表面,3671.33
地表面,3719.24
地表面,3728.32
地表面,3702.14
地表面,3658.18
地表面,2891.26
地表面,2944.63
地表面,2985.55
地表面,3023.09
地表面,3084.61
地表面,3126.16
地表面,3172.56
地表面,3220.62
地表面,3265.60
地表面,3309.41
地表面,3352.74
地表面,3387.16
地表面,3427.48
地表面,3467.66
地表面,3510.20
地表面,3552.67
地表面,3613.44
地表面,3660.15
地表面,3703.14
地表面,3742.33
地表面,3754.88
地表面,3727.88
地表面,3698.00
地表面,3700.17
地表面,3692.28
地表面,3693.60
地表面,3693.12
地表面,3722.03
地表面,3719.50
地表面,3710.41
地表面,3678.54
地表面,3642.57
地表面,2939.18
地表面,2976.10
地表面,3022.80
地表面,3056.14
地表面,3092.04
地表面,3130.21
地表面,3172.75
地表面,3217.02
地表面,3258.46
地表面,3299.75
地表面,3339.32
地表面,3380.11
地表面,3419.44
地表面,3476.27
地表面,3522.18
地表面,3562.37
地表面,3603.13
地表面,3644.07
地表面,3685.12
地表面,3708.64
地表面,3713.35
地表面,3717.44
地表面,3720.84
地表面,3727.31
地表面,3720.41
地表面,3711.98
地表面,3711.69
地表面,3703.96
地表面,3688.28
地表面,3674.42
地表面,3661.14
地表面,3626.49
地表面,2941.61
地表面,2980.51
地表面,3013.36
地表面,3053.26
地表面,3100.53
地表面,3137.63
地表面,3173.63
地表面,3221.53
地表面,3259.99
地表面,3295.76
地表面,3340.16
地表面,3380.35
地表面,3422.59
地表面,3466.31
地表面,3501.64
地表面,3538.83
地表面,3576.66
地表面,3617.91
地表面,3651.59
地表面,3668.89
地表面,3669.23
地表面,3683.49
地表面,3685.15
地表面,3702.60
地表面,3715.58
地表面,3694.76
地表面,3688.87
地表面,3672.09
地表面,3650.21
地表面,3635.36
地表面,3624.27
地表面,3606.82
地表面,2929.84
地表面,2969.90
地表面,3010.01
地表面,3048.47
地表面,3087.94
地表面,3133.36
地表面,3170.76
地表面,3205.24
地表面,3243.64
地表面,3278.47
地表面,3322.26
地表面,3365.41
地表面,3406.00
地表面,3440.63
地表面,3479.83
地表面,3519.80
地表面,3558.03
地表面,3591.33
地表面,3620.21
地表面,3627.93
地表面,3633.41
地表面,3641.45
地表面,3647.51
地表面,3665.15
地表面,3672.14
地表面,3655.57
地表面,3647.07
地表面,3641.94
地表面,3614.78
地表面,3598.86
地表面,3585.21
地表面,3573.09
地表面,2922.39
地表面,2961.47
地表面,3000.68
地表面,3044.17
地表面,3076.51
地表面,3115.76
地表面,3149.35
地表面,3187.54
地表面,3223.37
地表面,3255.02
地表面,3294.77
地表面,3340.70
地表面,3376.91
地表面,3415.65
地表面,3457.33
地表面,3492.31
地表面,3532.51
地表面,3568.40
地表面,3587.13
地表面,3592.61
地表面,3604.05
地表面,3605.76
地表面,3615.39
地表面,3631.25
地表面,3633.94
地表面,3620.77
地表面,3607.57
地表面,3603.86
地表面,3589.73
地表面,3563.87
地表面,3548.53
地表面,3543.61
地表面,2909.35
地表面,2946.82
地表面,2985.92
地表面,3021.10
地表面,3056.84
地表面,3092.80
地表面,3127.59
地表面,3159.07
地表面,3197.23
地表面,3240.97
地表面,3282.74
地表面,3317.99
地表面,3357.84
地表面,3397.59
地表面,3434.17
地表面,3467.35
地表面,3509.55
地表面,3534.11
地表面,3553.59
地表面,3556.95
地表面,3569.42
地表面,3574.23
地表面,3584.05
地表面,3592.55
地表面,3594.80
地表面,3589.18
地表面,3575.14
地表面,3564.08
地表面,3556.48
地表面,3539.93
地表面,3517.43
地表面,3504.61
地表面,2895.20
地表面,2931.82
地表面,2963.10
地表面,3002.11
地表面,3033.48
地表面,3071.77
地表面,3108.50
地表面,3150.70
地表面,3190.45
地表面,3226.55
地表面,3262.05
地表面,3302.61
地表面,3340.60
地表面,3375.51
地表面,3404.28
地表面,3436.46
地表面,3475.30
地表面,3499.05
地表面,3514.16
地表面,3521.91
地表面,3540.73
地表面,3541.19
地表面,3554.59
地表面,3557.33
地表面,3558.47
地表面,3564.92
地表面,3543.03
地表面,3529.81
地表面,3520.97
地表面,3518.65
地表面,3489.43
地表面,3471.56
地表面,2881.54
地表面,2913.01
地表面,2946.84
地表面,2979.74
地表面,3012.23
地表面,3049.88
地表面,3092.15
地表面,3132.15
地表面,3167.31
地表面,3207.37
地表面,3246.57
地表面,3283.88
地表面,3309.66
地表面,3337.52
地表面,3376.31
地表面,3411.38
地表面,3442.92
地表面,3456.45
地表面,3476.74
地表面,3489.43
地表面,3507.66
地表面,3507.97
地表面,3519.75
地表面,3521.03
地表面,3522.39
地表面,3529.78
地表面,3519.70
地表面,3496.39
地表面,3487.84
地表面,3481.20
地表面,3473.85
地表面,3446.05
地表面,2864.17
地表面,2896.54
地表面,2927.45
地表面,2960.41
地表面,2994.78
地表面,3032.98
地表面,3073.89
地表面,3113.44
地表面,3155.63
地表面,3193.99
地表面,3221.91
地表面,3249.78
地表面,3281.78
地表面,3319.81
地表面,3352.17
地表面,3382.64
地表面,3405.00
地表面,3421.32
地表面,3438.30
地表面,3457.06
地表面,3478.63
地表面,3477.79
地表面,3488.65
地表面,3487.90
地表面,3487.66
地表面,3493.00
地表面,3493.96
地表面,3470.71
地表面,3456.65
地表面,3447.94
地表面,3451.16
地表面,3434.30
地表面,2845.80
地表面,2876.91
地表面,2907.53
地表面,2943.38
地表面,2978.91
地表面,3020.01
地表面,3055.96
地表面,3101.72
地表面,3137.45
地表面,3158.82
地表面,3190.28
地表面,3225.55
地表面,3259.85
地表面,3292.08
地表面,3324.40
地表面,3346.33
地表面,3363.81
地表面,3384.87
地表面,3402.48
地表面,3421.00
地表面,3446.74
地表面,3450.74
地表面,3450.61
地表面,3453.79
地表面,3451.64
地表面,3453.16
地表面,3459.64
地表面,3455.35
地表面,3427.07
地表面,3418.39
地表面,3415.40
地表面,3415.39
地表面,2825.78
地表面,2857.59
地表面,2889.25
地表面,2928.07
地表面,2965.45
地表面,3007.06
地表面,3048.47
地表面,3079.15
地表面,3101.06
地表面,3132.44
地表面,3169.81
地表面,3203.64
地表面,3235.39
地表面,3267.48
地表面,3292.21
地表面,3306.90
地表面,3325.29
地表面,3345.86
地表面,3377.48
地表面,3390.78
地表面,3405.95
地表面,3412.05
地表面,3406.04
地表面,3417.53
地表面,3415.94
地表面,3415.07
地表面,3422.35
地表面,3420.26
地表面,3407.34
地表面,3392.22
地表面,3381.57
地表面,3380.45
地表面,2803.53
地表面,2832.70
地表面,2871.23
地表面,2910.05
地表面,2952.09
地表面,2991.13
地表面,3019.68
地表面,3046.07
地表面,3075.38
地表面,3114.07
地表面,3146.12
地表面,3174.08
地表面,3209.41
地表面,3237.48
地表面,3252.43
地表面,3262.84
地表面,3293.72
地表面,3309.33
地表面,3333.13
地表面,3356.92
地表面,3364.59
地表面,3375.03
地表面,3368.88
地表面,3383.87
地表面,3381.36
地表面,3377.95
地表面,3387.72
地表面,3388.68
地表面,3384.03
地表面,3369.26
地表面,3352.74
地表面,3340.89
地表面,2782.13
地表面,2818.76
地表面,2857.79
地表面,2903.48
地表面,2940.42
地表面,2963.74
地表面,2990.57
地表面,3026.35
地表面,3057.79
地表面,3085.87
地表面,3114.87
地表面,3147.27
地表面,3185.62
地表面,3201.42
地表面,3206.81
地表面,3237.71
地表面,3257.33
地表面,3278.40
地表面,3292.71
地表面,3314.90
地表面,3324.64
地表面,3331.69
地表面,3329.36
地表面,3339.43
地表面,3350.00
地表面,3341.96
地表面,3346.82
地表面,3353.97
地表面,3349.57
地表面,3349.85
地表面,3326.77
地表面,3309.35
          </gml:tupleList>
        </gml:DataBlock>
      </gml:rangeSet>
      <gml:coverageFunction>
        <gml:GridFunction>
          <gml:sequenceRule order="+x-y">Linear</gml:sequenceRule>
          <gml:startPoint>0 0</gml:startPoint>
        </gml:GridFunction>
      </gml:coverageFunction>
    </coverage>
  </DEM>
</Dataset>
`;

const SAMPLE_HYBRID_PDF_BASE64 = "JVBERi0xLjcKJeLjz9MKMSAwIG9iago8PCAvVHlwZSAvQ2F0YWxvZyAvUGFnZXMgMiAwIFIgL01ldGFkYXRhIDcgMCBSIC9OYW1lcyAxMCAwIFIgL0FGIFs5IDAgUl0gPj4KZW5kb2JqCjIgMCBvYmoKPDwgL1R5cGUgL1BhZ2VzIC9LaWRzIFszIDAgUl0gL0NvdW50IDEgPj4KZW5kb2JqCjMgMCBvYmoKPDwgL1R5cGUgL1BhZ2UgL1BhcmVudCAyIDAgUiAvTWVkaWFCb3ggWzAgMCA1OTUgODQyXSAvUmVzb3VyY2VzIDw8IC9Gb250IDw8IC9GMSA0IDAgUiAvRjIgNSAwIFIgPj4gPj4gL0NvbnRlbnRzIDYgMCBSID4+CmVuZG9iago0IDAgb2JqCjw8IC9UeXBlIC9Gb250IC9TdWJ0eXBlIC9UeXBlMSAvQmFzZUZvbnQgL0hlbHZldGljYSA+PgplbmRvYmoKNSAwIG9iago8PCAvVHlwZSAvRm9udCAvU3VidHlwZSAvVHlwZTEgL0Jhc2VGb250IC9IZWx2ZXRpY2EtQm9sZCA+PgplbmRvYmoKNiAwIG9iago8PCAvTGVuZ3RoIDEwNzkgL0ZpbHRlciAvRmxhdGVEZWNvZGUgPj4Kc3RyZWFtCnicjVbbbuJIEH3nK0paZbUjxdDddtuGpyVcJiSZhAFPNHk02EDPGLflSwjSfvxW+8bNzIyiOIp96na6TlXfwL3ven4MCzcM/bhF2oQAPrr4sEyI1y2DgGUw4JSDySD2YdWioH7w250DnTEDRsBZATfBQhPHg3++fus/TcaT0RAmz68vk8EIOnD/djebDGE6HHf6mv4JnB8wcgoP6K32wAsPD1OYTp4dmPpRJAO4E0EgwjXQNoHRduF7nu/B9y9P0E9Td7nZ+mEKk3AZZPi+ct26gXkWRYHA6v7Gr+9SLH38u5KwkB9+grV2TSyza6lHt6zVZFgPJ5iRURSrE375krRtRZPNlakBs8/qH9g1OJg3OZi3FNFmRTQ1j8ikNKeCgUXsnApVOziy10wZA7NLctyjwAI3EqbZIhBL6MfLjXj3YYDc+PGZcbfNK2vLyK2ppkPp4RYGG7GXnqv9zG4x8s+9xGhMI6RrXPfDi2wf3MgNT1DsKFW9ON3qMJ5lT3WIxggztcfJywRj0Pr8TgjRqVUzUh1rMyUKWXEyl7Eb+jAUa5G6Acz9+B3jJvDYfmw3l5Jbl5zM/LVI0thNhQzzXB1KKCH571GiDQ5KMiZJkmF0N/V7kNdImcYsFMMwK95YGkHi6TlfdcUVYY5U6U/dvbsI0PJh+gbU5LeYxVG3PwksVaT+NoFU4WCTSxtbjbKiy0ibGWWfc6vQNDObNV2fGbdpnsJfjYeKMqgAQz9ZxiJSZDVCdeuA/ZruGzEGO2Ac96MZY/Ea09/KDKWPfBzxMJM7oK1c0/mDqplWVq3bedX6Qces1jEpdGwWOj6FzpVgbcWi0j2+rpg6EiLnRVLnjXFgqgSUCsX51cFxCC+rVaCO7tWPxUosi3brZ55Im/sbu/PXoXIWKwS5acbYRwkTctZKikLWqmajfTwgOY6wP6XwBPpHFGLPq4zYVQpLwJMM15rjx9tyzil19L3RvPNdPVHoaRZdZ6908gv2KsRV9uwaw8/Jy8WaQJJtt268V8tGMcmLVVM1o65zMJAOhtEsu6LyZPkilWrf7Rqwv+VSN2wwTLMcl4s0nx9KUjD6wDWZ4Gb41Dw+VWNUlvS0tssIRoEbyBCrzaUPKkbO2zX3BzN6MsEurx6V7FkdD9foxThUl4W3s2iVkWEdjC4H5lhKXI3wfqy7UKa4IdSB6XXr87L1dVqMBF6fF1Wnaqr+17snt4BTaH1cuoIycjlnDdDLm8/9fhELr7onwRe83uBw0GY4y/NqsepAut6VRYx+jGL11deksVAr40ekRSJMNVGs3vbHNgD4D2CeuqHnxl4PsjjsRfl1q6eQvUVx59Lov2h7ZdmpeMwsl2WIywbj4TS5gUAu3SDYgwjxPhJj+lmSwvz1M2QKhVFjsUy1wXwKO5FuZJbCIpa7BD+piRgF2VqESbWi/weV/Z91CmVuZHN0cmVhbQplbmRvYmoKNyAwIG9iago8PCAvVHlwZSAvTWV0YWRhdGEgL1N1YnR5cGUgL1hNTCAvTGVuZ3RoIDY2OSA+PgpzdHJlYW0KPD94cGFja2V0IGJlZ2luPSIiIGlkPSJXNU0wTXBDZWhpSHpyZVN6TlRjemtjOWQiPz4KPHg6eG1wbWV0YSB4bWxuczp4PSJhZG9iZTpuczptZXRhLyI+CiAgPHJkZjpSREYgeG1sbnM6cmRmPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5LzAyLzIyLXJkZi1zeW50YXgtbnMjIgogICAgICAgICAgIHhtbG5zOmRjPSJodHRwOi8vcHVybC5vcmcvZGMvZWxlbWVudHMvMS4xLyIKICAgICAgICAgICB4bWxuczpwZGZhaWQ9Imh0dHA6Ly93d3cuYWlpbS5vcmcvcGRmYS9ucy9pZC8iPgogICAgPHJkZjpEZXNjcmlwdGlvbiByZGY6YWJvdXQ9IiI+CiAgICAgIDxkYzp0aXRsZT48cmRmOkFsdD48cmRmOmxpIHhtbDpsYW5nPSJ4LWRlZmF1bHQiPkh5YnJpZCBQREYvQS0zIEludm9pY2UgKEpQIFBJTlQpPC9yZGY6bGk+PC9yZGY6QWx0PjwvZGM6dGl0bGU+CiAgICAgIDxkYzpjcmVhdG9yPjxyZGY6U2VxPjxyZGY6bGk+U29yYW5lIERpZ2l0YWwgU2VydmljZXMgSy5LLjwvcmRmOmxpPjwvcmRmOlNlcT48L2RjOmNyZWF0b3I+CiAgICAgIDxwZGZhaWQ6cGFydD4zPC9wZGZhaWQ6cGFydD4KICAgICAgPHBkZmFpZDpjb25mb3JtYW5jZT5CPC9wZGZhaWQ6Y29uZm9ybWFuY2U+CiAgICA8L3JkZjpEZXNjcmlwdGlvbj4KICA8L3JkZjpSREY+CjwveDp4bXBtZXRhPgo8P3hwYWNrZXQgZW5kPSJ3Ij8+CmVuZHN0cmVhbQplbmRvYmoKOCAwIG9iago8PCAvVHlwZSAvRW1iZWRkZWRGaWxlIC9TdWJ0eXBlIC90ZXh0IzJGeG1sIC9MZW5ndGggOTAzIC9GaWx0ZXIgL0ZsYXRlRGVjb2RlIC9QYXJhbXMgPDwgL1NpemUgMzczNyA+PiA+PgpzdHJlYW0KeJztVl1zmzgUfc+v0PBcYnC7bZaxaSlOZ7xJG+/YzXT7JgvFUQsSI4mM2V+/FxAgcD6cTmf70odkDPfeo8s550qavd1nKbqjUjHB545/6jmIciISxndz5/Pmg3vmvA1PZkt+JxihCLK5mjuF5IHAiqmA44yqQOWUsBtGsAaYoNimgSK3NMPBXiWBqXWnzglqAAKCyTNBYpFlgke7naQ7rCk85oJTrtUAdvtjsO8hnQwgQ8CcAVwQF0qLjP1bVy8XYYWe0zwXaZAzroMtS1PgyvXffctdfza5r6bFWklxw1I6RNlCowakqe6z2jr4ufx07U696Wv3Ynm1dD3PrGQnKVXQBVAT1nn+1J2+MUldpM1d9JlvXM93Xxq4xSjPKLcpcyA8oeHLM89AjgIdsCBFBhTGhZRgo7IO/rX6x8DfF61LMQkiQkTBNdCwLvI8ZVSusNRlFTcZ1rP95hOoHNar17/WQmJO0YLtmMYpWlN5B50qdHF6cdq00RRMhgADWKGgNEoSSZVqI+YL11pSqusS4A1dMODhVrxA8S0rRYLd70WziJU3BIiZWXEjvpfCGIYNu2j9UvfxFUwZ+t4UVP/zlbFIH7AqoPO4olCWDR3LBLjunG+kMPodhhpCWoCWjsmDfPQCbPB+XU3UwZfCQGFegkc3vud7Xv3XWbePDj+hR2u9fx1tOrc3DR2saKk5ilmR2mqTJ7w28mIzyj/qReMOtIJdhxEUSXLL7iiKgXwqf5vxZ5nxCY0PNGx9thGA1Iq6rV9FWVWEiNmhlou5A9uXE/p/gHObdrssyw6V6Yqt7vF6RLxN6aOoPWyfOgZ5flt9YzHs6DvR09gfKmv7ELGlppKAJKCzUdg8/7RBPeiqz7ZY7F52OtXrXsIFIP0IdtNYlmMJLxmn53tNeXWfOYb2ewqGjjjfk7RQMLZHijjKH4It+VNgrweKjvItsBUuH3WWhTNI7Ym9n8eaYnO8V9xYS4Kq/tAx9iUh+bvAMG66RAVnupriuXMeOV3JKOvZmnlHaVY1r2k2mJ96MzNb8JePl5PV4gO6urmBGxdF11R2Ow+KioRpa1u2BylOsVKQSpMjR+r/maRH2moSejaa00SCCKa36ucxdFuJ7UlVo3ROGtnlcQtNf5mFjpv6Bx10KeCav6EyM+c4XC5XUXK+nnyp/sNFUxf5b/OMiH6ed2YT8xie/AczP6vuCmVuZHN0cmVhbQplbmRvYmoKOSAwIG9iago8PCAvVHlwZSAvRmlsZXNwZWMgL0YgKGpwLXBpbnQtaW52b2ljZS54bWwpIC9VRiAoanAtcGludC1pbnZvaWNlLnhtbCkgL0Rlc2MgKEpQIFBJTlQgVUJMIDIuMSBRdWFsaWZpZWQgSW52b2ljZSBYTUwpIC9BRlJlbGF0aW9uc2hpcCAvQWx0ZXJuYXRpdmUgL0VGIDw8IC9GIDggMCBSIC9VRiA4IDAgUiA+PiA+PgplbmRvYmoKMTAgMCBvYmoKPDwgL0VtYmVkZGVkRmlsZXMgPDwgL05hbWVzIFsoanAtcGludC1pbnZvaWNlLnhtbCkgOSAwIFJdID4+ID4+CmVuZG9iagoxMSAwIG9iago8PCAvVGl0bGUgKEh5YnJpZCBQREYvQS0zIFF1YWxpZmllZCBJbnZvaWNlIC0gSU5WLTIwMjYtS0lPSS0wMDEpIC9BdXRob3IgKFNvcmFuZSBEaWdpdGFsIFNlcnZpY2VzIEsuSy4pIC9TdWJqZWN0IChKUCBQSU5UIEVsZWN0cm9uaWMgSW52b2ljZSBEZW1vKSAvQ3JlYXRvciAoc29yYW5lLXhtbCB2MS4wLjApIC9Qcm9kdWNlciAoc29yYW5lLXhtbCBwdXJlLVJ1c3QgUERGIGRlbW8pIC9DcmVhdGlvbkRhdGUgKEQ6MjAyNjEyMjcxMjAwMDArMDknMDAnKSA+PgplbmRvYmoKeHJlZgowIDEyCjAwMDAwMDAwMDAgNjU1MzUgZiAKMDAwMDAwMDAxNSAwMDAwMCBuIAowMDAwMDAwMTA2IDAwMDAwIG4gCjAwMDAwMDAxNjMgMDAwMDAgbiAKMDAwMDAwMDI5OSAwMDAwMCBuIAowMDAwMDAwMzY5IDAwMDAwIG4gCjAwMDAwMDA0NDQgMDAwMDAgbiAKMDAwMDAwMTU5NiAwMDAwMCBuIAowMDAwMDAyMzQ2IDAwMDAwIG4gCjAwMDAwMDMzODcgMDAwMDAgbiAKMDAwMDAwMzU3OSAwMDAwMCBuIAowMDAwMDAzNjU5IDAwMDAwIG4gCnRyYWlsZXIKPDwgL1NpemUgMTIgL1Jvb3QgMSAwIFIgL0luZm8gMTEgMCBSID4+CnN0YXJ0eHJlZgozOTM2CiUlRU9GCg==";

const SAMPLE_PQC_MLDSA65_PDF_BASE64 = "JVBERi0yLjAKJeLjz9MKMSAwIG9iago8PCAvVHlwZSAvQ2F0YWxvZyAvUGFnZXMgMiAwIFIgL0Fjcm9Gb3JtIDQgMCBSID4+CmVuZG9iagoyIDAgb2JqCjw8IC9UeXBlIC9QYWdlcyAvS2lkcyBbMyAwIFJdIC9Db3VudCAxID4+CmVuZG9iagozIDAgb2JqCjw8IC9UeXBlIC9QYWdlIC9QYXJlbnQgMiAwIFIgL01lZGlhQm94IFswIDAgNTk1IDg0Ml0gL1Jlc291cmNlcyA8PCAvRm9udCA8PCAvRjEgNyAwIFIgL0YyIDggMCBSIC9GMyA5IDAgUiA+PiA+PiAvQ29udGVudHMgNiAwIFIgL0Fubm90cyBbNSAwIFJdID4+CmVuZG9iago0IDAgb2JqCjw8IC9GaWVsZHMgWzUgMCBSXSAvU2lnRmxhZ3MgMyA+PgplbmRvYmoKNSAwIG9iago8PCAvVHlwZSAvQW5ub3QgL1N1YnR5cGUgL1dpZGdldCAvRlQgL1NpZyAvVCAoU29yYW5lTWxEc2E2NVNpZykgL1JlY3QgWzAgMCAwIDBdIC9QIDMgMCBSIC9WIDEwIDAgUiA+PgplbmRvYmoKNiAwIG9iago8PCAvTGVuZ3RoIDI5NzYgPj4Kc3RyZWFtCnEKMC4wNiAwLjE2IDAuMjYgcmcKMCA3NDIgNTk1IDEwMCByZSBmCjEgMSAxIHJnCkJUIC9GMiAxOSBUZiA0OCA3OTYgVGQgKFNPUkFORSBQT1NULVFVQU5UVU0gUERGIFNJR05BVFVSRSBERU1PKSBUaiBFVAowLjc4IDAuODYgMC45NCByZwpCVCAvRjEgMTEgVGYgNDggNzcwIFRkIChNTC1EU0EtNjUgXChGSVBTIDIwNFwpIFBBZEVTLVQgd2l0aCBTSEEzLTUxMiBSRkMgMzE2MSBUaW1lc3RhbXApIFRqIEVUClEKcQowLjE1IDAuMTggMC4yMiByZwpCVCAvRjEgMTAuNSBUZiA0OCA3MDggVGQgKFRoaXMgUERGIGNhcnJpZXMgYSByZWFsLCBvZmZsaW5lLXZlcmlmaWFibGUgUG9zdC1RdWFudHVtIFBBZEVTIGRldGFjaGVkIENNUyBzaWduYXR1cmUuKSBUaiBFVApCVCAvRjEgMTAuNSBUZiA0OCA2OTEgVGQgKEdlbmVyYXRlZCB3aXRoIHNvcmFuZS14bWwgZm9yIGNyb3NzLWltcGxlbWVudGF0aW9uIHZlcmlmaWNhdGlvbiBhbmQgbGl2ZSBkZW1vbnN0cmF0aW9ucy4pIFRqIEVUCjAuOTYgMC45NyAwLjk5IHJnCjAuODAgMC44NCAwLjg5IFJHCjAuNzUgdwo0OCA0NTggNDk5IDIwNiByZSBCCjAuMjUgMC4zMiAwLjQwIHJnCkJUIC9GMiA5LjUgVGYgNjQgNjQwIFRkIChTaWduYXR1cmUgQWxnb3JpdGhtKSBUaiBFVAowLjA4IDAuMTAgMC4xNCByZwpCVCAvRjMgOS4yIFRmIDIwNSA2NDAgVGQgKE1MLURTQS02NSBcKDIuMTYuODQwLjEuMTAxLjMuNC4zLjE4XCkpIFRqIEVUCjAuODYgMC44OSAwLjkzIFJHCjAuNSB3CjYyIDYzMCBtIDUzMyA2MzAgbCBTCjAuMjUgMC4zMiAwLjQwIHJnCkJUIC9GMiA5LjUgVGYgNjQgNjE0IFRkIChTdGFuZGFyZHMpIFRqIEVUCjAuMDggMC4xMCAwLjE0IHJnCkJUIC9GMyA5LjIgVGYgMjA1IDYxNCBUZCAoRklQUyAyMDQgLyBSRkMgOTg4MSAvIFJGQyA5ODgyIC8gUkZDIDYyMTEpIFRqIEVUCjAuODYgMC44OSAwLjkzIFJHCjAuNSB3CjYyIDYwNCBtIDUzMyA2MDQgbCBTCjAuMjUgMC4zMiAwLjQwIHJnCkJUIC9GMiA5LjUgVGYgNjQgNTg4IFRkIChDTVMgRGlnZXN0KSBUaiBFVAowLjA4IDAuMTAgMC4xNCByZwpCVCAvRjMgOS4yIFRmIDIwNSA1ODggVGQgKFNIQS01MTIgXCgyLjE2Ljg0MC4xLjEwMS4zLjQuMi4zXCkpIFRqIEVUCjAuODYgMC44OSAwLjkzIFJHCjAuNSB3CjYyIDU3OCBtIDUzMyA1NzggbCBTCjAuMjUgMC4zMiAwLjQwIHJnCkJUIC9GMiA5LjUgVGYgNjQgNTYyIFRkIChUaW1lc3RhbXAgVG9rZW4pIFRqIEVUCjAuMDggMC4xMCAwLjE0IHJnCkJUIC9GMyA5LjIgVGYgMjA1IDU2MiBUZCAoUkZDIDMxNjEgTUwtRFNBLTY1ICsgU0hBMy01MTIgTWVzc2FnZUltcHJpbnQpIFRqIEVUCjAuODYgMC44OSAwLjkzIFJHCjAuNSB3CjYyIDU1MiBtIDUzMyA1NTIgbCBTCjAuMjUgMC4zMiAwLjQwIHJnCkJUIC9GMiA5LjUgVGYgNjQgNTM2IFRkIChQREYgU3ViRmlsdGVyKSBUaiBFVAowLjA4IDAuMTAgMC4xNCByZwpCVCAvRjMgOS4yIFRmIDIwNSA1MzYgVGQgKEVUU0kuQ0FkRVMuZGV0YWNoZWQgXChQQWRFUy1ULCBDdXJyZW50UmV2aXNpb25cKSkgVGogRVQKMC44NiAwLjg5IDAuOTMgUkcKMC41IHcKNjIgNTI2IG0gNTMzIDUyNiBsIFMKMC4yNSAwLjMyIDAuNDAgcmcKQlQgL0YyIDkuNSBUZiA2NCA1MTAgVGQgKFNpZ25lciBDZXJ0aWZpY2F0ZSkgVGogRVQKMC4wOCAwLjEwIDAuMTQgcmcKQlQgL0YzIDkuMiBUZiAyMDUgNTEwIFRkIChTb3JhbmUgUFFDIERlbW8gU2lnbmVyIFwoTUwtRFNBLTY1XCkpIFRqIEVUCjAuODYgMC44OSAwLjkzIFJHCjAuNSB3CjYyIDUwMCBtIDUzMyA1MDAgbCBTCjAuMjUgMC4zMiAwLjQwIHJnCkJUIC9GMiA5LjUgVGYgNjQgNDg0IFRkIChUcnVzdCBBbmNob3IgLyBDUkwpIFRqIEVUCjAuMDggMC4xMCAwLjE0IHJnCkJUIC9GMyA5LjIgVGYgMjA1IDQ4NCBUZCAobWxkc2E2NS1yb290LmRlciAvIG1sZHNhNjUtcm9vdC5jcmwpIFRqIEVUCjAuMDkgMC4xMSAwLjE1IHJnCjQ4IDM2MCA0OTkgNzIgcmUgZgowLjU4IDAuNzggMC45NiByZwpCVCAvRjIgOSBUZiA2MiA0MTIgVGQgKE9GRkxJTkUgVkVSSUZJQ0FUSU9OIENPTU1BTkQpIFRqIEVUCjAuOTIgMC45NSAwLjk4IHJnCkJUIC9GMyA4LjUgVGYgNjIgMzkzIFRkIChzb3JhbmUteG1sIHZlcmlmeSBtbGRzYTY1LXBhZGVzLXQucGRmIC0tdHJ1c3QtYW5jaG9yIG1sZHNhNjUtcm9vdC5kZXIpIFRqIEVUCjAuOTIgMC45NSAwLjk4IHJnCkJUIC9GMyA4LjUgVGYgNjIgMzc4IFRkICggIC0tY3JsIG1sZHNhNjUtcm9vdC5jcmwgLS10c2EtdHJ1c3QtYW5jaG9yIG1sZHNhNjUtcm9vdC5kZXIgLS10c2EtY3JsIG1sZHNhNjUtcm9vdC5jcmwgLS1yZXF1aXJlLXJldm9jYXRpb24pIFRqIEVUCjAuOTQgMC45OCAwLjk1IHJnCjAuMTggMC41MiAwLjM0IFJHCjEuMiB3CjQ4IDI0MCA0OTkgOTIgcmUgQgowLjEwIDAuMzggMC4yMiByZwpCVCAvRjIgMTEgVGYgNjQgMzA4IFRkIChESUdJVEFMTFkgU0lHTkVEIFwoUE9TVC1RVUFOVFVNIFBBZEVTXCkpIFRqIEVUCjAuMTYgMC4yMiAwLjE4IHJnCkJUIC9GMSA5LjUgVGYgNjQgMjg4IFRkIChTaWduZXI6IFNvcmFuZSBQUUMgRGVtbyBTaWduZXIgXChNTC1EU0EtNjVcKSkgVGogRVQKQlQgL0YxIDkuNSBUZiA2NCAyNzIgVGQgKFJlYXNvbjogUG9zdC1RdWFudHVtIE1MLURTQS02NSBQQWRFUy1UIERlbW9uc3RyYXRpb24gIHwgIExvY2F0aW9uOiBUb2t5bywgSmFwYW4pIFRqIEVUCjAuMzUgMC40MiAwLjM4IHJnCkJUIC9GMSA4LjUgVGYgNjQgMjU0IFRkIChOb3RlOiBTZWxmLWlzc3VlZCBkZW1vIFBLSSBmb3IgdGVzdGluZy9pbnRlcm9wZXJhYmlsaXR5IG9ubHk7IG5vdCBhIGxlZ2FsbHkgYmluZGluZyB0cnVzdCBhbmNob3IuKSBUaiBFVAowLjQ1IDAuNTAgMC41NiByZwpCVCAvRjEgOC41IFRmIDQ4IDQ0IFRkIChzb3JhbmUteG1sIFBRQyBQREYgRGVtbyAgfCAgaHR0cHM6Ly9naXRodWIuY29tL3NvcmFuZS1kZXYveG1sICB8ICBWYWxpZGl0eTogMjAyNi0wMS0wMSB0byAyMDM2LTAxLTAxKSBUaiBFVApRCgplbmRzdHJlYW0KZW5kb2JqCjcgMCBvYmoKPDwgL1R5cGUgL0ZvbnQgL1N1YnR5cGUgL1R5cGUxIC9CYXNlRm9udCAvSGVsdmV0aWNhID4+CmVuZG9iago4IDAgb2JqCjw8IC9UeXBlIC9Gb250IC9TdWJ0eXBlIC9UeXBlMSAvQmFzZUZvbnQgL0hlbHZldGljYS1Cb2xkID4+CmVuZG9iago5IDAgb2JqCjw8IC9UeXBlIC9Gb250IC9TdWJ0eXBlIC9UeXBlMSAvQmFzZUZvbnQgL0NvdXJpZXIgPj4KZW5kb2JqCjEwIDAgb2JqCjw8IC9UeXBlIC9TaWcgL0ZpbHRlciAvQWRvYmUuUFBLTGl0ZSAvU3ViRmlsdGVyIC9FVFNJLkNBZEVTLmRldGFjaGVkIC9OYW1lIChTb3JhbmUgUFFDIERlbW8gU2lnbmVyIFwoTUwtRFNBLTY1XCkpIC9SZWFzb24gKFBvc3QtUXVhbnR1bSBNTC1EU0EtNjUgUEFkRVMtVCBEZW1vbnN0cmF0aW9uKSAvTG9jYXRpb24gKFRva3lvLCBKYXBhbikgL00gKEQ6MjAyNjEyMjgwNjAwMDBaKSAvQnl0ZVJhbmdlIFswIDM5OTAgNTE5OTIgNDgxXSAgICAgICAgICAgICAgICAgICAvQ29udGVudHMgPDMwODI0OWFmMDYwOTJhODY0ODg2ZjcwZDAxMDcwMmEwODI0OWEwMzA4MjQ5OWMwMjAxMDEzMTBkMzAwYjA2MDk2MDg2NDgwMTY1MDMwNDAyMDMzMDBiMDYwOTJhODY0ODg2ZjcwZDAxMDcwMWEwODIxNWU3MzA4MjE1ZTMzMDgyMDhlMGEwMDMwMjAxMDIwMjAxMDIzMDBiMDYwOTYwODY0ODAxNjUwMzA0MDMxMjMwNDgzMTE4MzAxNjA2MDM1NTA0MGEwYzBmNTM2ZjcyNjE2ZTY1MjA1MDUxNDMyMDQ0NjU2ZDZmMzEyYzMwMmEwNjAzNTUwNDAzMGMyMzUzNmY3MjYxNmU2NTIwNTA1MTQzMjA0NDY1NmQ2ZjIwNTI2ZjZmNzQyMDQzNDEyMDI4NGQ0YzJkNDQ1MzQxMmQzNjM1MjkzMDFlMTcwZDMyMzYzMDMxMzAzMTMwMzAzMDMwMzAzMDVhMTcwZDMzMzYzMDMxMzAzMTMwMzAzMDMwMzAzMDVhMzA0NzMxMTgzMDE2MDYwMzU1MDQwYTBjMGY1MzZmNzI2MTZlNjUyMDUwNTE0MzIwNDQ2NTZkNmYzMTJiMzAyOTA2MDM1NTA0MDMwYzIyNTM2ZjcyNjE2ZTY1MjA1MDUxNDMyMDQ0NjU2ZDZmMjA1MzY5Njc2ZTY1NzIyMDI4NGQ0YzJkNDQ1MzQxMmQzNjM1MjkzMDgyMDdiMjMwMGIwNjA5NjA4NjQ4MDE2NTAzMDQwMzEyMDM4MjA3YTEwMDkzN2EzODcwNmJkNzhjOWEwYzVhMjM1NWM4MzZmNDhhOGMzMWQwODYzZDc0NmQxOTFlOWQwZDk3MjNmOTNiMzcxMDY2OTFmZjFjMzE2M2QxNTY5YjhlOTJiMTcyMTRmNjk5YjAzOTM3ZDc3ZjgyOTg4ZjNiOGFiMTkzMjAwOWZkZDI4MDlmYzUyYTFjOTg0ZmFhNzZlMWExNzFhZDk3MTE0ZDE0NjcwYmUxYzNmMmZmMGEzMTc3MTE2ZTJmMjk5YTIyZWZhYTA3ZmRiZDJlZWZlN2IzMDllZTkwZjA1ODBiNDZjN2Y2MDBjMmM1ZmIyYTJjNWM2YzdjMWZjM2UwY2EyZDFjYTg5YzQ1NDQyMzgxZjlhOTMyMzFjN2FkOTA5ZWFkYTIyZTZhNWJhZDk1MmYxYTdjZjcyYjM5ZTU3OTYwMGVlOTI2NDk2NjBlMGRjNmQxNjViOGU3ZGU3NzA4M2YwZWJiODNhODI5ZmQzYmE1YTE0ZTBlZmMwZGU1YWU5MTlhOWU1MDkxMmUyNGY3ZmUxOWZlZjJlNzA2NmVkYmIyNDVmZTk5MTU2YmJhM2IxNjZhNjUxN2I4NDI5ZmNkMTc1YjYyNGYzN2I4YTAzZjU0YTBiOGIyOTdlYTQ0ODc0YTY5ODY3ZDZmNzBhY2Y3OTFmZDEwNzIwOGY1Yjg3MWQ0NTNhNTFjOTZlMzQ5MjlmOTY4ZDA1ZDM0NDgyZjc4NzZlODY5NzY2ZmQyZGU2ZTFiOTk2MDI3ZWNkYTNmMzkzMzc3ZWY3N2M0MDc0ZDhkYjUzMzk0YmRmYjYzM2M1OGQ0M2ZlMWZmMjY3MTUxZGY2ZTIxYWE5ZTAwM2NjNzRkOWMwM2Y5YmM0OTI3YjEyZTUwZmQ3NTJkMzU0ZWQyN2Q4NGMyNjM3YTYwNDRhNmVmMzNlZGIyNmEwZTc5ZDUwOGVlZmYyNTZlZjFmM2U5MjdlNjZmY2IyM2E0ZGQ3ZmJlMGViNWVhNjE3MjNjMWJkZjhlNWEzNmZmMTEzOTQ3NTQxODZkYjIyNWNhMmVjOGEzOTZjNmQ2NzA3M2Q2ODgzNjRkMTMwZjA1ODMxNzM0M2U4NDZkNjViYWRhYTI0NzBmNTlhNDBjZTg1YjNjZWIxYTRlMzAzNjRjNmE3N2UyNzI3NDQyNzIxZTkxNTI0YmU3ODM2Y2Q2MWIzNDAxM2JmODZhY2UwNzA3ZmU4YWE4MWM4NzUxZmU4NzZmYTdlNzZmZjdhNjY4ZGY4ZjkwZGQ1OTcxMmU2ZjczY2RhOTcxM2ZhZmEwOTA4YzZhYmEwYmZhNmM0NjIwN2MyOTkzYjQzZTY0YTUwZjBkNzU4MGEzNzMzMmMwNDI4Nzc5YTdjODdkOTlmYTUwMDllMTUyN2QzNWM3MTdhMjVhODMyYTIxNjBlMzI3Y2QxNjNjN2ZhZDM5MjAwN2YxMWEwYTAwNmVlY2NkYzIyZjBlNWI2NDc5YWMyYTBjODIyZTEzMjNjZjVmZDllN2ZlMWE0YTlhZWM0MjI5ZTY5YzFhYTk5MWQwNjQzZWFmYzg3MDExNjJkZTRmZDYwZTRmYjZhY2U0ODJmODYxODIwYTA3NDI3MWE1ZWYyNWRhMDRlODhhZDQ4M2I4M2IxNGIzMDM4OTI5MzQ1Mzg0MTRiMmJjYjI2NTA1MDBlNjYzYmNmY2ZiOTM3ZjI0OTFmMjRmMTEyYmZjODU2YWNjYjEyYjZjMTI3OTI1NDBkNjI3MTQzYjVlNDUyMWM4ZWE4MTdlNDE2ODk3YjUzZTU4MjBhN2U2ODlkMzkzYjcyYmRkMzU0YjU0NjYxMTc4ZjEwODI0MDhlZWE0YjAzZWE5ODVlNDMzNzBmYjliZTc4YjE2NzFjNzJmNTQyODQyMDkxZTM0N2FkMTQxNjZmYzVmOGUwYzNjNGViODczYzVlZWVjYTIwMmQ1YTViMTcwMWZhZDE1NmIzMmJkYjg2ODdlNjNmNDViMjIyNTM1M2I5OGJjNDFlY2RlYjhmODczNTc5OTE3Y2IwZGU2YWU5NjRjODRlZDBmYmUxZmRiNzFjNzU0NzZhMWJlMTM0MjMyOTAwYThmMWY0NGY0YTg3YmFiNDE5Y2E2NjNlODY5OWY3OTVhNTk2YjNiOTJlMDNhOGNlYzlmZDdmOTRlYzk2Y2FjY2JhZjJlYjc1NDRjYmE0NDA2ZjJkZDYyMGVlNTEzYjUwOTQ5NDk5ZGJkZGU5MGQ5MmUyYTk0OWZhMGRlOTQ0M2E3ODc3ZjIxZTNlODA0ZTRjMDhmMDZkMzVlOGUyYzM2OGViODRiZDk0YWQ3ZTJiNzhkZWUzZDI2NzQ2NjkwN2FjM2VlNDYzNTM2YmMyZDAyN2M5MDRjZWFiYWE5N2ZjZjkzMThiODk3NDIwNWRkOTg4ODdlZDdiOGYzMGExYjY0ODlhOTdlNjJkYWI3MjhkYWQ3YjYzZDAxNmE0ODZkMzkyNGI4NTBkZDg4MDIzZWIzZDcyZGYzOGI4OTIzMDlkYTUxMDVjMmFlZjM5MWZhODZkMTUwMTYzZmZjZDlkOWVlNzVmNDVlZmQ4YmMyY2JhZTBhNTFkYjdlYThiODAyOTkyMGZlOTk3MmVlN2FlMmE3ZjQ5MWE4ZDUxMzc5MjZjNDFmNzE1N2MyMjk1MmQwZjZiYzYyMDNhY2Y0Y2RjMzhkMWZhMDBhYjFhYjRmMjBiNjNiMmUwODI1MDA0MTI5NTg0MmRkNWJmZTdlNmZmODE0ZmU3MjQ1M2M5YzYyNWFlYjlkYmVmMTEwZTY5ZWVmMGIzMDkyYjMyMDk3MGY3M2ZmZTU4N2Q0MzQyZWJkMTcwNGNmMTVkNzA4N2Q1MmU3ZTdhZTM4YzkyNzVjZDNiZjYxNDcyMGI4NDJkN2Q4ZTE0ODc1ZGY1ZmY0OTA4OWQ0NGUzOTE1Njk0NjhhNzFhODU5YjBlNTM1ZWQyNjAzOTcyMzc3ZGFjYzg4MzA5ZjZmNDRhODM5MTI1Nzg5NWQxMGNjMmU3OTI0MGVmZmNkMTYyM2Y4ZmEyZTAxNDI1MGRhYTMwNzBkM2IzNTUwOTViZWFhMDA3ZTE4MTE5NTM2NTdmN2FmMDJhZjA5NDllNjM2Y2E1YzFlZDNlOGRhMmM2ZjA2OTYwNjY3YWUyYjNkMDkzZjQyMTVhNzYzMmRiNDNjZGVkY2U1OGEyN2FiOTk3Mzc4Y2Q3MGI4N2RhNDFiNjdjYzJmMzQyOWJiOTFlODA3YmQ4NjBhMWM3YmJiOWUxYzRmYmJmNjZmMWI3ZjAxYmNkMTdlZDUxYzJiMWQwMWEzMjcwODYwMTc1MmRkN2NiYzAwNzc3ZGRlMWZhNjFiNWI3NzE2Y2EyNGJkODYwZTFiYzdkMzgzZjAyZGNmNzA5MWFmZGJiMDQ0ZGU0MjM3YjgwMTFkZTU5ZjlmNzQzYjAxZDZhY2MxYTRiYWQxZjAwYmNhNGEzYzcyMTIyMjFjMTczNzM2YzRlYzY5OGU2YjJlZGZlYmJkODRlYjkwMzE5MTMwNGE2YjFjNzIxYmMyNGM3YzUxNmQ5MGUzYWIwMjM0YmRiMjJjNmYwZmVlNDcyNDI5ZjA2ODBhZjZlOGE5NDc2NzkzOTRkNjUxNjkzZTVmZDZiNWVjNzdkNWFlNWM1MTUxYjI1ZWVhOGQzNWZiZTBkYTQ5MWIyZTJhMTgyODAyNGM0MWZiMjZkZjk5MGJmMjAxZWE0MjY5ZGM2MGEzYmRhN2VkNTYzNDdlOTQ1MDFmOWI0YTkyMzI0OThiNWZmYmE3ZGVmYWYzMWMyNzk3Mzk4NjQ3ZjUwMGM4MWU1MmY5NzdiNzEwZjgwM2VjYjgyMzZiMGM4NWNkNTc0NGU0ZTdiNjA1NDc2ZDAzZGVlZDI1MjAxMzg4MTdiMDM3ZGI1OTViZTA0Y2ZlYzdlYTZhODRkNzQ0YjY1YzNjNzljMzRiNjY3YmU0OWYwOTIyNGFhODdhODNmNGY0NDc4MDAwNDA2NWU1MjZiZDM3NmI1ZTUwNDI4NmJiYTA1ODFlMTkzNGIxMThiZjQ4YmY1ZWMwOWQ5NDQ1ZjBmMmQ4MjM1NzllNzY0NTA4MzQ4YjdjNDJkOWJjN2YxZmFiMzJiOGNlNjk1ZWE0MDZhYTgyNThjNWFkNTA5MTVlZjlhMTBhNDVmNzhiMTI5NGZjOThmYjJhNTE1ZDE5MmIyZGI5MGM1YmY4YzIyYzE5ZTFhYTY2NzBmYmM0NGY1Yjg1ZTY2OWMxYzMyZmJkN2UwNWViNjllYTRiZjFhYjc4YTYyYWEyNzgxMThiOTg5NTU3NWRkM2ExYTQ5M2YwOTFmNTNmZGYyNjcyNGJjMmJkZmI1OTcwMjFmZmQxMzU2Y2M3NDg3ZDRjZGY3MGY3M2U2ZWMwZjYzNmNhNDUwNWFiZTVjNGJiMDc5YzczNmY4MjU3YjBiNzE1NmVkN2MwZmUyNmM4MWE1OTNhYWZkNzA1YjAyZjc1ODkzYTIzZWQzMDI1YzYyZDJkZDdmOTM5YjFkMzgzOGY5OTBmYTk0NTAxY2YwNWI5YzU4OTMzNTE0MjQyZDkwMjY2ZmQwM2E1YTc3NzFhYjNhODkyMjljNDBiNDI2NWY0YWJlOTNlYTRiMjFiMmExMGFmM2YzMDhiMzhhNjM1NzJiMGZlNGNjYTAzNTA3MjVhYzA1M2U1Yjc5OWQ5ZGZjMDU2OTNiODU2YzE5NTU4MThhM2ExOGI4NWJhNGRmMWRiZTM5ZDg5M2RjYzMxOWNjZjBkNDI4YTNjNWM2M2U4YTcxNDAwMDI4MzllYmU3N2FiNmZkMjg3NDdhZGFmNDE3NzQ1ZmU4OGMzODgwMTE2ZDc1YTI3NzBjM2M3MTU2MWM1NGE2ZjhkZmEyOWRiYmFkMjZiZTA1NzEwMTg5YjNmY2Y2OTdmN2RhNjE2MzUwNzIxYzI5Nzk3NWU3MmJmNjJkNzY3MjZjMzM3M2NhZjEzMmVjZDY2NjlhMTJhMDcyNzhkOGVhM2YzNjQwNjA1NTgwMzllZTkyM2EwODU1NGUxMmIyNDkzMTlhNGE1ZTQ2ZDhjNGEyMDNlMmZiMWVkYjgwODBlZDE5OTI2MzhiNzE5NDc4ZTBiMDVmNWYwMmZmNzdjNzMwOThmMDYyMmNhYzdmNDQ3MmZhYjhiZjdjNDM3YmY1ZjgwOTM4YzQyZjU1YTg1NGFmOWY5MGU2YWM0ZmJjNDQ2ZDg4MWQ1OTYxMGI0N2I0YzYwZmJhMzYwMzA1ZTMwMGMwNjAzNTUxZDEzMDEwMWZmMDQwMjMwMDAzMDBlMDYwMzU1MWQwZjAxMDFmZjA0MDQwMzAyMDZjMDMwMWQwNjAzNTUxZDBlMDQxNjA0MTQ0NGZmZWRiMjkwOTA2ZjFmMTIwMGQ3ZDhjYjhkMWExMjFiNWFhZDBiMzAxZjA2MDM1NTFkMjMwNDE4MzAxNjgwMTRiZmM0MDc1NGE3MzlmYjc0ZTllNzk4ZTFmYmEyYWE2Y2JkZmQ0MTMxMzAwYjA2MDk2MDg2NDgwMTY1MDMwNDAzMTIwMzgyMGNlZTAwOTJlNDAxZGQ4NTY5YzRkMjQ1NjhhY2I5NzM3NjA2Yzc4N2ZlMWVmYmIwYjkxYmZlM2MyMmZmZDcwMmM1OGQwZjQwNmIyOGE2MjRmMmI1NzU3Mjk0YTNkY2ViOTQ1MjViYzVkNmQ0MTA2OTg5NjM2ZDBhZTE4MzVmNjU0ODllOTZjNDg5ZGZmMzEyM2MxZGJlOTgyMmFkZTllZTE0Y2I3ZTI2ZmNkOTQ0YzhlNWM2ODdlNGFjMDkwZmFiMzczY2RiODg5NjUyZWVkMzI2YzE5ZjJjYTY0YzM2YWVlZWQ0MGM0YzYwZWMxM2ZmODVhNjEwNjRkNGViNzAzNzhjMzVkZmNiZDhhM2I1ODNkMWEzN2RmMmNjNDcwMzg4ZjA0ZGI1M2RkNzQzNzRmZjNiOWU3NjY1N2Q2NjFiZTk0NTUyZDAzYjkxNjdhYzMyNzc3YmRkOTFlNTM4NGZiNDZhYzI3OTk1MGE4ZmYxMGIxZTZjYzFkMTY4Zjk3NjE2ZTg4YWRmN2ZkMzQ2N2M4YmM1MDMxZjZjY2ZjMGMwYTgzNThmNDE0NjY3NjdjNDgzMzNhN2NjNmU5YTc3NzMyMDlkMmY3MjZlM2E0ODlkYzBiYzc0Mjg5YTI3NTcwOGQyNDgxMWY0YzQzZmY0MGMzNzkyNzE3NjIxZTgzMWFiOTU2MDJiMjk0M2U0NTM0ZDE4YjBiMzE3ZjE3ZjA4N2JiMDIyOWEyNjRmZTBjODgyYTExMmI4ZDc2ZGYzNzY0Nzk5NmM0MTY5N2U3N2IzZDkyMWE2ZWYyNzEwZTlhZTU5ZWNlZTk1NTNlY2EyMjJiZGQxODdjZjZkN2VhMzI4NTMzMTAyOTA0MmY5MDkyZThhOTg2N2JhYzg4YmNhZDc5MjdkMTE1MTVhNTJkZDEyNDcwYjczMjVmZDBiMzg2MDM0YWJmZWUyODU0YWMzMTgzYjM1NGUwN2Q2Mjk1MTU2YzUzZDFmNGM4NDY0NWU5NzYwOTY1YzIyNmY2MGU5NDM4YTVlZjUwNTI5NjQxZDYzODU0NTk2NTcwODEyMTkyNzA0YzI0NGU0NzM5MDY0NTU1YWI3MDIwMmQ4OGFhZDliZmVhMDdkOGVkM2U4YTYxZTk2M2MzMThmNzU3MjIyZTFkMDhkZTZmZDA0YzVkZTU4NzI5MjVmYjM1MjQ1YWZjMmI4NDg5NmQ2NWY2ZGZlYWY4MzcyNDY0MjM3ODVkNmI4MjE4ODUzZWI2ZTYzMmJhZTRlY2YzZjJjZjRiODhmMjczY2YyYTgxNTg2NTk3ZThmMTAyOWVkYWE1OTg2NzdjOTZlMTc0MmIxZjVjMTcxZGRiZjdkZjQ4NmYxNTRlYmY1YWY0NWE3ZGI0YmViOGZhMDM0ZDNhMGUwYzc3MGIzZjkwZTQ3MGJmNWVkOTYzZGRiOWI4MTIzNzc2MDJkNzI5NzQ2YmY4MzQ5ZDRkNmIzNGZkNGYzZmE3MDQ5OGQ0MDQ2MDkwYTIxMTFiNGQ0MGQ3MDdmMjVjM2VmMDkyNzlmYmNjMmIzYTFkZGVjMGYzMmU0NTczOGVkNmZlZGIyNDg5M2NiY2YxNWZkYTA5MzkyMjYyNDQzMzViNGVjYTQ1MmJlNGVkMDA5NDcxYjRjZTJiMmE4ZmJhY2EzNTZkZmQwNTBjOTI5OTEwYjJjMzIwYWQ1MzYxMWNhMTQ2NzQ3MDZmZTBmYjU3OGY1ZmE2ODI4YmQ5OGZiMWVjY2ZjZGZkNjVmZGIwZDUzN2IwMTY2NmVkZDhiNGY2NDM4Njk3MmExNTU4ZTBhYTM1ZWNkZjE1OTYyMzNmODY3OGJmMGY5YjJlNjc5ZTE0MWI0NjY5NDM2N2U1OWM4YjY3MjM0ZGM0OTY2MGFlNTkzYWRkNzU1MmQ4OGVjM2ZlN2JmNDAxZjZkNDQ5ZjM1MGNmMGM4YTZkYTQxMjFkMjI4MDNjN2EwZjJiYzZhNjE0Zjg0NmQ1ZTA1MGE2NWU3MWY0OWYxMTYzNjE5ODQ2OTY2NjkyMDQ0MWFjM2UyYjQ0NmI3ZjViOGFhOGFiOGE1M2RiODMyZDA1YTJmMWIzMDE5YTc0NDYzY2M5NmQyZmQ4ZWEzNDg0YzVkM2E3ZDZjNjQ4MGRlZTVmODk1NGIyZGE1MWVlYzFmZTMyNTUwYzVjMjNhZjljOTZjMzVhMjA2NWQ1ZWI3Zjc1NDFkODZkODZjMWVlODg2YmQxYjUxYmFiMjg2OTY0OWIxMDNkYjVkNTlkMzZiZTM2ZjRmNDhlNGVhNDEzYzNiNGIzODdjMDZkNjVlOGJiZGM3Nzk2NGMzODBiMjA4MTZmNjE0MzA2OGVhYmY4OTNiZGVjMTJkMDcyZThjYzVmODlhN2FiYzU1NDA3NDg3NmU3ZTYxNWY3NGQwMGM2ODBkNjFiNzFlYjE5Mjk1NGM2YWFkZThmY2E2NWQ3NTRmMzQ3ZTIwNTEzNThlMWJjMTAwNjdmMWQyMGJmNGYwZDg2Y2YzNDIxMDRjMGRlOWFiODRiN2M5MTllNWU3ODA0MGU4YTk5YmU4YzI3OWM5MWFmMjcwMDg2YTRkOWM5NGIxMGYyOTlhMzYzNmVjOWUzYmRmMGQwNWRjYzdkMGM2NTYzYzc2ZmMwYjFiNjU0ZWRmYzQ3ZWI1YWFmYTg2YTE1OGFjYmNjOTg1N2Y4NDIwYjEyNmFlYWZiYjFlYjJlMzhkMjJlOTI3ODc2ZThjZjQ4YWMyNjE2ZjY2MDBjMTc5YjkxODVkNzJjM2NhM2M2OGQ4NWUxZjQzNGNlMjE2NGNjY2YzNDYxNjllNzMwYzVmYjViYTU2MjJiMDA1NmNmOGI5MmZhNGE3YTlkYjk5NmYzNjcyYzBhNTk0Y2YzMWU1NTk4YTMzNjI3YWRiMzNhNmQ5MzBlODBhYTc3ZTRhMGJhMzZhYjFiNjMyY2NmNDZlMWE5NjgwNjFmNzMyZThkYWY0MDc4YWUzZDJhM2ZlNTMxYjM1MDNmOTk5YTQ2Y2E5MDAzYzZhZWMzNThkNDM0NTVjMTYzMTRkMDVjOWIyOWJkYjQxY2FiMTFiNGRhZDM1NTlkMDQ3N2IzM2M5MTBkYWEyOWMxMmRhMmQ0MzUxMzg0NGQzNTA5NWYyYjUxMjA5NzQ0YjQzNWEzNGUyYjYyYWNiNjFmYmFiMmNiZTRiYzRmMDI1N2IyMTQ2MjMyNzJlODlhYTJhY2ZkYTI4ZTY2ZWZmMzkxOTk4ZjY1ZWI4MmFlMDZmZTM2MzIyMzMyZDRhN2YxMTg1MjZlNDZhMTcwODQ0ZjA5NTQxMjhkZDZhNmIxNzE0NmE5YzY4N2QxMzYzZGMyMjY5NjVjZmQ2OTY1OTcxYTM4NjFmZTkzNDJlYjc3YjczNDE5MWNmYWYxMzVhNmRiNDI5ZDQzMTY1MWQ5MjcwZGZlNWMzY2RhNWJjZjBjNDMxOTNiYWYxNGUyMDc0NDMxMzM0MTA3ZWI4NTI2MzgzOTU3NTA5YjVmNzI2YzRkZmE1NjBiNDk3MWZmZTBiYTUwZGM3OWQ0YzNhZTcxOWFlZjI0N2UyMDA0OWI0YjNiZmViOWI1ZmY4NjA2NmY0ZmFlODRjM2M1MzE4NTg1ZTgwNDAxMmJkNTE1OTM0MmFhODE1NjBmMjE4M2FlYTgwZDZiNGEwNjljNzc1ODk4ZTMzNTM2N2EzYWUyNDI0M2NkYjMwODU0YTM2MmNmMWE0MDdmOTQ4MjVjNGEwNjBmMjlkYmY2ZThlN2EzY2RjYmQ0ZmJmODE2YjYwN2Q4MjE3NWI3YWU2OTBlZmM5YzU2NTAzMGUwMzI4NTBkZWJhNTMyYWJhNDJhYjgxNzgyNjA2NzRmMjhiOGYyY2UxZWNhZWE4MzNmYjliOThjZjI3MTJlMWY1NjcyN2UyOTg0MjAxMGNkM2Y4MTY0ZWI3MDQ3ZmM3NjM0OTZjMjU1NGZhNGIzZTQ0YjY3YjM2ZjU1OWRlNTA5MjQzMWM1YWY5YWU3OTZmZWM4NjBlNTM5MTA2NjU0MDVmMjM1MzUyMTk3NGU4MjZjZGI4OGIzMGVjZTQ4MWNhNWJjMGQ3ODUwMzUyYWViNTg4NjA4MDkzNDcxYTNhYjUxMWI0NDBiYTA2ZGQxNjQxNzY0ZTVhYjJiYzY4YzkzYWU4ZTQyNzI4OTkxOTcyYmMxMDM3MDViNmZiNjAyYmM2ODRjN2NkYWU3ZGRmNDAzNTJlZTg2YjY0YWE1YzQxNzU4YjEzNGNjZjRhZTAyZWQ3NzM4MTFmNzcwNjE3MzY4ZDBhYjhkMGNjYTUxYzhkZjgzNzJkNDEyNTBiMDQxMjA0ZWEwMWZlZWFiYzNkOGE2YmVmNGM0NTFmZjBhNjcxNzM2YzUwMjA2OWM0NzBhYjliNjhhZjYxMzQxYjQzMDAwMDY4N2ZiZGRmZTdkNTZhOTY1MzViZjc2Y2JiMjE5MTUzZGMwMzc5ZDhjNWYyMzc3NmJiY2MzNmE1N2I3N2Q4ZmM1MmZjYzVmYjMxYTJhZTg3ZTlmNzQ3MzY0YmViMjc0MDMzZmE5YTdjZWIyMjc4MGYxNmQzNWQ2MTcxMGQ4NzdlMzgwNDRmZjVkYWMyM2M1OGRhYzJkOTQxZWZhNDAwYTE1MjYyZTFkZTAzMWQ1YTdkYTQ2YjI5ZWNjNjkwZmMxYjA5ZGEwMjc4NWRkMjI2M2Q0MDVjYmY1ZDQzNGY4M2QyNzkyMTg2NGNiYjJhMmQwZTk2NDI0YjgxN2Q3NjBiZjlkYzE4ZjYzOWY1YWJkZmNlNzE2Yzk5OWQ2OTY3MDcxNzA3YTU3YTgwMmI1OWQ2YTQwYmI1ODc5ZmU3ODNlNjhkNThmOTllYTg5ZjU2NmQxNDQ1NjUxZGZlYWE2ZTY3MWZkMWQxYjJkZjllNWU3ZTczMWQ3YzAwMDkwOTEyYzVhYTExZDUxZmJlNTI4NDBlNWJkZDE5Y2ZlOWRiYzFmM2IyNTBiMmM4NDI3ZWE3YWIyMTkyNWY5MTY2YmE1NDA1MDBhMzhiZmJmZDEzZTZhZjc2N2MyMTUxMzgyN2E0ZjFiZWI5YWE2N2RkMmYwZTc0ODU0Nzg1ZDk1MzFkMTQ0MGU4Yjc0MGVkNTU0ZTI0ZDMwOGUxOGUwZGIzMzQ4NjljMTQ4NmUzOWYwYzJmMmZlYmQ1NTZjODhmYmZmZjIyYjVhZTMzZjg3MjQ5NzZkNzA0ZjgxNzFmNjRiZTQ0Y2UxYzE0MDQxNTY0N2ZmZjkxNmJjMjdjMDc3ODAzYmFjY2I2YWVhMGRmNTMxY2FkOTBiM2ZlZTc4MmQ3ZjIyODhiZGRmZDFjN2E1OWY1ODMwOGRlMGJlZjU0YWUzMmM4NTcwZTk3M2ZkYzZhYmUzNDRjZmIzZTExYzg1ODQ0YzdkOWE3YTdmZjQ1OTg2ODgxMjRjZTQxNDI4ODUyMTNiMTk2MjFhNGM5Yjk2Yzk0NzU5NjAyNDVlMzlkZjNkMmNjM2Y1ZWI0YmFmNzU5MGU0ODBiODIwOTkzMjJhZjBmYzE4YmM3YWNhZjIxODJiY2U2ZDA5ODA0Nzk1NWM5N2M1NGJiMGZhNjAyMzQzNjYyMDUxZDI0Y2ZkYjFkNGU3N2QwY2JkMzM4M2Y5ODFkMWFjMWUxOGI0MzE2YzMwMzdhODE4ZWQ1MzZmMzY5ZGI0YTY1ZTNjN2UxNTllMjA3ZmRhYzI1MjgxZTE4M2U4YmRkMDQ5MDBiMDRhODkzZmVlZThhYTU2MjVmNzhlNGJhYzE3NmVlMzEwNWM4NGQ0MTJiMTI1ODE1OTk4OTI0NDM1OWZhZjU4YTE5ZjliOWEzMTI4NTA1ZjcxYTM3MjRjOTUyZTRlMWViMWRhNzg1ZTVhYWZmOTM2NmI0YzdjZTYzMjAxNThiN2ZjOThiOTFmZDIyYzhjMGYxNjJmMzVhMTBkOGI4YWJhZWEwYTUxNmNlYmM1ODJiYjNkYWNmZGZjM2QwYWIyOTJhMmM2MTM3ZjZkYWQ2YzQ0NDQ4MGQyMDg1ZGM4NmFkNTRhOWFmNjhjMDE3MTFkODA1MWYxZDE3ZGQ0MTc0ZTZlZjhkNWVmMjQ2OTY2MjUzOWU5ZjA3MGM1ZWEyNDhlN2RhMDc1N2NhNGI4NTdlYTQwNWRmMTZmOGJkMzU3NTQ1Y2JkOThjZTMxYmJlNmY5OWYxNWJlZDQ0YmE5OGRhYmYwNWU1NWY3YzFlYzA3YWY3MTliMmU1NDIwYjUyNjcwZWRjOTc5ZTU2OWI4Yzc0NGEyMzdmNDYwZjdkOTA0NDQ0Y2VjOTZiOWZiZTM5YjkwOTZlMmU2YjFlZTgxNTg2YzExYTkzNTBmNGE3OTgyZWVmN2NmMmZkNGQ5YWZjMWZiODM0NTI5NTU5OTY1MGI2ZjFiY2QzNmUyNzJmYWRmNTY0ZGNiZTYxYTI2OTNjOGQ1NTcxNzgwNzJmNTAzNzU0ZTQ4MmJhNGE5MDVjMDA2ODE1MjhkZWUyZjJjNzU4ZGE0OWQyYTJlOTBlNDM3ZGQ1MzcxZDQxN2ZiM2IxMDEwZjg2ZmVkYTYwNjJjOTc4YTA1NjFhYzQxNjBmY2RjYWY5NTA3OTE5NTExMGE3NDNmMTRhZDdmM2U1MmQ3NjRmMDlhYWM2ZjNmNGVhNzFmZTBmZTVlZmJhZGJjNzNmMDkwNTI5NmUyZGMyYTMyZTQxZjIwMDgwNTkxYTNmNGRjZjQ5NWRkNTZkODgzNjE3NjVjMjVjZmU3YzQ0MWYwOWFjODFiNDgyZDZiYzA0MmVhMGIxNDlmODg2YjA2Y2E4ZWIwOTU2YWViYTk4NmE1OWQ2MDlkZTVjMDNjZDA1ZTZiZWZmZTE0MTk5MjAxYjM2YzIwMTRlZjQwZjk4Yzc5MGVjOTI3ZWQ3ZjIyNzE1ZWU5YzU0ZDkyYzlmYTdhZDVhZWI4ZmNhZTZiYmNiOWIxNzI3YTlmMzljMDY5NjJhZTA1ODcxMDMzYTFiMDQ2OWFlOTVjMWIyZDM0NmZkZTJhMWI5MDg5NTc0ZmNjYTkyMzIwMzE5MGEyMGI0YjVkMDljZWYyMDU2MDJiMTYxYmQ1NzZhMGE1MGM5NjljMGVlYzg5MjM4MzQyMTNkMmY4MGUwNWZkODI2ZWRjZTliNGIzYzQ1N2ZiMWJmMmVlZDI1NjY5NDkxMDJiYzAzYTU2MWI3MWI4ZDBmNzZlNzExNjY3NTI1YjU5ZGNhMTcwMjhjNDRjMzBmZGYwYjg5MTFiNGEwNzQwYjJhNWJkNzE1NWY0YTk4ODdkMmQ2MGU4MzhjODJjOGZmMzU1ZGJmODEwZWM1NTIzMWYxNGIwNTRjNDQ1ZmRkMmUxMDc2OTJiMjMyYmJhNTlkYjVmMDM3ZWU3YTI1YWU0ZTViNzI5NzA1MTU4ZDZhOWJlOTdkN2MxN2VlZjNiYjgxNmM1ZjA0NGM0MTBjOWJlNDAxYmRmZWRkZjI3ZmI4Yzc2NGQzNmUwZGZjYTM4YjNhMzIxYjYzOTE5OTRkOTIwNjk0ZWU3ZDlkNjJjMTliYzBkY2VmZWJmZWQ4MWE4YTZiZWM4ZjFjNTIzNThlMWVhNDM2NmZlMzJkMjMyMjk4ZTFlOTQ1YTVhNWE5YmQxYWUxZDQ2NGJhMmE4NWFjZTdlZDRkOGI5NDlhYmFhYzFiNGQ0ZWUwM2ZiMWNjM2UwYzg4ZmUwZDgxZmM5NzllZDIxYTM3NTNmYmZkY2EzZjYzODFhYjNiNWIwYWQ2ZDA3Y2QwNDM0YTkxNzcxMWFlNWExODFhY2JjOTZiYWMyYTRmZjJmNDZmN2JlNGI0ODM5NTVhY2E0MDU0NTlhYTRiZWUwMWU3MzMxMDI5MjlkNGIzZjZjMzA1ODZhY2I1YzNkNTNhYzMzYzJiZDNkNzM0ZmU1ZGZkMDZjYTU5MWYzYjVhMTAxNDJhNzVmYjBhODY3ODQyNzc0OTc4NzcyYzFhZTM3Zjg1YTMzZjk1M2VhZThkYjBlMzllMWUxMGZiNmU1ZWMzZDVhNDBkOTc3YTE4Y2M4Yzg3ODJjNWNiOGM5MWZlNDVmOTY4MTg0MWU2ZThmNjViMWViY2ZlNDVjZGEzZTBhZWM4OGIzNGE2YTYzNTU1MGI3OWQyYjU3MjY4YTViMzM5NGRhNWMwOWMyNmExMzA5ZTNkZDExMDIwZTlhZWI3ZTIwMTU0MTk2YjIwYzUzNDkyZmE0NjIwZTU0ZWU0YmMyM2ZiOTU4NDdjMDRmMzk0ZjYxNDU4ZjJjYTEzMDA5MTNhYTI5MjkyZTIxZDE4ZjBlNzQ0NzkxMTc0NjQ1MTc3NDhlYjkwMGNjNzZhZDI3MTc4Yjc2ZDA2ZjllZGNiYTA4YzJmZDMwNGUwNTlhMjMwYzlmOGUxNDc2MGUzNWIxNTBmNjYxMjMwMjBmYzk4ODgyODA4ZjAxN2I5MjA5NjNhZmY4YWNjYjgzNmRjMDZlNWNmN2ZhYzFhZGVmOTIwNWY0MjRiOTI2NTY3ZDBhZjQ4NTVkOTMxMmFhYjFiMGRjMjQ2Y2I4NGJlNWM2ZDZjYzBjM2QwYjA1YjYwYmUwNTk1NjEyOWE2YjUwYzViNTM2OTA5YmRhMDA4MDViNTI5MDcyMzJjMzdiYTQzZDg1MmMyMjA5ZTRlODMyNjFjNDE4YTc2ZmNjZDEwMTQ4ZDg5YTA1ZmE0NjllOGVlYWM0YWQ3ZTdhZGNkNzA2YzRkYTg0ZjY1ZmUxNjI4YjkxZWRjYjkzMGQ5ODVjOTBjM2Y0Nzk5OWNhMWIxZDhlN2Y1MDMwYjJlNTg4ZGE4YzBkZTM2NDllZjgxOGVhMWIwZTFmM2Y3MWM2NDg4OTJhOWFhYWZjM2RlM2Q1MzU2N2ZiM2YyMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMGExMjE1MWMyNTJiMzE4MjMzOGUzMDgyMzM4YTAyMDEwMTMwNGQzMDQ4MzExODMwMTYwNjAzNTUwNDBhMGMwZjUzNmY3MjYxNmU2NTIwNTA1MTQzMjA0NDY1NmQ2ZjMxMmMzMDJhMDYwMzU1MDQwMzBjMjM1MzZmNzI2MTZlNjUyMDUwNTE0MzIwNDQ2NTZkNmYyMDUyNmY2Zjc0MjA0MzQxMjAyODRkNGMyZDQ0NTM0MTJkMzYzNTI5MDIwMTAyMzAwYjA2MDk2MDg2NDgwMTY1MDMwNDAyMDNhMDgxZmMzMDE4MDYwOTJhODY0ODg2ZjcwZDAxMDkwMzMxMGIwNjA5MmE4NjQ4ODZmNzBkMDEwNzAxMzAyOTA2MDkyYTg2NDg4NmY3MGQwMTA5MzQzMTFjMzAxYTMwMGIwNjA5NjA4NjQ4MDE2NTAzMDQwMjAzYTEwYjA2MDk2MDg2NDgwMTY1MDMwNDAzMTIzMDRmMDYwOTJhODY0ODg2ZjcwZDAxMDkwNDMxNDIwNDQwNGE4NzI1YzUzMmU1ZTU2MTNlNjg5MGU3YWQ3YTM0OWI5MzExZTI3OTAxZTUxOGMwMDg4YzFkY2UyYTA0ZTg3MGYzZDMyN2EzMjZhYTYyYmIzOTM1YWYzNjJmMjFlYTJjMGFmN2UyOTU1ZjdkZmZlZDgzZDRhMjQwMjU1MjVlZWUzMDY0MDYwYjJhODY0ODg2ZjcwZDAxMDkxMDAyMmYzMTU1MzA1MzMwNTEzMDRmMzAwYjA2MDk2MDg2NDgwMTY1MDMwNDAyMDMwNDQwNmY0YWFlNWFjZGJmNTc0MDM4NTc1ZGE5YzA2NzlmYTA0ZDcyMjE2ZjYwNTY2OGZjMDA1YmJjM2Q0OTFlMzYxMjE1MWU5OGNkOWM1MTZmYTU3OTgyMTVlN2VmZGUwNTJmZDM1NTIzMDJkYmZjOWZhMjFlYWVkOTExOTdhODA0YzczMDBiMDYwOTYwODY0ODAxNjUwMzA0MDMxMjA0ODIwY2VkZmM4MjIxZGMxOWVlYWFmM2FlMTM3ZDk0MmY2MGQ0NzYyNTM2ZDg5Yzc0ZGJkNjIyMWQ1NWU4MGY2MTE1Njk2ZTVlZWU1YTUwYjY3Mjg2YjVhYzEzNjZhMzVmYjRmM2M3MzU1OWQ3NDRmMzVlNDgwOTYwMzZkZjFjODZkM2VlMTNjZDYxYTNkZTM1ZTgzYzc4YWIwM2IzZGIzMTcyNjY2YTQyMmI1NmMwYWMxMTZmNjMzYzQ4ZTNiOTQ1ZTA0ZWQ1YTExYjQ2NjYyNmE3NWMxMjYyNjQxYTViMDVlNmM4YjI5OGYxZDA0NWU4NWE0ZDkyYzU0NGEzNzg2MTZiNzkzMTY2MDc1Y2ViZGU3NGZjZmZhOWVjNDUyNzFmMTlkOWVkYWNlMDY4MmVkNmNmMWEyNTI1MzJmNjRiZDUwN2U3NjQyYzJmNjlmZjM4NTQxNGNlNGQzMTU1ZTY5NTIzMmM4MGE5OGZiNWM5Y2RjODYzMWI3NmYzNjY5N2Q3Y2VhYTI2N2E1ZmE4NjM0NmZmYWFhMzIyYWU4NGNhM2YzZTc1MDAxOGNmY2Y2OGI1ZGNjOWM5MDEzMWQ0Nzc0YmJhMjUwZjI3ZjFkNDZjOGI4ODM0MTdjNzc3OTVkN2M1ZmZlZWNiZDhhZTA3OTFlZWM4NmI1ZGExMGI5MTFkNjljNjE4Y2Y0YzZmODg3ZTNjZDBhMjlhZjE4OTg4MDQwYjFkMGZmNzNmNDI2MTg3MmVmOGMyZDkwZjk4YWM3MDFiZGI0NmEzZjAxNmU5ZDMyMzY4NjliNGU3ZWY4MGQxMDlkMTY4NmQ0ZWQ3YTg2ODQyZTVmMjk5NzZkYWFmNjRkOTMxNjkwMTZkYWMyMTdhNDQyYWIyMmU0MTIxMzA4NzE2MTlhNmMzYzNkNmFkOWY0YjkwNDAwNGRiYWUyYTQzOThkNmQxMzFhYzVjNDExNmM0MjkzZDliNjI2MjU3NDUwNDIwZWRmZGQ3ZDliNzY2MTAyM2JhODNiNjQyOTk3OWRiM2U5NWFiYjk5NzkzNTFjY2Q3NGIyMGZiOTRiMjk0ZmU5OTQyNTIyYzZiODY5ZGUyMmFjOTA4YWQzMWViMjQ5MzM5Y2E5YjIxM2NhMWIwMmU5MGNkNGYwYmJiNTBhMTQ3MDM0MDc5NGU0ZmY5MTQ0NWJhZWJkN2IxOWQyMjM1NDQyZDc0ZmEyZTBjZjc3YTJlZTdiMWU5ZmY5MzkxNDExYjA5OWVmZjg5N2VmNGI2ZjNiODkwMjBlZTA0ZjdlNDAzZTM2NzQ5NTY3NmY3NWIyM2FmMWM4OGFjOTM5Mjc0MGFjM2FmMGM2NmViODY1NjJlY2JlNGFlMjYxNDM4MjhiNjQ4ZDU1YjhjNmVmOTk4YThlNTMzYmY4OTE2ZTc4OWYyNDNlNjBiY2Q3N2MyMmY4OTEwYTJiZmY5MWI1MTY1NDBlOWQzYTI2NWQxMDAyOTM1YzM4YjcyN2MxMmMzNTc3YmY2M2I0MmY2ODgyZjY3NGQ3ZDE0ZmYwM2UwMDA2MThiZWM5NWI3ZGQxMWNkZTg5NTgxMGE5YmY4MGY2YmFjYmVhMWY4ZTcxNGYxY2UwYmE2MWNkOGFmNzA2ZjBhNWZhMjJiNzgxZTA2YjU5NmUwYzRlNGEwYjFjOGQyNzVhNmZkODgxY2E4ZGUyMTE4MzBiNzA1YmFhYjYyZGJlNGMyN2Y3ZTk2NWIxODI4YzhjNGYyOTU4MzNiZGJiNDhjYzk1MTk5ZjM2ZDI3MWIwMzAzNTE1MWI5NGUxZDM1YWJkYWQxOWMwZDY1YzcwNzBlYTdjODUyZDkyYzMzYjM1YmY2ZTY0YWU2ZTQ4YzQ3N2M3YTAzNTNmYWNiZmQwZDE0ZGFlNzI0MDEzY2ZmZjA4ZGZhNzY5MTdkMjBjNzY3NDdkZjU3OTU3NjJmYjJlNmMzYzViODYyODdmMTg3ZjM4NGM4MGE0NzU0NTQyMTU0NzRjZGFhYjVkYmQzNjcxMWQwNjBlM2E3MGVhNjkyYjAzN2UyNTNmOWVmN2NhODM3ODRlNjA5MzVjMGU2OGUzNGMxZDkxNmRiNjIzZTQ5MjhkMjRmODYxNjVkM2EyOTI3YWNiMGQyMjg0NjM2YThlZWIzYjBiMTE1ODM2YTljMmUzNjI2NjUyMjBmZjk2NGMzMjVjNjZkYTY3ZjBkNzA2ZTcyODRmOGZiZGExMDI4YWRkNDdiYjgzNDZhZWEwMGM3ZTVkMjM1Y2E3NjUwYTFkYThlZWM0M2ZmMGQ1YWVjN2M4M2I0NTU3ZDA3NGUxZWZkYjQ1MTE2Nzc0YTA3ZjczYmI3ODYxMWFhZmUxODAyNTJmZWU3Mjk2MzFmZDkwYzM4ZTBjOGQyMjk5OTQ1OWNmOTU0NmJmMGU5NmQ1NmJkYmEzNDhjYWEwMThjOTJhOTFmNjEyNGRiYWJiNDRmNzY2ZmI5MjliOTMzNjMwOTc2YTdlM2RmNWJlZmUyODJmZTJlODM2OTcxYjk5NzIwMzM2YjY2MGYxMDM5NjIxYTVlMGJlZTRhN2VmOGIzZjAzNGZiY2FlYWYxNDM5Yjk1ODc5YzAzM2E1ODQ4ZjhhYTQ2YmE1Y2RhZmZiOGYyZjc4MDU5MzQxZmYwM2M2MWFlYTEwNWMwNjFkZThkYjViNGJiMWE5Y2Q0NDRjZDdhNmI4NjdkMTI4ZGFmNzQ5N2NiYjA5ZDVjNzhmMmFlYWJlNWY1MjU2NTAxY2YxMzBhMGZkMThmZDQ5OWZiYjBjNjliMzc3ZTUxMGViOGM4MTdjOTEzNzU0OGZlNGNjZDFjZDk2NDM4NDY2NmU3Mzk1NmM0OTIxNGY3ZTc0MjQ0ODc1YTg4MWMzNzhlNjg1OWQ2ZmVmZWZmZDgxYjZmNTg4NTY1MTRjYjE3Njc3OTM3MjcwYWQyNjUxNTFkMDFmNTAxZGFkZmVkYjUzMThmOTE0MzhmMzAzZTI5YzE4OGU2MjVhMTRkNWU5ZGI1ODhkODYxNTAzZWU5Nzg3MGIxZWNjYzkwN2ZiMmRiMzBiMDk2ZjI4NTRmNzhhNDc0NjI2YTA2MWJmZTcyMWI5NzIxNjAzNzRkMDM3NzY0MDYyZDVjOGI4NTU4YThmMzZiNmQyYjM4OWMzZDIyYWY1OTJjZjU1ZDAyMzhlMmQ1MjVlZTNlODMwM2JlMGNmNDMwODk5YzYxZGQ4NzRlYTIzZjk2MzQwOWZkZjYxZmU2NGU5MGJhZGM3ZmRhOWIzN2JiN2FkZGEwYzQxYTAyM2E1MDljODU1YmFkNWQzZjUwZjZjMDk0MGQ1OWE2NWJiMmMzNTI5OTM4ZjMzMDYxY2NlZThmM2UyNWI4M2Q0YTA1YTA0MGIwMzc1MTA2MzgwODliZjJmNmEwMGU1MjcyMTIxOGFhYjg1ZmQxNTExZDI5YjZkMzQ4OWJmNWY1MGZhZTVmMTgxMDA0OTQ1NzI1MzVlYmQyNWMyNjkzOWNlNWE4ODNlZGI4ZGE1ZWFjYzhkNGU4NjU4YmRjMGNkMDM0NDNlNjMxOTI0ZGJmOWVmY2Y4MmEzZDRhY2NjMGVjN2EwYmZhOTk2YmY3MWRiOGY4ZmUxNGQwZTk4OTA3MzU0NjE3MjMwNWZiMTJmZTY1MDg0ODg1ZDMyOGM2NzY4NjllMDI3YmU4NzNmMzMwYWY3YmE4NzUwZDdmNTg4MGVlNTU3NGFmOTc4MzAyYWNiOWY3ODRlZDRkYjdlOWQ1OWI2MmYxMGI2ZmUwZmVjZmVkODRmMDFkYWRlNzZmYTY1OTQ0ZmYwNWNjYmJkOWVlYjhlNjlmYzEzZjI2YjRiZjM5MjM1MzY3NTdhZWVmMzBmNjY3ZTQxMzg3NTIyNDVmZjU4OWRiY2MxOWNjMzc2MDA1ODI4YzgxNzUxOGU2YjExODI0ZWY4NWIwMjg2NjM0YTc1NmZmYTNkN2QzOGY2YTk3MzRiNDIwODQwMTc0NDM3YjQ5OTAyOTQ4Njk0OWJlZTY5NmU1OTk5ZGYwMWYyODZmZTk0NTY1MTJiNWYyMGZlYjZjZDEwYmRkNWM3NmIxNTE4YTdiYWFiYTQ0ZGMzNjQ3OGZkY2NmZGNjMmFmMTA3NTczNWIwZjY0MWY5Y2U1YzdlM2MwMjQyYzUzOWViNThiOWMxOWI1NGNiMjJhYzI1NDY2MDhiNTI1ZDgxMjdkYTM0NjgwMzhmYzYxMGY2OGFkNWRmOGJlMjdiYzQyYTY5ODlmMjk1YWEwY2ZhMDk0NTE5NWYyNjBjMTBiMzk3OTQzYzlkOGM5Yjk0NmY3NzYyMDk5MTE1OTkzNDIzYWQ0ZGZhNzEzMmVlMzhlZGI3MzQ5YTFiNmM1NzBiMTYwNzRmYjYyZDllODg3MzE4ZmNiNmQ0ZjVkNWZkMmNjNWQ5Yzg1OThmYjhhOWIxY2VhNjgzNzBkMTNlMmFhNGU2MjRkMWM2YzY3ZTAzMjE5MjgwMTRlMDFkNTViMjRlNTI0ZGQyY2NjN2VmMzg2NzJlNmFmMTZjZDMxY2Y2YTk2MTZmYTQzYTlhNTJjMzkwYjM5ZTI1MjU0YWQzMTE2OTU1OWUzZWFiNTZlYzQ0YTY1NTY0NzYyOWVkZDFhZmJmZTFlNmY4MDNlMzY4YTgxNzJiMDI4YWU2MTk2MGRmMGNhMDliZjcyNTZkODVkZGZmZmQyMGNjN2I3OWQzZjE2ZTdmMjBlNDFhMWU0NWZlMTQ1NzlmNTA0MmI1MDI0MGI1YTExZmI3NTVmNzZlMWUzNzgwNGI4ZmY5NmVkOWQzZTljODg0ODk4MzE2ZjFjMjY5ZjYzNjgwMTZiMzgxYmRlYjU4MjZkZDY4ZGYxZjZmNjdmN2FkODc5ZjgxM2UwODFlYWQ0NWFlMTk3ODQwNDEwYjg3MDhlNDI2NDI1MTk4MjFmNjcyYjk1YTY0NjI3NzEzOGJlYjVhNzRmNzk5ZGM4MWE1ZjkxOGZiZmEwNzM4YWI4YzdhMGIxMGNjYjk2Zjk0MDg2MjUyMzg4NGM3ZjdjMDc0Yjg5NWJlYzExZTlhYTVkZGFjMmRjMmJiM2RkYTg1ZTEyZGVkMmU2ZDIzYzZmOGVjNzkyYjkzYWZjOWQxY2JkMGQ5ZTNkMThiNTRkMTBkMzFiNWE0ODdkNDdjMGE3ODMwNGVhYTI0ZWJiYjQ3MjA4NTE4ZWYwMmE4OWZmYmJjMWE0MmI2ZDAzYzI4YmJmN2VkODBjNWE5NTExMmM4ZGQyZWI2NTY0ZTY1ZmZlMGM1ODU2M2RmMWU2MjJjMzlkNTUyMDAzNTExZjE0MTYwNmY4YWVmMDgwZjFjNGYwMjAwY2JhMTE0MDhiNDIyNGI2ZGMyYmQ2MGNmMmI0YTI5YjUwNGVmYzU4ZTFhZGFkZjc3OTZjNjE4OTQ5MzQzNDRiNWIzYjI0NThhODE5Nzg0NDEyNGVlNDdiYjBhYjMyNWFhZjNhNGY4ZGEzYWRjNjZhMzZiYjAyMDg2Njc0NzRjNGY2M2U1MDcyNjQ1MmI4MGY2ZmRkYjIwMzBlOGFjZTNkYTI1MzAyZTI2MGZlNmE2N2U2ZTViYTUwZGEwYWE3MGE0NTU3ZGI0OWQyOWI0ZTgxNjE2OGZiYmI4ZGI3NmI5N2UxMmU3MWEzZGEzOThkMmE4MGFiOTM2ZjU3ZGQ0ZTE3ODAwMTUwZTYxNGU2ZDJjODZlNTIwODZhNzE5MDFjOWRiNmE0OGE4MTFiZWVmYTdiNTZmNjBhYzhmNTFkMTA0NjZhMjE0OGM2YTk3ZmMwNWFhNjZkYWZkM2I2MjMxZjVhYWZmM2I5YmFlMTY5OTYxNmIxM2RjMzBjYmYzZTVkNDEwNzE5M2VlMTI5NzU3OTI2ODYwNDc0MjQ4NGRhNDcxNDZhNGE1Yzg1ZmQ5N2ZlMDllZjg1MGFiNzhlZTA0YzUyNTEyNTA2ZTU3NTg2MDlhMjBhYWMyMzg0Y2YzZTBjZDE4N2I1OTI4NjRiNDIzNzE5NmQ4YmFkZmVhNjY1ZjcwZjc1ZjQyNDhlMWM0MTgzOWEyODM1ZjljOGU0MjQxOTYyYjIwNTdkOGExOWNlNTBlMTFlMjNkZGQ3ZjVkMGQzZGZhYmM0NjlkMDMyNGRiMWIwZTJmMTU5OTlmMjM5NGExYmNhMGQzYmRkYmFlNTU5MDg2NzZkNDQ4MTc5NzU3Nzc1YzM5YzEzZmUxY2E1NTYwNGI0Yzc2MzRlZTE1Mjg0NTM1NmRiMDc4MzNiNDA5MmU0MjljN2QwMDBhMmY5NjEzMGNkYzRiZjY5YTQxMTUwOGQ2ZGUzZjljZTJjNmMzNzFhZDI1ZDg2MWExYjE1ZjNhNjU5MDk5MGE2MGE2NmFhYzU3MTI2MDM4ZGY1MzU2ZTYyYjRlMTk3ZWQzYTdlMDY4MTU5NmM0MTFmOTUxYzk3YmRjODQyNDdlZTY5MTljYWNhMjhiOGNkYWQ1NzA2Yjk5MDlkZDkyNDgyNzA4NTNmNTkwNTkwNGEyODQ5ZjRkNDA0MGYxNGFhNTljMjkyNzYzMTk5ODczNGZkNTA0YTA1NWJjZTE0MGM1ZjUwNjRlZDBiZmRiZDFlODg4MWQ3OTlhZDU5ZjhkODBiOTA2NGRkMGE2NGY5OTY0ZTZiZTcwNDdjMjkzMWVlYjMxYTc3N2U2MTQyN2UwNmMzZmVjYjhiZmM4Y2IyZTQ1YzEzNWNiYjBkYzIwYjRkNjk2MGZiNjNjNGQ1YTZmMmNlZTc0Mjg0M2YyYTY0MzFlMzM0NzY4ZTE5ODUwODM4YWI3NzQwMjM5NTEwMGQ4OGFkMDRmYjdiZGQ5Y2VkODMyZjZkMjljODJiNGE0NDM0MDY3YTViNmVkMmU1ZjljZDRkMWFjNzk0ODgwNDc5ZTE5MWYwMTBlMmU5OTNjZGEzNzhiYzAxODY0OTk0YmU4NDExZDI5MmJmMzE1NjZhNzFhMzEzZmYzMTkzOWQ1ZjVhOWExNzhjYTZkNzYxZTIyNTBiOTY4OWM1N2IyMDNhZjU5MjM5N2JiZWQ3MTI3ZjhjY2UzZDU0OGQ3Zjk1ZWY2ZjcwN2UyMDZmOTdjNzNlYWZmZTNjMDI2YmU4ZTYwYjg1NDg2NjliZWY4NDc5ZjRmYWRmODM2YjUxOGEzMjNiZjJlNDAwZWUzN2YzOTQyOWViZDYxZjVkMmQ5MjQ4MGQ2YTVhMmY3MDE1NDExZDMxM2FkMmQ5NzRlM2JhZjhjZTQ3M2ViZmFlZTU1ZWNiMDc4YWZmMmZmZTA3MmZmODIzMmMwOTExZmQ0M2YyOGYzMTlkOTQ3N2NkNmY5NmU0NjdkNmM2YzA5MTE0NmI0ZGQ3OWZkMzYyOGEwYzgzNWUxNGFlOTQ2MjY4ZjYxNzQwZTdhZTE2ZTRlYzA0OTZhMTM3NzYxOTMzN2I1N2E3MjI4MzkxZmM0MmYyYzMyMDdjNjA2MTY5MmEyNDE0NWVhN2Q3MmY3NTkyZjU4MTdiZjBhZDVkYmY4M2QxM2U4YzI5N2YzMTBjZWQ5YTg1NWRiMWYzMmMyY2FlNmJiMjNhN2U2ZTI0NDBiNTA2Mzg0MWYzNDY3NjJlYzk3Y2U1NGEwOTI1M2JhZDliYzc5MTc0YTM2Y2Q0NmFhOGFiOWJhNjQ1ZjBiYmZlNDAyNjg1NzMwMWU2ZDczNGU4NTQ2NTc1ZmE0YzBiYWZmNTk1MTdhMmVkM2UxYTU2MTY3N2Y1YWQwNTRlMTJkNDFmMTQwMDYwYmJmZDUxZDgxZTI0YjE3NWRkZDRmNGVmMmIzMTBlZmRhYjNmYTY2YjEwMGU4NjhmOTYyZGI2NzA2MDRmOThiY2U5ODdhYzNjY2JlZDBjYjYyM2NjOTUzYjRlZDc3ZTNjMjkxYTQ2MjE2NGM2NTE0ZmZhYTZlODI4NDdhZTg0OWRjYTNhZmE4YzY3YzliMDNiOTU4ZjAwNWFkNGZlZTg2NzViMmE2YzA2MGE3OTQ5M2I3MzY2YjM4YjYxZWNmMzlmYzZhYWI2NGVlMGExZDhjODc2NjE3NDRjNWU4N2VmZGNjZDRmNWNlOTU3NDZhODliYzMzMzNkMzJjNTgwZTkwMmZmMTc3NzFiYjljZDQzZjM2YmNhODBkZGY5ODc1Zjk2OGJkZmJlM2NjYzg3ZGJlZmQ0Y2E2MTUwZGU3NzhhZjFkYzNiMDNhY2U5Y2E0MTBiNjNmYmQ5MTZjZGU4ZmQ1YTAwMmViYzg1YWY2NDc5ZjU2NTJkN2UzZjhmOWZkMWUzNzNjY2M3NzFlYTdhZjRiODFmZDgyYTNhODc5NjQzN2U3OGUxNzE0ZWE4OTdhNmU0NGM4N2JjN2RlZmI5ZjUyNGRiNDMyOWY1YzU5ZmE0MzEzMTE1ODJiN2ExY2M2OWRjNGJmZTZjNTdmZTU2Njk4ZTZjYTI1NjFmOTA4ZmQxNGFmNjkzYTI1ZDBjZWM0Y2QxOWQxYWVjNGI3NWRjYWY1NmY3N2E0NjVhOWFmZjRlOGNiNGUzMWI1M2M2ODc0OWUzZThkY2U1Y2Q3NGViZWE3MjM5NjRkMjRlNzQzZTRjYjM2OWM2ZTNmNWI3ZjBjYzNmMWMxYzM5ZWVmYmFjNzJiNGZiOTc3NmU5NDFlOWY4MmI1ZDQ4ZGU0MDViNjhmNzcwYmEyY2RiZmQ3MTRlNTU4NDNkMWVkZWQ4YjhlNTU4ZDIxMGZhOGYyYjEwZWZiZGJkODhjMDBmZGRlNGY1MjY0OWU2YTNkZjEzOGFiYzE5NmQ5MDc3MGMxYjI2OGY5NmNmZTUyMDcwNzY4NzhmOWNhNDAwMTQ1MjZlN2FhZmI1ZGYwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDMwNjA3MGUxNTFkYTE4MjI1MmEzMDgyMjUyNjA2MGIyYTg2NDg4NmY3MGQwMTA5MTAwMjBlMzE4MjI1MTUzMDgyMjUxMTA2MDkyYTg2NDg4NmY3MGQwMTA3MDJhMDgyMjUwMjMwODIyNGZlMDIwMTAzMzEwZDMwMGIwNjA5NjA4NjQ4MDE2NTAzMDQwMjBhMzA4MTgzMDYwYjJhODY0ODg2ZjcwZDAxMDkxMDAxMDRhMDc0MDQ3MjMwNzAwMjAxMDEwNjA1MmEwMzA0MDEwMjMwNGYzMDBiMDYwOTYwODY0ODAxNjUwMzA0MDIwYTA0NDAwZTE2M2JmNjVkYjg2YzEwM2E4YTgwY2FkZjg5MGE3MTM2NzYyMzcyMzhiMjQ4Njg0MjA5YzUzNGZjMDExNmM0N2U3OGE2ZjA0ZjM1ODc4NjRlYTU1ZDMzZDc5YTJjNjEzZmY4ZGRmMGI2ODdjYjlkODFkZjk2ZTY3YjhmZWJiOTAyMDIwMTAxMTgwZjMyMzAzMjM2MzEzMjMyMzgzMDM2MzAzMDMwMzA1YWEwODIxNWZjMzA4MjE1ZjgzMDgyMDhmNWEwMDMwMjAxMDIwMjAxMDMzMDBiMDYwOTYwODY0ODAxNjUwMzA0MDMxMjMwNDgzMTE4MzAxNjA2MDM1NTA0MGEwYzBmNTM2ZjcyNjE2ZTY1MjA1MDUxNDMyMDQ0NjU2ZDZmMzEyYzMwMmEwNjAzNTUwNDAzMGMyMzUzNmY3MjYxNmU2NTIwNTA1MTQzMjA0NDY1NmQ2ZjIwNTI2ZjZmNzQyMDQzNDEyMDI4NGQ0YzJkNDQ1MzQxMmQzNjM1MjkzMDFlMTcwZDMyMzYzMDMxMzAzMTMwMzAzMDMwMzAzMDVhMTcwZDMzMzYzMDMxMzAzMTMwMzAzMDMwMzAzMDVhMzA0NDMxMTgzMDE2MDYwMzU1MDQwYTBjMGY1MzZmNzI2MTZlNjUyMDUwNTE0MzIwNDQ2NTZkNmYzMTI4MzAyNjA2MDM1NTA0MDMwYzFmNTM2ZjcyNjE2ZTY1MjA1MDUxNDMyMDQ0NjU2ZDZmMjA1NDUzNDEyMDI4NGQ0YzJkNDQ1MzQxMmQzNjM1MjkzMDgyMDdiMjMwMGIwNjA5NjA4NjQ4MDE2NTAzMDQwMzEyMDM4MjA3YTEwMDhjNThlOGJlZjgxMWVmOTQwYmQ3ZWQxNjAyMTAxOGQwNDcxODYyYzQ0ZjM2MGI5MTk1ZjgwNGI5MGZjN2JmYTg2N2JhMmFlNmQzMjdmNjM5ZDBlYTg5MDgyYzA4MzM0MjU5MzVlZTYwNjgyNmNkZjY5ZDg1ZWY4OTQ2ZGI1N2ZlOTEzMmY2NDg2YWZkZjgxODJkMGU4ZWFkMjI2MTFiZWYyNjBiMTg1NDcxYTIxMDU5NWUwYWVkN2Q1ZTdhZmY5MzM1ZDVlNzIyOGRlODM2NjFhMWQ3OTk0OWIwZTMwZDgxODc2YTdmZTE5NTlkZDY5NmEzMDY5NDdhNDVhMTA4MjVhZjA1MGE0NzkyYTYxYmFjYTQ5N2QxZWNhNTJmZGE2OGU5NDA0MGI0NmI5MTI1ODliN2QzNTQ4MTVlYjY2NWQ3NDU2ZTQ2MTIwNzg2YmRjMzZiNTcxZTQ1OTU0NzM0NTBlNmQ0NWQ4MzBlNjU3MmFlNTlkNjQxNGQ1OWYwZmJmMGJlODkxMmZmN2M5OGI2NGRiZGQ2Zjg0ZDg5MmI2Y2QzMGYwMTY4N2RkODRmMWJlYWJkNjllOGQ1NmE2YzY1ZjA4NzJlZGVlNzU5OGZjNGY5YTc4ZmZiMjdjOGE5ZjA2NGM2ZDBiMjhlNjQ2MzQ3YTUwNzA4YmFiMGQ1NDllNThiNmJjNjVmOTY4MTQ1MTdmYTRmYjYyOTY2MWZlNTdhNTNhMTFmOWQ2ZmQ5MzBjNmM3ZGMzMjhlYWU3NDFhYjU3YjQ1MmEzZTVmYzI2MDE1MWMxMmIzNTM3NjIwNWE4ZmYwMzgzYWRjZDFjNjc2MGMyNTJmZGYzMDEwMTVkNjcyNDdjY2FiNTk5OGE1ZWFlODFmMWI5MjNkNDMwOTJiN2IyNTdkYzlhZTI5ZDFmMzUwMTEyY2Y1OWVmMTBiMWFiYjY1M2Q0MDk1MGM0ZjMzMzg5MzM2MDkwNDIzMzVkODdkODU5ZWJlOTI3MjhjMTkwYjQxMDc1YjllOWY0YWY0NDUzY2YzNjE5NTlmNTc5MDUwNzJjNGQwMmQyNTRjODI0YmRlZTQ3M2JkYzI0MjJkMjM1MDZlOGZkMzhjZWI1MDg1OWQwMTRmYTYwODIzM2JjNTU0NGZjYzkxNThlYTg5ODk4YmZiMWRhMTA2ZTU3MjFkODk3MTJiMzIyZDc5NDE5NTU3MmNjNTEyZmYyY2ZjMWExMWZlZGJhYzc4N2MxODIxNzgzYzdmMzkzZTk1ZGZmNTZiOTdmZTllZDgyYzkwZWU4ZWVkZWExYmRlYmVjMTc3N2Y0YTFiMTc2Y2FlMjBkNzBiOTEyYTc0Yzk2NzA3NTNmN2IzZDc2ZDE4MGU5NmEyMzJjNzVjMjMyZjJhOWMwMDFhYjc3ODhjYWUxZWQzYzc2YmI5MDQ0YTBkMDQ3MDY5MzFlNWFlZDFlNWI2MTBjMmJmMGNkNGE4ZWE3YWNiODZmNWMwMDZjZmFiOGRjOTM5MTljNmRjODViODhkYzcwMDI0Y2QyMGNhYjZlZmFjNGI2YWJiNGNkYzI4YmU1YjM0MmJjOTIxZjYxZDE4NDlkNmJlOTdkOTM5NzZiMjZjMTIzMThiNDNlMTg0ZGFkZGVlY2VlOGQzMDFmOWFkMzI2ZTVjNjExY2U1NGFiOGU2ZDI1ODRiYzU4ZDc4YzNmOTVjZmZlOWE0ZjM3ZThiNDY0ZmI0NDFiZGJkZjA4ZWM4MDE3OWY2N2VlMGUwODEyOGQ4YzExOTNmODFkNzQ3MmMzYzk4NmJjYjY0OWNmZmMyNzMxYjk2MmZmNWMyODU2YjUxMDk4M2VjMWYxNTQ4ODk2ZTkwYzhhNTBlNjNlMjI1N2UxNmRhODkzZmZmM2E3ZjQ5ZWI3ZTUyMDZjM2Y5NWNhZTM5ZWNjYzI0NjdhOTUxNzY4YzMyMmE1NjQ3NzJlMjAzOGM0ZDZlNmQ0YmQ4ZTcyMDJkMTFhNjJlYmFmOGRjNmJjMThlZDgzNmUyYmU1YzZjOWI5MDMwMWE1OThiOWQ2M2ZiM2UxMzVkODljM2NiMzVhYTNjZmE5MWI4ZDg3YjdiN2JiYWMxMGI2NWRlM2RkYTVjOGI1MDM0NzdlM2VjNDUwNjU2MDM1YTExZmI3NGNlNmQ2OTA5OWQ4NWEzZDIxYWJlNjVmYTk2ODNkYTNlNTk0MjQ4NDI2ZmIyYTE0MzZkMGI3MjQ3ZjIxOWQyOWZjY2U3MDA1NWI1NzU0ZWZkMzFlZjAwNDFjMWY4ZmNhNzc2ZWUwY2ZjY2UzNGI3OTc3NTI0ODhlMDUzNmJiYzAzMTBiZGFlNzI5MmRjMzQ4YjU2MzM0MjUyZTBlNTQ5NzY0MDlmYmQzOGM4YWJkYzNkMGZmMWI0YWM5Y2E5MmIzM2QyZGFlN2I1YTQ2MjhhZmIyODJhMjVlODc4MTA2YTY0MWJmZjdmYjIxOTY0Njg2ZGRhNjYwMWFjZTk4NzE2Yjc3NDE2NmIyOTk0OWEyMDUxMzFkZDI2OWVhNTNjMzQxYmI5OWI2MTc5ZTgzZDU5ODBkMDU5OTM1MWMyODdhNjk4ODkxY2Q4ZWQ5NGRkN2MyYzY1NDEwM2FiMjUwMDA0YzBlMTRiZDA3YWVlYjEzODQxYjA5NThjMDUxYzA5ZjZjMGM2MWI3MWZiNDBkOWI2MWI5MDczMTg3OGE5MzlhZWFiYjE4N2FkOGQ5MzU4MDVhOTU3ODI3OTI0ZGI5YTdmZGQ5MWM5ZmU1NGRjMGZlNjQzZTI5YzM0YTU0ODNlMWJhN2E2MzVhN2ExNDg2YmNiYWEzZTFmYWNkMGRkYzNjZDQwOGRiZTlkMTVjOGQxYjEzNjEyMjlkNGZiNjU0NTQxYWYwZTk3Yjg3NjM0OTJmZjU2OTZjYzgwMzQ0NmQ0ZjZiMDA1NjFlY2RlZGE0NWYwNjM2NjY4MzBlZjA5OTc1MTE2N2RmZTVjZTM1MjA3NDM2OGQyNjQ4ZWUwMDdmODE4MjQ2YzEyMjQ5NzQ3OGMwNzQ3ODM2NTVlYTA1YWUyNmQ2ZDZlZmY1MjExOTRhMzdiZjBjOWY4NjE5NjJlNzdjZGJjMjYxMTcxNWI2ZmU2NjFjYzgwOTAwMWJjMjg0Y2U5ZTU5YTBiOTQ0ODBkNDNlYzViZDg1YWQ4M2Q2ZWQ0NWQ4NWVkMWU4NjA0ZjI1YTM5ZDQ5MWQ0MmVjMjZhMTBkNzEyN2Y0MTdmOGFkZjJiOTIzNWY1NjU5YWU2MmM2NWMzYWU1MGQ3YjFiMjdlZDUyNzE3NGRiNmY5OGM0NzQ0YTlkODZjN2FjOTkwYTUzZDY2YTc0ODMwNTY0NmZlYjU2NDU1MjlkNWEyZGNkNjVjNGY0ODRjMjFmNGYxOTJiZTNmNzRiNTBiNDJjYTU3MzU1MTExY2Q1ZGM3YjA5YmEwYTBhOWQwYjdhOTNhN2U5NzNmY2Y5ODJlZmE4ODQwZjFjODU1YjA3NWY1ZDJhYjA2NWFhNjk0NTZlNjA1OGZhMjY0ZTUwODRmZjY4NDgwZjE1YWExMjA4ZWZkYzlmZGU5Zjc0NDdhMDZiNGUxYTU0MDQzMTI3MzU5NmI4YzY1YjhmZDRkNTk4Yjk0NzE0YTYxMWE0Yzg5NTIzMjBiZTE2NjUzZTM2NWY4OTNlZDkxZDM4OWE2NmJhZjgzZTY0NjVkNDZhODBkMDM4NzYyODViNjViOTNmNjg4OTkwNmQ1MTMxMzJlNDEyNGI4MWQ4ZGY1ODQ1ZWVlMDYzYTBlYmY1ZGYzYmMyMzdjMGI1OGE4NTk2ZjJiNDI1NDcxZWUyZjBlNWM2M2ZiNGIwYTgwMDM5MDJkYWI4ZjM5MGRiOTgxMzMwMjEzMzU1NmI2ODJkOGE3NDIzYTQ1MDM4NDg2YjI3MWE4YTk5YzZiOTE0ODVlODg1YmNhZGI3N2MzMGUyM2UwNWZmYWQ2Mzc2ZTZiZDU1YWU3ZWEyOTA3NWY2ZGQ3Y2ZhMDU5NTZlODM3NmM3ZTlkMGZhYjMzODNkMDYyYjExMjUxN2FmYjRiYTEyODU0MGQyYjg2NWI2NTNiMmM0ZjZhMmQ2NDA5NWIyYjQ5Mjg0ZGEzZTE1MzhhMzg0OTAwYTljMzBhNjFkMTJiMDM2ZmU3NzcxZjViMWE2NTlkZmEyMzRlMGQ0YTJkNWZmNTY0ZWQwYmFjYTgxZWIzYzBjNjZhYjU5NTU5Njk4ZDMyOGY2NmNlODU5MzBjYTZhM2E5NTc4ZjIwYjY4OTg2ZjYwYTZmOWE3MGYyNjQwNTc1NzkwZjRkOTcwMGY0MzBlNTBiYmQ0ZjVmNmJmZGE1MmMxYzkxZTFjNDJmOGVhY2I4MWYyNTExMTc0NGJhZDgxNjEzNzE1ZTE4ZGMyMGU3YmM1M2VhZjk5Y2I1Y2VjNWZlOThjNmRiY2ZhODkyYmQyMzAxMDk1ZTEwZGEzZmIyMmE2NDc0M2E3YjU2MjRjNzY5ZWMwMWVkYmU5YmEzYjA5N2M4OGQ0MTU1YjcyODM0OTY5OGEwMTBjZTczODY2OWI5NjE5ODIzNzdkMWRiY2MxYmRkZWQyM2JmMTM0YTNkNDgxYzE5ZGM5MDgyODM5OGFmZDE2MjIzYTNlOWYyZjQ5NWY1OGVkZTNjYWI4ODQzNTFjZmUzNjZkYmEwNGRkMDYzNzJlYWUwNjgzNzM2NzI5OWUzMDE5YzEwMWU1YmI3ZWQyYjk1M2MyMDlmNjUyNjU1NTkyMmI4ZGE0MTlkZjIwOWUzMDEzNjEwODVhYTk3ZjUzOTM5NjNlMjY5NWM5OWNiMWVjZDA1YmY2NDE5ZTA0NWU4N2Q3NjgxNzYzZDdlYTkxNDQ2NmI5NmY4ZDY4YTg4ZWU2OGM0MDk0MTAxYzc0NGFlMGY4YjM0MTMzNzlkYmEwZDg1NmY5NTc1YTE0Yzc5YmM2MTEwMDMzNjZhMTUwYTc0ODkxMGExZjM5OWM0MzdlOGI2NGRjNGM3OGFmY2MwNWFmYTZiYjk2MWY1MzlmODI1MDdhYmI5YzFkZDJhZTQxZThjNjUzOTVlNGZkNDJmMzkyNzdiNzJlZTBiZTliYWYzNTIxZDE4ZDE3ZWQ1MGU1NjIwZGRiOWMwMjFjMTI1MzRlMzA5ZGU3YWNmMTliZWY1NzUyZTBmNGY4NGQzYzc4YmZlNzMzMTU5ZjZhZWJlY2NjZTE5OGYzMTY5NjE0ZDVhMmUwNzZkZDFmMjhmZmNhYmE2Y2IzN2IxNjZhMzc4MzA3NjMwMGMwNjAzNTUxZDEzMDEwMWZmMDQwMjMwMDAzMDBlMDYwMzU1MWQwZjAxMDFmZjA0MDQwMzAyMDc4MDMwMWQwNjAzNTUxZDBlMDQxNjA0MTQwYWZiYzQxNWZlNGQzNWQ5ZmQxOWU1M2IxNWViMjY4NjVhNDAwMzBiMzAxZjA2MDM1NTFkMjMwNDE4MzAxNjgwMTRiZmM0MDc1NGE3MzlmYjc0ZTllNzk4ZTFmYmEyYWE2Y2JkZmQ0MTMxMzAxNjA2MDM1NTFkMjUwMTAxZmYwNDBjMzAwYTA2MDgyYjA2MDEwNTA1MDcwMzA4MzAwYjA2MDk2MDg2NDgwMTY1MDMwNDAzMTIwMzgyMGNlZTAwOTcyN2U3NjY1NmU3NTU5MzQ5Yjg5MjY1ZTM2MTM1NDE3YmI0ZTQ1ZTdmMDBkZDJiNGJiOTJlMWYwMDZmOTgzOTBhMzgwYzBiMzM4YWViMjllNzkwNzFjOWRkNmZhMjk0ODliNmNjOWUzYmE3OWRhYmVkNDQ3YTMzNjZmMWVlOWE2Y2NkNDdlMGJiMmE5NjlmMzJkOThiMWJlY2E0N2MzZmFlMzljNTE5MjRhNWVlMjAwZDc3Y2YyOWIwNGFiMjY4NTMwNDcwZTA0NTkxMGU1NDlmZmMyYjUyOTFjMjE1NmU5MGM2ODAzZmEwY2I2NjYyOTI1ZjNjNGNkOGMxZDE4N2I3M2M5ZmMwOGZlZGMzOTEzMmNkZDdhMzViYTIwNTEyYWY2OWJmMWFiNjBiYTk5YmJjODQ0YWYxYmYxYWI3ZmI3M2I5Yjg1NWFkYTc4MjY0YTA4ZmZkMjM1OWFhZGVlNGVlYTExMTQwMTk2OTYxMDdjMjRhNzQwMGFjYzYxYWZiZGJjNTA5NGNmMDUxZGVjZGM4ZWIwNmIyZGU5ODNlNjViOGIxNzNlMWQ3M2IwNmZjNDQwNDU0ZTFjMDFhM2I0YzE0NjdkOTZiODk3YjdmYjU5NjM5OTQzYWNmMmYxNmJlMTI3YzgwZThjMDgyYmM0MDRmZjMyMDU0NWVhNjM2M2YzOWVlMmIwYjEyMGFjNmRhMTViNTVhZDFkMDY4YmFkYjkyNTViMzhmMGRkM2ViMDVmMWExOGM0YzQ4MjMwMzFlNGU5ZmZiZjc0YWM4MjZmNDVjNjAzMWNlZTA0NjljMmUxOWVkMjg3ODgxZjQwZWI1YmZmYmIxNjk1OGQ1ZDNkZTYzYjQyYWEwYmJjMzVkMTk0NTM3YjA1MTMzYTU3YTliMTA5NTA1YWI5ZDQwZGQ1ODljYWEzZWM4YzY3MTc2ODQ5YTRmOGMyZjkyZmViNzYwNjcxMWViYjk0MjIyNDNiZDM5NTlkMThkN2FiYmM1NDM5Y2ZmZDczNzM2NzQ1NjYwMzU0MjcyM2FkNjlkODQxMjQwNzUzNzFjNDY0NjljNjg4NzNjYTk0NGI0ODViZmFiNjcxYmI0MjZiZjZlODhjNzNlOTdiODMxOWY0NmY2MjE3NzFhNDgyZDE5ODRiNTkzMWU2NmJmNzk1NWJkMDkyZWEwZGRkMDExZTZjMDEzNGY4MzM1YzdiMzIxN2UwNjNmNTI2MjM4OGE0ZTYwNDMzM2FiYjcxZTNjMTJkYzIxODNkMGRhMTU0OTdlY2QxOTA4NTMxNDU2MDgwZmM5Yjk4ZjBkMTJhOWI4ZTFhMWZmNzczZDg1YTgxMjBlNDlmNGI0YzI2ZGI2ZWZiYjQzZDBmNDlhNjE4NzVlYzBjNmMzN2M4N2RlNmY1ZWU2ODJiYTgzODQ1ZjBhMmU1Mjg5NWYwNjAxNTE3OTJmNGFhZWM4OTlkYTZiNzA2ZDY1ZjUwOWQzYWZkYWJjYzAzODc2M2E5YzhiZmMzNWQwNWExMDE2ZDlmMTFiZDBiN2UxNzQyY2YzY2JkNGNmODVkNGNiYWM5ZTVlYTJmZDVhZmQ5MmU5ZDY5NWM0YWE5MzQ4YTFjNzU3NTBjZjA4MjdkNzJhMzIxNWU4YjNmYjQ2MWYyOTYxZDhhM2JkMmZkYmI2Y2IyOThjMjk3MjExNzQwYzYzMjgxZTBiZTg5ZjI1MmY4NmZiYjIzMDFmYzZjYWY2NzA2MzZmMDZkYmQwZDk0ZTVhMjdhN2Q5YWIyNWI5MTQzNmRkYTI2MWI2Mjg0Mzk3ZmQ3ZDMyYWI1YWUzZjlkNDEzM2E4NjMwZTQwYzE3NDMxNTQ0YjdjODU2MDEyYjQ3ODg4ZjhkODNhM2Y4ZDViOGFlMTlmNDY2YWRkZTMzYzM2YzY0N2ZhMjY2ODVkMjRiNjNkOGRhOTFiNTM5Y2VhY2MxZmZiMzMzYjE1NmU1MDY1MDZlM2NmN2I2NTUyYzQzODU5NjBiZTlhMzU2YTJlMTg4ZjM2YWNjOGQyNmRiYTU3NDVmZDYwN2U4NTY5OWJiNGVkMjhkZDc2YTY1MjFjZmM4YTFlMDZjNTZhZTYxZjk2MmM0YWZkMmY5NDgwMWNhMzYwMThlMzg2ZTg0Yzg2NjIzNTdkMDJhM2E5ZTk1MmQ5YzJiZmMxMWQ2OGFhN2FjOTM1NTc3YjQ5NTRkZDAwYjYxNjlmYjM1MzU4MmZkZjRlMWYzYzQ3NTJmMTg1NjI2ODlmYzU5MjlkMGEwNDQ5YTFkMjk1Zjc5YmIzNjdlMmM2ODZkNGM3YTFkNDYyYWQ1ZGMyNTkwNDkzNjdhNDhkZDM2ZThkNzQ0MzZiYjEyY2YzYjFiNzFkMzI5MzBiNGZiM2RjYjZhOWZmZjIxZmRkZWMxMzY2MTM5NGI3ZWFjOWNmZDc5MGQxOWRjZWMyZTE3ZmEwYmRmZjhkNDQ0YzdiZWU1MDhjZmJhODRjYTY4YzA5ZWJlNGJiYTg0MGQyNTk0YTQ2NDRkNTVjODY3N2M2N2VlNDU2OTg0MmM0MDFlZDRhZTg3MmRkNWIzMTQxMmQ1ZDRiZDBlMGEzNzVmNmVjZDAzZWM3MDQzMjMzM2U5OTVjMzJhZDUxMjVhM2E2NjY0M2UyNTc5OTA2OGYwY2IxNzAxZjg1MGQwMWJkYjVhOGYzZDFhMmFhZGZmZTA3YTM0MzM2NDU3Zjc0NTkyMTViMTZjNmQzN2ZmZDA4ZDMyZWMxOWIyNGUxMWM0MDkyNjM1NjUzYmNkM2RkNGI5NjgxMjk4YjI5NTg3MTc0NmQ3OGNiOGI1ZmEyMzU2YTc3YmY0N2I3ODg0ZjJmNTgwMGE0NDU0Zjc5MmZkMjM1NTM0Y2FjMWIyNTc2NWE3OTgwNDdmN2QyNmQ4Y2Q1NTIwOGU3ZmNkNzVkMDkzNWVhMGVkMDIzNjI5MDAyNGJhNTVhOGM2ZDU5ZjQyZjI3OTIwNDI2NDczNTVjNTRlYjEwM2EwOGIzNzNkYzQzZmRhZTQ1NTUxNzE1MDVlNDg1NjVlYjhkYjBhOGIwY2EyNWNkZmQ3MTJlY2RhOTQyYTU1Mjc3Y2M5ZGZlMmJkNTlhMTlhZjM5ZjMwNjRiODI3ZDc1ZGFmOGEyNGQzZTBmZDFhOGMwNTUyNWYwOTZiZWNmZDkyMGM5ZmFmMGY1ZmM5MDcxYjM3ZmYyN2UyNGMxNjQ0YmRiNDZhMzcxODlmODAwZDk3YmFkNGRkMGI4ZjdiY2Y4ZjRlNTU4OGVkY2YwOTYyNTExMDZkYzE0NzQxZWQ3NDgzNGE4NWFlMmY3ZTQ1NzgyZjkyNDdmYjM5NmE3MWZhNmFmOTA0NWZjYWM3ZDFjNmI2NTZhM2JhYWQ5NDkxNDMwOGEyYTdkOGJiMTYxNzllNDQyNDJlN2RkYmI2MDBmMGRlYjJhZWNjZDQ3NGUxZTM1NTU5MDA0ZjllNGQwYWVkZjUyNzhmZGUzZTM4ZjIyNjM5ZmJiOGYwYWFjZjJhMzkxNzE2OTRiN2M2YTg1YzM1OGI2YThmMmQ1MGMyMGNkMGMyNjZmYmQ5OGMzMDA0MzhjMDk3ZWExZDEwMmVjM2I1OTYwOTFlNTU1NWRiZjgwYjIxZmE4ZWE1YjU2MDcxMTc2NTliNzIyYzAwZjM0ZmQxMzlkOTZmMTI3NDRjOWEyZGE5MTgyMThiMDk5ZjkzYjZjYWRlY2IzYWY3YjU2NDNjMWQ5MTQ0Yzc0MzQwNTQzODQ0MGNhYThhYWI3NjQxODczMjJjNDNiOGVmYzU1NTMwNWQ1OWY5YmRmZmM5ODNkZmIyNTg5YmZkODdlYzExM2FlOTRkMGQ3Yzc3NjVjNzg5ODYwOWJiMjY2ZjI5YzI2NmQ4MmYyM2JiYzQwMWZjMGQ0YWMwMjdmNmMxMWUwN2Y5Mzc1OWVlZDFhMWEyYTVjZjZkYzM5NTQ5N2FkZTg4YTA0YmQwOGQzMDExM2I3ZDlmNDljMTk1OWI2NDIyMTY5MjgwM2ZhYjIzZWJkZjk1NDFhOGZlMzA5MjIzZWY5ZDRhMjUxNTIzN2MzNTkzNTJiNmUwN2ZhMTQzMzdhY2M4NThiNTI1MjU0MDM1YjI4MWIzYWY1MGNjZjBkMjQ1Y2FlMGQ0MWQ3MThhNWQ0NzgzMjI3MmI2ZWE2NzRmNjI4MWJjZjk1YmQ0ZjNhYWM1YjRiZGY2NzBmMGY0OWRjOTljZjliODgxYmVhMGY0YWMzNDIxZGZjZmQ5NWNlMGY1NWM2N2MwNTI0MzZmMTdlODZlYmYzNTNkZDcwNzJkZDY4NTA2MzU5MTk5ZmQzMmI2YTc0ZWVlMTU4YTBiZjMwODM2YmNjNWQyZjBhYmU3YmZjZTBmMGY2MWFlNjY5N2UxMmUxYzI5NmE4MDI0YmZiZDk0MDJkYTg1NmZmYWJiMzZlNDQzZGVmMjA0YmIwNTJkMTdhZGFhZmNiMjUyZWEwOWRjNTc2MDA2ZmU1ZDNkZTQ0MTA4ZGUwNGEwYjZhMzFlYTU1OGU5M2NmNGY1NGEyZmU5ZWQ0YjM2NTQ5OGRlNzFlOWIyNGM0ZWU5ZjcxZTEzYTZkNTMyY2VhOWY0ZDk5MTNmZmY4YTliMTFiYjY5MzQ2Yzc5MmY2MDkxMzM5NjI4N2YxNmNhMmVlYzM5MjQ3MDE0MGRkNGJhNjhmNjRlNjk1NDkwOTVkMTVmYjg3MjViYzE2MmI1ODcyNzMxMDkwMmY4OTdmYzhhMTUwN2NlOTQyMDcxM2NlYjQ3ZTFjM2VhYzAwZmNiNjNlZDU5Y2RiNDVhNzhmMzg4MGQxODQ3NWMzYzQ5ZGNlNzU1MmI0YzUwNmRhYzllMWM5OWNmY2Q0YWY0MWM5MzM2OTVkMDcwYWVjZGQ0OWU1ZTdkNGY3N2Y1NTBlYTliOTZkNWY3ODEzZTVhMDAyM2NhN2I4NGVjOTdiZDIyYmFmMGU4OGUxYjI4MWE1ZDZlOGIxYzhlYzgxOWJkZmU5NGY5OGFiMjA0NTM2MDUxYWFjMDM1OWJiNDMwYmYyOTM1YzViZjk1MzdkYTM0YTM5OGYwYjM3YTI3MjM4MzBhNzMwMjM0ODBiM2I2MzJkMDEzM2I2MTlkZGNiZDZjMWE3ZWQwMWEyNTVkNzYzMWRhYjUxMjU2NTFjNWQ4ZmIxNDVhYmY1ZWM3YzdmY2Y3OTRkM2I5YjMxMDFmMjUyY2YxZjQ2OWQxYWUyYjYyMWFmNDU3ZDBlMTg1NDFjZjE1OWI1YTA4MzQ2YTY0OGM3MjBkYjlkY2FmM2NmMTM0OWNhNmU2MTdhZmE3MTYxMzE5M2YzNTQyOGZjM2Y1YzNjNDVkY2ZlMzA2NTFmN2JlNWFjYWJkNTUxZTgzYTJkYmJiZWViMmFhMGYwMTljMmZhMmJhMWI3MWNhNjkwYjlhYzE4YTk3NzVkZjg3N2Y0MWExNThjYjYxY2VkNTZkNjI3OTFiNGQzYjMwMWVjYjk0ZmI2ODg5NTA3NTg3NDM5YTkzYTA3NzYyYTAxZTdlMTNjZGJmOTFlMTk3YzZiMzI3YmJlNjJlMDhiZDg0NzNiYjg4NWY0MTNkMGM3YTMzOWVjYjBkNjA4MTkyMDkyOGU0ODExNzZhZmI4OWI5ZTQ4ZGRkMDZjM2IxNzZkNDVlNjNiZTA5OTdmYmRhNDdkNGE0YTA3ZDkxNTIyODY0NTBlMmZjMWJmNmYxNWNhYWI4MWIwODRhZGUwNDNhYTBhNzZiNjYyNGI0MjhiMzljY2U5ZmRiMjM3NjQ4MzBhY2Q2YmQ0OTA2MTk2MjllMjA1ZGYzNmZlMzU2YjA5Mzk4NDBhMWY5YTAzMDljYmFmOTcyZDI4NzYyMjNmZWRkOGE1NWJiM2ZlNThhMjkzNjFmMjg1ZWRhYTRlMDdjYzI3ZjA3NmNmYjcyNjM0NGYxY2E5ZDA1NDMwNjJjMmVmYTJhMzY5ZDhjMThlOTlkNjZmZjI1NjgzNTg1ZjliM2IxZDhhNzNiNTEwMDYxYzBjMGNkNDE2Yjg4YjMyYWZkMmVlZjE4ZmU2MDViODFlMmFhZjBlMTExNWE4OTg1ODc3NzAwMWQxZjJkZjVkNzVlMzkyOGRjZjkxYTU0YTUzMDFlODU2MjU0YjZmNThiMDYyYTdiNDg0ZjFiNjA5MmQzZmE0ZDRmNGI2NTczMTg0NmFjMjAzNjNlMGUxNDQ3N2Q2NjU4YjliNjBiZWI2MzliZTdhNzhkOWJhOTBkZTZlYjg2ZGRlMWYwZjczNTQ0ODc5YTVkMWUyOTc5Y2VhMGE4NzE2MjZhZWJhMmJjMjE5N2Y4Y2JjZWFiZmM5MzBmMDYzMzZjYjkyNDU1YTQ1MmMyZmM4MDZiNzQ4ZTUwNTg4NTRmOGQxYjk3OWM2OTkwYTEzNTBiYzhmZDRlMDhiOTcyMTE5NTMwOGU2ZmJjNWJjYjI4NGU3NzNmYTI3YWExM2M2OGVjZWRhYjAwZDAxNmI1YTI3NDM5ZjU1MzVlZmNjYjA5MmY5MTEwYmRlM2Y1YTQ1NjFiNDMyOTE2OGVhOWM1NGM4ZTFlMWI5NzI5ZGRkNGE4MTE2OTMzZjkwMzk1ODhjYjVmYTI0N2ZlMGRmM2I0M2EzNGIyMDZkMzMxNzdhZjM4YzdmYTQxMjg2ZTJjNjU5ZGQwMTNlNWE5YWNhNTEwZTAyZWFiMmU3MDg0MmU2NzcwMmVhNDNiZGUwY2EyZDBjNDA3Nzk3ZjBjNWQxODMxOGJmZmFlNzQyMjU0MjQ4MjYxMTRlMzBkMmVhYzExODdiOTZlYzZmYzk5NTA1N2VhZGRkNDgwNTFiYTU4YjY3ZjhhOWVmZDgxNjRmNGUxYThiYjIzOTcxMWVkNzMyMTQxMjhjODU4NDJkNTcwZjE3MGQ0YWZmZjJhOWM0NmM0N2RmMTcyNDViNTJlMzllMTA1YjRmM2E4ZDJlMjZjOTg5YjJjMmJkNmJjODYwZTUzNzFhNjU3M2Q0NWIwNjFiZGE0Y2QzYmZiNDZjZTE0N2ZhOGU4M2U2MTY4NGUwNGNjYWJjMzQxYTBiODljNmZkNDlmNmYwYzM2M2UyYWM4ZGU0MGU3ZGZkYjhmM2RkNzhmYjhkNWQ2OGNmMzFhN2YzZmIwNDE3MjdjNjkzYjU0ODBkN2UyY2M5MDYxNThhMjkxNmMwNWE3MGQ2MzJiMzU1YjJjZDU1ZmQzZjVjM2ZlMDZlNWY1ODQwNGUyYjNkODdlZjIxYzVkNjJhOGFhY2M5Y2NjNmRhNDI0NDlmMTM3OTRjMjU2M2FkOWIyMjhkOWI5ZTg0Yjg3ZjM2YmVmZWI4YmI4ZTIzYWIwNzZlY2RmZjgxZGQ4MTZkMzc3MjgwMDA3ZTBkNGM2YTY2NTliYTk1MzM4MGIwM2NjOTg2MDM2ZDA1MDY1M2ZjZmU0MzZlNjg5MjQ0OTYzZmVmYjk2MGM3ZDFlZTAzZTc1ZTU2NjVhY2ZmOTJlN2ZmMjA2ZDRiZWU1ZTAyYmY2ZjJkNDQ3ODQ0Yzc2Y2M3MmNmNzlhN2FlNmI4YTdkOGY0NjY3NzE3ODM1Y2Y2MDQ0NWI0NTIwODdlYWVkODA0MjMyNjUzNTQwNTgwNDk1NGJmYzk4NTYyMjBmNjg5YTZmZjFhMDFkNWJlZTk5YjQzODhiYzI2ODE3Nzc4YjU3ZWFlYzgyZWFjMDQwNjkyZGMxMmRlZDhkMGE3NDIxOTY0ZjQwNWIwN2YxNTlkNmVhYmNhYWZjY2Y3NTc2ZGNhZDYwOGE5ZDU5NTk4ZjA5NjU3NTI3MzljNzdkZmE5NDQ5NjQ2ZDRmZWRjMTI2YTljOWU2NjM5MmU3MTY2ZjhmYjFlMjViZjUyOTM4MTM2ZmM2ZDc5MGEwODc0YzJmOWZkYzkyMjZkYjc2ZjNlMDBlNGIyMzhlZjVhNDA4MTY2NzE0MjZiODUxZmQ5YzQwYWRmYjgyYmI5ZmNmYWU2MTI2MDJmZDViNjI1OTRjMTJlY2RjN2Q3OTk0Y2MwMTI5Y2ZhNWMyNTg5NTc5YjNhYjgwMmI1ODdjZWYwNjFhOWQ3NWRhY2QwNTZlNmMxNDU2MGUyNjA1YWUwYmUwM2IyNzgzMGQ3N2MzNWU3MmViMzRiYTJlYzc4ZjYxMTAyOTk4OTVkNWZmMThiMDdkMDgwZGU3MTM4OWM2MDdkNWU0ZDAyMmVjODBjNzk0ZjU3ZmQxZmMyZGU5MzRmYTUzMWE4OTFkNTRmOTc3NjFkODYyZTY0MTU0YzllODk1Yzk0MzRlZWM5NTRiY2U3MDdiNDBjNDllOWNmZGNmNDIyNzAwOGU4NDJjODViYzNkMTFiZmIyNTE4ZWJjZjA5ZjlhYWVjMGYzYmZhNGNmOWM2MzhkMjY5MDA5ZjBlZTFkNWQ0NTg1MjYwNTJkYzg1ZGY0ZTczOWFiMWMzZTBhZGZlYmQxZWU2ZGIxNDI3YjllZWI5MWNiOWE4YTEwN2M1ZTRjYjVhZmRmMjY0OTk5YzFkODcwNzA5MWQ3MjRkMmUxNWI2ZWQxNDM2YWRhMGU3MGY1NGRlNGE1OGQ5MDMxYjY3YTdjYTBiZjExNDkyN2VjNDY0OGFhN2M1ZjMyMWFhNThmZWNhYWJkOTE2ZmRjZTBlNTRjOTM1NWYwODc2ZDI4NzAwMTdkYjNlYjA1NjMyZTI2NzI5NWY1NmYzZjk5YTRmODg5MjkyYWFiYTMxZDJiNDZjNjc1YWQ2MTg1YTYxNjA5ZmYxMTI1MmY2MjdhYWFiMGMxMjI1ZDY4OTM5Y2EwYTlkZGZhNGY1NTZhZTJmNjA2MjE2NTg0OWVhYmYzZmJmYzBkMzk0MDU5Nzc4YjhlZThmYjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDIwYTEzMTgyMTJhMzE4MjBlNjIzMDgyMGU1ZTAyMDEwMTMwNGQzMDQ4MzExODMwMTYwNjAzNTUwNDBhMGMwZjUzNmY3MjYxNmU2NTIwNTA1MTQzMjA0NDY1NmQ2ZjMxMmMzMDJhMDYwMzU1MDQwMzBjMjM1MzZmNzI2MTZlNjUyMDUwNTE0MzIwNDQ2NTZkNmYyMDUyNmY2Zjc0MjA0MzQxMjAyODRkNGMyZDQ0NTM0MTJkMzYzNTI5MDIwMTAzMzAwYjA2MDk2MDg2NDgwMTY1MDMwNDAyMGFhMDgxZmUzMDFhMDYwOTJhODY0ODg2ZjcwZDAxMDkwMzMxMGQwNjBiMmE4NjQ4ODZmNzBkMDEwOTEwMDEwNDMwMjkwNjA5MmE4NjQ4ODZmNzBkMDEwOTM0MzExYzMwMWEzMDBiMDYwOTYwODY0ODAxNjUwMzA0MDIwYWExMGIwNjA5NjA4NjQ4MDE2NTAzMDQwMzEyMzA0ZjA2MDkyYTg2NDg4NmY3MGQwMTA5MDQzMTQyMDQ0MDkwZGVjZGNiZmE2NjU4NGI2ZTcwZjU4Yzc0NTY1N2RiZjRjYzFmYTFhNzgyNTk0N2M2NmNjYzA3ZGVlOWQwNDQ2MGU0ZTM3NTAyYzNjMjYzYmNiYWJjZTkwNDNjZWZkOGYxZGY1MjhiZTZlY2UwYWI0YTY4NzBlMWIzNDhhYjJhMzA2NDA2MGIyYTg2NDg4NmY3MGQwMTA5MTAwMjJmMzE1NTMwNTMzMDUxMzA0ZjMwMGIwNjA5NjA4NjQ4MDE2NTAzMDQwMjBhMDQ0MDI4OTczMjgxMGRiZmExNjkwMDg0ZTg1MzY4MWU0YTAwMDQxMTU2NzZjOGY0ZDM5YmQ4NzcyMmU0MjhjNjc5NTgxYjkyNzg4MzQ0NTEyNmRhNTEzYjM2YjQ3N2QwNmU5YWU5Zjc5OGI4YWEyOGM0MWNhMDlhZjJmMjg0NWM0MTM2MzAwYjA2MDk2MDg2NDgwMTY1MDMwNDAzMTIwNDgyMGNlZDUxM2I0MDI0YTBlYTJmMDVlMmY0YzBhNTNlMzg0N2RhMWIzYWY1YzExMmNhMDE2ZjAwYzZmMGVjYTg2YjAzYmQxNzNkMTRjNDdkNzQ1NTQxOWNmNzAwMzhkNzgwM2I5OTFmN2Q2YzcyZDRhM2Y1ZTUzYTQ0OGY3M2FjNTg0MzUwODkwMzEwNjIyNjI4NWJjYjA1ZWRjNzE1NmMyNzJhZjJkMmUwNmEzMmNjODcyNDdjOTE3NjNjNjRjZWRmY2JkMjIwMGRjNGQ5NjQ2YTFhNzQzZThjYTQ4ZDMxYjkxNmVlYjVlYzc1YWFiMDAxNjM5OTI5OWM0ZGU1N2E2YjhiNjExZmFhMjJlMDJjNjA0ZjkzM2U3ODBhNzBkZDJlODJmMzg4NmY4MDgwNjQ1ZWE4ZDA0NTI5MzI3NDA5MTU0YjQ1MWI2MjMyMjM0NWJlOWExZGE5NDE2MGVmNmRkNWI5ZTU5MDlhNTE1MWVlZjNlNTY0ODg0Y2U2MzA0MDUwMjA3ZDA1NGE4NzNmOWIzNTRlZWUxMzBmMWNhYzM1ZDYxZWUxNDZjMzM3MTdlOTFmNjQxMjAxODEzOGQ2ZDA2Njc1ZTg2YThmZThkMzNmOGJlODQ3ZjU4MjA0YzUwYzJlZGQwZGJiYjUzZTI3MmUyYzYwM2JiZTliZmJhNzUyNDYzZjFmMWU2ZGQ4OTcxOWI1ZTcxZjE4NGVhZWM2MWM1ZmFlNDQ1MjBmNGJlYzIxMmEzYzQxNDcxYzFjNTgzODJmZjZkYTM3NzlkOWI3NTcxZmM3YjI3ZTlkZTRiOTFiNWJkYTJjNmVjYWRhMDZmMDE5MzczMjc0MzRjNTI0YjI5YzdlYTMyYTkzODQ0NzEwOWFlZGVlNzM2YzM1YWEwYWEzZmU1M2E3NDdiYmVhMDI4NTQxZDExYmNhYTc5NGUxMWEzNmU2MDUwN2RiYzQ1MzRhMGVmNjczMGIxMjA1MjcyYWZkNTFhMjE1NDBkYjZiZTNhYjVlNzU4MTJhNTgwN2U4NGU2YWQxMTVjMGRhM2Q5NWI0ODU0ZjFmNTc4YTZjYWVhNmRlN2M5MzRkYTAyN2EwMjBmZmEwYzUzMDFhNTRmMTAwM2E5MmJlNzdiYmI4ZjZkNzA2ODM1MTVhY2YyMzg0MmVlODk2YzAwNWZlNWMwNDEwNGE2MzEyMTBhNjg5NDUyMmY1NWE3MDRjYWFhY2Y5MzAzYTk0YTBjNjhhNjM5NjQxMTJiOWYyZDlmZTUxOTg5YzFmYjBhYjFmNzQ3N2Y5OTFkYWQ0ZTA3ZjA0YTAyZmFlMTNhOTZhMzExYzgzZGUwNWRhNTU3NTY2YzBlOTNmZDA5MWI1ZTVlNTk3NzY2MGQwMzg1ODhiYTQ1OTdkNWFjNTFmNWExMTc0NjhhYzg1ZGE1YTkyY2YxZDk4ZTJhZTY3ZjdlZDc5MjY1Yzg1MzJkNTFkM2JmMmI4NTZmNzhkZDMzZWVmZjQxZjk2NDQ1MTc1NzZmMDQyZGYxOTI1YTJkNWIxZDgxMGY1YThjYzgwMWNmNGQxYmE3Yjk5YTE4NzBiMzU4ODU0ZThjMjAzYjVjZTFjMjMwNWYzYjJkYzJhNGIyZTM3ZGUzZDJlNGM1MWUyZTAyMTM0YmM3OTQwYTU5MGQzNDNjYzZlMWZmZjEzZGYyMjkxNzhlNDUxZTAxMTY1NGZmN2MxYWQ0MjZiYjA3N2NkNmJmYjg2NjViYzk4MWI1OTE4YmU4ZmIzMmYzZDhkZjVlZmRkMTRjY2UzYTI0ODRhMjc0Y2I4NTY0MmE0Yjg4MTAzYjlkOGRhMjM1YjNhZjgyNmIyZmNkNjRhM2ExODEwZGExM2IwYmE5YmVjZTdjNzExZTE2YTk2MzM0NWY2ZGExYjAxMWYwYzdkY2EyNWVkMGU5NTA2NDcwODY3MTM1ZDBiN2RiNTI4MTFmOTkzYjYyNWI1OTM4MGIyNmI3YzNlZjJjZDEyMTNlMzgyOWE3Yzc2ZWU2NjVjZjk3MGIxOTYyYTJiMTZjY2JmZmIyMGZhMGFlNWQyZWMzMDBhZDEyMzc1M2U1MDk5ODlhYmE2MTc1YjE2OWMyMDk4MzdmYmY3NmVmOGFjZDU2OTk5NTRmYmI1NzkwY2EzOWJiNGU4NGQwM2U2YWQzNDk2MWQxNjJkZDA2MzhjMzZhZTk2YjYxYjgxNjVjZmZlOWQxZTRmZDNjYjVjNzMxYTExMzAzNTJkYWE1M2QyOGQwN2YwZjY3NTcxNTU3MzQ5MWJkMzY5ZThmZGRlZThjNmQyZWIzNDhmZWMyYTcxNWZmOTYxODZkN2MzZjU4NmM5OTlmYjg2NzE4MThhZGE5OTI2MzMwMjZhZmVjZDk2ODkxNzljMThkODM0ODQxNmVlYjI2OWJhZjQ1YmUxYWRlYjJjMzkxYjAyMDQ4ZTA5MTdkYTA2YmRiOTgzMTlkZTMwNzczNTBhNjA0YzAzYTlhNGIzZjFkMTQ2ZjY4ZDZlYTQxYjE2Yjg5ZDM0ZGFhZTJhMzExMjI1OWExMjg3MjgwMTdkMWVlNjg2ZjQxMmMyYTFjOThjOWRmMjhiMTE2Yjc1YzBhYjk1MDgyN2QzZTA5ZjMxNmMyYzc3ZDRiNzY0OWFlNTUxYjI4YzM2N2UxODk0ODg2ODgwZTQ0Njk1MjdjOWU1ODQxMjg5YjdlMGM2OWVlMjEwNDQ2MjNmNmEzY2M0ZmIwZGQzNDdjZGI2NzYzY2ZjMmMwYWY0MDgyMTI5ZTQzMjcwMGExMzQ2ZWE1NzkxNWZkNTNmZjVhNmI2M2UyYzMwNzUwMWUzODEyMzNiYTRmMmRmNWI1NmJjZWY0YmRiODkwMTRjMGY5ZDY4ZjU5OTE1MmQ5NzFmZDNhZWZhNWI2YjMwNDg2OGE0M2IxYzdmOThjNDMzYmVhYzQ0ZDYyOTNhYTUyZDJkNDM0YzQyNWE0MTljZWQ3NGI2ODJiODQ3YzUwMzg0ZmVhNTA3Mjc5OTRmYTkwNDIyNDNiMzMxMmIyY2IzZWFiNTc0NDUzN2M3YmI0NjgzMDhhYTFjZWU3ZTM3MDM2OTYzMWNhNWI0NmQ3MWM4ZDFjOTMyMWUyMmVmMzg5NTdlOTBiMjM0OTk3MWIzZWY1ZmU4NjM5OTVhNDhmZjYzODEyMjYwOTk5MmI0OTQxOTgyODUyMGU5MWI1MzJkOGJkMmJlNjQwMTdiOWUxMTk0OTdiYTJmZTdiNzE1NGEyYWMwNWI5YTdkNWZkOTBiNzQwMzg2MGY5ZDY1MjAyMzRiNmM5ZDMwNWFhNDAyNGQ3MGE1YjNjMjk2MzY3M2I4MWY5ODU3Y2FkMDY1ZjNhZjEzZjZhZTg4YzNmNDk3ZTVmN2RmNmFmODQ4ZTJmNzVjMGM0MjJiMjFkNjhmOWUxNTkyZDg3ZWUwYWNkYjBhMDEzNWZjODJiYzcyMzhlY2MwOWMxZTAzNzI1MGI4Yzk1MjQ0MmFhNDc3MDNkZDZiZjhjNDBiY2M3YjAzZGU4NTNiZmRmOTc5MDQ0M2Y5MjI4MGU3OGI4NWZlNTA2NmZlN2NiNWY5ZGVlYWI4NWNjNzM3ZDBhMzU5ZjJmNjgzNjAyOTNkNGZkOGE2YjExYTM1ZmY3MjFmNTFhMjY3YWYzMjRjOGU0MzRiMjE4NWQwZjQwNTY5MTBhODdmZDM1NGYyZjEzMWJhMmVkYjc4MDdhNjJmOWY4NmFhZjkwMjNlOTc4YzAyNDdmYmEyM2E4MGQzNzM3MzNkMDIxZjJiNTJkMzU1ZjhlMzIxMzFmNDFhNTc5ZGRmNTFmYzdiN2ZkMzkyNzY0ODhjNjgyYTQ3NGQ0OTIzNDlkY2Y4YzE3ZGRlN2ZjNDNiNTFhMTA4MmE2OTAyOGZhZjBmNDhkMGNhYzRjMWMzOTQwZjg1MWZjZWE5ODZlNjUyMjg5Y2M0ZDk5ZGRjN2Y1NmVlZTNkZGNjZDkyN2NjMzQyZjI5NTU4YjkzNmQyZGZmYjc5NTU0NTA0ZWM1ZWEwMjM4ODNmM2IwMjg3MDgwMGJiOTg4NGQyMDIwZGIwYTRlM2MyY2ZiOGQ0MzlkMDMzZmFhNTE3ZDcyMzNmNDE5ZTY0NWJiYjNkZGIwZDdkZjIxMDc1N2MzMzVhYmU5ZGY2YmY5NmEyNTJhYTY5ZjRiMGJmNjI1NTVlZWJmMGNhZmMxMmY3ZGRlN2I0MzM1NjJlMGU5OWVkYWYzMzU4ZTIzMTMwZWVjNGI2Njc0MTNhMTJmNjBkMjZjNTUyMDU5MDBlYjcxNGVhMGYyMjk4ODg0YTc4OTM0ZDIwZDNlMWU0ODQzYWFjNDU3ZDA3NTBkODA5MzZiOWEwZDc1MzBkNWU1MjcxNWFmMTlmNjAyM2U5MDVlMzhlNGEzMmVkYjZlMDA4NzIyMTQ5MmQzYTA5NDQ0OGQ2ZTE2YzE2YWEzM2M1M2FhMmUzNDg5NjE5YWFlMzE1ZjI0ZWZlYTU3M2NiNmI0NTE3NTkzMWM0MWJiYjdmYTBlMWQ0ZGFlMjYzMzAwYzA4Yzc2OWU5NWQ4MDIzODc3YTY2ZTYxMTNkYTFmMjJlMGFkM2RkMWE5ZDA4MDc2MGRkNjg1N2U4NzYwZjFmOTdjZmQxMzQ0MjMyM2NmNDZlMDY2NWE5NTU4ZTE4YTAyYmE5ZmVlM2EwMWU3NjViMDVjMjQzYmZhMTE5YWYxNTQ2MmEyN2ZmMzI3YTU2MzFhOWE1YjJjNjVjYWUxYWFmM2EwMWFhZGJlNDUwZWIyNzdmMDQzYjg2MWVmYzQ0OGI3MzBiZDQ4MzM0MWQ5NmE0NzFiMmM3NzUyZTFjZjgyYzhiMzhlM2RiNDA0MWE1OTllOGNhYTkzMzI0NzE5YzdlZGU5NzEwOGMwYjFhMzYzZjdkYjVkZGE5YjkwMjU2YjIzMWJjODViMWNiYjhiZjkwM2Y0M2EyM2Q2MTUzNzQzMzViNzM3OGVkODM4NGZmZGRhZTRjODQ0YTRkMTM2MDU2OGU3NDczNDVmN2UwMWQ4ZTk1MDYxMmYyNDMyYzEzODE3NTFmMDZhN2RiY2E2NTVkZjAzNDRhZDgyNTc5NmFiNmU2YTM2OTcxNzQ5NjA1OTgzZjYxOGNiMjk1M2NjNjJlMDU5N2Y1N2RlN2Y3Zjg0OThhODJhN2FhYzU0MjkzMjBhYzg0Y2ExZDgwNzY4MTk2YTIzMDNmYTk1MGQ2NzkwNmJhMjQzNjhiY2IyMDdiZTc2MzM4YzQ5OTk5OGZmOTU0YjM1MWExOTdkY2Q1OTdmN2QxMGI5OTY3OGFmZmY0NGYxNWRlODQ1OTc1OTQwNWQ5ODhiZGFlMWIyYTNlZTg3MjU0MDA4ZmI2OGI0NTM0NzE0Y2QxYzk5YmRlZGQ0NmRjZGI0Y2UxODQ2NjdiMmYzMjcxOWI1MmZlYzAyYzhmNzE3ZThjMzI3MWM0NTlhMTFhMDQxZDMyYjRiYjU1ZGJmNzQ5NDk0MzkxZmZkYTU1YTFlOWZlMzQ4ZjhmNGYwZDAwMGY1YmU5YTM0NTc4NGZhZjE1ZDRkZmMyNjY5NzQzNTdmODA4MzdhMThkMDZmMDc0OTc3NDhjZjg1YTQ5NTIxMWI5YTU2NjA2ZjY1N2VhMDIxNWViM2RmNjIxMGRmNDhlNzUwZjAyM2Y4N2E1MjczYjM3MmU1YTYxMThiZjFkM2MyMTE1MDkwNjc4NjQ5ZmIwZjBiYTRiMTNhMDM2YzUzNWEwMGQwZWVkMDYxOTZlZjYyZjUzY2EwNjdhMTc5Njk5YmE0NDkzMDQ4MDM4NzYyOWNiMjQ0NzBjYjY5ZjY5NmNmYzAyODFiMDUwMGExNzU4MTQ5NTU5ODk4OGU4MDRiYzU5MzY1NmNiNDhkYzY5OGI5ZTkzYmU4Y2UwNjVlMjI5OWMwNzBiMzI3NjQ1ZDczNzRiYTNkZWIzOTMyMGZjZTIyMjgzMTRlYTUzOWM2YjI0Y2IzOTkxNjgxNGQ3YzYyNTE3YzIyMDI4NmY3MjVmM2FjOTVjODgwYTRmYmU2NmQxZWY2OWYyYjNlYjAxNGE2NDVkMThjNDViYjliNjhhNjk3OGNlZjdiY2QyOWM5OWMyNDY0MDc3MjE3NDExYjc2ZGJhNzEyZTU4ZDdmOGQ0ODU0NTM3NzllMTYwNmIyMzExZDA3OTEzNjA5ZmUxYjUyMTBiYWFmYzA0Yzc1NmU4ZGRhOTcxMmVlNWM1OGNkNjI1Yjk5MzlmZDcyOWFhZDAyMDFlNTE1M2Q1NGM2ZGNjY2UxYTdiNzI0OWRjZDI3MjYzNGY2OWVhYTE0N2I2NWYxZTUzMTNiZjFmOThmMDM2NjlkM2FlYmVkZjkxMTc1ODk2NGJlNDk4Zjg3YjNmYjllZjMwMWZhNWFhOWRjYzgxNDAxYTBiYzNkYjc0ZjA5NTI1MWY4MGM0NjQ5NTA1YTE2YzhhYzhjOTQyN2VkYzU0ZDMyM2ZjNjUwNTJlZDJhNjU1YTUzZGI3MDdlMjQ1NjQ2ODIzZjNmOTE0ZWQ0ZTU4ODAyZGViZTkyNmQ2YTFmZTFmOGEwZjM2ODNkYTA0NTFjYWJkNjYxMjQyY2E5YzE3ZjJjNGZhMTBjZjQyNTZiNzZlNTMyZGVjNzhkYmM2NGNjYzk0ZTFjNTVkY2E5MTg0NDE2MTk0ODZkMmZhZDU5ZjNkOWIyN2IxYTRiODE3M2IyOGY2ZGExMDJiMmMxM2NhMGFkZGQ1YmE2ZjVkNzY5NGZhNTJhMDVmZTU2NmYwMjhmNzBmY2JhMDJjMGRjNzJkNzk0MzFkNzY3ZjVhZjBhN2U1MTljMjk1Zjc5NGZmMmQxYmNkZTcwNGRiY2I3NjkwZWQ0NmFmNzgyZDIzNTg0MzRmYWRkZmQ5YTNhMjhiYmRkMTZiZTZiMTU2NDI2N2U4MWEwZjgzODVhZWFiNjBlOGQzMmY1NzFmY2Q3Mzk1ZDM4YmQzOTkyMTAxN2FkZGI5MDBjMjE2ZjNkOWIwMDUyZGFmYjFhMzQ4NjhmYzBhYTBhYTE2YjBkZWU1NTkyZjMwODg5OGYwNjBlMGUwYjNjNTE4YWI3NzY5Mzk0OTdjNmIxNDcyNmI0NjlhMjcwYzdmNzUzMmY3ZGM3N2FiYzlmMzU0NmJmYmQyZTc4ZjhmMGYxMjMxMjcyNDgxZDA1ZDI5YzVhY2IwNDkwZGMzY2Q0ODhjOGNlYzJhMTZlN2Q1MGFiMzg3ZTk2N2Q2OGQyMGEyY2VjNjkxMWU3YzY1NTBmZTUyYWRmZWNiOTY2YzY5OTE0OWE4ZGNlOTAwOTkxOTdhNDEzZTIyNGFkNDJmZDA1ODNjNjUxNTJjN2U3NDQ4N2QzODc0ZDVhZjA1OTRkYzlkYjJmMzQ3NGM1NTA3YTFhZjRhYzgzMjg4NzVjMzUwMzk2NmU0OTExZGE4OTY4ZmU4YTVkY2QwZmVjYWMzZTBlMzYxYWQwNTRmNTQ4OTBhYWUxYmFlOTU0NzY2NWQyMzRjYWViNTE5MTYyMTE4MzIyYzVjOWU3Yzc4OGEwMzNlYjllODExY2JiZTQ5YTk2OWFiNDBhZGE1NzU3NWE3ZWViYWM3MWE4YjQzNWEwOGU3NDI0NDM1MmUzM2FlZGFiNTY1NzI1NGE1NTNmYmEyZTdkMTdmNjQyNDBhNzJmNWEwM2NiY2VhZmYyMWM1NjM4MjRiYzk1YTJiN2Y3ZWEwYmYxMGE4NTYzNmFhNjZkMDNhNjNhYWM5NTZjMjM1M2JjZTYwYzg4ZTc5YWQ5YzFkZDAwMTlkMjk4MDAxNmMzMDk3ZTRjNzM1YTVlMDdhYjczZjUyNGEwNWM5YzAyZjlkNmNkMjViYWM1OTc5YWE1NTY0M2E3ODg3MjJiMDMzYzZhYmIxODQ1YzM0NzMyZGRiZTE1YmVmNjU1ZTY0NTQzMjQ0NWY4YTY5NzhlOWVkZGQ4YTg5NjIzNGQ4OWY3ZmViZTJhYTc2N2QzYjFiMTljODU1NTBlZjViOWM5MjYzNTE0MTA4YzU4YjVkNjg1ZWViODQ0MDhmNzZhOWViYzcyYTc3YjJlYTRhNDVkNzAyMWU4OTdiNzk5ZWViZDJlOTM1NGYzZmM4MDU4NzY0YjRlODQxYWEwOWU1ZjE0OTk2NDgwZmNlNzRkYzAwNmNiMzI1ZmE1ZWJlNThmNmRiNWY0NDdkMmVmNWFlZjM1MmU2ZmFlMjE2ZjNiZmE2M2Q4NTg5NmRjYzNlMTI0MTkzZGNkYzRkNWJhNzZiMzJiMzgzNWY0Y2Y0OGU4ZTgxZGUyZmFhNzU1YWRjNzAyMTRiODA2MjgwYjllNTAwMTlmYTczZWZlN2FmZmIyNjdkN2Y4NWI2OTM0NGI4NGQ4Y2I0YjkxNGVmZDZjMDg5ZjA2ZWEyZGIzNTliYTFlNTlkNWY1MDViNzJlOTc1Nzk0NjJkNDZmNzhhNDU0YjZiMGIyMDhiYjczMWQwNDNhMGMyMGM0YmU1OWJjOWVjZDZhMjY3ODM3ZTZlMzk2MDNlNWNiMTg4NjQ1NDZmNWY1NjEyNDdhYjQwNzNmZWM5ZWI2NjRmYzU1ZWE2MGJhNjZjZmVlODQzZTVmM2I2NWFiNzNmN2VkNzcxNTUwOTEyNjg2ZDkxMTM1MGNiYWM5ODVlYjU5MjYyOThiZjk5ZDFjM2IwZTdjM2JhZmYyZTdjYzgyMjRhNWIwMmY0Mzc3ZjMyOWM5NmE3ZjYyZWUwNmFjMmJhNjQzMGM3NWZlNDY4NTlkZWJlZDI3MzAzOTU5ODU5YWE1M2E4OWI3ZDdlY2YyZjkyMzM5NGY3M2JkYzgwZmE1ZGZmYTAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAyMDcwZTE1MWIxZjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD4gPj4KZW5kb2JqCjExIDAgb2JqCjw8IC9UaXRsZSAoU09SQU5FIFBPU1QtUVVBTlRVTSBQREYgU0lHTkFUVVJFIERFTU8pIC9Qcm9kdWNlciAoc29yYW5lLXhtbCBQUUMgUERGIERlbW8gR2VuZXJhdG9yKSAvQ3JlYXRpb25EYXRlIChEOjIwMjYxMjI4MDYwMDAwWikgPj4KZW5kb2JqCnhyZWYKMCAxMgowMDAwMDAwMDAwIDY1NTM1IGYgCjAwMDAwMDAwMTUgMDAwMDAgbiAKMDAwMDAwMDA4MCAwMDAwMCBuIAowMDAwMDAwMTM3IDAwMDAwIG4gCjAwMDAwMDAyOTkgMDAwMDAgbiAKMDAwMDAwMDM0OCAwMDAwMCBuIAowMDAwMDAwNDY1IDAwMDAwIG4gCjAwMDAwMDM0OTMgMDAwMDAgbiAKMDAwMDAwMzU2MyAwMDAwMCBuIAowMDAwMDAzNjM4IDAwMDAwIG4gCjAwMDAwMDM3MDYgMDAwMDAgbiAKMDAwMDA1MjAwMyAwMDAwMCBuIAp0cmFpbGVyCjw8IC9TaXplIDEyIC9Sb290IDEgMCBSIC9JbmZvIDExIDAgUiA+PgpzdGFydHhyZWYKNTIxNTMKJSVFT0YK";
const SAMPLE_PQC_MLDSA65_ROOT_DER_BASE64 = "MIIV5zCCCOSgAwIBAgIBATALBglghkgBZQMEAxIwSDEYMBYGA1UECgwPU29yYW5lIFBRQyBEZW1vMSwwKgYDVQQDDCNTb3JhbmUgUFFDIERlbW8gUm9vdCBDQSAoTUwtRFNBLTY1KTAeFw0yNjAxMDEwMDAwMDBaFw0zNjAxMDEwMDAwMDBaMEgxGDAWBgNVBAoMD1NvcmFuZSBQUUMgRGVtbzEsMCoGA1UEAwwjU29yYW5lIFBRQyBEZW1vIFJvb3QgQ0EgKE1MLURTQS02NSkwggeyMAsGCWCGSAFlAwQDEgOCB6EADMFtX02UcLWQxQl2+x0DIao3ARR7iYstl5ZNC/djIiGiLUbh9CQJFr79mQXS264FVxIZvYJh/90lHiMYPM6RE6x1+w1k+2/DpWTERIIMvp7N86hbMq9amxjfF3iUwCH/3JKrGN+g1Zug2aYgs/+K5n+D/5cqKo/i5oZolQNjrDcfc9iOEKZddXD+Tql4SGeRn7IJoPeuQS3AVrNBji2UIEh85+WArI/75zj1RU0vVUX5Xkj1leRENxXbyHxoFq0U+Fqh02imRMhPIm6v+yczABJoc7LPacl8lMPilfW+NLEKcWc7zyMLWg7PCa8nXC6kozgVp/ASVIQsyJmsCWbdO2P2y/a24PG2Jc92b+ilEptIUFSqyuSspcWP+x1QJTFSh4Hdxf6kdBu1jjBrPy0S5CYiAuQanQLNi3Op7PO2I6Fb64ABROikdV7SYLxQgTGbnW8bbgYnjWpvtLtySivttBPPd+Y1RjfIN6WtSAje5WBy78Sati2zmRp5q7eFD5fTK/AsuH6BojMjUrJmGYo2pthUayxN7IbzDwJnDSxqZygeqeRTnhjkzO+/c0uTO2oGW83OdNhvivQM6SuwAHJmydKGjIwZJlZ8uRmqiso6Xhvvw5QGSf7nk/6cugiI4LmJKTE5tQAgd5+10XyBXe7njWHK/OA7HzG8sPprLsSCKXA98z92fCvIXleuyyzgJVfScDxx3gptnJ/ySzqQLy6Uf+0i64YsTTkp0eWr14Z4xLUCcd4da51yLzykjO953VKx+6bcYwumEIjtlXB0By+ZjYP4kX0NhPd/isftiXVOwfyCO6CXPUGxeYoQlwlwlMKdWUCe2LUCnXfS/Z018i0NjvGE3F3FfaMovc6HkiC/Bh2ao0TIts1PZs85s+YiBoDgINnpOX4wXhiiJ4kvCEnMM54ehh4VHfvuDVYSjGHJY/Z3N+eNJpy2AMJPoHMT7YCR2yqa3UyGQd/krGM9pLqHC7XvwUjKra1HAua4v/+y7e9itvDkT4bDvlEFpRB1G6j3NyDxjjPWSUF+aeWOTdxIcikTfezFD/u6fXBkq7UKbOmTcnngXnxaGSgoRZfigwyIW62MWpDcN5eHqHt4Ak66GKjBuiXOXnEvgw9JNb7E8ARgy2FrGQ9CtEUH/oLwRsIE/wUA29deLfi5wOG35zpcpHn/1Tglx1ZTuLhIRtFI9QjWH7iDvOQ+LyDvRDqIb2bn7zW9XXyJGC61jgHQ1SrSIOHWAPTCumGqSp2XhFi+VwbG13EFAzipmqxCYaTAQSwHXMGWb3w62cenb0WBp4zDC5pJzisWRTZ0IMxSRu/JRT2SE2YYmLV5g7kDzRM2I0n4Wvesd1dAnYVvmNzng1jrR5nLha7rewMJPWh0WWfL/diD8YOqUogF83ryRyiJ4MpNrf37cicuDTQ0QlYWUzCgXuK2DK9KYeIDcL8TiNa45Dou+kQGcKn+VuKAXKAHkQfbWdTC34IRR/oyJlW4eo069ZRLcF/y8mHgz4mSP7pJ9oFpp9asrfumXT/xvT3X9sfXUZtHMuHQDTxi8R5drkvUBc4kckOCPpZnWwL0AJD417WVUKV4nq36HrHoc9MWEfKFiLSjYYb8JitzAooQUpJ6xLHxntj01Opfm9plJuAEicumuMyzifW3Ib1v6SYwzneeXpARIqUrXkSp2LZbHaCE9w/w5/Qwr+ncrR4KaXS4FfDLm3VE1Yych49OHl19d6Pz/jxkTMybPAS/d+5gf4a0swRLjsht7P1gDU+PLbPIflGsjDOOZJ+wxF//Ki9i4H1Fe3xweDQZfcK+sNAWWI2JKFeYOUxO5LfafGcVMuf3RgaVa94PmDldxttCrO6LmyIYvTF0ReIOdX4GvAA5lGZ2Laiw4V+Yzmq24sRu6/ErHP1bkdD+/+U67kDYtJpEDmjdHutlCNkF4XowUn0s/HHuAK51ecpoI2IKVA1QTJHmd6ZkvGG606zGrILbqCVn/vX9R44pGvMemooHFTIRCZD3te3QYtXjAfDJeB02pYWgQ0rJ5HPayuY9pGtF0S+2hsLq+a+xMfULYHcq0/E+GAKWBap4jXI4WVN+NbYA82L42O2I5/aRi0VbpbV4xsImFK5aPMGY5N9SCSb7I/tTtJ4aRzUNk+o4Tat4gwgGKLH/dtbC7KItBhVa87j6UJejgIYDRiNQWROFYX55tL069GTzBuV9Wx2Cf4pZwYbxhDnA3tvN38PfZfQi3eViPnXQ8T8UKl0cUuG8pA4DAQciBFboqUbvzO9+Cgo7QgJfnzDezDfpI7qrDwHqvxspL1IXwg1bXrV1J4jvOAEpn0jXHgDJsOeWLXF2Do3CZYjXIoftRHIGJ9x0ff6WkNk1N2zTLzTv8Rih5E+cDr77TdnhZWdZ9VKK+ThQKggB00HUIhpBDNKVmpL/DUORlTd2O4HKRi04W9B/fvx1Y5khw+dm8QUFf8nApa6yp8F1j4IXW+ACKR/+pKxZfgDo+7b6/Wuy0j27ZVqtZlyGI9mJ9RVyblsHKwiHhd7GnhvbSKeLNKTd9eKHmGQk7UmT6e60LfG3XskOUGByyBgqtSXLWtaSfr/Poty7JRHROhC5UeFnTmH1uhWjYzBhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBS/xAdUpzn7dOnnmOH7oqpsvf1BMTAfBgNVHSMEGDAWgBS/xAdUpzn7dOnnmOH7oqpsvf1BMTALBglghkgBZQMEAxIDggzuAFeAxKY9Ts/u+tu0+YLj8sADmz/VdWQlt23tf461wBbK/Xeore6fYoZBB+uAC4svw0Oqbme5tJXXyP325wjYD0BENOlzkrfr3v7r7wVyfByBvkqPo+7rJc9YDZ5CCy9Zbj7IvvRZdKXBLo068sU3TYNHh5FpPbmfzuiYbuM3KAdHmf5SxKNi13Y1q2pyc/QKmn/M+GCPMYxCKErN5P+2HJGxd2JE69fKnhPa4wX9XPxcneYg/YzTQU+HlG8jBTL93aoeJK1YI4sHfaPzKH69jnX85D7BR8dAEFu8P57OIl59eiDDOQJdO7dJWj8SfzX+trLxeh8riKy5cDsgKiSrD5wNBnZxef6AxaKzjnGBO8yBFMgxRx3dtNPOUUCUwpiMbNjvlg2+0TR1fv/Chv4Tu6SpLtNCaEQhn4qgyh0lMZX2jsWLzDUPEwkxqfHCW1RD1BAqO7lzA+b2HUWnJcHCmboUzq0/dITfbcrxNYUeFg+CZ+nANFQQisFSCeAzQzzSdPYn0r9B1m0IdE5U0B8qQyluog6atf1w57zNw5e/aqwljdhTi4GFZk1NTlcKs2WRAkXEaFgS99Ng/RJIoDxu8Lbw1KKcLjmCAu71vUzc1RewsDoj1n5KFAbZIFfRIv8686SS2yalufI49+EjZ0kRIkanLMIvRXFquRTHz3drn3DFrz47T5Ejmu2il4inattW884aBO7r/QLwb6wJokuqNVRy3taYKiX4pprMcJt/h64LWXynJqD9DgyqeyKiT9U9s33nm0rAY2Eugg9N+ts8UWN3eQrQGFtJECwRrdfmO53lijHBXKNHSCclUIpOetz98gCSMPpAShOdeA/TLPDlAkn1h//STzkiTHHGI2pctKvImuJ3Pq1GPKaqmOdco0A/vnF3IB99QID7XPNlOVF1my8zntJXfshqIj0ArU7qhISMXLy+e0CEZmuHsig7DNHFEXrgwayPgdgCLyITLbrfGN6OleLeJnytmb8b2SBA41FoOT4HhDLYWCvDJOYQSl6gmyC2DLi8jNWrXKOMSOWcT6KAvjU/knLiL/9vLhvCEI2qfU4wyay5611XpJsyQV8Uzp5u82hROFQI8x53Uwvp20MuJ2kk4fAEYGn/v+4wpLra14e+Sq+JMaDToEcwqGRE6UzacavWfvWq6OhYM3hhEDoHcaypsNIAKe0tcllTkOxVBmo4PlpV3SNRTnDdZDfY2joTCBwNKKVwzBeAbmCUsmiPP+xR1utXW+cCdWC3uwTF00Ulb9GUOCrYvBUB00HS55mv5ouBi60r0Fn6vjdhrG1DKil+a5wI31l5EdXqXq4inTTCtRbedxe6wVG8yEv0Hc7CyG3uI3pZtQnlnxTxKDEbXSr56F80BdS3kpUdQrHF5PHC36O0w2xz6BFMVApuYChL3YZITi+kQE7sBbrtoUYUvQYtqBvlOnbKtIBADrI1r52JqcewSBxWJSL85rSofGS/W0zUJhrew4vjr+tC1H1UKXdtC7hPPGAMQ+A2ghQTxqrsVthgOPOwtsZu4KylOrilCaF60X+fT2RpVYGBHM6BC1RBnaT9Yl/uVtrDAmKiHmLkAEuNR+Ci4llZfYt55uIGpHH2NSbiAs410N/xrRETXExwziezAxb/+rQ/fw1RzhUGvSFWaEgrujlX75prlQ6GQjKVa38HZyyDNAcOYU8h9E+zE0yKnczcqugKrOLOW6ByDNdb+Rv4J0kXuFQ8pN4HI3SZHA83EjoZWcOOoWISz/9lDx0doKEyuihB5gDkKz9i1Df77ImHEDCs5Cd6ZzRCeXNkMkoL2tmNhM6UCMrK3eeawvBuchykl8Z3aJusCHtCHR5/YejRwGpMPeeVpgEply29u2wPnBYXtRgzLw3jF00xrDzXBwZkNXvWAOkQf4ihMYHqTfmSlex5IdA5J4fLgSKRxLE0EH1u6uTGbthWdVYGL5MviIUaKIMpvJNTFVD3eAS73rrmCZlc6pQjbNs3Cb34uSjh3wl61s9ohPp72pCnmJ3G0XUGRCvMwtNAYFdoK0O1YTP1tKUBve/WRKZWtIPAec1CM/v/JgIQFH1RuzOPkw5mDnkQgJnhRLIjvPHSQNPSor9ILpebs0tC8V9xqpTQmqj5dMwaOAdvF83Q37sB1sbvxFfCWHLf3qL2fS0pL7X3OldS7MVN+pbg4TPTYYmOumVDwtNZWq/Uup0NprDhaZFCjk1xez3o2D9qcnrmWAXCxIJ5c9qkQkk9kmT8dSJJmLJNMwzOfFsk1qGY/DzKMA69iDOpKZVo95Zahr7e9b/p/zy3RoGaWk4wP83gTX9iTD8RY7MrURJW+/388xRZ0CLNwliKduHTaWhXXK5eAov5+0rP+bmmmuvgXiIi/ceD/V9GI/y6R6k6C4fBYVDKSvkr+MFA1z5nxxGaLjiO0IWndBNETLkOwI5wNUKhyrBNW4RPZsIMF02epWMXm3zjj4EN7DJyl/3aRSWUgL5ApTlW/Sx7ry1JiZMhv5Kjfx4QgggESvGzWOezKXuYYBaxcp5p1wCGI9vR00a7vzn1mf/Hkj+PPYA1ESWOUmAguxdHdOODPWHA4LqiUF2cdiIgyr1qUCq45/iEWHaczF98t0XIOa4QegPCmBXAwWwIePUqyp3iXnKbUfJ4V3swZBttotg0ua/pWkrt4UwNmRFNEWpSsziKIGmyWn0Zg5Sq82/5j9LENviqwmX3bZoK0cG6TM/PgaOQVoGSo3cHVks8qCrtVBMVDcoHFnVP1z5AILSMy+zCVoPsrrpcjOfw5Q1FZY1lFuhbWW9SFcV+ogfMHyQWB+Q9DgToCYO2j88oMAOtXoo50hsoGhnRhgEhZejU8aSvZExy0fxSenwtAhR11LFwrA/oqRtW+LRplNARzaIrxU7Mxg3dfjQDmULEKTpZEMtPaQmVWn0HXVV4rhQxPxAsUEpV/qkCV1BJLM3Sv0Jo2M3jt/2RGj6umrIolHUtrq1x8QX8kl7TNxe9U1KnX2iZTVSA/QVJMqIJtl9Q1t+NKo73OZXgG+TyorOxQ5Loeig+KjGhbsac2Pf2iBBANeUwqxYMkciQ0JLogqJGXUz+hLeSPB+SRhOFJBJC8eglJBMOt2lLX/JFbuFYQ6LnJvzaeIUI3kY8NEb8LoaRGpTMtHMyOUJ6E5WTpZq58awYxlM5tfrI4EpcJ0FT+2iKUbz4zrBtGYvaLwzxn8mljcWbLu71jTvTLOO3hJXs2CSmA8pQcnRpQ1efQBY5ryKd+cD90d7bLtShMvjoKyytLgddvJv9+oc2W4/K/C79W+N7nbAOLVFzTbkYwOBL+hHj9xpwBO9EPE0HCbRorUQUXGDHbhe4A5jbUe1DBy0G/zEyUFKFCMyJ1/8z9IJXxVxUKn90INtqjUMfZLzGZ/ybS68GI174DWwHyhNXeTpoNJbMPtdERrrkTv3flYLd3sfn4ojp3P+KcoF+7I+QEjTSkxrccgaZnZB1AytDwB3mL6VC3vxf9lNsieKb4yKUEOBAYY95Dq7M1fHgE3KiIKQ3UmgylsPEN096pVhcDg5gg0edUEfMUTTgBtPyx1SoWMh6zpDfepIfPf7dyyAuRyrOveQqK5cq1dj2Z+qgdg88cSTcb28k703MW31kxm0QlMwarerHlrhSVBETM7i4YR7D2P+LZYDt6JmcfiBXhNnMzJfXDQCYV6VtTJw2bYqNiOuWE8s8ntyR2127qhauPPa4LWzL3FxA4ER/Srf/4NWevA5FU0iCpLCanEP2Imjoz6fg40Br1hOwcHCAfR8PJuVelApQfyUYFUNJacHObiJ0qgl6UZgHk0gzTANzx89f/42Imt7tqJE5X0JgVMKPoQT2Xa6M7kIZtFF7K65ij2I6G5xlg0/YXsLxA6qeqysjFvJ+rGN1f9bu8J18knzXxwxynAbqXD6kk5nBfl5czUGVW+B5t33W4rKR2wX+lz/aCpyZMK8i5IsxtQHKn/N1UiFQwY4C9absYMzukchma8698bqmGhcdjwfMQQwJiMIO4O//tlEGb4Y11pFv6VIQ+9K8LNZJsfX+es9QlieR1CIIMNH1ddvt3pDeRBNgIBIPx5mEdMNyI2hXwalGi1gp7Z3gwqvDKpAVFQlQw1LJX0Un5oyRygFmTqsFRKUoVEsHJCmUIfxcm49imeh2S1MrhGOuC8gFCae9+gCw4PXDJKfB8z+l4KN8j7z+WwUMrKKQ3yHmR4pvncwkNVSgLZgOSW2CCSAFu4OJ30cwDATOGCAxtb7AAX3sDdLoXr1Y3a412M55/vrlFoRv9RamZK/M3+hcaUX+6ZSClCfxDOqdPXbJhq5/X4MK9tkBvH5QSG57OXeDo1dfYJqrrsPtg5Gg3TOUn9Ds8TdBYMrm/wGLmc3QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQMEBYcIQ==";
const SAMPLE_PQC_MLDSA65_CRL_DER_BASE64 = "MIINqzCBqQIBATALBglghkgBZQMEAxIwSDEYMBYGA1UECgwPU29yYW5lIFBRQyBEZW1vMSwwKgYDVQQDDCNTb3JhbmUgUFFDIERlbW8gUm9vdCBDQSAoTUwtRFNBLTY1KRcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWqAvMC0wHwYDVR0jBBgwFoAUv8QHVKc5+3Tp55jh+6KqbL39QTEwCgYDVR0UBAMCAQEwCwYJYIZIAWUDBAMSA4IM7gBu/T6csunGuZ5kv6TEZi2KbW8ozOhPzGnz//TCUZTgadZnsYxRsa0jZD9VRS5rlFOFxLJgaE1w7N2DCaQX15gBVbLg21WcXJ/M7wHSxSDq4BGUGClBl/BMpB4jq8wutjEtZzNuZnKult4u3gPgJBky58w+UbIZzxU/kIMPakXsNCIYrTpJvepvQhPoZe6kJTRgk4OXqS0nOhbVsT6o4507BhaNYtnBlGMSZiEFZKnGxrnoZGOR/ucWwaXTYHD0CQmrzynESnoWEfzraOpRpiOKq0oqhZm/zq+c+T7BPF6uzbK6pMJ36WMfgKNuJQHzBUt7cXfyGd1YrxtF2/58OzE0aHfGd3GRC9r6V9gaQ5HjsrldhOcumAY2zC3GjvdKkO64vd8ECF94QEco3cIDm4AkMtdBj3Oi6MBqscadd7m916P6FmGQ7PsAQh/Et+pAp3avjSKkp6U1YqrJZr/mAl31gfc041B3UX2GU4N5sVpPrd9XSIHJ+3MhnffxkvRRP2B31e5GENYq2R3x1CEhbyNOmvYEWFPBGY3OKdL5flpvX2W+qqo0K8FcAcRNPStYYaW+XU4SlTSSYHtMc/9kF5RFvegVagn08EOTZwmxIluh21mP7tIyZIyEcB3QRbzPt+ey+5WcHHyr8qQTewhzglKDAMBpVbagAZyk9STJ0oPtI7awe8mr0PcsfqeWBjyBmz3KQf+/j8eocWYSF0SJHwGvnkmX1BY6ygqE3fDH1QMBixIa/AlfV3OgF/c+4qqIDSXZBTB2vdrMyNc7szmsnRR/W5Jq1zpiNmxWs/PtDAsewMMk+g4BJ2ondPSR4Wy7or4dIIS/One/IlqXxe+gIAjj5V4X3PwFF2m5aGK0EyWfdn14Dk/2VGhkR8joMVMPWrAdG+NUPPr5Ste/UIFnHAzEcx82CJ0lEdk9g9znlU8Y8qAWOVnwHkf2ODyXV80TK7KtbGA5jUSEfEsvqchVcqkMoRvUKGqw5AJ6fXpSD1JZihBmDLh9NZunqFXC46VOt2JTlsvHYOX903vRccxPpPdChz0RLiyt7a1zmrATwy3YLYBtOaZWESLesUttPqjYpRGoewpPVZNVyGbVWrD/86oqvkZlGG47R5TCSn794vfRvUsYljJB3phWlC4NBdl722zhkL6TuUIHQok8ZbjS9qXiIuXmoJr4nsVh1OLfYl8xCjND4wrs8DTDfWu+FZJ/bihFee0bhwNcEJpAAuMaS7KCwcXfHgBwbB7+DSRHRdKIEQ3CfE4GtthNuSHiO+L5dHzOpnjeQBoVelh1JDi8rKlqLVWajINbeyOJW8CSW6U3ebU/f/2OHgri7DRiDm6pmpmJbJeHDU59noTltIIztf4GaH8RyAXzcent/ha4EwrPWLuTdlExCxKsyKXolHbwQWoYy5HwTPe/Z/KZV3vF5dAFQp8/s4J7ZKIO1dAqQGpkZ8mEiT5oHjjfM9GxBy1MSAsutmrmdGPWRKZwAUDO+opdmoXTpj1rRmf0of/oT9byEFK1tt+9NJkWFMaFHLmocBFcBwVprRK2H3FjEb+U0dYhvr0pu871CNXAaaVFYoZTok5yirpU+vZyGxnE5ln2TluBaRtwJ3nPBjEZ6+HH6g/MfDWd8AoAYBd+Q/4zogwsPXCuZusxZ+DvC+XlSpIP37Xfv4asPc9kuT2SrWQtJBv8q1IX0lSWGl3mjSPoVXW2sQKfBN4U++LZlqJnnE5M00238Pg3uCOUILxZU9cCCilg/R4fp+t7+loUIigpeLgLIDKCY8Aml9BdHWIGPJpIzD6HQuFQV2vr8GJN0Ppiryx0Mm/cXkSuPvl6M+AAl+6yuDyZGUdkM6O7v05EmmT0RbZVmFP86RVeAajFuevxa/UD34RCJc7VuWRpFCHV6sZYCipqC7obwZJLGvAYienWrZtBrUErYozYPAOHNO507MWZJEdpLjaufw3z5h6B6/CPAhfwGJRX7BwBOGFbShKSVEPNsb14yoxjntpQUDCXvURQuMNV6MFLNvk+BTYeOzD4cGCZuF8lFx5llElO7uYkEyd5WM0J2fpN36B9gy2D7rvL3m1ERPeoUsJQyPbP+HklnLAhtuwmERXbZ+sEErvxPA6sPSvn/JGe0PzunBtRG/6Tl1CgreMK1hQ4h7hQa/mokGfOEqHXEhQ24NSRS21ywei2Ruo7glZHpUKHCknkq9c8jvRF7oqPHoQzkeZO8K3HlCHfIw/aFbFaveubzYTWgty0OAk9Yd6rGlcL1eoHnwqDepgNyHP6lNfA0qw2h+oSwoFbAwhORMhTpOoMXMsZ2sCthMBD8LLJYYIMLwkwWixtYy61lM6xx0cKoRkG/iETYkYyyOdGbU47zAVU5v09dszbrVAzHJFLOooyLlAxRUqPP2AooJcEZaz/fKwxowjZuJ4kJuJKwQlm3Ur8dQTv1tX7L2j5doAsVwmVQCylkOi9HUPqD3TIBkcbgbaY79Wn9IBG0uSjzTFH/t5VTL+MnYLWFk8+yAKLLttlJ1UpVtSTW81Hjm4U1S3JuEGh5yzU27xTrxlUD6JiflprF+iYQouR5MBnv1DF8bOA6kFQ3fFPvSdiOEnCb09Lv5taP2oNqzc814VWmfi+zP8+N17pg4bgyLsnv7ZaN1iw5/Ol5AaVPC7rM7cqsugsZ++QyVJ7BlnU5rw2IiO/sA6xZLJYdveDc3A0R/K8jj3HyUbnZYhfCEkzlAqXS4j4+hVbzhlXrb9PDLIvb4p3s68wNxjtUr9jP6Jh5VFXD7x2rauvOwwSZ9Iv9Jf/Mxz7dKjriZSgilBbJeoNXWznGlGWxOgbiKFIqKZhasdGpTNaCkFIHt1UFWQmJ5hf8zOY7BPXZ1nT9eFJKoH8sSlRuGJEkp8Z+6D4wdj4CL/Xdr9ztBIdsUdk99CBr4D9RKugfUjxUVVlPw2c/UGn3cVzdm+n6Muj8L8SS1D47F5oBXmgHIFx3pMBRXdI0ahUYtrL2pQQ8m4kviTLoSWF6P8I5whIU8SqKc/ow5zzsPt9ckU0678P2eSxaYupbfTSEA7YTw4Lh5dGqV1PqoU6ogauIttsDspyIU4PpBJ5lNa2pHrBptGCOwwPbN5/FTllrkq1EJjru4G681Ji8sCyVEjL45jfG3jUnoKX6U0AMVKpgarRU1MmeBznRHBcFfsyUt3/IKsA30ioNdc6UDbUrsikCE68zuJDyxFVQ/+qP03BrLv09aRckR2l5oO0iFN3SCY/GrgxXbwYMlp8wgsw8I93xkmzefz86CpzVjA2wWyfshX5kKETwIYVsf4MZYx2LThFvRhDAMtx9DA2NFoZp2Rukt6cK93lZuHuEtgD9Azcw4V7V313egCYUdm1LAnbwiW9NUP/pUTN6QseAYrh/SoswN5h7Va1Q72YB6kaagbj3t76nBfBogoM/oHAkxePyfRQ88xrmZT5wNrk232cJ3xv1tnw1A4TxwUGdtmiuxATR3WRi+htIZj/FbsdYLcuFBhfqlUbU1R8JJgt4gQTsvx3uecdqQddqxpWGxnMEbLkpfg9AiMDQ+9MEyEhhTuA8XUnK+woWGFLmXCzoezbExmKbRNU5wgEsEcWfYaILzVF8GLprqcUAQbDFCROau+n99QxnmsUNLzRtwYA6DzMS2epVFRmKDuK1Ba5z234kn8kBLsnTkR9/hSTvC+I7Yh7iULBd1ULN/jzMZv42v6GXD2Gs8oJZpgo0/5w5uSc6QtE7rIhid6LXVxtgAdgnTDL7ibiZBA/GRoOk5tBcl4SzjU6A+tgfHmy0L6t+Bj74i+0hFw1niT65cCJPDJGRy6+OagIvjS0nngt80cwdPJtqnIJnMpJtBL3/ZqWyjxlS5LKz4UlUAEWsX1bVnVcy8I+tnd2jCkLEoU7/t8truWtNR6J4ApdaIUAHO31j7z7I52vCKxRUJemyGuruI//vQ92eRkR7/ogoZsIOG57351bsHW4u8lBxTUJYQMe8xlGSagitek2xwX/Q1j2r0vB6LrTJFysCrtE75V5ulki/yKM887+4gth7RRYYO9ahP/g1iNYJOEnGuuprdSPMntbPWop4HmVmgX2Vf6dicFPPsopbyknW3MDQ7Rac38VOD24dMnHRgpdxVy1aZLAv3dqUOPNQ0EjxS9Iw18QOeH2UKGB7KEtnRtjGUJkEFTwpPPGRnRKhKL9OmoPX+N9JteNSBGyAFr/Po1Wvq7F93iDnOZAVB6HsJRteweK29YYvrORw4p3ukXHcqHi7CgsO2zG5kHur+5V8dpJDgDjfIJl8o0jaPoqrA6mQ84INVa/HW9tjkKh1hi+8qNuu4OcCuqyj9zw773XYu14iZd+zRBdXojd7u8nMjNPi5hRn+rtFik+THWUm0lLXcrLAx04TYuYuL3bAAAAAAAAAAAAAAAAAAAAAAAHDREYHSY=";

export const VIEWER_SAMPLE_DEMOS = [
  {
    id: "jma-disaster",
    label: "気象庁 防災情報 XML（震源・震度）",
    filename: "jma-20261227-vxse53.xml",
    xml: SAMPLE_JMA_DISASTER_XML,
  },
  {
    id: "moj-map",
    label: "法務局地図 XML（紀尾井町1番）",
    filename: "13101-0100-6-kioicho1.xml",
    xml: SAMPLE_MOJ_MAP_XML,
  },
  {
    id: "plateau-kioicho",
    label: "PLATEAU 3D 都市モデル（紀尾井町）",
    filename: "53394518-kioicho-plateau-excerpt.gml",
    xml: SAMPLE_PLATEAU_KIOICHO_XML,
    autoOpen3d: true,
  },
  {
    id: "jlandxml-kioizaka",
    label: "J-LandXML 3D 道路設計（紀尾井坂）",
    filename: "kioizaka-jlandxml-1.2.xml",
    xml: SAMPLE_JLANDXML_KIOIZAKA_XML,
    autoOpen3d: true,
  },
  {
    id: "gsi-dem-fuji",
    label: "基盤地図情報 DEM 3D（富士山山頂）",
    filename: "FG-GML-5338-05-DEM10B-fuji.xml",
    xml: SAMPLE_GSI_DEM_FUJI_XML,
    autoOpen3d: true,
  },
  {
    id: "pii-ivs-notice",
    label: "PII 墨塗り & IVS 外字デモ",
    filename: "sample-pii-ivs-notice.xml",
    xml: SAMPLE_PII_IVS_NOTICE_XML,
    enableRedaction: false,
    enableBunsenFont: true,
    openDetails: true,
    openDisplaySettings: true,
  },
  {
    id: "law-diff",
    label: "デジタル庁設置法 改正前後 Diff",
    filename: "503AC0000000036_20261001.xml",
    xml: SAMPLE_LAW_BEFORE_XML,
    compareFilename: "503AC0000000036_20261102.xml",
    compareXml: SAMPLE_LAW_AFTER_XML,
    openDetails: true,
  },
  {
    id: "hybrid-pdf-invoice",
    label: "PDF/A-3 請求書（JP PINT 埋込）",
    filename: "inv-2026-kioi-001-hybrid-pdfa3.pdf",
    mimeType: "application/pdf",
    base64: SAMPLE_HYBRID_PDF_BASE64,
  },
  {
    id: "pqc-mldsa65-pdf",
    label: "耐量子 PQC 署名 PDF（ML-DSA-65）",
    filename: "mldsa65-pades-t.pdf",
    mimeType: "application/pdf",
    base64: SAMPLE_PQC_MLDSA65_PDF_BASE64,
    openDetails: true,
    demoTrust: {
      label: "Sorane PQC Demo Root CA（ML-DSA-65・このサンプル表示中のみ適用）",
      anchors: [{ der: SAMPLE_PQC_MLDSA65_ROOT_DER_BASE64 }],
      crls: [SAMPLE_PQC_MLDSA65_CRL_DER_BASE64],
    },
  },
];

export function getViewerSampleDemo(sampleId) {
  return VIEWER_SAMPLE_DEMOS.find((item) => item.id === sampleId) ?? null;
}

export function createSampleXmlFile(filename, xmlText) {
  return new File([xmlText], filename, { type: "application/xml" });
}

export function createSampleFile(sample) {
  if (sample.base64) {
    const bytes = typeof Uint8Array.fromBase64 === "function"
      ? Uint8Array.fromBase64(sample.base64)
      : Uint8Array.from(atob(sample.base64), (ch) => ch.charCodeAt(0));
    return new File([bytes], sample.filename, { type: sample.mimeType || "application/octet-stream" });
  }
  return createSampleXmlFile(sample.filename, sample.xml);
}
