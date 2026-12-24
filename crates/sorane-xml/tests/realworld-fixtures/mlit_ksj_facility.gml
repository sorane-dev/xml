<?xml version="1.0" encoding="UTF-8"?>
<ksj:Dataset xmlns:ksj="http://nlftp.mlit.go.jp/ksj/schemas/ksj-app"
             xmlns:gml="http://www.opengis.net/gml/3.2"
             xmlns:xlink="http://www.w3.org/1999/xlink"
             gml:id="KSJ_N02_SAMPLE">
  <gml:description>国土数値情報 鉄道・駅施設（クリーンルーム検証用サンプル）</gml:description>
  <gml:Point gml:id="pt_tokyo">
    <gml:pos>35.6812 139.7671</gml:pos>
  </gml:Point>
  <gml:Point gml:id="pt_kanda">
    <gml:pos>35.6916 139.7709</gml:pos>
  </gml:Point>
  <gml:Curve gml:id="cv_yamanote">
    <gml:segments>
      <gml:LineStringSegment>
        <gml:posList>35.6812 139.7671 35.6864 139.7690 35.6916 139.7709</gml:posList>
      </gml:LineStringSegment>
    </gml:segments>
  </gml:Curve>
  <ksj:Station gml:id="st_01">
    <ksj:stationName>東京（サンプル）</ksj:stationName>
    <ksj:location xlink:href="#pt_tokyo"/>
  </ksj:Station>
  <ksj:Station gml:id="st_02">
    <ksj:stationName>神田（サンプル）</ksj:stationName>
    <ksj:location xlink:href="#pt_kanda"/>
  </ksj:Station>
  <ksj:RailroadSection gml:id="rr_01">
    <ksj:railwayLineName>山手線（サンプル）</ksj:railwayLineName>
    <ksj:location xlink:href="#cv_yamanote"/>
  </ksj:RailroadSection>
</ksj:Dataset>
