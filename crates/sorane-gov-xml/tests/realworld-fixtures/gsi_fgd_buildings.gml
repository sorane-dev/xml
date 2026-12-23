<?xml version="1.0" encoding="UTF-8"?>
<Dataset xmlns="http://fgd.gsi.go.jp/spec/2008/FGD_GMLSchema"
         xmlns:gml="http://www.opengis.net/gml/3.2"
         gml:id="FG-GML-5339-35-SAMPLE">
  <gml:description>基盤地図情報 建物・道路縁・標高メッシュ（クリーンルーム検証用サンプル）</gml:description>
  <gml:name>FG-GML-5339-35</gml:name>
  <BldA gml:id="BldA_001">
    <fid>10001</fid>
    <type>堅ろう建物</type>
    <name>中庭付き庁舎サンプル</name>
    <area>
      <gml:Surface srsName="fguuid:jgd2011.bl">
        <gml:patches>
          <gml:PolygonPatch>
            <gml:exterior>
              <gml:LinearRing>
                <gml:posList>35.6800 139.7600 35.6800 139.7620 35.6816 139.7620 35.6816 139.7600 35.6800 139.7600</gml:posList>
              </gml:LinearRing>
            </gml:exterior>
            <gml:interior>
              <gml:LinearRing>
                <gml:posList>35.6805 139.7606 35.6811 139.7606 35.6811 139.7614 35.6805 139.7614 35.6805 139.7606</gml:posList>
              </gml:LinearRing>
            </gml:interior>
          </gml:PolygonPatch>
        </gml:patches>
      </gml:Surface>
    </area>
  </BldA>
  <RdEdg gml:id="RdEdg_001">
    <fid>20001</fid>
    <type>真幅道路</type>
    <loc>
      <gml:Curve srsName="fguuid:jgd2011.bl">
        <gml:segments>
          <gml:LineStringSegment>
            <gml:posList>35.6795 139.7595 35.6802 139.7610 35.6820 139.7628</gml:posList>
          </gml:LineStringSegment>
        </gml:segments>
      </gml:Curve>
    </loc>
  </RdEdg>
  <ElevPt gml:id="ElevPt_001">
    <fid>30001</fid>
    <alti>14.2</alti>
    <pos>
      <gml:Point srsName="fguuid:jgd2011.bl">
        <gml:pos>35.6808 139.7610</gml:pos>
      </gml:Point>
    </pos>
  </ElevPt>
  <DEM gml:id="DEM_001">
    <type>5mメッシュ（標高）</type>
    <mesh>53393599</mesh>
    <coverage>
      <gml:boundedBy>
        <gml:Envelope srsName="fguuid:jgd2011.bl">
          <gml:lowerCorner>35.6790 139.7590</gml:lowerCorner>
          <gml:upperCorner>35.6825 139.7630</gml:upperCorner>
        </gml:Envelope>
      </gml:boundedBy>
      <gml:gridDomain>
        <gml:Grid dimension="2">
          <gml:limits>
            <gml:GridEnvelope>
              <gml:low>0 0</gml:low>
              <gml:high>2 1</gml:high>
            </gml:GridEnvelope>
          </gml:limits>
        </gml:Grid>
      </gml:gridDomain>
      <gml:rangeSet>
        <gml:DataBlock>
          <gml:tupleList>
            データなし,-9999.
            地表面,12.4
            地表面,15.8
            地表面,18.2
            データなし,-9999.00
            地表面,21.5
          </gml:tupleList>
        </gml:DataBlock>
      </gml:rangeSet>
    </coverage>
  </DEM>
</Dataset>
