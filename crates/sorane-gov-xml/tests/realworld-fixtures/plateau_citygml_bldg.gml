<?xml version="1.0" encoding="UTF-8"?>
<core:CityModel xmlns:core="http://www.opengis.net/citygml/2.0"
                xmlns:bldg="http://www.opengis.net/citygml/building/2.0"
                xmlns:gml="http://www.opengis.net/gml"
                xmlns:uro="https://www.geospatial.jp/iur/uro/3.0">
  <gml:name>東京都心サンプル3D都市モデル（平面直角座標系IX系）</gml:name>
  <gml:boundedBy>
    <gml:Envelope srsName="http://www.opengis.net/def/crs/EPSG/0/6677" srsDimension="3">
      <gml:lowerCorner>-35200.0 -10200.0 0.0</gml:lowerCorner>
      <gml:upperCorner>-34900.0 -9900.0 120.0</gml:upperCorner>
    </gml:Envelope>
  </gml:boundedBy>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_lod0_001">
      <gml:name>駅前業務棟サンプル</gml:name>
      <bldg:usage>401</bldg:usage>
      <bldg:measuredHeight uom="m">64.5</bldg:measuredHeight>
      <bldg:storeysAboveGround>14</bldg:storeysAboveGround>
      <bldg:yearOfConstruction>2021</bldg:yearOfConstruction>
      <bldg:lod0FootPrint>
        <gml:MultiSurface>
          <gml:surfaceMember>
            <gml:Polygon>
              <gml:exterior>
                <gml:LinearRing>
                  <gml:posList>-35150.0 -10150.0 5.0 -35150.0 -10080.0 5.0 -35070.0 -10080.0 5.0 -35070.0 -10150.0 5.0 -35150.0 -10150.0 5.0</gml:posList>
                </gml:LinearRing>
              </gml:exterior>
            </gml:Polygon>
          </gml:surfaceMember>
        </gml:MultiSurface>
      </bldg:lod0FootPrint>
      <uro:bldgDetailAttribute>
        <uro:BuildingDetailAttribute>
          <uro:totalFloorArea>8400.0</uro:totalFloorArea>
          <uro:buildingStructureType>鉄骨鉄筋コンクリート造</uro:buildingStructureType>
        </uro:BuildingDetailAttribute>
      </uro:bldgDetailAttribute>
      <uro:bldgDisasterRiskAttribute>
        <uro:buildingDisasterRiskAttribute>
          <uro:description>洪水浸水想定</uro:description>
          <uro:depth>1.2</uro:depth>
        </uro:buildingDisasterRiskAttribute>
      </uro:bldgDisasterRiskAttribute>
    </bldg:Building>
  </core:cityObjectMember>
  <core:cityObjectMember>
    <bldg:Building gml:id="bldg_lod1_002">
      <gml:name>共同住宅LOD1サンプル</gml:name>
      <bldg:usage>412</bldg:usage>
      <bldg:measuredHeight uom="m">28.0</bldg:measuredHeight>
      <bldg:storeysAboveGround>9</bldg:storeysAboveGround>
      <bldg:lod1Solid>
        <!-- Vertical wall first to exercise largest-horizontal-ring selection -->
        <gml:posList>-35020.0 -10050.0 0.0 -35020.0 -10050.0 28.0 -34960.0 -10050.0 28.0 -34960.0 -10050.0 0.0 -35020.0 -10050.0 0.0</gml:posList>
        <gml:posList>-35020.0 -10050.0 0.0 -35020.0 -9990.0 0.0 -34960.0 -9990.0 0.0 -34960.0 -10050.0 0.0 -35020.0 -10050.0 0.0</gml:posList>
      </bldg:lod1Solid>
    </bldg:Building>
  </core:cityObjectMember>
</core:CityModel>
