// SPDX-License-Identifier: MIT OR Apache-2.0

//! Built-in and dynamic `gml:Dictionary` codelist decoders for MLIT PLATEAU CityGML.

use std::collections::BTreeMap;

use super::direct_child_text;
use crate::{
    error::GovXmlError,
    xml_util::{PreparedXml, looks_like_xml, sniff_head},
};

// ---------------------------------------------------------------------------
// Codelists (Built-in PLATEAU standard tables + dynamic gml:Dictionary loader)
// ---------------------------------------------------------------------------

/// Optional lookup map of PLATEAU `gml:Dictionary` codelists (`dictionary_name -> code -> label`),
/// typically populated from `codelists/*.xml` inside a PLATEAU distribution ZIP archive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlateauCodelists {
    dictionaries: BTreeMap<String, BTreeMap<String, String>>,
}

impl PlateauCodelists {
    /// Create an empty codelist collection (built-in standard tables remain active).
    pub fn new() -> Self {
        Self::default()
    }

    /// Return true if no dynamic codelist entries have been loaded.
    pub fn is_empty(&self) -> bool {
        self.dictionaries.is_empty()
    }

    /// Number of loaded dictionaries.
    pub fn len(&self) -> usize {
        self.dictionaries.len()
    }

    /// Parse a single PLATEAU `codelists/*.xml` (`gml:Dictionary`) and merge its entries.
    pub fn load_gml_dictionary(
        &mut self,
        path_hint: &str,
        bytes: &[u8],
    ) -> Result<usize, GovXmlError> {
        let prepared = PreparedXml::from_bytes(bytes)?;
        let parsed = prepared.parse(bytes)?;
        let root = parsed.root();
        if root.tag_name().name() != "Dictionary" {
            return Ok(0);
        }
        let stem = path_hint
            .rsplit('/')
            .next()
            .unwrap_or(path_hint)
            .strip_suffix(".xml")
            .unwrap_or(path_hint)
            .trim()
            .to_owned();
        let dict_name = direct_child_text(root, "name").unwrap_or_else(|| stem.clone());

        let mut map = BTreeMap::new();
        for def in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Definition")
        {
            if let (Some(code), Some(desc)) = (
                direct_child_text(def, "name"),
                direct_child_text(def, "description"),
            ) {
                map.insert(code, desc);
            }
        }
        let count = map.len();
        if count > 0 {
            if !dict_name.is_empty() {
                self.dictionaries
                    .entry(dict_name)
                    .or_default()
                    .extend(map.clone());
            }
            if !stem.is_empty() {
                self.dictionaries.entry(stem).or_default().extend(map);
            }
        }
        Ok(count)
    }

    /// Resolve a code using an explicit `codeSpace` attribute (e.g. `../../codelists/Building_usage.xml`)
    /// or a fallback dictionary name, returning the human-readable description if found.
    pub fn resolve(
        &self,
        code_space: Option<&str>,
        fallback_dict: &str,
        code: &str,
    ) -> Option<&str> {
        let code = code.trim();
        if code.is_empty() {
            return None;
        }
        if let Some(cs) = code_space {
            let key = cs
                .rsplit('/')
                .next()
                .unwrap_or(cs)
                .strip_suffix(".xml")
                .unwrap_or(cs);
            if let Some(val) = self.dictionaries.get(key).and_then(|d| d.get(code)) {
                return Some(val.as_str());
            }
        }
        self.dictionaries
            .get(fallback_dict)
            .and_then(|d| d.get(code))
            .map(String::as_str)
    }
}

/// Return true if raw bytes look like a PLATEAU `gml:Dictionary` codelist XML.
pub fn is_plateau_codelist_xml(bytes: &[u8]) -> bool {
    if !looks_like_xml(bytes) {
        return false;
    }
    let head = sniff_head(bytes, 1024);
    (head.contains("<gml:Dictionary") || head.contains("<Dictionary"))
        && head.contains("opengis.net/gml")
}

pub(super) fn srs_hint(srs: &str) -> Option<String> {
    let lower = srs.to_ascii_lowercase();
    if lower.contains("6697") {
        return Some("JGD2011 経緯度+標高".into());
    }
    if lower.contains("6668") {
        return Some("JGD2011 経緯度".into());
    }
    if lower.contains("4326") {
        return Some("WGS84".into());
    }
    if lower.contains("jgd2024") {
        return Some("JGD2024".into());
    }
    // Detect Japanese Plane Rectangular Coordinate Systems:
    // JGD2011 CS I..XIX = EPSG:6669..6687; JGD2000 CS I..XIX = EPSG:2443..2461
    if let Some(epsg) = extract_epsg_code(&lower) {
        if (6669..=6687).contains(&epsg) {
            let zone = epsg - 6668;
            return Some(format!("JGD2011 平面直角座標系 第{zone}系"));
        }
        if (2443..=2461).contains(&epsg) {
            let zone = epsg - 2442;
            return Some(format!("JGD2000 平面直角座標系 第{zone}系"));
        }
    }
    None
}

pub(super) fn extract_epsg_code(lower_srs: &str) -> Option<u32> {
    let tail = lower_srs.rsplit(['/', ':']).next()?;
    tail.parse::<u32>().ok()
}

pub(super) fn decode_usage_code_with(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) = codelists.and_then(|cl| cl.resolve(code_space, "Building_usage", trimmed)) {
        return format!("{desc} ({trimmed})");
    }
    decode_usage_code(trimmed)
}

pub(super) fn decode_usage_code(code: &str) -> String {
    match code.trim() {
        "401" => "業務施設 (401)".into(),
        "402" => "商業施設 (402)".into(),
        "403" => "宿泊施設 (403)".into(),
        "404" => "商業系複合施設 (404)".into(),
        "411" => "住宅 (411)".into(),
        "412" => "共同住宅 (412)".into(),
        "413" => "店舗等併用住宅 (413)".into(),
        "414" => "店舗等併用共同住宅 (414)".into(),
        "415" => "作業所併用住宅 (415)".into(),
        "421" => "官公庁施設 (421)".into(),
        "422" => "文教厚生施設 (422)".into(),
        "431" => "運輸倉庫施設 (431)".into(),
        "441" => "工場 (441)".into(),
        "451" => "農林漁業施設 (451)".into(),
        "452" => "供給処理施設 (452)".into(),
        "453" => "防衛施設 (453)".into(),
        "454" => "その他 (454)".into(),
        "461" => "不明 (461)".into(),
        other => other.to_owned(),
    }
}

pub(super) fn decode_structure_type(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) = codelists.and_then(|cl| {
        cl.resolve(
            code_space,
            "BuildingDetailAttribute_buildingStructureType",
            trimmed,
        )
    }) {
        return desc.to_owned();
    }
    match trimmed {
        "601" => "木造・土蔵造".into(),
        "602" => "鉄骨鉄筋コンクリート造".into(),
        "603" => "鉄筋コンクリート造".into(),
        "604" => "鉄骨造".into(),
        "605" => "軽量鉄骨造".into(),
        "606" => "レンガ造・コンクリートブロック造・石造".into(),
        "610" => "非木造".into(),
        "611" => "不明".into(),
        other => other.to_owned(),
    }
}

pub(super) fn decode_fireproof_type(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) = codelists.and_then(|cl| {
        cl.resolve(
            code_space,
            "BuildingDetailAttribute_fireproofStructureType",
            trimmed,
        )
    }) {
        return desc.to_owned();
    }
    match trimmed {
        "1001" => "耐火".into(),
        "1002" => "準耐火造".into(),
        "1003" => "その他".into(),
        "1011" => "不明".into(),
        other => other.to_owned(),
    }
}

pub(super) fn decode_flood_rank(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) =
        codelists.and_then(|cl| cl.resolve(code_space, "RiverFloodingRiskAttribute_rank", trimmed))
    {
        return desc.to_owned();
    }
    match trimmed {
        "1" => "0.5m未満".into(),
        "2" => "0.5m以上3m未満".into(),
        "3" => "3m以上5m未満".into(),
        "4" => "5m以上10m未満".into(),
        "5" => "10m以上20m未満".into(),
        "6" => "20m以上".into(),
        other => other.to_owned(),
    }
}

pub(super) fn decode_landslide_area_type(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) =
        codelists.and_then(|cl| cl.resolve(code_space, "LandSlideRiskAttribute_areaType", trimmed))
    {
        return desc.to_owned();
    }
    match trimmed {
        "1" => "土砂災害警戒区域（指定済）".into(),
        "2" => "土砂災害特別警戒区域（指定済）".into(),
        "3" => "土砂災害警戒区域（指定前）".into(),
        "4" => "土砂災害特別警戒区域（指定前）".into(),
        other => format!("土砂災害 ({other})"),
    }
}

pub(super) fn decode_lod_type(
    code: &str,
    code_space: Option<&str>,
    codelists: Option<&PlateauCodelists>,
) -> String {
    let trimmed = code.trim();
    if let Some(desc) = codelists.and_then(|cl| cl.resolve(code_space, "Building_lodType", trimmed))
    {
        return desc.to_owned();
    }
    if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("LOD{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

pub(super) fn city_object_label(tag: &str) -> &str {
    match tag {
        "Building" => "建築物",
        "BuildingPart" => "建築物部分",
        "Road" => "道路",
        "TrafficArea" => "交通領域",
        "AuxiliaryTrafficArea" => "補助交通領域",
        "Bridge" => "橋梁",
        "Tunnel" => "トンネル",
        "LandUse" => "土地利用",
        "ReliefFeature" => "地形",
        "WaterBody" => "水域",
        "Vegetation" | "SolitaryVegetationObject" | "PlantCover" => "植生",
        "CityFurniture" => "都市設備",
        "GenericCityObject" => "汎用都市オブジェクト",
        "FloodingRisk" | "RiverFloodingRisk" => "浸水想定区域",
        other => other,
    }
}
