// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal streaming XML tag scanner for chunked PLATEAU CityGML member extraction.

// ---------------------------------------------------------------------------
// Zero-dependency XML chunk scanner for O(1)-DOM streaming
// ---------------------------------------------------------------------------

pub(super) fn find_city_model_open_tag(xml: &str) -> Option<(usize, usize)> {
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<!--") {
                i = xml[i + 4..].find("-->").map(|o| i + 4 + o + 3)?;
                continue;
            }
            if bytes[i..].starts_with(b"<![CDATA[") {
                i = xml[i + 9..].find("]]>").map(|o| i + 9 + o + 3)?;
                continue;
            }
            if bytes[i..].starts_with(b"<?") {
                i = xml[i + 2..].find("?>").map(|o| i + 2 + o + 2)?;
                continue;
            }
            if bytes.get(i + 1).is_some_and(|&b| b == b'/' || b == b'!') {
                i += 1;
                continue;
            }
            let end = find_tag_end(xml, i)?;
            let qname = extract_tag_qname(&xml[i..end]);
            let local = qname.rsplit(':').next().unwrap_or(qname);
            if local == "CityModel" {
                return Some((i, end));
            }
            i = end;
        } else {
            i += 1;
        }
    }
    None
}

pub(super) fn find_tag_end(xml: &str, start: usize) -> Option<usize> {
    let bytes = xml.as_bytes();
    let mut i = start + 1;
    let mut quote: u8 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

pub(super) fn extract_tag_qname(open_tag: &str) -> &str {
    let s = open_tag.strip_prefix('<').unwrap_or(open_tag);
    let end = s
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .unwrap_or(s.len());
    &s[..end]
}

pub(super) fn find_next_member_open(xml: &str, from: usize) -> Option<(usize, &str)> {
    let bytes = xml.as_bytes();
    let mut pos = from;
    while pos < bytes.len() {
        let next_lt = xml[pos..].find('<')? + pos;
        if xml[next_lt..].starts_with("<!--") {
            pos = xml[next_lt + 4..]
                .find("-->")
                .map(|o| next_lt + 4 + o + 3)?;
            continue;
        }
        if xml[next_lt..].starts_with("<![CDATA[") {
            pos = xml[next_lt + 9..]
                .find("]]>")
                .map(|o| next_lt + 9 + o + 3)?;
            continue;
        }
        if xml[next_lt..].starts_with("<?") {
            pos = xml[next_lt + 2..].find("?>").map(|o| next_lt + 2 + o + 2)?;
            continue;
        }
        if bytes
            .get(next_lt + 1)
            .is_some_and(|&b| b == b'/' || b == b'!')
        {
            pos = find_tag_end(xml, next_lt).unwrap_or(next_lt + 1);
            continue;
        }
        let end = find_tag_end(xml, next_lt)?;
        let qname = extract_tag_qname(&xml[next_lt..end]);
        let local = qname.rsplit(':').next().unwrap_or(qname);
        if local == "cityObjectMember" {
            return Some((next_lt, qname));
        }
        pos = end;
    }
    None
}

pub(super) fn find_matching_close_tag(xml: &str, open_start: usize, qname: &str) -> Option<usize> {
    let first_end = find_tag_end(xml, open_start)?;
    if xml.as_bytes().get(first_end.saturating_sub(2)) == Some(&b'/') {
        return Some(first_end);
    }
    let open_pat = format!("<{qname}");
    let close_pat = format!("</{qname}");
    let mut depth = 1usize;
    let mut pos = first_end;
    while pos < xml.len() {
        let next_lt = xml[pos..].find('<')? + pos;
        if xml[next_lt..].starts_with("<!--") {
            pos = xml[next_lt + 4..]
                .find("-->")
                .map(|o| next_lt + 4 + o + 3)?;
            continue;
        }
        if xml[next_lt..].starts_with("<![CDATA[") {
            pos = xml[next_lt + 9..]
                .find("]]>")
                .map(|o| next_lt + 9 + o + 3)?;
            continue;
        }
        if xml[next_lt..].starts_with("<?") {
            pos = xml[next_lt + 2..].find("?>").map(|o| next_lt + 2 + o + 2)?;
            continue;
        }
        if xml[next_lt..].starts_with(&close_pat) {
            let after = next_lt + close_pat.len();
            if xml
                .as_bytes()
                .get(after)
                .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>')
            {
                let end = find_tag_end(xml, next_lt)?;
                depth -= 1;
                if depth == 0 {
                    return Some(end);
                }
                pos = end;
                continue;
            }
        } else if xml[next_lt..].starts_with(&open_pat) {
            let after = next_lt + open_pat.len();
            if xml
                .as_bytes()
                .get(after)
                .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
            {
                let end = find_tag_end(xml, next_lt)?;
                if xml.as_bytes().get(end.saturating_sub(2)) != Some(&b'/') {
                    depth += 1;
                }
                pos = end;
                continue;
            }
        }
        pos = next_lt + 1;
    }
    None
}
