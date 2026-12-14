//! LocalSend Protocol v2 wire models, discovery constants, and path/query helpers.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zenshare_mta::OemBrand;

pub const LOCALSEND_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
pub const LOCALSEND_DEFAULT_PORT: u16 = 53317;
pub const LOCALSEND_PROTOCOL_VERSION: &str = "2.0";

/// LocalSend v2 device announcement / registration / `/info` DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDeviceInfo {
    pub alias: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    pub fingerprint: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announce: Option<bool>,
}

/// File entry advertised inside `POST /api/localsend/v2/prepare-upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanFileMeta {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

/// Request payload for `POST /api/localsend/v2/prepare-upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadRequest {
    pub info: LanDeviceInfo,
    pub files: HashMap<String, LanFileMeta>,
}

/// Response payload for `POST /api/localsend/v2/prepare-upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadResponse {
    pub session_id: String,
    pub files: HashMap<String, String>,
}

/// Infer OEM brand icon/badge from LocalSend `deviceModel` and `alias`.
#[must_use]
pub fn infer_brand_from_lan_info(model: Option<&str>, alias: &str) -> OemBrand {
    let combined = match model {
        Some(m) if !m.trim().is_empty() => format!("{m} {alias}").to_ascii_lowercase(),
        _ => alias.to_ascii_lowercase(),
    };

    if combined.contains("xiaomi")
        || combined.contains("redmi")
        || combined.contains("poco")
        || combined.starts_with("mi ")
        || combined.contains(" mi ")
    {
        OemBrand::Xiaomi
    } else if combined.contains("realme") {
        OemBrand::Realme
    } else if combined.contains("oneplus") {
        OemBrand::OnePlus
    } else if combined.contains("oppo") {
        OemBrand::Oppo
    } else if combined.contains("vivo") || combined.contains("iqoo") {
        OemBrand::Vivo
    } else if combined.contains("honor") {
        OemBrand::Honor
    } else if combined.contains("samsung") || combined.contains("galaxy") {
        OemBrand::Samsung
    } else if combined.contains("huawei") || combined.contains("harmony") {
        OemBrand::Huawei
    } else if combined.contains("meizu") {
        OemBrand::Meizu
    } else if combined.contains("nubia") || combined.contains("zte") {
        OemBrand::Nubia
    } else if combined.contains("asus") || combined.contains("rog") {
        OemBrand::Asus
    } else if combined.contains("lenovo") || combined.contains("thinkpad") {
        OemBrand::Lenovo
    } else if combined.contains("pixel") || combined.contains("google") {
        OemBrand::Google
    } else {
        OemBrand::GenericMta
    }
}

fn sanitize_filename_segment(seg: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(seg.len());
    for ch in seg.chars() {
        let replacement = match ch {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        };
        cleaned.push(replacement);
    }
    let trimmed = cleaned.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Sanitize a peer-supplied relative file path so it can never escape `save_dir` on Windows/Unix.
pub fn sanitize_lan_relative_path(raw: &str) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for (idx, seg) in raw.split(['/', '\\']).enumerate() {
        if idx == 0 {
            let b = seg.as_bytes();
            if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                continue;
            }
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("invalid path traversal segment in '{raw}'"));
        }
        if let Some(clean_seg) = sanitize_filename_segment(seg) {
            out.push(clean_seg);
        }
    }

    if out.as_os_str().is_empty() {
        Err(format!("empty or invalid relative path '{raw}'"))
    } else {
        Ok(out)
    }
}

/// Allocate a non-colliding destination path inside `save_dir` (`file (1).ext`, `file (2).ext`, ...).
#[must_use]
pub fn allocate_unique_dest_path(save_dir: &Path, rel: &Path) -> PathBuf {
    let initial = save_dir.join(rel);
    if !initial.exists() {
        return initial;
    }

    let parent = initial.parent().unwrap_or(save_dir);
    let stem = rel
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("file");
    let ext = rel.extension().and_then(|e| e.to_str());

    for n in 1u32..=10_000 {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({n}).{e}"),
            _ => format!("{stem} ({n})"),
        };
        let candidate = parent.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    initial
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            decoded.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// Parse URL query string (`a=1&b=hello%20world`), preserving literal `+` characters in tokens.
#[must_use]
pub fn parse_query_params(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        } else {
            map.insert(percent_decode(pair), String::new());
        }
    }
    map
}

/// Percent-encode a query parameter value using RFC 3986 unreserved characters.
#[must_use]
pub fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dto_serialization_uses_localsend_v2_camel_case() {
        let info = LanDeviceInfo {
            alias: "HumanMusic".to_owned(),
            version: LOCALSEND_PROTOCOL_VERSION.to_owned(),
            device_model: Some("Windows".to_owned()),
            device_type: Some("desktop".to_owned()),
            fingerprint: "deadbeef".to_owned(),
            port: LOCALSEND_DEFAULT_PORT,
            protocol: "https".to_owned(),
            download: Some(false),
            announce: Some(true),
        };
        let json = serde_json::to_string(&info).expect("serialize device info");
        assert!(json.contains("\"deviceModel\":\"Windows\""));
        assert!(json.contains("\"deviceType\":\"desktop\""));
        let decoded: LanDeviceInfo = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, info);

        let mut files = HashMap::new();
        files.insert(
            "f0".to_owned(),
            LanFileMeta {
                id: "f0".to_owned(),
                file_name: "photo.jpg".to_owned(),
                size: 4096,
                file_type: "image/jpeg".to_owned(),
                sha256: None,
                preview: None,
            },
        );
        let req = PrepareUploadRequest { info, files };
        let req_json = serde_json::to_string(&req).expect("serialize req");
        assert!(req_json.contains("\"fileName\":\"photo.jpg\""));
        assert!(req_json.contains("\"fileType\":\"image/jpeg\""));

        let resp = PrepareUploadResponse {
            session_id: "sess-1".to_owned(),
            files: HashMap::from([("f0".to_owned(), "tok+1/a=".to_owned())]),
        };
        let resp_json = serde_json::to_string(&resp).expect("serialize resp");
        assert!(resp_json.contains("\"sessionId\":\"sess-1\""));
    }

    #[test]
    fn infers_brands_from_model_and_alias() {
        assert_eq!(
            infer_brand_from_lan_info(Some("Xiaomi 10S"), "Phone"),
            OemBrand::Xiaomi
        );
        assert_eq!(
            infer_brand_from_lan_info(Some("Redmi K70"), "Android"),
            OemBrand::Xiaomi
        );
        assert_eq!(
            infer_brand_from_lan_info(Some("ONEPLUS PJZ110"), "MyPhone"),
            OemBrand::OnePlus
        );
        assert_eq!(
            infer_brand_from_lan_info(None, "OPPO Find X8"),
            OemBrand::Oppo
        );
        assert_eq!(
            infer_brand_from_lan_info(Some("Unknown"), "Linux Desktop"),
            OemBrand::GenericMta
        );
    }

    #[test]
    fn sanitizes_paths_and_allocates_unique_destinations() {
        assert!(sanitize_lan_relative_path("../../evil.txt").is_err());
        assert!(sanitize_lan_relative_path("a/../b.txt").is_err());
        assert_eq!(
            sanitize_lan_relative_path(r"C:\Windows\foo:bar?.txt").expect("sanitized"),
            PathBuf::from("Windows").join("foo_bar_.txt")
        );
        assert_eq!(
            sanitize_lan_relative_path("sub/photo.jpg").expect("subpath"),
            PathBuf::from("sub").join("photo.jpg")
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let rel = PathBuf::from("sample.txt");
        let first = allocate_unique_dest_path(dir.path(), &rel);
        assert_eq!(first, dir.path().join("sample.txt"));
        std::fs::write(&first, b"1").expect("write");
        let second = allocate_unique_dest_path(dir.path(), &rel);
        assert_eq!(second, dir.path().join("sample (1).txt"));
    }

    #[test]
    fn query_encode_and_parse_preserve_literal_plus() {
        let encoded = percent_encode_query_value("tok+1/a =b");
        let query = format!("sessionId=s1&fileId=f0&token={encoded}");
        let parsed = parse_query_params(Some(&query));
        assert_eq!(parsed.get("sessionId").map(String::as_str), Some("s1"));
        assert_eq!(parsed.get("fileId").map(String::as_str), Some("f0"));
        assert_eq!(parsed.get("token").map(String::as_str), Some("tok+1/a =b"));
    }
}
