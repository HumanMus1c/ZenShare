//! Streaming ZIP archive builder (`{index}/{filename}` entries, `Stored` mode).
//!
//! Android's `java.util.zip.ZipInputStream` rejects `STORED` entries carrying bit 3
//! (`0x0008` data descriptor). Because every input lives on disk, we do a fast
//! `crc32fast` pre-pass per file and emit exact Local File Headers upfront with zero
//! temporary ZIP file on disk.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write};
use std::path::{Component, Path, PathBuf};

use crc32fast::Hasher;
use thiserror::Error;

use crate::models::FileSpec;

const CHUNK_SIZE: usize = 512 * 1024;

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_ZIP64_EOCD_LOCATOR: u32 = 0x0706_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;

const FLAG_UTF8: u16 = 0x0800;
const METHOD_STORED: u16 = 0;
const VERSION_DEFAULT: u16 = 20;
const VERSION_ZIP64: u16 = 45;
const VERSION_MADE_BY_UNIX: u16 = 0x032D;
const ZIP64_EXTRA_TAG: u16 = 0x0001;

/// A concrete local file staged for MTA ZIP streaming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipInputFile {
    pub path: PathBuf,
    pub archive_name: String,
    pub size: u64,
}

/// One file unpacked from an MTA transfer archive onto local storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("no files selected to send")]
    EmptySelection,
    #[error("transfer cancelled")]
    Cancelled,
    #[error("I/O error for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("ZIP stream write error: {0}")]
    StreamIo(#[from] std::io::Error),
    #[error("ZIP archive error: {0}")]
    Zip(String),
    #[error("invalid archive entry: {0}")]
    InvalidArchive(String),
    #[error("entry filename too long for ZIP format: {0}")]
    FilenameTooLong(String),
    #[error("file {path} changed size while streaming (expected {expected}, read {actual})")]
    FileSizeChanged {
        path: PathBuf,
        expected: u64,
        actual: u64,
    },
}

/// Expand files and directories into concrete [`ZipInputFile`] entries and [`FileSpec`] metadata.
pub fn collect_zip_inputs(
    paths: &[PathBuf],
) -> Result<(Vec<ZipInputFile>, Vec<FileSpec>), ArchiveError> {
    let mut inputs = Vec::new();
    let mut specs = Vec::new();

    for root in paths {
        collect_path(root, None, &mut inputs, &mut specs)?;
    }

    if inputs.is_empty() {
        return Err(ArchiveError::EmptySelection);
    }

    Ok((inputs, specs))
}

fn collect_path(
    path: &Path,
    prefix: Option<&str>,
    inputs: &mut Vec<ZipInputFile>,
    specs: &mut Vec<FileSpec>,
) -> Result<(), ArchiveError> {
    let meta = std::fs::metadata(path).map_err(|source| ArchiveError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("file");

    if meta.is_file() {
        let archive_name = match prefix {
            Some(dir) => format!("{dir}/{base_name}"),
            None => base_name.to_owned(),
        };
        let size = meta.len();
        specs.push(FileSpec {
            name: base_name.to_owned(),
            size,
            mime_type: guess_mime(path),
            text_content: None,
        });
        inputs.push(ZipInputFile {
            path: path.to_path_buf(),
            archive_name,
            size,
        });
    } else if meta.is_dir() {
        let next_prefix = match prefix {
            Some(dir) => format!("{dir}/{base_name}"),
            None => base_name.to_owned(),
        };
        let mut children: Vec<PathBuf> = std::fs::read_dir(path)
            .map_err(|source| ArchiveError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .collect();
        children.sort();
        for child in children {
            collect_path(&child, Some(&next_prefix), inputs, specs)?;
        }
    }
    Ok(())
}

#[must_use]
pub fn guess_mime(path: &Path) -> String {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("mp4") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("mp3") => "audio/mpeg",
        Some("flac") => "audio/flac",
        Some("pdf") => "application/pdf",
        Some("txt" | "md" | "log") => "text/plain",
        Some("apk") => "application/vnd.android.package-archive",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
    .to_owned()
}

struct CentralEntryRecord {
    name_bytes: Vec<u8>,
    crc32: u32,
    size: u64,
    local_header_offset: u64,
}

struct OffsetWriter<W> {
    inner: W,
    written: u64,
}

impl<W: Write> OffsetWriter<W> {
    const fn new(inner: W) -> Self {
        Self { inner, written: 0 }
    }

    fn write_all_tracked(&mut self, buf: &[u8]) -> Result<(), ArchiveError> {
        self.inner.write_all(buf)?;
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(())
    }

    fn write_u16(&mut self, val: u16) -> Result<(), ArchiveError> {
        self.write_all_tracked(&val.to_le_bytes())
    }

    fn write_u32(&mut self, val: u32) -> Result<(), ArchiveError> {
        self.write_all_tracked(&val.to_le_bytes())
    }

    fn write_u64(&mut self, val: u64) -> Result<(), ArchiveError> {
        self.write_all_tracked(&val.to_le_bytes())
    }

    fn flush(&mut self) -> Result<(), ArchiveError> {
        self.inner.flush()?;
        Ok(())
    }
}

fn hash_file_crc32(
    path: &Path,
    buffer: &mut [u8],
    is_cancelled: &impl Fn() -> bool,
) -> Result<(u32, u64), ArchiveError> {
    let mut file = File::open(path).map_err(|source| ArchiveError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Hasher::new();
    let mut size = 0u64;
    loop {
        if is_cancelled() {
            return Err(ArchiveError::Cancelled);
        }
        let n = file.read(buffer).map_err(|source| ArchiveError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        size = size.saturating_add(n as u64);
    }
    Ok((hasher.finalize(), size))
}

/// Write an MTA-compatible streaming ZIP (`"{index}/{archive_name}"`, uncompressed `Stored`
/// for maximum Wi-Fi Direct throughput).
pub fn write_mta_zip_stream<W: Write>(
    files: &[ZipInputFile],
    writer: W,
    mut on_progress: impl FnMut(u64),
    is_cancelled: impl Fn() -> bool,
) -> Result<u64, ArchiveError> {
    if files.is_empty() {
        return Err(ArchiveError::EmptySelection);
    }

    let mut out = OffsetWriter::new(writer);
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut central_records = Vec::with_capacity(files.len());
    let mut total_payload_written = 0u64;

    for (idx, item) in files.iter().enumerate() {
        if is_cancelled() {
            return Err(ArchiveError::Cancelled);
        }
        let rec = write_local_entry(
            &mut out,
            idx,
            item,
            &mut buffer,
            &mut total_payload_written,
            &mut on_progress,
            &is_cancelled,
        )?;
        central_records.push(rec);
    }

    let cd_offset = out.written;
    let mut any_zip64_entry = false;
    for rec in &central_records {
        any_zip64_entry |= write_central_header(&mut out, rec)?;
    }

    let cd_size = out.written.saturating_sub(cd_offset);
    write_eocd(
        &mut out,
        central_records.len() as u64,
        cd_offset,
        cd_size,
        any_zip64_entry,
    )?;
    out.flush()?;

    Ok(total_payload_written)
}

fn write_local_entry<W: Write>(
    out: &mut OffsetWriter<W>,
    idx: usize,
    item: &ZipInputFile,
    buffer: &mut [u8],
    total_payload_written: &mut u64,
    on_progress: &mut impl FnMut(u64),
    is_cancelled: &impl Fn() -> bool,
) -> Result<CentralEntryRecord, ArchiveError> {
    let entry_path = format!("{idx}/{}", item.archive_name.replace('\\', "/"));
    let name_bytes = entry_path.into_bytes();
    let name_len = u16::try_from(name_bytes.len())
        .map_err(|_| ArchiveError::FilenameTooLong(item.archive_name.clone()))?;

    let (crc32, size) = hash_file_crc32(&item.path, buffer, is_cancelled)?;
    let local_header_offset = out.written;
    let needs_zip64 = size >= u64::from(u32::MAX);
    let (version_needed, size_u32, extra_len) = if needs_zip64 {
        (VERSION_ZIP64, u32::MAX, 20u16)
    } else {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "guarded by size < u32::MAX above"
        )]
        (VERSION_DEFAULT, size as u32, 0u16)
    };

    out.write_u32(SIG_LOCAL_FILE_HEADER)?;
    out.write_u16(version_needed)?;
    out.write_u16(FLAG_UTF8)?;
    out.write_u16(METHOD_STORED)?;
    out.write_u16(0)?;
    out.write_u16(0)?;
    out.write_u32(crc32)?;
    out.write_u32(size_u32)?;
    out.write_u32(size_u32)?;
    out.write_u16(name_len)?;
    out.write_u16(extra_len)?;
    out.write_all_tracked(&name_bytes)?;
    if needs_zip64 {
        out.write_u16(ZIP64_EXTRA_TAG)?;
        out.write_u16(16)?;
        out.write_u64(size)?;
        out.write_u64(size)?;
    }

    let mut file = File::open(&item.path).map_err(|source| ArchiveError::Io {
        path: item.path.clone(),
        source,
    })?;
    let mut entry_streamed = 0u64;
    loop {
        if is_cancelled() {
            return Err(ArchiveError::Cancelled);
        }
        let read_len = file.read(buffer).map_err(|source| ArchiveError::Io {
            path: item.path.clone(),
            source,
        })?;
        if read_len == 0 {
            break;
        }
        entry_streamed = entry_streamed.saturating_add(read_len as u64);
        if entry_streamed > size {
            return Err(ArchiveError::FileSizeChanged {
                path: item.path.clone(),
                expected: size,
                actual: entry_streamed,
            });
        }
        out.write_all_tracked(&buffer[..read_len])?;
        *total_payload_written = total_payload_written.saturating_add(read_len as u64);
        on_progress(*total_payload_written);
    }
    if entry_streamed != size {
        return Err(ArchiveError::FileSizeChanged {
            path: item.path.clone(),
            expected: size,
            actual: entry_streamed,
        });
    }

    Ok(CentralEntryRecord {
        name_bytes,
        crc32,
        size,
        local_header_offset,
    })
}

fn write_central_header<W: Write>(
    out: &mut OffsetWriter<W>,
    rec: &CentralEntryRecord,
) -> Result<bool, ArchiveError> {
    let name_len = u16::try_from(rec.name_bytes.len()).map_err(|_| {
        ArchiveError::FilenameTooLong(String::from_utf8_lossy(&rec.name_bytes).into_owned())
    })?;
    let large_size = rec.size >= u64::from(u32::MAX);
    let large_offset = rec.local_header_offset >= u64::from(u32::MAX);
    let entry_zip64 = large_size || large_offset;

    let mut zip64_payload_len = 0u16;
    if large_size {
        zip64_payload_len += 16;
    }
    if large_offset {
        zip64_payload_len += 8;
    }
    let extra_len = if zip64_payload_len > 0 {
        zip64_payload_len + 4
    } else {
        0
    };
    let version_needed = if entry_zip64 {
        VERSION_ZIP64
    } else {
        VERSION_DEFAULT
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to u32::MAX when >= u32::MAX"
    )]
    let size_u32 = if large_size {
        u32::MAX
    } else {
        rec.size as u32
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to u32::MAX when >= u32::MAX"
    )]
    let offset_u32 = if large_offset {
        u32::MAX
    } else {
        rec.local_header_offset as u32
    };

    out.write_u32(SIG_CENTRAL_DIR_HEADER)?;
    out.write_u16(VERSION_MADE_BY_UNIX)?;
    out.write_u16(version_needed)?;
    out.write_u16(FLAG_UTF8)?;
    out.write_u16(METHOD_STORED)?;
    out.write_u16(0)?;
    out.write_u16(0)?;
    out.write_u32(rec.crc32)?;
    out.write_u32(size_u32)?;
    out.write_u32(size_u32)?;
    out.write_u16(name_len)?;
    out.write_u16(extra_len)?;
    out.write_u16(0)?;
    out.write_u16(0)?;
    out.write_u16(0)?;
    out.write_u32(0)?;
    out.write_u32(offset_u32)?;
    out.write_all_tracked(&rec.name_bytes)?;

    if zip64_payload_len > 0 {
        out.write_u16(ZIP64_EXTRA_TAG)?;
        out.write_u16(zip64_payload_len)?;
        if large_size {
            out.write_u64(rec.size)?;
            out.write_u64(rec.size)?;
        }
        if large_offset {
            out.write_u64(rec.local_header_offset)?;
        }
    }

    Ok(entry_zip64)
}

fn write_eocd<W: Write>(
    out: &mut OffsetWriter<W>,
    entry_count: u64,
    cd_offset: u64,
    cd_size: u64,
    any_zip64_entry: bool,
) -> Result<(), ArchiveError> {
    let needs_zip64_eocd = any_zip64_entry
        || cd_offset >= u64::from(u32::MAX)
        || cd_size >= u64::from(u32::MAX)
        || entry_count >= u64::from(u16::MAX);

    if needs_zip64_eocd {
        let zip64_eocd_offset = out.written;
        out.write_u32(SIG_ZIP64_EOCD)?;
        out.write_u64(44)?;
        out.write_u16(VERSION_MADE_BY_UNIX)?;
        out.write_u16(VERSION_ZIP64)?;
        out.write_u32(0)?;
        out.write_u32(0)?;
        out.write_u64(entry_count)?;
        out.write_u64(entry_count)?;
        out.write_u64(cd_size)?;
        out.write_u64(cd_offset)?;

        out.write_u32(SIG_ZIP64_EOCD_LOCATOR)?;
        out.write_u32(0)?;
        out.write_u64(zip64_eocd_offset)?;
        out.write_u32(1)?;
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to u16::MAX when >= u16::MAX"
    )]
    let count_u16 = if entry_count >= u64::from(u16::MAX) {
        u16::MAX
    } else {
        entry_count as u16
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to u32::MAX when >= u32::MAX"
    )]
    let cd_size_u32 = if cd_size >= u64::from(u32::MAX) {
        u32::MAX
    } else {
        cd_size as u32
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to u32::MAX when >= u32::MAX"
    )]
    let cd_offset_u32 = if cd_offset >= u64::from(u32::MAX) {
        u32::MAX
    } else {
        cd_offset as u32
    };

    out.write_u32(SIG_EOCD)?;
    out.write_u16(0)?;
    out.write_u16(0)?;
    out.write_u16(count_u16)?;
    out.write_u16(count_u16)?;
    out.write_u32(cd_size_u32)?;
    out.write_u32(cd_offset_u32)?;
    out.write_u16(0)?;
    Ok(())
}

fn sanitize_component(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn safe_relative_entry_path(raw_name: &str) -> PathBuf {
    let normalized = raw_name.replace('\\', "/");
    let stripped = match normalized.split_once('/') {
        Some((head, rest)) if !head.is_empty() && head.bytes().all(|b| b.is_ascii_digit()) => rest,
        _ => normalized.as_str(),
    };

    let mut rel = PathBuf::new();
    for seg in stripped.split('/') {
        if let Some(clean) = sanitize_component(seg) {
            for comp in Path::new(&clean).components() {
                if let Component::Normal(part) = comp {
                    rel.push(part);
                }
            }
        }
    }

    if rel.as_os_str().is_empty() {
        rel.push("file");
    }
    rel
}

fn create_unique_file(dest: &Path) -> Result<(PathBuf, File), ArchiveError> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|source| ArchiveError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    match OpenOptions::new().write(true).create_new(true).open(dest) {
        Ok(f) => return Ok((dest.to_path_buf(), f)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(ArchiveError::Io {
                path: dest.to_path_buf(),
                source,
            });
        }
    }

    let parent = dest.parent().unwrap_or_else(|| Path::new(""));
    let stem = dest.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = dest.extension().and_then(|s| s.to_str());

    for n in 1u32..=10_000 {
        let filename = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({n}).{e}"),
            _ => format!("{stem} ({n})"),
        };
        let candidate = parent.join(filename);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => return Ok((candidate, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(ArchiveError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(ArchiveError::InvalidArchive(format!(
        "too many filename collisions for {}",
        dest.display()
    )))
}

/// Extract an MTA ZIP archive from `zip_path` into `save_dir` safely, stripping traversal/prefix
/// segments and avoiding overwrites via numeric suffixes (`name (1).ext`).
pub fn extract_mta_zip_archive(
    zip_path: &Path,
    save_dir: &Path,
    mut on_progress: impl FnMut(u64),
    is_cancelled: impl Fn() -> bool,
) -> Result<Vec<ExtractedFile>, ArchiveError> {
    let zip_file = File::open(zip_path).map_err(|source| ArchiveError::Io {
        path: zip_path.to_path_buf(),
        source,
    })?;
    let mut archive =
        zip::ZipArchive::new(zip_file).map_err(|e| ArchiveError::Zip(e.to_string()))?;

    std::fs::create_dir_all(save_dir).map_err(|source| ArchiveError::Io {
        path: save_dir.to_path_buf(),
        source,
    })?;

    let mut extracted = Vec::new();
    let mut extracted_total = 0u64;
    let mut buffer = vec![0u8; 256 * 1024];

    for idx in 0..archive.len() {
        if is_cancelled() {
            return Err(ArchiveError::Cancelled);
        }
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| ArchiveError::Zip(e.to_string()))?;
        if entry.is_dir() {
            continue;
        }

        let rel_path = safe_relative_entry_path(entry.name());
        let desired_path = save_dir.join(&rel_path);
        let (final_path, mut out_file) = create_unique_file(&desired_path)?;

        let mut file_bytes = 0u64;
        loop {
            if is_cancelled() {
                drop(out_file);
                let _ = std::fs::remove_file(&final_path);
                return Err(ArchiveError::Cancelled);
            }
            let n = entry.read(&mut buffer).map_err(|source| ArchiveError::Io {
                path: final_path.clone(),
                source,
            })?;
            if n == 0 {
                break;
            }
            out_file
                .write_all(&buffer[..n])
                .map_err(|source| ArchiveError::Io {
                    path: final_path.clone(),
                    source,
                })?;
            file_bytes = file_bytes.saturating_add(n as u64);
            extracted_total = extracted_total.saturating_add(n as u64);
            on_progress(extracted_total);
        }
        out_file.flush().map_err(|source| ArchiveError::Io {
            path: final_path.clone(),
            source,
        })?;

        let display_name = final_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_owned();
        extracted.push(ExtractedFile {
            path: final_path,
            name: display_name,
            size: file_bytes,
        });
    }

    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use zip::ZipArchive;

    #[test]
    fn streams_valid_mta_zip_archive_with_indexed_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f1 = dir.path().join("hello.txt");
        let sub = dir.path().join("album");
        std::fs::create_dir_all(&sub).expect("mkdir");
        let f2 = sub.join("pic.png");
        std::fs::write(&f1, b"hello world").expect("write f1");
        std::fs::write(&f2, b"\x89PNG\r\n\x1a\n").expect("write f2");

        let (inputs, specs) = collect_zip_inputs(&[f1, sub]).expect("collect");
        assert_eq!(specs.len(), 2);

        let mut out = Vec::new();
        let mut last_progress = 0;
        let written = write_mta_zip_stream(&inputs, &mut out, |p| last_progress = p, || false)
            .expect("zip stream");
        assert_eq!(written, 19);
        assert_eq!(last_progress, 19);

        let mut archive = ZipArchive::new(Cursor::new(out)).expect("open zip");
        assert_eq!(archive.len(), 2);
        {
            let mut e0 = archive.by_name("0/hello.txt").expect("entry 0");
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut e0, &mut buf).expect("read");
            assert_eq!(buf, b"hello world");
        }
        {
            let e1 = archive.by_name("1/album/pic.png").expect("entry 1");
            assert_eq!(e1.size(), 8);
        }
    }

    #[test]
    fn streams_utf8_and_empty_files_without_data_descriptor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let empty = dir.path().join("空文件.txt");
        let photo = dir.path().join("测试照片.jpg");
        std::fs::write(&empty, b"").expect("write empty");
        std::fs::write(&photo, b"jpeg-bytes").expect("write photo");

        let (inputs, specs) = collect_zip_inputs(&[empty, photo]).expect("collect");
        assert_eq!(specs.len(), 2);

        let mut out = Vec::new();
        let written = write_mta_zip_stream(&inputs, &mut out, |_| {}, || false).expect("zip");
        assert_eq!(written, 10);

        let mut archive = ZipArchive::new(Cursor::new(out)).expect("open zip");
        assert_eq!(archive.len(), 2);
        {
            let e0 = archive.by_name("0/空文件.txt").expect("empty entry");
            assert_eq!(e0.size(), 0);
        }
        {
            let mut e1 = archive.by_name("1/测试照片.jpg").expect("photo entry");
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut e1, &mut buf).expect("read");
            assert_eq!(buf, b"jpeg-bytes");
        }
    }

    #[test]
    fn extracts_stored_and_deflated_archives_safely_with_collision_suffix() {
        use zip::CompressionMethod;
        use zip::write::SimpleFileOptions;

        let dir = tempfile::tempdir().expect("tempdir");
        let zip_path = dir.path().join("incoming.zip");
        let out_dir = dir.path().join("saved");
        std::fs::create_dir_all(&out_dir).expect("mkdir");
        std::fs::write(out_dir.join("photo.jpg"), b"existing").expect("pre-seed");

        {
            let file = File::create(&zip_path).expect("create zip");
            let mut zw = zip::ZipWriter::new(file);

            let deflated =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("0/photo.jpg", deflated).expect("start 0");
            zw.write_all(b"new-photo-data").expect("write 0");

            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("1/../../evil:bad?.txt", stored)
                .expect("start 1");
            zw.write_all(b"safe-inside-save-dir").expect("write 1");

            zw.start_file("2/相册/中文图片.png", deflated)
                .expect("start 2");
            zw.write_all(b"png-payload").expect("write 2");
            zw.finish().expect("finish zip");
        }

        let mut last_progress = 0;
        let files = extract_mta_zip_archive(&zip_path, &out_dir, |p| last_progress = p, || false)
            .expect("extract");
        assert_eq!(files.len(), 3);
        assert!(last_progress > 0);

        // Existing photo.jpg untouched; incoming becomes "photo (1).jpg"
        assert_eq!(
            std::fs::read(out_dir.join("photo.jpg")).expect("read orig"),
            b"existing"
        );
        assert_eq!(
            std::fs::read(out_dir.join("photo (1).jpg")).expect("read dedup"),
            b"new-photo-data"
        );

        // Traversal entry stays strictly inside out_dir with sanitized name
        let evil_safe = out_dir.join("evil_bad_.txt");
        assert_eq!(
            std::fs::read(&evil_safe).expect("read sanitized"),
            b"safe-inside-save-dir"
        );

        // Nested Chinese path preserved
        assert_eq!(
            std::fs::read(out_dir.join("相册").join("中文图片.png")).expect("read cjk"),
            b"png-payload"
        );
    }
}
