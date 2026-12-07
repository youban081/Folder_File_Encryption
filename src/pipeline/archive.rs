//! Streaming TAR packing/unpacking over bounded memory pipes and path safety validation.

use super::*;

struct PipeInner {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    writer_closed: bool,
    reader_closed: bool,
}

struct PipeShared {
    inner: Mutex<PipeInner>,
    not_empty: Condvar,
    not_full: Condvar,
}

struct PipeWriter {
    shared: Arc<PipeShared>,
}

struct PipeReader {
    shared: Arc<PipeShared>,
}

fn memory_pipe(capacity: usize) -> (PipeWriter, PipeReader) {
    let shared = Arc::new(PipeShared {
        inner: Mutex::new(PipeInner {
            buf: vec![0u8; capacity.max(4096)],
            head: 0,
            len: 0,
            writer_closed: false,
            reader_closed: false,
        }),
        not_empty: Condvar::new(),
        not_full: Condvar::new(),
    });
    (
        PipeWriter {
            shared: Arc::clone(&shared),
        },
        PipeReader { shared },
    )
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cap = inner.buf.len();
        while inner.len == cap && !inner.reader_closed {
            inner = self
                .shared
                .not_full
                .wait(inner)
                .unwrap_or_else(|e| e.into_inner());
        }
        if inner.reader_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "streaming pipe reader closed",
            ));
        }

        let free = cap - inner.len;
        let to_write = buf.len().min(free);
        let tail = (inner.head + inner.len) % cap;
        let first = to_write.min(cap - tail);
        inner.buf[tail..tail + first].copy_from_slice(&buf[..first]);
        let second = to_write - first;
        if second > 0 {
            inner.buf[..second].copy_from_slice(&buf[first..to_write]);
        }
        inner.len += to_write;
        self.shared.not_empty.notify_one();
        Ok(to_write)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.writer_closed = true;
        self.shared.not_empty.notify_all();
    }
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        while inner.len == 0 && !inner.writer_closed {
            inner = self
                .shared
                .not_empty
                .wait(inner)
                .unwrap_or_else(|e| e.into_inner());
        }
        if inner.len == 0 {
            return Ok(0);
        }

        let cap = inner.buf.len();
        let to_read = buf.len().min(inner.len);
        let head = inner.head;
        let first = to_read.min(cap - head);
        buf[..first].copy_from_slice(&inner.buf[head..head + first]);
        let second = to_read - first;
        if second > 0 {
            buf[first..to_read].copy_from_slice(&inner.buf[..second]);
        }
        inner.head = (head + to_read) % cap;
        inner.len -= to_read;
        self.shared.not_full.notify_one();
        Ok(to_read)
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.reader_closed = true;
        self.shared.not_full.notify_all();
    }
}

pub(super) fn is_broken_pipe_error(err: &FfenError) -> bool {
    matches!(err, FfenError::Io(e) if e.kind() == io::ErrorKind::BrokenPipe)
}

pub(super) enum TarInput<'a> {
    Disk(&'a Path, &'a str),
    Memory(&'a [u8], &'a str),
}

/// Streams a tar archive containing `manifest_name` and `files` directly into
/// `crypto::encrypt_stream` without writing an intermediate `.tar` file to disk.
/// When `compress` is `true`, the tar stream is gzip-compressed before AEAD encryption.
#[allow(clippy::too_many_arguments)]
pub(super) fn pack_and_encrypt_tar<M: Serialize>(
    dst_path: &Path,
    manifest_name: &str,
    manifest: &M,
    files: &[TarInput<'_>],
    key: &Key256,
    cipher: CipherSuite,
    layer_kind: LayerKind,
    entry_id: Uuid,
    compress: bool,
    cancel: Option<&AtomicBool>,
) -> Result<crypto::EncryptStats> {
    let manifest_bytes = serde_json::to_vec(manifest)?;
    if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES || files.len() >= MAX_ARCHIVE_ENTRIES {
        return Err(FfenError::InvalidFormat(
            "Vault exceeds manifest or entry limit; original retained".into(),
        ));
    }
    let mut dst_writer = BufWriter::with_capacity(256 * 1024, create_private_file(dst_path)?);
    let (pipe_writer, mut pipe_reader) = memory_pipe(STREAM_PIPE_CAPACITY);

    let (tar_res, enc_res) = std::thread::scope(|s| {
        let tar_handle = s.spawn(move || -> Result<()> {
            fn write_tar_entries<W: Write>(
                out: W,
                manifest_name: &str,
                manifest_bytes: &[u8],
                files: &[TarInput<'_>],
                cancel: Option<&AtomicBool>,
            ) -> Result<W> {
                let mut builder = tar::Builder::new(out);

                let mut header = tar::Header::new_gnu();
                header.set_size(manifest_bytes.len() as u64);
                header.set_mode(0o644);
                header.set_entry_type(tar::EntryType::Regular);
                header.set_cksum();

                builder
                    .append_data(&mut header, manifest_name, manifest_bytes)
                    .map_err(|e| {
                        FfenError::Archive(format!("Failed to append {manifest_name} to tar: {e}"))
                    })?;

                for item in files {
                    if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
                        return Err(FfenError::Cancelled);
                    }
                    match item {
                        TarInput::Disk(disk_path, tar_name) => {
                            let mut f = File::open(disk_path).map_err(|e| {
                                FfenError::Archive(format!(
                                    "Failed to open '{tar_name}' for tar: {e}"
                                ))
                            })?;
                            let size = f.metadata()?.len();
                            let mut entry_header = tar::Header::new_gnu();
                            entry_header.set_size(size);
                            entry_header.set_mode(0o644);
                            entry_header.set_entry_type(tar::EntryType::Regular);
                            entry_header.set_cksum();
                            builder
                                .append_data(&mut entry_header, tar_name, &mut f)
                                .map_err(|e| {
                                    FfenError::Archive(format!(
                                        "Failed to append '{tar_name}' to tar: {e}"
                                    ))
                                })?;
                        }
                        TarInput::Memory(bytes, tar_name) => {
                            let mut entry_header = tar::Header::new_gnu();
                            entry_header.set_size(bytes.len() as u64);
                            entry_header.set_mode(0o644);
                            entry_header.set_entry_type(tar::EntryType::Regular);
                            entry_header.set_cksum();
                            builder
                                .append_data(&mut entry_header, tar_name, *bytes)
                                .map_err(|e| {
                                    FfenError::Archive(format!(
                                        "Failed to append '{tar_name}' to tar: {e}"
                                    ))
                                })?;
                        }
                    }
                }

                builder
                    .into_inner()
                    .map_err(|e| FfenError::Archive(format!("Failed to finalize tar archive: {e}")))
            }

            // Buffer small tar header/padding writes to reduce pipe mutex & condvar contention.
            let buffered = BufWriter::with_capacity(64 * 1024, pipe_writer);
            if compress {
                let gz = flate2::write::GzEncoder::new(buffered, flate2::Compression::fast());
                let gz = write_tar_entries(gz, manifest_name, &manifest_bytes, files, cancel)?;
                let mut inner = gz.finish()?;
                inner.flush()?;
            } else {
                let mut inner =
                    write_tar_entries(buffered, manifest_name, &manifest_bytes, files, cancel)?;
                inner.flush()?;
            }
            Ok(())
        });

        let enc_res = crypto::encrypt_stream_with_cancel(
            &mut pipe_reader,
            &mut dst_writer,
            key,
            cipher,
            layer_kind,
            entry_id,
            crypto::DEFAULT_CHUNK_SIZE,
            |_| {},
            cancel,
        );
        // Drop reader before joining so a consumer error unblocks the producer immediately.
        drop(pipe_reader);

        let tar_res = tar_handle.join().unwrap_or_else(|_| {
            Err(FfenError::Archive(
                "Tar packing thread panicked".to_string(),
            ))
        });
        (tar_res, enc_res)
    });

    let stats = match (enc_res, tar_res) {
        (Ok(stats), Ok(())) => stats,
        (Err(enc_err), _) => return Err(enc_err),
        (Ok(_), Err(tar_err)) => return Err(tar_err),
    };
    dst_writer.flush()?;
    let dst_file = dst_writer
        .into_inner()
        .map_err(|e| FfenError::Io(e.into_error()))?;
    dst_file.sync_all()?;
    Ok(stats)
}

/// Streams `crypto::decrypt_stream` directly into a flat tar unpacker without writing an
/// intermediate `.tar` file to disk. Every AEAD chunk is authenticated before any bytes reach
/// the unpacker, and disk output is written only inside the temporary staging directory `dst_dir`.
///
/// When `allow_inmem` is `true`, small entries (up to `SMALL_FILE_INMEM_LIMIT` each, capped at
/// `INMEM_BUDGET_BYTES` total) are returned in the `HashMap` to avoid thousands of temp file
/// create/open/delete syscalls.
pub(super) fn decrypt_and_unpack_tar_flat(
    vault_path: &Path,
    dst_dir: &Path,
    key: &Key256,
    allow_inmem: bool,
    cancel: Option<&AtomicBool>,
) -> Result<HashMap<String, Vec<u8>>> {
    decrypt_and_unpack_tar_flat_filtered(vault_path, dst_dir, key, allow_inmem, None, cancel)
}

/// Streams `crypto::decrypt_stream` directly into a flat tar unpacker, optionally unpacking
/// only entries whose names appear in `only_names` (skipping all other entries without writing
/// them to disk).
pub(super) fn decrypt_and_unpack_tar_flat_filtered(
    vault_path: &Path,
    dst_dir: &Path,
    key: &Key256,
    allow_inmem: bool,
    only_names: Option<&HashSet<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<HashMap<String, Vec<u8>>> {
    fs::create_dir_all(dst_dir)?;
    let mut src_reader = BufReader::with_capacity(256 * 1024, File::open(vault_path)?);
    let (mut pipe_writer, pipe_reader) = memory_pipe(STREAM_PIPE_CAPACITY);

    let (dec_res, unpack_res) = std::thread::scope(|s| {
        let dec_handle = s.spawn(move || -> Result<()> {
            crypto::decrypt_stream_with_cancel(
                &mut src_reader,
                &mut pipe_writer,
                key,
                |_| {},
                cancel,
            )?;
            pipe_writer.flush()?;
            Ok(())
        });

        // Buffer small 512-byte tar header reads to reduce pipe mutex & condvar contention.
        let mut buf_pipe_reader = BufReader::with_capacity(64 * 1024, pipe_reader);
        let unpack_res = unpack_tar_flat_buf_reader(
            &mut buf_pipe_reader,
            dst_dir,
            allow_inmem,
            only_names,
            cancel,
        );
        // Drop reader before joining so an unpack error unblocks decrypt_stream immediately.
        drop(buf_pipe_reader);

        let dec_res = dec_handle
            .join()
            .unwrap_or_else(|_| Err(FfenError::Crypto("Decryption thread panicked".to_string())));
        (dec_res, unpack_res)
    });

    match (dec_res, unpack_res) {
        (Ok(()), Ok(inmem)) => Ok(inmem),
        (Err(dec_err), Err(unpack_err)) if is_broken_pipe_error(&dec_err) => Err(unpack_err),
        (Err(dec_err), _) => Err(dec_err),
        (Ok(()), Err(unpack_err)) => Err(unpack_err),
    }
}

/// Fast manifest-only reader: decrypts the encrypted tar stream just far enough to extract
/// `manifest_name` (always the first tar entry), stopping immediately without unpacking any
/// `.enc` payloads to disk.
pub(super) fn decrypt_and_read_manifest_only(
    vault_path: &Path,
    key: &Key256,
    manifest_name: &str,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    let mut src_reader = BufReader::with_capacity(256 * 1024, File::open(vault_path)?);
    let (mut pipe_writer, pipe_reader) = memory_pipe(STREAM_PIPE_CAPACITY);

    let (dec_res, read_res) = std::thread::scope(|s| {
        let dec_handle = s.spawn(move || -> Result<()> {
            crypto::decrypt_stream_with_cancel(
                &mut src_reader,
                &mut pipe_writer,
                key,
                |_| {},
                cancel,
            )?;
            pipe_writer.flush()?;
            Ok(())
        });

        let mut buf_pipe_reader = BufReader::with_capacity(64 * 1024, pipe_reader);
        let read_res = read_single_tar_entry(&mut buf_pipe_reader, manifest_name, cancel);
        drop(buf_pipe_reader);

        let dec_res = dec_handle
            .join()
            .unwrap_or_else(|_| Err(FfenError::Crypto("Decryption thread panicked".to_string())));
        (dec_res, read_res)
    });

    match (read_res, dec_res) {
        (Ok(bytes), Ok(())) => Ok(bytes),
        // Early stop after reading manifest causes expected BrokenPipe in decrypt thread.
        (Ok(bytes), Err(dec_err)) if is_broken_pipe_error(&dec_err) => Ok(bytes),
        (Ok(_), Err(dec_err)) => Err(dec_err),
        (Err(read_err), Err(dec_err)) if is_broken_pipe_error(&dec_err) => Err(read_err),
        (Err(_), Err(dec_err)) => Err(dec_err),
        (Err(read_err), Ok(())) => Err(read_err),
    }
}

/// Wrapper that hard-caps total bytes read from a stream (e.g., `GzDecoder`) to defend
/// against decompression bombs and oversized TAR PAX/GNU extended headers.
struct BoundedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            remaining: max_bytes,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_read = (buf.len() as u64).min(self.remaining.saturating_add(1)) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        if n as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Decompressed archive stream exceeds maximum allowed size",
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn read_single_tar_entry<R: io::BufRead>(
    reader: &mut R,
    target_name: &str,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    // Manifest must be the first entry; bound total decompressed bytes so crafted PAX/GNU
    // extended headers or gzip bombs cannot allocate unbounded memory.
    let manifest_stream_cap = MAX_MANIFEST_BYTES.saturating_add(1024 * 1024);
    let is_gzip = reader
        .fill_buf()
        .map(|b| b.len() >= 2 && b[0] == 0x1f && b[1] == 0x8b)
        .unwrap_or(false);
    if is_gzip {
        let mut gz = BoundedReader::new(flate2::read::GzDecoder::new(reader), manifest_stream_cap);
        read_single_tar_entry_raw(&mut gz, target_name, cancel)
    } else {
        let mut bounded = BoundedReader::new(reader, manifest_stream_cap);
        read_single_tar_entry_raw(&mut bounded, target_name, cancel)
    }
}

fn read_single_tar_entry_raw<R: Read>(
    reader: &mut R,
    target_name: &str,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    let mut archive = tar::Archive::new(reader);
    if let Some(entry_res) = archive
        .entries()
        .map_err(|e| FfenError::Archive(format!("Failed to read tar entries: {e}")))?
        .next()
    {
        if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(FfenError::Cancelled);
        }
        let mut entry =
            entry_res.map_err(|e| FfenError::Archive(format!("Failed to read tar entry: {e}")))?;
        if !entry.header().entry_type().is_file() {
            return Err(FfenError::Archive(
                "Unexpected non-regular file entry inside vault tar archive".to_string(),
            ));
        }
        let entry_path = entry
            .path()
            .map_err(|e| FfenError::Archive(format!("Invalid tar entry path: {e}")))?;
        let name = entry_path.to_str().ok_or_else(|| {
            FfenError::Archive("Non-UTF-8 entry name inside vault tar archive".to_string())
        })?;
        validate_single_name(name)?;
        if name == target_name {
            let size = entry.header().size().unwrap_or(u64::MAX);
            if size > MAX_MANIFEST_BYTES {
                return Err(FfenError::InvalidFormat(format!(
                    "Manifest '{target_name}' exceeds maximum size ({MAX_MANIFEST_BYTES} bytes)"
                )));
            }
            let mut buf = Vec::with_capacity(size as usize);
            entry.read_to_end(&mut buf)?;
            return Ok(buf);
        }
        return Err(FfenError::InvalidFormat(
            "Manifest must be the first archive entry".into(),
        ));
    }
    Err(FfenError::InvalidFormat(format!(
        "Missing {target_name} inside vault tar archive"
    )))
}

fn unpack_tar_flat_buf_reader<R: io::BufRead>(
    reader: &mut R,
    dst_dir: &Path,
    allow_inmem: bool,
    only_names: Option<&HashSet<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<HashMap<String, Vec<u8>>> {
    // Allow logical vault bytes plus TAR header overhead (512 bytes per entry + 64 MiB slack).
    let archive_stream_cap = MAX_VAULT_BYTES
        .saturating_add((MAX_ARCHIVE_ENTRIES as u64).saturating_mul(1024))
        .saturating_add(64 * 1024 * 1024);
    let is_gzip = reader
        .fill_buf()
        .map(|b| b.len() >= 2 && b[0] == 0x1f && b[1] == 0x8b)
        .unwrap_or(false);
    if is_gzip {
        let mut gz = BoundedReader::new(flate2::read::GzDecoder::new(reader), archive_stream_cap);
        unpack_tar_flat_reader_inner(&mut gz, dst_dir, allow_inmem, only_names, cancel)
    } else {
        let mut bounded = BoundedReader::new(reader, archive_stream_cap);
        unpack_tar_flat_reader_inner(&mut bounded, dst_dir, allow_inmem, only_names, cancel)
    }
}

/// Unpacks a flat tar archive stream (containing only single-level regular files such as manifests
/// and UUID-named `.enc`/`.ffen` files) into `dst_dir` (or in-memory for small entries when
/// `allow_inmem` is `true`), rejecting any path traversal or nested paths.
#[allow(dead_code)]
pub(super) fn unpack_tar_flat_reader<R: Read>(
    reader: &mut R,
    dst_dir: &Path,
    allow_inmem: bool,
) -> Result<HashMap<String, Vec<u8>>> {
    unpack_tar_flat_reader_inner(reader, dst_dir, allow_inmem, None, None)
}

fn unpack_tar_flat_reader_inner<R: Read>(
    reader: &mut R,
    dst_dir: &Path,
    allow_inmem: bool,
    only_names: Option<&HashSet<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<HashMap<String, Vec<u8>>> {
    let mut archive = tar::Archive::new(reader);
    let mut copy_buf = vec![0u8; 256 * 1024];
    let mut in_memory: HashMap<String, Vec<u8>> = HashMap::new();
    let mut seen_entries_lower: HashSet<String> = HashSet::new();
    let mut entry_count: usize = 0;
    let mut inmem_used: u64 = 0;
    let mut total_unpacked: u64 = 0;
    // Query available disk space at most once per archive and track remaining budget in memory.
    let mut remaining_disk_budget: Option<u64> = None;

    for entry_res in archive
        .entries()
        .map_err(|e| FfenError::Archive(format!("Failed to read tar entries: {e}")))?
    {
        if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(FfenError::Cancelled);
        }
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(FfenError::Archive(format!(
                "Vault tar archive exceeds maximum allowed entries ({MAX_ARCHIVE_ENTRIES})"
            )));
        }

        let mut entry =
            entry_res.map_err(|e| FfenError::Archive(format!("Failed to read tar entry: {e}")))?;

        if !entry.header().entry_type().is_file() {
            return Err(FfenError::Archive(
                "Unexpected non-regular file entry inside vault tar archive".to_string(),
            ));
        }

        let entry_size = entry.header().size().unwrap_or(u64::MAX);
        let entry_path = entry
            .path()
            .map_err(|e| FfenError::Archive(format!("Invalid tar entry path: {e}")))?;
        let name = entry_path.to_str().ok_or_else(|| {
            FfenError::Archive("Non-UTF-8 entry name inside vault tar archive".to_string())
        })?;
        validate_single_name(name)?;
        if (name == FOLDER_MANIFEST_FILENAME || name == OUTER_MANIFEST_FILENAME)
            && entry_size > MAX_MANIFEST_BYTES
        {
            return Err(FfenError::InvalidFormat(
                "Manifest exceeds maximum size".into(),
            ));
        }
        total_unpacked = total_unpacked
            .checked_add(entry_size)
            .filter(|n| *n <= MAX_VAULT_BYTES)
            .ok_or_else(|| FfenError::Archive("Archive exceeds logical size limit".into()))?;
        if !seen_entries_lower.insert(name.to_lowercase()) {
            return Err(FfenError::Archive(format!(
                "Duplicate or case-colliding entry '{name}' inside vault tar archive"
            )));
        }

        if let Some(allowed) = only_names {
            if !allowed.contains(name) {
                continue;
            }
        }

        if allow_inmem
            && entry_size <= SMALL_FILE_INMEM_LIMIT + 1024
            && inmem_used.saturating_add(entry_size) <= INMEM_BUDGET_BYTES
        {
            let name_owned = name.to_string();
            let mut buf = Vec::with_capacity(entry_size as usize);
            entry.read_to_end(&mut buf)?;
            inmem_used = inmem_used.saturating_add(buf.len() as u64);
            in_memory.insert(name_owned, buf);
        } else {
            let out_path = dst_dir.join(name);
            let needed = entry_size.saturating_add(1024 * 1024);
            if remaining_disk_budget.is_none() {
                remaining_disk_budget = crate::secure_fs::available_disk_space(dst_dir);
            }
            if let Some(avail) = remaining_disk_budget {
                if avail < needed {
                    ensure_sufficient_disk_space(dst_dir, needed, "archive workspace")?;
                }
                remaining_disk_budget = Some(avail.saturating_sub(entry_size));
            }
            let mut out_file = create_private_file(&out_path)?;
            loop {
                if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
                    return Err(FfenError::Cancelled);
                }
                let n = entry.read(&mut copy_buf)?;
                if n == 0 {
                    break;
                }
                out_file.write_all(&copy_buf[..n])?;
            }
        }
    }

    Ok(in_memory)
}

pub(super) fn extract_utf8_file_name(path: &Path) -> Result<String> {
    let name = path.file_name().ok_or_else(|| {
        FfenError::InvalidPath(format!(
            "Path has no file or folder name: {}",
            path.display()
        ))
    })?;
    name.to_str()
        .map(|s| s.to_string())
        .ok_or_else(|| FfenError::InvalidPath(format!("Non-UTF-8 path name: {}", path.display())))
}

pub(super) fn normalize_relative_path(rel: &Path) -> Result<String> {
    let mut out = String::with_capacity(rel.as_os_str().len());
    for comp in rel.components() {
        match comp {
            Component::Normal(os_str) => {
                let s = os_str.to_str().ok_or_else(|| {
                    FfenError::InvalidPath(format!("Non-UTF-8 path component: {}", rel.display()))
                })?;
                if !out.is_empty() {
                    out.push('/');
                }
                out.push_str(s);
            }
            _ => {
                return Err(FfenError::InvalidPath(format!(
                    "Invalid relative path component in: {}",
                    rel.display()
                )));
            }
        }
    }
    if out.is_empty() {
        return Err(FfenError::InvalidPath("Empty relative path".to_string()));
    }
    Ok(out)
}

/// Validates a single filename or root directory name against separators, traversal,
/// drive prefixes, Windows Alternate Data Streams (`:`), control characters, trailing
/// dots/spaces, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`9`, `LPT1`-`9`).
pub(super) fn validate_single_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains(['<', '>', '"', '|', '?', '*'])
        || name.chars().any(|c| c.is_control())
    {
        return Err(FfenError::InvalidPath(format!(
            "Invalid file or folder name: '{name}'"
        )));
    }
    if name == "." || name == ".." {
        return Err(FfenError::InvalidPath(format!(
            "Path traversal not allowed in name: '{name}'"
        )));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(FfenError::InvalidPath(format!(
            "Trailing dot or space not allowed in name: '{name}'"
        )));
    }
    if is_windows_reserved_device_name(name) {
        return Err(FfenError::InvalidPath(format!(
            "Windows reserved device name not allowed: '{name}'"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(FfenError::InvalidPath(format!(
            "Unsafe path name: '{name}'"
        ))),
    }
}

pub(super) fn is_windows_reserved_device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name).trim_end();
    matches!(
        base.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
            | "CONIN$"
            | "CONOUT$"
    )
}

/// Validates a manifest relative path (normalized with `/` separators) against path traversal,
/// absolute paths, drive prefixes, and empty segments.
pub(super) fn validate_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.split('/').count() > MAX_PATH_DEPTH || rel.len() > 32 * 1024 {
        return Err(FfenError::InvalidPath(
            "Path exceeds supported depth or length".into(),
        ));
    }
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.starts_with('/') {
        return Err(FfenError::InvalidPath(format!(
            "Unsafe relative path in manifest: '{rel}'"
        )));
    }

    let mut out = PathBuf::new();
    for segment in rel.split('/') {
        validate_single_name(segment)?;
        out.push(segment);
    }

    if out.as_os_str().is_empty() {
        return Err(FfenError::InvalidPath(
            "Empty relative path in manifest".to_string(),
        ));
    }
    Ok(out)
}

#[derive(Default)]
pub(super) struct PortablePaths {
    components: HashMap<String, String>,
    files: HashSet<String>,
    dirs: HashSet<String>,
}

impl PortablePaths {
    pub(super) fn insert(&mut self, path: &str, is_file: bool) -> Result<()> {
        use unicode_normalization::UnicodeNormalization;
        validate_relative_path(path)?;
        let segments: Vec<_> = path.split('/').collect();
        for index in 1..=segments.len() {
            let prefix = segments[..index].join("/");
            let key = prefix.nfc().collect::<String>().to_lowercase();
            if let Some(existing) = self.components.get(&key) {
                if existing != &prefix {
                    return Err(FfenError::InvalidPath(format!(
                        "Case or Unicode path collision: '{existing}' and '{prefix}'"
                    )));
                }
            } else {
                self.components.insert(key.clone(), prefix);
            }
            if index < segments.len() || !is_file {
                if self.files.contains(&key) {
                    return Err(FfenError::InvalidPath(
                        "File/directory path collision".into(),
                    ));
                }
                self.dirs.insert(key);
            } else if self.dirs.contains(&key) || !self.files.insert(key) {
                return Err(FfenError::InvalidPath(
                    "Duplicate or conflicting file path".into(),
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn validate_manifest(manifest: &FolderManifest) -> Result<()> {
    if manifest.version != MANIFEST_VERSION
        || manifest
            .entries
            .len()
            .saturating_add(manifest.empty_dirs.len())
            >= MAX_ARCHIVE_ENTRIES
    {
        return Err(FfenError::InvalidFormat(
            "Unsupported manifest version or entry count".into(),
        ));
    }
    validate_single_name(&manifest.root_name)?;
    if manifest.is_single_file && (manifest.entries.len() != 1 || !manifest.empty_dirs.is_empty()) {
        return Err(FfenError::InvalidFormat(
            "Single-file manifest must contain exactly one file".into(),
        ));
    }
    let mut paths = PortablePaths::default();
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    let mut total = 0u64;
    for entry in &manifest.entries {
        if let Some(metadata) = &entry.metadata {
            metadata.modified_time()?;
        }
        paths.insert(&entry.rel_path, true)?;
        validate_single_name(&entry.enc_filename)?;
        if !ids.insert(entry.entry_id) || !names.insert(entry.enc_filename.to_lowercase()) {
            return Err(FfenError::InvalidFormat(
                "Duplicate encrypted file reference".into(),
            ));
        }
        if entry.plaintext_sha256.len() != 64 || hex::decode(&entry.plaintext_sha256).is_err() {
            return Err(FfenError::InvalidFormat("Invalid plaintext digest".into()));
        }
        total = total
            .checked_add(entry.plaintext_size)
            .filter(|n| *n <= MAX_VAULT_BYTES)
            .ok_or_else(|| FfenError::InvalidFormat("Vault exceeds logical size limit".into()))?;
    }
    for dir in &manifest.empty_dirs {
        paths.insert(dir, false)?;
    }
    Ok(())
}

pub(super) fn sanitize_filename_stem(stem: &str) -> String {
    let mut sanitized: String = stem
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .take(MAX_SAFE_STEM_CHARS)
        .collect();

    while sanitized.ends_with('.') || sanitized.ends_with(' ') {
        sanitized.pop();
    }

    if sanitized.is_empty() {
        "vault".to_string()
    } else {
        sanitized
    }
}

pub(super) fn short_uuid(id: Uuid) -> String {
    let mut buf = [0u8; 32];
    id.simple().encode_lower(&mut buf)[..8].to_string()
}

pub(super) fn create_output_dir(output_dir: &Path) -> Result<()> {
    crate::secure_fs::reject_links(output_dir)?;
    fs::create_dir_all(output_dir).map_err(|e| {
        FfenError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "Failed to create output directory '{}': {e}",
                output_dir.display()
            ),
        ))
    })
}

pub(super) fn attach_output_path_context(err: FfenError, target_path: &Path) -> FfenError {
    match err {
        FfenError::Io(e) => FfenError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "Failed to write output file '{}': {e}",
                target_path.display()
            ),
        )),
        other => other,
    }
}

// ---------------------------------------------------------------------------
