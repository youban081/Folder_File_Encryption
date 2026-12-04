//! Private staging directories and publication that never replaces an existing destination.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Create an owner-only file before any secret bytes are written.
pub(crate) fn create_private_file(path: &Path) -> io::Result<fs::File> {
    reject_links(path)?;
    #[cfg(windows)]
    {
        windows::create_private_file(path)
    }
    #[cfg(not(windows))]
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(path)
    }
}

/// Filesystem metadata must be committed before original deletion is authorized.
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub(crate) fn sync_tree(path: &Path) -> io::Result<()> {
    use rayon::prelude::*;
    if path.is_dir() {
        // Bridge the iterator rather than collecting every path in memory.
        walkdir::WalkDir::new(path)
            .into_iter()
            .par_bridge()
            .try_for_each(|entry| {
                let entry = entry.map_err(io::Error::other)?;
                if entry.file_type().is_dir() {
                    Ok(())
                } else {
                    fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(entry.path())?
                        .sync_all()
                }
            })?;
        // Directory entries become durable only after all file flushes complete.
        #[cfg(unix)]
        for entry in walkdir::WalkDir::new(path).contents_first(true) {
            let entry = entry.map_err(io::Error::other)?;
            if entry.file_type().is_dir() {
                fs::File::open(entry.path())?.sync_all()?;
            }
        }
    } else {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?
            .sync_all()?;
    }
    Ok(())
}

/// Reject attached streams which the content-only vault format cannot preserve.
pub(crate) fn reject_unpreserved_streams(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows::reject_unpreserved_streams(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

pub(crate) fn require_single_link(file: &fs::File) -> io::Result<()> {
    #[cfg(unix)]
    let links = {
        use std::os::unix::fs::MetadataExt;
        file.metadata()?.nlink()
    };
    #[cfg(windows)]
    let links = windows::link_count(file)?;
    #[cfg(not(any(unix, windows)))]
    return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Safe hardlink inspection is unavailable",
    ));
    #[cfg(any(unix, windows))]
    if links != 1 {
        return Err(io::Error::other(
            "Secure wipe refused: file has multiple hard links",
        ));
    }
    Ok(())
}

fn user_tag() -> String {
    #[cfg(unix)]
    {
        // SAFETY: POSIX `geteuid(2)` symbol from libc with exact C ABI signature.
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid takes no arguments and has no preconditions.
        unsafe { geteuid() }.to_string()
    }
    #[cfg(not(unix))]
    {
        "user".to_string()
    } // Windows already provides a per-user temporary directory.
}

/// Returns the available disk space in bytes for the filesystem containing `path`
/// (walking up to the nearest existing ancestor directory), or `None` if unavailable.
pub(crate) fn available_disk_space(path: &Path) -> Option<u64> {
    let existing = path.ancestors().find(|p| p.exists())?;
    let probe = if existing.is_file() {
        existing.parent().unwrap_or(existing)
    } else {
        existing
    };

    #[cfg(windows)]
    {
        windows::available_disk_space(probe)
    }
    #[cfg(unix)]
    {
        // Use POSIX `df -Pk` to avoid architecture-specific `struct statvfs` ABI layouts.
        let output = std::process::Command::new("df")
            .arg("-Pk")
            .arg("--")
            .arg(probe)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_df_pk_available_bytes(&stdout)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = probe;
        None
    }
}

/// Parses available bytes from POSIX `df -Pk` output, handling mount points and
/// filesystem names that contain spaces by anchoring on the `Capacity%` column.
#[cfg_attr(not(unix), allow(dead_code))]
fn parse_df_pk_available_bytes(stdout: &str) -> Option<u64> {
    let data_line = stdout.lines().nth(1)?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    // POSIX `df -Pk` columns: Filesystem 1024-blocks Used Available Capacity Mounted-on
    // Locate the Capacity column (e.g. "42%" or "100%") whose preceding 3 columns are u64s.
    for idx in (3..cols.len()).rev() {
        let cap = cols[idx];
        let is_capacity = cap
            .strip_suffix('%')
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
            || cap == "-";
        if is_capacity
            && cols[idx - 3].parse::<u64>().is_ok()
            && cols[idx - 2].parse::<u64>().is_ok()
        {
            if let Ok(avail_kib) = cols[idx - 1].parse::<u64>() {
                return avail_kib.checked_mul(1024);
            }
        }
    }
    None
}

pub(crate) fn workspace_root() -> PathBuf {
    std::env::temp_dir().join(format!("ffen-work-{}", user_tag()))
}

pub(crate) fn reject_links(path: &Path) -> io::Result<()> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        // On macOS, `/var` and `/tmp` are OS-managed symlinks to `/private/var` and `/private/tmp`.
        #[cfg(target_os = "macos")]
        if ancestor == Path::new("/var") || ancestor == Path::new("/tmp") {
            continue;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                #[cfg(windows)]
                let link = {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 {
                        // Only reject actual symlink / junction mount-point reparse points;
                        // allow cloud-sync placeholders (OneDrive IO_REPARSE_TAG_CLOUD_*).
                        windows::is_symlink_or_junction_reparse_point(ancestor)
                    } else {
                        false
                    }
                };
                #[cfg(not(windows))]
                let link = meta.file_type().is_symlink();
                if link {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Output path contains a link or reparse point",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    {
        windows::create_private_dir(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(path)
    }
}

/// Source and destination must be on the same filesystem. Publication is atomic and fails
/// on conflicts, including empty directories, dangling links and concurrent creators.
pub(crate) fn publish_new(src: &Path, dst: &Path) -> io::Result<()> {
    reject_links(dst)?;
    sync_tree(src)?;
    publish_new_inner(src, dst)?;
    sync_parent(dst)?;
    sync_parent(src)
}

fn publish_new_inner(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows::publish_new(src, dst)
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::{c_char, c_int, c_uint, CString};
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: Linux `renameat2(2)` syscall wrapper in libc with exact C ABI signature.
        unsafe extern "C" {
            fn renameat2(
                olddirfd: c_int,
                old: *const c_char,
                newdirfd: c_int,
                new: *const c_char,
                flags: c_uint,
            ) -> c_int;
        }
        let src = CString::new(src.as_os_str().as_bytes())?;
        let dst = CString::new(dst.as_os_str().as_bytes())?;
        // SAFETY: both C strings remain alive; AT_FDCWD and RENAME_NOREPLACE are Linux ABI constants.
        if unsafe { renameat2(-100, src.as_ptr(), -100, dst.as_ptr(), 1) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{c_char, c_int, c_uint, CString};
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: macOS `renamex_np(2)` symbol in libSystem with exact C ABI signature.
        unsafe extern "C" {
            fn renamex_np(old: *const c_char, new: *const c_char, flags: c_uint) -> c_int;
        }
        let src = CString::new(src.as_os_str().as_bytes())?;
        let dst = CString::new(dst.as_os_str().as_bytes())?;
        // SAFETY: valid terminated strings; RENAME_EXCL = 4 prevents replacement on macOS.
        if unsafe { renamex_np(src.as_ptr(), dst.as_ptr(), 4) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (src, dst);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Atomic no-replace publication is unavailable",
        ))
    }
}

pub(crate) struct PrivateWorkspace {
    path: PathBuf,
    owner: Option<fs::File>,
}

fn coordination_lock() -> io::Result<fs::File> {
    let path = std::env::temp_dir().join(format!("ffen-work-setup-{}.lock", user_tag()));
    reject_links(&path)?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    file.lock()?;
    Ok(file)
}

impl PrivateWorkspace {
    pub(crate) fn new_in(root: &Path) -> io::Result<Self> {
        reject_links(root)?;
        fs::create_dir_all(root)?;
        let _root_lock = coordination_lock()?;
        cleanup_stale(root)?;
        let path = root.join(format!(".ffen-work-{}", uuid::Uuid::new_v4()));
        create_private_dir(&path)?;
        // The marker is created last; directories without it are never treated as ours.
        let owner_res = (|| -> io::Result<fs::File> {
            let owner = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(path.join(".owner"))?;
            owner.try_lock().map_err(io::Error::other)?;
            Ok(owner)
        })();
        match owner_res {
            Ok(owner) => Ok(Self {
                path,
                owner: Some(owner),
            }),
            Err(e) => {
                let _ = fs::remove_dir_all(&path);
                Err(e)
            }
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateWorkspace {
    fn drop(&mut self) {
        // Hold the same lock as cleanup: releasing the marker and removing the tree must
        // not race another process attempting to clean this workspace.
        // Even if acquiring the coordination lock fails, still release and attempt cleanup
        // so plaintext staging files are never leaked.
        let _lock = coordination_lock().ok();
        self.owner.take();
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cleanup_stale(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|s| s.strip_prefix(".ffen-work-")) else {
            continue;
        };
        if uuid::Uuid::parse_str(id).is_err() {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        if reject_links(&path).is_err() {
            continue;
        }
        let marker = path.join(".owner");
        if reject_links(&marker).is_err() {
            continue;
        }
        let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(&marker) else {
            continue;
        };
        if file.try_lock().is_ok() {
            drop(file);
            // Only UUID workspaces with an unlocked ownership marker are eligible.
            // Best-effort removal: do not abort new workspace creation if one abandoned
            // directory has a transient OS handle.
            let _ = fs::remove_dir_all(path);
        }
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    pub(super) fn create_private_file(path: &Path) -> io::Result<fs::File> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::{
            Foundation::{LocalFree, INVALID_HANDLE_VALUE},
            Security::{
                Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SECURITY_ATTRIBUTES,
            },
            Storage::FileSystem::{
                CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
            },
        };
        let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = std::ptr::null_mut();
        let name = wide(path);
        // SAFETY: NUL terminated strings, valid out pointer and descriptor lifetime spans CreateFileW.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let handle = CreateFileW(
                name.as_ptr(),
                0xC0000000,
                0,
                &attrs,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            );
            let error = (handle == INVALID_HANDLE_VALUE).then(io::Error::last_os_error);
            LocalFree(descriptor);
            if let Some(error) = error {
                Err(error)
            } else {
                Ok(fs::File::from_raw_handle(handle))
            }
        }
    }

    pub(super) fn link_count(file: &fs::File) -> io::Result<u64> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
        // SAFETY: valid live file handle and writable output structure.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(u64::from(unsafe { info.assume_init() }.nNumberOfLinks))
    }

    pub(super) fn reject_unpreserved_streams(path: &Path) -> io::Result<()> {
        use windows_sys::Win32::{
            Foundation::{GetLastError, ERROR_HANDLE_EOF, INVALID_HANDLE_VALUE},
            Storage::FileSystem::{
                FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
                WIN32_FIND_STREAM_DATA,
            },
        };
        let mut data = std::mem::MaybeUninit::<WIN32_FIND_STREAM_DATA>::zeroed();
        // SAFETY: path is terminated and data is writable; handle closed below on all paths.
        let handle = unsafe {
            FindFirstStreamW(
                wide(path).as_ptr(),
                FindStreamInfoStandard,
                data.as_mut_ptr().cast(),
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let error = unsafe { GetLastError() };
            if error == ERROR_HANDLE_EOF {
                return Ok(());
            }
            // FAT/exFAT do not implement stream enumeration. Confirm the filesystem cannot
            // contain named streams instead of rejecting an otherwise supported source.
            use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
            use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
            let file = fs::OpenOptions::new()
                .read(true)
                .access_mode(0x80)
                .share_mode(7)
                .custom_flags(0x02200000)
                .open(path)?;
            let mut flags = 0;
            // SAFETY: live attribute-read handle, writable flags pointer, unused buffers null/zero.
            let inspected = unsafe {
                GetVolumeInformationByHandleW(
                    file.as_raw_handle(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut flags,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if inspected != 0 && flags & 0x00040000 == 0 {
                return Ok(());
            }
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        let result = (|| loop {
            let current = unsafe { data.assume_init_ref() };
            let n = current
                .cStreamName
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(current.cStreamName.len());
            if String::from_utf16_lossy(&current.cStreamName[..n]) != "::$DATA" {
                return Err(io::Error::other("Source has named NTFS streams; encryption refused to preserve all original data"));
            }
            if unsafe { FindNextStreamW(handle, data.as_mut_ptr().cast()) } == 0 {
                let error = unsafe { GetLastError() };
                return if error == ERROR_HANDLE_EOF {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(error as i32))
                };
            }
        })();
        unsafe {
            FindClose(handle);
        }
        result
    }
    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }
    // SAFETY: Standard Win32 advapi32 security descriptor conversion API.
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    struct Win32FindDataW {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        file_size_high: u32,
        file_size_low: u32,
        reserved0: u32,
        reserved1: u32,
        file_name: [u16; 260],
        alternate_file_name: [u16; 14],
    }
    // SAFETY: Standard Win32 kernel32 filesystem and heap APIs with exact ABI signatures.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn MoveFileExW(src: *const u16, dst: *const u16, flags: u32) -> i32;
        fn GetDiskFreeSpaceExW(
            directory_name: *const u16,
            free_bytes_available_to_caller: *mut u64,
            total_number_of_bytes: *mut u64,
            total_number_of_free_bytes: *mut u64,
        ) -> i32;
        fn FindFirstFileW(
            file_name: *const u16,
            find_file_data: *mut Win32FindDataW,
        ) -> *mut c_void;
        fn FindClose(handle: *mut c_void) -> i32;
    }
    fn wide(path: &Path) -> Vec<u16> {
        let raw: Vec<u16> = path.as_os_str().encode_wide().collect();
        // Add extended-length `\\?\` prefix for long absolute paths (>= 248 UTF-16 code units).
        if raw.len() >= 248 && path.is_absolute() && !raw.starts_with(&[b'\\' as u16, b'\\' as u16])
        {
            let mut prefixed = Vec::with_capacity(raw.len() + 5);
            prefixed.extend_from_slice(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
            prefixed.extend_from_slice(&raw);
            prefixed.push(0);
            prefixed
        } else {
            let mut out = Vec::with_capacity(raw.len() + 1);
            out.extend_from_slice(&raw);
            out.push(0);
            out
        }
    }
    pub(super) fn is_symlink_or_junction_reparse_point(path: &Path) -> bool {
        const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        let invalid_handle = (-1isize) as *mut c_void;
        let wide_path = wide(path);
        let mut data = std::mem::MaybeUninit::<Win32FindDataW>::zeroed();
        // SAFETY: `wide_path` is NUL-terminated UTF-16 and `data` points to valid uninit memory.
        let handle = unsafe { FindFirstFileW(wide_path.as_ptr(), data.as_mut_ptr()) };
        if handle == invalid_handle {
            // If we cannot inspect the reparse tag (e.g. root drive `C:\`), allow drive roots
            // and conservatively reject non-root paths.
            return path.parent().is_some();
        }
        // SAFETY: `FindFirstFileW` succeeded, so `data` is initialized and `handle` is valid.
        let tag = unsafe {
            let initialized = data.assume_init();
            FindClose(handle);
            initialized.reserved0
        };
        tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT
    }
    pub(super) fn create_private_dir(path: &Path) -> io::Result<()> {
        let path = wide(path);
        // Protected DACL: only the owner and SYSTEM; propagate permissions to children.
        let sddl: Vec<u16> = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: valid UTF-16 strings and output pointers; descriptor freed on every success path.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let attrs = SecurityAttributes {
                length: std::mem::size_of::<SecurityAttributes>() as u32,
                descriptor,
                inherit: 0,
            };
            let result = CreateDirectoryW(path.as_ptr(), &attrs);
            let error = if result == 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            LocalFree(descriptor);
            match error {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
    }
    pub(super) fn publish_new(src: &Path, dst: &Path) -> io::Result<()> {
        let src = wide(src);
        let dst = wide(dst);
        // SAFETY: terminated UTF-16 buffers; WRITE_THROUGH without REPLACE_EXISTING.
        if unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 8) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    pub(super) fn available_disk_space(dir: &Path) -> Option<u64> {
        let wide_dir = wide(dir);
        let mut free_available: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: `wide_dir` is NUL-terminated UTF-16 and all three out-pointers are valid aligned `u64`s.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide_dir.as_ptr(),
                &mut free_available,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok != 0 {
            Some(free_available)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_creation_cleanup_and_drop_are_safe_in_parallel() {
        let root = std::env::temp_dir().join(format!(
            "ffen_parallel_workspace_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let root = &root;
                scope.spawn(move || {
                    for _ in 0..8 {
                        let work = PrivateWorkspace::new_in(root).unwrap();
                        fs::write(work.path().join("plain.txt"), b"active").unwrap();
                        std::thread::yield_now();
                        assert_eq!(fs::read(work.path().join("plain.txt")).unwrap(), b"active");
                    }
                });
            }
        });
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn active_workspaces_survive_cleanup_but_abandoned_workspaces_are_removed() {
        let root =
            std::env::temp_dir().join(format!("ffen_workspace_test_{}", uuid::Uuid::new_v4()));
        let active = PrivateWorkspace::new_in(&root).unwrap();
        fs::write(active.path().join("plain.txt"), b"active plaintext").unwrap();
        let mut abandoned = PrivateWorkspace::new_in(&root).unwrap();
        let abandoned_path = abandoned.path().to_path_buf();
        fs::write(abandoned_path.join("plain.txt"), b"abandoned plaintext").unwrap();
        drop(abandoned.owner.take());
        std::mem::forget(abandoned); // Simulate termination after the OS released the lock.
        let next = PrivateWorkspace::new_in(&root).unwrap();
        assert!(!abandoned_path.exists());
        assert_eq!(
            fs::read(active.path().join("plain.txt")).unwrap(),
            b"active plaintext"
        );
        drop(next);
        drop(active);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn publication_does_not_replace_existing_destination() {
        let root = std::env::temp_dir().join(format!("ffen_publish_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let source = root.join("source");
        let dest = root.join("destination");
        fs::write(&source, b"new").unwrap();
        fs::write(&dest, b"old").unwrap();
        assert!(publish_new(&source, &dest).is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        assert_eq!(fs::read(&source).unwrap(), b"new");
        fs::remove_file(&dest).unwrap();
        publish_new(&source, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!source.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn workspace_is_private_and_output_symlinks_are_rejected() {
        use std::os::unix::{fs::symlink, fs::PermissionsExt};
        let root =
            std::env::temp_dir().join(format!("ffen_permissions_test_{}", uuid::Uuid::new_v4()));
        let work = PrivateWorkspace::new_in(&root).unwrap();
        assert_eq!(
            fs::metadata(work.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let linked = root.join("link");
        symlink(work.path(), &linked).unwrap();
        assert!(reject_links(&linked.join("file")).is_err());
        fs::remove_file(linked).unwrap();
        drop(work);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn available_disk_space_returns_nonzero_for_temp_dir() {
        let tmp = std::env::temp_dir();
        let non_existent_child = tmp.join(format!("ffen_nonexistent_{}", uuid::Uuid::new_v4()));
        let space = available_disk_space(&non_existent_child)
            .expect("temp dir filesystem should report available space");
        assert!(space > 0);
    }

    #[test]
    fn parse_df_pk_handles_spaces_in_mount_point() {
        let sample = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s1 488245288 120000000 368245288 25% /Volumes/My External Drive\n";
        assert_eq!(
            parse_df_pk_available_bytes(sample),
            Some(368_245_288u64 * 1024)
        );
    }
}
