//! Private staging directories and publication that never replaces an existing destination.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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
            .arg(probe)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let data_line = stdout.lines().nth(1)?;
        // POSIX `df -Pk` columns: Filesystem 1024-blocks Used Available Capacity Mounted-on
        // Parse from the right in case the filesystem field contains spaces.
        let cols: Vec<&str> = data_line.split_whitespace().collect();
        if cols.len() < 4 {
            return None;
        }
        let avail_kib: u64 = cols[cols.len() - 3].parse().ok()?;
        avail_kib.checked_mul(1024)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = probe;
        None
    }
}

pub(crate) fn workspace_root() -> PathBuf {
    std::env::temp_dir().join(format!("ffen-work-{}", user_tag()))
}

pub(crate) fn reject_links(path: &Path) -> io::Result<()> {
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                #[cfg(windows)]
                let link = {
                    use std::os::windows::fs::MetadataExt;
                    meta.file_attributes() & 0x400 != 0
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
    #[cfg(windows)]
    {
        windows::publish_new(src, dst)
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: Linux `renameat2(2)` syscall wrapper in libc with exact C ABI signature.
        unsafe extern "C" {
            fn renameat2(
                olddirfd: i32,
                old: *const i8,
                newdirfd: i32,
                new: *const i8,
                flags: u32,
            ) -> i32;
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
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: macOS `renamex_np(2)` symbol in libSystem with exact C ABI signature.
        unsafe extern "C" {
            fn renamex_np(old: *const i8, new: *const i8, flags: u32) -> i32;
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
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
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
        let owner = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path.join(".owner"))?;
        owner.try_lock().map_err(io::Error::other)?;
        Ok(Self {
            path,
            owner: Some(owner),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateWorkspace {
    fn drop(&mut self) {
        // Hold the same lock as cleanup: releasing the marker and removing the tree must
        // not race another process attempting to clean this workspace.
        if let Ok(_lock) = coordination_lock() {
            self.owner.take();
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn cleanup_stale(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|s| s.strip_prefix(".ffen-work-")) else {
            continue;
        };
        if uuid::Uuid::parse_str(id).is_err() || !entry.file_type()?.is_dir() {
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
            fs::remove_dir_all(path)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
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
    }
    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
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
}
