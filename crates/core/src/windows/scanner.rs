use crate::model::{AccessMode, LockEntry, LockTarget, ScanResult, UnholdError};
use crate::risk::{assess_entry_risk, is_system_critical_process};
use crate::windows::device::{build_dos_device_map, normalize_windows_path};
use crate::windows::io_probe::sample_processes_write_bps;
use crate::windows::{OwnedHandle, from_wide_null, to_wide_null};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, warn};
use windows::Wdk::Foundation::{NtQueryObject, OBJECT_INFORMATION_CLASS};
use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
use windows::Wdk::System::Threading::{NtQueryInformationProcess, PROCESSINFOCLASS};
use windows::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE,
    STATUS_INFO_LENGTH_MISMATCH,
};
use windows::Win32::Security::{
    EqualSid, GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_APPEND_DATA, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ,
    FILE_NAME_NORMALIZED, FILE_SHARE_NONE, FILE_TYPE_DISK, FILE_WRITE_DATA,
    GETFINALPATHNAMEBYHANDLE_FLAGS, GetFileType, GetFinalPathNameByHandleW, OPEN_EXISTING,
    VOLUME_NAME_DOS,
};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
    PROCESS_BASIC_INFORMATION, PROCESS_DUP_HANDLE, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR};

const SYSTEM_EXTENDED_HANDLE_INFORMATION: i32 = 64;
const PROCESS_BASIC_INFORMATION_CLASS: i32 = 0;
#[cfg(target_pointer_width = "64")]
const PROCESS_WOW64_INFORMATION_CLASS: i32 = 26;
const OBJECT_NAME_INFORMATION_CLASS: i32 = 1;
const STATUS_ACCESS_DENIED_RAW: i32 = 0xC000_0022_u32 as i32;
const GENERIC_WRITE_MASK: u32 = 0x4000_0000;
const MAX_LOCKED_PATHS_PER_ENTRY: usize = 16;
const HANDLE_RESOLVE_TIMEOUT_MS: u64 = 50;
const MAX_HUNG_WORKER_REPLACEMENTS: usize = 64;

/// 严格采用原生字长 (`usize`)，确保 64 位 (x86_64) 与 32 位 (i686) 结构体布局完全正确
#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: *mut c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct SystemHandleInformationExHeader {
    number_of_handles: usize,
    reserved: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UnicodeStringNative {
    length: u16,
    maximum_length: u16,
    buffer: usize,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UnicodeString32 {
    length: u16,
    maximum_length: u16,
    buffer: u32,
}

struct ProcessSnapshotInfo {
    ppid: u32,
    name: String,
}

#[derive(Default)]
struct PidAcc {
    access_mode: Option<AccessMode>,
    locked_paths: Vec<PathBuf>,
    locked_paths_seen: HashSet<String>,
    raw_handles: Vec<u64>,
    fallback_name: Option<String>,
}

/// 入口：根据扫描目标类型智能调度双引擎
pub fn scan_target(target: &LockTarget) -> Result<ScanResult, UnholdError> {
    let started = Instant::now();
    let dos_map = build_dos_device_map();

    let match_prefixes = build_normalized_prefixes(target, &dos_map);
    if match_prefixes.is_empty() {
        return Err(UnholdError::NotFound(target.display_label()));
    }

    let mut acc_by_pid: HashMap<u32, PidAcc> = HashMap::new();
    let mut inaccessible_process_count = 0u32;

    match target {
        LockTarget::File(path) => {
            if !path.exists() {
                return Err(UnholdError::NotFound(path.display().to_string()));
            }
            // 引擎 1：单文件优先走 Restart Manager（免管理员、零死锁、< 50ms）
            let rm_procs = scan_file_restart_manager(path);
            if !rm_procs.is_empty() {
                let target_pids: HashSet<u32> = rm_procs.iter().map(|(pid, _)| *pid).collect();
                for (pid, app_name) in rm_procs {
                    let entry = acc_by_pid.entry(pid).or_default();
                    entry.fallback_name = Some(app_name);
                    push_unique_path(entry, path.clone());
                }
                // 仅针对命中的少数 PID 补充精确句柄权限与 raw_handles（极快）
                scan_handles_and_cwd(
                    &match_prefixes,
                    &dos_map,
                    Some(&target_pids),
                    false,
                    &mut acc_by_pid,
                    &mut inaccessible_process_count,
                )?;
            } else if is_file_exclusively_unlocked(path) {
                // 能以独占方式打开说明确实无占用，直接高速返回
            } else {
                // Restart Manager 未报告但文件确实被锁，回退到系统句柄全量扫描
                scan_handles_and_cwd(
                    &match_prefixes,
                    &dos_map,
                    None,
                    false,
                    &mut acc_by_pid,
                    &mut inaccessible_process_count,
                )?;
            }
        }
        LockTarget::Directory(path) => {
            if !path.exists() {
                return Err(UnholdError::NotFound(path.display().to_string()));
            }
            scan_handles_and_cwd(
                &match_prefixes,
                &dos_map,
                None,
                true,
                &mut acc_by_pid,
                &mut inaccessible_process_count,
            )?;
        }
        LockTarget::Device(_) => {
            scan_handles_and_cwd(
                &match_prefixes,
                &dos_map,
                None,
                true,
                &mut acc_by_pid,
                &mut inaccessible_process_count,
            )?;
        }
    }

    // 移除自身进程（防误报自己）
    let self_pid = unsafe { GetCurrentProcessId() };
    acc_by_pid.remove(&self_pid);

    // 仅对有写权限或权限未知的进程采样，避免将写系统盘日志/缓存误判为写入外置设备
    let snapshot = take_process_snapshot();
    let current_user_sid = get_current_user_sid();
    let write_pids: Vec<u32> = acc_by_pid
        .iter()
        .filter(|(_, acc)| {
            matches!(
                acc.access_mode,
                None | Some(AccessMode::Write | AccessMode::Unknown)
            )
        })
        .map(|(&pid, _)| pid)
        .collect();
    let write_rates = if write_pids.is_empty() {
        HashMap::new()
    } else {
        sample_processes_write_bps(&write_pids, 120)
    };

    let mut entries = Vec::with_capacity(acc_by_pid.len());
    for (pid, acc) in acc_by_pid {
        let snap = snapshot.get(&pid);
        let exe_path = query_process_exe_path(pid);
        let name = snap
            .map(|s| s.name.clone())
            .or_else(|| {
                exe_path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .or(acc.fallback_name)
            .unwrap_or_else(|| format!("pid-{pid}"));
        let ppid = snap.map(|s| s.ppid);
        let (user, is_current_user) = query_process_user(pid, current_user_sid.as_deref());
        let is_critical = is_system_critical_process(&name, pid);
        let access_mode = acc.access_mode.unwrap_or(AccessMode::Unknown);
        let proc_write_bps = write_rates.get(&pid).copied().unwrap_or(0);
        let risk = assess_entry_risk(access_mode, proc_write_bps, 0, 0, is_critical);

        entries.push(LockEntry {
            pid,
            started_at: process_start_time(pid),
            ppid,
            name,
            exe_path,
            user,
            is_current_user,
            is_system_critical: is_critical,
            access_mode,
            risk,
            write_bytes_per_sec: proc_write_bps,
            locked_paths: acc.locked_paths,
            raw_handles: acc.raw_handles,
        });
    }

    // 高风险优先排序
    entries.sort_by(|a, b| b.risk.cmp(&a.risk).then_with(|| a.pid.cmp(&b.pid)));

    // 设备级扫描的 device_write_bps 由卷级 IOCTL_DISK_PERFORMANCE 探测提供，不叠加进程级全盘 I/O
    let device_write_bps = match target {
        LockTarget::Device(_) => 0,
        LockTarget::File(_) | LockTarget::Directory(_) => {
            entries.iter().map(|e| e.write_bytes_per_sec).sum()
        }
    };

    Ok(ScanResult {
        target: target.display_label(),
        probe_error: None,
        entries,
        device_write_bps,
        in_flight_io: 0,
        inaccessible_process_count,
        scan_duration_ms: started.elapsed().as_millis() as u64,
    })
}

fn build_normalized_prefixes(target: &LockTarget, dos_map: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for p in target.root_paths() {
        let canonical = std::fs::canonicalize(&p).unwrap_or(p);
        let norm = normalize_windows_path(&canonical.to_string_lossy(), dos_map);
        let clean = norm.trim_end_matches('\\').to_ascii_lowercase();
        if !clean.is_empty() && !out.contains(&clean) {
            out.push(clean);
        }
    }
    out
}

fn path_matches_prefixes(candidate: &str, prefixes: &[String]) -> bool {
    let cand_lower = candidate.trim_end_matches('\\').to_ascii_lowercase();
    for prefix in prefixes {
        if cand_lower == *prefix {
            return true;
        }
        if cand_lower.starts_with(prefix) {
            let rest = &cand_lower[prefix.len()..];
            if rest.starts_with('\\') {
                return true;
            }
        }
    }
    false
}

fn push_unique_path(acc: &mut PidAcc, path: PathBuf) {
    if acc.locked_paths.len() >= MAX_LOCKED_PATHS_PER_ENTRY {
        return;
    }
    let key = path.to_string_lossy().to_ascii_lowercase();
    if acc.locked_paths_seen.insert(key) {
        acc.locked_paths.push(path);
    }
}

fn is_file_exclusively_unlocked(path: &Path) -> bool {
    let wide = to_wide_null(path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    };
    match handle.ok().and_then(OwnedHandle::new) {
        Some(_owned) => true,
        None => false,
    }
}

/// Restart Manager 单文件占用快速扫描
fn scan_file_restart_manager(path: &Path) -> Vec<(u32, String)> {
    let mut session = 0u32;
    let mut key_buf = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];

    let start_err = unsafe { RmStartSession(&mut session, Some(0), PWSTR(key_buf.as_mut_ptr())) };
    if start_err != ERROR_SUCCESS {
        debug!("RmStartSession failed with {:?}", start_err);
        return Vec::new();
    }

    struct RmGuard(u32);
    impl Drop for RmGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RmEndSession(self.0);
            }
        }
    }
    let _guard = RmGuard(session);

    let wide_path = to_wide_null(path);
    let files = [PCWSTR(wide_path.as_ptr())];
    let reg_err = unsafe { RmRegisterResources(session, Some(&files), None, None) };
    if reg_err != ERROR_SUCCESS {
        debug!("RmRegisterResources failed with {:?}", reg_err);
        return Vec::new();
    }

    let mut needed = 0u32;
    let mut count = 0u32;
    let mut reboot_reasons = 0u32;

    let first = unsafe { RmGetList(session, &mut needed, &mut count, None, &mut reboot_reasons) };
    if first != ERROR_MORE_DATA || needed == 0 {
        return Vec::new();
    }

    let mut apps = vec![RM_PROCESS_INFO::default(); needed as usize + 4];
    count = apps.len() as u32;
    let second = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            Some(apps.as_mut_ptr()),
            &mut reboot_reasons,
        )
    };
    if second != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(count as usize);
    for info in &apps[..count as usize] {
        let pid = info.Process.dwProcessId;
        let name = from_wide_null(&info.strAppName);
        out.push((pid, name));
    }
    out
}

/// 动态探测当前 Windows 版本的 File 内核对象类型索引（严禁硬编码）
fn file_object_type_index() -> Result<u16, UnholdError> {
    static CACHE: OnceLock<u16> = OnceLock::new();
    if let Some(&idx) = CACHE.get() {
        return Ok(idx);
    }

    // 只读打开当前程序，避免并发扫描共享临时文件。
    let file = std::env::current_exe()
        .and_then(std::fs::File::open)
        .map_err(|e| UnholdError::System(format!("打开探测文件失败，{e}")))?;
    let raw_handle = file.as_raw_handle() as usize;
    let my_pid = unsafe { GetCurrentProcessId() } as usize;

    let buf = query_system_handles_raw()?;
    let mut total_entries = 0usize;
    let mut my_pid_entries = 0usize;
    let mut found = None;
    for e in iter_system_handles(&buf) {
        total_entries += 1;
        if e.unique_process_id == my_pid {
            my_pid_entries += 1;
            if e.handle_value == raw_handle {
                found = Some(e.object_type_index);
                break;
            }
        }
    }

    if let Some(idx) = found {
        let _ = CACHE.set(idx);
        Ok(idx)
    } else {
        Err(UnholdError::System(format!(
            "动态探测 File 内核对象类型索引未命中 (total={total_entries}, my_pid={my_pid}, my_entries={my_pid_entries}, raw_handle=0x{raw_handle:x})"
        )))
    }
}

fn query_system_handles_raw() -> Result<Vec<u8>, UnholdError> {
    let mut size: u32 = 1024 * 1024; // 1 MiB 初始缓冲
    for _ in 0..10 {
        let mut buf = vec![0u8; size as usize];
        let mut ret_len = 0u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_INFORMATION_CLASS(SYSTEM_EXTENDED_HANDLE_INFORMATION),
                buf.as_mut_ptr() as *mut c_void,
                size,
                &mut ret_len,
            )
        };
        if status.is_ok() {
            return Ok(buf);
        }
        if status == STATUS_INFO_LENGTH_MISMATCH {
            size = ret_len
                .saturating_add(128 * 1024)
                .max(size.saturating_mul(2));
        } else if status.0 == STATUS_ACCESS_DENIED_RAW {
            return Err(UnholdError::PermissionDenied(
                "系统拒绝访问全局句柄表 (STATUS_ACCESS_DENIED)，请使用管理员深度扫描 (--elevate)"
                    .into(),
            ));
        } else {
            return Err(UnholdError::System(format!(
                "NtQuerySystemInformation(64) 失败: NTSTATUS(0x{:08X})",
                status.0 as u32
            )));
        }
    }
    Err(UnholdError::System(
        "NtQuerySystemInformation(64) 缓冲区多次扩容仍不足".into(),
    ))
}

fn iter_system_handles(buf: &[u8]) -> impl Iterator<Item = &SystemHandleTableEntryInfoEx> {
    let header_size = std::mem::size_of::<SystemHandleInformationExHeader>();
    let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let (ptr, count) = if buf.len() >= header_size {
        let header = unsafe { &*(buf.as_ptr() as *const SystemHandleInformationExHeader) };
        let max_possible = (buf.len() - header_size) / entry_size;
        let count = header.number_of_handles.min(max_possible);
        let ptr = unsafe { buf.as_ptr().add(header_size) as *const SystemHandleTableEntryInfoEx };
        (ptr, count)
    } else {
        (std::ptr::null(), 0)
    };

    (0..count).map(move |i| unsafe { &*ptr.add(i) })
}

/// 引擎 2：NtQuerySystemInformation(64) + FILE_TYPE_DISK 过滤 + 50ms 超时工作池 + PEB CWD 探测
fn scan_handles_and_cwd(
    match_prefixes: &[String],
    dos_map: &[(String, String)],
    only_pids: Option<&HashSet<u32>>,
    include_cwd: bool,
    acc_by_pid: &mut HashMap<u32, PidAcc>,
    inaccessible_process_count: &mut u32,
) -> Result<(), UnholdError> {
    let file_type_idx = file_object_type_index()?;
    let buf = query_system_handles_raw()?;
    let self_pid = unsafe { GetCurrentProcessId() };

    let pool = PathResolverPool::global();

    // 按 PID 分组仅属于 File 类型的句柄，减少 OpenProcess 调用次数
    let mut handles_by_pid: HashMap<u32, Vec<(usize, u32, usize)>> = HashMap::new();
    let mut live_file_objects: HashSet<usize> = HashSet::new();
    for entry in iter_system_handles(&buf) {
        if entry.object_type_index != file_type_idx {
            continue;
        }
        let object_ptr = entry.object as usize;
        if only_pids.is_none() && object_ptr != 0 {
            live_file_objects.insert(object_ptr);
        }
        let pid = entry.unique_process_id as u32;
        if pid <= 4 || pid == self_pid {
            continue;
        }
        if let Some(filter) = only_pids
            && !filter.contains(&pid)
        {
            continue;
        }
        handles_by_pid
            .entry(pid)
            .or_default()
            .push((entry.handle_value, entry.granted_access, object_ptr));
    }

    if only_pids.is_none() {
        pool.retain_live_hung_objects(&live_file_objects);
    }
    let known_hung = pool.snapshot_hung_objects();
    let current_proc = unsafe { GetCurrentProcess() };

    // 收集所有待解析的 (pid, raw_val, granted_access, dup_handle, object_ptr) 并通过 4 线程并行解析
    let mut disk_handles: Vec<(u32, usize, u32, usize, usize)> = Vec::new();
    for (pid, handles) in handles_by_pid {
        let Some(src_proc) = unsafe {
            OpenProcess(
                PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        }
        .ok()
        .and_then(OwnedHandle::new) else {
            *inaccessible_process_count = inaccessible_process_count.saturating_add(1);
            continue;
        };

        for (raw_val, granted_access, object_ptr) in handles {
            if object_ptr != 0 && known_hung.contains(&object_ptr) {
                continue;
            }
            let mut dup = HANDLE::default();
            let dup_ok = unsafe {
                DuplicateHandle(
                    src_proc.raw(),
                    HANDLE(raw_val as *mut c_void),
                    current_proc,
                    &mut dup,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if dup_ok.is_err() || dup.is_invalid() || dup.0.is_null() {
                continue;
            }

            // 铁律 2：严格仅保留 FILE_TYPE_DISK，立即丢弃管道 (FILE_TYPE_PIPE) 和字符设备 (FILE_TYPE_CHAR)
            let ftype = unsafe { GetFileType(dup) };
            if ftype != FILE_TYPE_DISK {
                unsafe {
                    let _ = CloseHandle(dup);
                }
                continue;
            }

            disk_handles.push((pid, raw_val, granted_access, dup.0 as usize, object_ptr));
        }
    }

    // 铁律 3：按工作槽数并发提交给固定工作线程池，单句柄 50ms 防死锁超时
    let mut pool_exhausted_count = 0usize;
    let resolved_hits: Vec<(u32, usize, u32, String)> = if disk_handles.len() <= 32 {
        let mut local = Vec::with_capacity(disk_handles.len());
        for (pid, raw_val, access, dup_raw, object_ptr) in disk_handles {
            if object_ptr != 0 && pool.is_hung_object(object_ptr) {
                unsafe {
                    let _ = CloseHandle(HANDLE(dup_raw as *mut c_void));
                }
                continue;
            }
            match pool.resolve_disk_handle_path(HANDLE(dup_raw as *mut c_void)) {
                ResolveOutcome::Resolved(path) => local.push((pid, raw_val, access, path)),
                ResolveOutcome::Unresolvable => {}
                ResolveOutcome::TimedOut => pool.mark_hung_object(object_ptr),
                ResolveOutcome::PoolExhausted => pool_exhausted_count += 1,
            }
        }
        local
    } else {
        let chunks = 4.min(disk_handles.len());
        let chunk_size = disk_handles.len().div_ceil(chunks);
        let mut results = Vec::new();
        thread::scope(|s| {
            let mut join_handles = Vec::with_capacity(chunks);
            for (slot_idx, chunk) in disk_handles.chunks(chunk_size).enumerate() {
                join_handles.push(s.spawn(move || {
                    let mut local = Vec::with_capacity(chunk.len());
                    let mut exhausted = 0usize;
                    for &(pid, raw_val, access, dup_raw, object_ptr) in chunk {
                        if object_ptr != 0 && pool.is_hung_object(object_ptr) {
                            unsafe {
                                let _ = CloseHandle(HANDLE(dup_raw as *mut c_void));
                            }
                            continue;
                        }
                        match pool.resolve_on_slot(slot_idx, HANDLE(dup_raw as *mut c_void)) {
                            ResolveOutcome::Resolved(path) => {
                                local.push((pid, raw_val, access, path));
                            }
                            ResolveOutcome::Unresolvable => {}
                            ResolveOutcome::TimedOut => pool.mark_hung_object(object_ptr),
                            ResolveOutcome::PoolExhausted => exhausted += 1,
                        }
                    }
                    (local, exhausted)
                }));
            }
            for jh in join_handles {
                if let Ok((local, exhausted)) = jh.join() {
                    results.extend(local);
                    pool_exhausted_count += exhausted;
                }
            }
        });
        results
    };

    if pool_exhausted_count > 0 {
        return Err(UnholdError::System(format!(
            "扫描不完整，{} 个磁盘句柄未能完成路径解析，请重试",
            pool_exhausted_count
        )));
    }
    for (pid, raw_val, granted_access, raw_path) in resolved_hits {
        let norm = normalize_windows_path(&raw_path, dos_map);
        if path_matches_prefixes(&norm, match_prefixes) {
            let mode = classify_granted_access(granted_access);
            let entry = acc_by_pid.entry(pid).or_default();
            entry.access_mode = Some(match entry.access_mode {
                Some(prev) => prev.merge(mode),
                None => mode,
            });
            push_unique_path(entry, PathBuf::from(norm));
            if !entry.raw_handles.contains(&(raw_val as u64)) {
                entry.raw_handles.push(raw_val as u64);
            }
        }
    }

    // 补充扫描目标进程的当前工作目录 (PEB CurrentDirectory)
    if include_cwd {
        let snapshot = take_process_snapshot();
        for &pid in snapshot.keys() {
            if pid <= 4 || pid == self_pid {
                continue;
            }
            if let Some(filter) = only_pids
                && !filter.contains(&pid)
            {
                continue;
            }
            if let Some(cwd) = read_process_cwd(pid) {
                let norm = normalize_windows_path(&cwd, dos_map);
                if path_matches_prefixes(&norm, match_prefixes) {
                    let entry = acc_by_pid.entry(pid).or_default();
                    entry.access_mode = Some(match entry.access_mode {
                        Some(prev) => prev.merge(AccessMode::WorkingDir),
                        None => AccessMode::WorkingDir,
                    });
                    push_unique_path(entry, PathBuf::from(norm));
                }
            }
        }
    }

    Ok(())
}

fn classify_granted_access(granted_access: u32) -> AccessMode {
    let write_bits = FILE_WRITE_DATA.0 | FILE_APPEND_DATA.0 | GENERIC_WRITE_MASK;
    if (granted_access & write_bits) != 0 {
        AccessMode::Write
    } else {
        AccessMode::ReadOnly
    }
}

// ---------------------------------------------------------------------------
// 固定工作线程池 + 50ms 单句柄防死锁路径解析器
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum ResolveOutcome {
    Resolved(String),
    Unresolvable,
    TimedOut,
    PoolExhausted,
}

struct ResolveTask {
    raw_handle: usize,
    reply: mpsc::SyncSender<Option<String>>,
}

impl Drop for ResolveTask {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(HANDLE(self.raw_handle as *mut c_void));
        }
    }
}

struct WorkerSlot {
    tx: mpsc::SyncSender<ResolveTask>,
    worker: thread::JoinHandle<()>,
}

struct PathResolverPool {
    workers: Vec<Mutex<Option<WorkerSlot>>>,
    next_rr: AtomicUsize,
    retired: Mutex<Vec<thread::JoinHandle<()>>>,
    max_retired: usize,
    hung_objects: Mutex<HashSet<usize>>,
}

impl PathResolverPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<PathResolverPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let mut workers = Vec::with_capacity(4);
            for _ in 0..4 {
                workers.push(Mutex::new(None));
            }
            PathResolverPool {
                workers,
                next_rr: AtomicUsize::new(0),
                retired: Mutex::new(Vec::new()),
                max_retired: MAX_HUNG_WORKER_REPLACEMENTS,
                hung_objects: Mutex::new(HashSet::new()),
            }
        })
    }

    fn snapshot_hung_objects(&self) -> HashSet<usize> {
        self.hung_objects
            .lock()
            .map(|set| set.clone())
            .unwrap_or_default()
    }

    fn is_hung_object(&self, object_ptr: usize) -> bool {
        object_ptr != 0
            && self
                .hung_objects
                .lock()
                .map(|set| set.contains(&object_ptr))
                .unwrap_or(false)
    }

    fn mark_hung_object(&self, object_ptr: usize) {
        if object_ptr == 0 {
            return;
        }
        if let Ok(mut set) = self.hung_objects.lock() {
            set.insert(object_ptr);
        }
    }

    fn retain_live_hung_objects(&self, live: &HashSet<usize>) {
        if let Ok(mut set) = self.hung_objects.lock() {
            set.retain(|obj| live.contains(obj));
        }
    }

    /// 接收已确认是 FILE_TYPE_DISK 的复制句柄所有权；超时 50ms 立即放弃并防死锁
    fn resolve_disk_handle_path(&self, handle: HANDLE) -> ResolveOutcome {
        let slot_idx = self.next_rr.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        self.resolve_on_slot(slot_idx, handle)
    }

    fn resolve_on_slot(&self, slot_idx: usize, handle: HANDLE) -> ResolveOutcome {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let task = ResolveTask {
            raw_handle: handle.0 as usize,
            reply: reply_tx,
        };
        let Ok(mut guard) = self.workers[slot_idx % self.workers.len()].lock() else {
            return ResolveOutcome::PoolExhausted;
        };

        if guard.is_none() {
            let Ok(mut retired) = self.retired.lock() else {
                return ResolveOutcome::PoolExhausted;
            };
            retired.retain(|worker| !worker.is_finished());
            if retired.len() >= self.max_retired {
                return ResolveOutcome::PoolExhausted;
            }
            *guard = spawn_resolver_worker(slot_idx)
                .map_err(|err| warn!("无法创建路径解析线程，{err}"))
                .ok();
        }

        let Some(slot) = guard.as_ref() else {
            return ResolveOutcome::PoolExhausted;
        };
        if slot.tx.send(task).is_err() {
            *guard = None;
            return ResolveOutcome::PoolExhausted;
        }

        match reply_rx.recv_timeout(Duration::from_millis(HANDLE_RESOLVE_TIMEOUT_MS)) {
            Ok(Some(path)) => ResolveOutcome::Resolved(path),
            Ok(None) => ResolveOutcome::Unresolvable,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                debug!("句柄路径查询超过 {HANDLE_RESOLVE_TIMEOUT_MS}ms，已跳过并记录以防止重复阻塞");
                if let Some(slot) = guard.take()
                    && let Ok(mut retired) = self.retired.lock()
                {
                    retired.push(slot.worker);
                }
                ResolveOutcome::TimedOut
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                *guard = None;
                ResolveOutcome::PoolExhausted
            }
        }
    }
}

fn spawn_resolver_worker(id: usize) -> std::io::Result<WorkerSlot> {
    let (tx, rx) = mpsc::sync_channel::<ResolveTask>(1);
    let worker = thread::Builder::new()
        .name(format!("unhold-path-worker-{id}"))
        .stack_size(256 * 1024)
        .spawn(move || {
            while let Ok(task) = rx.recv() {
                let handle = HANDLE(task.raw_handle as *mut c_void);
                let resolved = query_handle_path_blocking(handle);
                let _ = task.reply.send(resolved);
            }
        })?;
    Ok(WorkerSlot { tx, worker })
}

fn query_handle_path_blocking(handle: HANDLE) -> Option<String> {
    // 优先使用 NtQueryObject(ObjectNameInformation)：直接读取内核对象名，比 GetFinalPathNameByHandleW 快 10x+ 且不触发云盘/杀软重解析
    // 使用 [u64; 256] 确保 8 字节对齐（2048 字节缓冲）
    let mut obj_buf = [0u64; 256];
    let buf_bytes = std::mem::size_of_val(&obj_buf);
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryObject(
            Some(handle),
            OBJECT_INFORMATION_CLASS(OBJECT_NAME_INFORMATION_CLASS),
            Some(obj_buf.as_mut_ptr() as *mut c_void),
            buf_bytes as u32,
            Some(&mut ret_len),
        )
    };
    if status.is_ok() {
        let ustr =
            unsafe { std::ptr::read_unaligned(obj_buf.as_ptr() as *const UnicodeStringNative) };
        if ustr.length > 0 && ustr.buffer != 0 {
            let char_len = (ustr.length / 2) as usize;
            let start = ustr.buffer as *const u16;
            let buf_start = obj_buf.as_ptr() as usize;
            let buf_end = buf_start + buf_bytes;
            let str_start = start as usize;
            let str_end = str_start.saturating_add(ustr.length as usize);
            if str_start >= buf_start && str_end <= buf_end && (str_start.is_multiple_of(2)) {
                let slice = unsafe { std::slice::from_raw_parts(start, char_len) };
                return Some(String::from_utf16_lossy(slice));
            }
        }
    }

    // 兜底：GetFinalPathNameByHandleW
    let mut buf = [0u16; 1024];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            &mut buf,
            GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
        )
    };
    if len > 0 && (len as usize) < buf.len() {
        return Some(String::from_utf16_lossy(&buf[..len as usize]));
    }
    None
}

// ---------------------------------------------------------------------------
// PEB CurrentDirectory 读取（支持原生字长 + x64 读取 32 位 WoW64 进程）
// ---------------------------------------------------------------------------

fn read_process_cwd(pid: u32) -> Option<String> {
    let proc_handle =
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
            .ok()
            .and_then(OwnedHandle::new)?;

    #[cfg(target_pointer_width = "64")]
    {
        // 若目标进程是 32 位 WoW64，优先读取其 32 位 PEB 中的 CurrentDirectory
        let mut wow64_peb: usize = 0;
        let mut ret_len = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                proc_handle.raw(),
                PROCESSINFOCLASS(PROCESS_WOW64_INFORMATION_CLASS),
                &mut wow64_peb as *mut _ as *mut c_void,
                std::mem::size_of::<usize>() as u32,
                &mut ret_len,
            )
        };
        if status.is_ok()
            && wow64_peb != 0
            && let Some(cwd32) = read_cwd_from_peb32(proc_handle.raw(), wow64_peb)
        {
            return Some(cwd32);
        }
    }

    let mut pbi = PROCESS_BASIC_INFORMATION::default();
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            proc_handle.raw(),
            PROCESSINFOCLASS(PROCESS_BASIC_INFORMATION_CLASS),
            &mut pbi as *mut _ as *mut c_void,
            std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut ret_len,
        )
    };
    if status.is_err() || pbi.PebBaseAddress.is_null() {
        return None;
    }

    let peb_addr = pbi.PebBaseAddress as usize;

    #[cfg(target_pointer_width = "64")]
    const PEB_PARAMS_OFFSET: usize = 0x20;
    #[cfg(target_pointer_width = "32")]
    const PEB_PARAMS_OFFSET: usize = 0x10;

    #[cfg(target_pointer_width = "64")]
    const PARAMS_CURDIR_OFFSET: usize = 0x38;
    #[cfg(target_pointer_width = "32")]
    const PARAMS_CURDIR_OFFSET: usize = 0x24;

    let params_ptr = read_remote_val::<usize>(proc_handle.raw(), peb_addr + PEB_PARAMS_OFFSET)?;
    if params_ptr == 0 {
        return None;
    }

    let dos_path = read_remote_val::<UnicodeStringNative>(
        proc_handle.raw(),
        params_ptr + PARAMS_CURDIR_OFFSET,
    )?;
    read_remote_wide_string(proc_handle.raw(), dos_path.buffer, dos_path.length as usize)
}

#[cfg(target_pointer_width = "64")]
fn read_cwd_from_peb32(proc_handle: HANDLE, peb32_addr: usize) -> Option<String> {
    let params_ptr32 = read_remote_val::<u32>(proc_handle, peb32_addr + 0x10)? as usize;
    if params_ptr32 == 0 {
        return None;
    }
    let dos_path = read_remote_val::<UnicodeString32>(proc_handle, params_ptr32 + 0x24)?;
    read_remote_wide_string(
        proc_handle,
        dos_path.buffer as usize,
        dos_path.length as usize,
    )
}

fn read_remote_val<T: Copy + Default>(proc_handle: HANDLE, addr: usize) -> Option<T> {
    let mut val = T::default();
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            proc_handle,
            addr as *const c_void,
            &mut val as *mut T as *mut c_void,
            std::mem::size_of::<T>(),
            Some(&mut read),
        )
    };
    if ok.is_ok() && read == std::mem::size_of::<T>() {
        Some(val)
    } else {
        None
    }
}

fn read_remote_wide_string(proc_handle: HANDLE, addr: usize, byte_len: usize) -> Option<String> {
    if addr == 0 || byte_len == 0 || byte_len > 65536 {
        return None;
    }
    let mut buf = vec![0u16; byte_len / 2];
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            proc_handle,
            addr as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() * 2,
            Some(&mut read),
        )
    };
    if ok.is_ok() && read >= 2 {
        let chars = read / 2;
        Some(from_wide_null(&buf[..chars]))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// 进程快照与用户元数据辅助函数
// ---------------------------------------------------------------------------

fn take_process_snapshot() -> HashMap<u32, ProcessSnapshotInfo> {
    let mut map = HashMap::new();
    let Ok(raw_snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };
    let Some(snap) = OwnedHandle::new(raw_snap) else {
        return map;
    };

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snap.raw(), &mut entry) }.is_ok() {
        loop {
            let name = from_wide_null(&entry.szExeFile);
            map.insert(
                entry.th32ProcessID,
                ProcessSnapshotInfo {
                    ppid: entry.th32ParentProcessID,
                    name,
                },
            );
            if unsafe { Process32NextW(snap.raw(), &mut entry) }.is_err() {
                break;
            }
        }
    }
    map
}

fn process_start_time(pid: u32) -> Option<u64> {
    let process = OwnedHandle::new(
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?,
    )?;
    handle_start_time(&process)
}

pub(crate) fn handle_start_time(process: &OwnedHandle) -> Option<u64> {
    use windows::Win32::{Foundation::FILETIME, System::Threading::GetProcessTimes};
    let [mut created, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    unsafe {
        GetProcessTimes(
            process.raw(),
            &mut created,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    }
    .ok()?;
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

fn query_process_exe_path(pid: u32) -> Option<PathBuf> {
    let proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .ok()
        .and_then(OwnedHandle::new)?;
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            proc.raw(),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    if ok.is_ok() && len > 0 {
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    } else {
        None
    }
}

fn get_current_user_sid() -> Option<Vec<u8>> {
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return None;
    }
    let token = OwnedHandle::new(token)?;
    read_token_user_buf(token.raw())
}

fn query_process_user(pid: u32, current_user_buf: Option<&[u8]>) -> (Option<String>, bool) {
    let Some(proc) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .ok()
        .and_then(OwnedHandle::new)
    else {
        return (None, false);
    };

    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(proc.raw(), TOKEN_QUERY, &mut token) }.is_err() {
        return (None, false);
    }
    let Some(token) = OwnedHandle::new(token) else {
        return (None, false);
    };
    let Some(user_buf) = read_token_user_buf(token.raw()) else {
        return (None, false);
    };

    let sid = unsafe { (*(user_buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let is_same = current_user_buf
        .map(|cur| {
            let cur_sid = unsafe { (*(cur.as_ptr() as *const TOKEN_USER)).User.Sid };
            unsafe { EqualSid(sid, cur_sid).is_ok() }
        })
        .unwrap_or(false);

    let mut name_buf = [0u16; 256];
    let mut name_len = name_buf.len() as u32;
    let mut domain_buf = [0u16; 256];
    let mut domain_len = domain_buf.len() as u32;
    let mut sid_use = SID_NAME_USE::default();

    let ok = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain_buf.as_mut_ptr())),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if ok.is_ok() {
        let account = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let domain = String::from_utf16_lossy(&domain_buf[..domain_len as usize]);
        let full = if domain.is_empty() {
            account
        } else {
            format!("{domain}\\{account}")
        };
        (Some(full), is_same)
    } else {
        (None, is_same)
    }
}

fn read_token_user_buf(token: HANDLE) -> Option<Vec<u8>> {
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
    };
    if ok.is_ok() { Some(buf) } else { None }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::os::windows::io::IntoRawHandle;

    #[test]
    fn timed_out_workers_return_capacity_when_finished() {
        let pool = PathResolverPool {
            workers: vec![Mutex::new(None)],
            next_rr: AtomicUsize::new(0),
            retired: Mutex::new(Vec::new()),
            max_retired: 4,
            hung_objects: Mutex::new(HashSet::new()),
        };
        let new_handle = || {
            HANDLE(
                std::fs::File::open(std::env::current_exe().unwrap())
                    .unwrap()
                    .into_raw_handle(),
            )
        };
        let mut resume = Vec::new();
        for _ in 0..pool.max_retired {
            let (tx, rx) = mpsc::sync_channel::<ResolveTask>(1);
            let (signal, wait) = mpsc::channel();
            let worker = thread::spawn(move || {
                let task = rx.recv().unwrap();
                let _ = wait.recv();
                drop(task);
            });
            *pool.workers[0].lock().unwrap() = Some(WorkerSlot { tx, worker });
            resume.push(signal);
            assert_eq!(
                pool.resolve_disk_handle_path(new_handle()),
                ResolveOutcome::TimedOut
            );
        }
        assert_eq!(
            pool.resolve_disk_handle_path(new_handle()),
            ResolveOutcome::PoolExhausted
        );
        for signal in resume {
            signal.send(()).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while pool
            .retired
            .lock()
            .unwrap()
            .iter()
            .any(|h| !h.is_finished())
        {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(
            pool.resolve_disk_handle_path(new_handle()),
            ResolveOutcome::Resolved(_)
        ));
        assert!(pool.retired.lock().unwrap().is_empty());
    }

    #[test]
    fn hung_objects_cache_tracks_and_evicts_closed_objects() {
        let pool = PathResolverPool {
            workers: vec![Mutex::new(None)],
            next_rr: AtomicUsize::new(0),
            retired: Mutex::new(Vec::new()),
            max_retired: 4,
            hung_objects: Mutex::new(HashSet::new()),
        };
        pool.mark_hung_object(0);
        pool.mark_hung_object(0x1111);
        pool.mark_hung_object(0x2222);
        let snap = pool.snapshot_hung_objects();
        assert!(!snap.contains(&0));
        assert!(snap.contains(&0x1111));
        assert!(snap.contains(&0x2222));

        let live: HashSet<usize> = [0x2222, 0x3333].into_iter().collect();
        pool.retain_live_hung_objects(&live);
        let snap_after = pool.snapshot_hung_objects();
        assert!(!snap_after.contains(&0x1111));
        assert!(snap_after.contains(&0x2222));
    }
}
