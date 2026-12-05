//! 最小化 Win32 原生绑定（不依赖 windows-sys 的特性门控）
//!
//! 仅声明中继所需的少数 API 与常量，使用稳定的 Win32 值。
//! 类型统一用 `*mut c_void`，避免与外部 crate 版本耦合。
//! 参考：https://learn.microsoft.com/windows/win32/api/ 各 API 文档

#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
// Win32 类型名（BOOL/HANDLE/PCWSTR）保持与官方头文件一致，便于对照文档
#![allow(clippy::upper_case_acronyms)]

use core::ffi::c_void;

pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type PCWSTR = *const u16;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

/// SECURITY_ATTRIBUTES 结构（用于管道安全描述符）
#[repr(C)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: u32,
    pub lpSecurityDescriptor: *mut c_void,
    pub bInheritHandle: BOOL,
}

// ---- 命名管道 ----
pub const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
pub const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
pub const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
pub const PIPE_WAIT: u32 = 0x0000_0000;
pub const PIPE_UNLIMITED_INSTANCES: u32 = 255;

/// `CreateNamedPipeW` 的 `dwOpenMode` 标志：名字已被别的进程占用时拒绝创建。
///
/// 用途是**抢注检测**：服务启动时先带这个标志创建一个实例——
/// 成功则说明 `\\.\pipe\Conduit` 此刻没有别人持有；失败（`ERROR_ACCESS_DENIED`）
/// 说明有另一个进程已经建了同名管道，客户端连过去会把令牌发给它。
/// 只有第一个实例能带这个标志，后续实例会因「首实例已存在」而失败。
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;

/// `CreateNamedPipeW` 在首实例已存在（被他人占用）时置的错误码。
pub const ERROR_ACCESS_DENIED: u32 = 5;

/// `AdjustTokenPrivileges` 的特殊返回值：函数**返回 TRUE**，但请求的特权并没有
/// 全部启用（token 里没有这个特权，或调用方无权启用）。只看返回值会把「没启用成功」
/// 当成成功，错误信息里写着 `SeAssign=true` 而实际没启用。
pub const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;

// ---- 文件访问 ----
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const OPEN_EXISTING: u32 = 3;
pub const FILE_SHARE_READ: u32 = 0x0000_0001;
pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;

/// ConnectNamedPipe 在客户端已抢先连接时返回此错误码（视为已连接）
pub const ERROR_PIPE_CONNECTED: u32 = 535;
/// CreateFileW 连接命名管道时，所有实例均忙（服务端尚未 accept）返回此错误码。
/// 客户端标准做法：WaitNamedPipeW 等待实例就绪后重试。
pub const ERROR_PIPE_BUSY: u32 = 231;
/// CreateFileW / WaitNamedPipeW 在命名管道根本不存在时返回此错误码，
/// 即「中继服务未运行」。客户端应立即精准失败，不再重试。
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
/// WaitNamedPipeW 等待超时（管道存在但实例持续忙、未在超时窗口内释放）返回此错误码。
/// 与 ERROR_FILE_NOT_FOUND 区分：这是「实例忙」，应继续重试。
pub const ERROR_SEM_TIMEOUT: u32 = 121;

// ---- 控制台附加（GUI 子系统程序 CLI 输出可见性）----
/// AttachConsole 的 dwProcessId 特殊值：附加调用进程的父进程控制台
pub const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;

// ---- 同步对象等待 ----
pub const INFINITE: u32 = 0xFFFF_FFFF;
pub const WAIT_OBJECT_0: u32 = 0;

/// MultiByteToWideChar 的 CP_OEMCP 特殊值：使用系统 OEM 代码页（中文 Windows 为 GBK 936）
pub const CP_OEMCP: u32 = 1;

// ---- 服务控制管理器（SCM）----
/// OpenSCManagerW 的最小访问权：仅连接（查询/打开服务用）
pub const SC_MANAGER_CONNECT: u32 = 0x0001;
/// OpenServiceW 的完全访问权（含 WRITE_DAC，改服务安全描述符需要）
pub const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
/// SetServiceObjectSecurity 的 SECURITY_INFORMATION：只改 DACL（保留所有者的默认 ACL）
pub const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;

// ---- 进程身份（审计：记录管道调用者）----
/// OpenProcess 的受限查询权限（无需管理员即可查询进程身份/路径）
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
/// OpenProcessToken 的查询权限
pub const TOKEN_QUERY: u32 = 0x0008;
/// GetTokenInformation 的 TokenUser 类（取进程主 SID）
pub const TOKEN_USER: u32 = 1;

/// TOKEN_USER 结构（GetTokenInformation 输出，仅取 User.Sid）
#[repr(C)]
pub struct TOKEN_USER {
    pub User: SID_AND_ATTRIBUTES,
}

#[repr(C)]
pub struct SID_AND_ATTRIBUTES {
    pub Sid: *mut c_void,
    pub Attributes: u32,
}

// ---- SCM 失败恢复策略（ChangeServiceConfig2W）----
/// dwInfoLevel：SERVICE_CONFIG_FAILURE_ACTIONS
pub const SERVICE_CONFIG_FAILURE_ACTIONS: u32 = 2;
/// SC_ACTION.Type：重新启动服务
pub const SC_ACTION_RESTART: u32 = 1;

#[repr(C)]
pub struct SC_ACTION {
    pub Type: u32,
    pub Delay: u32,
}

#[repr(C)]
pub struct SERVICE_FAILURE_ACTIONS {
    pub dwResetPeriod: u32,
    pub lpRebootMsg: PCWSTR,
    pub lpCommand: PCWSTR,
    pub cActions: u32,
    pub lpsaActions: *mut SC_ACTION,
}

extern "system" {
    pub fn CreateNamedPipeW(
        lpName: PCWSTR,
        dwOpenMode: u32,
        dwPipeMode: u32,
        nMaxInstances: u32,
        nOutBufferSize: u32,
        nInBufferSize: u32,
        nDefaultTimeOut: u32,
        lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
    ) -> HANDLE;

    pub fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: *mut c_void) -> BOOL;

    pub fn CreateFileW(
        lpFileName: PCWSTR,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: HANDLE,
    ) -> HANDLE;

    pub fn CloseHandle(hObject: HANDLE) -> BOOL;

    /// 查询命名管道中待读字节数（非阻塞，不消耗数据）。
    /// 参数：管道句柄、输出缓冲(可为空)、缓冲大小、已读字节数(可为空)、
    /// 可用总字节数、剩余消息字节数。返回 0 表示管道无效/已关闭。
    pub fn PeekNamedPipe(
        hNamedPipe: HANDLE,
        lpBuffer: *mut c_void,
        nBufferSize: u32,
        lpBytesRead: *mut u32,
        lpTotalBytesAvail: *mut u32,
        lpBytesLeftThisMessage: *mut u32,
    ) -> BOOL;
    /// 等待命名管道实例可用（客户端在 CreateFileW 遇 ERROR_PIPE_BUSY 时调用）。
    /// nTimeOut=0 表示永久等待；返回 0 表示超时或管道已消失。
    pub fn WaitNamedPipeW(lpNamedPipeName: PCWSTR, nTimeOut: u32) -> BOOL;

    /// 取消指定句柄上所有进行中的 I/O（用于在不关闭管道句柄的前提下，
    /// 中断阻塞中的 ConnectNamedPipe，避免监控线程 CloseHandle 引发 use-after-free）。
    pub fn CancelIoEx(hObject: HANDLE, lpOverlapped: *mut c_void) -> BOOL;

    pub fn CreateEventW(
        lpEventAttributes: *const SECURITY_ATTRIBUTES,
        bManualReset: BOOL,
        bInitialState: BOOL,
        lpName: PCWSTR,
    ) -> HANDLE;

    pub fn SetEvent(hEvent: HANDLE) -> BOOL;

    /// 等待单个对象；dwMilliseconds=INFINITE 时无限阻塞，=0 时立即返回当前信号状态
    pub fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: u32) -> u32;

    pub fn GetLastError() -> u32;
    /// 必须配合 `AdjustTokenPrivileges` 使用：该函数成功时不清理 last_err，
    /// 只有显式置 0 才能把「本次真的没问题」和「上次残留的 1300」区分开。
    pub fn SetLastError(dwErrCode: u32);
    /// 将当前进程附加到父进程（或指定进程）的控制台。
    /// GUI 子系统程序本身无控制台，附加后 GetStdHandle 返回控制台句柄，CLI 输出可见。
    /// 失败（ERROR_ACCESS_DENIED=已有控制台 / ERROR_INVALID_HANDLE=父进程无控制台）通常可忽略。
    pub fn AttachConsole(dwProcessId: u32) -> BOOL;

    pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: PCWSTR,
        StringSDRevision: u32,
        SecurityDescriptor: *mut *mut c_void,
        SecurityDescriptorSize: *mut u32,
    ) -> BOOL;

    pub fn LocalFree(hMem: *mut c_void) -> *mut c_void;

    // ---- 服务控制管理器（SCM）----
    pub fn OpenSCManagerW(
        lpMachineName: PCWSTR,
        lpDatabaseName: PCWSTR,
        dwDesiredAccess: u32,
    ) -> HANDLE;

    pub fn OpenServiceW(hSCManager: HANDLE, lpServiceName: PCWSTR, dwDesiredAccess: u32) -> HANDLE;

    pub fn CloseServiceHandle(hSCObject: HANDLE) -> BOOL;

    /// 设置服务对象安全描述符（DACL）。用于 install 时给当前用户 SID 追加
    /// SERVICE_START(SERVICE_START=0x10=SDDL RP)/SERVICE_STOP(0x20=SDDL WP) 权限，
    /// 使智能体进程（用户身份）无需管理员即可 stop/start 服务 → 自主更新二进制。
    pub fn SetServiceObjectSecurity(
        hService: HANDLE,
        dwSecurityInformation: u32,
        lpSecurityDescriptor: *mut c_void,
    ) -> BOOL;

    /// 多字节（OEM/ANSI 代码页）-> UTF-16。用于正确解码命令输出的本地化文本（如中文）。
    pub fn MultiByteToWideChar(
        CodePage: u32,
        dwFlags: u32,
        lpMultiByteStr: *const u8,
        cbMultiByte: i32,
        lpWideCharStr: *mut u16,
        cchWideChar: i32,
    ) -> i32;

    // ---- 进程身份（审计）----
    /// 获取命名管道客户端的进程 ID（服务端审计"谁在调用"）
    pub fn GetNamedPipeClientProcessId(Pipe: HANDLE, ClientProcessId: *mut u32) -> BOOL;

    /// 获取命名管道**服务端**的进程 ID。
    ///
    /// 客户端侧用：连上管道后先问「对面是谁」，再决定要不要把令牌发出去。
    /// 低权限进程可以抢注同名管道，如果不校验对端就发请求，令牌直接落到对方手里。
    pub fn GetNamedPipeServerProcessId(Pipe: HANDLE, ServerProcessId: *mut u32) -> BOOL;

    /// 取进程映像的完整路径（Vista+，需要 `PROCESS_QUERY_LIMITED_INFORMATION`）。
    /// `lpExeName` 由调用方提供缓冲区，`lpdwSize` 进出参：入为容量（字符数），出为长度。
    pub fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> BOOL;

    pub fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: BOOL, dwProcessId: u32) -> HANDLE;

    pub fn OpenProcessToken(
        ProcessHandle: HANDLE,
        DesiredAccess: u32,
        TokenHandle: *mut HANDLE,
    ) -> BOOL;

    pub fn GetTokenInformation(
        TokenHandle: HANDLE,
        TokenInformationClass: u32,
        TokenInformation: *mut c_void,
        TokenInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> BOOL;

    /// SID -> 账户名（domain\user），用于把客户端进程主 SID 转成可读用户名
    pub fn LookupAccountSidW(
        lpSystemName: PCWSTR,
        Sid: *const c_void,
        Name: *mut u16,
        cchName: *mut u32,
        ReferencedDomainName: *mut u16,
        cchReferencedDomainName: *mut u32,
        peUse: *mut u32,
    ) -> BOOL;

    /// SID -> 字符串 SID（"S-1-5-21-..."）。纯本地格式化，无域控往返。
    /// 用于鉴权前的低成本审计标识：失败尝试也可精确留痕，且不触发 LookupAccountSidW 的域控查询。
    /// 输出字符串由系统分配（LocalAlloc），使用完毕须 LocalFree 释放。
    pub fn ConvertSidToStringSidW(Sid: *const c_void, StringSid: *mut *mut u16) -> BOOL;

    /// 字符串 SID（"S-1-5-21-..."）-> PSID。LookupAccountSidW 需要 PSID 而非字符串，
    /// 故鉴权成功后由缓存键（SID 字符串）还原 PSID 再解析账户名。
    /// 输出 PSID 由系统分配（LocalAlloc），使用完毕须 LocalFree 释放。
    pub fn ConvertStringSidToSidW(StringSid: PCWSTR, Sid: *mut *mut c_void) -> BOOL;

    /// 配置服务失败恢复策略（SCM Recovery Actions，防异常终止后不重启）
    pub fn ChangeServiceConfig2W(hService: HANDLE, dwInfoLevel: u32, lpInfo: *const c_void)
        -> BOOL;
}

// ---- 目录 DACL 解析（advapi32）----
//
// 为什么不能只靠解析 icacls 文本：
//   icacls 输出的是**本地化账户名**，中文/其他语言 Windows 上 "NT AUTHORITY\SYSTEM"
//   的显示名可能不同；用 `contains("SYSTEM")` 判断既会漏检危险主体，
//   也会在非英文系统上误判「SYSTEM 缺失」并反复补写 ACE。
//   GetNamedSecurityInfoW 拿到的是**二进制 DACL + SID**，比较基准是 SID 而非名字，
//   本地化无关，判定结果稳定。

pub const SE_FILE_OBJECT: u32 = 1;
/// AclSizeInformation
pub const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
/// ACCESS_ALLOWED_ACE_TYPE
pub const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// ACE_HEADER.AceFlags 中的「继承来的」标记
pub const INHERITED_ACE_FLAG: u8 = 0x10;

/// ACL 规模信息（ACL_SIZE_INFORMATION）
#[repr(C)]
pub struct ACL_SIZE_INFORMATION {
    pub AceCount: u32,
    pub AclBytesInUse: u32,
    pub AclBytesFree: u32,
}

#[link(name = "advapi32")]
extern "system" {
    /// 取命名对象（此处为文件/目录）的安全描述符。成功后 `ppSecurityDescriptor`
    /// 由系统分配，必须用 `LocalFree` 释放。
    pub fn GetNamedSecurityInfoW(
        pObjectName: *const u16,
        ObjectType: u32,
        SecurityInfo: u32,
        ppsidOwner: *mut *mut c_void,
        ppsidGroup: *mut *mut c_void,
        ppDacl: *mut *mut c_void,
        ppSacl: *mut *mut c_void,
        ppSecurityDescriptor: *mut *mut c_void,
    ) -> u32;

    pub fn GetAclInformation(
        pAcl: *mut c_void,
        pAclInformation: *mut c_void,
        nAclInformationLength: u32,
        dwAclInformationClass: u32,
    ) -> BOOL;

    pub fn GetAce(pAcl: *mut c_void, dwAceIndex: u32, pAce: *mut *mut c_void) -> BOOL;
}

// ---- Authenticode 签名验证（wintrust / crypt32）----
//
// 用于 update 的发布物校验：WinVerifyTrust 判签名完整性与信任链，
// crypt32 取签名者证书 DER 后用 sha2 算指纹，绑定可信发布者白名单。
// 单独一个 extern 块以便 #[link] 只影响这些符号。

#[link(name = "wintrust")]
extern "system" {
    /// 通用签名验证入口。返回 0 表示「签名有效且信任链通过」；
    /// 非 0 为 HRESULT（如 0x800B0100 = TRUST_E_NOSIGNATURE）。
    /// pWVTData 指向 WINTRUST_DATA（布局定义在 signature.rs，与原生一致）。
    pub fn WinVerifyTrust(
        hwnd: HANDLE,
        pgActionID: *mut c_void,
        pWVTData: *mut c_void,
    ) -> i32;
}

#[link(name = "crypt32")]
extern "system" {
    /// 从文件提取 PKCS#7 签名消息与证书库（只读）
    pub fn CryptQueryObject(
        dwObjectType: u32,
        pvObject: *const c_void,
        dwExpectedContentTypeFlags: u32,
        dwExpectedFormatTypeFlags: u32,
        dwFlags: u32,
        pdwMsgAndCertEncodingType: *mut u32,
        pdwContentType: *mut u32,
        pdwFormatType: *mut u32,
        phCertStore: *mut HANDLE,
        phMsg: *mut HANDLE,
        ppvContext: *mut *const c_void,
    ) -> BOOL;

    /// 取签名消息参数（此处用 CMSG_SIGNER_CERT_INFO_PARAM 拿签名者 CERT_INFO）
    pub fn CryptMsgGetParam(
        hCryptMsg: HANDLE,
        dwParamType: u32,
        dwIndex: u32,
        pvData: *mut c_void,
        pcbData: *mut u32,
    ) -> BOOL;

    pub fn CryptMsgClose(hCryptMsg: HANDLE) -> BOOL;

    /// 在证书库中按 CERT_INFO 查找签名者证书（CERT_FIND_SUBJECT_CERT）
    pub fn CertFindCertificateInStore(
        hCertStore: HANDLE,
        dwCertEncodingType: u32,
        dwFlags: u32,
        dwFindType: u32,
        pvFindPara: *const c_void,
        pPrevCertContext: *const c_void,
    ) -> *const c_void;

    /// 证书显示名（CERT_NAME_SIMPLE_DISPLAY_TYPE），返回含 NUL 的宽字符数
    pub fn CertGetNameStringW(
        pCertContext: *const c_void,
        dwType: u32,
        dwFlags: u32,
        pvTypePara: *mut c_void,
        pszNameString: *mut u16,
        cchNameString: u32,
    ) -> u32;

    pub fn CertFreeCertificateContext(pCertContext: *const c_void) -> BOOL;

    pub fn CertCloseStore(hCertStore: HANDLE, dwFlags: u32) -> BOOL;
}

// ---- Job Object（子进程生命周期绑定）----
//
// 用途：把每次 exec 起的子进程放进同一个 kill-on-close 的 Job。中继进程
// 无论怎么死（Stop-Service、崩溃、SCM 强杀），内核都会顺带终止 Job 里所有
// 成员 —— 这是「不留下 SYSTEM 权限孤儿进程」的唯一可靠手段，靠应用层
// join/wait 都做不到（进程被杀时应用层没有执行机会）。
pub const JobObjectExtendedLimitInformation: i32 = 9;
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
/// 子进程默认**不**继承父的 Job 成员身份。
///
/// 全局 Job（含中继自身）开着这一位，才能把子进程 assign 到「每条命令独立」的
/// Job 里去 —— 否则子进程一出生就已经是全局 Job 成员，再 assign 到另一个不相交的
/// Job 会返回 ACCESS_DENIED。代价是 assign 失败时它不在任何 Job 里，所以失败路径
/// 必须显式回落到全局 Job（见 `exec::bind_child_to_jobs` 末尾的 `bind_child_to_job`）。
pub const JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK: u32 = 0x0000_1000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IO_COUNTERS {
    pub ReadOperationCount: u64,
    pub WriteOperationCount: u64,
    pub OtherOperationCount: u64,
    pub ReadTransferCount: u64,
    pub WriteTransferCount: u64,
    pub OtherTransferCount: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    pub PerProcessUserTimeLimit: i64,
    pub PerJobUserTimeLimit: i64,
    pub LimitFlags: u32,
    pub MinimumWorkingSetSize: usize,
    pub MaximumWorkingSetSize: usize,
    pub ActiveProcessLimit: u32,
    pub Affinity: usize,
    pub PriorityClass: u32,
    pub SchedulingClass: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    pub BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    pub IoInfo: IO_COUNTERS,
    pub ProcessMemoryLimit: usize,
    pub JobMemoryLimit: usize,
    pub PeakProcessMemoryUsed: usize,
    pub PeakJobMemoryUsed: usize,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateJobObjectW(lpJobAttributes: *mut c_void, lpName: PCWSTR) -> HANDLE;
    pub fn SetInformationJobObject(
        hJob: HANDLE,
        JobObjectInformationClass: i32,
        lpJobObjectInformation: *mut c_void,
        cbJobObjectInformationLength: u32,
    ) -> BOOL;
    pub fn AssignProcessToJobObject(hJob: HANDLE, hProcess: HANDLE) -> BOOL;

    /// 终止 Job 内**当前所有**成员进程（内核枚举，不依赖父子树关系）。
    ///
    /// 与 `taskkill /T /F` 的差别在这里：`taskkill` 走的是进程树的父子链接，
    /// 一旦中间某一环已退出、或子进程用 `CREATE_BREAKAWAY_FROM_JOB` 之类的方式
    /// 脱开，树就断了，后面的进程杀不到；Job 成员身份是内核记的，不受这些影响。
    pub fn TerminateJobObject(hJob: HANDLE, uExitCode: u32) -> BOOL;
    pub fn GetCurrentProcess() -> HANDLE;
    /// 只有测试会调（断言子进程确实被塞进了 Job），非测试构建下未使用。
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn IsProcessInJob(ProcessHandle: HANDLE, JobHandle: HANDLE, Result: *mut BOOL) -> BOOL;
}

// ---- 真实路径解析（短名 / junction / 符号链接 / 尾点空格）----
// `GetFinalPathNameByHandleW` 是唯一能把「词法上不同的同一个位置」统一起来的
// 手段：`PROGRA~3`（8.3 短名）、junction、符号链接、尾随点/空格，全都会被解析
// 成同一个最终路径。纯字符串比较对它们完全无能为力。
pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
pub const FILE_NAME_NORMALIZED: u32 = 0x0;
pub const VOLUME_NAME_DOS: u32 = 0x0;

#[link(name = "kernel32")]
extern "system" {
    /// 取句柄对应的最终路径。返回写入的 UTF-16 单元数（不含结尾 NUL）；
    /// 缓冲不足时返回所需长度（含 NUL）。
    pub fn GetFinalPathNameByHandleW(
        hFile: HANDLE,
        lpszFilePath: *mut u16,
        cchFilePath: u32,
        dwFlags: u32,
    ) -> u32;
}

// ---- 一次性文件的独占抢占 ----
//
// 用途：consent 的「一份批准只能被消费一次」（AR-U5）。
//
// 为什么不能靠 `DeleteFile` / `MoveFile` 判成败：Windows 上多个线程可以各自
// 打开同一文件的句柄（默认共享删除），对**同一个 file object** 做删除或改名，
// 每个调用都会返回成功 —— 实测 8 线程并发出现过 4 个「成功」。
// 串行时第二次必然失败，所以这不是逻辑错，而是并发语义如此。
//
// 可靠做法是**独占打开**（`dwShareMode = 0`）：只有一个调用能拿到句柄，
// 其余得到共享冲突。拿到之后在句柄上标记删除，关闭句柄时文件才真正消失。
pub const DELETE: u32 = 0x0001_0000;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
pub const FileDispositionInfo: i32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILE_DISPOSITION_INFO {
    pub DeleteFile: u8,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn SetFileInformationByHandle(
        hFile: HANDLE,
        FileInformationClass: i32,
        lpFileInformation: *mut c_void,
        dwBufferSize: u32,
    ) -> BOOL;
}

// ============================================================
// 以调用方身份创建进程（`--as-user`）
//
// 服务本体是 SYSTEM，但有些操作必须以「发起请求的那个用户」身份跑：
// WSL 会直接拒绝 SYSTEM（WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED），用户级配置
// 与 GUI 程序也依赖各自的 profile 与环境变量。
// ============================================================

pub const TOKEN_DUPLICATE: u32 = 0x0002;
/// 故意不使用：`DuplicateTokenEx` 请求 `TOKEN_ALL_ACCESS` 会被调用方 token 的
/// DACL **静默裁剪**，拿不到 `TOKEN_ASSIGN_PRIMARY`，且裁剪幅度随发起进程变化，
/// 表现为「时好时坏」（CHANGELOG 1.5.0）。保留常量与这条说明，防止有人改回去。
#[allow(dead_code)]
pub const TOKEN_ALL_ACCESS: u32 = 0x000F_01FF;
pub const SecurityImpersonation: u32 = 2;
pub const TokenPrimary: u32 = 1;
pub const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
pub const WAIT_TIMEOUT_VALUE: u32 = 0x0000_0102;

#[repr(C)]
pub struct STARTUPINFOW {
    pub cb: u32,
    pub lpReserved: *mut u16,
    pub lpDesktop: *mut u16,
    pub lpTitle: *mut u16,
    pub dwX: u32,
    pub dwY: u32,
    pub dwXSize: u32,
    pub dwYSize: u32,
    pub dwXCountChars: u32,
    pub dwYCountChars: u32,
    pub dwFillAttribute: u32,
    pub dwFlags: u32,
    pub wShowWindow: u16,
    pub cbReserved2: u16,
    pub lpReserved2: *mut u8,
    pub hStdInput: HANDLE,
    pub hStdOutput: HANDLE,
    pub hStdError: HANDLE,
}

impl Default for STARTUPINFOW {
    fn default() -> Self {
        STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpReserved: std::ptr::null_mut(),
            lpDesktop: std::ptr::null_mut(),
            lpTitle: std::ptr::null_mut(),
            dwX: 0,
            dwY: 0,
            dwXSize: 0,
            dwYSize: 0,
            dwXCountChars: 0,
            dwYCountChars: 0,
            dwFillAttribute: 0,
            dwFlags: 0,
            wShowWindow: 0,
            cbReserved2: 0,
            lpReserved2: std::ptr::null_mut(),
            hStdInput: std::ptr::null_mut(),
            hStdOutput: std::ptr::null_mut(),
            hStdError: std::ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct PROCESS_INFORMATION {
    pub hProcess: HANDLE,
    pub hThread: HANDLE,
    pub dwProcessId: u32,
    pub dwThreadId: u32,
}

#[link(name = "advapi32")]
extern "system" {
    pub fn DuplicateTokenEx(
        hExistingToken: HANDLE,
        dwDesiredAccess: u32,
        lpTokenAttributes: *mut c_void,
        ImpersonationLevel: u32,
        TokenType: u32,
        phNewToken: *mut HANDLE,
    ) -> BOOL;
    pub fn CreateProcessAsUserW(
        hToken: HANDLE,
        lpApplicationName: PCWSTR,
        lpCommandLine: *mut u16,
        lpProcessAttributes: *mut c_void,
        lpThreadAttributes: *mut c_void,
        bInheritHandles: BOOL,
        dwCreationFlags: u32,
        lpEnvironment: *mut c_void,
        lpCurrentDirectory: PCWSTR,
        lpStartupInfo: *const STARTUPINFOW,
        lpProcessInformation: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    pub fn CreateEnvironmentBlock(
        lpEnvironment: *mut *mut c_void,
        hToken: HANDLE,
        bInherit: BOOL,
    ) -> BOOL;
    pub fn DestroyEnvironmentBlock(lpEnvironment: *mut c_void) -> BOOL;
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut u32) -> BOOL;
    pub fn TerminateProcess(hProcess: HANDLE, uExitCode: u32) -> BOOL;
}

// ---- 特权启用（CreateProcessAsUser 需要 SeAssignPrimaryTokenPrivilege）----
pub const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LUID {
    pub LowPart: u32,
    pub HighPart: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LUID_AND_ATTRIBUTES {
    pub Luid: LUID,
    pub Attributes: u32,
}

#[repr(C)]
pub struct TOKEN_PRIVILEGES {
    pub PrivilegeCount: u32,
    pub Privileges: [LUID_AND_ATTRIBUTES; 1],
}

#[link(name = "advapi32")]
extern "system" {
    pub fn LookupPrivilegeValueW(lpSystemName: PCWSTR, lpName: PCWSTR, lpLuid: *mut LUID) -> BOOL;
    pub fn AdjustTokenPrivileges(
        hToken: HANDLE,
        DisableAllPrivileges: BOOL,
        NewState: *const TOKEN_PRIVILEGES,
        BufferLength: u32,
        PreviousState: *mut c_void,
        ReturnLength: *mut u32,
    ) -> BOOL;
}

// ---- PE 版本资源（version.dll）----
//
// 用途：从二进制的 `VS_VERSIONINFO` 资源读 `FileVersion`，供 `update` 的「拒绝降级」比较。
//
// 为什么不用 `<exe> --version`：
//   1. 那要**执行**目标文件。签名只证明「由 trusted_publishers 中某个证书签署」，
//      不证明「它就是 Conduit」—— 白名单允许挂多张证书，任何一张签过的任意程序
//      都会在更新流程里被执行一次。更新只需要验证文件，不需要运行它。
//   2. 读 stdout 把判定绑死在输出格式上：版本行哪天补上 commit 摘要，
//      `split_whitespace().last()` 就取到非数字串，解析退化为 0.0.0.0，
//      于是所有升级都被判成「版本降级」而拒绝，报错还会写成「目标 0.0.0.0」。
//
// 资源里的 `VS_FIXEDFILEINFO` 是构建期写入的四段数值，落在签名覆盖范围内，不可伪造。

#[link(name = "version")]
extern "system" {
    /// 返回版本资源所需字节数；无资源返回 0。
    pub fn GetFileVersionInfoSizeW(lptszFilename: PCWSTR, lpdwHandle: *mut u32) -> u32;

    /// 把版本资源读进调用方缓冲（`dwLen` 必须 ≥ 上面返回的字节数）。
    pub fn GetFileVersionInfoW(
        lptszFilename: PCWSTR,
        dwHandle: u32,
        dwLen: u32,
        lpData: *mut c_void,
    ) -> BOOL;

    /// 取资源里的子块。`lpSubBlock` 传 `L"\\"` 得到根块（`VS_FIXEDFILEINFO`）。
    pub fn VerQueryValueW(
        pBlock: *const c_void,
        lpSubBlock: PCWSTR,
        lplpBuffer: *mut *mut c_void,
        puLen: *mut u32,
    ) -> BOOL;
}
