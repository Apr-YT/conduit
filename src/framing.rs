//! 帧层纯逻辑：帧头解析 + 增量帧体缓冲。
//!
//! 为什么单独成模块：这一层出过最贵的缺陷——帧头只有 4 字节，任何连上管道的
//! 进程都能声明 `FRAME_MAX_SIZE`（16MB），而 `read_frame_timeout` 发生在令牌校验
//! 之前，按声明长度 `vec![0u8; len]` 会让未鉴权连接直接把 SYSTEM 服务推高 16MB。
//! 判据本身是纯内存运算，与命名管道无关；把它和 Win32 I/O 解耦后，这层可以在
//! 任意平台跑测试和 fuzz（`x86_64-pc-windows-gnu` 上 ASAN 不可用，Windows 上
//! 没法做覆盖引导）。
//!
//! 边界：这里不碰任何 Win32 API。`protocol::read_frame_timeout` 负责用
//! `PeekNamedPipe` 等字节，只把「该读多少、往哪写」交给 `FrameBody`。

// 同一份文件也被 bin crate 编译（`main.rs` 的 `mod framing;`），其中一部分 API
// 只有 lib/fuzz 侧使用；在 bin 里会报 dead_code，不影响安全性。
#![allow(dead_code)]

/// 帧头长度：`[u32 LE 长度]`
pub const FRAME_HEADER_LEN: usize = 4;

/// 帧体读取的最小扩容步长
pub const FRAME_CHUNK: usize = 64 * 1024;

/// 帧体缓冲：容量只随**实际到达**的字节增长，绝不按帧头声明的长度预分配。
///
/// 声明长度只用来判断「什么时候读完」，不决定分配多少。
pub struct FrameBody {
    buf: Vec<u8>,
}

impl FrameBody {
    /// 首块按 `min(len, FRAME_CHUNK)` 预留，其余靠 `reserve_tail` 按实际数据增长
    pub fn new(len: usize) -> Self {
        Self {
            buf: Vec::with_capacity(len.min(FRAME_CHUNK)),
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// 当前已提交容量。仅用于断言「不按声明长度预分配」这个不变量
    /// （单元测试与 fuzz target 都依赖它）。
    #[allow(dead_code)]
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// 下一次读取的块大小：`max(FRAME_CHUNK, 已到达字节数)`，即几何增长。
    /// 固定 64KB 步长会让 16MB 帧多出 250 多次系统调用，几何增长约 9 次足够。
    pub fn chunk_for(&self, remaining: usize) -> usize {
        remaining.min(FRAME_CHUNK.max(self.buf.len()))
    }

    /// 追加 `n` 字节的空位并返回它的可写切片
    pub fn reserve_tail(&mut self, n: usize) -> &mut [u8] {
        let start = self.buf.len();
        self.buf.resize(start + n, 0);
        &mut self.buf[start..]
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// 把 4 字节帧头解成声明长度（u32 LE）。
pub fn declared_len(header: [u8; FRAME_HEADER_LEN]) -> u32 {
    u32::from_le_bytes(header)
}

/// 声明长度是否可以不超上限地读完。
pub fn declared_len_ok(len: u32, max: usize) -> bool {
    (len as usize) <= max
}
