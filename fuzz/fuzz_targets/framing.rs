#![no_main]
//! 帧层的性质测试：输入前 4 字节当帧头，其余字节按 `chunk_for` 切块喂给 `FrameBody`。
//!
//! 断言是 2026-12-06 那次「4 字节帧头让 SYSTEM 服务提交 16MB」缺陷的反向条件：
//!  1. 构造后的容量不超过 `FRAME_CHUNK`，与声明长度无关（不按声明预分配）；
//!  2. 任意切分下不 panic、不越界，最终长度等于实际喂入字节数；
//!  3. `chunk_for` 永不超过声明剩余，帧边界不会被越过。
//!
//! 为什么在 Linux 上跑：`x86_64-pc-windows-gnu` 上 ASAN 不可用，Windows 侧
//! 拿不到覆盖引导。这一层是纯内存运算，与命名管道解耦后可以跨平台 fuzz。

use conduit::framing::{declared_len, FrameBody, FRAME_CHUNK};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let declared = declared_len([data[0], data[1], data[2], data[3]]);
    let declared_usize = declared as usize;
    let mut body = FrameBody::new(declared_usize);

    assert!(
        body.capacity() <= FRAME_CHUNK,
        "声明 {} 字节，却预分配了 {} 字节",
        declared_usize,
        body.capacity()
    );
    assert_eq!(body.len(), 0);
    assert!(body.is_empty());

    let payload = &data[4..];
    let n = payload.len().min(declared_usize);
    let mut off = 0;
    while off < n {
        let remaining = n - off;
        let chunk = body.chunk_for(remaining);
        assert!(chunk <= remaining, "chunk_for 越过帧边界");
        let tail = body.reserve_tail(chunk);
        tail.copy_from_slice(&payload[off..off + chunk]);
        off += chunk;
    }

    assert_eq!(body.len(), off);
    let out = body.into_vec();
    assert_eq!(out.len(), off);
});
