//! 供 fuzz 与跨平台测试使用的 lib 入口。
//!
//! 只暴露与 Win32 无关的纯逻辑（帧层）。二进制本身仍由 `src/main.rs` 单独编译，
//! 同一份 `framing.rs` 被两个 crate 各编一次——模块很小，换来的是能在 Linux 上
//! 用 libFuzzer + ASAN 做覆盖引导，而这在 `x86_64-pc-windows-gnu` 上做不到。

pub mod framing;
