//! SeltranBox CLI 入口（Rust 无 GC 版）。

fn main() {
    std::process::exit(seltranbox_runtime::cli::run());
}
