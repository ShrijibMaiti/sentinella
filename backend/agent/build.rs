//! Compiles the eBPF probe. Needs clang and the libbpf headers:
//! `sudo apt install clang libbpf-dev`.

use std::env;
use std::path::Path;
use std::process::Command;

const SOURCE: &str = "src/discovery/ebpf/probe.bpf.c";

fn main() {
    println!("cargo:rerun-if-changed={SOURCE}");
    let target = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets this");
    let bpf_target = match target.as_str() {
        "x86_64" => "x86",
        "aarch64" => "arm64",
        other => panic!("the eBPF probe does not support {other}"),
    };
    let object = Path::new(&env::var("OUT_DIR").expect("cargo sets this")).join("probe.bpf.o");
    let status = Command::new("clang")
        .args([
            "-target", "bpf", "-O2", "-g", "-Wall", "-Werror", "-c", SOURCE,
        ])
        .arg(format!("-D__TARGET_ARCH_{bpf_target}"))
        // Debian and Ubuntu keep <asm/*.h> in a per-architecture directory.
        .arg(format!("-I/usr/include/{target}-linux-gnu"))
        .arg("-o")
        .arg(object)
        .status();
    match status {
        Ok(status) if status.success() => {}
        Ok(_) => panic!("clang could not compile {SOURCE}; are the libbpf headers installed?"),
        Err(error) => panic!("cannot run clang: {error}. Install clang and libbpf-dev"),
    }
}
