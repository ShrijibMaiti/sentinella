//! Compiles the eBPF probe and the interposer's shim. Needs clang and the libbpf headers:
//! `sudo apt install clang libbpf-dev`.

use std::env;
use std::path::Path;
use std::process::Command;

const SOURCE: &str = "src/discovery/ebpf/probe.bpf.c";
const SHIM: &str = "src/remediation/interposer/preload.c";

fn main() {
    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-changed={SHIM}");
    let target = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets this");
    let bpf_target = match target.as_str() {
        "x86_64" => "x86",
        "aarch64" => "arm64",
        other => panic!("the eBPF probe does not support {other}"),
    };
    let out = env::var("OUT_DIR").expect("cargo sets this");
    clang(
        Command::new("clang")
            .args([
                "-target", "bpf", "-O2", "-g", "-Wall", "-Werror", "-c", SOURCE,
            ])
            .arg(format!("-D__TARGET_ARCH_{bpf_target}"))
            // Debian and Ubuntu keep <asm/*.h> in a per-architecture directory.
            .arg(format!("-I/usr/include/{target}-linux-gnu"))
            .arg("-o")
            .arg(Path::new(&out).join("probe.bpf.o")),
    );
    // Asks for no library and no version of any symbol, so that it loads with every libc.
    let options = "-shared -fPIC -O2 -Wall -Wextra -Werror -std=gnu17 -nostdlib \
                   -fvisibility=hidden -U_FORTIFY_SOURCE -fno-stack-protector -Wl,-z,lazy";
    clang(
        Command::new("clang")
            .arg(format!("--target={target}-linux-gnu"))
            .args(options.split_whitespace())
            .args([SHIM, "-o"])
            .arg(Path::new(&out).join("preload.so")),
    );
}

fn clang(command: &mut Command) {
    match command.status() {
        Ok(status) if status.success() => {}
        Ok(_) => panic!("{command:?} failed; are the libbpf headers installed?"),
        Err(error) => panic!("cannot run clang: {error}. Install clang and libbpf-dev"),
    }
}
