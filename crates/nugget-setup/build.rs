//! Интерфейс Slint, ресурсы exe и встроенные файлы программы.
//!
//! Файлы берутся из `NUGGET_PAYLOAD_DIR` (по умолчанию `target/release`). Если их нет,
//! установщик собирается пустым (чтобы `cargo build --workspace` не ломался) и при
//! запуске сообщает, что собран без файлов. Правильная сборка — scripts/build-setup.ps1.

use std::path::{Path, PathBuf};

const PAYLOAD: [&str; 3] = ["nugget-svc.exe", "nugget-tray.exe", "nugget-gui.exe"];

fn main() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.join("../..");
    let kit = root.join("ui-kit/m3.slint");
    let config = slint_build::CompilerConfiguration::new()
        .with_library_paths(std::collections::HashMap::from([("m3".to_string(), kit)]));
    slint_build::compile_with_config("ui/setup.slint", config).expect("интерфейс Slint");

    println!("cargo:rerun-if-changed=setup.rc");
    println!("cargo:rerun-if-changed=setup.manifest");
    println!("cargo:rerun-if-changed=../../assets/nugget.ico");
    embed_resource::compile("setup.rc", embed_resource::NONE)
        .manifest_required()
        .expect("ресурсы exe");

    println!("cargo:rerun-if-env-changed=NUGGET_PAYLOAD_DIR");
    let src = std::env::var_os("NUGGET_PAYLOAD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/release"));
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("payload");
    std::fs::create_dir_all(&out).unwrap();
    let mut missing = Vec::new();
    for name in PAYLOAD {
        let from = src.join(name);
        println!("cargo:rerun-if-changed={}", from.display());
        let to = out.join(name);
        if from.is_file() {
            copy(&from, &to);
        } else {
            std::fs::write(&to, b"").unwrap();
            missing.push(name);
        }
    }
    if !missing.is_empty() {
        println!(
            "cargo:warning=установщик собран без файлов программы ({}): соберите через scripts/build-setup.ps1",
            missing.join(", ")
        );
    }
}

fn copy(from: &Path, to: &Path) {
    let data = std::fs::read(from).unwrap();
    if std::fs::read(to).ok().as_deref() != Some(&data[..]) {
        std::fs::write(to, data).unwrap();
    }
}
