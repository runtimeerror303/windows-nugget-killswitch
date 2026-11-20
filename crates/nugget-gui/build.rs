//! Компиляция интерфейса Slint и ресурсы exe (иконка, манифест).

fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let kit = root.join("ui-kit/m3.slint");
    let config = slint_build::CompilerConfiguration::new()
        .with_library_paths(std::collections::HashMap::from([("m3".to_string(), kit)]));
    slint_build::compile_with_config("ui/app.slint", config).expect("интерфейс Slint");

    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=../../assets/nugget.ico");
    embed_resource::compile("app.rc", embed_resource::NONE)
        .manifest_required()
        .expect("ресурсы exe");
}
