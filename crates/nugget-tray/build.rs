//! Иконка exe трея (nugget.ico): из неё же рисуется иконка в области уведомлений.

fn main() {
    println!("cargo:rerun-if-changed=tray.rc");
    println!("cargo:rerun-if-changed=../../assets/nugget.ico");
    embed_resource::compile("tray.rc", embed_resource::NONE)
        .manifest_optional()
        .expect("ресурсы exe");
}
