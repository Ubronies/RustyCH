fn main() {
    slint_build::compile_with_config("ui/app.slint", slint_build::CompilerConfiguration::new().with_edition((1, 19))).unwrap();
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        if std::path::Path::new("ui/assets/icon.ico").exists() {
            res.set_icon("ui/assets/icon.ico");
        }
        res.set_manifest_file("app.manifest").compile().unwrap();
    }
}
