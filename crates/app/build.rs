#[cfg(windows)]
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=../../ui/app.slint");
    println!("cargo:rerun-if-changed=../../ui/theme.slint");
    println!("cargo:rerun-if-changed=../../ui/components/controls.slint");
    println!("cargo:rerun-if-changed=../../ui/components/device_card.slint");
    println!("cargo:rerun-if-changed=../../ui/components/lock_table.slint");
    println!("cargo:rerun-if-changed=../../ui/components/tray_menu.slint");
    println!("cargo:rerun-if-changed=../../ui/components/danger_dialog.slint");
    println!("cargo:rerun-if-changed=../../assets/icon.svg");

    slint_build::compile("../../ui/app.slint").expect("Slint UI 编译失败");

    #[cfg(windows)]
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let mut res = winresource::WindowsResource::new();
        let icon_path = Path::new("../../assets/icon.ico");
        if icon_path.exists() {
            println!("cargo:rerun-if-changed=../../assets/icon.ico");
            res.set_icon("../../assets/icon.ico");
        }
        println!("cargo:rerun-if-changed=../../packaging/windows/app.manifest");
        let version = format!(
            "{}.{}.{}.0",
            env!("CARGO_PKG_VERSION_MAJOR"),
            env!("CARGO_PKG_VERSION_MINOR"),
            env!("CARGO_PKG_VERSION_PATCH")
        );
        let manifest =
            include_str!("../../packaging/windows/app.manifest").replace("@APP_VERSION@", &version);
        let out_dir = std::env::var_os("OUT_DIR").expect("缺少 Cargo 输出目录");
        let path = Path::new(&out_dir).join("app.manifest");
        std::fs::write(&path, manifest).expect("生成 Windows 清单失败");
        res.set_manifest_file(path.to_str().expect("Windows 清单路径不是 UTF-8"));
        res.set("ProductName", "unhold (松手)");
        res.set("FileDescription", "外置存储安全弹出与文件占用解除工具");
        if let Err(err) = res.compile() {
            println!("cargo:warning=嵌入 Windows 资源失败（不影响编译运行）: {err}");
        }
    }
}
