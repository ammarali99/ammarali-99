//! Gives the Windows programs their icon and the details shown under Properties.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=data/app.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut details = winresource::WindowsResource::new();
    details.set_icon("data/app.ico").set("ProductName", "Network App").set("FileDescription", "Network App");
    if cfg!(not(windows)) {
        details.set_windres_path("x86_64-w64-mingw32-windres").set_ar_path("x86_64-w64-mingw32-ar");
    }
    details.compile().expect("the Windows resource compiler works");
}
