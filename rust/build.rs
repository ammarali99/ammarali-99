//! Gives the Windows programs their icon and the details shown under Properties, and every program the
//! day it was built: a phone whose clock is before that day is wrong, which it can tell without internet.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=data/app.ico");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |now| now.as_secs());
    let built = std::env::var("SOURCE_DATE_EPOCH").ok().and_then(|at| at.parse().ok()).unwrap_or(now);
    println!("cargo:rustc-env=BUILT_AT={built}");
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
