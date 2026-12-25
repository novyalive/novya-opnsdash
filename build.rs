// The built frontend (`web/build`) is embedded in the binary. If it has not been built yet,
// an empty folder is created: the binary still compiles, and at runtime it answers that the
// frontend is missing.
fn main() {
    let dir = std::path::Path::new("web/build");
    if !dir.exists() {
        std::fs::create_dir_all(dir).expect("cannot create web/build");
    }
    println!("cargo:rerun-if-changed=web/build");
    println!("cargo:rerun-if-changed=migrations");
}
