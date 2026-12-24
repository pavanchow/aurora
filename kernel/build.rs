use std::env;

fn main() {
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    // The real BCM2711 firmware loads kernel8.img at 0x80000. The QEMU virt
    // loader keeps its 0x40080000 link address.
    let linker = if env::var_os("CARGO_FEATURE_RASPI4").is_some() {
        "linker-raspi4.ld"
    } else {
        "linker.ld"
    };
    println!("cargo:rustc-link-arg=-T{dir}/{linker}");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=linker-raspi4.ld");
    println!("cargo:rerun-if-changed=build.rs");
}
