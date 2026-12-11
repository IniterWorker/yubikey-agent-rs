use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=YUBIKEY_AGENT_RS_VERSION");
    let version = env::var("YUBIKEY_AGENT_RS_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    println!("cargo:rustc-env=YUBIKEY_AGENT_RS_VERSION={version}");
}
