fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=besidedesk.rc");
        let version = env!("CARGO_PKG_VERSION");
        let rc = std::path::Path::new(&std::env::var_os("OUT_DIR").unwrap()).join("besidedesk.rc");
        let text = include_str!("besidedesk.rc")
            .replace("@NUMBERS@", &format!("{},0", version.replace('.', ",")))
            .replace("@VERSION@", version);
        std::fs::write(&rc, text).expect("write the version resource");
        embed_resource::compile_for(rc, ["besidedesk"], embed_resource::NONE)
            .manifest_required()
            .expect("compile BesideDesk version resource");
    }
}
