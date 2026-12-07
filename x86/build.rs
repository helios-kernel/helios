use std::env;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(helios_hv_self_test)");
    println!("cargo:rerun-if-env-changed=HELIOS_HV_SELF_TEST");
    if env::var_os("HELIOS_HV_SELF_TEST").is_some() {
        assert!(
            env::var_os("CARGO_FEATURE_HV").is_some(),
            "HV self-test requires the hv feature"
        );
        println!("cargo:rustc-cfg=helios_hv_self_test");
    }
}
