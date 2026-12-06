use wasmtime::{Config, ModuleVersionStrategy, StackLimitLocation};

pub use crate::component::{
    COMPONENT_ASYNC_STACK_SIZE, MAX_CONCURRENT_INSTANCES, MAX_CORE_INSTANCES_PER_COMPONENT,
    MAX_MEMORIES_PER_COMPONENT, MAX_POOLED_ADDRESS_SPACE, MAX_POOLED_USER_MEMORY,
    MAX_TABLES_PER_COMPONENT, TABLES_PER_INSTANCE,
};
use crate::component::{FIBER_STACK_COMMIT_STEP, FIBER_STACK_HOST_RESERVE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AotCompileHint {
    Balanced,
    Performance,
}

pub fn build_target_engine_config(target: &str) -> Config {
    let mut config = Config::new();
    config
        .target(target)
        .expect("Helios build target must be accepted by Wasmtime");
    // Cranelift optimisation level is intentionally NOT pinned here:
    // the kernel-side wasmtime build does not enable the `cranelift`
    // feature (only `runtime`), so it has no compiler to configure.
    // All compilation happens inside the compiler-plugin user-mode
    // program, which owns its own Wasmtime instance and pins
    // `OptLevel::Speed` there.
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(target_feature = "soft-float")
    ))]
    // SAFETY: Helios' custom x86 bare-metal target uses the hardware floating-point
    // ABI, so Wasmtime's x86_64-unknown-none soft-float guard does not
    // apply to this kernel build.
    unsafe {
        config.x86_float_abi_ok(true);
    }
    // The engine has no compiler, so it cannot compare an artifact's signing
    // flags against its own. It requires the protection the target's
    // Cranelift producers emit through the artifact's version string instead,
    // and refuses any other artifact. Nothing depends
    // on the processor: signed code runs on processors without pointer
    // authentication, where the signing instructions do nothing.
    if let Some(version) = helios_artifact::cwasm_target_code_protection(target)
        .module_version(ModuleVersionStrategy::WasmtimeVersion.as_str())
    {
        config
            .module_version(ModuleVersionStrategy::Custom(version))
            .expect("the code protection version string must be accepted by Wasmtime");
    }
    config
}

pub fn build_component_engine_config(target: &str) -> Config {
    let mut config = build_target_engine_config(target);
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);
    config.wasm_component_model_more_async_builtins(true);
    config.wasm_component_model_async_stackful(true);
    config.wasm_component_model_threading(true);
    config.wasm_simd(true);
    config.wasm_relaxed_simd(true);
    config.relaxed_simd_deterministic(false);
    config.wasm_wide_arithmetic(true);
    config.wasm_multi_memory(true);
    config.wasm_memory64(true);
    config.wasm_tail_call(true);
    config.wasm_threads(true);
    config.shared_memory(true);
    config.gc_support(true);
    config.wasm_reference_types(true);
    config.wasm_function_references(true);
    // Preemption, kills and signals interrupt a guest through its
    // store's stack limit: the checks are the stack-limit compares
    // Cranelift already emits, made resumable, and nothing stays live
    // across the body for them. On a bare-metal target the limit is the
    // processor's own word, which each check reads straight off the
    // processor anchor; the compiler picks the same location, and a cwasm
    // compiled for the other one is refused when it is deserialized.
    config.stack_limit_interruption(true);
    if let Some(offset) = helios_artifact::cwasm_target_guest_stack_limit_offset(target) {
        config.stack_limit_location(StackLimitLocation::PerProcessor { offset });
    }
    // A function with a frame above the threshold checks the stack in its
    // prologue, before the frame is allocated, so the kernel commits the
    // stack below it first (`FIBER_STACK_HOST_RESERVE`). Every producer of a
    // cwasm sets the same threshold and Wasmtime refuses an artifact
    // compiled with another. The threshold needs the null collector, which
    // is the one collector this build has (`gc-null` is the only collector
    // feature in the workspace, so `Collector::Auto` resolves to it).
    config.stack_limit_large_frame(Some(helios_artifact::CWASM_STACK_LIMIT_LARGE_FRAME));
    // The stack size is kernel policy, not a runtime knob: see
    // `COMPONENT_ASYNC_STACK_SIZE` for why it is what it is and who
    // pays for it. Both the guest wasm call stack and the host Rust
    // async frames driving it run on it, so the guest's share is the
    // stack less what the kernel keeps for host code under the deepest
    // guest frame: the host reserve and the step committed beyond it,
    // the same sum at which a reserve commit answers a stack overflow.
    config.max_wasm_stack(
        COMPONENT_ASYNC_STACK_SIZE - FIBER_STACK_HOST_RESERVE - FIBER_STACK_COMMIT_STEP,
    );
    config.async_stack_size(COMPONENT_ASYNC_STACK_SIZE);
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::WasmFeatures;

    #[test]
    fn component_engine_config_keeps_simd_and_relaxed_simd_enabled() {
        let config = build_component_engine_config(env!("HELIOS_BUILD_TARGET"));
        let engine = wasmtime::Engine::new(&config).expect("component engine config should build");
        let features = engine.get_wasm_features();

        assert!(
            features.contains(WasmFeatures::SIMD),
            "component engine config must enable SIMD"
        );
        assert!(
            features.contains(WasmFeatures::RELAXED_SIMD),
            "component engine config must enable relaxed SIMD"
        );

        let mut without_relaxed_simd = build_component_engine_config(env!("HELIOS_BUILD_TARGET"));
        without_relaxed_simd.wasm_relaxed_simd(false);
        let engine_without_relaxed = wasmtime::Engine::new(&without_relaxed_simd)
            .expect("component engine config without relaxed SIMD should build");
        assert!(
            !engine_without_relaxed
                .get_wasm_features()
                .contains(WasmFeatures::RELAXED_SIMD),
            "disabling relaxed SIMD must clear WasmFeatures::RELAXED_SIMD"
        );

        let mut without_simd = build_component_engine_config(env!("HELIOS_BUILD_TARGET"));
        without_simd.wasm_relaxed_simd(false);
        without_simd.wasm_simd(false);
        let engine_without_simd = wasmtime::Engine::new(&without_simd)
            .expect("component engine config without SIMD should build");
        assert!(
            !engine_without_simd
                .get_wasm_features()
                .contains(WasmFeatures::SIMD),
            "disabling SIMD must clear WasmFeatures::SIMD"
        );
    }
}
