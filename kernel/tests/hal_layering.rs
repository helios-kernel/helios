use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde::Deserialize;

const BANNED_HAL_TOKENS: &[&str] = &[
    "wasm",
    "wasi",
    "wasix",
    "wasmtime",
    "cranelift",
    "wit-bindgen",
    "wit_bindgen",
    "wit/",
    "wit:",
    "`wit`",
];

/// The architectural layers of `AGENTS.md` §1, ordered from lowest to highest.
///
/// Normal workspace dependencies flow one way: from higher layers to lower
/// layers (never from a lower variant to a higher variant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Layer {
    HardwareContracts,
    DeviceAndProtocolLibraries,
    CompatibilityLayers,
    SharedAbis,
    Kernel,
    Backends,
    KernelImage,
    SharedGuestAndHostContracts,
    UserSpace,
    HostTools,
}

impl Layer {
    fn label(self) -> &'static str {
        match self {
            Self::HardwareContracts => "Hardware contracts",
            Self::DeviceAndProtocolLibraries => "Device and protocol libraries",
            Self::CompatibilityLayers => "Compatibility layers",
            Self::SharedAbis => "Shared ABIs",
            Self::Kernel => "Kernel",
            Self::Backends => "Backends",
            Self::KernelImage => "Kernel image",
            Self::SharedGuestAndHostContracts => "Shared guest and host contracts",
            Self::UserSpace => "User space",
            Self::HostTools => "Host tools",
        }
    }
}

/// Every workspace member mapped to its `AGENTS.md` §1 layer.
///
/// Adding or removing a workspace crate updates this table and `AGENTS.md` §1
/// in the same change.
const PACKAGE_LAYERS: &[(&str, Layer)] = &[
    // Hardware contracts
    ("helios-hal", Layer::HardwareContracts),
    // Device and protocol libraries
    ("helios-netstack", Layer::DeviceAndProtocolLibraries),
    ("helios-virtio", Layer::DeviceAndProtocolLibraries),
    ("i6300esb", Layer::DeviceAndProtocolLibraries),
    ("helios-tpm", Layer::DeviceAndProtocolLibraries),
    ("helios-acpi", Layer::DeviceAndProtocolLibraries),
    ("helios-firmware", Layer::DeviceAndProtocolLibraries),
    ("helios-btrfs", Layer::DeviceAndProtocolLibraries),
    ("helios-chunked-slab", Layer::DeviceAndProtocolLibraries),
    ("helios-sync", Layer::DeviceAndProtocolLibraries),
    ("helios-paged-bytes", Layer::DeviceAndProtocolLibraries),
    ("helios-timer-wheel", Layer::DeviceAndProtocolLibraries),
    ("helios-dma", Layer::DeviceAndProtocolLibraries),
    // Compatibility layers
    ("helios-unix", Layer::CompatibilityLayers),
    ("helios-linux", Layer::CompatibilityLayers),
    // Shared ABIs
    ("helios-compiler-abi", Layer::SharedAbis),
    ("helios-artifact", Layer::SharedAbis),
    // Kernel
    ("helios-kernel", Layer::Kernel),
    // Backends
    ("helios-aarch64", Layer::Backends),
    ("helios-aarch64-vmm", Layer::Backends),
    ("helios-riscv", Layer::Backends),
    ("helios-riscv-vmm", Layer::Backends),
    ("helios-x86", Layer::Backends),
    ("helios-x86-vmm", Layer::Backends),
    ("helios-hosted", Layer::Backends),
    // Kernel image
    ("helios", Layer::KernelImage),
    // Shared guest and host contracts
    (
        "helios-inspector-protocol",
        Layer::SharedGuestAndHostContracts,
    ),
    ("helios-wit-rpc", Layer::SharedGuestAndHostContracts),
    ("helios-wit-rpc-macro", Layer::SharedGuestAndHostContracts),
    (
        "helios-compiler-support",
        Layer::SharedGuestAndHostContracts,
    ),
    ("helios-bench-metrics", Layer::SharedGuestAndHostContracts),
    // User space
    ("helios-api", Layer::UserSpace),
    ("helios-api-macro", Layer::UserSpace),
    ("helios-compiler-plugin", Layer::UserSpace),
    ("helios-venus", Layer::UserSpace),
    ("helios-webgpu", Layer::UserSpace),
    ("helios-vmm", Layer::UserSpace),
    ("helios-oci", Layer::UserSpace),
    ("helios-component-manager", Layer::UserSpace),
    ("helios-nu", Layer::UserSpace),
    ("helios-audio-mixer", Layer::UserSpace),
    ("helios-audio-test", Layer::UserSpace),
    ("helios-compositor", Layer::UserSpace),
    ("helios-compositor-render", Layer::UserSpace),
    ("helios-console-session", Layer::UserSpace),
    ("helios-cpu", Layer::UserSpace),
    ("helios-date", Layer::UserSpace),
    ("helios-display-test", Layer::UserSpace),
    ("helios-gpu-test", Layer::UserSpace),
    ("helios-http-client", Layer::UserSpace),
    ("helios-init", Layer::UserSpace),
    ("helios-input-test", Layer::UserSpace),
    ("helios-inspector-host", Layer::UserSpace),
    ("helios-inspector-tls", Layer::UserSpace),
    ("helios-inspector-worker", Layer::UserSpace),
    ("helios-nu-shell", Layer::UserSpace),
    ("helios-hda-driver", Layer::UserSpace),
    ("helios-oob-load", Layer::UserSpace),
    ("helios-perf", Layer::UserSpace),
    ("helios-ping", Layer::UserSpace),
    ("helios-pride-flag", Layer::UserSpace),
    ("helios-procbench", Layer::UserSpace),
    ("helios-sched-tasks", Layer::UserSpace),
    ("helios-stack-test", Layer::UserSpace),
    ("helios-surface-test", Layer::UserSpace),
    ("helios-sysctl", Layer::UserSpace),
    ("helios-vmm-program", Layer::UserSpace),
    ("helios-wayland-bridge", Layer::UserSpace),
    ("helios-webgpu-provider", Layer::UserSpace),
    // Host tools
    ("helios-inspector", Layer::HostTools),
    ("helios-inspector-shell", Layer::HostTools),
    ("helios-ops", Layer::HostTools),
    ("helios-cli", Layer::HostTools),
    ("helios-compiler-host", Layer::HostTools),
    ("helios-profdata", Layer::HostTools),
    ("helios-venus-gen", Layer::HostTools),
    ("helios-workspace-root", Layer::HostTools),
    ("helios-branch-hints", Layer::HostTools),
    ("helios-desktop-text-check", Layer::HostTools),
];

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<CargoPackage>,
}

#[derive(Debug, Deserialize)]
struct CargoPackage {
    name: String,
    dependencies: Vec<CargoDependency>,
}

#[derive(Debug, Deserialize)]
struct CargoDependency {
    name: String,
    kind: Option<String>,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("kernel crate must live under the repository root")
        .to_owned()
}

fn workspace_metadata() -> &'static CargoMetadata {
    static METADATA: OnceLock<CargoMetadata> = OnceLock::new();
    METADATA.get_or_init(|| {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(cargo)
            .args(["metadata", "--no-deps", "--format-version", "1"])
            .current_dir(repo_root())
            .output()
            .expect("failed to execute `cargo metadata --no-deps --format-version 1`");
        assert!(
            output.status.success(),
            "`cargo metadata` failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("failed to parse `cargo metadata` JSON")
    })
}

fn layer_map() -> BTreeMap<&'static str, Layer> {
    let mut map = BTreeMap::new();
    let mut duplicates = Vec::new();
    for &(name, layer) in PACKAGE_LAYERS {
        if map.insert(name, layer).is_some() {
            duplicates.push(name);
        }
    }
    assert!(
        duplicates.is_empty(),
        "duplicate package entries in PACKAGE_LAYERS: {duplicates:?}"
    );
    map
}

#[test]
fn hal_does_not_name_wasm_or_wasi_abstractions() {
    let root = repo_root();
    let mut files = Vec::new();
    collect_files(&root.join("hal/src"), &mut files);
    files.push(root.join("hal/Cargo.toml"));

    let mut leaks = Vec::new();
    for path in files {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
        let lowered = content.to_ascii_lowercase();
        for token in BANNED_HAL_TOKENS {
            if lowered.contains(token) {
                leaks.push(format!("{} contains {token:?}", path.display()));
            }
        }
    }

    assert!(
        leaks.is_empty(),
        "HAL must stay hardware-only; adapter/runtime terms leaked into HAL:\n{}",
        leaks.join("\n")
    );
}

#[test]
fn every_workspace_package_has_a_layer() {
    let metadata = workspace_metadata();
    let layers = layer_map();

    let workspace_names: BTreeSet<&str> = metadata
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    let classified_names: BTreeSet<&str> = layers.keys().copied().collect();

    let unassigned: Vec<&str> = workspace_names
        .difference(&classified_names)
        .copied()
        .collect();
    let stale: Vec<&str> = classified_names
        .difference(&workspace_names)
        .copied()
        .collect();

    assert!(
        unassigned.is_empty() && stale.is_empty(),
        "AGENTS.md §1 layer classification drifted from Cargo workspace members:\n\
         unassigned workspace crates (add to AGENTS.md §1 and PACKAGE_LAYERS): {unassigned:?}\n\
         stale entries in PACKAGE_LAYERS (remove): {stale:?}"
    );
}

#[test]
fn workspace_dependencies_respect_layering() {
    let metadata = workspace_metadata();
    let layers = layer_map();

    let mut violations = Vec::new();
    for package in &metadata.packages {
        let Some(&pkg_layer) = layers.get(package.name.as_str()) else {
            violations.push(format!(
                "{} is not classified in PACKAGE_LAYERS",
                package.name
            ));
            continue;
        };

        for dependency in &package.dependencies {
            // Only normal dependencies enforce runtime/library layering;
            // dev-dependencies (tests) and build-dependencies (code generators)
            // are excluded per AGENTS.md §1.
            if dependency.kind.is_some() {
                continue;
            }
            let Some(&dep_layer) = layers.get(dependency.name.as_str()) else {
                continue;
            };

            if dep_layer > pkg_layer {
                violations.push(format!(
                    "upward dependency: {} ({}) -> {} ({})",
                    package.name,
                    pkg_layer.label(),
                    dependency.name,
                    dep_layer.label(),
                ));
                continue;
            }

            match pkg_layer {
                Layer::HardwareContracts => {
                    violations.push(format!(
                        "hal/ must not depend on any workspace crate: {} -> {}",
                        package.name, dependency.name
                    ));
                }
                Layer::DeviceAndProtocolLibraries => {
                    let allowed = dep_layer == Layer::HardwareContracts
                        || (package.name == "helios-virtio"
                            && dependency.name == "helios-netstack")
                        || (package.name == "helios-netstack"
                            && dependency.name == "helios-chunked-slab")
                        || (package.name == "helios-dma" && dependency.name == "helios-sync");
                    if !allowed {
                        violations.push(format!(
                            "device/protocol library may depend only on hal/ (plus virtio/ on netstack/, netstack/ on chunked-slab/, and dma/ on sync/): {} -> {} ({})",
                            package.name,
                            dependency.name,
                            dep_layer.label()
                        ));
                    }
                }
                Layer::CompatibilityLayers => {
                    let allowed = matches!(dependency.name.as_str(), "helios-hal" | "helios-sync")
                        || (package.name == "helios-linux" && dependency.name == "helios-unix");
                    if !allowed {
                        violations.push(format!(
                            "compatibility layer may depend only on hal/ and sync/ (plus linux/ on unix/): {} -> {}",
                            package.name, dependency.name
                        ));
                    }
                }
                Layer::Backends => {
                    let allowed = dep_layer < Layer::Backends
                        || matches!(
                            (package.name.as_str(), dependency.name.as_str()),
                            ("helios-aarch64", "helios-aarch64-vmm")
                                | ("helios-riscv", "helios-riscv-vmm")
                                | ("helios-x86", "helios-x86-vmm")
                        );
                    if !allowed {
                        violations.push(format!(
                            "backend must not depend on another backend (except <arch>/ -> <arch>-vmm/): {} -> {}",
                            package.name, dependency.name
                        ));
                    }
                }
                Layer::SharedGuestAndHostContracts | Layer::UserSpace | Layer::HostTools => {
                    if matches!(
                        dep_layer,
                        Layer::Kernel | Layer::Backends | Layer::KernelImage
                    ) {
                        violations.push(format!(
                            "{} crate must not depend on {}: {} -> {}",
                            pkg_layer.label(),
                            dep_layer.label(),
                            package.name,
                            dependency.name
                        ));
                    }
                }
                Layer::SharedAbis | Layer::Kernel | Layer::KernelImage => {}
            }
        }
    }

    assert!(
        violations.is_empty(),
        "AGENTS.md §1 layering violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn every_workspace_package_is_covered_by_justfile_recipes() {
    let root = repo_root();
    let justfile = fs::read_to_string(root.join("Justfile"))
        .expect("failed to read Justfile at repository root");
    let fmt_script = fs::read_to_string(root.join("tools/fmt.sh"))
        .expect("failed to read tools/fmt.sh at repository root");

    let metadata = workspace_metadata();
    let layers = layer_map();
    let workspace_names: BTreeSet<&str> = metadata
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();

    let bare_metal = parse_just_var_words(&justfile, "bare_metal_packages");
    let guest_programs = parse_just_var_words(&justfile, "guest_program_packages");
    let kernel_unit_raw = parse_just_var(&justfile, "kernel_unit_packages");
    let host_tool_raw = parse_just_var(&justfile, "host_tool_packages");

    // 1. Validate named exclusion / partition lists contain only real workspace crates.
    for (list_name, entries) in [
        ("bare_metal_packages", &bare_metal),
        ("guest_program_packages", &guest_programs),
    ] {
        let unknown: Vec<&str> = entries
            .iter()
            .map(String::as_str)
            .filter(|name| !workspace_names.contains(name))
            .collect();
        assert!(
            unknown.is_empty(),
            "Justfile `{list_name}` names unknown workspace packages: {unknown:?}"
        );
    }

    for name in &bare_metal {
        assert_eq!(
            layers.get(name.as_str()).copied(),
            Some(Layer::Backends),
            "Justfile `bare_metal_packages` may only exclude bare-metal backend crates, found `{name}`"
        );
    }

    // 2. Lint coverage: every workspace crate is linted by `clippy-host`,
    //    `clippy-programs`, or `clippy-target`.
    let clippy_host_body = extract_just_recipe(&justfile, "clippy-host");
    let clippy_programs_body = extract_just_recipe(&justfile, "clippy-programs");
    let lint_body = extract_just_recipe(&justfile, "lint");

    assert!(
        clippy_host_body.contains("--workspace"),
        "`clippy-host` must lint `--workspace`"
    );

    let mut excluded_from_clippy_host = extract_flag_values(&clippy_host_body, "--exclude");
    if clippy_host_body.contains("{{ bare_metal_packages }}") {
        excluded_from_clippy_host.extend(bare_metal.iter().cloned());
    }
    if clippy_host_body.contains("{{ guest_program_packages }}") {
        excluded_from_clippy_host.extend(guest_programs.iter().cloned());
    }

    let mut linted_outside_host = BTreeSet::new();
    if clippy_programs_body.contains("{{ guest_program_packages }}") {
        linted_outside_host.extend(guest_programs.iter().cloned());
    }
    for line in lint_body.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 4 && tokens[0] == "just" && tokens[1] == "clippy-target" {
            linted_outside_host.insert(tokens[3].to_owned());
        }
    }

    let unlinted: Vec<String> = excluded_from_clippy_host
        .iter()
        .filter(|name| !linted_outside_host.contains(*name))
        .cloned()
        .collect();
    assert!(
        unlinted.is_empty(),
        "crates excluded from `clippy-host` but not linted by `clippy-programs` or `clippy-target`: {unlinted:?}"
    );

    // 3. Test coverage: every workspace crate is either exercised by a
    //    `cargo nextest run` invocation in `test-kernel`, `test-libraries`
    //    (`test-libraries-core` + `test-libraries-user`), or `test-host-tools`
    //    (`test-host-tools-rust` + `test-ops-py`), or explicitly listed in
    //    `bare_metal_packages`.
    let test_kernel_body = extract_just_recipe(&justfile, "test-kernel");
    let test_libraries_body = extract_just_recipe(&justfile, "test-libraries");
    let test_libraries_core_body = extract_just_recipe(&justfile, "test-libraries-core");
    let test_libraries_user_body = extract_just_recipe(&justfile, "test-libraries-user");
    let test_programs_body = extract_just_recipe(&justfile, "test-programs");
    let test_host_tools_body = extract_just_recipe(&justfile, "test-host-tools");
    let test_host_tools_inspector_body =
        extract_just_recipe(&justfile, "test-host-tools-inspector");
    let test_host_tools_compiler_body = extract_just_recipe(&justfile, "test-host-tools-compiler");
    let host_tool_inspector_raw = parse_just_var(&justfile, "host_tool_inspector_packages");
    let host_tool_compiler_raw = parse_just_var(&justfile, "host_tool_compiler_packages");
    assert!(
        test_libraries_body.contains("just test-libraries-core")
            && test_libraries_body.contains("just test-libraries-user")
            && test_libraries_body.contains("just test-programs"),
        "`test-libraries` must invoke `test-libraries-core`, `test-libraries-user`, and `test-programs`"
    );
    assert!(
        test_host_tools_body.contains("just test-host-tools-inspector")
            && test_host_tools_body.contains("just test-host-tools-compiler")
            && test_host_tools_body.contains("just test-ops-py"),
        "`test-host-tools` must invoke `test-host-tools-inspector`, `test-host-tools-compiler`, and `test-ops-py`"
    );

    assert!(
        !test_kernel_body.contains("{{ kernel_unit_packages }} --lib"),
        "`test-kernel` must run all targets of `kernel_unit_packages` (not `--lib` alone) so integration tests cannot fall out"
    );

    let vars = BTreeMap::from([
        ("kernel_unit_packages", kernel_unit_raw.as_str()),
        ("host_tool_packages", host_tool_raw.as_str()),
        (
            "host_tool_inspector_packages",
            host_tool_inspector_raw.as_str(),
        ),
        (
            "host_tool_compiler_packages",
            host_tool_compiler_raw.as_str(),
        ),
    ]);

    let mut tested_packages = BTreeSet::new();
    tested_packages.extend(extract_nextest_packages(&test_kernel_body, &vars));
    tested_packages.extend(extract_nextest_packages(&test_libraries_core_body, &vars));
    tested_packages.extend(extract_nextest_packages(&test_libraries_user_body, &vars));
    tested_packages.extend(extract_nextest_packages(
        &test_host_tools_inspector_body,
        &vars,
    ));
    tested_packages.extend(extract_nextest_packages(
        &test_host_tools_compiler_body,
        &vars,
    ));
    if test_programs_body.contains("{{ guest_program_packages }}")
        && test_programs_body.contains("cargo nextest run -p \"${package}\"")
    {
        tested_packages.extend(guest_programs.iter().cloned());
    }

    let untested: Vec<&str> = workspace_names
        .iter()
        .copied()
        .filter(|name| !tested_packages.contains(*name) && !bare_metal.contains(*name))
        .collect();
    assert!(
        untested.is_empty(),
        "workspace crates missing from `Justfile` test recipes (`test-kernel`, `test-libraries`, `test-host-tools`) and not in `bare_metal_packages`: {untested:?}"
    );

    // 4. Standalone `tools/wasi-apps/*` crates must stay wired into both
    //    `tools/fmt.sh` and `Justfile`'s `clippy-wasi-apps` (invoked by `lint`).
    let clippy_wasi_apps_body = extract_just_recipe(&justfile, "clippy-wasi-apps");
    assert!(
        fmt_script.contains("tools/wasi-apps/*/Cargo.toml"),
        "tools/fmt.sh must format standalone `tools/wasi-apps/*` crates"
    );
    assert!(
        clippy_wasi_apps_body.contains("tools/wasi-apps/*/Cargo.toml"),
        "`clippy-wasi-apps` must lint standalone `tools/wasi-apps/*` crates"
    );
    assert!(
        lint_body
            .lines()
            .any(|line| line.trim() == "just clippy-wasi-apps"),
        "`lint` must invoke `just clippy-wasi-apps`"
    );
}

#[test]
fn wasix_names_stay_inside_wasmtime_adapter() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect_files(&manifest_dir.join("src"), &mut files);

    let mut leaks = Vec::new();
    for path in files {
        if path
            .components()
            .any(|component| component.as_os_str() == "wasmtime_adapter")
        {
            continue;
        }
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
        if content.to_ascii_lowercase().contains("wasix") {
            leaks.push(path.display().to_string());
        }
    }

    assert!(
        leaks.is_empty(),
        "WASIX ABI names are adapter-only details:\n{}",
        leaks.join("\n")
    );
}

#[test]
fn wasi_protocol_names_stay_inside_wasmtime_adapter() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect_files(&manifest_dir.join("src"), &mut files);

    let mut leaks = Vec::new();
    for path in files {
        if path
            .components()
            .any(|component| component.as_os_str() == "wasmtime_adapter")
        {
            continue;
        }
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
        let lowered = content.to_ascii_lowercase();
        if lowered.contains("wasi") || lowered.contains("wit:") || lowered.contains("wit/") {
            leaks.push(path.display().to_string());
        }
    }

    assert!(
        leaks.is_empty(),
        "WASI/WIT protocol names are adapter-only details:\n{}",
        leaks.join("\n")
    );
}

fn parse_just_var(justfile: &str, name: &str) -> String {
    let prefix = format!("{name} := \"");
    for line in justfile.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            let value = rest
                .strip_suffix('"')
                .unwrap_or_else(|| panic!("unterminated Justfile variable `{name}`"));
            return value.to_owned();
        }
    }
    panic!("Justfile is missing variable `{name}`");
}

fn parse_just_var_words(justfile: &str, name: &str) -> BTreeSet<String> {
    parse_just_var(justfile, name)
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

fn extract_just_recipe(justfile: &str, recipe: &str) -> String {
    let mut collecting = false;
    let mut body = String::new();
    for line in justfile.lines() {
        if !collecting {
            if let Some(after) = line.strip_prefix(recipe)
                && (after.starts_with(':') || after.starts_with(' '))
                && after.contains(':')
            {
                collecting = true;
            }
            continue;
        }
        if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
            body.push_str(line);
            body.push('\n');
        } else {
            break;
        }
    }
    assert!(collecting, "Justfile is missing recipe `{recipe}`");
    body
}

fn join_continued_lines(text: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if !current.is_empty() {
                logical.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some(without_slash) = trimmed.strip_suffix('\\') {
            current.push_str(without_slash);
            current.push(' ');
        } else {
            current.push_str(trimmed);
            logical.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        logical.push(current);
    }
    logical
}

fn extract_flag_values(text: &str, flag: &str) -> BTreeSet<String> {
    let mut values = BTreeSet::new();
    for line in join_continued_lines(text) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == flag {
                let candidate = pair[1].trim_matches('"');
                if !candidate.starts_with('$') && !candidate.starts_with('{') {
                    values.insert(candidate.to_owned());
                }
            }
        }
    }
    values
}

fn extract_nextest_packages(recipe_body: &str, vars: &BTreeMap<&str, &str>) -> BTreeSet<String> {
    let mut packages = BTreeSet::new();
    for mut line in join_continued_lines(recipe_body) {
        if !line.contains("cargo nextest run") {
            continue;
        }
        for (name, value) in vars {
            line = line.replace(&format!("{{{{ {name} }}}}"), value);
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "-p" {
                let candidate = pair[1].trim_matches('"');
                if !candidate.starts_with('$') && !candidate.starts_with('{') {
                    packages.insert(candidate.to_owned());
                }
            }
        }
    }
    packages
}

fn collect_files(path: &Path, files: &mut Vec<PathBuf>) {
    let metadata = fs::metadata(path)
        .unwrap_or_else(|error| panic!("failed to inspect {}: {error}", path.display()));
    if metadata.is_file() {
        if matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("rs" | "toml")
        ) {
            files.push(path.to_owned());
        }
        return;
    }

    for entry in fs::read_dir(path)
        .unwrap_or_else(|error| panic!("failed to read directory {}: {error}", path.display()))
    {
        let entry = entry
            .unwrap_or_else(|error| panic!("failed to read entry in {}: {error}", path.display()));
        collect_files(&entry.path(), files);
    }
}
