extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use thiserror::Error;
use wasmparser::{Encoding, Import, Imports, Parser, Payload, TypeRef};

const WASI_PREVIEW1_MODULE: &str = "wasi_snapshot_preview1";
const WASI_UNSTABLE_MODULE: &str = "wasi_unstable";
const WASI_THREADS_MODULE: &str = "wasi";
const WASI_THREAD_SPAWN: &str = "thread-spawn";
const WASIX_MODULE: &str = "wasix_32v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactKind {
    CoreModule,
    Component,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactProfile {
    CorePreview1,
    CorePreview1Threads,
    CoreWasix,
    ComponentPreview3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactImport {
    pub module: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactProfileReport {
    pub kind: ArtifactKind,
    pub profile: ArtifactProfile,
    pub imports: Vec<ArtifactImport>,
}

#[derive(Debug, Error)]
pub enum ArtifactProfileError {
    #[error("failed to parse wasm artifact: {0}")]
    Parse(#[from] wasmparser::BinaryReaderError),
    #[error("wasm artifact did not contain a module or component header")]
    MissingHeader,
    #[error("core module artifact imports unsupported module `{module}` item `{name}`")]
    UnknownCoreImport { module: String, name: String },
    #[error("component artifact imports unsupported interface `{name}`")]
    UnknownComponentImport { name: String },
}

pub fn classify_raw_wasm(bytes: &[u8]) -> Result<ArtifactProfileReport, ArtifactProfileError> {
    let mut encoding = None;
    let mut core_imports = Vec::new();
    let mut component_imports = Vec::new();
    let mut has_shared_memory = false;
    let mut depth: usize = 0;

    for payload in Parser::new(0).parse_all(bytes) {
        match payload? {
            Payload::Version {
                encoding: parsed, ..
            } if depth == 0 => {
                if encoding.is_none() {
                    encoding = Some(parsed);
                }
            }
            Payload::ModuleSection { .. } | Payload::ComponentSection { .. } => {
                depth += 1;
            }
            Payload::End(_) => {
                depth = depth.saturating_sub(1);
            }
            Payload::ImportSection(section) if depth == 0 => {
                collect_core_imports(section, &mut core_imports, &mut has_shared_memory)?;
            }
            Payload::MemorySection(section) if depth == 0 => {
                for memory in section {
                    has_shared_memory |= memory?.shared;
                }
            }
            Payload::ComponentImportSection(section) if depth == 0 => {
                for import in section {
                    component_imports.push(import?.name.name.to_string());
                }
            }
            _ => {}
        }
    }

    match encoding.ok_or(ArtifactProfileError::MissingHeader)? {
        Encoding::Module => classify_core_module(core_imports, has_shared_memory),
        Encoding::Component => classify_component(component_imports),
    }
}

fn collect_core_imports(
    section: wasmparser::ImportSectionReader<'_>,
    imports: &mut Vec<ArtifactImport>,
    has_shared_memory: &mut bool,
) -> Result<(), ArtifactProfileError> {
    for group in section {
        match group? {
            Imports::Single(_, import) => {
                collect_core_import(import, imports, has_shared_memory);
            }
            Imports::Compact1 { module, items } => {
                for item in items {
                    let item = item?;
                    collect_core_import(
                        Import {
                            module,
                            name: item.name,
                            ty: item.ty,
                        },
                        imports,
                        has_shared_memory,
                    );
                }
            }
            Imports::Compact2 { module, ty, names } => {
                for name in names {
                    collect_core_import(
                        Import {
                            module,
                            name: name?,
                            ty,
                        },
                        imports,
                        has_shared_memory,
                    );
                }
            }
        }
    }
    Ok(())
}

fn collect_core_import(
    import: Import<'_>,
    imports: &mut Vec<ArtifactImport>,
    has_shared_memory: &mut bool,
) {
    if let TypeRef::Memory(memory) = import.ty {
        *has_shared_memory |= memory.shared;
        if memory.shared {
            return;
        }
    }
    imports.push(ArtifactImport {
        module: import.module.to_string(),
        name: import.name.to_string(),
    });
}

fn classify_core_module(
    imports: Vec<ArtifactImport>,
    has_shared_memory: bool,
) -> Result<ArtifactProfileReport, ArtifactProfileError> {
    let mut uses_preview1 = false;
    let mut uses_threads = has_shared_memory;
    let mut uses_wasix = false;

    for import in &imports {
        match (import.module.as_str(), import.name.as_str()) {
            (WASI_PREVIEW1_MODULE | WASI_UNSTABLE_MODULE, _) => uses_preview1 = true,
            (WASI_THREADS_MODULE, WASI_THREAD_SPAWN) => uses_threads = true,
            (WASIX_MODULE, name) if super::wasix::authority_for(name).is_some() => {
                uses_wasix = true;
            }
            _ => {
                return Err(ArtifactProfileError::UnknownCoreImport {
                    module: import.module.clone(),
                    name: import.name.clone(),
                });
            }
        }
    }

    let profile = if uses_wasix {
        ArtifactProfile::CoreWasix
    } else if uses_threads {
        ArtifactProfile::CorePreview1Threads
    } else {
        ArtifactProfile::CorePreview1
    };

    if !uses_preview1 && !uses_wasix && !imports.is_empty() {
        let import = &imports[0];
        return Err(ArtifactProfileError::UnknownCoreImport {
            module: import.module.clone(),
            name: import.name.clone(),
        });
    }

    Ok(ArtifactProfileReport {
        kind: ArtifactKind::CoreModule,
        profile,
        imports,
    })
}

fn classify_component(imports: Vec<String>) -> Result<ArtifactProfileReport, ArtifactProfileError> {
    for import in &imports {
        if !is_supported_component_import(import) {
            return Err(ArtifactProfileError::UnknownComponentImport {
                name: import.clone(),
            });
        }
    }

    Ok(ArtifactProfileReport {
        kind: ArtifactKind::Component,
        profile: ArtifactProfile::ComponentPreview3,
        imports: imports
            .into_iter()
            .map(|name| ArtifactImport {
                module: name,
                name: String::new(),
            })
            .collect(),
    })
}

/// Whether `name` is a `wasi:` interface at a 0.3 version, the only WASI
/// version a component may import.
fn is_wasi_preview3_import(name: &str) -> bool {
    name.split_once('@')
        .is_some_and(|(_, version)| version.starts_with("0.3"))
}

pub fn validate_component_import_name(name: &str) -> Result<(), ArtifactProfileError> {
    if is_supported_component_import(name) {
        Ok(())
    } else {
        Err(ArtifactProfileError::UnknownComponentImport {
            name: name.to_string(),
        })
    }
}

fn is_supported_component_import(name: &str) -> bool {
    let is_wasi = name.starts_with("wasi:cli/")
        || name.starts_with("wasi:clocks/")
        || name.starts_with("wasi:filesystem/")
        || name.starts_with("wasi:http/")
        || name.starts_with("wasi:random/")
        || name.starts_with("wasi:sockets/");
    (is_wasi && is_wasi_preview3_import(name))
        || (name.starts_with("helios:system/")
            && !name.starts_with("helios:system/root-supervisor"))
        || name == "helios:hv/virtualization@0.1.0"
        || name.starts_with("import-func-")
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use wasm_encoder::{
        Component, ComponentImportSection, ComponentTypeRef, EntityType, ImportSection, MemoryType,
        Module, ModuleSection, NestedComponentSection,
    };

    use super::{
        ArtifactKind, ArtifactProfile, ArtifactProfileError, classify_component, classify_raw_wasm,
        validate_component_import_name,
    };

    #[test]
    fn accepts_hardware_virtualization_component_import() {
        assert!(super::is_supported_component_import(
            "helios:hv/virtualization@0.1.0"
        ));
        assert!(!super::is_supported_component_import(
            "helios:hv/unknown@0.1.0"
        ));
    }

    #[test]
    fn classifies_preview1_core_module() {
        let mut imports = ImportSection::new();
        imports.import(
            "wasi_snapshot_preview1",
            "args_sizes_get",
            EntityType::Function(0),
        );
        let mut module = Module::new();
        module.section(&wasm_encoder::TypeSection::new());
        module.section(&imports);

        let report = classify_raw_wasm(&module.finish()).unwrap();
        assert_eq!(report.kind, ArtifactKind::CoreModule);
        assert_eq!(report.profile, ArtifactProfile::CorePreview1);
    }

    #[test]
    fn classifies_wasi_unstable_core_module_as_preview1() {
        let mut imports = ImportSection::new();
        imports.import("wasi_unstable", "args_sizes_get", EntityType::Function(0));
        let mut module = Module::new();
        module.section(&wasm_encoder::TypeSection::new());
        module.section(&imports);

        let report = classify_raw_wasm(&module.finish()).unwrap();
        assert_eq!(report.kind, ArtifactKind::CoreModule);
        assert_eq!(report.profile, ArtifactProfile::CorePreview1);
    }

    #[test]
    fn classifies_preview1_threads_core_module() {
        let mut imports = ImportSection::new();
        imports.import(
            "wasi_snapshot_preview1",
            "sched_yield",
            EntityType::Function(0),
        );
        imports.import("wasi", "thread-spawn", EntityType::Function(0));
        imports.import(
            "env",
            "memory",
            EntityType::Memory(MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        let mut module = Module::new();
        module.section(&wasm_encoder::TypeSection::new());
        module.section(&imports);

        let report = classify_raw_wasm(&module.finish()).unwrap();
        assert_eq!(report.kind, ArtifactKind::CoreModule);
        assert_eq!(report.profile, ArtifactProfile::CorePreview1Threads);
    }

    #[test]
    fn classifies_wasix_core_module() {
        let mut imports = ImportSection::new();
        imports.import("wasix_32v1", "fd_dup", EntityType::Function(0));
        imports.import("wasix_32v1", "proc_fork", EntityType::Function(0));
        let mut module = Module::new();
        module.section(&wasm_encoder::TypeSection::new());
        module.section(&imports);

        let report = classify_raw_wasm(&module.finish()).unwrap();
        assert_eq!(report.kind, ArtifactKind::CoreModule);
        assert_eq!(report.profile, ArtifactProfile::CoreWasix);
    }

    #[test]
    fn rejects_unknown_core_imports() {
        let mut imports = ImportSection::new();
        imports.import("host", "call", EntityType::Function(0));
        let mut module = Module::new();
        module.section(&wasm_encoder::TypeSection::new());
        module.section(&imports);

        let error = classify_raw_wasm(&module.finish()).unwrap_err();
        assert!(matches!(
            error,
            ArtifactProfileError::UnknownCoreImport { .. }
        ));
    }

    #[test]
    fn component_imports_with_preview2_version_are_refused() {
        let error = classify_component(alloc::vec![
            "wasi:cli/environment@0.2.12".to_string(),
            "wasi:filesystem/types@0.2.12".to_string(),
        ])
        .expect_err("Preview2 is not a supported ABI");

        assert!(matches!(
            error,
            ArtifactProfileError::UnknownComponentImport { name } if name == "wasi:cli/environment@0.2.12"
        ));
        assert!(matches!(
            validate_component_import_name("wasi:io/streams@0.2.12"),
            Err(ArtifactProfileError::UnknownComponentImport { .. })
        ));
    }

    #[test]
    fn component_imports_with_preview3_version_are_preview3() {
        let report = classify_component(alloc::vec![
            "wasi:cli/environment@0.3.0".to_string(),
            "wasi:filesystem/types@0.3.0".to_string(),
        ])
        .expect("Preview3 imports must classify");

        assert_eq!(report.profile, ArtifactProfile::ComponentPreview3);
    }

    #[test]
    fn classifies_preview3_component() {
        let mut imports = ComponentImportSection::new();
        imports.import("wasi:cli/environment@0.3.0", ComponentTypeRef::Instance(0));
        let mut component = Component::new();
        component.section(&imports);

        let report = classify_raw_wasm(&component.finish()).unwrap();
        assert_eq!(report.kind, ArtifactKind::Component);
        assert_eq!(report.profile, ArtifactProfile::ComponentPreview3);
    }

    #[test]
    fn classifies_composed_component_ignoring_nested_internal_imports() {
        let mut core_imports = ImportSection::new();
        core_imports.import("internal_env", "helper", EntityType::Function(0));
        let mut inner_module = Module::new();
        inner_module.section(&wasm_encoder::TypeSection::new());
        inner_module.section(&core_imports);

        let mut deep_imports = ComponentImportSection::new();
        deep_imports.import("my-app:deep/helper@0.1.0", ComponentTypeRef::Instance(0));
        let mut deep_component = Component::new();
        deep_component.section(&deep_imports);

        let mut inner_imports = ComponentImportSection::new();
        inner_imports.import(
            "my-app:internal/provider@0.1.0",
            ComponentTypeRef::Instance(0),
        );
        let mut inner_component = Component::new();
        inner_component.section(&inner_imports);
        inner_component.section(&NestedComponentSection(&deep_component));
        inner_component.section(&ModuleSection(&inner_module));

        let mut outer_imports_before = ComponentImportSection::new();
        outer_imports_before.import("wasi:cli/environment@0.3.0", ComponentTypeRef::Instance(0));
        let mut outer_imports_after = ComponentImportSection::new();
        outer_imports_after.import(
            "wasi:clocks/monotonic-clock@0.3.0",
            ComponentTypeRef::Instance(0),
        );
        let mut outer = Component::new();
        outer.section(&outer_imports_before);
        outer.section(&NestedComponentSection(&inner_component));
        outer.section(&outer_imports_after);

        let report = classify_raw_wasm(&outer.finish())
            .expect("composed component with internal nested imports must classify");
        assert_eq!(report.kind, ArtifactKind::Component);
        assert_eq!(report.profile, ArtifactProfile::ComponentPreview3);
        let import_names: alloc::vec::Vec<&str> = report
            .imports
            .iter()
            .map(|import| import.module.as_str())
            .collect();
        assert_eq!(
            import_names,
            alloc::vec![
                "wasi:cli/environment@0.3.0",
                "wasi:clocks/monotonic-clock@0.3.0",
            ]
        );
    }

    #[test]
    fn rejects_unsupported_top_level_import_after_nested_component() {
        let mut inner_imports = ComponentImportSection::new();
        inner_imports.import(
            "my-app:internal/provider@0.1.0",
            ComponentTypeRef::Instance(0),
        );
        let mut inner_component = Component::new();
        inner_component.section(&inner_imports);

        let mut outer_imports = ComponentImportSection::new();
        outer_imports.import(
            "my-app:external/unsupported@0.1.0",
            ComponentTypeRef::Instance(0),
        );
        let mut outer = Component::new();
        outer.section(&NestedComponentSection(&inner_component));
        outer.section(&outer_imports);

        let error = classify_raw_wasm(&outer.finish())
            .expect_err("top-level unsupported import after nested component must be rejected");
        assert!(matches!(
            error,
            ArtifactProfileError::UnknownComponentImport { name }
                if name == "my-app:external/unsupported@0.1.0"
        ));
    }
}
