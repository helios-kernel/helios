use crate::wit_bindgen;

#[cfg(all(
    feature = "hv",
    any(
        feature = "http-handler",
        feature = "compositor",
        feature = "audio-driver",
        feature = "webgpu",
        feature = "webgpu-provider"
    )
))]
compile_error!(
    "`hv` is part of the `init` and `root-supervisor` worlds; `http-handler`, `compositor`, `audio-driver`, `webgpu` and `webgpu-provider` do not import it"
);

#[cfg(all(
    feature = "btrfs",
    any(
        feature = "http-handler",
        feature = "compositor",
        feature = "audio-driver",
        feature = "webgpu",
        feature = "webgpu-provider"
    )
))]
compile_error!(
    "`btrfs` is part of the `init` and `root-supervisor` worlds; `http-handler`, `compositor`, `audio-driver`, `webgpu` and `webgpu-provider` do not import it"
);

#[cfg(all(
    feature = "mounts",
    any(
        feature = "http-handler",
        feature = "compositor",
        feature = "audio-driver",
        feature = "webgpu",
        feature = "webgpu-provider"
    )
))]
compile_error!(
    "`mounts` is part of the `init` and `root-supervisor` worlds; `http-handler`, `compositor`, `audio-driver`, `webgpu` and `webgpu-provider` do not import it"
);

#[cfg(all(
    feature = "processors",
    any(
        feature = "http-handler",
        feature = "compositor",
        feature = "audio-driver",
        feature = "webgpu",
        feature = "webgpu-provider"
    )
))]
compile_error!(
    "`processors` is part of the `init` and `root-supervisor` worlds; `http-handler`, `compositor`, `audio-driver`, `webgpu` and `webgpu-provider` do not import it"
);

#[cfg(all(
    feature = "ipc",
    any(
        feature = "http-handler",
        feature = "audio-driver",
        feature = "webgpu",
        feature = "webgpu-provider"
    )
))]
compile_error!(
    "`ipc` is part of the `init`, `root-supervisor` and `compositor` worlds; `http-handler`, `audio-driver`, `webgpu` and `webgpu-provider` do not import it"
);

#[cfg(all(
    feature = "programs",
    any(feature = "compositor", feature = "audio-driver")
))]
compile_error!(
    "`programs` is not imported by the `compositor` or `audio-driver` worlds; route terminal sessions over `ipc`"
);

#[cfg(all(
    feature = "machine-identity",
    any(
        feature = "http-handler",
        feature = "compositor",
        feature = "audio-driver",
        feature = "webgpu",
        feature = "webgpu-provider"
    )
))]
compile_error!(
    "`machine-identity` is part of the `init` and `root-supervisor` worlds; `http-handler`, `compositor`, `audio-driver`, `webgpu` and `webgpu-provider` do not import it"
);

#[cfg(all(
    feature = "snapshot",
    any(
        feature = "http-handler",
        feature = "compositor",
        feature = "audio-driver",
        feature = "webgpu",
        feature = "webgpu-provider"
    )
))]
compile_error!(
    "`snapshot` is part of the `init` and `root-supervisor` worlds; `http-handler`, `compositor`, `audio-driver`, `webgpu` and `webgpu-provider` do not import it"
);

#[cfg(any(
    all(
        feature = "audio-driver",
        any(
            feature = "root-supervisor",
            feature = "http-handler",
            feature = "compositor",
            feature = "webgpu",
            feature = "webgpu-provider"
        )
    ),
    all(
        feature = "webgpu-provider",
        any(
            feature = "root-supervisor",
            feature = "http-handler",
            feature = "compositor",
            feature = "webgpu"
        )
    ),
    all(
        feature = "webgpu",
        any(
            feature = "root-supervisor",
            feature = "http-handler",
            feature = "compositor"
        )
    ),
    all(feature = "root-supervisor", feature = "http-handler"),
    all(feature = "root-supervisor", feature = "compositor"),
    all(feature = "http-handler", feature = "compositor"),
))]
compile_error!(
    "a component implements exactly one world: `root-supervisor`, `http-handler`, `compositor`, `audio-driver`, `webgpu`, or `webgpu-provider`, so enable at most one"
);

#[cfg(feature = "audio-driver")]
crate::wit_bindgen::generate!({
    path: "../wit",
    world: "audio-driver",
    generate_all,
    default_bindings_module: "bindings",
    pub_export_macro: true,
});

#[cfg(feature = "compositor")]
crate::wit_bindgen::generate!({
    path: "../wit",
    world: "compositor",
    generate_all,
    default_bindings_module: "bindings",
    pub_export_macro: true,
});

#[cfg(all(feature = "http-handler", not(feature = "compositor")))]
crate::wit_bindgen::generate!({
    path: "../wit",
    world: "http-handler",
    generate_all,
    default_bindings_module: "bindings",
    pub_export_macro: true,
});

#[cfg(all(
    feature = "root-supervisor",
    not(feature = "http-handler"),
    not(feature = "compositor"),
    not(feature = "audio-driver"),
    not(feature = "webgpu"),
    not(feature = "webgpu-provider")
))]
crate::wit_bindgen::generate!({
    path: "../wit",
    world: "root-supervisor",
    generate_all,
    default_bindings_module: "bindings",
    pub_export_macro: true,
});

#[cfg(all(
    not(feature = "root-supervisor"),
    not(feature = "http-handler"),
    not(feature = "compositor"),
    not(feature = "audio-driver"),
    not(feature = "webgpu"),
    not(feature = "webgpu-provider")
))]
crate::wit_bindgen::generate!({
    path: "../wit",
    world: "init",
    generate_all,
    default_bindings_module: "bindings",
    pub_export_macro: true,
});

#[cfg(feature = "webgpu")]
crate::wit_bindgen::generate!({
    path: "../wit",
    world: "webgpu",
    generate_all,
    default_bindings_module: "bindings",
    pub_export_macro: true,
});

#[cfg(feature = "webgpu-provider")]
crate::wit_bindgen::generate!({
    path: "../wit",
    world: "webgpu-provider",
    generate_all,
    default_bindings_module: "bindings",
    pub_export_macro: true,
});
