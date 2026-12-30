fn main() {
    // Une seule commande, et elle doit être accordée : voir capabilities/principale.json.
    let manifest = tauri_build::AppManifest::new().commands(&["desk"]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)).expect("configuration Tauri");
}
