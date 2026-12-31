//! Fenêtre de l'application. Toute la logique est dans `mcp-vault-desk`, essayée sans fenêtre.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;
use std::time::Duration;

use mcp_vault_desk::{Desk, SystemClipboard, SystemKeychain};
use serde_json::{Value, json};
use tauri::Manager;

/// Démarré, ou la raison pour laquelle il ne le peut pas (trousseau du système absent…).
struct Shared(Result<Arc<Desk>, Value>);

#[tauri::command]
async fn desk(shared: tauri::State<'_, Shared>, command: String, args: Value) -> Result<Value, Value> {
    let desk = shared.0.clone()?;
    let ticket = desk.ticket();
    // Dérivation de clé et réseau : jamais sur le fil de la fenêtre.
    let work = tauri::async_runtime::spawn_blocking(move || {
        if command == "open_url" {
            return desk.open_url(ticket, &args, |url| open::that_detached(url));
        }
        desk.invoke_as(ticket, &command, &args)
    });
    work.await.unwrap_or_else(|_| Err(json!({"code": "internal", "message": "Erreur interne : fermer puis rouvrir l'application"})))
}

fn main() {
    tauri::Builder::default()
        // Deux exemplaires écriraient la même base et enverraient deux fois.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .setup(|app| {
            let folder = app.path().app_local_data_dir()?;
            let desk = Desk::new(folder, Arc::new(SystemKeychain), Arc::new(SystemClipboard::default()))
                .map(Arc::new)
                .map_err(|e| json!({"code": e.code(), "message": e.to_string()}));
            if let Ok(desk) = desk.clone() {
                // Deux fils : le verrouillage n'attend jamais le réseau.
                let watch = desk.clone();
                std::thread::spawn(move || {
                    loop {
                        std::thread::sleep(Duration::from_secs(5));
                        watch.tick();
                    }
                });
                std::thread::spawn(move || {
                    loop {
                        std::thread::sleep(Duration::from_secs(5));
                        desk.sync_if_due();
                    }
                });
            }
            app.manage(Shared(desk));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![desk])
        .build(tauri::generate_context!())
        .expect("démarrage de la fenêtre")
        .run(|app, event| {
            let shared = app.try_state::<Shared>();
            let Some(Shared(Ok(desk))) = shared.as_deref() else { return };
            match event {
                tauri::RunEvent::WindowEvent { event: tauri::WindowEvent::CloseRequested { api, .. }, .. } if !desk.may_close() => api.prevent_close(),
                tauri::RunEvent::Exit => desk.leave(),
                _ => {}
            }
        });
}
