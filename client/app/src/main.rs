//! Fenêtre de l'application. Toute la logique est dans `mcp-vault-desk`, essayée sans fenêtre.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;
use std::time::Duration;

use mcp_vault_desk::{Desk, SystemClipboard, SystemKeychain, wipe};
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
        let mut args = args;
        let done = if command == "open_url" {
            desk.open_url(ticket, &args, |url| open::that_detached(url))
        } else {
            desk.invoke_as(ticket, &command, &args)
        };
        wipe(&mut args);
        done
    });
    work.await.unwrap_or_else(|_| Err(json!({"code": "internal", "message": "Erreur interne : fermer puis rouvrir l'application"})))
}

/// « Quitter » du menu fourni par Tauri arrête le programme sans rien demander. Celui-ci passe par le même
/// contrôle que la fermeture de la fenêtre. Le menu Édition porte aussi Copier et Coller au clavier.
#[cfg(target_os = "macos")]
fn menu(app: &tauri::AppHandle) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem as Item, Submenu};
    let line = || Item::separator(app);
    Menu::with_items(app, &[
        &Submenu::with_items(app, "MCP Vault", true, &[
            &Item::about(app, Some("À propos de MCP Vault"), None)?,
            &line()?,
            &Item::hide(app, Some("Masquer MCP Vault"))?,
            &Item::hide_others(app, Some("Masquer les autres"))?,
            &line()?,
            &MenuItem::with_id(app, QUIT, "Quitter MCP Vault", true, Some("Cmd+Q"))?,
        ])?,
        &Submenu::with_items(app, "Édition", true, &[
            &Item::undo(app, Some("Annuler"))?,
            &Item::redo(app, Some("Rétablir"))?,
            &line()?,
            &Item::cut(app, Some("Couper"))?,
            &Item::copy(app, Some("Copier"))?,
            &Item::paste(app, Some("Coller"))?,
            &Item::select_all(app, Some("Tout sélectionner"))?,
        ])?,
        &Submenu::with_items(app, "Fenêtre", true, &[
            &Item::minimize(app, Some("Réduire"))?,
            &Item::fullscreen(app, Some("Plein écran"))?,
            &Item::close_window(app, Some("Fermer"))?,
        ])?,
    ])
}

#[cfg(target_os = "macos")]
const QUIT: &str = "quitter";

/// Vrai aussi quand l'application n'a pas pu démarrer : il n'y a alors rien à effacer.
fn may_close(app: &tauri::AppHandle) -> bool {
    app.try_state::<Shared>().is_none_or(|shared| shared.0.as_ref().map_or(true, |desk| desk.may_close()))
}

fn main() {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder.menu(menu).on_menu_event(|app, event| {
        if event.id() == QUIT && may_close(app) {
            app.exit(0);
        }
    });
    builder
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
            match event {
                tauri::RunEvent::WindowEvent { event: tauri::WindowEvent::CloseRequested { api, .. }, .. } if !may_close(app) => api.prevent_close(),
                tauri::RunEvent::Exit => {
                    if let Some(Shared(Ok(desk))) = app.try_state::<Shared>().as_deref() {
                        desk.leave();
                    }
                }
                _ => {}
            }
        });
}
