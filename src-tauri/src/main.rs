// No console window next to the app on Windows.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod away;
mod clipboard;
mod clock;
mod commands;
mod hello;
mod session;
mod settings;
mod state;
mod update;

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::NewWindowResponse,
    AppHandle, Emitter, Manager, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

use crate::{clock::Moment, session::Session, state::App, update::Updates};

/// Passed by the "start with Windows" entry so that only the tray icon appears.
const HIDDEN_ARG: &str = "--hidden";

/// The window is about to be hidden.
static HIDING: AtomicBool = AtomicBool::new(false);

pub fn show(app: &AppHandle) {
    HIDING.store(false, Ordering::Relaxed);
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        let _ = app.emit("shown", ());
    }
}

/// The page covers what it shows first: a hidden window keeps its last picture, and that is what flashes up
/// when it is shown again. It says when that is done, but isn't waited for long.
pub fn hide(app: &AppHandle) {
    HIDING.store(true, Ordering::Relaxed);
    let _ = app.emit("hidden", ());
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        hide_covered(&app);
    });
}

/// The rest of [`hide`], unless it was shown again in the meantime.
pub fn hide_covered(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if HIDING.swap(false, Ordering::Relaxed) {
            if let Some(w) = handle.get_webview_window("main") {
                let _ = w.hide();
            }
        }
    });
}

fn toggle(app: &AppHandle) {
    let up = app
        .get_webview_window("main")
        .is_some_and(|w| w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false));
    if up && !HIDING.load(Ordering::Relaxed) {
        hide(app)
    } else {
        show(app)
    }
}

/// Asked for by the person, which is what goes with the event
pub fn lock(app: &AppHandle) {
    app.state::<App>().lock();
    let _ = app.emit("locked", true);
}

/// Changes that were asked for are saved first and a copied secret is cleared, unless the drive or another
/// program doesn't answer.
fn quit(app: &AppHandle) {
    lock(app);
    hide(app);
    let app = app.clone();
    std::thread::spawn(move || {
        let state = app.state::<App>();
        state.finish(Duration::from_secs(10));
        state.wait_until_cleared(Duration::from_secs(2));
        app.exit(0)
    });
}

/// Replace the registered hotkey. The previous one is kept if the new one can't be used.
pub fn set_hotkey(app: &AppHandle, old: Option<&str>, new: Option<&str>) -> Result<(), String> {
    let keys = app.global_shortcut();
    if let Some(new) = new {
        if !keys.is_registered(new) {
            keys.register(new).map_err(|_| {
                format!("{new} can't be used. Another program may already have it.")
            })?;
        }
    }
    if let Some(old) = old.filter(|o| Some(*o) != new) {
        let _ = keys.unregister(old);
    }
    Ok(())
}

const EVERY: Duration = Duration::from_secs(2);

/// Locks when idle. Apart from syncing and the clipboard, which may take long or fail.
fn watch(app: AppHandle) {
    loop {
        std::thread::sleep(EVERY);
        let state = app.state::<App>();
        if state.session().lock_if_idle(Moment::now()) {
            state.clear_now();
            let _ = app.emit("locked", false);
        }
        state.forget_if_locked();
    }
}

fn sync(app: AppHandle) {
    loop {
        std::thread::sleep(EVERY);
        match app.state::<App>().sync() {
            Ok(true) => {
                let _ = app.emit("changed", ());
            }
            Ok(false) => {}
            Err(e) if e.code == "locked" => {}
            Err(e) => {
                let _ = app.emit("sync-error", e);
            }
        }
    }
}

/// The window never leaves the app's own page: another address could be given what is in the vault.
/// On Windows that page is at http://tauri.localhost as long as `useHttpsScheme` isn't set for the window.
fn is_own_page(url: &Url) -> bool {
    let on_windows = url.scheme() == "http" && url.host_str() == Some("tauri.localhost");
    let elsewhere = url.scheme() == "tauri" && url.host_str() == Some("localhost");
    (on_windows || elsewhere) && url.port().is_none()
}

/// The window needs WebView2, and the installer doesn't bring it. Without this, nothing at all would happen.
#[cfg(windows)]
fn has_webview() -> bool {
    use windows::{
        core::h,
        Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR},
    };
    let there = tauri::webview_version().is_ok();
    if !there {
        let text = h!("This app needs Microsoft Edge WebView2, which isn't on this computer. It is part of Windows 11, and of Windows 10 with its updates.\n\nInstall it from https://developer.microsoft.com/microsoft-edge/webview2 (“Evergreen Bootstrapper”), then start the app again.");
        // SAFETY: a plain message, with strings that end with a zero.
        unsafe { MessageBoxW(None, text, h!("WebView2 is missing"), MB_ICONERROR) };
    }
    there
}

fn main() {
    #[cfg(windows)]
    if !has_webview() {
        return;
    }
    tauri::Builder::default()
        // Must be the first plugin: a second start just shows the running app.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_autostart::Builder::new().args([HIDDEN_ARG]).build())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _, event| {
                    if event.state() == ShortcutState::Pressed {
                        toggle(app)
                    }
                })
                .build(),
        )
        .setup(|app| {
            let handle = app.handle().clone();
            let session = Session::new(app.path().app_local_data_dir()?, Moment::now());
            let hotkey = session.settings.hotkey.clone();
            app.manage(Updates::new(&session.dir));
            app.manage(App::new(session));

            let name = app.package_info().name.clone();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title(&name)
                .inner_size(980.0, 640.0)
                .min_inner_size(720.0, 460.0)
                .center()
                .visible(false)
                .general_autofill_enabled(false)
                .on_navigation(is_own_page)
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;

            let menu = Menu::with_items(
                app,
                &[
                    &MenuItem::with_id(app, "open", "Open", true, None::<&str>)?,
                    &MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?,
                    &PredefinedMenuItem::separator(app)?,
                    &MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?,
                ],
            )?;
            TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().expect("the bundle has an icon").clone())
                .tooltip(&name)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, e| match e.id().as_ref() {
                    "open" => show(app),
                    "lock" => lock(app),
                    "quit" => quit(app),
                    _ => {}
                })
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = e
                    {
                        show(tray.app_handle())
                    }
                })
                .build(app)?;

            if let Some(k) = &hotkey {
                // If another program took it meanwhile, the tray icon still works.
                let _ = set_hotkey(&handle, None, Some(k));
            }
            if !std::env::args().any(|a| a == HIDDEN_ARG) {
                show(&handle);
            }
            let [a, b, c, d] = [(); 4].map(|()| handle.clone());
            std::thread::spawn(move || watch(a));
            std::thread::spawn(move || b.state::<App>().keep_clearing(EVERY));
            away::watch(move || {
                if c.state::<App>().lock_if_away() {
                    let _ = c.emit("locked", false);
                }
            });
            std::thread::spawn(move || {
                d.state::<Updates>().watch(|| d.state::<App>().session().settings.check_updates)
            });
            std::thread::spawn(move || sync(handle));
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                hide(window.app_handle());
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::choose_new_vault,
            commands::choose_existing_vault,
            commands::create_vault,
            commands::open_vault,
            commands::unlock,
            commands::unlock_with_hello,
            commands::unlock_with_recovery_key,
            commands::repair,
            commands::adopt_password,
            commands::bring_in,
            commands::leave_out,
            commands::dismiss_edited_twice,
            commands::lock,
            commands::touch,
            commands::hide,
            commands::covered,
            commands::templates,
            commands::save_type,
            commands::delete_type,
            commands::list,
            commands::detail,
            commands::history,
            commands::reveal,
            commands::copy,
            commands::copy_text,
            commands::save_entry,
            commands::delete_entry,
            commands::undelete_entry,
            commands::purge_entry,
            commands::restore_version,
            commands::change_password,
            commands::new_recovery_key,
            commands::enable_hello,
            commands::check_hello,
            commands::disable_hello,
            commands::set_settings,
            commands::backups,
            commands::restore_backup,
            commands::open_backups,
            commands::open_update,
        ])
        .run(tauri::generate_context!())
        .expect("the app failed to start");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_stays_on_the_app_s_own_page() {
        let own = |url: &str| is_own_page(&url.parse().unwrap());
        for url in ["tauri://localhost", "tauri://localhost/index.html", "http://tauri.localhost/"]
        {
            assert!(own(url), "{url}");
        }
        for url in [
            "http://example.com/",
            "https://tauri.localhost.example.com/",
            "http://tauri.localhost:8080/",
            "http://tauri.localhost@example.com/",
            "http://localhost/",
            "tauri://example.com/",
            "file:///C:/x.html",
            "data:text/html,x",
            "about:blank",
        ] {
            assert!(!own(url), "{url}");
        }
    }
}
