//! Lightweight GPUI Kit desktop client for ZenShare (pure IPC client).

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod assets;
mod ipc_client;
mod theme;
mod views;

use std::path::PathBuf;

use anyhow::Result;
use gpui_kit::{
    App, AppContext as _, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size,
};
use tracing::{error, info, warn};
use zenshare_core::config::ConfigFile;
use zenshare_core::device_source::DeviceSource;
use zenshare_core::single_instance::{self, InstanceError, Role};

fn main() -> Result<()> {
    zenshare_core::logging::init_stderr();
    std::panic::set_hook(Box::new(|info| {
        error!(%info, "ZenShare desktop panicked");
        eprintln!("ZenShare desktop panic: {info}");
    }));

    let mut mock_flag = false;
    let mut quick_send_flag = false;
    let mut cli_paths: Vec<PathBuf> = Vec::new();
    for arg in std::env::args_os().skip(1) {
        if arg == "--mock" {
            mock_flag = true;
        } else if arg == "--quick-send" {
            quick_send_flag = true;
        } else {
            let path = PathBuf::from(arg);
            if path.exists() {
                cli_paths.push(path);
            }
        }
    }

    let source = DeviceSource::requested(mock_flag);
    info!(?source, quick_send_flag, "ZenShare desktop starting");

    let _guard = match single_instance::acquire(Role::Gui) {
        Ok(g) => g,
        Err(InstanceError::AlreadyRunning { path }) => {
            info!(path = %path.display(), "another ZenShare desktop window is already open");
            return Ok(());
        }
        Err(e) => return Err(anyhow::Error::from(e)),
    };

    let (initial_config, config_file) = match ConfigFile::load_or_default() {
        Ok((cfg, file)) => (cfg, Some(file)),
        Err(err) => {
            warn!(error = %err, "could not load config.toml; using defaults");
            (zenshare_core::config::Config::default(), None)
        }
    };
    zenshare_ui::set_locale(initial_config.language.as_deref());

    let ipc_handle = ipc_client::spawn(source, cli_paths);

    gpui_kit::application()
        .with_assets(assets::LocalAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);
            theme::Theme::init(cx, initial_config.appearance);

            let bounds = Bounds::centered(None, size(px(460.0), px(640.0)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(400.0), px(520.0))),
                app_id: Some("zenshare-desktop".into()),
                titlebar: Some(TitlebarOptions {
                    title: Some("ZenShare · 互传联盟".into()),
                    appears_transparent: false,
                    traffic_light_position: None,
                }),
                focus: true,
                show: true,
                ..Default::default()
            };

            let appearance = initial_config.appearance;
            if let Err(err) = gpui_kit::open_window(options, cx, move |window, cx| {
                theme::Theme::apply_appearance(appearance, Some(window), cx);
                cx.new(|cx| {
                    views::root::ZenShareRoot::new(
                        initial_config,
                        config_file,
                        source,
                        quick_send_flag,
                        ipc_handle,
                        window,
                        cx,
                    )
                })
            }) {
                error!(error = %err, "failed to open ZenShare main window");
            }

            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            cx.activate(true);
        });

    Ok(())
}
