use crate::config::{Framework, ProjectConfig, StoreBackend};

/// Renders `src/main.rs` for Axum, Actix, or headless Engine-only projects.
pub fn render_main_rs(cfg: &ProjectConfig) -> String {
    let mut out = String::new();
    out.push_str("mod auth;\n\n");

    let migrate_block = if cfg.store == StoreBackend::Sqlite {
        "    if std::env::args().any(|arg| arg == \"--migrate\") {\n\
         \x20       if auth::store::is_sqlite_in_memory(&cfg.database_url) {\n\
         \x20           tracing::error!(\"cannot run standalone --migrate against an ephemeral SQLite in-memory database\");\n\
         \x20           return Err(\"cannot run standalone --migrate against an ephemeral SQLite :memory: database; configure a file-backed DATABASE_URL\".into());\n\
         \x20       }\n\
         \x20       let pool = auth::store::connect_pool(&cfg).await?;\n\
         \x20       auth::store::migrate_database(&pool).await?;\n\
         \x20       tracing::info!(\"database migrations completed\");\n\
         \x20       return Ok(());\n\
         \x20   }\n\n"
    } else if cfg.store.is_sql() {
        "    if std::env::args().any(|arg| arg == \"--migrate\") {\n\
         \x20       let pool = auth::store::connect_pool(&cfg).await?;\n\
         \x20       auth::store::migrate_database(&pool).await?;\n\
         \x20       tracing::info!(\"database migrations completed\");\n\
         \x20       return Ok(());\n\
         \x20   }\n\n"
    } else {
        ""
    };

    match cfg.framework {
        Framework::Axum => {
            out.push_str(
                "#[tokio::main]\n\
                 async fn main() -> Result<(), Box<dyn std::error::Error>> {\n\
                 \x20   dotenvy::dotenv().ok();\n\
                 \x20   tracing_subscriber::fmt()\n\
                 \x20       .with_env_filter(\n\
                 \x20           tracing_subscriber::EnvFilter::try_from_default_env()\n\
                 \x20               .unwrap_or_else(|_| \"info,authkestra=debug\".into()),\n\
                 \x20       )\n\
                 \x20       .init();\n\n\
                 \x20   let cfg = auth::AppConfig::from_env()?;\n",
            );
            out.push_str(migrate_block);
            out.push_str(
                "    let state = auth::build_state(&cfg).await?;\n\
                 \x20   let app = auth::routes::build_router(state);\n\
                 \x20   let listener = tokio::net::TcpListener::bind((cfg.host.as_str(), cfg.port)).await?;\n\
                 \x20   tracing::info!(host = %cfg.host, port = %cfg.port, \"listening on http://{}:{}\", cfg.host, cfg.port);\n\
                 \x20   axum::serve(listener, app)\n\
                 \x20       .with_graceful_shutdown(shutdown_signal())\n\
                 \x20       .await?;\n\
                 \x20   Ok(())\n\
                 }\n\n\
                 async fn shutdown_signal() {\n\
                 \x20   let ctrl_c = async {\n\
                 \x20       if let Err(err) = tokio::signal::ctrl_c().await {\n\
                 \x20           tracing::error!(error = %err, \"failed to install Ctrl+C handler\");\n\
                 \x20       }\n\
                 \x20   };\n\n\
                 \x20   #[cfg(unix)]\n\
                 \x20   let terminate = async {\n\
                 \x20       match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {\n\
                 \x20           Ok(mut sig) => {\n\
                 \x20               sig.recv().await;\n\
                 \x20           }\n\
                 \x20           Err(err) => {\n\
                 \x20               tracing::error!(error = %err, \"failed to install SIGTERM handler\");\n\
                 \x20               std::future::pending::<()>().await;\n\
                 \x20           }\n\
                 \x20       }\n\
                 \x20   };\n\n\
                 \x20   #[cfg(not(unix))]\n\
                 \x20   let terminate = std::future::pending::<()>();\n\n\
                 \x20   tokio::select! {\n\
                 \x20       _ = ctrl_c => {}\n\
                 \x20       _ = terminate => {}\n\
                 \x20   }\n\
                 \x20   tracing::info!(\"shutdown signal received; draining connections\");\n\
                 }\n",
            );
        }
        Framework::Actix => {
            out.push_str(
                "use actix_web::{web, App, HttpServer};\n\n\
                 #[actix_web::main]\n\
                 async fn main() -> Result<(), Box<dyn std::error::Error>> {\n\
                 \x20   dotenvy::dotenv().ok();\n\
                 \x20   tracing_subscriber::fmt()\n\
                 \x20       .with_env_filter(\n\
                 \x20           tracing_subscriber::EnvFilter::try_from_default_env()\n\
                 \x20               .unwrap_or_else(|_| \"info,authkestra=debug\".into()),\n\
                 \x20       )\n\
                 \x20       .init();\n\n\
                 \x20   let cfg = auth::AppConfig::from_env()?;\n",
            );
            out.push_str(migrate_block);
            out.push_str(
                "    let state = auth::build_state(&cfg).await?;\n\
                 \x20   let bind_addr = (cfg.host.clone(), cfg.port);\n\
                 \x20   tracing::info!(host = %cfg.host, port = %cfg.port, \"listening on http://{}:{}\", cfg.host, cfg.port);\n\
                 \x20   HttpServer::new(move || {\n\
                 \x20       let app_state = state.clone();\n\
                 \x20       App::new()\n\
                 \x20           .app_data(web::Data::new(app_state.clone()))\n\
                 \x20           .configure(move |svc| auth::routes::configure_routes(svc, &app_state))\n\
                 \x20   })\n\
                 \x20   .shutdown_timeout(30)\n\
                 \x20   .bind(bind_addr)?\n\
                 \x20   .run()\n\
                 \x20   .await?;\n\
                 \x20   Ok(())\n\
                 }\n",
            );
        }
        Framework::None => {
            out.push_str(
                "#[tokio::main]\n\
                 async fn main() -> Result<(), Box<dyn std::error::Error>> {\n\
                 \x20   dotenvy::dotenv().ok();\n\
                 \x20   tracing_subscriber::fmt()\n\
                 \x20       .with_env_filter(\n\
                 \x20           tracing_subscriber::EnvFilter::try_from_default_env()\n\
                 \x20               .unwrap_or_else(|_| \"info,authkestra=debug\".into()),\n\
                 \x20       )\n\
                 \x20       .init();\n\n\
                 \x20   let cfg = auth::AppConfig::from_env()?;\n",
            );
            out.push_str(migrate_block);
            out.push_str(
                "    let _runtime = auth::init_runtime(&cfg).await?;\n\
                 \x20   tracing::info!(\"Authkestra engine initialized\");\n\
                 \x20   Ok(())\n\
                 }\n",
            );
        }
    }

    out
}
