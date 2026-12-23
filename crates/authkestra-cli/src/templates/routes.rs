use super::needs_cookie_layer;
use crate::config::{Capability, Framework, ProjectConfig};

/// Renders `src/auth/routes.rs` for the selected HTTP framework (empty for `Framework::None`).
pub fn render_routes_rs(cfg: &ProjectConfig) -> String {
    match cfg.framework {
        Framework::Axum => render_axum_routes(cfg),
        Framework::Actix => render_actix_routes(cfg),
        Framework::None => String::new(),
    }
}

fn render_axum_routes(cfg: &ProjectConfig) -> String {
    let has_sessions = cfg.effective_has_sessions();
    let has_mcp = cfg.has_cap(Capability::Mcp);
    let has_policy = cfg.has_cap(Capability::Policy);
    let has_op = cfg.has_cap(Capability::Op);
    let has_ssf = cfg.has_cap(Capability::Ssf);

    let mut out = String::new();
    out.push_str("//! HTTP routes, handlers, and middleware for Authkestra.\n\n");
    out.push_str("use super::AppState;\n");

    let mut axum_imports = Vec::new();
    if has_sessions {
        axum_imports.push("AuthSession");
        axum_imports.push("AxumExt");
    } else {
        axum_imports.push("AuthToken");
        axum_imports.push("AxumStatelessExt");
    }
    axum_imports.push("AxumError");
    if has_op {
        axum_imports.push("OpExt");
    }
    if has_policy {
        axum_imports.push("AuthPolicyGuard");
    }
    if has_mcp {
        axum_imports.push("mcp_axum_router");
    }
    if has_ssf {
        axum_imports.push("ssf_axum_router");
    }
    out.push_str(&format!(
        "use authkestra::axum::{{{}}};\n",
        axum_imports.join(", ")
    ));

    if (has_mcp || has_policy) && !has_sessions {
        out.push_str("use authkestra::core::auth::state::Identity;\n");
    }
    if has_mcp {
        out.push_str(
            "use axum::{\n\
             \x20   body::Body,\n\
             \x20   extract::{FromRequestParts, State},\n\
             \x20   http::{Request, StatusCode},\n\
             \x20   middleware::{self, Next},\n\
             \x20   response::{IntoResponse, Response},\n\
             \x20   routing::get,\n\
             \x20   Json, Router,\n\
             };\n",
        );
    } else {
        out.push_str(
            "use axum::{http::StatusCode, response::IntoResponse, routing::get, Json, Router};\n",
        );
    }
    if needs_cookie_layer(cfg) {
        out.push_str("use tower_cookies::CookieManagerLayer;\n");
    }

    out.push_str("\npub fn build_router(state: AppState) -> Router {\n");
    let auth_router = if has_sessions {
        "state.auth.axum_router()"
    } else {
        "state.auth.axum_router_stateless()"
    };

    out.push_str(
        "    let app = Router::new()\n\
         \x20       .route(\"/healthz\", get(healthz))\n\
         \x20       .route(\"/api/me\", get(me))\n",
    );
    if has_policy {
        out.push_str("        .route(\"/api/protected\", get(protected_resource))\n");
    }
    out.push_str(&format!("        .merge({auth_router})"));
    if has_op {
        out.push_str("\n        .merge(state.op_axum_router())");
    }
    if has_mcp {
        out.push_str(
            "\n        .merge(\n\
             \x20           mcp_axum_router::<AppState>(\"/mcp\").layer(\n\
             \x20               middleware::from_fn_with_state(state.clone(), mcp_identity_handoff),\n\
             \x20           ),\n\
             \x20       )",
        );
    }
    if has_ssf {
        out.push_str("\n        .merge(ssf_axum_router::<AppState>(state.ssf_receiver.clone()))");
    }
    if needs_cookie_layer(cfg) {
        // Applied after merging MCP so CookieManagerLayer runs before mcp_identity_handoff.
        out.push_str("\n        .layer(CookieManagerLayer::new())");
    }
    out.push_str("\n        .with_state(state);\n    app\n}\n\n");

    out.push_str(
        "async fn healthz() -> impl IntoResponse {\n\
         \x20   tracing::debug!(\"health check ok\");\n\
         \x20   (StatusCode::OK, Json(serde_json::json!({ \"status\": \"ok\" })))\n\
         }\n\n",
    );

    if has_sessions {
        out.push_str(
            "async fn me(session: Result<AuthSession, AxumError>) -> impl IntoResponse {\n\
             \x20   match session {\n\
             \x20       Ok(AuthSession(s)) => {\n\
             \x20           tracing::debug!(user = %s.identity.external_id, \"authenticated /api/me\");\n\
             \x20           (StatusCode::OK, Json(serde_json::json!({ \"user\": s.identity.external_id })))\n\
             \x20       }\n\
             \x20       Err(_) => {\n\
             \x20           tracing::debug!(\"unauthorized request to /api/me\");\n\
             \x20           (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ \"error\": \"unauthorized\" })))\n\
             \x20       }\n\
             \x20   }\n\
             }\n",
        );
    } else {
        out.push_str(
            "async fn me(auth: Result<AuthToken, AxumError>) -> impl IntoResponse {\n\
             \x20   match auth {\n\
             \x20       Ok(AuthToken(claims)) => {\n\
             \x20           tracing::debug!(sub = %claims.sub, \"authenticated /api/me\");\n\
             \x20           (StatusCode::OK, Json(serde_json::json!({ \"sub\": claims.sub })))\n\
             \x20       }\n\
             \x20       Err(_) => {\n\
             \x20           tracing::debug!(\"unauthorized request to /api/me\");\n\
             \x20           (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ \"error\": \"unauthorized\" })))\n\
             \x20       }\n\
             \x20   }\n\
             }\n",
        );
    }

    if has_policy {
        if has_sessions {
            out.push_str(
                "\nasync fn protected_resource(\n\
                 \x20   policy: AuthPolicyGuard,\n\
                 \x20   session: Result<AuthSession, AxumError>,\n\
                 ) -> impl IntoResponse {\n\
                 \x20   let Ok(AuthSession(s)) = session else {\n\
                 \x20       tracing::debug!(\"unauthorized request to /api/protected\");\n\
                 \x20       return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ \"error\": \"unauthorized\" })));\n\
                 \x20   };\n\
                 \x20   match policy.authorize(&s.identity, \"read\", \"Resource::\\\"example\\\"\", None).await {\n\
                 \x20       Ok(decision) if decision.is_allowed() => {\n\
                 \x20           tracing::debug!(user = %s.identity.external_id, \"policy allowed /api/protected\");\n\
                 \x20           (StatusCode::OK, Json(serde_json::json!({ \"allowed\": true, \"user\": s.identity.external_id })))\n\
                 \x20       }\n\
                 \x20       Ok(_) => {\n\
                 \x20           tracing::warn!(user = %s.identity.external_id, \"policy denied /api/protected\");\n\
                 \x20           (StatusCode::FORBIDDEN, Json(serde_json::json!({ \"error\": \"forbidden\" })))\n\
                 \x20       }\n\
                 \x20       Err(err) => {\n\
                 \x20           tracing::error!(error = %err, \"policy evaluation failed\");\n\
                 \x20           (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ \"error\": \"policy_error\" })))\n\
                 \x20       }\n\
                 \x20   }\n\
                 }\n",
            );
        } else {
            out.push_str(
                "\nasync fn protected_resource(\n\
                 \x20   policy: AuthPolicyGuard,\n\
                 \x20   auth: Result<AuthToken, AxumError>,\n\
                 ) -> impl IntoResponse {\n\
                 \x20   let Ok(AuthToken(claims)) = auth else {\n\
                 \x20       tracing::debug!(\"unauthorized request to /api/protected\");\n\
                 \x20       return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ \"error\": \"unauthorized\" })));\n\
                 \x20   };\n\
                 \x20   let identity = claims.identity.unwrap_or_else(|| Identity {\n\
                 \x20       provider_id: claims.iss.unwrap_or_else(|| \"jwt\".to_string()),\n\
                 \x20       external_id: claims.sub,\n\
                 \x20       email: None,\n\
                 \x20       username: None,\n\
                 \x20       attributes: std::collections::HashMap::new(),\n\
                 \x20   });\n\
                 \x20   match policy.authorize(&identity, \"read\", \"Resource::\\\"example\\\"\", None).await {\n\
                 \x20       Ok(decision) if decision.is_allowed() => {\n\
                 \x20           tracing::debug!(user = %identity.external_id, \"policy allowed /api/protected\");\n\
                 \x20           (StatusCode::OK, Json(serde_json::json!({ \"allowed\": true, \"user\": identity.external_id })))\n\
                 \x20       }\n\
                 \x20       Ok(_) => {\n\
                 \x20           tracing::warn!(user = %identity.external_id, \"policy denied /api/protected\");\n\
                 \x20           (StatusCode::FORBIDDEN, Json(serde_json::json!({ \"error\": \"forbidden\" })))\n\
                 \x20       }\n\
                 \x20       Err(err) => {\n\
                 \x20           tracing::error!(error = %err, \"policy evaluation failed\");\n\
                 \x20           (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ \"error\": \"policy_error\" })))\n\
                 \x20       }\n\
                 \x20   }\n\
                 }\n",
            );
        }
    }

    if has_mcp {
        if has_sessions {
            out.push_str(
                "\n/// Bridges verified session state into request extensions for MCP handlers.\n\
                 /// `ping` stays Public; `execute_action` remains fail-closed until your step-up flow\n\
                 /// stamps `authkestra::core::auth::state::IDENTITY_ATTR_STEP_UP_SATISFIED` on the identity.\n\
                 async fn mcp_identity_handoff(\n\
                 \x20   State(state): State<AppState>,\n\
                 \x20   req: Request<Body>,\n\
                 \x20   next: Next,\n\
                 ) -> Response {\n\
                 \x20   let (mut parts, body) = req.into_parts();\n\
                 \x20   if let Ok(session) = AuthSession::from_request_parts(&mut parts, &state).await {\n\
                 \x20       tracing::debug!(user = %session.0.identity.external_id, \"handed off AuthSession to MCP\");\n\
                 \x20       parts.extensions.insert(session);\n\
                 \x20   }\n\
                 \x20   next.run(Request::from_parts(parts, body)).await\n\
                 }\n",
            );
        } else {
            out.push_str(
                "\n/// Bridges verified JWT claims into request extensions as `Identity` for MCP handlers.\n\
                 /// `ping` stays Public; `execute_action` remains fail-closed until your step-up flow\n\
                 /// stamps `authkestra::core::auth::state::IDENTITY_ATTR_STEP_UP_SATISFIED` on the identity.\n\
                 async fn mcp_identity_handoff(\n\
                 \x20   State(state): State<AppState>,\n\
                 \x20   req: Request<Body>,\n\
                 \x20   next: Next,\n\
                 ) -> Response {\n\
                 \x20   let (mut parts, body) = req.into_parts();\n\
                 \x20   if let Ok(AuthToken(claims)) = AuthToken::from_request_parts(&mut parts, &state).await {\n\
                 \x20       let identity = claims.identity.unwrap_or_else(|| Identity {\n\
                 \x20           provider_id: claims.iss.unwrap_or_else(|| \"jwt\".to_string()),\n\
                 \x20           external_id: claims.sub,\n\
                 \x20           email: None,\n\
                 \x20           username: None,\n\
                 \x20           attributes: std::collections::HashMap::new(),\n\
                 \x20       });\n\
                 \x20       tracing::debug!(user = %identity.external_id, \"handed off JWT Identity to MCP\");\n\
                 \x20       parts.extensions.insert(identity);\n\
                 \x20   }\n\
                 \x20   next.run(Request::from_parts(parts, body)).await\n\
                 }\n",
            );
        }
    }

    out
}

fn render_actix_routes(cfg: &ProjectConfig) -> String {
    let has_sessions = cfg.effective_has_sessions();
    let has_mcp = cfg.has_cap(Capability::Mcp);
    let has_policy = cfg.has_cap(Capability::Policy);
    let has_op = cfg.has_cap(Capability::Op);
    let has_ssf = cfg.has_cap(Capability::Ssf);

    let mut out = String::new();
    out.push_str("//! HTTP routes, handlers, and middleware for Authkestra.\n\n");
    out.push_str("use super::AppState;\n");
    out.push_str("use actix_web::{get, web, HttpResponse, Responder};\n");
    if has_mcp {
        out.push_str(
            "use actix_web::body::MessageBody;\n\
             use actix_web::dev::{ServiceRequest, ServiceResponse};\n\
             use actix_web::middleware::{from_fn, Next};\n\
             use actix_web::{FromRequest, HttpMessage};\n",
        );
    }

    let mut actix_imports = Vec::new();
    if has_sessions {
        actix_imports.push("AuthSession");
        actix_imports.push("ActixExt");
    } else {
        actix_imports.push("AuthToken");
        actix_imports.push("ActixStatelessExt");
    }
    if has_op {
        actix_imports.push("OpExt");
    }
    if has_policy {
        actix_imports.push("AuthPolicyGuard");
    }
    if has_mcp {
        actix_imports.push("mcp_actix_scope");
    }
    if has_ssf {
        actix_imports.push("configure_ssf_routes");
    }
    out.push_str(&format!(
        "use authkestra::actix::{{{}}};\n",
        actix_imports.join(", ")
    ));
    if (has_mcp || has_policy) && !has_sessions {
        out.push_str("use authkestra::core::auth::state::Identity;\n");
    }

    let scope_call = if has_sessions {
        "actix_scope()"
    } else {
        "actix_scope_stateless()"
    };

    out.push_str("\npub fn configure_routes(cfg: &mut web::ServiceConfig, state: &AppState) {\n");
    out.push_str("    state.configure_authkestra(cfg);\n");
    out.push_str("    cfg.service(healthz)\n");
    out.push_str("        .service(me)\n");
    if has_policy {
        out.push_str("        .service(protected_resource)\n");
    }
    out.push_str(&format!("        .service(state.auth.{scope_call})"));
    if has_mcp {
        out.push_str(
            "\n        .service(mcp_actix_scope(\"/mcp\").wrap(from_fn(mcp_identity_handoff)))",
        );
    }
    out.push_str(";\n");
    if has_op {
        // Registered directly on cfg (no empty scope prefix) so sibling /mcp and /ssf/events routes are not shadowed.
        out.push_str("    state.configure_op_routes(cfg);\n");
    }
    if has_ssf {
        out.push_str("    configure_ssf_routes(cfg, state.ssf_receiver.clone());\n");
    }
    out.push_str("}\n\n");

    out.push_str(
        "#[get(\"/healthz\")]\n\
         pub async fn healthz() -> impl Responder {\n\
         \x20   tracing::debug!(\"health check ok\");\n\
         \x20   HttpResponse::Ok().json(serde_json::json!({ \"status\": \"ok\" }))\n\
         }\n\n",
    );

    if has_sessions {
        out.push_str(
            "#[get(\"/api/me\")]\n\
             pub async fn me(session: Option<AuthSession>) -> impl Responder {\n\
             \x20   match session {\n\
             \x20       Some(AuthSession(s)) => {\n\
             \x20           tracing::debug!(user = %s.identity.external_id, \"authenticated /api/me\");\n\
             \x20           HttpResponse::Ok().json(serde_json::json!({ \"user\": s.identity.external_id }))\n\
             \x20       }\n\
             \x20       None => {\n\
             \x20           tracing::debug!(\"unauthorized request to /api/me\");\n\
             \x20           HttpResponse::Unauthorized().json(serde_json::json!({ \"error\": \"unauthorized\" }))\n\
             \x20       }\n\
             \x20   }\n\
             }\n",
        );
    } else {
        out.push_str(
            "#[get(\"/api/me\")]\n\
             pub async fn me(auth: Option<AuthToken>) -> impl Responder {\n\
             \x20   match auth {\n\
             \x20       Some(AuthToken(claims)) => {\n\
             \x20           tracing::debug!(sub = %claims.sub, \"authenticated /api/me\");\n\
             \x20           HttpResponse::Ok().json(serde_json::json!({ \"sub\": claims.sub }))\n\
             \x20       }\n\
             \x20       None => {\n\
             \x20           tracing::debug!(\"unauthorized request to /api/me\");\n\
             \x20           HttpResponse::Unauthorized().json(serde_json::json!({ \"error\": \"unauthorized\" }))\n\
             \x20       }\n\
             \x20   }\n\
             }\n",
        );
    }

    if has_policy {
        if has_sessions {
            out.push_str(
                "\n#[get(\"/api/protected\")]\n\
                 pub async fn protected_resource(\n\
                 \x20   policy: AuthPolicyGuard,\n\
                 \x20   session: Option<AuthSession>,\n\
                 ) -> impl Responder {\n\
                 \x20   let Some(AuthSession(s)) = session else {\n\
                 \x20       tracing::debug!(\"unauthorized request to /api/protected\");\n\
                 \x20       return HttpResponse::Unauthorized().json(serde_json::json!({ \"error\": \"unauthorized\" }));\n\
                 \x20   };\n\
                 \x20   match policy.authorize(&s.identity, \"read\", \"Resource::\\\"example\\\"\", None).await {\n\
                 \x20       Ok(decision) if decision.is_allowed() => {\n\
                 \x20           tracing::debug!(user = %s.identity.external_id, \"policy allowed /api/protected\");\n\
                 \x20           HttpResponse::Ok().json(serde_json::json!({ \"allowed\": true, \"user\": s.identity.external_id }))\n\
                 \x20       }\n\
                 \x20       Ok(_) => {\n\
                 \x20           tracing::warn!(user = %s.identity.external_id, \"policy denied /api/protected\");\n\
                 \x20           HttpResponse::Forbidden().json(serde_json::json!({ \"error\": \"forbidden\" }))\n\
                 \x20       }\n\
                 \x20       Err(err) => {\n\
                 \x20           tracing::error!(error = %err, \"policy evaluation failed\");\n\
                 \x20           HttpResponse::InternalServerError().json(serde_json::json!({ \"error\": \"policy_error\" }))\n\
                 \x20       }\n\
                 \x20   }\n\
                 }\n",
            );
        } else {
            out.push_str(
                "\n#[get(\"/api/protected\")]\n\
                 pub async fn protected_resource(\n\
                 \x20   policy: AuthPolicyGuard,\n\
                 \x20   auth: Option<AuthToken>,\n\
                 ) -> impl Responder {\n\
                 \x20   let Some(AuthToken(claims)) = auth else {\n\
                 \x20       tracing::debug!(\"unauthorized request to /api/protected\");\n\
                 \x20       return HttpResponse::Unauthorized().json(serde_json::json!({ \"error\": \"unauthorized\" }));\n\
                 \x20   };\n\
                 \x20   let identity = claims.identity.unwrap_or_else(|| Identity {\n\
                 \x20       provider_id: claims.iss.unwrap_or_else(|| \"jwt\".to_string()),\n\
                 \x20       external_id: claims.sub,\n\
                 \x20       email: None,\n\
                 \x20       username: None,\n\
                 \x20       attributes: std::collections::HashMap::new(),\n\
                 \x20   });\n\
                 \x20   match policy.authorize(&identity, \"read\", \"Resource::\\\"example\\\"\", None).await {\n\
                 \x20       Ok(decision) if decision.is_allowed() => {\n\
                 \x20           tracing::debug!(user = %identity.external_id, \"policy allowed /api/protected\");\n\
                 \x20           HttpResponse::Ok().json(serde_json::json!({ \"allowed\": true, \"user\": identity.external_id }))\n\
                 \x20       }\n\
                 \x20       Ok(_) => {\n\
                 \x20           tracing::warn!(user = %identity.external_id, \"policy denied /api/protected\");\n\
                 \x20           HttpResponse::Forbidden().json(serde_json::json!({ \"error\": \"forbidden\" }))\n\
                 \x20       }\n\
                 \x20       Err(err) => {\n\
                 \x20           tracing::error!(error = %err, \"policy evaluation failed\");\n\
                 \x20           HttpResponse::InternalServerError().json(serde_json::json!({ \"error\": \"policy_error\" }))\n\
                 \x20       }\n\
                 \x20   }\n\
                 }\n",
            );
        }
    }

    if has_mcp {
        if has_sessions {
            out.push_str(
                "\n/// Bridges verified session state into request extensions for MCP handlers.\n\
                 /// `ping` stays Public; `execute_action` remains fail-closed until your step-up flow\n\
                 /// stamps `authkestra::core::auth::state::IDENTITY_ATTR_STEP_UP_SATISFIED` on the identity.\n\
                 async fn mcp_identity_handoff(\n\
                 \x20   req: ServiceRequest,\n\
                 \x20   next: Next<impl MessageBody>,\n\
                 ) -> Result<ServiceResponse<impl MessageBody>, actix_web::Error> {\n\
                 \x20   if let Ok(session) = AuthSession::extract(req.request()).await {\n\
                 \x20       tracing::debug!(user = %session.0.identity.external_id, \"handed off AuthSession to MCP\");\n\
                 \x20       req.extensions_mut().insert(session);\n\
                 \x20   }\n\
                 \x20   next.call(req).await\n\
                 }\n",
            );
        } else {
            out.push_str(
                "\n/// Bridges verified JWT claims into request extensions as `Identity` for MCP handlers.\n\
                 /// `ping` stays Public; `execute_action` remains fail-closed until your step-up flow\n\
                 /// stamps `authkestra::core::auth::state::IDENTITY_ATTR_STEP_UP_SATISFIED` on the identity.\n\
                 async fn mcp_identity_handoff(\n\
                 \x20   req: ServiceRequest,\n\
                 \x20   next: Next<impl MessageBody>,\n\
                 ) -> Result<ServiceResponse<impl MessageBody>, actix_web::Error> {\n\
                 \x20   if let Ok(AuthToken(claims)) = AuthToken::extract(req.request()).await {\n\
                 \x20       let identity = claims.identity.unwrap_or_else(|| Identity {\n\
                 \x20           provider_id: claims.iss.unwrap_or_else(|| \"jwt\".to_string()),\n\
                 \x20           external_id: claims.sub,\n\
                 \x20           email: None,\n\
                 \x20           username: None,\n\
                 \x20           attributes: std::collections::HashMap::new(),\n\
                 \x20       });\n\
                 \x20       tracing::debug!(user = %identity.external_id, \"handed off JWT Identity to MCP\");\n\
                 \x20       req.extensions_mut().insert(identity);\n\
                 \x20   }\n\
                 \x20   next.call(req).await\n\
                 }\n",
            );
        }
    }

    out
}
