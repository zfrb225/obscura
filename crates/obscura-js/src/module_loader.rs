use std::pin::Pin;
use std::sync::Arc;

use deno_core::error::ModuleLoaderError;
use deno_core::ModuleLoadResponse;
use deno_core::ModuleLoader;
use deno_core::ModuleSource;
use deno_core::ModuleSourceCode;
use deno_core::ModuleSpecifier;
use deno_core::RequestedModuleType;

const MAX_MODULE_SIZE: usize = 10 * 1024 * 1024; // 10 MB

pub struct ObscuraModuleLoader {
    pub base_url: String,
    pub http_client: Arc<reqwest::Client>,
}

impl ObscuraModuleLoader {
    pub fn new(base_url: &str, http_client: Arc<reqwest::Client>) -> Self {
        ObscuraModuleLoader {
            base_url: base_url.to_string(),
            http_client,
        }
    }
}

fn io_err(msg: String) -> ModuleLoaderError {
    std::io::Error::new(std::io::ErrorKind::Other, msg).into()
}

impl ModuleLoader for ObscuraModuleLoader {
    fn resolve(
        &self,
        specifier: &str,
        referrer: &str,
        _kind: deno_core::ResolutionKind,
    ) -> Result<ModuleSpecifier, ModuleLoaderError> {
        let base = if referrer.is_empty()
            || referrer.starts_with('<')
            || referrer == "."
            || referrer == "about:blank"
        {
            &self.base_url
        } else {
            referrer
        };

        deno_core::resolve_import(specifier, base).map_err(|e| e.into())
    }

    fn load(
        &self,
        module_specifier: &ModuleSpecifier,
        _maybe_referrer: Option<&ModuleSpecifier>,
        _is_dyn_import: bool,
        _requested_module_type: RequestedModuleType,
    ) -> ModuleLoadResponse {
        let url = module_specifier.to_string();

        let parsed = match url::Url::parse(&url) {
            Ok(u) => u,
            Err(e) => {
                return ModuleLoadResponse::Async(Pin::from(Box::new(async move {
                    Err(io_err(format!("Invalid module URL {}: {}", url, e)))
                })));
            }
        };
        let scheme = parsed.scheme().to_owned();
        if scheme != "http" && scheme != "https" {
            return ModuleLoadResponse::Async(Pin::from(Box::new(async move {
                Err(io_err(format!(
                    "Forbidden module URL scheme '{}' — only http/https allowed: {}",
                    scheme, url
                )))
            })));
        }

        let client = self.http_client.clone();
        ModuleLoadResponse::Async(Pin::from(Box::new(async move {
            tracing::debug!("Loading ES module: {}", url);

            let resp = client
                .get(&url)
                .header("Accept", "application/javascript, text/javascript, */*")
                .send()
                .await
                .map_err(|e| io_err(format!("Failed to fetch module {}: {}", url, e)))?;

            if !resp.status().is_success() {
                return Err(io_err(format!(
                    "Module {} returned HTTP {}",
                    url,
                    resp.status()
                )));
            }

            let content_length = resp.content_length().unwrap_or(0) as usize;
            if content_length > MAX_MODULE_SIZE {
                return Err(io_err(format!(
                    "Module {} exceeds size limit ({} > {} bytes)",
                    url, content_length, MAX_MODULE_SIZE
                )));
            }

            let code = resp.text().await.map_err(|e| {
                io_err(format!("Failed to read module body {}: {}", url, e))
            })?;

            if code.len() > MAX_MODULE_SIZE {
                return Err(io_err(format!(
                    "Module {} body exceeds size limit ({} > {} bytes)",
                    url, code.len(), MAX_MODULE_SIZE
                )));
            }

            let specifier = ModuleSpecifier::parse(&url)
                .map_err(|e| io_err(format!("Invalid module URL {}: {}", url, e)))?;

            Ok(ModuleSource::new(
                deno_core::ModuleType::JavaScript,
                ModuleSourceCode::String(code.into()),
                &specifier,
                None,
            ))
        })))
    }
}
