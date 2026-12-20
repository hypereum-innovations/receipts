//! Standard TUF client (via `tough`, the AWS TUF implementation used by
//! Bottlerocket) for distributing trust roots: load a repository anchored
//! at a pinned root.json, refresh metadata with the spec's rollback and
//! threshold checks, and read targets by name. The conformance fixture was generated with python-tuf
//! and read by its ngclient. The Rust test checks this client against that fixture.
//!
//! `tough` sits behind the off-by-default `tuf` Cargo feature to limit build size.
//! On WebAssembly and when a native build leaves out `tuf`,
//! `tuf_check` returns `unavailable("trust_file", "unsupported", ...)`, never
//! `pass` or `skip`.

use crate::verify::Check;
use std::path::Path;
#[cfg(all(feature = "tuf", not(target_family = "wasm")))]
use tough::{FilesystemTransport, IntoVec, RepositoryLoader, TargetName};

pub const TUF_FEATURE_ENABLED: bool = cfg!(all(feature = "tuf", not(target_family = "wasm")));

/// Load a TUF repository from a local directory layout
/// (`<repo>/metadata/*.json`, `<repo>/targets/**`) anchored at `root_json`,
/// and return the verified contents of target `target_path`.
#[cfg(all(feature = "tuf", not(target_family = "wasm")))]
pub fn read_target_from_repo_dir(
    repo_dir: &Path,
    root_json: &[u8],
    target_path: &str,
) -> Result<Vec<u8>, String> {
    let metadata_url = url_for(&repo_dir.join("metadata"))?;
    let targets_url = url_for(&repo_dir.join("targets"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let repo = RepositoryLoader::new(&root_json.to_vec(), metadata_url, targets_url)
            .transport(FilesystemTransport)
            .load()
            .await
            .map_err(|e| format!("tuf load: {e}"))?;
        let name = TargetName::new(target_path).map_err(|e| format!("bad target name: {e}"))?;
        let stream = repo
            .read_target(&name)
            .await
            .map_err(|e| format!("tuf read_target: {e}"))?
            .ok_or_else(|| format!("target {target_path} not in repository"))?;
        stream.into_vec().await.map_err(|e| format!("tuf target fetch: {e}"))
    })
}

#[cfg(not(all(feature = "tuf", not(target_family = "wasm"))))]
pub fn read_target_from_repo_dir(
    _repo_dir: &Path,
    _root_json: &[u8],
    _target_path: &str,
) -> Result<Vec<u8>, String> {
    Err("unsupported: this build was compiled without the tuf feature".into())
}

/// Run a `trust_file` check against a local TUF repository: `pass` or `fail`
/// on a native build with `tuf`, or `unavailable(unsupported)` on WebAssembly or
/// when the build leaves `tuf` out.
#[cfg(all(feature = "tuf", not(target_family = "wasm")))]
pub fn tuf_check(repo_dir: &Path, root_json: &[u8], target_path: &str) -> Check {
    match read_target_from_repo_dir(repo_dir, root_json, target_path) {
        Ok(bytes) => Check::ran(
            "trust_file",
            true,
            &format!("TUF target {target_path} verified ({} bytes)", bytes.len()),
        ),
        Err(e) => Check::ran("trust_file", false, &e),
    }
}

#[cfg(not(all(feature = "tuf", not(target_family = "wasm"))))]
pub fn tuf_check(_repo_dir: &Path, _root_json: &[u8], _target_path: &str) -> Check {
    Check::unavailable(
        "trust_file",
        "unsupported",
        "this build was compiled without the tuf feature: a TUF repository cannot be verified here",
    )
}

#[cfg(all(feature = "tuf", not(target_family = "wasm")))]
fn url_for(dir: &Path) -> Result<url::Url, String> {
    url::Url::from_directory_path(dir).map_err(|()| format!("bad path {}", dir.display()))
}
