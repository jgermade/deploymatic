//! Where the key of the stored credentials comes from: a file outside the database, put
//! there by Kubernetes (a mounted Secret), Docker (a mounted file) or systemd (a credential).

use std::path::PathBuf;

use deploymatic_store::SecretsKey;

const FILE_VAR: &str = "DEPLOYMATIC_SECRETS_KEY_FILE";
/// Name of the systemd credential (`LoadCredential=` or `LoadCredentialEncrypted=`).
const CREDENTIAL: &str = "deploymatic-secrets-key";

/// The key file: the one `DEPLOYMATIC_SECRETS_KEY_FILE` names, which has to exist, or the
/// systemd credential when the service has it.
fn key_file(var: impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
    var(FILE_VAR).or_else(|| {
        let file = var("CREDENTIALS_DIRECTORY")?.join(CREDENTIAL);
        file.exists().then_some(file)
    })
}

/// Reads the key, if one is set up.
pub fn load() -> Result<Option<SecretsKey>, String> {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    key_file(|name| var(name).map(PathBuf::from))
        .map(|file| {
            let failed = |e: String| format!("secrets key {}: {e}", file.display());
            let text = std::fs::read_to_string(&file).map_err(|e| failed(e.to_string()))?;
            SecretsKey::parse(&text).map_err(|e| failed(e.to_string()))
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_variable_wins_and_a_missing_credential_is_no_key() {
        let dir = std::env::temp_dir().join(format!("deploymatic-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let with = |file: Option<&str>| {
            key_file(|name| match name {
                FILE_VAR => file.map(PathBuf::from),
                "CREDENTIALS_DIRECTORY" => Some(dir.clone()),
                _ => None,
            })
        };
        assert_eq!(with(None), None);
        std::fs::write(dir.join(CREDENTIAL), "x").expect("write");
        assert_eq!(with(None), Some(dir.join(CREDENTIAL)));
        // Not checked here: a wrong path must fail, not be taken for no key.
        assert_eq!(with(Some("/missing")), Some("/missing".into()));
        assert_eq!(key_file(|_| None), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
