use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
    history: bool,
    keep: usize,
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(io_err)?;
        protect_dir(&dir);
        Ok(Self {
            dir,
            history: false,
            keep: 7,
        })
    }

    pub fn with_history(mut self, keep: usize) -> Self {
        self.history = true;
        self.keep = keep;
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path(&self, name: &str) -> Result<PathBuf, ConfigError> {
        if !valid_name(name) {
            return Err(ConfigError(format!("invalid config name: {name}")));
        }
        Ok(self.dir.join(format!("{name}.json")))
    }

    pub fn load_raw(&self, name: &str) -> Result<Option<Vec<u8>>, ConfigError> {
        let path = self.path(name)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(e)),
        }
    }

    pub fn load_or_empty(&self, name: &str) -> Result<Vec<u8>, ConfigError> {
        Ok(self.load_raw(name)?.unwrap_or_else(|| b"{}\n".to_vec()))
    }

    pub fn save_raw(&self, name: &str, bytes: &[u8]) -> Result<(), ConfigError> {
        validate_json_object(bytes)?;
        let path = self.path(name)?;
        self.write_atomic(&path, bytes)
    }

    pub fn write_raw(&self, name: &str, bytes: &[u8]) -> Result<(), ConfigError> {
        let path = self.path(name)?;
        self.write_atomic(&path, bytes)
    }

    pub fn remove(&self, name: &str) -> Result<(), ConfigError> {
        let path = self.path(name)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(e)),
        }
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
        if self.history && path.exists() {
            self.snapshot(path)?;
        }
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = fs::File::create(&tmp).map_err(io_err)?;
            f.write_all(bytes).map_err(io_err)?;
            f.flush().map_err(io_err)?;
            f.sync_all().map_err(io_err)?;
        }
        protect_file(&tmp);
        fs::rename(&tmp, path).map_err(io_err)?;
        Ok(())
    }

    fn snapshot(&self, path: &Path) -> Result<(), ConfigError> {
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| ConfigError("invalid config path".into()))?;
        let dir = self.dir.join("history").join(name);
        fs::create_dir_all(&dir).map_err(io_err)?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dst = dir.join(format!("{stamp}.json"));
        fs::copy(path, &dst).map_err(io_err)?;
        prune_oldest(&dir, self.keep);
        Ok(())
    }
}

pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn validate_json_object(bytes: &[u8]) -> Result<(), ConfigError> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        Ok(())
    } else {
        Err(ConfigError("config must be a JSON object".into()))
    }
}

fn io_err(e: io::Error) -> ConfigError {
    ConfigError(e.to_string())
}

fn protect_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn protect_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn prune_oldest(dir: &Path, keep: usize) {
    let mut files: Vec<PathBuf> = match fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(_) => return,
    };
    files.sort();
    while files.len() > keep {
        if let Some(old) = files.first() {
            let _ = fs::remove_file(old);
        }
        files.remove(0);
    }
}

#[cfg(test)]
mod tests {
    use super::{valid_name, Store};

    #[test]
    fn validates_names() {
        assert!(valid_name("webservice"));
        assert!(valid_name("tail-scale_1"));
        assert!(!valid_name("../secret"));
        assert!(!valid_name("Upper"));
        assert!(!valid_name("a.b"));
    }

    #[test]
    fn saves_and_loads_config() {
        let dir = std::env::temp_dir().join(format!("gately-config-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        store.save_raw("demo", b"{\"enable\":true}\n").unwrap();
        assert_eq!(
            store.load_raw("demo").unwrap().unwrap(),
            b"{\"enable\":true}\n".to_vec()
        );
        assert!(store.save_raw("bad", b"[]").is_err());
        store.remove("demo").unwrap();
        assert!(store.load_raw("demo").unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
