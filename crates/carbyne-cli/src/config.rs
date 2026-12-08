//! Layered configuration binder (`Default < File (TOML/YAML 1.2) < Env < CLI`) with provenance.

use core::mem::MaybeUninit;

use carbyne_alloc::{AllocError, Arena};
use carbyne_bytes::ByteBuf;
use carbyne_collections::CapError;
use carbyne_encoding::toml::{self, TomlError, TomlValue};
use carbyne_encoding::yaml::{self, YamlError, YamlLimits, YamlValue};
use carbyne_sys::ProcessArgs;
use carbyne_text::format_f64;
use carbyne_time::Duration;

use crate::semver::Version;
use crate::{parse_bool, parse_duration, parse_i64, parse_u64};

/// Precedence level of a bound configuration value (strictly increasing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfigSource {
    Default = 0,
    FileToml = 1,
    FileYaml = 2,
    Env = 3,
    Cli = 4,
}

/// One resolved dotted configuration entry with its winning [`ConfigSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigEntry<'a> {
    pub key: &'a str,
    pub value: &'a str,
    pub source: ConfigSource,
}

/// Errors returned while binding configuration layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    Alloc(AllocError),
    Capacity(CapError),
    Toml(TomlError),
    Yaml(YamlError),
    InvalidUtf8,
    KeyTooLong,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Alloc(e) => write!(f, "config allocation failed: {e}"),
            Self::Capacity(e) => write!(f, "config capacity exceeded: {e}"),
            Self::Toml(e) => write!(f, "config TOML parse error: {e}"),
            Self::Yaml(e) => write!(f, "config YAML parse error: {e}"),
            Self::InvalidUtf8 => f.write_str("config contains invalid UTF-8"),
            Self::KeyTooLong => f.write_str("config key exceeds maximum length"),
        }
    }
}

impl core::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Alloc(e) => Some(e),
            Self::Capacity(e) => Some(e),
            Self::Toml(e) => Some(e),
            Self::Yaml(e) => Some(e),
            Self::InvalidUtf8 | Self::KeyTooLong => None,
        }
    }
}

impl From<AllocError> for ConfigError {
    #[inline]
    fn from(err: AllocError) -> Self {
        Self::Alloc(err)
    }
}

impl From<CapError> for ConfigError {
    #[inline]
    fn from(err: CapError) -> Self {
        Self::Capacity(err)
    }
}

impl From<TomlError> for ConfigError {
    #[inline]
    fn from(err: TomlError) -> Self {
        Self::Toml(err)
    }
}

impl From<YamlError> for ConfigError {
    #[inline]
    fn from(err: YamlError) -> Self {
        Self::Yaml(err)
    }
}

/// Arena-backed flat layered configuration table supporting `Default < TOML/YAML < Env < CLI`.
#[derive(Debug)]
pub struct LayeredConfig<'a> {
    entries: &'a mut [ConfigEntry<'a>],
    len: usize,
}

impl<'a> LayeredConfig<'a> {
    /// Allocates a [`LayeredConfig`] with room for `max_entries` distinct keys in `arena`.
    pub fn new_in(arena: &mut Arena<'a>, max_entries: usize) -> Result<Self, AllocError> {
        let entries = arena.alloc_copied(
            max_entries,
            ConfigEntry {
                key: "",
                value: "",
                source: ConfigSource::Default,
            },
        )?;

        Ok(Self { entries, len: 0 })
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns all currently bound configuration entries.
    #[must_use]
    #[inline]
    pub fn entries(&self) -> &[ConfigEntry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Inserts or updates `key` if `source >= existing.source`.
    pub fn set(
        &mut self,
        key: &'a str,
        value: &'a str,
        source: ConfigSource,
    ) -> Result<(), ConfigError> {
        for entry in self.entries.get_mut(..self.len).unwrap_or(&mut []) {
            if entry.key == key {
                if source >= entry.source {
                    entry.value = value;
                    entry.source = source;
                }

                return Ok(());
            }
        }

        let Some(slot) = self.entries.get_mut(self.len) else {
            return Err(ConfigError::Capacity(CapError));
        };

        *slot = ConfigEntry { key, value, source };
        self.len += 1;
        Ok(())
    }

    /// Sets a lowest-precedence default value.
    pub fn set_default(&mut self, key: &'a str, value: &'a str) -> Result<(), ConfigError> {
        self.set(key, value, ConfigSource::Default)
    }

    /// Sets a highest-precedence CLI override.
    pub fn set_cli(&mut self, key: &'a str, value: &'a str) -> Result<(), ConfigError> {
        self.set(key, value, ConfigSource::Cli)
    }

    /// Parses a TOML v1.0.0 document and binds all leaf keys (flattened as `section.key`) at
    /// [`ConfigSource::FileToml`] precedence.
    pub fn load_toml(
        &mut self,
        input: &'a [u8],
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
    ) -> Result<(), ConfigError> {
        let doc = toml::parse_document_in(arena, scratch, input)?;
        let mut prefix_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
        let mut prefix = ByteBuf::from_uninit_slice(&mut prefix_raw);
        self.bind_toml_value(&doc, &mut prefix, arena)
    }

    fn bind_toml_value(
        &mut self,
        val: &TomlValue<'a>,
        prefix: &mut ByteBuf<'_>,
        arena: &mut Arena<'a>,
    ) -> Result<(), ConfigError> {
        match *val {
            TomlValue::Table(pairs) => {
                for &(k, ref child) in pairs {
                    let saved = prefix.len();
                    if saved > 0 {
                        prefix.put_u8(b'.').map_err(|_| ConfigError::KeyTooLong)?;
                    }

                    let _ = prefix
                        .put_slice(k.as_bytes())
                        .map_err(|_| ConfigError::KeyTooLong)?;
                    self.bind_toml_value(child, prefix, arena)?;
                    prefix.truncate(saved);
                }

                Ok(())
            }
            TomlValue::String(s) => {
                let key = alloc_str_copy(arena, prefix.as_bytes())?;
                self.set(key, s, ConfigSource::FileToml)
            }
            TomlValue::Integer(n) => {
                let key = alloc_str_copy(arena, prefix.as_bytes())?;
                let val_s = alloc_i64_str(arena, n)?;
                self.set(key, val_s, ConfigSource::FileToml)
            }
            TomlValue::Float(f) => {
                let key = alloc_str_copy(arena, prefix.as_bytes())?;
                let val_s = alloc_f64_str(arena, f)?;
                self.set(key, val_s, ConfigSource::FileToml)
            }
            TomlValue::Bool(b) => {
                let key = alloc_str_copy(arena, prefix.as_bytes())?;
                self.set(
                    key,
                    if b { "true" } else { "false" },
                    ConfigSource::FileToml,
                )
            }
            TomlValue::Datetime(_) | TomlValue::Array(_) => Ok(()),
        }
    }

    /// Parses a YAML 1.2 Core Schema document and binds all leaf scalar keys (flattened as
    /// `section.key`) at [`ConfigSource::FileYaml`] precedence.
    pub fn load_yaml(
        &mut self,
        input: &'a [u8],
        limits: YamlLimits,
        arena: &mut Arena<'a>,
        scratch: &mut Arena<'_>,
    ) -> Result<(), ConfigError> {
        let doc = yaml::parse_document_in(arena, scratch, input, limits)?;
        let mut prefix_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
        let mut prefix = ByteBuf::from_uninit_slice(&mut prefix_raw);
        self.bind_yaml_value(&doc, &mut prefix, arena)
    }

    fn bind_yaml_value(
        &mut self,
        val: &YamlValue<'a>,
        prefix: &mut ByteBuf<'_>,
        arena: &mut Arena<'a>,
    ) -> Result<(), ConfigError> {
        match *val {
            YamlValue::Map(pairs) => {
                for &(k, ref child) in pairs {
                    let saved = prefix.len();
                    if saved > 0 {
                        prefix.put_u8(b'.').map_err(|_| ConfigError::KeyTooLong)?;
                    }

                    let _ = prefix
                        .put_slice(k.as_bytes())
                        .map_err(|_| ConfigError::KeyTooLong)?;
                    self.bind_yaml_value(child, prefix, arena)?;
                    prefix.truncate(saved);
                }

                Ok(())
            }
            YamlValue::Str(s) => {
                let key = alloc_str_copy(arena, prefix.as_bytes())?;
                self.set(key, s, ConfigSource::FileYaml)
            }
            YamlValue::Int(n) => {
                let key = alloc_str_copy(arena, prefix.as_bytes())?;
                let val_s = alloc_i64_str(arena, n)?;
                self.set(key, val_s, ConfigSource::FileYaml)
            }
            YamlValue::Float(f) => {
                let key = alloc_str_copy(arena, prefix.as_bytes())?;
                let val_s = alloc_f64_str(arena, f)?;
                self.set(key, val_s, ConfigSource::FileYaml)
            }
            YamlValue::Bool(b) => {
                let key = alloc_str_copy(arena, prefix.as_bytes())?;
                self.set(
                    key,
                    if b { "true" } else { "false" },
                    ConfigSource::FileYaml,
                )
            }
            YamlValue::Null | YamlValue::Seq(_) => Ok(()),
        }
    }

    /// Scans environment entries from `pairs` matching `prefix` (e.g. `"APP_"`).
    ///
    /// Converts `APP_SERVER__MAX_CONNS=64` to key `"server.max_conns"` (`__` becomes `.`,
    /// ASCII uppercase becomes lowercase) at [`ConfigSource::Env`] precedence.
    pub fn load_env_pairs(
        &mut self,
        pairs: &[(&[u8], &[u8])],
        prefix: &str,
        arena: &mut Arena<'a>,
    ) -> Result<(), ConfigError> {
        let pfx = prefix.as_bytes();
        let mut key_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
        for &(raw_k, raw_v) in pairs {
            let Some(rest) = raw_k.strip_prefix(pfx) else {
                continue;
            };

            if rest.is_empty() {
                continue;
            }

            let mut key_buf = ByteBuf::from_uninit_slice(&mut key_raw);
            let mut i = 0usize;
            while i < rest.len() {
                if rest.get(i..i + 2) == Some(b"__".as_slice()) {
                    key_buf.put_u8(b'.').map_err(|_| ConfigError::KeyTooLong)?;
                    i += 2;
                } else {
                    let b = rest.get(i).copied().unwrap_or(0).to_ascii_lowercase();
                    key_buf.put_u8(b).map_err(|_| ConfigError::KeyTooLong)?;
                    i += 1;
                }
            }

            let key = alloc_str_copy(arena, key_buf.as_bytes())?;
            let val = alloc_str_copy(arena, raw_v)?;
            self.set(key, val, ConfigSource::Env)?;
        }

        Ok(())
    }

    /// Binds matching `prefix`-prefixed environment variables directly from [`ProcessArgs`].
    pub fn load_process_env(
        &mut self,
        args: &ProcessArgs,
        prefix: &str,
        arena: &mut Arena<'a>,
    ) -> Result<(), ConfigError> {
        let pfx = prefix.as_bytes();
        let mut key_raw = [const { MaybeUninit::<u8>::uninit() }; 256];
        for entry in args.envs() {
            let raw = entry.as_bytes();
            let Some(eq) = raw.iter().position(|&b| b == b'=') else {
                continue;
            };

            let Some(raw_k) = raw.get(..eq) else {
                continue;
            };

            let Some(raw_v) = raw.get(eq + 1..) else {
                continue;
            };

            let Some(rest) = raw_k.strip_prefix(pfx) else {
                continue;
            };

            if rest.is_empty() {
                continue;
            }

            let mut key_buf = ByteBuf::from_uninit_slice(&mut key_raw);
            let mut i = 0usize;
            while i < rest.len() {
                if rest.get(i..i + 2) == Some(b"__".as_slice()) {
                    key_buf.put_u8(b'.').map_err(|_| ConfigError::KeyTooLong)?;
                    i += 2;
                } else {
                    let b = rest.get(i).copied().unwrap_or(0).to_ascii_lowercase();
                    key_buf.put_u8(b).map_err(|_| ConfigError::KeyTooLong)?;
                    i += 1;
                }
            }

            let key = alloc_str_copy(arena, key_buf.as_bytes())?;
            let val = alloc_str_copy(arena, raw_v)?;
            self.set(key, val, ConfigSource::Env)?;
        }

        Ok(())
    }

    /// Looks up `key` returning both the raw string value and its winning [`ConfigSource`].
    #[must_use]
    pub fn get_entry(&self, key: &str) -> Option<ConfigEntry<'a>> {
        self.entries().iter().copied().find(|e| e.key == key)
    }

    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&'a str> {
        self.get_entry(key).map(|e| e.value)
    }

    #[must_use]
    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get_str(key).and_then(|s| parse_u64(s.as_bytes()))
    }

    #[must_use]
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get_str(key).and_then(|s| parse_i64(s.as_bytes()))
    }

    #[must_use]
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get_str(key).and_then(|s| parse_bool(s.as_bytes()))
    }

    #[must_use]
    pub fn get_duration(&self, key: &str) -> Option<Duration> {
        self.get_str(key).and_then(|s| parse_duration(s.as_bytes()))
    }

    #[must_use]
    pub fn get_semver(&self, key: &str) -> Option<Version> {
        self.get_str(key).and_then(|s| Version::parse(s).ok())
    }

    #[must_use]
    pub fn get_path(&self, key: &str) -> Option<carbyne_path::PathSlice<'a>> {
        self.get_str(key)
            .and_then(|s| carbyne_path::PathSlice::from_bytes(s.as_bytes()).ok())
    }

    #[must_use]
    pub fn get_ip(&self, key: &str) -> Option<carbyne_net::IpAddr> {
        self.get_str(key)
            .and_then(|s| carbyne_net::IpAddr::parse_str(s).ok())
    }

    #[must_use]
    pub fn get_socket_addr(&self, key: &str) -> Option<carbyne_net::SocketAddr> {
        self.get_str(key)
            .and_then(|s| carbyne_net::SocketAddr::parse_str(s).ok())
    }
}

fn alloc_str_copy<'a>(arena: &mut Arena<'a>, bytes: &[u8]) -> Result<&'a str, ConfigError> {
    let _ = core::str::from_utf8(bytes).map_err(|_| ConfigError::InvalidUtf8)?;
    let dst = arena.alloc_copied(bytes.len(), 0u8)?;
    dst.copy_from_slice(bytes);
    core::str::from_utf8(dst).map_err(|_| ConfigError::InvalidUtf8)
}

fn alloc_i64_str<'a>(arena: &mut Arena<'a>, val: i64) -> Result<&'a str, ConfigError> {
    let mut tmp = [0u8; 24];
    let mut pos = tmp.len();
    let neg = val < 0;
    let mut mag = val.unsigned_abs();

    loop {
        pos -= 1;
        #[allow(clippy::cast_possible_truncation)]
        let ch = b'0' + (mag % 10) as u8;
        if let Some(slot) = tmp.get_mut(pos) {
            *slot = ch;
        }

        mag /= 10;
        if mag == 0 {
            break;
        }
    }

    if neg && pos > 0 {
        pos -= 1;
        if let Some(slot) = tmp.get_mut(pos) {
            *slot = b'-';
        }
    }

    alloc_str_copy(arena, tmp.get(pos..).unwrap_or(b"0"))
}

fn alloc_f64_str<'a>(arena: &mut Arena<'a>, val: f64) -> Result<&'a str, ConfigError> {
    let mut raw = [const { MaybeUninit::<u8>::uninit() }; 32];
    let mut buf = ByteBuf::from_uninit_slice(&mut raw);
    format_f64(val, &mut buf)?;
    alloc_str_copy(arena, buf.as_bytes())
}
