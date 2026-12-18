#[cfg(feature = "runtime-tokio")]
use crate::basic::tokio::BasicAuthHook;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};
use vetis::{
    Str, VetisHook, VetisResult,
    errors::{ConfigError, VetisError},
    matcher::MatcherConfig,
};

#[cfg(feature = "runtime-tokio")]
/// Tokio runtime support
pub mod tokio;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
/// An enum with authentication algorithms.
///
/// # Variants
///
/// * `BCrypt` - The bcrypt algorithm.
/// * `Argon2` - The argon2 algorithm.
pub enum Algorithm {
    /// The bcrypt algorithm.
    BCrypt,
    /// The argon2 algorithm.
    Argon2,
}

/// A builder for creating a `BasicAuthConfig`.
pub struct HookConfigBuilder {
    matcher: Option<Box<dyn MatcherConfig>>,
    users: HashMap<Str, Str>,
    realm: Option<Str>,
    algorithm: Algorithm,
    htpasswd: Option<PathBuf>,
}

impl HookConfigBuilder {
    /// Allow set a matcher
    pub fn matcher<M>(mut self, matcher: M) -> Self
    where
        M: MatcherConfig + 'static,
    {
        self.matcher = Some(Box::new(matcher));
        self
    }

    /// Allow set realm
    pub fn realm(mut self, realm: &str) -> Self {
        self.realm = Some(realm.into());
        self
    }

    /// Allow set the algorithm
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Allow set the htpasswd file
    pub fn htpasswd(mut self, htpasswd: PathBuf) -> Self {
        self.htpasswd = Some(htpasswd);
        self
    }

    /// Allow add username and passowrd
    pub fn add_user(mut self, username: &str, password: &str) -> Self {
        self.users.insert(username.into(), password.into());
        self
    }

    /// Build the `BasicAuthHookConfig` with the configured settings.
    ///
    /// # Errors
    ///
    /// Returns a  [`vetis::error::VetisError`] if httpasswd if provided
    /// but file doesn't exists.
    pub fn build(self) -> VetisResult<BasicAuthHookConfig> {
        if let Some(htpasswd) = &self.htpasswd {
            let htpasswd = Path::new(htpasswd);
            if !htpasswd.exists() {
                return Err(VetisError::config(ConfigError::auth(
                    ".htpasswd file not found",
                )));
            }
        }

        Ok(BasicAuthHookConfig {
            matcher: self.matcher,
            users: self.users,
            realm: self.realm,
            algorithm: self.algorithm,
            htpasswd: self.htpasswd,
        })
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
/// A struct with basic authentication configuration.
///
/// # Fields
///
/// * `users` - A map of username to hashed password.
/// * `algorithm` - The algorithm used for password hashing.
/// * `htpasswd` - The path to the htpasswd file.
///
/// # Examples
///
/// ```rust,no_run
/// use std::collections::HashMap;
/// use vetis::auth::{Algorithm, BasicAuthConfig};
///
/// let auth = BasicAuthConfig::builder()
///     .users(HashMap::new())
///     .algorithm(Algorithm::BCrypt)
///     .build();
/// ```
pub struct BasicAuthHookConfig {
    matcher: Option<Box<dyn MatcherConfig>>,
    users: HashMap<Str, Str>,
    realm: Option<Str>,
    algorithm: Algorithm,
    htpasswd: Option<PathBuf>,
}

#[typetag::serde(name = "basic_auth")]
impl vetis::hook::HookConfig for BasicAuthHookConfig {
    fn matcher(&self) -> Option<&dyn MatcherConfig> {
        self.matcher.as_ref().map(|m| m.as_ref())
    }

    fn boxed_clone(&self) -> Box<dyn vetis::hook::HookConfig> {
        Box::new(self.clone())
    }

    fn boxed_hook(&self) -> Box<dyn VetisHook> {
        Box::new(BasicAuthHook::new(self.clone()))
    }
}

impl BasicAuthHookConfig {
    /// Creates a new `HookConfigBuilder` with default settings.
    pub fn builder() -> HookConfigBuilder {
        HookConfigBuilder {
            matcher: None,
            users: HashMap::new(),
            realm: None,
            algorithm: Algorithm::BCrypt,
            htpasswd: None,
        }
    }

    /// Returns users
    pub fn users(&self) -> &HashMap<Str, Str> {
        &self.users
    }

    /// Returns mutable users
    pub fn users_mut(&mut self) -> &mut HashMap<Str, Str> {
        &mut self.users
    }

    /// Returns the algorithm used for password hashing.
    pub fn algorithm(&self) -> &Algorithm {
        &self.algorithm
    }

    /// Returns mutable algorithm
    pub fn algorithm_mut(&mut self) -> &mut Algorithm {
        &mut self.algorithm
    }

    /// Returns the path to the htpasswd file.
    pub fn htpasswd(&self) -> Option<&PathBuf> {
        self.htpasswd.as_ref()
    }

    /// Returns mutable htpasswd
    pub fn htpasswd_mut(&mut self) -> &mut Option<PathBuf> {
        &mut self.htpasswd
    }
}
