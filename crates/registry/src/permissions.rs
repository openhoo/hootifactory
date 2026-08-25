//! Permission builders and param-scoped permission resolvers.
//!
//! Port of `plugin/permissions.ts` + the `Permission`/`readWritePermission`
//! definitions in `plugin/adapter.ts`.

use http::Method;
use types::Action;

use crate::routes::RouteMatch;

/// A repository resource an authorization check narrows to
/// (`resource?: Partial<ResourceRef>` in TS; the SDK only ever produces the
/// two package/artifact shapes).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum PermissionResource {
    Package { package_name: String },
    Artifact { artifact_ref: String, package_name: Option<String> },
}

impl PermissionResource {
    /// Project into the full [`types::ResourceRef`] the platform authorizer
    /// consumes. `repository_name` feeds token-grant matching.
    pub fn to_resource_ref(&self, repository_name: Option<&str>) -> types::ResourceRef {
        let mut r = types::ResourceRef {
            repository_name: repository_name.map(str::to_string),
            ..types::ResourceRef::system()
        };
        match self {
            PermissionResource::Package { package_name } => {
                r.r#type = types::ResourceType::Package;
                r.package_name = Some(package_name.clone());
            }
            PermissionResource::Artifact { artifact_ref, package_name } => {
                r.r#type = types::ResourceType::Artifact;
                r.artifact_ref = Some(artifact_ref.clone());
                r.package_name = package_name.clone();
            }
        }
        r
    }
}

/// The permission a request requires (`Permission`). `repository_name`
/// defaults to the current repo when absent.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Permission {
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<PermissionResource>,
}

impl Permission {
    pub const fn new(action: Action) -> Self {
        Self { action, repository_name: None, resource: None }
    }

    pub fn with_repository(mut self, name: impl Into<String>) -> Self {
        self.repository_name = Some(name.into());
        self
    }

    /// Full [`types::ResourceRef`] combining resource + repository override.
    pub fn to_resource_ref(&self, fallback_repo_name: Option<&str>) -> types::ResourceRef {
        let repo = self.repository_name.as_deref().or(fallback_repo_name);
        match &self.resource {
            Some(res) => res.to_resource_ref(repo),
            None => {
                let mut r = types::ResourceRef::system();
                r.repository_name = repo.map(str::to_string);
                r.r#type = types::ResourceType::Repository;
                r
            }
        }
    }
}

impl Default for Permission {
    fn default() -> Self {
        Self { action: Action::Read, repository_name: None, resource: None }
    }
}

/// Default permission: GET/HEAD are reads, everything else is a write.
pub fn read_write_permission(method: &Method) -> Permission {
    let action =
        if method == Method::GET || method == Method::HEAD { Action::Read } else { Action::Write };
    Permission::new(action)
}

/// `readOnlyPermission` — an optional narrowed resource.
pub fn read_only_permission(resource: Option<PermissionResource>) -> Permission {
    Permission { action: Action::Read, repository_name: None, resource }
}

/// `writePermission`.
pub fn write_permission(resource: Option<PermissionResource>) -> Permission {
    Permission { action: Action::Write, repository_name: None, resource }
}

/// `deletePermission(repositoryName?, resource?)`.
#[cfg(test)]
pub fn delete_permission(
    repository_name: Option<&str>,
    resource: Option<PermissionResource>,
) -> Permission {
    Permission {
        action: Action::Delete,
        repository_name: repository_name.map(str::to_string),
        resource,
    }
}

/// `routePermission(action, repositoryName?, resource?)`.
pub fn route_permission(
    action: Action,
    repository_name: Option<&str>,
    resource: Option<PermissionResource>,
) -> Permission {
    Permission { action, repository_name: repository_name.map(str::to_string), resource }
}

/// `packagePermission(action, packageName, repositoryName?)`.
pub fn package_permission(
    action: Action,
    package_name: &str,
    repository_name: Option<&str>,
) -> Permission {
    Permission {
        action,
        repository_name: repository_name.map(str::to_string),
        resource: Some(PermissionResource::Package { package_name: package_name.to_string() }),
    }
}

/// `artifactPermission(action, artifactRef, repositoryName?, packageName?)`.
pub fn artifact_permission(
    action: Action,
    artifact_ref: &str,
    repository_name: Option<&str>,
    package_name: Option<&str>,
) -> Permission {
    Permission {
        action,
        repository_name: repository_name.map(str::to_string),
        resource: Some(PermissionResource::Artifact {
            artifact_ref: artifact_ref.to_string(),
            package_name: package_name.map(str::to_string),
        }),
    }
}

// ---- param-scoped resolvers ------------------------------------------------

/// Normalization hook: maps a raw param value to a scoped identity, or `None`
/// to reject (the rule is skipped / falls back).
pub type NormalizeFn =
    std::sync::Arc<dyn Fn(&str, &PermissionInput) -> Option<String> + Send + Sync>;

/// Repository-name derivation hook.
pub type RepositoryNameFn =
    std::sync::Arc<dyn Fn(&PermissionInput) -> Option<String> + Send + Sync>;

/// Artifact-ref derivation hook.
pub type ArtifactRefFn =
    std::sync::Arc<dyn Fn(&str, &PermissionInput) -> Option<String> + Send + Sync>;

/// Package-name derivation hook.
pub type PackageNameFn = std::sync::Arc<dyn Fn(&PermissionInput) -> Option<String> + Send + Sync>;

/// The resolver input (`RegistryPermissionInput`): request method plus the
/// decoded route params. Fully owned so resolvers compose without lifetime
/// plumbing (`Method` clones cheaply; params are Arc-shared slices).
#[derive(Clone, Debug)]
pub struct PermissionInput {
    pub method: Method,
    /// Decoded route params of the matched route.
    pub params: std::sync::Arc<[(String, String)]>,
}

impl PermissionInput {
    /// Build from a matched route.
    pub fn from_match(method: &Method, m: &RouteMatch) -> Self {
        Self {
            method: method.clone(),
            params: std::sync::Arc::from(m.params.clone().into_boxed_slice()),
        }
    }

    /// Last-wins lookup matching JS object semantics.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.iter().rev().find_map(|(k, v)| (k == name).then_some(v.as_str()))
    }
}

fn read_write_action(input: &PermissionInput) -> Action {
    read_write_permission(&input.method).action
}

/// Options shared by package/artifact param rules
/// (`RegistryPermissionParamOptions`).
#[derive(Clone, Default)]
pub struct PackageParamOptions {
    pub normalize: Option<NormalizeFn>,
    pub repository_name: Option<RepositoryNameFn>,
}

impl std::fmt::Debug for PackageParamOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageParamOptions")
            .field("normalize", &self.normalize.as_ref().map(|_| "<fn>"))
            .field("repository_name", &self.repository_name.as_ref().map(|_| "<fn>"))
            .finish()
    }
}

/// `RegistryArtifactPermissionParamOptions`.
#[derive(Clone, Default)]
pub struct ArtifactParamOptions {
    pub normalize: Option<NormalizeFn>,
    pub repository_name: Option<RepositoryNameFn>,
    /// Route param consulted for the owning package name.
    pub package_param: Option<&'static str>,
    pub package_name: Option<PackageNameFn>,
    pub artifact_ref: Option<ArtifactRefFn>,
}

impl std::fmt::Debug for ArtifactParamOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArtifactParamOptions")
            .field("normalize", &self.normalize.as_ref().map(|_| "<fn>"))
            .field("repository_name", &self.repository_name.as_ref().map(|_| "<fn>"))
            .field("package_param", &self.package_param)
            .field("package_name", &self.package_name.as_ref().map(|_| "<fn>"))
            .field("artifact_ref", &self.artifact_ref.as_ref().map(|_| "<fn>"))
            .finish()
    }
}

/// Core of `packageParam`/`packageRule`: a package-scoped permission for the
/// named param, or `None` when the param is absent or normalizes away.
fn package_param_result(
    input: &PermissionInput,
    name: &str,
    options: &PackageParamOptions,
) -> Option<Permission> {
    let value = input.param(name)?;
    let normalized = match &options.normalize {
        Some(f) => f(value, input)?,
        None => value.to_string(),
    };
    if normalized.is_empty() {
        return None;
    }
    let repository_name = options.repository_name.as_ref().and_then(|f| f(input));
    Some(package_permission(read_write_action(input), &normalized, repository_name.as_deref()))
}

/// Core of `artifactParam`/`artifactRule`: an artifact-scoped permission for
/// the named param, or `None` when absent/derived away.
fn artifact_param_result(
    input: &PermissionInput,
    name: &str,
    options: &ArtifactParamOptions,
) -> Option<Permission> {
    let value = input.param(name)?;
    let normalized = match &options.normalize {
        Some(f) => f(value, input)?,
        None => value.to_string(),
    };
    let artifact_ref = if normalized.is_empty() {
        None
    } else {
        match &options.artifact_ref {
            Some(f) => Some(f(&normalized, input).unwrap_or_else(|| normalized.clone())),
            None => Some(normalized),
        }
    }?;
    let package_name = options
        .package_name
        .as_ref()
        .and_then(|f| f(input))
        .or_else(|| options.package_param.and_then(|p| input.param(p)).map(str::to_string));
    let repository_name = options.repository_name.as_ref().and_then(|f| f(input));
    Some(artifact_permission(
        read_write_action(input),
        &artifact_ref,
        repository_name.as_deref(),
        package_name.as_deref(),
    ))
}

/// `registryPermissions.packageParam(name, options?)`: a package-scoped
/// permission when the param resolves, else the bare read/write permission.
pub fn package_param_resolver(
    name: &str,
    options: PackageParamOptions,
) -> impl Fn(&PermissionInput) -> Permission + Clone {
    let name = name.to_string();
    move |input: &PermissionInput| {
        package_param_result(input, &name, &options)
            .unwrap_or_else(|| read_write_permission(&input.method))
    }
}

/// `registryPermissions.artifactParam(name, options?)`.
pub fn artifact_param_resolver(
    name: &str,
    options: ArtifactParamOptions,
) -> impl Fn(&PermissionInput) -> Permission + Clone {
    let name = name.to_string();
    move |input: &PermissionInput| {
        artifact_param_result(input, &name, &options)
            .unwrap_or_else(|| read_write_permission(&input.method))
    }
}

/// `RegistryPermissionRule`: yields a scoped permission when it matches, else
/// `None` so a later rule can win.
pub type RegistryPermissionRule =
    std::sync::Arc<dyn Fn(&PermissionInput) -> Option<Permission> + Send + Sync>;

/// `registryPermissions.packageRule(options)`.
pub fn package_rule(options: PackageRuleOptions) -> RegistryPermissionRule {
    let PackageRuleOptions { param, base } = options;
    std::sync::Arc::new(move |input: &PermissionInput| package_param_result(input, param, &base))
}

/// `RegistryPackageRuleOptions`.
#[derive(Clone, Debug, Default)]
pub struct PackageRuleOptions {
    /// Route param whose presence (and accepted normalize) selects this rule.
    pub param: &'static str,
    pub base: PackageParamOptions,
}

/// `RegistryArtifactRuleOptions`.
#[derive(Clone, Debug, Default)]
pub struct ArtifactRuleOptions {
    /// Route param whose presence (and accepted normalize) selects this rule.
    pub param: &'static str,
    pub base: ArtifactParamOptions,
}

/// `registryPermissions.artifactRule(options)`.
pub fn artifact_rule(options: ArtifactRuleOptions) -> RegistryPermissionRule {
    let ArtifactRuleOptions { param, base } = options;
    std::sync::Arc::new(move |input: &PermissionInput| artifact_param_result(input, param, &base))
}

/// `registryPermissions.byParams(rules)`: first matching rule wins and takes
/// its action from the method via `readWritePermission`; falls through to the
/// bare read/write permission when no rule matches.
///
/// Returned closure is `Clone` so builder defaults can share it.
#[derive(Clone)]
pub struct ByParamsResolver {
    rules: Vec<RegistryPermissionRule>,
}

impl std::fmt::Debug for ByParamsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ByParamsResolver").field("rules", &self.rules.len()).finish()
    }
}

pub fn by_params(rules: Vec<RegistryPermissionRule>) -> ByParamsResolver {
    ByParamsResolver { rules }
}

impl ByParamsResolver {
    pub fn resolve(&self, input: &PermissionInput) -> Permission {
        for rule in &self.rules {
            if let Some(permission) = rule(input) {
                return permission;
            }
        }
        read_write_permission(&input.method)
    }

    /// Convenience adapter for plugin implementations resolving straight off
    /// a matched route.
    pub fn resolve_action(&self, method: &Method, m: &RouteMatch) -> Permission {
        self.resolve(&PermissionInput::from_match(method, m))
    }
}

/// `registryPermissions.readWrite({ method })`.
pub fn read_write_input(input: &PermissionInput) -> Permission {
    read_write_permission(&input.method)
}

#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::{RouteEntry, RouteFlags};

    fn perm_input(method: Method, params: &[(&'static str, &'static str)]) -> PermissionInput {
        PermissionInput {
            method,
            params: std::sync::Arc::from(
                params
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            ),
        }
    }

    fn normalize_none() -> NormalizeFn {
        std::sync::Arc::new(|_value, _input| None)
    }

    fn lower() -> NormalizeFn {
        std::sync::Arc::new(|value: &str, _input| Some(value.to_lowercase()))
    }

    #[test]
    fn standalone_builders_match_ts_shapes() {
        assert_eq!(read_only_permission(None), Permission::new(Action::Read));
        assert_eq!(
            read_only_permission(Some(PermissionResource::Package { package_name: "p".into() })),
            Permission {
                action: Action::Read,
                repository_name: None,
                resource: Some(PermissionResource::Package { package_name: "p".into() })
            }
        );
        assert_eq!(write_permission(None), Permission::new(Action::Write));
        assert_eq!(
            delete_permission(Some("acme/repo"), None),
            Permission {
                action: Action::Delete,
                repository_name: Some("acme/repo".into()),
                resource: None
            }
        );
        assert_eq!(
            delete_permission(None, Some(PermissionResource::Package { package_name: "p".into() })),
            Permission {
                action: Action::Delete,
                repository_name: None,
                resource: Some(PermissionResource::Package { package_name: "p".into() })
            }
        );
        assert_eq!(
            route_permission(Action::Write, Some("acme/repo"), None),
            Permission {
                action: Action::Write,
                repository_name: Some("acme/repo".into()),
                resource: None
            }
        );
        assert_eq!(
            package_permission(Action::Read, "left-pad", Some("acme/repo")),
            Permission {
                action: Action::Read,
                repository_name: Some("acme/repo".into()),
                resource: Some(PermissionResource::Package { package_name: "left-pad".into() })
            }
        );
        assert_eq!(
            artifact_permission(Action::Write, "sha256:a", Some("acme/repo"), Some("left-pad")),
            Permission {
                action: Action::Write,
                repository_name: Some("acme/repo".into()),
                resource: Some(PermissionResource::Artifact {
                    artifact_ref: "sha256:a".into(),
                    package_name: Some("left-pad".into())
                })
            }
        );
    }

    #[test]
    fn read_write_maps_get_head_to_read_and_rest_to_write() {
        assert_eq!(read_write_permission(&Method::GET), Permission::new(Action::Read));
        assert_eq!(read_write_permission(&Method::HEAD), Permission::new(Action::Read));
        assert_eq!(read_write_permission(&Method::PUT), Permission::new(Action::Write));
        assert_eq!(read_write_permission(&Method::DELETE), Permission::new(Action::Write));
    }

    #[test]
    fn resource_ref_projection_carries_repo_and_kind() {
        let p = package_permission(Action::Read, "left-pad", Some("acme/repo"));
        let r = p.to_resource_ref(None);
        assert_eq!(r.r#type, types::ResourceType::Package);
        assert_eq!(r.repository_name.as_deref(), Some("acme/repo"));
        assert_eq!(r.package_name.as_deref(), Some("left-pad"));

        // No explicit repository name → falls back to caller-provided default.
        let bare = Permission::new(Action::Read);
        let r = bare.to_resource_ref(Some("fallback/repo"));
        assert_eq!(r.r#type, types::ResourceType::Repository);
        assert_eq!(r.repository_name.as_deref(), Some("fallback/repo"));

        let art = artifact_permission(Action::Write, "sha256:a", None, Some("left-pad"));
        let r = art.to_resource_ref(Some("fb"));
        assert_eq!(r.r#type, types::ResourceType::Artifact);
        assert_eq!(r.artifact_ref.as_deref(), Some("sha256:a"));
        assert_eq!(r.repository_name.as_deref(), Some("fb"));
    }

    #[test]
    fn read_write_input_resolver() {
        assert_eq!(read_write_input(&perm_input(Method::GET, &[])), Permission::new(Action::Read));
        assert_eq!(read_write_input(&perm_input(Method::PUT, &[])), Permission::new(Action::Write));
    }

    #[test]
    fn package_param_falls_back_when_missing_or_normalized_away() {
        let resolver = package_param_resolver("pkg", PackageParamOptions::default());
        assert_eq!(resolver(&perm_input(Method::GET, &[])), Permission::new(Action::Read));
        assert_eq!(
            resolver(&perm_input(Method::GET, &[("pkg", "left-pad")])),
            package_permission(Action::Read, "left-pad", None)
        );

        let dropped = package_param_resolver(
            "pkg",
            PackageParamOptions { normalize: Some(normalize_none()), ..Default::default() },
        );
        assert_eq!(
            dropped(&perm_input(Method::GET, &[("pkg", "x")])),
            Permission::new(Action::Read)
        );

        let with_repo = package_param_resolver(
            "pkg",
            PackageParamOptions {
                repository_name: Some(std::sync::Arc::new(|_input: &PermissionInput| {
                    Some("acme/repo".to_string())
                })),
                ..Default::default()
            },
        );
        assert_eq!(
            with_repo(&perm_input(Method::PUT, &[("pkg", "left-pad")])),
            package_permission(Action::Write, "left-pad", Some("acme/repo"))
        );
    }

    #[test]
    fn artifact_param_resolves_refs_packages_and_fallbacks() {
        let resolver = artifact_param_resolver(
            "ref",
            ArtifactParamOptions { package_param: Some("pkg"), ..Default::default() },
        );
        assert_eq!(resolver(&perm_input(Method::GET, &[])), Permission::new(Action::Read));
        assert_eq!(
            resolver(&perm_input(Method::PUT, &[("ref", "sha256:a"), ("pkg", "left-pad")])),
            artifact_permission(Action::Write, "sha256:a", None, Some("left-pad"))
        );

        let dropped = artifact_param_resolver(
            "ref",
            ArtifactParamOptions { normalize: Some(normalize_none()), ..Default::default() },
        );
        assert_eq!(
            dropped(&perm_input(Method::GET, &[("ref", "x")])),
            Permission::new(Action::Read)
        );

        let transformed = artifact_param_resolver(
            "ref",
            ArtifactParamOptions {
                artifact_ref: Some(std::sync::Arc::new(|value: &str, _input: &PermissionInput| {
                    Some(format!("oci:{value}"))
                })),
                package_name: Some(std::sync::Arc::new(|_input: &PermissionInput| {
                    Some("explicit-pkg".to_string())
                })),
                repository_name: Some(std::sync::Arc::new(|_input: &PermissionInput| {
                    Some("acme/repo".to_string())
                })),
                ..Default::default()
            },
        );
        assert_eq!(
            transformed(&perm_input(Method::GET, &[("ref", "manifest")])),
            artifact_permission(
                Action::Read,
                "oci:manifest",
                Some("acme/repo"),
                Some("explicit-pkg")
            )
        );
    }

    #[test]
    fn by_params_first_matching_rule_wins_with_method_action() {
        let resolver = by_params(vec![
            package_rule(PackageRuleOptions { param: "crate", base: Default::default() }),
            artifact_rule(ArtifactRuleOptions { param: "path", base: Default::default() }),
        ]);
        // First rule's param present wins even though the second would also
        // match; DELETE takes the write-side action.
        assert_eq!(
            resolver.resolve(&perm_input(Method::DELETE, &[("crate", "serde"), ("path", "p")])),
            package_permission(Action::Write, "serde", None)
        );
        // Only the second rule's param is present.
        assert_eq!(
            resolver.resolve(&perm_input(Method::GET, &[("path", "a/b.txt")])),
            artifact_permission(Action::Read, "a/b.txt", None, None)
        );
    }

    #[test]
    fn by_params_falls_through_to_bare_read_write() {
        let resolver = by_params(vec![package_rule(PackageRuleOptions {
            param: "crate",
            base: Default::default(),
        })]);
        assert_eq!(resolver.resolve(&perm_input(Method::GET, &[])), Permission::new(Action::Read));
        assert_eq!(resolver.resolve(&perm_input(Method::PUT, &[])), Permission::new(Action::Write));
    }

    #[test]
    fn rejected_normalize_is_skipped_so_later_rule_matches() {
        let resolver = by_params(vec![
            package_rule(PackageRuleOptions {
                param: "path",
                base: PackageParamOptions {
                    normalize: Some(normalize_none()),
                    ..Default::default()
                },
            }),
            artifact_rule(ArtifactRuleOptions { param: "path", base: Default::default() }),
        ]);
        assert_eq!(
            resolver.resolve(&perm_input(Method::GET, &[("path", "com/example/file.jar")])),
            artifact_permission(Action::Read, "com/example/file.jar", None, None)
        );
    }

    #[test]
    fn package_and_artifact_rules_honor_options() {
        let pkg_rule = package_rule(PackageRuleOptions {
            param: "pkg",
            base: PackageParamOptions {
                normalize: Some(lower()),
                repository_name: Some(std::sync::Arc::new(|_input: &PermissionInput| {
                    Some("acme/repo".to_string())
                })),
            },
        });
        assert_eq!(
            pkg_rule(&perm_input(Method::PUT, &[("pkg", "Left-Pad")])).unwrap(),
            package_permission(Action::Write, "left-pad", Some("acme/repo"))
        );
        assert!(pkg_rule(&perm_input(Method::GET, &[])).is_none());

        let art_rule = artifact_rule(ArtifactRuleOptions {
            param: "ref",
            base: ArtifactParamOptions {
                package_param: Some("pkg"),
                artifact_ref: Some(std::sync::Arc::new(|value: &str, _input: &PermissionInput| {
                    Some(format!("oci:{value}"))
                })),
                ..Default::default()
            },
        });
        assert_eq!(
            art_rule(&perm_input(Method::GET, &[("ref", "manifest"), ("pkg", "left-pad")]))
                .unwrap(),
            artifact_permission(Action::Read, "oci:manifest", None, Some("left-pad"))
        );
    }

    #[test]
    fn resolve_action_adapts_route_matches() {
        let entry = RouteEntry::with_flags(Method::GET, "/:pkg+", "h", RouteFlags::none());
        let compiled = crate::routes::compile_route(entry);
        let owned = RouteMatch {
            entry: compiled.entry.clone(),
            params: vec![("pkg".to_string(), "serde".to_string())],
            path: "/serde".to_string(),
        };
        let resolver = by_params(vec![package_rule(PackageRuleOptions {
            param: "pkg",
            base: Default::default(),
        })]);
        assert_eq!(
            resolver.resolve_action(&Method::GET, &owned),
            package_permission(Action::Read, "serde", None)
        );
    }

    #[test]
    fn permission_serializes_camel_case() {
        let p = package_permission(Action::Read, "left-pad", Some("acme/repo"));
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["action"], "read");
        assert_eq!(json["repositoryName"], "acme/repo");
        assert_eq!(json["resource"]["type"], "package");
        assert_eq!(json["resource"]["packageName"], "left-pad");
    }
}
