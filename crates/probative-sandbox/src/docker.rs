//! Connection to the local Docker daemon, and the facts about it that
//! `probative doctor` checks.
//!
//! Probative only talks to Docker over a local Unix socket: the default
//! `/var/run/docker.sock`, or the `unix://` path in `DOCKER_HOST` (Colima and
//! rootless Docker expose their own socket). A `DOCKER_HOST` with any other
//! scheme is refused rather than silently replaced by the default socket, so
//! Probative never talks to a different daemon than the operator expects.

use bollard::errors::Error as BollardError;
use bollard::{API_DEFAULT_VERSION, Docker};

/// The socket used when `DOCKER_HOST` is not set.
pub const DEFAULT_SOCKET: &str = "/var/run/docker.sock";
/// Timeout of each Docker API request, in seconds.
const REQUEST_TIMEOUT_SECONDS: u64 = 120;

/// Why talking to Docker failed.
#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    /// `DOCKER_HOST` is set to something other than a Unix socket.
    #[error(
        "DOCKER_HOST={0:?} is not a Unix socket; Probative only talks to a local Docker daemon through unix:///path"
    )]
    NotUnixSocket(String),
    /// The socket is missing or the daemon does not answer.
    #[error("cannot connect to Docker at {socket}: {source}")]
    Connect {
        /// The socket path.
        socket: String,
        /// The underlying error.
        #[source]
        source: BollardError,
    },
    /// The daemon answered a request with an error.
    #[error("Docker request failed: {0}")]
    Api(#[source] BollardError),
}

/// The socket to use for a given `DOCKER_HOST` value.
pub fn socket_path(docker_host: Option<&str>) -> Result<String, DockerError> {
    match docker_host.filter(|host| !host.is_empty()) {
        None => Ok(DEFAULT_SOCKET.to_owned()),
        Some(host) => match host.strip_prefix("unix://") {
            Some(path) if !path.is_empty() => Ok(path.to_owned()),
            _ => Err(DockerError::NotUnixSocket(host.chars().take(200).collect())),
        },
    }
}

/// What the Docker daemon reports about itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostFacts {
    /// The socket Probative connected to.
    pub socket: String,
    /// Docker Engine version, for example `27.3.1`.
    pub server_version: Option<String>,
    /// Docker API version.
    pub api_version: Option<String>,
    /// The daemon's operating system, for example `Ubuntu 24.04 LTS`.
    pub operating_system: Option<String>,
    /// The kind of containers the daemon runs: `linux` or `windows`.
    pub os_type: Option<String>,
    /// The daemon's architecture as Docker reports it, for example `x86_64`.
    pub architecture: Option<String>,
    /// CPUs available to containers.
    pub cpus: Option<u64>,
    /// Memory available to containers, in bytes.
    pub memory_bytes: Option<u64>,
    /// Security options, for example `name=seccomp,profile=builtin`.
    pub security_options: Vec<String>,
}

impl HostFacts {
    /// Whether the daemon runs x86_64 containers.
    pub fn is_x86_64(&self) -> bool {
        matches!(self.architecture.as_deref(), Some("x86_64" | "amd64"))
    }

    /// The seccomp profile, if seccomp is enabled: `builtin`, `default` or
    /// `unconfined`.
    pub fn seccomp_profile(&self) -> Option<&str> {
        self.security_options.iter().find_map(|option| {
            let mut parts = option.split(',');
            if parts.next() != Some("name=seccomp") {
                return None;
            }
            Some(
                parts
                    .find_map(|part| part.strip_prefix("profile="))
                    .unwrap_or("default"),
            )
        })
    }

    /// Whether the daemon runs in rootless mode.
    pub fn is_rootless(&self) -> bool {
        self.security_options
            .iter()
            .any(|option| option.split(',').next() == Some("name=rootless"))
    }
}

/// Whether an image is present on the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageStatus {
    /// The image is present, with this id.
    Present {
        /// The image id (`sha256:…`).
        id: String,
    },
    /// The image is not present.
    Missing,
}

/// A connection to the local Docker daemon.
#[derive(Debug, Clone)]
pub struct DockerHost {
    docker: Docker,
    socket: String,
}

impl DockerHost {
    /// Connects to the socket given by `DOCKER_HOST`, or the default one.
    pub fn connect() -> Result<Self, DockerError> {
        let host = std::env::var("DOCKER_HOST").ok();
        Self::connect_to(host.as_deref())
    }

    /// Connects to the socket given by a `DOCKER_HOST` value.
    ///
    /// Only checks that the socket exists; [`DockerHost::facts`] is the first
    /// request to the daemon.
    pub fn connect_to(docker_host: Option<&str>) -> Result<Self, DockerError> {
        let socket = socket_path(docker_host)?;
        let docker =
            Docker::connect_with_unix(&socket, REQUEST_TIMEOUT_SECONDS, API_DEFAULT_VERSION)
                .map_err(|source| DockerError::Connect {
                    socket: socket.clone(),
                    source,
                })?;
        Ok(Self { docker, socket })
    }

    /// The socket path.
    pub fn socket(&self) -> &str {
        &self.socket
    }

    /// The underlying client, for the Docker backend.
    pub(crate) fn client(&self) -> &Docker {
        &self.docker
    }

    /// Pings the daemon and collects its version and system information.
    pub async fn facts(&self) -> Result<HostFacts, DockerError> {
        self.docker
            .ping()
            .await
            .map_err(|source| DockerError::Connect {
                socket: self.socket.clone(),
                source,
            })?;
        let version = self.docker.version().await.map_err(DockerError::Api)?;
        let info = self.docker.info().await.map_err(DockerError::Api)?;
        let non_negative = |value: Option<i64>| value.and_then(|v| u64::try_from(v).ok());
        Ok(HostFacts {
            socket: self.socket.clone(),
            server_version: info.server_version.or(version.version),
            api_version: version.api_version,
            operating_system: info.operating_system,
            os_type: info.os_type,
            architecture: info.architecture,
            cpus: non_negative(info.ncpu),
            memory_bytes: non_negative(info.mem_total),
            security_options: info.security_options.unwrap_or_default(),
        })
    }

    /// Whether `reference` is present on the daemon. Never pulls it.
    pub async fn image_status(&self, reference: &str) -> Result<ImageStatus, DockerError> {
        match self.docker.inspect_image(reference).await {
            Ok(image) => Ok(ImageStatus::Present {
                id: image.id.unwrap_or_default(),
            }),
            Err(BollardError::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(ImageStatus::Missing),
            Err(e) => Err(DockerError::Api(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unix_sockets_are_accepted() {
        assert_eq!(socket_path(None).unwrap(), DEFAULT_SOCKET);
        assert_eq!(socket_path(Some("")).unwrap(), DEFAULT_SOCKET);
        assert_eq!(
            socket_path(Some("unix:///Users/alice/.colima/default/docker.sock")).unwrap(),
            "/Users/alice/.colima/default/docker.sock"
        );
        for host in [
            "tcp://127.0.0.1:2375",
            "http://localhost:2375",
            "ssh://user@host",
            "unix://",
            "/var/run/docker.sock",
        ] {
            assert!(
                matches!(socket_path(Some(host)), Err(DockerError::NotUnixSocket(_))),
                "{host}"
            );
        }
    }

    #[test]
    fn a_missing_socket_is_a_connection_error() {
        let err =
            DockerHost::connect_to(Some("unix:///nonexistent/probative/docker.sock")).unwrap_err();
        assert!(matches!(err, DockerError::Connect { .. }), "{err}");
    }

    #[test]
    fn security_options_are_read() {
        let facts = HostFacts {
            security_options: vec![
                "name=seccomp,profile=builtin".into(),
                "name=rootless".into(),
                "name=cgroupns".into(),
            ],
            architecture: Some("x86_64".into()),
            ..HostFacts::default()
        };
        assert_eq!(facts.seccomp_profile(), Some("builtin"));
        assert!(facts.is_rootless());
        assert!(facts.is_x86_64());

        let bare = HostFacts {
            security_options: vec!["name=seccomp".into()],
            architecture: Some("aarch64".into()),
            ..HostFacts::default()
        };
        assert_eq!(bare.seccomp_profile(), Some("default"));
        assert!(!bare.is_rootless());
        assert!(!bare.is_x86_64());
        assert_eq!(HostFacts::default().seccomp_profile(), None);
    }

    /// Needs a running Docker daemon: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "needs Docker"]
    async fn the_local_daemon_reports_its_facts() {
        let host = DockerHost::connect().unwrap();
        let facts = host.facts().await.unwrap();
        assert!(facts.server_version.is_some());
        assert!(facts.architecture.is_some());
        assert_eq!(
            host.image_status("probative-test/does-not-exist@sha256:0000000000000000000000000000000000000000000000000000000000000000")
                .await
                .unwrap(),
            ImageStatus::Missing
        );
    }
}
