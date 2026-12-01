//! Helpers shared by the Docker tests: a pinned minimal image and a backend.

#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::collections::HashMap;

use bollard::Docker;
use bollard::query_parameters::{
    CreateImageOptionsBuilder, ListContainersOptionsBuilder, RemoveImageOptionsBuilder,
};
use futures_util::StreamExt;
use probative_core::{PocBundle, Sha256};
use probative_sandbox::docker::DockerHost;
use probative_sandbox::{BuiltImage, DockerBackend, ExecSpec, ImageDigest, RunImage};

/// busybox 1.37.0, linux/amd64.
pub const BUSYBOX: &str =
    "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

pub fn docker() -> Docker {
    let socket = std::env::var("DOCKER_HOST")
        .ok()
        .and_then(|h| h.strip_prefix("unix://").map(str::to_owned))
        .unwrap_or_else(|| "/var/run/docker.sock".to_owned());
    Docker::connect_with_unix(&socket, 120, bollard::API_DEFAULT_VERSION).unwrap()
}

pub async fn busybox() -> BuiltImage {
    let docker = docker();
    if docker.inspect_image(BUSYBOX).await.is_err() {
        let options = CreateImageOptionsBuilder::new()
            .from_image(BUSYBOX)
            .platform("linux/amd64")
            .build();
        let mut pull = docker.create_image(Some(options), None, None);
        while let Some(progress) = pull.next().await {
            progress.unwrap();
        }
    }
    let id = docker.inspect_image(BUSYBOX).await.unwrap().id.unwrap();
    BuiltImage {
        digest: ImageDigest::new(id).unwrap(),
        repo_dir: None,
    }
}

pub fn backend() -> DockerBackend {
    DockerBackend::new(&DockerHost::connect().unwrap())
}

pub fn poc(bytes: &[u8]) -> PocBundle {
    PocBundle {
        file_name: "crash".into(),
        bytes: bytes.to_vec(),
        sha256: Sha256::of(bytes),
    }
}

pub fn sh(script: &str) -> ExecSpec {
    ExecSpec::new(vec!["/bin/sh".into(), "-c".into(), script.into()], None).unwrap()
}

pub async fn remove_image(image: &RunImage) {
    let options = RemoveImageOptionsBuilder::new().force(true).build();
    let _ = docker()
        .remove_image(image.digest.as_str(), Some(options), None)
        .await;
}

pub async fn containers_of(image: &RunImage) -> usize {
    let filters = HashMap::from([("ancestor", vec![image.digest.as_str()])]);
    let options = ListContainersOptionsBuilder::new()
        .all(true)
        .filters(&filters)
        .build();
    docker().list_containers(Some(options)).await.unwrap().len()
}

/// Whether the daemon still answers: the host was not affected.
pub async fn daemon_is_healthy() -> bool {
    docker().ping().await.is_ok()
}
