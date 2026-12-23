# Development and CI object storage

The upstream MinIO server/client images are no longer publicly pullable from Docker Hub or Quay. These fixtures compile the official archived source revisions with a maintained Go toolchain instead. Both source revisions and the multi-architecture builder/runtime image digests are pinned in `Dockerfile`; upstream license files and source/revision labels are included in each output.

The root development Compose file and the isolated harness Compose file build the `server` and `client` targets. Existing service names, ports, data volumes, bucket initialization and private-access policy are retained. No production storage configuration or hosted data is changed, and these images are not published.

```sh
docker compose -p buzz-harness -f docker-compose.harness.yml build minio minio-init
docker compose -p buzz-harness -f docker-compose.harness.yml up -d postgres redis minio minio-init
```

The source revisions build successfully with Go 1.27.5 on macOS arm64. A temporary isolated server/client check verifies health, authenticated put/get with matching bytes, denial of anonymous object reads, and cleanup. Linux container compatibility and the relay/browser integration paths remain covered by GitHub CI.

This restores an existing test dependency; it does not turn the archived upstream server into a supported production service. A future replacement should preserve S3 integration coverage and private-access assertions.
