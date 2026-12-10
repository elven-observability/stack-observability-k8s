# Elven pod admission

Small Kubernetes Pod admission server for installers that generate reviewed plans.
The server loads the plan and serving keypair from read-only mounts. It verifies the
target namespace and ReplicaSet owner, then applies the runtime-specific
payload only to the matching container and image. An unreviewed runtime, version,
or application change does not receive the previous payload. The component
does not own Kubernetes CRDs or install application SDKs by itself.

The admission engine accepts explicit runtime recipes; that is not a claim that
every runtime/ABI has been qualified. The consuming distribution supplies its
validated profiles, least-privilege RBAC, TLS certificate, webhook configuration
and post-Collector acceptance.

The dedicated workflow uses protected tags of the form `v1.x.y-admission.1`.
An ordinary PR only builds and scans the candidate; publication requires the
existing Elven release approval. Downstream consumers pin the resulting OCI digest
and verify the Sigstore receipt before testing or shipping a bundle.
