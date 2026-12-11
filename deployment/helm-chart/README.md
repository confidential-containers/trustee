# Trustee Helm Chart

Helm chart for [Confidential Containers](https://github.com/confidential-containers) **Trustee** on Kubernetes: **KBS**, **gRPC AS**, and **RVPS**, with optional bundled **PostgreSQL** ([Bitnami chart](https://artifacthub.io/packages/helm/bitnami/postgresql)) and **Valkey** ([Bitnami chart](https://artifacthub.io/packages/helm/bitnami/valkey), a Redis-protocol store for KBS sessions). KBS is wired to remote **`coco_as_grpc`** Attestation Service.

## Install

**Requirements**: Kubernetes 1.19+, Helm 3. If bundled Postgres is needed (when **`storageBackend.type: Postgres`** or **`sessionStorageType: Postgres`**), the Bitnami subchart uses PVC-backed storage, so your cluster must provide a usable **StorageClass** (or you must bind an existing claim).

From the **repository root**:

```bash
helm dependency update ./deployment/helm-chart

helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace
```

Wait for workloads, then port-forward KBS (default HTTP **8080**). The internal ClusterIP Service is **`<Helm fullname>-kbs`** (with the install command below, **`trustee-kbs`**):

```bash
kubectl get pods -n coco-trustee -w
kubectl port-forward -n coco-trustee svc/trustee-kbs 8080:8080
```

Uninstall the release:

```bash
helm uninstall trustee -n coco-trustee
```

> [!NOTE]
> When `secrets.useEphemeralGeneratedKeys` is `true` (default), a **post-delete** Helm hook removes the release-scoped `*-bootstrap-user-keys` Secret automatically.

### Image versions

By default the **KBS**, **AS** and **RVPS** images use the tag `v<appVersion>` from `Chart.yaml` (for example `v0.23.0`), so the deployed images follow the chart release. Set `kbs.image.tag`, `as.image.tag` or `rvps.image.tag` to use a different tag.

To pin an image to an immutable digest, set `<component>.image.digest`. The image is then pulled by digest. A `tag` set alongside it is kept in the reference for readability only:

```bash
helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  --set kbs.image.digest=sha256:<64 hex chars> \
  --set as.image.digest=sha256:<64 hex chars> \
  --set rvps.image.digest=sha256:<64 hex chars>
```

A digest not matching `sha256:<64 lowercase hex chars>` makes the install fail.

## Typical scenarios

### Default: LocalFs storage

Same as **Install** above. If neither **`storageBackend.type`** nor **`sessionStorageType`** is **`Postgres`**, the chart does not deploy bundled Postgres; components use the default **`storageBackend`** (e.g. **LocalFs**).

### PostgreSQL as storage backend + in-memory KBS sessions

```bash
helm dependency update ./deployment/helm-chart

helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  -f ./deployment/helm-chart/scenarios/postgres-backend.yaml
```

This enables the **Bitnami PostgreSQL** subchart (`postgresql.enabled: true`) and sets **`storageBackend.type: Postgres`**. KBS sessions stay in memory (`sessionStorageType: Memory`). Demo credentials default to `trustee` / `trustee` / `trustee` (override via `postgresql.auth.*`).

### External PostgreSQL

When an external Postgres service is used, set **`storageBackend.postgres.mode=external`**, pre-create a Secret with a **`POSTGRES_URL`** key, and point the chart at it:

```bash
kubectl create secret generic trustee-external-postgres -n coco-trustee \
  --from-literal=POSTGRES_URL='postgresql://user:password@postgres.example.com:5432/trustee?sslmode=require'

helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  --set storageBackend.type=Postgres \
  --set storageBackend.postgres.mode=external \
  --set storageBackend.postgres.external.existingSecretName=trustee-external-postgres \
  --set storageBackend.postgres.external.existingSecretKey=POSTGRES_URL
```

When `storageBackend.postgres.mode=external`, the chart does **NOT** deploy the Bitnami subchart (`postgresql.enabled` stays `false`), even if Postgres is required by `storageBackend.type` or `sessionStorageType`.

### Valkey (Redis protocol) for KBS sessions

The KBS **`Redis`** session backend speaks the Redis wire protocol. The chart bundles **Valkey** (BSD-licensed) instead of Redis, whose license is no longer OSI-approved; any Redis-protocol-compatible service works. Storing sessions outside the KBS Pod allows running several KBS replicas.

```bash
helm dependency update ./deployment/helm-chart

helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  -f ./deployment/helm-chart/scenarios/valkey-sessions.yaml
```

This enables the **Bitnami Valkey** subchart (`valkey.enabled: true`) and sets **`sessionStorageType: Redis`**. The chart writes the connection URL into a release-scoped Secret and injects it into KBS as **`REDIS_URL`**. The demo password defaults to `trustee` (override via `valkey.auth.password`). Sessions are short-lived, so the bundled Valkey runs `standalone` without a PVC by default (`valkey.primary.persistence.enabled: false`).

The default Valkey image is pulled from **docker.io**, where anonymous pulls are rate-limited. Override the image source to use a private mirror:

```bash
helm upgrade --install trustee ./deployment/helm-chart ... \
  -f ./deployment/helm-chart/scenarios/valkey-sessions.yaml \
  --set valkey.image.registry=mirror.example.com \
  --set valkey.image.repository=bitnami/valkey \
  --set valkey.image.tag=9.1.0
```

(A chart-wide `global.imageRegistry` is also honored by the Bitnami subcharts.)

### External Redis-compatible service

When an external Redis-compatible service is used, set **`storageBackend.redis.mode=external`**, pre-create a Secret with the connection URL, and point the chart at it:

```bash
kubectl create secret generic trustee-external-redis -n coco-trustee \
  --from-literal=REDIS_URL='redis://:password@redis.example.com:6379'

helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  --set sessionStorageType=Redis \
  --set storageBackend.redis.mode=external \
  --set storageBackend.redis.external.existingSecretName=trustee-external-redis \
  --set storageBackend.redis.external.existingSecretKey=REDIS_URL
```

When `storageBackend.redis.mode=external`, the chart does **NOT** deploy the Valkey subchart (`valkey.enabled` stays `false`).

### Bring your own keys (BYOK)

Key material is controlled only by **`secrets.useEphemeralGeneratedKeys`**:

- **`true` (default):** a Helm **pre-install / pre-upgrade hook** Job generates ephemeral demo keys into a release-scoped Secret (name ends with **`bootstrap-user-keys`**). **`helm uninstall`** runs a **post-delete** hook that removes that Secret.
- **`false`:** you must **pre-create** a Kubernetes **`Secret`** in the target namespace, then set **`secrets.existingSecretName`** to that name. The bootstrap hook is **not** rendered.

When ephemeral generation is enabled, the hook uses:

- an `initContainer` (OpenSSL image) to generate keys into an `emptyDir`
- a `quay.io/kata-containers/kubectl` container to create the Secret from generated files

Both images are overridable via `bootstrapUserKeysJob.keygenImage.*` and `bootstrapUserKeysJob.kubectlImage.*`.

When ephemeral generation is disabled, the Secret must define these **data keys** (values are PEM text or base64-encoded PEM, same as any `kubectl create secret generic --from-file=...`):

| Secret key | Role |
|------------|------|
| **`KBS_ADMIN_PRIVATE_KEY`** / **`KBS_ADMIN_PUBKEY`** | KBS admin API Ed25519 keypair (used to sign admin JWTs). |
| **`KBS_ADMIN_TOKEN`** | Pre-signed admin bearer JWT for `kbs-client --admin-token-file` (generated by the bootstrap hook when ephemeral keys are enabled). |
| **`AS_TOKEN_SIGNING_PRIVATE_KEY`** | Attestation Service: sign attestation tokens. |
| **`AS_TOKEN_VERIFICATION_PUBLIC_KEY_CERT_CHAIN`** | AS: `x5c` / cert chain; KBS: trust anchor for token verification. |

The chart mounts that Secret on KBS and gRPC AS and **maps** those keys to in-container paths **`private.key`**, **`public.pub`**, **`token.key`**, **`token-cert-chain.pem`** under **`/opt/confidential-containers/kbs/user-keys`**.

Example (create Secret, then install):

```bash
kubectl create secret generic trustee-byok-keys -n coco-trustee \
  --from-file=KBS_ADMIN_PRIVATE_KEY=./admin.key.pem \
  --from-file=KBS_ADMIN_PUBKEY=./admin.pub.pem \
  --from-file=AS_TOKEN_SIGNING_PRIVATE_KEY=./token.key.pem \
  --from-file=AS_TOKEN_VERIFICATION_PUBLIC_KEY_CERT_CHAIN=./token-chain.pem

helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  --set secrets.useEphemeralGeneratedKeys=false \
  --set secrets.existingSecretName=trustee-byok-keys
```

Or use **`scenarios/bring-your-own-keys.yaml`** (adjust Secret name / file paths in the comments there).

### Native KBS HTTPS

The default KBS listener uses plaintext HTTP. For a KBS endpoint that clients or
confidential guests reach directly, enable native HTTPS and provide an existing
Secret containing the endpoint private key and certificate chain. The chart does
not generate this identity material because its certificate SAN must match the
address used by KBS clients.

```bash
kubectl create namespace coco-trustee
kubectl create secret tls trustee-kbs-tls \
  --namespace coco-trustee \
  --key ./kbs.key \
  --cert ./kbs.crt

helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee \
  -f ./deployment/helm-chart/scenarios/native-tls.yaml
```

With `kbs.tls.enabled=true`, the chart leaves `insecure_http` at its secure
default (`false`), mounts the standard `tls.key` and `tls.crt` data keys from the
selected Kubernetes TLS Secret, and changes the KBS health probes to HTTPS.

KBS does not reload endpoint identity material dynamically, so restart the KBS
Deployment after replacing the TLS Secret contents.

Ingress TLS termination is a separate mode: leave native KBS TLS disabled and
configure `ingress.tls` when the Ingress controller should serve HTTPS and
forward plaintext HTTP to KBS. Do not combine native KBS TLS with Ingress unless
the chosen Ingress controller is explicitly configured to use HTTPS for its
backend connection.

### Per-client rate limiting

KBS expects per-client rate limiting on the proxy in front of it; see
[Rate Limiting](../../kbs/docs/rate-limiting.md) for why. With this chart,
configure the limit on the Ingress controller and pass any annotations it needs
through `ingress.annotations`. Neither the Ingress API nor Gateway API expresses
rate limiting, so follow the controller's own documentation. The chart routes
the whole KBS API through one Ingress rule, so such a limit covers every
`/kbs/v0` path, and the KBS side needs no configuration.

### IBM Secure Execution (s390x)

On **s390x**, the **IBM Secure Execution (SE)** verifier needs attestation materials at runtime. Because KBS talks to a **remote `coco_as_grpc` AS**, the verifier runs inside the **AS Pod**, so these materials must be mounted on **AS**, not KBS. (This differs from the builtin-AS kustomize overlay in `kbs/config/kubernetes/overlays/ibm-se`, which mounts them on KBS.)

The verifier reads materials from fixed paths under **`/run/confidential-containers/ibmse/`** (overridable via `SE_*` env vars; see `deps/verifier/src/se/README.md`). The chart mounts them from a **local node path** via a PersistentVolume / PersistentVolumeClaim — set **`as.verifier.se.credsDir`** to the directory on the node that contains the materials (equivalent to `IBM_SE_CREDS_DIR` used in the kustomize overlay), and **`as.verifier.se.nodeName`** to the name of that node.  The chart then creates a `local`-type PV + PVC and mounts the whole directory at `/run/confidential-containers/ibmse/` on the AS Pod.

| Material | Expected path under `credsDir` | Notes |
|----------|-------------------------------|-------|
| RSA measurement key pair | `rsa/encrypt_key.{pem,pub}` | Private key is **sensitive** — restrict node access. |
| Signing / intermediate certs | `certs/` | **Directory**; all files are read. |
| CRLs | `crls/` | **Directory**; all files are read. |
| Host Key Documents (HKD) | `hkds/` | **Directory**; all files are read. |
| SE image header | `hdr/hdr.bin` | Binary file. |
| Root CA (optional) | `root_ca.crt` | Single file. |

Set **`CERTS_OFFLINE_VERIFICATION=true`** (via `as.extraEnvVars`) to verify the HKD certificate chain offline. Do **not** set `SE_SKIP_CERTS_VERIFICATION=true` outside development — it disables HKD certificate chain verification.

```bash
# 1. Place all materials under a directory on the target s390x node, e.g.:
#    $IBM_SE_CREDS_DIR/{rsa/,certs/,crls/,hkds/,hdr/hdr.bin}
#    See deps/verifier/src/se/README.md for how to obtain the materials.

# 2. Install, pointing the chart at the node and directory:
helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  -f ./deployment/helm-chart/scenarios/ibm-se.yaml \
  --set as.verifier.se.credsDir=$IBM_SE_CREDS_DIR \
  --set as.verifier.se.nodeName=<your-s390x-node-name>
```

Use an **s390x** AS image built with the `se-verifier` feature (`as.image.repository` / `as.image.tag`). See **`scenarios/ibm-se.yaml`** for the full override. Set the SE attestation policy afterwards as documented in `deps/verifier/src/se/README.md`.

### AMD SEV-SNP offline VCEK store

The **SNP** verifier needs a **VCEK** certificate to validate an attestation report. By default it fetches one from **AMD KDS**, which requires outbound connectivity from the AS Pod. Air-gapped clusters can instead stage the certificates on the node and have the verifier read them locally.

Set **`as.verifier.snp.kdsStoreHostPath`** to the directory on the node that holds the store, **`as.verifier.snp.nodeName`** to the name of that node, and add an **`OfflineStore`** entry to **`as.verifier.snp.vcekSources`**. The chart then creates a `local`-type PV + PVC and mounts the directory at `/opt/confidential-containers/attestation-service/kds-store` on the AS Pod. The three values are required together: rendering fails if the store is mounted without an `OfflineStore` source, or an `OfflineStore` source is configured without the mount, so a misconfiguration cannot silently fall back to KDS.

```bash
# 1. Place the certificates under a directory on the target SNP node, laid out as
#    $KDS_STORE/vcek/{hwid}/{tcb_prefix}_vcek.der  (preferred)
#    $KDS_STORE/vcek/{hwid}/vcek.der               (fallback)

# 2. Install, pointing the chart at the node and directory:
helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  --set as.verifier.snp.kdsStoreHostPath=$KDS_STORE \
  --set as.verifier.snp.nodeName=<your-snp-node-name> \
  --set 'as.verifier.snp.vcekSources[0].type=OfflineStore'
```

Sources are tried in the order given, so appending `--set 'as.verifier.snp.vcekSources[1].type=KDS'` keeps AMD KDS as a fallback for certificates that are missing locally. See [the AMD offline certificate cache guide](../../attestation-service/docs/amd-offline-certificate-cache.md) for how to build the `vcek/` directory and when it has to be refreshed.

### Offline DCAP collateral from a Secret

Create a Secret whose key contains the JSON file produced by the
[Intel PCS Client Tool](https://github.com/intel/confidential-computing.tee.dcap/tree/main/tools/PcsClientTool):

```bash
kubectl create secret generic dcap-collateral \
  -n coco-trustee \
  --from-file=collateral.json=/path/to/collateral.json \
  --dry-run=client -o yaml |
  kubectl apply --server-side -f -
```

> [!NOTE]
> DCAP collateral typically expires in fixed intervals.
> Run the same command with a newly generated JSON file to update the Secret before it expires.

Mount the Secret into the AS container and configure the verifier with an absolute `file://` URL:

```yaml
as:
  verifier:
    dcap:
      collateral_service: file:///run/confidential-containers/dcap/collateral.json
      tcb_update_type: early
  extraVolumes:
    - name: dcap-collateral
      secret:
        secretName: dcap-collateral
  extraVolumeMounts:
    - name: dcap-collateral
      mountPath: /run/confidential-containers/dcap
      readOnly: true
```

> [!NOTE]
> The Secret must exist in the same namespace as the Helm release.

### SPIRE plugin

The **`spire`** KBS plugin delivers SPIFFE X.509-SVIDs to attested guests via an existing SPIRE deployment's Delegated Identity API. It requires a KBS image built with the `spire-plugin` cargo feature, and a cluster that already runs a SPIRE server + agent with the admin (Delegated Identity API) socket enabled and mounted on the host — **this chart does not deploy SPIRE itself**.

The Delegated Identity API is served on a separate admin socket from the regular Workload API socket, so it isn't exposed via the `csi.spiffe.io` CSI driver. Instead it needs the SPIRE agent's admin socket enabled and mounted on the host (`spire-agent.sockets.admin.enabled`/`mountOnHost` in the upstream SPIRE Helm chart), which KBS then mounts via `hostPath` through `kbs.extraVolumes`/`kbs.extraVolumeMounts`. This requires KBS to run on the same node as the SPIRE agent.

```bash
helm upgrade --install trustee ./deployment/helm-chart \
  --namespace coco-trustee --create-namespace \
  -f ./deployment/helm-chart/scenarios/spire.yaml
```

See **`scenarios/spire.yaml`** for the full override and `kbs/docs/plugins/spire.md` for plugin details (endpoints, selector mapping, configuration).

## Testing

**Inspect resources**:

```bash
kubectl get deploy,pods,svc -n coco-trustee
helm status trustee -n coco-trustee
```

**Render-only check** (no install):

```bash
helm dependency update ./deployment/helm-chart

helm template trustee ./deployment/helm-chart \
  -f ./deployment/helm-chart/scenarios/postgres-backend.yaml \
  --namespace coco-trustee > /tmp/trustee-render.yaml
```

If your cluster cannot resolve `*.svc.cluster.local` from Pods, set `dnsHostAliasWorkaround: true` in your override values and then run `helm upgrade` again after Services exist so Helm `lookup` can resolve ClusterIPs.

**kbs-client** (build from the repo: `cargo build -p kbs-client --release`): with ephemeral keys, the hook-created Secret (name ends with **`bootstrap-user-keys`**) includes a pre-signed admin JWT under **`KBS_ADMIN_TOKEN`**. KBS expects `authorization_mode = "AuthenticatedAuthorization"` with a bearer JWT that includes a **`role`** claim matching `[admin.authorization.regex_acl]` (default role **`admin`**).

```bash
kubectl port-forward -n coco-trustee svc/trustee-kbs 8080:8080 &
SECRET=$(kubectl get secrets -n coco-trustee -o name | grep bootstrap-user-keys | head -1 | cut -d/ -f2)
kubectl get secret "$SECRET" -n coco-trustee -o jsonpath='{.data.KBS_ADMIN_TOKEN}' | base64 -d >/tmp/admin-token
kbs-client --url http://127.0.0.1:8080 config --admin-token-file /tmp/admin-token set-resource-policy --allow-all
```

Set a confidential resource (`config` + `--admin-token-file`, then `set-resource`):

```bash
echo 'demo-payload' >/tmp/demo-resource.txt
kbs-client --url http://127.0.0.1:8080 config --admin-token-file /tmp/admin-token set-resource \
  --path my_repo/resource_type/demo --resource-file /tmp/demo-resource.txt
```

Fetch a resource by KBS URI path (`get-resource` is a top-level subcommand; it follows the normal attestation / token flow for your client build and policy):

```bash
kbs-client --url http://127.0.0.1:8080 get-resource --path my_repo/resource_type/demo
```

## Configuration

Default **`values.yaml`** is intentionally small. Fixed on-disk paths for **LocalFs** / **LocalJson** are defined in **`templates/_helpers.tpl`** (not overridable via values). You can still merge extra keys with `-f` / `--set` (Helm merges arbitrary values).

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| as.affinity | object | `{}` | Affinity and anti-affinity scheduling rules for AS Pods. |
| as.extraEnvVars | list | `[]` | Extra environment variables for the AS container (for example `HTTP(S)_PROXY` and `NO_PROXY`). |
| as.extraVolumeMounts | list | `[]` | Extra volume mounts for the AS container. |
| as.extraVolumes | list | `[]` | Extra volumes to attach to the AS Pod. |
| as.image.digest | string | `""` | AS container image digest (`sha256:<hex>`). When set, the image is pinned by digest; `tag` is then optional and informational only. |
| as.image.pullPolicy | string | `"Always"` | AS container image pull policy. |
| as.image.repository | string | `"ghcr.io/confidential-containers/attestation-service"` | AS container image repository. |
| as.image.tag | string | `""` | AS container image tag. Defaults to the chart `appVersion` with a leading `v` when empty. |
| as.imagePullSecrets | list | `[]` | Optional image pull secrets for private registries. |
| as.nodeSelector | object | `{}` | Node label selection constraints for AS Pods. |
| as.podAnnotations | object | `{}` | Extra Pod annotations. |
| as.podSecurityContext | object | `{}` | Pod-level security context overrides. |
| as.replicaCount | int | `1` | Number of Attestation Service Pod replicas. |
| as.resources | object | `{"limits":{"cpu":"4","memory":"4Gi"},"requests":{"cpu":"500m","memory":"1Gi"}}` | Container CPU/memory requests and limits for AS. |
| as.service.loadBalancerAnnotations | object | `{}` | Annotations applied when `as.service.type` is `LoadBalancer`. |
| as.service.port | int | `50004` | AS Service port. |
| as.service.type | string | `"ClusterIP"` | AS Service type (`ClusterIP` or `LoadBalancer`). |
| as.tolerations | list | `[]` | Tolerations for scheduling AS Pods onto tainted nodes. |
| as.verifier.dcap.collateral_service | string | `"https://api.trustedservices.intel.com/sgx/certification/v4/"` | Intel DCAP collateral service URL, or a `file://` URL for offline verification. Required when `as.verifier.dcap` is configured. |
| as.verifier.dcap.tcb_update_type | string | `"early"` | DCAP TCB update type (for example `early`). |
| as.verifier.nvidia.nrasUrl | string | `""` | NRAS base URL when `type` is `NvRemote`. Empty uses `https://nras.attestation.nvidia.com`. |
| as.verifier.nvidia.ocspUrl | string | `""` | OCSP service base URL when `type` is `NvLocal`. Empty uses `https://ocsp.ndis.nvidia.com`. |
| as.verifier.nvidia.rimStorePath | string | `""` | Filesystem RIM store path when `type` is `NvLocal`. When set, used instead of `rimUrl`. |
| as.verifier.nvidia.rimUrl | string | `""` | Remote RIM service base URL when `type` is `NvLocal`. Empty uses `https://rim.attestation.nvidia.com`. |
| as.verifier.nvidia.serviceKey | string | `""` | NVIDIA cloud service key for `NvLocal`/`NvRemote`. Empty to omit. |
| as.verifier.nvidia.type | string | `"Local"` | NVIDIA verifier type: `Local`, `Remote`, `NvLocal` or `NvRemote`. `NvLocal` and `NvRemote` are only available on x86_64. |
| as.verifier.nvidia.verifierUrl | string | `"https://nras.attestation.nvidia.com/v4/attest"` | NRAS attestation endpoint (the `/v4/attest` path) when `as.verifier.nvidia.type` is `Remote`. Optional: if empty, the verifier uses its built-in default. |
| as.verifier.se.credsDir | string | `""` | Absolute path on the target node to the directory containing IBM SE attestation materials (`rsa/`, `certs/`, `crls/`, `hkds/`, `hdr/hdr.bin`). When non-empty, the chart creates a `local`-type PersistentVolume + PersistentVolumeClaim and mounts the directory at `/run/confidential-containers/ibmse/` on the AS Pod. Requires `as.verifier.se.nodeName`. |
| as.verifier.se.enableFirmwareVerification | bool | `false` | Enable firmware hash verification against the IBM firmware attestation API. Only effective on z17 systems. When true, guests without a firmware hash are rejected. |
| as.verifier.se.firmwareVerifyUrl | string | `""` | IBM firmware attestation API URL. Optional: if left empty, the chart falls back to the built-in default (`https://esupport.ibm.com/eccedge/ent/z/hmrs/firmware/attestation/v1/verify`), so firmware verification still works without setting this field. Only set it to override the endpoint (e.g. a custom or mirrored service). |
| as.verifier.se.nodeName | string | `""` | Kubernetes node name where the IBM SE materials directory (`as.verifier.se.credsDir`) resides. Required when `as.verifier.se.credsDir` is set; used in the PersistentVolume `nodeAffinity`. |
| as.verifier.snp.kdsStoreHostPath | string | `""` | Absolute path on the target node to the directory containing the AMD SNP offline VCEK certificate store (must contain a `vcek/` subdirectory). When non-empty, the chart creates a `local`-type PV + PVC and mounts it at `/opt/confidential-containers/attestation-service/kds-store` on the AS Pod, which is where an `OfflineStore` entry in `as.verifier.snp.vcekSources` reads from. Requires `as.verifier.snp.nodeName`. See [the offline certificate cache guide](../../attestation-service/docs/amd-offline-certificate-cache.md) for the directory layout. |
| as.verifier.snp.nodeName | string | `""` | Kubernetes node name where the kds-store directory (`as.verifier.snp.kdsStoreHostPath`) resides. Required when `as.verifier.snp.kdsStoreHostPath` is set; used in the PV `nodeAffinity`. |
| as.verifier.snp.vcekSources | list | `[]` | VCEK certificate sources for the SNP verifier, tried in the order given. When empty (the default), no `snp_verifier` block is emitted and the AS uses its built-in default (KDS). `KDS` fetches from AMD's Key Distribution Service and requires outbound connectivity. To configure an `OfflineStore` source, `as.verifier.snp.nodeName` and `as.verifier.snp.kdsStoreHostPath` must be provided as well, so the certificate store gets mounted into the AS Pod. |
| bootstrapUserKeysJob | object | `{"keygenImage":{"pullPolicy":"IfNotPresent","repository":"alpine/openssl","tag":"3.5.6"},"kubectlImage":{"pullPolicy":"IfNotPresent","repository":"quay.io/kata-containers/kubectl","tag":"20260112"},"resources":{"limits":{"cpu":"200m","memory":"256Mi"},"requests":{"cpu":"50m","memory":"64Mi"}}}` | Bootstrap hook Job settings (pre-install/pre-upgrade key generation and post-delete cleanup when `secrets.useEphemeralGeneratedKeys=true`). |
| bootstrapUserKeysJob.keygenImage.pullPolicy | string | `"IfNotPresent"` | OpenSSL `initContainer` image pull policy. |
| bootstrapUserKeysJob.keygenImage.repository | string | `"alpine/openssl"` | OpenSSL `initContainer` image repository that generates demo keys. |
| bootstrapUserKeysJob.keygenImage.tag | string | `"3.5.6"` | OpenSSL `initContainer` image tag. |
| bootstrapUserKeysJob.kubectlImage.pullPolicy | string | `"IfNotPresent"` | kubectl container image pull policy. |
| bootstrapUserKeysJob.kubectlImage.repository | string | `"quay.io/kata-containers/kubectl"` | kubectl container image repository that creates or updates the release-scoped Secret. |
| bootstrapUserKeysJob.kubectlImage.tag | string | `"20260112"` | kubectl container image tag. |
| bootstrapUserKeysJob.resources | object | `{"limits":{"cpu":"200m","memory":"256Mi"},"requests":{"cpu":"50m","memory":"64Mi"}}` | CPU/memory requests and limits for the bootstrap hook Job. |
| dnsHostAliasWorkaround | bool | `false` | When `true`, templates use Helm `lookup` to write Service `clusterIP` entries into `hostAliases` for clusters that cannot resolve `*.svc.cluster.local`. If Services are missing on first render, rerun `helm upgrade`. |
| fullnameOverride | string | `""` | Override the fully qualified release name (truncated to 63 characters). |
| ingress | object | `{"annotations":{},"className":"","enabled":false,"host":"","tls":[]}` | Optional Kubernetes Ingress for the KBS Service. |
| ingress.annotations | object | `{}` | Ingress annotations. |
| ingress.className | string | `""` | IngressClass name. |
| ingress.enabled | bool | `false` | Enable Ingress for KBS. |
| ingress.host | string | `""` | Host-based routing. Leave empty to match all hosts (IP-only access). |
| ingress.tls | list | `[]` | TLS configuration entries. |
| kbs.affinity | object | `{}` | Affinity and anti-affinity scheduling rules for KBS Pods. |
| kbs.config.admin.audience | string | `"KBS"` | JWT `audience` claim for the bootstrap-generated admin token. |
| kbs.config.admin.issuer | string | `"TrusteeInHelm"` | JWT `issuer` claim for the bootstrap-generated admin token; must match `[admin.authentication.bearer_jwt]`. |
| kbs.config.admin.role | string | `"admin"` | JWT `role` claim and matching `[admin.authorization.regex_acl]` role. |
| kbs.config.attestationService.poolSize | int | `200` | Connection pool size for the KBS -> gRPC AS client (`pool_size` in `files/kbs-config.toml.template`). |
| kbs.config.attestationService.timeout | int | `30` | Request timeout in seconds for the KBS -> gRPC AS client (`timeout` in `files/kbs-config.toml.template`). |
| kbs.extraEnvVars | list | `[]` | Extra environment variables to inject into the KBS container. |
| kbs.extraVolumeMounts | list | `[]` | Extra volume mounts for the KBS container. |
| kbs.extraVolumes | list | `[]` | Extra volumes to attach to the KBS Pod. |
| kbs.image.digest | string | `""` | KBS container image digest (`sha256:<hex>`). When set, the image is pinned by digest; `tag` is then optional and informational only. |
| kbs.image.pullPolicy | string | `"Always"` | KBS container image pull policy. |
| kbs.image.repository | string | `"ghcr.io/confidential-containers/key-broker-service"` | KBS container image repository. |
| kbs.image.tag | string | `""` | KBS container image tag. Defaults to the chart `appVersion` with a leading `v` when empty. |
| kbs.imagePullSecrets | list | `[]` | Optional image pull secrets for private registries. |
| kbs.nodeSelector | object | `{}` | Node label selection constraints for KBS Pods. |
| kbs.podAnnotations | object | `{}` | Extra Pod annotations (for example Prometheus scrape or service mesh integration). |
| kbs.podSecurityContext | object | `{}` | Pod-level security context overrides. |
| kbs.replicaCount | int | `1` | Number of KBS Pod replicas. |
| kbs.resourceRepository | list | `[]` | KBS resource repository configuration (passed through to KBS config). |
| kbs.resources | object | `{"limits":{"cpu":"2","memory":"2Gi"},"requests":{"cpu":"250m","memory":"256Mi"}}` | Container CPU/memory requests and limits for KBS. |
| kbs.service.exposeLoadBalancer | bool | `false` | When `true`, create an additional external `LoadBalancer` Service (`<fullname>-kbs-lb`). The primary KBS Service (`<fullname>-kbs`) is always internal `ClusterIP`. |
| kbs.service.loadBalancerAnnotations | object | `{}` | Annotations applied to the optional KBS `LoadBalancer` Service when `exposeLoadBalancer=true`. |
| kbs.service.port | int | `8080` | Service port for KBS; used by both the internal `ClusterIP` Service and the optional external `LoadBalancer` Service. |
| kbs.spire | object | `{"adminSocketPath":"/run/spire/sockets/admin.sock","attestedSelectorValue":"true","enabled":false}` | SPIRE plugin: delivers SPIFFE X.509-SVIDs to attested guests via an existing SPIRE deployment's Delegated Identity API. Requires a KBS image built with the `spire-plugin` cargo feature, and a cluster that already runs a SPIRE server + agent with the admin (Delegated Identity API) socket enabled and mounted on the host (this chart does not deploy SPIRE itself). See `scenarios/spire.yaml` and `kbs/docs/plugins/spire.md`. |
| kbs.spire.adminSocketPath | string | `"/run/spire/sockets/admin.sock"` | Path to the SPIRE Agent admin (Delegated Identity API) socket, as seen inside the KBS container. Must be reachable, e.g. via a hostPath volume mount configured through `kbs.extraVolumes`/`kbs.extraVolumeMounts` (see `scenarios/spire.yaml`). |
| kbs.spire.attestedSelectorValue | string | `"true"` | Value used for the always-added `trustee:<value>` marker selector on every SVID request. |
| kbs.spire.enabled | bool | `false` | Enable the `spire` KBS plugin (renders a `[[plugins]] name = "spire"` block into the KBS config). |
| kbs.tls.enabled | bool | `false` | Enable native HTTPS on the KBS listener. Requires `secretName`; the chart does not generate endpoint identity material. |
| kbs.tls.secretName | string | `""` | Secret containing the KBS HTTPS private key and certificate chain. Required when `enabled=true`. |
| kbs.tolerations | list | `[]` | Tolerations for scheduling KBS Pods onto tainted nodes. |
| log_level | string | `"info"` | Container `RUST_LOG` for KBS, AS, and RVPS (`info`, `debug`, `warn`, `error`). |
| nameOverride | string | `""` | Override the chart name used in labels and resource names. |
| networkPolicy | object | `{"enabled":true}` | Restrict traffic to the AS and the RVPS with NetworkPolicies: only the KBS may reach the AS, and only the AS may reach the RVPS. Disable it if you expose the AS or the RVPS on purpose. |
| networkPolicy.enabled | bool | `true` | Create the NetworkPolicies for the AS and the RVPS. |
| nodePort | object | `{"enabled":false,"port":""}` | Expose the KBS Service via a NodePort. |
| nodePort.enabled | bool | `false` | Enable a NodePort Service for KBS. |
| nodePort.port | string | `""` | Fixed NodePort number; empty assigns a random port from the NodePort range. |
| postgresql | object | `{"auth":{"database":"trustee","password":"trustee","username":"trustee"},"enabled":false,"nameOverride":"postgres","primary":{"initdb":{"scriptsConfigMap":"trustee-postgres-initdb"},"persistence":{"enabled":true,"existingClaim":"","size":"8Gi","storageClass":""},"resources":{"limits":{"cpu":"1","memory":"1Gi"},"requests":{"cpu":"250m","memory":"256Mi"}}},"service":{"ports":{"postgresql":5432}}}` | [Bitnami PostgreSQL](https://artifacthub.io/packages/helm/bitnami/postgresql) subchart. Set `enabled: true` when bundled Postgres is required (`storageBackend.postgres.mode=internal` and Postgres storage is needed; see `scenarios/postgres-backend.yaml`). Additional subchart keys (image, metrics, replication, and so on) are supported; see upstream docs. |
| postgresql.auth.database | string | `"trustee"` | Bundled Postgres database name (also used for the Trustee `POSTGRES_URL` Secret). |
| postgresql.auth.password | string | `"trustee"` | Bundled Postgres password (also used for the Trustee `POSTGRES_URL` Secret). |
| postgresql.auth.username | string | `"trustee"` | Bundled Postgres username (also used for the Trustee `POSTGRES_URL` Secret). |
| postgresql.enabled | bool | `false` | Enable the Bitnami PostgreSQL subchart. Must be `true` when `storageBackend.postgres.mode=internal` and Postgres storage is required. |
| postgresql.nameOverride | string | `"postgres"` | Subchart service name override; release Service becomes `{Helm release}-postgres`. |
| postgresql.primary.initdb.scriptsConfigMap | string | `"trustee-postgres-initdb"` | ConfigMap wired to `files/postgres-initkv.sql` via `templates/postgres-initdb-configmap.yaml` (do not override unless you know what you are doing). |
| postgresql.primary.persistence.enabled | bool | `true` | Enable PVC-backed storage for bundled Postgres. |
| postgresql.primary.persistence.existingClaim | string | `""` | Existing PVC name to reuse for bundled Postgres. |
| postgresql.primary.persistence.size | string | `"8Gi"` | Requested size for the auto-created bundled Postgres PVC (for example `8Gi`). |
| postgresql.primary.persistence.storageClass | string | `""` | StorageClass for the auto-created bundled Postgres PVC; empty uses the cluster default. |
| postgresql.primary.resources | object | `{"limits":{"cpu":"1","memory":"1Gi"},"requests":{"cpu":"250m","memory":"256Mi"}}` | CPU/memory requests and limits for bundled Postgres. |
| postgresql.service.ports.postgresql | int | `5432` | Bundled Postgres Service port (used in `POSTGRES_URL`). |
| rvps.affinity | object | `{}` | Affinity and anti-affinity scheduling rules for RVPS Pods. |
| rvps.extraEnvVars | list | `[]` | Extra environment variables for the RVPS container (for example `HTTP(S)_PROXY` and `NO_PROXY`). |
| rvps.image.digest | string | `""` | RVPS container image digest (`sha256:<hex>`). When set, the image is pinned by digest; `tag` is then optional and informational only. |
| rvps.image.pullPolicy | string | `"Always"` | RVPS container image pull policy. |
| rvps.image.repository | string | `"ghcr.io/confidential-containers/reference-value-provider-service"` | RVPS container image repository. |
| rvps.image.tag | string | `""` | RVPS container image tag. Defaults to the chart `appVersion` with a leading `v` when empty. |
| rvps.imagePullSecrets | list | `[]` | Optional image pull secrets for private registries. |
| rvps.nodeSelector | object | `{}` | Node label selection constraints for RVPS Pods. |
| rvps.podAnnotations | object | `{}` | Extra Pod annotations. |
| rvps.podSecurityContext | object | `{}` | Pod-level security context overrides. |
| rvps.replicaCount | int | `1` | Number of RVPS Pod replicas. |
| rvps.resources | object | `{"limits":{"cpu":"1","memory":"1Gi"},"requests":{"cpu":"100m","memory":"128Mi"}}` | Container CPU/memory requests and limits for RVPS. |
| rvps.service.loadBalancerAnnotations | object | `{}` | Annotations for the internal RVPS LoadBalancer Service. |
| rvps.service.loadBalancerType | string | `"internal"` | Load balancer kind when `rvps.service.type` is `LoadBalancer`: `internal` or `public`. |
| rvps.service.port | int | `50003` | RVPS Service port. |
| rvps.service.publicLoadBalancerAnnotations | object | `{}` | Annotations for the public RVPS LoadBalancer Service when `loadBalancerType=public`. |
| rvps.service.type | string | `"ClusterIP"` | RVPS Service type (`ClusterIP` or `LoadBalancer`). |
| rvps.tolerations | list | `[]` | Tolerations for scheduling RVPS Pods onto tainted nodes. |
| secrets.existingSecretName | string | `""` | Required when `useEphemeralGeneratedKeys=false`. Secret must contain `KBS_ADMIN_PRIVATE_KEY`, `KBS_ADMIN_PUBKEY`, `AS_TOKEN_SIGNING_PRIVATE_KEY`, and `AS_TOKEN_VERIFICATION_PUBLIC_KEY_CERT_CHAIN`. Optionally include `KBS_ADMIN_TOKEN` (see `kbs/config/docker-compose/setup.sh` for claim layout). |
| secrets.useEphemeralGeneratedKeys | bool | `true` | When `true`, a pre-install/pre-upgrade hook generates demo keys into a release-scoped Secret; when `false`, you must pre-create a Secret and set `existingSecretName`. |
| sessionStorageType | string | `"Memory"` | KBS protocol session store: `Memory`, `LocalJson`, `LocalFs`, `Postgres`, or `Redis`. When empty, follows `storageBackend.type`. `Redis` speaks the Redis protocol and is served by the bundled Valkey subchart (or an external Redis-compatible service). |
| storageBackend | object | `{"localFs":{"persistence":{"as":"","kbs":"","rvps":""}},"localJson":{"persistence":{"as":"","kbs":"","rvps":""}},"postgres":{"external":{"existingSecretKey":"","existingSecretName":""},"internal":{"initKvTables":true},"mode":"internal"},"redis":{"external":{"existingSecretKey":"","existingSecretName":""},"mode":"internal"},"type":"LocalFs"}` | Unified KV backend for KBS, AS, and RVPS (same `storage_type` in each service config). |
| storageBackend.localFs.persistence.as | string | `""` | PVC claim name for AS local storage; empty uses `emptyDir`. |
| storageBackend.localFs.persistence.kbs | string | `""` | PVC claim name for KBS local storage; empty uses `emptyDir`. |
| storageBackend.localFs.persistence.rvps | string | `""` | PVC claim name for RVPS local storage; empty uses `emptyDir`. |
| storageBackend.localJson.persistence.as | string | `""` | PVC claim name for AS local JSON storage; empty uses `emptyDir`. |
| storageBackend.localJson.persistence.kbs | string | `""` | PVC claim name for KBS local JSON storage; empty uses `emptyDir`. |
| storageBackend.localJson.persistence.rvps | string | `""` | PVC claim name for RVPS local JSON storage; empty uses `emptyDir`. |
| storageBackend.postgres.external.existingSecretKey | string | `""` | Required when `mode` is `external`: Secret key name for the Postgres URL. |
| storageBackend.postgres.external.existingSecretName | string | `""` | Required when `mode` is `external`: Secret containing the Postgres URL. |
| storageBackend.postgres.internal.initKvTables | bool | `true` | When `true`, run KV table init SQL from `files/postgres-initkv.sql` on first database init (via a chart-managed ConfigMap). When `false`, also set `postgresql.primary.initdb.scriptsConfigMap` to `""`. |
| storageBackend.postgres.mode | string | `"internal"` | Postgres source: `internal` (Bitnami subchart) or `external` (pre-created Secret). |
| storageBackend.redis.external.existingSecretKey | string | `""` | Required when `mode` is `external`: Secret key name for the Redis URL. |
| storageBackend.redis.external.existingSecretName | string | `""` | Required when `mode` is `external`: Secret containing the Redis URL (e.g. `redis://:password@redis.example.com:6379`). |
| storageBackend.redis.mode | string | `"internal"` | Redis-protocol source: `internal` (Bitnami Valkey subchart) or `external` (pre-created Secret with a Redis URL). |
| storageBackend.type | string | `"LocalFs"` | Backend type: `LocalFs`, `LocalJson`, `Postgres`, or `Memory`. When `Postgres` (or `sessionStorageType` is `Postgres`), the chart injects `POSTGRES_URL`. Only settings for the selected type take effect. |
| valkey | object | `{"architecture":"standalone","auth":{"enabled":true,"password":"trustee"},"enabled":false,"image":{"pullPolicy":"IfNotPresent","registry":"registry-1.docker.io","repository":"bitnami/valkey","tag":"latest"},"nameOverride":"valkey","primary":{"persistence":{"enabled":false},"resources":{"limits":{"cpu":"1","memory":"512Mi"},"requests":{"cpu":"100m","memory":"128Mi"}},"service":{"ports":{"valkey":6379}}}}` | [Bitnami Valkey](https://artifacthub.io/packages/helm/bitnami/valkey) subchart, a Redis-protocol-compatible store used for the KBS `Redis` session backend (Valkey is BSD-licensed; it replaces Redis, whose license is no longer OSI-approved). Set `enabled: true` when the bundled store is required (`storageBackend.redis.mode=internal` and `sessionStorageType` or `storageBackend.type` is `Redis`; see `scenarios/valkey-sessions.yaml`). Additional subchart keys (metrics, replication, TLS, and so on) are supported; see upstream docs. |
| valkey.architecture | string | `"standalone"` | Single Valkey primary; sessions do not need replicas. Set `replication` plus `replica.*` keys for HA (see upstream docs). |
| valkey.auth.enabled | bool | `true` | Require a password for the bundled Valkey (also used for the Trustee `REDIS_URL` Secret). |
| valkey.auth.password | string | `"trustee"` | Bundled Valkey password (also used for the Trustee `REDIS_URL` Secret). |
| valkey.enabled | bool | `false` | Enable the Bitnami Valkey subchart. Must be `true` when `storageBackend.redis.mode=internal` and Redis storage is required. |
| valkey.image | object | `{"pullPolicy":"IfNotPresent","registry":"registry-1.docker.io","repository":"bitnami/valkey","tag":"latest"}` | Bundled Valkey container image. The default comes from `docker.io`, where anonymous pulls are rate-limited; point `registry`/`repository` at a private mirror to avoid pull failures (a chart-wide `global.imageRegistry` is also honored by the subchart). |
| valkey.image.pullPolicy | string | `"IfNotPresent"` | Valkey image pull policy. |
| valkey.image.registry | string | `"registry-1.docker.io"` | Valkey image registry; override with a mirror to avoid docker.io rate limits. |
| valkey.image.repository | string | `"bitnami/valkey"` | Valkey image repository. |
| valkey.image.tag | string | `"latest"` | Valkey image tag. |
| valkey.nameOverride | string | `"valkey"` | Subchart name override; the primary Service becomes `{Helm release}-valkey-primary`. |
| valkey.primary.persistence.enabled | bool | `false` | KBS sessions are short-lived, so the bundled Valkey defaults to no PVC; set `true` (plus optional `storageClass`/`size`) to persist sessions across Pod restarts. |
| valkey.primary.resources | object | `{"limits":{"cpu":"1","memory":"512Mi"},"requests":{"cpu":"100m","memory":"128Mi"}}` | CPU/memory requests and limits for the bundled Valkey primary. |
| valkey.primary.service.ports.valkey | int | `6379` | Bundled Valkey Service port (used in `REDIS_URL`). |

## End-to-end test

Provision a **kind** cluster out of band, preload the Trustee images into it, point `kubectl` at it, then from the repository root:

```bash
kind create cluster --name kind --wait 5m
make -C deployment/helm-chart load-e2e-images-into-kind
make test-helm-e2e
```

`make e2e-test` assumes **KBS / AS / RVPS** images are already loaded into the cluster and deploys with [scenarios/e2e-local-images.yaml](./scenarios/e2e-local-images.yaml). The Makefile injects image repositories, tags, and `pullPolicy: Never` at install time so local runs and CI can use different preloaded image names without changing the scenario file.

- **Local preloaded images**: `trustee-e2e/*:e2e`, `pullPolicy: Never` (not GHCR `:latest`)
- **CI images**: reuses `docker-e2e-images-linux-amd64` from `workflow-call-build-docker-e2e-materials.yml` as `ghcr.io/confidential-containers/staged-images/*:latest`
- **Storage**: bundled Postgres KV backend (`storageBackend.type: Postgres`)
- **KBS sessions**: bundled Valkey (`sessionStorageType: Redis`)
- **KBS endpoint**: native HTTPS using an ephemeral, test-only certificate

Steps:

1. **`helm-dependency-build`**
2. **`helm-lint`** — validates the default HTTP, e2e, and native-HTTPS configurations
3. **`prepare-e2e-tls`** — creates a test Kubernetes TLS Secret
4. **`deploy`**
5. **`test-client`** — [e2e/test.sh](./e2e/test.sh) validates the certificate and exercises KBS over HTTPS
6. **`dump-logs`** — on failure only: pod status, events, describe, and container logs (current + previous), while the namespace still exists
7. **`undeploy`** — always attempted, even after failures

Debug individually:

```bash
make -C deployment/helm-chart load-e2e-images-into-kind
make -C deployment/helm-chart helm-lint
make -C deployment/helm-chart prepare-e2e-tls
make -C deployment/helm-chart deploy
make -C deployment/helm-chart test-client
make -C deployment/helm-chart dump-logs
make -C deployment/helm-chart undeploy
```

Optional variables: `E2E_IMAGE_PREFIX`, `E2E_IMAGE_TAG`, `KBS_CLIENT`.

CI (`test-e2e-kbs.yml`) reuses the Docker Compose e2e image build workflow artifacts: it loads the pre-built Trustee images into kind and uses the pre-built `kbs-client` binary before running Helm e2e.

`make test-client` alone does not build images or undeploy.

### SPIRE plugin e2e test

A separate e2e test exercises the **`spire`** KBS plugin. Unlike the main e2e test, it also installs a throwaway SPIRE server + agent + `spiffe-csi` stack (via the upstream `spiffe/helm-charts-hardened` charts) before deploying Trustee with [scenarios/spire.yaml](./scenarios/spire.yaml):

```bash
kind create cluster --name kind-spire --wait 5m
make -C deployment/helm-chart load-e2e-images-into-kind KIND_CLUSTER=kind-spire
make -C deployment/helm-chart e2e-test-spire
```

Debug individually:

```bash
make -C deployment/helm-chart load-e2e-images-into-kind KIND_CLUSTER=kind-spire
make -C deployment/helm-chart install-spire-stack
make -C deployment/helm-chart deploy-spire
make -C deployment/helm-chart test-client-spire
make -C deployment/helm-chart dump-logs
make -C deployment/helm-chart undeploy
```

**`test-client-spire`** — [e2e/spire-test.sh](./e2e/spire-test.sh) registers SPIRE entries, attests as the sample TEE, and fetches an X.509-SVID + trust bundle(s) via the plugin's `x509-svid` / `x509-bundles` resources.

CI runs this as the separate `helm-trustee-e2e-spire` job in `test-e2e-kbs.yml`, reusing the same pre-built images and `kbs-client` artifacts as the main e2e job.

## Development notes

1. Do not change the files under [files](./files/) unless you are updating the corresponding Helm template logic. Service config is rendered from `*.template` files; Postgres KV init SQL lives in `files/postgres-initkv.sql`.
2. After changing `Chart.yaml` dependencies, run `helm dependency update ./deployment/helm-chart` and commit `Chart.lock` plus `charts/` if your packaging workflow vendors subcharts.
3. After changing `values.yaml` comments or keys, regenerate this README from [README.md.gotmpl](./README.md.gotmpl): `helm-docs -c .` (run from this directory).
