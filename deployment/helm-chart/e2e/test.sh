#!/usr/bin/env bash
# kbs-client checks against an already-deployed Trustee Helm release.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${CHART_DIR}/../.." && pwd)"

KBS_CLIENT="${KBS_CLIENT:-${REPO_ROOT}/target/release/kbs-client}"
# Privilege prefix applied to kbs-client only (not kubectl/helm). Real-TEE
# attesters such as TDX must write to configfs (/sys/kernel/config/tsm/report),
# which an unprivileged user cannot do, so kbs-client runs via `sudo -E` by
# default. 
#
# Note that it's required for passwordless sudo to be set up on the runner.
#
# Override with `KBS_CLIENT_SUDO=` to disable (e.g. local dev without
# passwordless sudo, or when already running as root).
KBS_CLIENT_SUDO="${KBS_CLIENT_SUDO:-sudo -E}"
KBS_URL="https://127.0.0.1:8080"
TEST_RESOURCE_FILE="${SCRIPT_DIR}/fixtures/test-resource.txt"
RESOURCE_PATH="helm-e2e/test-repo/test-secret"

# When set, additionally assert that the attestation evidence was produced by
# this TEE type (e.g. "tdx", "snp", "sample"). This is what turns the leg into a
# real end-to-end check of the hardware path rather than just a KBS round-trip.
# Left empty by default so local runs and non-TEE callers keep working.
EXPECTED_TEE="${EXPECTED_TEE:-}"

# When set, additionally assert that the KBS negotiates this TLS group when the
# client offers only that group (e.g. "X25519MLKEM768"), so a KBS image linked
# against an OpenSSL without ML-KEM support fails rather than silently falling
# back to classical key exchange. The host openssl must support the group
# (OpenSSL >= 3.5 for ML-KEM). Left empty by default.
EXPECTED_TLS_GROUP="${EXPECTED_TLS_GROUP:-}"

WORK_DIR="$(mktemp -d)"
ADMIN_TOKEN_FILE="${WORK_DIR}/admin-token"
KBS_CERT_FILE="${WORK_DIR}/kbs-tls.crt"
ROUNDTRIP_FILE="${WORK_DIR}/roundtrip.txt"
PORT_FORWARD_PID=""

cleanup() {
	local code=$?
	if [[ -n "${PORT_FORWARD_PID}" ]] && kill -0 "${PORT_FORWARD_PID}" 2>/dev/null; then
		kill "${PORT_FORWARD_PID}" 2>/dev/null || true
		wait "${PORT_FORWARD_PID}" 2>/dev/null || true
	fi
	rm -rf "${WORK_DIR}"
	exit "${code}"
}
trap cleanup EXIT

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

require_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

# Run kbs-client, optionally elevated via ${KBS_CLIENT_SUDO}. Only kbs-client is
# elevated; kubectl/helm keep running as the current user (their kubeconfig is
# user-scoped). ${KBS_CLIENT_SUDO} is intentionally left unquoted for word split.
kbs_client() {
	${KBS_CLIENT_SUDO} "${KBS_CLIENT}" --cert-file "${KBS_CERT_FILE}" "$@"
}

# Emit a resource policy that only releases resources when the attestation
# evidence was produced by ${1}. The AS records the TEE type in
# ear_attester_claims.tee, so matching that string asserts the requester
# really attested as that TEE type.
write_require_tee_policy() {
	local tee="$1" out="$2"
	cat >"${out}" <<EOF
package policy
import rego.v1

default allow = false

allow if {
	input["submods"]["cpu0"]["ear_attester_claims"]["tee"] == "${tee}"
}
EOF
}

wait_for_bootstrap_secret() {
	local secret_name="trustee-e2e-bootstrap-user-keys"
	local i
	for i in $(seq 1 120); do
		if kubectl get secret "${secret_name}" -n coco-trustee-e2e >/dev/null 2>&1; then
			return 0
		fi
		sleep 2
	done
	die "timed out waiting for Secret ${secret_name}"
}

start_port_forward() {
	log "port-forward KBS -> 127.0.0.1:8080"
	kubectl port-forward -n coco-trustee-e2e svc/trustee-e2e-kbs 8080:8080 >/dev/null 2>&1 &
	PORT_FORWARD_PID=$!
	for _ in $(seq 1 60); do
		if ! kill -0 "${PORT_FORWARD_PID}" 2>/dev/null; then
 			die "kubectl port-forward exited unexpectedly"
 		fi
		if (echo >/dev/tcp/127.0.0.1/8080) >/dev/null 2>&1; then
			sleep 2
			return 0
		fi
		sleep 1
	done
	die "KBS not reachable on 127.0.0.1:8080 after port-forward"
}

# Confirm KBS negotiates ${EXPECTED_TLS_GROUP} when the client offers nothing else.
check_tls_group() {
	local out

	require_cmd openssl

	log "TLS handshake offering only ${EXPECTED_TLS_GROUP}"
	out="$(openssl s_client -connect 127.0.0.1:8080 \
		-groups "${EXPECTED_TLS_GROUP}" </dev/null 2>&1)" || true
	if ! grep -q "^Negotiated TLS1.3 group: ${EXPECTED_TLS_GROUP}\$" <<<"${out}"; then
		printf '%s\n' "${out}" >&2
		die "KBS did not negotiate TLS group ${EXPECTED_TLS_GROUP}"
	fi
}

# Confirm the attester really runs on ${EXPECTED_TEE}. A positive check requires
# the matching TEE type (resource must be released) and a negative check requires
# a mismatched TEE type (resource must be denied), so we know the policy engine is
# actually evaluating the evidence rather than releasing unconditionally.
check_tee_type() {
	local match_policy="${WORK_DIR}/require-tee.rego"
	local mismatch_policy="${WORK_DIR}/require-wrong-tee.rego"

	local mismatch_tee="noexist"

	log "set resource policy (require TEE type: ${EXPECTED_TEE})"
	write_require_tee_policy "${EXPECTED_TEE}" "${match_policy}"
	kbs_client --url "${KBS_URL}" config \
		--admin-token-file "${ADMIN_TOKEN_FILE}" \
		set-resource-policy \
		--policy-file "${match_policy}"

	log "get resource (expect success: evidence is ${EXPECTED_TEE})"
	kbs_client --url "${KBS_URL}" get-resource \
		--path "${RESOURCE_PATH}" \
		| base64 -d >"${ROUNDTRIP_FILE}"
	diff -u "${TEST_RESOURCE_FILE}" "${ROUNDTRIP_FILE}"

	log "set resource policy (require mismatched TEE type: ${mismatch_tee})"
	write_require_tee_policy "${mismatch_tee}" "${mismatch_policy}"
	kbs_client --url "${KBS_URL}" config \
		--admin-token-file "${ADMIN_TOKEN_FILE}" \
		set-resource-policy \
		--policy-file "${mismatch_policy}"

	log "get resource (expect failure: evidence is not ${mismatch_tee})"
	if kbs_client --url "${KBS_URL}" get-resource \
		--path "${RESOURCE_PATH}" >/dev/null 2>&1; then
		die "get-resource succeeded but evidence should not match TEE type ${mismatch_tee}"
	fi
}

main() {
	require_cmd base64
	require_cmd diff
	require_cmd kubectl
	require_cmd seq

	[[ -x "${KBS_CLIENT}" ]] || die "kbs-client not found at ${KBS_CLIENT} (set KBS_CLIENT to a pre-built binary)"
	[[ -f "${TEST_RESOURCE_FILE}" ]] || die "test resource fixture not found: ${TEST_RESOURCE_FILE}"

	wait_for_bootstrap_secret
	start_port_forward

	kubectl get secret trustee-e2e-kbs-tls -n coco-trustee-e2e \
		-o "jsonpath={.data.tls\\.crt}" \
		| base64 -d >"${KBS_CERT_FILE}"
	[[ -s "${KBS_CERT_FILE}" ]] ||
		die "certificate data key tls.crt is empty in Secret trustee-e2e-kbs-tls"

	if [[ -n "${EXPECTED_TLS_GROUP}" ]]; then
		check_tls_group
	fi

	kubectl get secret trustee-e2e-bootstrap-user-keys -n coco-trustee-e2e \
		-o "jsonpath={.data.KBS_ADMIN_TOKEN}" | base64 -d >"${ADMIN_TOKEN_FILE}"

	log "set confidential resource"
	kbs_client --url "${KBS_URL}" config \
		--admin-token-file "${ADMIN_TOKEN_FILE}" \
		set-resource \
		--path "${RESOURCE_PATH}" \
		--resource-file "${TEST_RESOURCE_FILE}"

	log "set resource policy (allow_all)"
	kbs_client --url "${KBS_URL}" config \
		--admin-token-file "${ADMIN_TOKEN_FILE}" \
		set-resource-policy \
		--allow-all

	log "get resource (expect success with allow_all)"
	kbs_client --url "${KBS_URL}" get-resource \
		--path "${RESOURCE_PATH}" \
		| base64 -d >"${ROUNDTRIP_FILE}"
	diff -u "${TEST_RESOURCE_FILE}" "${ROUNDTRIP_FILE}"

	if [[ -n "${EXPECTED_TEE}" ]]; then
		check_tee_type
	fi

	log "set resource policy (deny_all)"
	kbs_client --url "${KBS_URL}" config \
		--admin-token-file "${ADMIN_TOKEN_FILE}" \
		set-resource-policy \
		--deny-all

	log "get resource (expect failure with deny_all)"
	if kbs_client --url "${KBS_URL}" get-resource \
		--path "${RESOURCE_PATH}" >/dev/null 2>&1; then
		die "get-resource succeeded but should have been denied by deny_all resource policy"
	fi

	log "helm client e2e passed"
}

main "$@"
