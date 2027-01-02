# Example for one CPU appraisal, one GPU appraisal and one image reference.
# Requires a trusted AS policy and a guest enforcing its measured image policy.
# Replace the sample resource and immutable image reference together.
package policy

import rego.v1

default allow := false

allow if {
    data.plugin == "resource"
    data["resource-path"] == ["example", "inference", "input"]
    data.query == {}

    count(input.submods) == 2
    cpu := input.submods.cpu0
    gpu := input.submods.gpu0
    cpu.ear_status == "affirming"
    gpu.ear_status == "affirming"
    cpu.ear_attester_claims.tee == "tdx"
    gpu.ear_attester_claims.tee == "nvidia"

    # The image reference does not identify weights fetched after launch.
    ids := cpu["ear.trustee.identifiers"].validated
    ids["pod-image-count"] == 1
    ids["pod-image"] == ["registry.example.org/inference@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
}
