This directory contains sample policy files to configure the policy engine
of the KBS. You can use these files to write your own policies.

There are also several example policies used [for testing](../../deps/policy-engine/test_data/). 

| File | Description |
| ---  | ---         |
|[allow_all.rego](./allow_all.rego)|Equivalent to turning off the policy engine. Release resources unconditionally|
|[deny_all.rego](./deny_all.rego)|Deny all resources release|
|[affirming.rego](./affirming.rego)|Only release resources if the AS provides an affirming EAR token|
|[gpu_image.rego](./gpu_image.rego)|Limit one resource to an affirming TDX and NVIDIA appraisal pair with a pinned pod image reference|

The GPU example expects exactly two [submodules](../../attestation-service/docs/attestation_token.md)
and one [validated image reference](../../attestation-service/docs/policy.md).
Replace the resource path and image digest before use. Review the AS policies
and ensure the guest enforces the image policy. The count covers reported
references. It cannot establish exclusive GPU use or identify weights or
adapters loaded separately. Those require additional evidence.
