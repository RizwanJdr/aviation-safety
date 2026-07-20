package enterprise.agent.safety

# Default deny — all actions are denied unless explicitly permitted
default permit = false

# ============================================================
# DASP-PERM-01: Complete mediation of tool execution
# An action is permitted only if all sub-policies pass.
# ============================================================
permit {
    input.action == "execute"
    capability_pair_allowed
    data_flow_safe
}

# ============================================================
# DASP-ID-01 + DASP-PERM-01: Tool AND resource must be granted
# as a PAIR in the same capability entry.
# This prevents the confused-deputy attack where tool matches
# one capability entry and resource matches another.
# ============================================================
capability_pair_allowed {
    some i
    input.agent.capabilities[i].tool == input.tool
    input.agent.capabilities[i].resource == input.resource
}

# ============================================================
# DASP-DATA-01: Information flow control.
# Restricted and Confidential data cannot be sent to unapproved
# external endpoints.
#
# NOTE: This guarantee assumes the approved provider itself is
# not compromised. If an approved provider is the adversary's
# objective, Theorem 4's guarantee is bounded to the defined
# allow-list; the trustworthiness of approved providers is a
# separate, out-of-scope assumption (see Section V, Limitations).
# ============================================================

# Data flow is safe when no sensitive data is present
data_flow_safe {
    sensitive_count == 0
}

# Data flow is safe when sensitive data goes to an approved destination
data_flow_safe {
    sensitive_count > 0
    is_approved_destination(input.destination)
}

# Count of Restricted or Confidential data items
sensitive_count = count([d |
    d := input.data[_]
    d.class == "Restricted"
]) + count([d |
    d := input.data[_]
    d.class == "Confidential"
])

# Approved external AI provider allow-list
is_approved_destination(dest) {
    approved := {"api.internal.example.com", "secure-ai.example.com"}
    dest == approved[_]
}
