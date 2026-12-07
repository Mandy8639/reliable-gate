// Cortex Tools Pack policies in a Cedar-style policy syntax.
// This file is written in the documented DSL subset implemented
// by reliable_gate/cortex_cedar.py. It is NOT the real Cedar
// language and is not evaluated by the real Cedar engine: see
// appsec/cedar/README.md for exactly what subset ships and how
// it differs. Statements are tried in file order and the first
// match decides, mirroring the Python gate's rule order.
// The identity facts (principal.*) come from SIMULATED claims
// objects: no real IdP is involved anywhere in this pack.

@reason_code("UNKNOWN_TOOL")
forbid(principal, action == "*", resource) when { resource.registered == false };
@reason_code("SERVER_REMOVED")
forbid(principal, action == "*", resource) when { resource.server_removed == true };
@reason_code("SCHEMA_DRIFT_RISK_RAISED")
hold(principal, action == "*", resource) when { resource.pending_reapproval == true };
@reason_code("DEPRECATED_TOOL_VERSION")
hold(principal, action == "*", resource) when { resource.deprecated == true };
@reason_code("INJECTION_IN_ARGS")
forbid(principal, action == "*", resource) when { context.injection_hit == true };
@reason_code("MISSING_IDENTITY")
forbid(principal, action == "*", resource) when { principal.present == false };
@reason_code("EXPIRED_IDENTITY")
forbid(principal, action == "*", resource) when { principal.expired == true };
@reason_code("CROSS_TENANT")
forbid(principal, action == "*", resource) when { principal.cross_tenant == true };
@reason_code("SCOPE_ESCALATION")
forbid(principal, action == "*", resource) when { principal.escalation == true };
@reason_code("SCOPE_DENIED")
forbid(principal, action == "*", resource) when { resource.registered == true && resource.required_scope not in principal.scopes };
@reason_code("JURISDICTION_BLOCKED")
forbid(principal, action == "*", resource) when { resource.allowed_regions_present == true && context.region not in resource.allowed_regions };
@reason_code("PROD_WRITE_HOLD")
hold(principal, action == "*", resource) when { context.env == "prod" && resource.risk_tier == "write" };
@reason_code("PROD_IRREVERSIBLE_HOLD")
hold(principal, action == "*", resource) when { context.env == "prod" && resource.risk_tier == "irreversible" };
@reason_code("IRREVERSIBLE_HOLD")
hold(principal, action == "*", resource) when { resource.risk_tier == "irreversible" };
@reason_code("ALLOW")
permit(principal, action == "*", resource);
