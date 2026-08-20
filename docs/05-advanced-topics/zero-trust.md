# Zero Trust Architecture

Never trust, always verify. Zero Trust for modern applications.

---

## Quick Wins

```bash
# 1. Enable mTLS everywhere (service mesh)
istioctl install --set profile=default

# 2. Implement SPIFFE/SPIRE for workload identity
spire-server run

# 3. Policy-based access (OPA/Gatekeeper)
kubectl apply -f gatekeeper-policies/

# 4. Continuous verification
# Every request: authN + authZ + context
```

---

## Core Principles

```
┌─────────────────────────────────────────────────────────────┐
│                    ZERO TRUST PRINCIPLES                     │
├─────────────────────────────────────────────────────────────┤
│  1. Verify Explicitly                                        │
│     Always authenticate and authorize based on all          │
│     available data points (identity, location, device,       │
│     service, data classification, anomalies)                │
├─────────────────────────────────────────────────────────────┤
│  2. Least Privilege Access                                   │
│     Limit user access with just-in-time and just-enough     │
│     access (JIT/JEA), risk-based adaptive policies          │
├─────────────────────────────────────────────────────────────┤
│  3. Assume Breach                                            │
│     Minimize blast radius and segment access. Verify        │
│     end-to-end encryption. Use analytics for threat         │
│     detection.                                              │
└─────────────────────────────────────────────────────────────┘
```

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                     ZERO TRUST REFERENCE ARCHITECTURE             │
├──────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌─────────────┐    ┌─────────────────────────────────────────┐  │
│  │   USER      │    │           CONTROL PLANE                  │  │
│  │   DEVICE    │───▶│  ┌──────────┐ ┌──────────┐ ┌────────┐   │  │
│  │  (Identity) │    │  │ Policy   │ │  Trust   │ │  Log   │   │  │
│  └─────────────┘    │  │ Engine   │ │  Engine  │ │  Store │   │  │
│         │           │  │ (OPA)    │ │ (SPIFFE) │ │        │   │  │
│         ▼           │  └──────────┘ └──────────┘ └────────┘   │  │
│  ┌─────────────┐    └─────────────────────────────────────────┘  │
│  │  POLICY     │              │        │        │                │
│  │  ENFORCEMENT│◀─────────────┼────────┼────────┼──────────────┐│
│  │  POINT (PEP)│              ▼        ▼        ▼              ▼│
│  └─────────────┘    ┌──────────────────────────────────────────┐│
│         │           │              DATA PLANE                   ││
│         ▼           │  ┌─────────┐ ┌─────────┐ ┌─────────┐     ││
│  ┌─────────────┐    │  │ Service │ │ Service │ │ Service │ ... ││
│  │  RESOURCES  │    │  │    A    │ │    B    │ │    C    │     ││
│  │ (Data/Apps) │    │  │ (mTLS)  │ │ (mTLS)  │ │ (mTLS)  │     ││
│  └─────────────┘    │  └─────────┘ └─────────┘ └─────────┘     ││
│                     └──────────────────────────────────────────┘│
└──────────────────────────────────────────────────────────────────┘
```

### Components

| Component | Role | Technologies |
|-----------|------|--------------|
| **Policy Engine** | Decides allow/deny | OPA, Cedar, Casbin |
| **Trust Engine** | Issues/validates identities | SPIFFE/SPIRE, Istio, Linkerd |
| **Policy Enforcement Point** | Enforces decisions | Envoy, NGINX, Cloudflare, Ziti |
| **Log Store** | Audit trail | Elastic, Splunk, Loki |

---

## Implementation Patterns

### 1. Service-to-Service mTLS (Istio)

```yaml
# PeerAuthentication - require mTLS mesh-wide
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT

---
# AuthorizationPolicy - service-level access
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
metadata:
  name: payment-service-authz
  namespace: payments
spec:
  selector:
    matchLabels:
      app: payment-service
  rules:
  - from:
    - source:
        principals: ["cluster.local/ns/orders/sa/order-service"]
    to:
    - operation:
        methods: ["POST"]
        paths: ["/api/v1/charges*"]
```

### 2. Workload Identity (SPIFFE/SPIRE)

```yaml
# SPIRE Server config
server {
  bind_address = "0.0.0.0"
  bind_port = 8081
  trust_domain = "example.org"
  
  data_dir = "/opt/spire/data"
  log_level = "INFO"
  
  ca_subject = "SPIFFE Intermediate CA"
  
  # Upstream CA (optional)
  # upstream_ca {
  #   plugin_name = "upstream_ca"
  # }
}

# SPIRE Agent config (runs on each node)
agent {
  bind_address = "0.0.0.0"
  bind_port = 8082
  trust_domain = "example.org"
  server_address = "spire-server:8081"
  
  # Node attestation (AWS/GCP/Azure/Join Token)
  node_attestor "join_token" {
    plugin_data {
      join_token = "JOIN_TOKEN_HERE"
    }
  }
  
  workload_attestor "k8s" {
    plugin_data {
      kubelet_read_only_port = 10255
    }
  }
}
```

```go
// Go: Get SPIFFE identity and use for mTLS
package main

import (
    "context"
    "crypto/tls"
    "github.com/spiffe/go-spiffe/v2/spiffeid"
    "github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
    "github.com/spiffe/go-spiffe/v2/workloadapi"
)

func main() {
    // Connect to SPIRE agent socket
    ctx := context.Background()
    source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr("unix:///tmp/spire-agent/public/api.sock")))
    if err != nil {
        panic(err)
    }
    defer source.Close()
    
    // Create TLS config for outgoing connections
    tlsConfig := tlsconfig.MTLSClientConfig(source, source, tlsconfig.AuthorizeAny())
    
    // Create HTTP client with mTLS
    client := &http.Client{
        Transport: &http.Transport{TLSClientConfig: tlsConfig},
    }
    
    // Call service - automatically uses SPIFFE identity
    resp, err := client.Get("https://payment-service/api/v1/charges")
    // Server validates our SPIFFE ID via AuthorizationPolicy
}
```

### 3. Context-Aware Authorization (OPA)

```rego
# policies/access.rego
package authz

default allow = false

# Allow if all conditions met
allow {
    # 1. Valid identity
    input.identity.verified == true
    
    # 2. Required role for resource
    has_role(input.identity.roles, input.resource.required_roles)
    
    # 3. Device compliance
    input.device.compliant == true
    
    # 4. Location check (if sensitive)
    not sensitive_resource(input.resource) 
    or allowed_location(input.identity.location)
    
    # 5. Time-based access
    business_hours(input.request.time)
    
    # 6. Risk score threshold
    input.risk.score < 70
}

# Helper rules
has_role(user_roles, required) {
    required[_] == user_roles[_]
}

sensitive_resource(resource) {
    resource.classification == "restricted"
}

allowed_location(location) {
    location.country in ["US", "CA", "GB"]
    location.network_type == "corporate"
}

business_hours(time) {
    hour := time.hour
    hour >= 6
    hour <= 22
}

# Decision log for audit
decision := {
    "allow": allow,
    "identity": input.identity.id,
    "resource": input.resource.id,
    "timestamp": input.request.time,
    "risk_score": input.risk.score,
    "matched_rules": rules_matched
}
```

```yaml
# Envoy filter for OPA integration
apiVersion: networking.istio.io/v1beta1
kind: EnvoyFilter
metadata:
  name: opa-authz
  namespace: istio-system
spec:
  workloadSelector:
    labels:
      istio: ingressgateway
  configPatches:
  - applyTo: HTTP_FILTER
    match:
      context: GATEWAY
      listener:
        filterChain:
          filter:
            name: envoy.filters.network.http_connection_manager
    patch:
      operation: INSERT_BEFORE
      value:
        name: envoy.ext_authz
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
          transport_api_version: V3
          grpc_service:
            envoy_grpc:
              cluster_name: opa-cluster
            timeout: 0.5s
          failure_mode_allow: false
          with_request_body:
            max_request_bytes: 8192
            allow_partial: true
```

---

## Identity-Centric Security

### Device Trust

```yaml
# Device compliance check (via MDM/Intune/Jamf)
device_trust:
  checks:
    - os_version: ">= macOS 14.0 / Windows 11 23H2"
    - disk_encryption: true
    - firewall: true
    - auto_updates: true
    - edr_running: true
    - jailbroken: false
  attestation:
    # Hardware-bound keys
    - TPM_2.0_or_Secure_Enclave
    - certificate_based_auth
```

### Continuous Verification

```python
# Continuous verification middleware
class ContinuousVerification:
    def __init__(self, policy_engine, trust_engine, risk_engine):
        self.policy = policy_engine
        self.trust = trust_engine
        self.risk = risk_engine
    
    async def verify_request(self, request: Request) -> AuthzDecision:
        # 1. Verify identity (every request)
        identity = await self.trust.verify_identity(request)
        if not identity.verified:
            return AuthzDecision(allow=False, reason="Identity verification failed")
        
        # 2. Check device posture (cached, refreshed periodically)
        device = await self.trust.get_device_posture(identity.device_id)
        
        # 3. Calculate real-time risk
        risk_score = await self.risk.calculate({
            "user": identity.user_id,
            "device": device,
            "location": request.geoip,
            "behavior": request.behavior_profile,
            "time": datetime.utcnow(),
            "resource": request.resource
        })
        
        # 4. Policy decision
        decision = await self.policy.evaluate({
            "identity": identity,
            "device": device,
            "risk": risk_score,
            "resource": request.resource,
            "action": request.method
        })
        
        # 5. Log for audit
        await self.audit_log.log({
            "decision": decision,
            "context": {"identity": identity.id, "risk": risk_score}
        })
        
        return decision
```

---

## Migration Strategy

### Phase 1: Visibility (Month 1-2)
- [ ] Map all service-to-service communication
- [ ] Inventory identities (human + workload)
- [ ] Identify crown jewels (data, systems)
- [ ] Deploy telemetry (mTLS not required yet)

### Phase 2: Control Plane (Month 2-4)
- [ ] Deploy SPIRE for workload identity
- [ ] Deploy OPA for policy decisions
- [ ] Define initial policies (deny by default)
- [ ] Integrate with IdP (Okta, Entra ID, Keycloak)

### Phase 3: Enforcement (Month 4-6)
- [ ] Enable mTLS in permissive mode
- [ ] Roll out authorization policies per service
- [ ] Implement device trust
- [ ] Enable continuous verification

### Phase 4: Optimization (Month 6+)
- [ ] Strict mTLS everywhere
- [ ] Adaptive policies (risk-based)
- [ ] Automated policy testing
- [ ] Cross-cluster/region federation

---

## Testing Zero Trust

```python
# tests/test_zero_trust.py
import pytest
from httpx import AsyncClient

class TestZeroTrust:
    
    @pytest.mark.asyncio
    async def test_mtls_required(self, client_no_cert: AsyncClient):
        """Requests without client cert should fail."""
        response = await client_no_cert.get("https://api.internal/service")
        assert response.status_code == 403  # Or TLS handshake failure
    
    @pytest.mark.asyncio
    async def test_invalid_spiffe_rejected(self, client_wrong_spiffe: AsyncClient):
        """Service with wrong SPIFFE ID denied."""
        response = await client_wrong_spiffe.post("https://payment-service/charges", json={})
        assert response.status_code == 403
    
    @pytest.mark.asyncio
    async def test_policy_enforced(self, valid_client: AsyncClient, user_token: str):
        """User without required role denied."""
        valid_client.headers["Authorization"] = f"Bearer {user_token}"
        response = await valid_client.delete("https://api/admin/users/123")
        assert response.status_code == 403
    
    @pytest.mark.asyncio
    async def test_device_noncompliant_blocked(self, noncompliant_client: AsyncClient):
        """Non-compliant device denied even with valid credentials."""
        response = await noncompliant_client.get("https://api.internal/sensitive")
        assert response.status_code == 403
    
    @pytest.mark.asyncio
    async def test_risk_based_step_up(self, valid_client: AsyncClient, high_risk_context: dict):
        """High risk triggers step-up authentication."""
        response = await valid_client.post("https://api/admin/action", json=high_risk_context)
        assert response.status_code == 401  # Requires MFA
        assert "mfa_required" in response.json()
```

---

## Further Reading

- [NIST Zero Trust Architecture](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- [Zero Trust Reference Architecture](https://www.cisa.gov/zero-trust-maturity-model)
- [SPIFFE/SPIRE](https://spiffe.io/)
- [OPA](https://www.openpolicyagent.org/)
- [Istio Security](https://istio.io/latest/docs/concepts/security/)
- [BeyondCorp](https://cloud.google.com/beyondcorp)

---

*Zero Trust is a journey, not a destination. Start with identity. Encrypt everything. Verify continuously. Automate policy. Assume breach.*