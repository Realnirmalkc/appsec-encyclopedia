# Cloud-Native Security

Securing containers, Kubernetes, serverless, and cloud infrastructure.

---

## Quick Wins

```bash
# 1. Scan container images
trivy image --severity HIGH,CRITICAL myapp:latest
docker scan myapp:latest

# 2. Kubernetes security audit
kubeaudit all -f manifests/
kubescape scan framework nsa --format json -o kubeaudit.json

# 3. Runtime security
kubectl apply -f https://raw.githubusercontent.com/falcosecurity/falco/master/k8s/falco.yaml

# 4. Policy enforcement
kubectl apply -f https://github.com/kyverno/kyverno/releases/latest/download/install.yaml

# 5. Cloud provider security
aws securityhub get-findings --filters '{"SeverityLabel": [{"Value": "CRITICAL", "Comparison": "EQUALS"}]}'
```

---

## Container Security

### Hardened Dockerfile

```dockerfile
# syntax=docker/dockerfile:1.4

# ===== BUILD STAGE =====
FROM golang:1.22-alpine AS builder

# Install build dependencies only
RUN apk add --no-cache git make

# Non-root user for build
RUN adduser -D -u 1000 builder
USER builder

WORKDIR /build

# Cache dependencies
COPY --chown=builder:builder go.mod go.sum ./
RUN go mod download

# Build
COPY --chown=builder:builder . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /build/app .

# ===== FINAL STAGE (Distroless) =====
FROM gcr.io/distroless/static-debian12:nonroot

# Copy only the binary
COPY --from=builder /build/app /app

# Metadata
LABEL org.opencontainers.image.source="https://github.com/myorg/myapp"
LABEL org.opencontainers.image.version="1.0.0"
LABEL org.opencontainers.image.description="My Application"

# Non-root (distroless nonroot user is 65532:65532)
USER nonroot:nonroot

# Read-only root filesystem (enforced by distroless)
# No shell, no package manager, minimal attack surface

ENTRYPOINT ["/app"]
```

### Image Signing & Verification

```bash
# Sign with cosign (keyless)
cosign sign --yes ghcr.io/myorg/myapp:v1.2.3

# Verify on deploy
cosign verify --certificate-identity-regexp="https://github.com/myorg/myrepo/.github/workflows/.*" ghcr.io/myorg/myapp:v1.2.3

# Policy-based verification
cosign verify --policy policy.cue ghcr.io/myorg/myapp:v1.2.3
```

### Base Image Hygiene

```bash
# Check for vulnerabilities in base images
trivy image --format table --severity HIGH,CRITICAL python:3.12-slim

# Use minimal bases
# GOOD: gcr.io/distroless/python3-debian12, python:3.12-alpine
# BAD: python:3.12, ubuntu:latest

# Pin by digest, not tag
FROM python:3.12-slim@sha256:a1b2c3d4e5f6...
```

---

## Kubernetes Security

### Pod Security Standards

```yaml
# namespace with restricted PSP
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
```

### Network Policies (Default Deny)

```yaml
# Default deny all ingress
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Ingress

---
# Allow specific traffic
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-to-api
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
  - Ingress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: frontend
    - podSelector:
        matchLabels:
          app: frontend
    ports:
    - protocol: TCP
      port: 8080

---
# Egress control (allow only required external)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-and-registry
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
    ports:
    - protocol: UDP
      port: 53  # DNS
  - to:
    - ipBlock:
        cidr: 10.0.0.0/8  # Internal services
```

### RBAC Least Privilege

```yaml
# Role for developers (read-only + deploy own namespace)
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: dev-team-a
  name: developer
rules:
- apiGroups: [""]
  resources: ["pods", "services", "configmaps", "secrets"]
  verbs: ["get", "list", "watch", "create", "update", "patch"]
- apiGroups: ["apps"]
  resources: ["deployments", "replicasets"]
  verbs: ["get", "list", "watch", "create", "update", "patch"]
# No: delete, exec, attach, port-forward, proxy

---
# ClusterRole for CI/CD (specific permissions only)
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cicd-deployer
rules:
- apiGroups: ["apps"]
  resources: ["deployments"]
  verbs: ["update", "patch"]  # Only image updates
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["create", "update"]  # For image pull secrets
# No: get/list secrets, create pods, etc.
```

### Kyverno Policies

```yaml
# Require resource limits
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-resource-limits
spec:
  validationFailureAction: Enforce
  rules:
  - name: limits
    match:
      any:
      - resources:
          kinds: ["Pod"]
    validate:
      message: "CPU and memory limits required"
      pattern:
        spec:
          containers:
          - resources:
              limits:
                cpu: "?*"
                memory: "?*"

---
# Disallow privileged containers
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-privileged
spec:
  validationFailureAction: Enforce
  rules:
  - name: no-privileged
    match:
      any:
      - resources:
          kinds: ["Pod"]
    validate:
      message: "Privileged containers not allowed"
      deny:
        conditions:
        - all:
          - key: "{{ request.object.spec.containers[*].securityContext.privileged }}"
            operator: Equals
            value: true

---
# Require non-root
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-nonroot
spec:
  validationFailureAction: Enforce
  rules:
  - name: nonroot
    match:
      any:
      - resources:
          kinds: ["Pod"]
    validate:
      message: "Containers must run as non-root"
      pattern:
        spec:
          securityContext:
            runAsNonRoot: true
          containers:
          - securityContext:
              runAsNonRoot: true
              allowPrivilegeEscalation: false
              capabilities:
                drop: ["ALL"]
```

### Secrets Management

```yaml
# SealedSecrets - encrypt secrets for GitOps
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: db-credentials
  namespace: production
spec:
  encryptedData:
    password: AgBy3...  # Encrypted with cluster public key
    username: AgBy3...
  template:
    metadata:
      name: db-credentials
      namespace: production
    type: kubernetes.io/basic-auth

---
# External Secrets Operator - sync from vault
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: db-credentials
  namespace: production
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: vault-backend
    kind: ClusterSecretStore
  target:
    name: db-credentials
    creationPolicy: Owner
  data:
  - secretKey: password
    remoteRef:
      key: database/production
      property: password
  - secretKey: username
    remoteRef:
      key: database/production
      property: username
```

---

## Serverless Security

### AWS Lambda Hardening

```yaml
# SAM/CloudFormation template
Resources:
  MyFunction:
    Type: AWS::Serverless::Function
    Properties:
      FunctionName: my-function
      Runtime: python3.12
      Handler: app.lambda_handler
      CodeUri: src/
      
      # Minimal permissions
      Policies:
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action:
                - logs:CreateLogGroup
                - logs:CreateLogStream
                - logs:PutLogEvents
              Resource: !Sub "arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:/aws/lambda/${MyFunction}:*"
            - Effect: Allow
              Action:
                - dynamodb:GetItem
                - dynamodb:PutItem
              Resource: !GetAtt MyTable.Arn
      
      # Network isolation
      VpcConfig:
        SecurityGroupIds:
          - !Ref LambdaSecurityGroup
        SubnetIds:
          - !Ref PrivateSubnet1
          - !Ref PrivateSubnet2
      
      # Environment variables (no secrets!)
      Environment:
        Variables:
          LOG_LEVEL: INFO
          TABLE_NAME: !Ref MyTable
      
      # Concurrency limit (prevent DoS)
      ReservedConcurrentExecutions: 100
      
      # Dead letter queue
      DeadLetterQueue:
        TargetArn: !GetAtt DLQ.Arn
      
      # Tracing
      Tracing: Active
```

### Lambda Security Checklist

```python
# security/audit_lambda.py
import boto3

def audit_lambda_security(function_name: str):
    client = boto3.client('lambda')
    config = client.get_function_configuration(FunctionName=function_name)
    
    findings = []
    
    # Check 1: No wildcard permissions
    policy = client.get_policy(FunctionName=function_name)
    # Parse and check for "*"
    
    # Check 2: VPC configured for private resources
    if 'VpcConfig' not in config or not config['VpcConfig'].get('SubnetIds'):
        findings.append("Lambda not in VPC - cannot access private resources securely")
    
    # Check 3: Reserved concurrency set
    if config.get('ReservedConcurrentExecutions') is None:
        findings.append("No reserved concurrency - vulnerable to DoS")
    
    # Check 4: Environment variables - no secrets
    env_vars = config.get('Environment', {}).get('Variables', {})
    for key, value in env_vars.items():
        if any(s in key.lower() for s in ['key', 'secret', 'password', 'token']):
            findings.append(f"Potential secret in env var: {key}")
    
    # Check 5: Tracing enabled
    if config.get('TracingConfig', {}).get('Mode') != 'Active':
        findings.append("X-Ray tracing not enabled")
    
    # Check 6: Latest runtime
    deprecated_runtimes = ['python3.7', 'python3.8', 'nodejs14', 'nodejs16']
    if config['Runtime'] in deprecated_runtimes:
        findings.append(f"Deprecated runtime: {config['Runtime']}")
    
    return findings
```

---

## Cloud Provider Security

### AWS Security Hub Standards

```bash
# Enable all standards
aws securityhub batch-enable-standards \
  --standards-subscription-requests \
  StandardsArn=arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0 \
  StandardsArn=arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/1.4.0 \
  StandardsArn=arn:aws:securityhub:us-east-1::standards/pci-dss/v/3.2.1
```

### Key Security Controls (Terraform)

```hcl
# S3 - encryption, versioning, no public access
resource "aws_s3_bucket" "secure" {
  bucket = "my-secure-bucket"
  
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
      bucket_key_enabled = true
    }
  }
  
  versioning {
    enabled = true
  }
  
  lifecycle_rule {
    enabled = true
    noncurrent_version_expiration {
      days = 90
    }
  }
}

resource "aws_s3_bucket_public_access_block" "secure" {
  bucket = aws_s3_bucket.secure.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# RDS - encrypted, no public access, IAM auth
resource "aws_db_instance" "secure" {
  identifier             = "secure-db"
  engine                 = "postgres"
  instance_class         = "db.t3.medium"
  allocated_storage      = 100
  storage_encrypted      = true
  kms_key_id             = aws_kms_key.rds.arn
  publicly_accessible    = false
  deletion_protection    = true
  backup_retention_period = 30
  iam_database_authentication_enabled = true
  
  vpc_security_group_ids = [aws_security_group.rds.id]
  db_subnet_group_name   = aws_db_subnet_group.private.name
}

# KMS key with rotation
resource "aws_kms_key" "rds" {
  description             = "RDS encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "Allow RDS"
      Effect = "Allow"
      Principal = { Service = "rds.amazonaws.com" }
      Action = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"]
      Resource = "*"
      Condition = {
        StringEquals = {
          "kms:ViaService" = "rds.${var.region}.amazonaws.com"
        }
      }
    }]
  })
}
```

---

## Runtime Security (Falco)

```yaml
# Custom Falco rules
- rule: Shell in Container
  desc: Detect shell execution in container
  condition: >
    container and proc.name in (bash, sh, zsh, fish)
    and not proc.name in (known_shells)
  output: "Shell spawned in container %container.name (user=%user.name cmd=%proc.cmdline)"
  priority: WARNING
  tags: [container, shell]

- rule: Write to Binary Dir
  desc: Detect writes to /bin, /usr/bin, /sbin
  condition: >
    container and open_write and fd.directory in (/bin, /usr/bin, /sbin, /usr/sbin)
  output: "Binary directory write in container %container.name (file=%fd.name)"
  priority: ERROR
  tags: [container, persistence]

- rule: K8s Secret Access
  desc: Detect unusual secret access
  condition: >
    k8s_audit and ka.verb in (get, list) and ka.target.resource=secrets
    and not ka.user.username in (system:serviceaccount:kube-system:*, known_controllers)
  output: "Suspicious secret access by %ka.user.username (%ka.target.namespace/%ka.target.resource)"
  priority: WARNING
  tags: [kubernetes, credential-access]
```

---

## Testing Cloud-Native Security

```python
# tests/test_k8s_security.py
import pytest
from kubernetes import client, config

class TestK8sSecurity:
    
    @pytest.fixture(scope="class")
    def k8s_client(self):
        config.load_kube_config()
        return client.CoreV1Api()
    
    def test_no_privileged_pods(self, k8s_client):
        pods = k8s_client.list_pod_for_all_namespaces().items
        for pod in pods:
            for container in pod.spec.containers:
                sc = container.security_context or client.V1SecurityContext()
                assert sc.privileged != True, f"Privileged container in {pod.metadata.namespace}/{pod.metadata.name}"
    
    def test_nonroot_enforced(self, k8s_client):
        pods = k8s_client.list_pod_for_all_namespaces().items
        for pod in pods:
            if pod.metadata.namespace in ['kube-system', 'monitoring']:
                continue  # Skip system namespaces
            assert pod.spec.security_context.run_as_non_root == True
            for container in pod.spec.containers:
                sc = container.security_context or client.V1SecurityContext()
                assert sc.run_as_non_root == True
                assert sc.allow_privilege_escalation == False
                assert 'ALL' in (sc.capabilities.drop or [])
    
    def test_network_policies_exist(self, k8s_client):
        # Check each namespace has at least one NetworkPolicy
        namespaces = k8s_client.list_namespace().items
        net_client = client.NetworkingV1Api()
        for ns in namespaces:
            if ns.metadata.name in ['kube-system', 'kube-public']:
                continue
            policies = net_client.list_namespaced_network_policy(ns.metadata.name).items
            assert len(policies) > 0, f"No NetworkPolicy in namespace {ns.metadata.name}"
    
    def test_secrets_encrypted(self, k8s_client):
        # Verify encryption at rest for secrets
        # This requires checking API server config or using kubectl get secrets -o yaml
        pass
```

---

## Further Reading

- [Kubernetes Security](https://kubernetes.io/docs/concepts/security/)
- [NSA Kubernetes Hardening](https://www.nsa.gov/Press-Room/Press-Releases/Article/2737985/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [Falco](https://falco.org/)
- [Kyverno](https://kyverno.io/)
- [AWS Security Best Practices](https://aws.amazon.com/security/)
- [Cloud Security Alliance](https://cloudsecurityalliance.org/)

---

*Cloud-native doesn't mean cloud-secure. Default deny. Encrypt everything. Minimal privileges. Runtime monitoring. Policy as code.*