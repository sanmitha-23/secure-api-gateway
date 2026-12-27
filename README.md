# Secure API Gateway

A Spring Boot API gateway that centralizes authentication, request
sanitization, rate limiting, and observability in front of backend
services - so individual services don't need to reimplement these
checks themselves.

**Live demo:** https://secure-api-gateway-wgv0.onrender.com/
*(free-tier hosting - the service spins down after 15 min of
inactivity and takes ~1 min to wake on the first request)*

## Why this project

Built to demonstrate, as a standalone and fully testable project, the
same "centralize the security check once, apply it everywhere"
pattern used in production systems that harden many REST endpoints at
once - rather than patching each endpoint individually.

## Features

- **JWT authentication** at the gateway edge - a single filter
  establishes identity before any request reaches business logic
- **Input sanitization** - SQL Injection and XSS detection via
  canonicalization (closes common encoding-bypass tricks) and
  structural pattern matching, deliberately avoiding naive keyword
  blacklisting to reduce false positives on legitimate input
- **Malicious file upload validation** - verifies actual file content
  via Apache Tika (magic-byte detection), not just filename/
  Content-Type headers, which are trivially spoofable
- **Redis-backed rate limiting** - fixed-window, per-user (falls back
  to per-IP for unauthenticated requests), correct across multiple
  gateway instances since state lives in Redis, not memory
- **Prometheus metrics** - custom counters tracking blocked requests
  by reason (`sqli`, `xss`, `rate_limit`, `file_upload`), visualized
  in a Grafana dashboard
- **Fully containerized** - one `docker compose up` starts the
  gateway, Redis, Prometheus, and Grafana together

## Try it live

The demo is deployed at **https://secure-api-gateway-wgv0.onrender.com**

> Free-tier note: the service sleeps after 15 minutes of inactivity.
> The first request may take up to 60 seconds to wake it.
> To keep it warm, add a UptimeRobot monitor pinging `/actuator/health` every 5 minutes.

### 1. Get a token

```bash
curl -s -X POST https://secure-api-gateway-wgv0.onrender.com/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"demo","password":"demo1234"}' | jq .
```
Expected:
```json
{ "token": "<jwt>" }
```

```bash
TOKEN=<paste the token value here>
BASE=https://secure-api-gateway-wgv0.onrender.com
```

### 2. Normal request — passes

```bash
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/gateway/users"
```
Expected: `[{"id":1,"name":"Alice"},{"id":2,"name":"Bob"}]`

### 3. SQL injection — blocked

```bash
curl -s "$BASE/api/gateway/users?search=%27%20OR%20%271%27%3D%271" \
  -H "Authorization: Bearer $TOKEN"
```
Expected: HTTP 400 with `Request rejected: potentially malicious input detected.`

### 4. XSS — blocked

```bash
curl -s "$BASE/api/gateway/users?comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E" \
  -H "Authorization: Bearer $TOKEN"
```
Expected: HTTP 400 with `Request rejected: potentially malicious input detected.`

### 5. Spoofed file upload — rejected

```bash
echo "this is not an image" > fake.png
curl -s -X POST "$BASE/api/gateway/upload" \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@fake.png"
```
Expected: HTTP 400 with `Rejected: File content does not match its declared type (claimed: image/png, detected: text/plain).`

### 6. Rate limit — triggers after 20 requests

```bash
for i in $(seq 1 25); do
  curl -s -o /dev/null -w '%{http_code} ' -H "Authorization: Bearer $TOKEN" "$BASE/api/gateway/users"
done; echo
```
Expected: `200 200 200 … 200 429 429 429 429 429`
(20 successes, then 5 rejections)

### 7. Grafana dashboard

Prometheus and Grafana run locally alongside the app.
Start the full stack with `docker compose up --build` and open
`http://localhost:3000` (login `admin` / `admin`).

## Monitoring & Observability

The application exposes custom security metrics through Spring Boot Actuator and Micrometer. Prometheus collects these metrics, and Grafana provides a dashboard to visualize blocked requests.

The local Docker Compose setup includes:

- **Prometheus** – scrapes application metrics from the gateway.
- **Grafana** – visualizes security events using Prometheus as its data source.
- **Micrometer counters** – track blocked requests by rejection reason.

### Security Metrics

The `gateway.security.blocked` counter is tagged by rejection reason:

| Reason | Description |
|---|---|
| `sqli` | Requests blocked by SQL injection detection |
| `xss` | Requests blocked by cross-site scripting detection |
| `file_upload` | Uploads rejected by file validation |
| `rate_limit` | Requests rejected after exceeding the rate limit |

### View the Dashboard Locally

Start the application and monitoring stack:

```bash
docker compose up -d --build
```

Access the services locally:

| Service | URL |
|---|---|
| Gateway | http://localhost:8080 |
| Prometheus | http://localhost:9090 |
| Grafana | http://localhost:3000 |
| Gateway metrics | http://localhost:8080/actuator/prometheus |

Open Grafana and view the **Blocked Requests by Reason** dashboard.

## AWS Deployment

The application can also be deployed on an AWS EC2 instance using a separate Docker Compose configuration. This keeps the local development stack unchanged while providing a lightweight cloud deployment.

### Deployment Architecture

```mermaid
flowchart TD
    A[Internet / Client] -->|HTTP :80| B[Caddy Reverse Proxy]
    B -->|Allowed requests| C[Spring Boot Gateway :8080]
    B -->|Prometheus endpoint| D[403 Forbidden]
    C --> E[(Redis :6379)]
```

- **EC2:** Amazon Linux 2023 instance running Docker and Docker Compose.
- **Caddy:** Public entry point on port 80. Reverse-proxies application requests to the gateway and blocks public access to Prometheus metrics.
- **Gateway:** Spring Boot application, bound to the EC2 loopback interface on port 8080.
- **Redis:** Password-protected and accessible only through the private Docker network. Data is persisted using a Docker volume.
- **Prometheus/Grafana:** Not deployed on EC2 to keep resource usage low. The application still exposes metrics internally.

### Prerequisites

- AWS EC2 instance running Amazon Linux 2023.
- Docker Engine and Docker Compose plugin installed.
- SSH access using an EC2 key pair.
- Security group allowing SSH (port 22) from your IP and HTTP (port 80) from the internet.
- Docker running on the local machine to build the application image.

### 1. Prepare the EC2 instance

Connect to the instance:

```bash
ssh -i <key-file.pem> ec2-user@<EC2_PUBLIC_IP>
```

Install and start Docker if not already installed:

```bash
sudo dnf install docker -y
sudo systemctl enable --now docker
sudo usermod -aG docker ec2-user
```

Reconnect to SSH after adding the user to the Docker group.

Install the Docker Compose plugin if required and verify:

```bash
docker --version
docker compose version
```

### 2. Configure environment variables

Create an EC2-only `.env` file in the project directory:

```bash
cd ~/secure-api-gateway
umask 077

cat > .env <<EOF
JWT_SECRET=$(openssl rand -hex 32)
DEMO_USERNAME=gateway-demo
DEMO_PASSWORD=$(openssl rand -hex 16)
REDIS_PASSWORD=$(openssl rand -hex 32)
EOF

chmod 600 .env
```

The `.env` file contains application credentials and secrets. It must never be committed to version control.

### 3. Build and transfer the application image

Build the AWS image locally:

```bash
docker build -t secure-api-gateway:aws .
```

Transfer it to EC2:

```bash
docker save secure-api-gateway:aws | gzip | \
ssh -i <key-file.pem> ec2-user@<EC2_PUBLIC_IP> \
'gunzip | docker load'
```

This avoids requiring a public container registry.

### 4. Start the AWS deployment

From the EC2 project directory:

```bash
docker compose --env-file .env -f docker-compose.aws.yml config --quiet

docker compose --env-file .env -f docker-compose.aws.yml up -d
```

Check the running containers:

```bash
docker compose --env-file .env -f docker-compose.aws.yml ps
```

### 5. Verify the deployment

Check application health:

```bash
curl -i http://localhost/actuator/health
```

Check that public Prometheus access is blocked:

```bash
curl -i http://localhost/actuator/prometheus
```

Expected: HTTP 403 Forbidden.

Check sensitive Actuator endpoints:

```bash
curl -i http://localhost/actuator/env
curl -i http://localhost/actuator/beans
curl -i http://localhost/actuator/heapdump
curl -i http://localhost/actuator/configprops
```

Expected: HTTP 403 Forbidden.

Test login:

```bash
curl -i -X POST http://localhost/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"gateway-demo","password":"<DEMO_PASSWORD>"}'
```

Use the JWT returned by login to test an authenticated endpoint:

```bash
curl -i http://localhost/api/gateway/users \
  -H "Authorization: Bearer <JWT_TOKEN>"
```

### 6. Deployment management

View logs:

```bash
docker compose --env-file .env -f docker-compose.aws.yml logs -f
```

Stop the application containers:

```bash
docker compose --env-file .env -f docker-compose.aws.yml down
```

Start them again:

```bash
docker compose --env-file .env -f docker-compose.aws.yml up -d
```

Redis data is retained in its Docker volume when containers are stopped or removed without deleting volumes.

The EC2 instance can be stopped from the AWS Console when the deployment is not required. Its EBS storage remains attached, but its public IPv4 address may change after restarting.

### AWS Deployment Security Decisions

- The gateway's host port is bound to `127.0.0.1:8080`, preventing direct public access.
- Caddy is the only public application entry point.
- Redis has no host port mapping and requires password authentication.
- Sensitive Actuator endpoints are not publicly accessible.
- Caddy explicitly returns HTTP 403 for `/actuator/prometheus`.
- Application secrets are supplied through environment variables and kept outside the Git repository.
- This deployment currently uses HTTP, so credentials, JWT bearer tokens, and API traffic are not encrypted in transit. Do not use this configuration for sensitive production traffic.
- HTTPS can be enabled by configuring a domain name pointing to the EC2 instance and allowing inbound TCP port 443. Caddy can then automatically provision and renew TLS certificates.

## Kubernetes Deployment

The application can also be deployed locally on Kubernetes using [Kind](https://kind.sigs.k8s.io/). This setup demonstrates container orchestration, service discovery, ingress routing, horizontal replication, and network-level traffic isolation.

### Kubernetes Architecture

```mermaid
flowchart TD
    A[Client] --> B[Traefik Ingress Controller]
    B --> C[Gateway ClusterIP Service]
    C --> D[Gateway Pod 1]
    C --> E[Gateway Pod 2]
    C --> F[Gateway Pod 3]
    D --> G[Redis Service]
    E --> G
    F --> G
    G --> H[(Redis Pod)]
    I[Calico NetworkPolicies] -.-> C
    I -.-> G
```

### Technology and Components

- **Kind:** Runs a local Kubernetes cluster using Docker containers.
- **Calico v3.33.1:** Provides the Container Network Interface (CNI) and enforces Kubernetes NetworkPolicies.
- **Traefik:** Ingress controller installed using Helm chart v43.4.0.
- **Gateway:** Three Spring Boot application replicas managed by a Kubernetes Deployment.
- **Redis:** A single Redis replica used for shared rate-limit state.
- **ClusterIP Services:** Provide stable internal endpoints for Gateway and Redis.
- **NetworkPolicies:** Restrict incoming traffic to Gateway and Redis pods.

### Prerequisites

- Docker
- Kind
- kubectl
- Helm
- JDK 25

### 1. Create the Kind cluster

The cluster uses a custom Pod CIDR of `192.168.0.0/16`. The default Kind CNI is disabled because Calico will provide networking.

```bash
kind create cluster \
  --name secure-gateway-calico \
  --config kind-calico.yaml
```

Verify the cluster:

```bash
kubectl get nodes
kubectl config current-context
```

### 2. Install Calico

Download the official Calico v3.33.1 manifest:

```bash
curl -LO https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml
```

Configure `CALICO_IPV4POOL_CIDR` in the `calico-node` DaemonSet to match the Pod CIDR configured in `kind-calico.yaml`:

```yaml
- name: CALICO_IPV4POOL_CIDR
  value: "192.168.0.0/16"
```

Apply the manifest:

```bash
kubectl apply -f calico.yaml
```

Wait for the node and Calico components to become ready:

```bash
kubectl get nodes
kubectl get pods -A
```

### 3. Build and load the application image

Build the Gateway Docker image locally:

```bash
docker compose build gateway
```

Load the image into the Kind cluster:

```bash
kind load docker-image secure-api-gateway-gateway:latest \
  --name secure-gateway-calico
```

This makes the locally built image available to Kubernetes without requiring a container registry.

### 4. Configure application secrets

Create a Kubernetes Secret for the application credentials. The values below are examples; use appropriate demo credentials and a securely generated JWT secret.

```bash
export JWT_SECRET="$(openssl rand -base64 32)"
export DEMO_USERNAME="demo"
export DEMO_PASSWORD="demo1234"

kubectl create secret generic gateway-secrets \
  --from-literal=JWT_SECRET="$JWT_SECRET" \
  --from-literal=DEMO_USERNAME="$DEMO_USERNAME" \
  --from-literal=DEMO_PASSWORD="$DEMO_PASSWORD"

unset JWT_SECRET DEMO_USERNAME DEMO_PASSWORD
```

Secrets are created directly in Kubernetes and are not stored in the Git repository.

### 5. Deploy Gateway and Redis

Apply the ConfigMap and application resources:

```bash
kubectl apply -f k8s/configmap.yaml
kubectl apply -f k8s/redis.yaml
kubectl apply -f k8s/redis-service.yaml
kubectl apply -f k8s/gateway.yaml
kubectl apply -f k8s/gateway-service.yaml
```

The ConfigMap provides non-sensitive application configuration, while the Secret provides credentials.

The Gateway Deployment creates three replicas. Kubernetes Services provide stable internal endpoints for Gateway and Redis.

Verify the deployments:

```bash
kubectl get deployments
kubectl get pods
kubectl get services
```

### 6. Install Traefik using Helm

Add the Traefik Helm repository:

```bash
helm repo add traefik https://traefik.github.io/charts
helm repo update
```

Install Traefik with a ClusterIP Service:

```bash
helm install traefik traefik/traefik \
  --namespace traefik \
  --create-namespace \
  --version 43.4.0 \
  --set service.type=ClusterIP \
  --wait \
  --timeout 3m
```

Verify the installation:

```bash
kubectl get pods -n traefik
kubectl get services -n traefik
kubectl get ingressclass
```

### 7. Configure Ingress routing

Apply the Ingress resource:

```bash
kubectl apply -f k8s/ingress.yaml
```

The Ingress routes incoming HTTP requests through Traefik to the Gateway ClusterIP Service.

Verify:

```bash
kubectl get ingress
kubectl describe ingress gateway
```

### 8. Configure network isolation with Calico NetworkPolicies

Apply a default-deny ingress policy to pods in the default namespace:

```bash
kubectl apply -f k8s/default-deny-ingress.yaml
```

Allow traffic from the Traefik namespace to Gateway pods:

```bash
kubectl apply -f k8s/allow-traefik-to-gateway.yaml
```

Allow Gateway pods to communicate with Redis on TCP port 6379:

```bash
kubectl apply -f k8s/allow-gateway-to-redis.yaml
```

These policies restrict incoming traffic:

- Gateway accepts incoming traffic from the Traefik namespace on port 8080.
- Redis accepts incoming traffic only from Gateway pods on port 6379.
- Other incoming pod traffic in the default namespace is denied unless explicitly allowed.

Verify the policies:

```bash
kubectl get networkpolicies
```

### 9. Access and verify the application

Forward local port 8080 to the Traefik Service:

```bash
kubectl port-forward -n traefik service/traefik 8080:80
```

Keep this terminal running.

In another terminal, check application health:

```bash
curl -i http://localhost:8080/actuator/health
```

Check readiness:

```bash
curl -i http://localhost:8080/actuator/health/readiness
```

Get a JWT using the demo credentials configured in Step 4:

```bash
curl -s -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"demo","password":"demo1234"}'
```

Use the returned JWT to access a protected endpoint:

```bash
TOKEN="<paste-your-token-here>"

curl http://localhost:8080/api/gateway/users \
  -H "Authorization: Bearer $TOKEN"
```

Expected response:

```json
[
  {"id":1,"name":"Alice"},
  {"id":2,"name":"Bob"}
]
```

### 10. Verify network policy enforcement

The network policies can be tested using a temporary pod.

Create a test pod:

```bash
kubectl run network-test \
  --image=busybox:1.36 \
  --restart=Never \
  --command -- sleep 3600
```

Attempt to access the Gateway Service directly:

```bash
kubectl exec network-test -- \
  wget -T 5 -qO- http://gateway:8080/actuator/health
```

Attempt to access Redis directly:

```bash
kubectl exec network-test -- \
  nc -z -w 5 redis 6379
```

Both connections should be blocked by the ingress NetworkPolicies.

Remove the temporary test pod:

```bash
kubectl delete pod network-test
```

The application should still be accessible through Traefik, demonstrating that the explicitly allowed traffic paths continue to work.

### Deployment management

Inspect the cluster resources:

```bash
kubectl get nodes
kubectl get pods -A
kubectl get deployments
kubectl get services
kubectl get ingress
kubectl get networkpolicies
```

View Gateway logs:

```bash
kubectl logs deployment/gateway
```

View Redis logs:

```bash
kubectl logs deployment/redis
```

Delete the Kubernetes deployment resources when no longer required:

```bash
kubectl delete -f k8s/
```

The Kind cluster can be deleted separately:

```bash
kind delete cluster --name secure-gateway-calico
```

### Kubernetes Deployment Notes

- This is a local Kubernetes learning environment using Kind, not a managed production cluster.
- The Gateway runs three replicas, while Redis runs a single replica.
- Redis does not currently use persistent storage in this Kubernetes configuration.
- Calico enforces ingress NetworkPolicies; egress traffic is not default-denied.
- Traefik is exposed through a local port-forward rather than a public LoadBalancer.
- The application image is loaded directly into Kind instead of being pulled from a container registry.
- Kubernetes Secrets are created locally and are not committed to version control.

## Architecture

### Application Request Flow

```mermaid
flowchart TD
    A[Client] --> B[Input Sanitization Filter]
    B --> C[JWT Authentication Filter]
    C --> D[Redis Rate Limit Filter]
    D --> E[Gateway Controller]
    E -->|HTTP request - RestClient| F[Internal Mock Downstream Controller]
```

The request passes through a sequence of filters before reaching the Gateway Controller. Each filter acts as a centralized checkpoint for its respective responsibility, avoiding duplicated checks across individual endpoints.

The Gateway Controller uses Spring's `RestClient` to make an HTTP request to an internal mock endpoint. The downstream controller is part of the same Spring Boot application and is not deployed as a separate service.

## Tech stack

Java 25 · Spring Boot 4.1 · Spring Security 7 · Redis (Lettuce) ·
Apache Tika · Micrometer/Prometheus · Docker Compose · JUnit 5 /
AssertJ

## Running locally

**Requires:** JDK 25, Docker & Docker Compose

```bash
export JWT_SECRET="<a real 256-bit base64 secret - generate via: openssl rand -base64 32>"
docker compose up --build
```

This starts:
- Gateway → `http://localhost:8080`
- Prometheus → `http://localhost:9090`
- Grafana → `http://localhost:3000` (login: `admin` / `admin`)

### Try it out

Get a JWT using the demo credentials:

```bash
curl -s -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"demo","password":"demo1234"}'
```

Copy the `token` value from the response and set it:
```bash
TOKEN="<paste-your-token-here>"
```

Call a protected route:
```bash
curl http://localhost:8080/api/gateway/users \
  -H "Authorization: Bearer $TOKEN"
```

Try a request without a token:
```bash
curl -i http://localhost:8080/api/gateway/users
```

## Screenshots

**Grafana dashboard - blocked requests by reason:**
![Grafana dashboard showing blocked requests by reason](docs/screenshots/grafana-blocked-requests.png)

**A SQL injection attempt blocked on the live deployment:**
![SQLi payload rejected](docs/screenshots/sqli-blocked-live.png)

**Live health check:**
![Health check returning UP](docs/screenshots/health-check-live.png)

## Limitations

- **Mock downstream service:** No real database is connected behind the downstream service. The project focuses on gateway-level security controls.
- **Local monitoring:** Prometheus and Grafana are available through Docker Compose for local demonstration; they are not hosted with the public Render deployment.
- **Fixed-window rate limiting:** The Redis-backed rate limiter uses fixed 60-second windows. Requests near a window boundary may temporarily exceed the nominal limit across two adjacent windows.
- **Heuristic input detection:** SQL injection and XSS detection use pattern matching and canonicalization. These controls are defense-in-depth measures, not replacements for parameterized queries, output encoding, and other application-level protections.
- **Kubernetes environment:** The Kind deployment is a local learning environment. It uses a single Redis replica without persistent storage, and Traefik is exposed through port-forwarding rather than a public LoadBalancer.

## Design Decisions and Trade-offs

### Structural pattern matching over keyword blacklists

The input sanitization filter uses canonicalization and pattern-based detection rather than blocking requests based on suspicious keywords alone. Keyword blacklists can reject legitimate input containing terms such as `select` or `script`, while missing payloads that use encoding or formatting variations.

This approach improves detection of common SQL injection and XSS payloads, but it is still heuristic. It cannot replace parameterized queries, context-aware output encoding, or other protections at the application layer.

### File content validation over client-supplied metadata

File uploads are validated using Apache Tika to inspect file content and detect its type. The validator does not trust the filename or the `Content-Type` header, since both are controlled by the client and can be spoofed.

Magic-byte and content-based detection provides a stronger signal than metadata alone, but it does not prove that a file is harmless. Production systems should also consider file size limits, storage isolation, malware scanning, and safe file handling.

### Redis-backed rate limiting over in-memory counters

Rate-limit state is stored in Redis instead of local application memory. This allows multiple gateway instances to share the same request counters and avoids each instance enforcing an independent limit.

The current implementation uses a fixed-window algorithm because it is straightforward and efficient. Its trade-off is the possibility of bursts around window boundaries. A sliding-window or token-bucket algorithm would provide smoother traffic control at higher scale.

### A mock downstream service for focused gateway testing

The downstream endpoint is intentionally mocked and runs within the same application deployment. This keeps the project focused on demonstrating gateway-level security controls without introducing a separate service or database.

The trade-off is that the downstream endpoint is not independently deployed. Although the Kubernetes setup demonstrates network-level isolation between the Gateway and Redis using Calico NetworkPolicies, it does not yet demonstrate network isolation, service-to-service authentication, or failure handling between independently deployed gateway and downstream services.

## What I'd improve at scale

- Replace the environment-configured demo credentials with a persistent user store and proper password hashing
- Move from fixed-window to a sliding-window or token-bucket rate
  limiter to close the window-boundary burst issue
- Split the downstream mock service into an actually separate
  deployment, to prove the gateway pattern across a real network
  boundary rather than same-process routing
- Key rotation support (multiple valid signing keys via a `kid`
  claim), rather than a single static JWT secret
- A hosted, always-on observability stack instead of local-only
  Grafana

## License

This project is licensed under the [MIT License](LICENSE).
