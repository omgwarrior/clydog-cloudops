# ClyDog CloudOps

[![Python CI and DevSecOps](https://github.com/omgwarrior/clydog-cloudops/actions/workflows/python-ci.yml/badge.svg)](https://github.com/omgwarrior/clydog-cloudops/actions/workflows/python-ci.yml)

### Enterprise Infrastructure Lifecycle Automation Platform

A Python-first engineering platform designed to demonstrate
enterprise cloud infrastructure automation, software engineering,
Kubernetes GitOps, DevSecOps, Observability as Code, and
AI-assisted operations.

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Linux](https://img.shields.io/badge/Linux-Ubuntu%2024.04-orange)
![Kubernetes](https://img.shields.io/badge/Kubernetes-GitOps-blue)
![Status](https://img.shields.io/badge/Status-In%20Development-yellow)

## Project Objectives

- Automate enterprise infrastructure lifecycle operations.
- Develop reusable Python frameworks and REST APIs.
- Integrate AWS, Azure, GCP, Linux and Kubernetes.
- Implement infrastructure and observability as code.
- Automate CI/CD using GitHub Actions.
- Integrate cybersecurity throughout the software lifecycle.
- Demonstrate AI-assisted SRE and infrastructure operations.

## Proposed Architecture

```mermaid
flowchart TD
    A[Python FastAPI and CLI] --> B[Lifecycle Automation Engine]
    B --> C[Terraform and Ansible]
    B --> D[Cloud Provider APIs]
    B --> E[Kubernetes APIs]
    C --> F[AWS Azure GCP Linux]
    D --> F
    E --> G[Kubernetes EKS AKS GKE]
    F --> H[OpenTelemetry Collector]
    G --> H
    A --> H
    H --> I[Prometheus]
    H --> J[Loki]
    H --> K[Tempo]
    I --> L[Grafana]
    J --> L
    K --> L
    I --> M[Alertmanager]
    M --> N[AI-Assisted Operations]
    N --> O[Human Approval and Remediation]
    P[GitHub Actions] --> Q[Testing and Security]
    Q --> R[Artifact Registry]
    R --> S[Helm and Argo CD]
    S --> G
```

## Technology Stack

| Engineering Domain | Technologies |
|---|---|
| Software Engineering | Python, FastAPI, OOP, AsyncIO, Boto3, Go |
| Operating Systems | Linux, Ubuntu, RHEL, UNIX |
| Cloud Platforms | AWS, Azure, GCP |
| Infrastructure as Code | Terraform, Ansible, Packer |
| Containerization | Docker, Kubernetes, EKS, AKS, GKE |
| GitOps | Helm, Argo CD, Kustomize |
| CI/CD | GitHub, GitHub Actions |
| Metrics | Prometheus, PromQL |
| Visualization | Grafana |
| Distributed Tracing | OpenTelemetry, Tempo, TraceQL |
| Centralized Logging | Loki, LogQL |
| Alerting | Alertmanager |
| Cybersecurity | Trivy, Bandit, Vault, IAM, OIDC, SBOM |
| Testing | Pytest, Ruff, mypy |
| Enterprise Integration | ServiceNow, CMDB, Jira, JFrog |
| Agentic AI | Claude, OpenAI, MCP, RAG, Ollama |

## Infrastructure Lifecycle

1. Discovery and inventory
2. Architecture and configuration planning
3. Security and compliance assessment
4. Provisioning
5. Configuration management
6. Patching and vulnerability remediation
7. Software and infrastructure upgrades
8. Rolling deployments
9. Observability and health validation
10. Incident analysis and recovery
11. Rollback and disaster recovery
12. Decommissioning and documentation

## Observability as Code

The planned observability framework includes:

- Infrastructure and application metrics
- Prometheus recording and alerting rules
- Grafana dashboards managed through Git
- OpenTelemetry instrumentation and collection
- Distributed tracing with Tempo
- Centralized logging with Loki
- Kubernetes and Linux monitoring
- SLI, SLO and error-budget management
- Pre-change and post-change validation
- Automated incident correlation
- AI-assisted root cause analysis

## CI/CD and DevSecOps

GitHub Actions will automate:

- Python linting and static analysis
- Unit and integration testing
- Dependency vulnerability scanning
- Secret detection
- Container image scanning
- SBOM generation and artifact signing
- Terraform and Ansible validation
- Helm chart validation
- GitOps deployment promotion
- Observability configuration validation
- Post-deployment health verification

## Development Roadmap

- [x] Initialize local Git repository
- [x] Configure GitHub SSH authentication
- [x] Establish remote repository connectivity
- [ ] Implement Python application framework
- [ ] Configure GitHub Actions CI/CD
- [ ] Implement FastAPI REST endpoints
- [ ] Implement Linux infrastructure discovery
- [ ] Implement Prometheus metrics
- [ ] Configure OpenTelemetry Collector
- [ ] Deploy Grafana, Loki and Tempo
- [ ] Implement AWS infrastructure discovery
- [ ] Integrate Terraform and Ansible
- [ ] Implement Kubernetes lifecycle automation
- [ ] Implement Helm and Argo CD
- [ ] Integrate enterprise ITSM and CMDB
- [ ] Implement AI-assisted operations

## Security and Responsible Automation

This project uses synthetic demonstration data.

No customer information, production credentials, proprietary
configurations or confidential infrastructure details are included.

Infrastructure-changing operations will require explicit approval.
Local development and read-only discovery are prioritized before
cloud resource provisioning.

## Development Environment

- Windows 11 with WSL2
- Ubuntu 24.04 LTS
- Python 3.12
- Docker
- Local k3d Kubernetes cluster
- Git and GitHub
- GitHub Actions

## Author

**Alvin Fredrick Cly**

Enterprise Infrastructure Architect | Software Engineer |
SRE | DevOps | Cloud Automation | Observability | AI

U.S. Marine Corps Veteran

- GitHub: https://github.com/omgwarrior
- LinkedIn: https://www.linkedin.com/in/alvincly/

## Project Status

Active development. Technologies and architectural components
listed above represent the intended implementation roadmap.
Completed capabilities will be documented as they are verified.

## Governed Agentic AI

ClyDog CloudOps includes an evidence-grounded security investigation
agent using local Ollama/Qwen models, structured output, read-only
tool calling, deterministic security priorities, and auditable
remediation recommendations.

[Agentic AI architecture and demonstration](docs/security/agentic-ai-demo.md)

The security policy remains independent of AI decisions. Neither
the model nor its tools can authorize infrastructure changes or
production releases.

## Engineering Demonstration

[Engineering Portfolio](docs/portfolio/SHOWCASE.md)

Run `make showcase-live` for the laboratory demonstration.
