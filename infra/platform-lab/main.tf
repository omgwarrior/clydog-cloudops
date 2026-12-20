terraform {
  required_version = ">= 1.5.0"

  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "2.38.0"
    }
  }

  backend "local" {}
}

variable "kubeconfig" {
  type = string
}

provider "kubernetes" {
  config_path    = var.kubeconfig
  config_context = "k3d-clydog-lab"
}

resource "kubernetes_namespace_v1" "lab" {
  metadata {
    name = "clydog-platform-lab"

    labels = {
      "app.kubernetes.io/managed-by"               = "terraform"
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "v1.35"
      "pod-security.kubernetes.io/audit"           = "restricted"
      "pod-security.kubernetes.io/audit-version"   = "v1.35"
      "pod-security.kubernetes.io/warn"            = "restricted"
      "pod-security.kubernetes.io/warn-version"    = "v1.35"
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "kubernetes_resource_quota_v1" "lab" {
  metadata {
    name      = "platform-resource-quota"
    namespace = kubernetes_namespace_v1.lab.metadata[0].name
  }

  spec {
    hard = {
      pods              = "10"
      "requests.cpu"    = "2"
      "requests.memory" = "2Gi"
      "limits.cpu"      = "4"
      "limits.memory"   = "4Gi"
    }
  }
}

resource "kubernetes_network_policy_v1" "default_deny" {
  metadata {
    name      = "default-deny"
    namespace = kubernetes_namespace_v1.lab.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
  }
}
