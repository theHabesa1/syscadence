terraform {
  required_version = ">= 1.5"

  required_providers {
    google = {
      source = "hashicorp/google"
      # Written against the provider documentation of December 2026.
      version = ">= 8.0, < 9.0"
    }
  }
}

provider "google" {
  project = var.project_id
}
