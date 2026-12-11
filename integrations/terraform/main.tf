terraform {
  required_version = ">= 1.5.0"
}

variable "trapguard_preset" {
  type        = string
  default     = "standard"
  description = "TrapGuard protection preset (safe, standard, strict, wordpress, anti-ai)"
}

variable "extra_allowlist_cidrs" {
  type        = list(string)
  default     = []
  description = "Additional office/VPN CIDRs to whitelist automatically on boot"
}

output "cloud_init_user_data" {
  description = "Cloud-Init YAML user_data installing and configuring TrapGuard Firewall"
  value = <<-EOT
    #cloud-config
    runcmd:
      - curl -fsSL https://trapguardfirewall.com/install.sh | bash -s -- --yes
      - /usr/local/bin/trapguard-ctl preset ${var.trapguard_preset}
      %{for cidr in var.extra_allowlist_cidrs}- /usr/local/bin/trapguard-ctl allow ${cidr} "Terraform-managed"
      %{endfor}- /usr/local/bin/trapguard-ctl doctor --fix
  EOT
}
