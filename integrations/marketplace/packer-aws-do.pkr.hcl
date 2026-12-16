# Packer template for TrapGuard pre-hardened AWS Marketplace AMI & DigitalOcean 1-Click App (#444, #445)
packer {
  required_plugins {
    amazon = { version = ">= 1.2.0", source = "github.com/hashicorp/amazon" }
    digitalocean = { version = ">= 1.1.0", source = "github.com/hashicorp/digitalocean" }
  }
}

source "amazon-ebs" "trapguard_almalinux9" {
  region        = "us-east-1"
  instance_type = "t3.micro"
  ssh_username  = "ec2-user"
  ami_name      = "trapguard-firewall-almalinux9-{{timestamp}}"
  source_ami_filter {
    filters     = { name = "AlmaLinux OS 9*", architecture = "x86_64" }
    owners      = ["679593333241"]
    most_recent = true
  }
}

source "digitalocean" "trapguard_ubuntu24" {
  image        = "ubuntu-24-04-x64"
  region       = "nyc3"
  size         = "s-1vcpu-1gb"
  ssh_username = "root"
  snapshot_name = "trapguard-firewall-ubuntu24-{{timestamp}}"
}

build {
  sources = ["source.amazon-ebs.trapguard_almalinux9", "source.digitalocean.trapguard_ubuntu24"]
  provisioner "shell" {
    inline = [
      "curl -fsSL https://trapguardfirewall.com/install.sh | sudo bash",
      "sudo /usr/local/bin/trapguard-ctl validate --strict --json"
    ]
  }
}
