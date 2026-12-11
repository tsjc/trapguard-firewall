class TrapguardCtl < Formula
  desc "Zero-dependency web exploit firewall CLI, rule auditor & offline log simulator"
  homepage "https://trapguardfirewall.com"
  url "https://trapguardfirewall.com/downloads/trapguard-latest.tar.gz"
  version "6.3.0"
  license "MIT"

  def install
    libexec.install "bin", "lib", "config"
    bin.write_exec_script libexec/"bin/trapguard-ctl"
    bash_completion.install "completions/trapguard-ctl.bash" => "trapguard-ctl" if File.exist?("completions/trapguard-ctl.bash")
    zsh_completion.install "completions/_trapguard-ctl" if File.exist?("completions/_trapguard-ctl")
    man1.install "docs/man/trapguard-ctl.1" if File.exist?("docs/man/trapguard-ctl.1")
  end

  test do
    assert_match "TrapGuard Firewall CLI", shell_output("#{bin}/trapguard-ctl help")
  end
end
