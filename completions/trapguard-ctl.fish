# Fish shell completion for trapguard-ctl
set -l cmds status detect doctor validate test-url test-line blocks unban unban-cidr ban-stdin allow mode sync-cloudflare cloudflare-realip discover-logs register rotate-token sync-crawlers sync-rules checkin test-master audit-rules profile-rules benchmark categories rules replay top sync-blocklist report export-blocks lookup check-ip privacy-test why-allowed history investigate explain-config diff-config inspect-log backup restore fw-dump fw-restore fw-reconcile import-allow health metrics bundle preset pause panic-unban exclude-site exclude-domain undo test-self watch upgrade reload waf-test waf-replay blame osm-check cms-inventory labyrinth-preview labyrinth-snippet decoy-gen uam-check apex-score compliance playbook csf-migrate-nft csf-compact nft-sos sysctl-plan quarantine webroot-audit persistence-audit config-diff verify-audit bench cve-status signals-top verify-bot incident-export scan trace-ip help
complete -c trapguard-ctl -f -n "not __fish_seen_subcommand_from $cmds" -a "$cmds"
complete -c trapguard-ctl -f -n "__fish_seen_subcommand_from preset" -a "safe standard strict wordpress anti-ai"
complete -c trapguard-ctl -f -n "__fish_seen_subcommand_from mode" -a "active dry-run"
complete -c trapguard-ctl -f -n "__fish_seen_subcommand_from categories" -a "list enable disable"
complete -c trapguard-ctl -f -n "__fish_seen_subcommand_from rules" -a "add remove stats export-pack import-pack"
complete -c trapguard-ctl -f -n "__fish_seen_subcommand_from pause" -a "15m 30m 1h 2h 6h off"
