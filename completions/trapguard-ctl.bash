# Bash tab-completion for trapguard-ctl
_trapguard_ctl_completions() {
    local cur prev cmds presets
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    cmds="status detect doctor validate test-url test-line blocks unban unban-cidr ban-stdin allow mode sync-cloudflare cloudflare-realip discover-logs register rotate-token sync-crawlers sync-rules checkin test-master audit-rules profile-rules benchmark categories rules replay top sync-blocklist report export-blocks lookup check-ip privacy-test why-allowed history investigate explain-config diff-config inspect-log backup restore fw-dump fw-restore fw-reconcile import-allow health metrics bundle preset pause panic-unban disable-domain enable-domain disable-user enable-user disable-reseller enable-reseller disabled exclude-site exclude-domain undo test-self watch upgrade reload waf-test waf-replay blame osm-check cms-inventory labyrinth-preview labyrinth-snippet decoy-gen uam-check apex-score compliance playbook csf-migrate-nft csf-compact nft-sos sysctl-plan quarantine webroot-audit persistence-audit config-diff verify-audit bench cve-status signals-top verify-bot incident-export scan trace-ip sbom rule-fp-check secret-audit seclang-import virtual-patch synproxy-plan bogon-chain conntrack-check unban-fp fp-rules fp-muted fp-slo audit-window waf-diff help"
    presets="safe standard strict wordpress anti-ai"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
        return 0
    fi

    case "${prev}" in
        preset)
            COMPREPLY=( $(compgen -W "${presets}" -- "${cur}") )
            ;;
        mode)
            COMPREPLY=( $(compgen -W "active dry-run" -- "${cur}") )
            ;;
        categories)
            COMPREPLY=( $(compgen -W "list enable disable" -- "${cur}") )
            ;;
        rules)
            COMPREPLY=( $(compgen -W "add remove stats export-pack import-pack" -- "${cur}") )
            ;;
        cloudflare-realip)
            COMPREPLY=( $(compgen -W "status install remove" -- "${cur}") )
            ;;
        import-allow)
            COMPREPLY=( $(compgen -W "csf fail2ban" -- "${cur}") )
            ;;
        pause)
            COMPREPLY=( $(compgen -W "15m 30m 1h 2h 6h off" -- "${cur}") )
            ;;
        enable|disable)
            COMPREPLY=( $(compgen -W "env_secrets ssh_keys wordlists cms_backups db_dumps site_archives vcs_dev java_containers cve_webshells editor_swap query_exploits offensive_scanners ai_scrapers wordpress_strict devops_exposures crypto_miners iot_router_exploits api_abuse ai_infra_exposures research_scanners seo_crawlers_commercial" -- "${cur}") )
            ;;
    esac
}
complete -F _trapguard_ctl_completions trapguard-ctl
