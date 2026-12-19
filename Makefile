.PHONY: test syntax audit bench sbom native release install clean

PERL ?= perl
CC ?= cc
VERSION ?= 7.7.0
DIST_NAME := trapguard-$(VERSION)

syntax:
	@bash -n install.sh install-standalone.sh install-master.sh uninstall.sh directadmin/admin/index.html
	@for f in lib/TrapGuard/*.pm bin/* whm/cgi/trapguard/index.cgi; do \
		$(PERL) -Ilib -c "$$f" >/dev/null || exit 1; \
	done
	@echo "Syntax checks passed."

audit:
	@TRAPGUARD_CONFIG_DIR="$$PWD/config" $(PERL) -Ilib bin/trapguardd --check
	@TRAPGUARD_CONFIG_DIR="$$PWD/config" $(PERL) -Ilib bin/trapguard-ctl audit-rules

test: syntax audit
	@prove -l t/

bench:
	@TRAPGUARD_CONFIG_DIR="$$PWD/config" $(PERL) -Ilib bin/trapguard-ctl benchmark --lines 10000

sbom:
	@$(PERL) -MJSON::PP -MPOSIX=strftime -e 'print JSON::PP->new->utf8->canonical->pretty->encode({bomFormat=>"CycloneDX",specVersion=>"1.5",version=>1,metadata=>{timestamp=>strftime("%Y-%m-%dT%H:%M:%SZ",gmtime()),component=>{type=>"application",name=>"trapguard-firewall",version=>"$(VERSION)",licenses=>[{license=>{id=>"MIT"}}],description=>"Zero-dependency multi-platform web exploit firewall and threat intelligence suite"}},components=>[]});' > sbom.cdx.json
	@echo "Generated CycloneDX SBOM: sbom.cdx.json (0 external dependencies)"

native:
	@$(CC) -O2 -Wall -Wextra -o integrations/native/tg_fastlog integrations/native/tg_fastlog.c
	@$(CC) -O2 -Wall -Wextra -o integrations/ebpf/tg_af_xdp_adapter integrations/ebpf/tg_af_xdp_adapter.c
	@echo "Built optional native accelerators: integrations/native/tg_fastlog & integrations/ebpf/tg_af_xdp_adapter"

release: sbom
	@SOURCE_DATE_EPOCH=$${SOURCE_DATE_EPOCH:-$$(git log -1 --format=%ct 2>/dev/null || date +%s)}; \
	COPYFILE_DISABLE=1 tar --sort=name --mtime="@$$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
		--exclude='.git' --exclude='.DS_Store' --exclude='._*' --exclude='website/downloads/*.tar.gz' \
		-czf "$(DIST_NAME).tar.gz" . 2>/dev/null || \
	COPYFILE_DISABLE=1 tar --exclude='.git' --exclude='.DS_Store' --exclude='._*' --exclude='website/downloads/*.tar.gz' \
		-czf "$(DIST_NAME).tar.gz" .
	@shasum -a 256 "$(DIST_NAME).tar.gz" > "$(DIST_NAME).tar.gz.sha256" 2>/dev/null || sha256sum "$(DIST_NAME).tar.gz" > "$(DIST_NAME).tar.gz.sha256"
	@echo "Built reproducible release tarball: $(DIST_NAME).tar.gz"

install:
	@bash ./install.sh

clean:
	@rm -f trapguard-*.tar.gz trapguard-*.tar.gz.sha256 sbom.cdx.json integrations/native/tg_fastlog integrations/ebpf/tg_af_xdp_adapter
