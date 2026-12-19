<?php
declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use TrapGuard\PortalViews;
use TrapGuard\Store;

final class StoreAndEndpointsTest extends TestCase
{
    private string $tmpDir;
    private Store $store;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/tg_phpunit_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0700, true);
        $this->store = new Store($this->tmpDir);
    }

    protected function tearDown(): void
    {
        if (!is_dir($this->tmpDir)) {
            return;
        }
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($this->tmpDir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $f) {
            $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir($this->tmpDir);
    }

    public function testProtectedIpAutoDelistAndBuiltinWhitelist(): void
    {
        $cidrs = Store::builtinBotWhitelistCidrs();
        $this->assertGreaterThanOrEqual(50, count($cidrs));
        $this->assertContains('66.249.64.0/19', $cidrs);
        $this->assertContains('173.245.48.0/20', $cidrs);

        [$prot, $reason] = $this->store->isProtectedIp('66.249.66.1');
        $this->assertTrue($prot, 'Googlebot IP must be protected');
        $this->assertNotSame('', $reason);
    }

    public function testAuditLogHashChainAndTokenRotation(): void
    {
        $this->store->appendAudit('evt1', 'first', '127.0.0.1');
        $this->store->appendAudit('evt2', 'second', '127.0.0.1');
        $rows = $this->store->readAuditLog(10);
        $this->assertCount(2, $rows);
        $this->assertNotEmpty($rows[0]['entry_hash'] ?? '');
        $this->assertSame($rows[1]['entry_hash'], $rows[0]['prev_hash']);

        $reg = $this->store->registerServerToken(['node' => 'phpunit-node'], '198.51.100.10', true, false);
        $this->assertTrue(!empty($reg['ok']));
        $auth = $this->store->authenticateAgent((string)$reg['token'], '198.51.100.10', 'legacykey1234567890', false);
        $this->assertTrue(!empty($auth['ok']));
        $rot = $this->store->rotateServerToken($auth, '198.51.100.10');
        $this->assertTrue(!empty($rot['ok']));
        $this->assertNotSame($reg['token'], $rot['token']);
    }

    public function testRumWebVitalsIngestionAndP75Summary(): void
    {
        $this->assertFalse($this->store->recordRumMetric(['path' => '/'])['ok']);
        $this->assertTrue($this->store->recordRumMetric(['path' => '/', 'lcp_ms' => 320, 'cls' => 0.0, 'inp_ms' => 18, 'ttfb_ms' => 45])['ok']);
        $this->assertTrue($this->store->recordRumMetric(['path' => '/status', 'lcp_ms' => 410, 'cls' => 0.0, 'inp_ms' => 24, 'ttfb_ms' => 52])['ok']);
        $this->assertTrue($this->store->recordRumMetric(['path' => '/rules', 'lcp_ms' => 480, 'cls' => 0.0, 'inp_ms' => 31, 'ttfb_ms' => 60])['ok']);

        $rum = $this->store->getRumSummary();
        $this->assertSame(3, $rum['sample_count']);
        $this->assertLessThan(800.0, $rum['p75']['lcp_ms']);
        $this->assertLessThanOrEqual(0.01, $rum['p75']['cls']);
        $this->assertLessThan(50.0, $rum['p75']['inp_ms']);
        $this->assertTrue($rum['passing']['lcp']);
        $this->assertTrue($rum['passing']['cls']);
        $this->assertTrue($rum['passing']['inp']);
    }

    public function testGlobalAnonymousTelemetryExposesZeroServerIps(): void
    {
        $this->store->registerServerToken(['node' => 'eu-host-01', 'region' => 'eu-west'], '198.51.100.44', true, false);
        $tel = $this->store->getGlobalAnonymousTelemetry();
        $this->assertSame('anonymous_aggregate_only', $tel['privacy_mode']);
        $this->assertGreaterThanOrEqual(1, $tel['protected_servers']);
        $json = json_encode($tel);
        $this->assertStringNotContainsString('198.51.100.44', (string)$json);
        $this->assertStringNotContainsString('eu-host-01', (string)$json);
    }

    public function testLiveProxiesSsrfGuardsAndStatusPageRender(): void
    {
        $priv = $this->store->verifyProxyEndpoint('127.0.0.1', 1080);
        $this->assertFalse($priv['ok']);
        $prot = $this->store->verifyProxyEndpoint('8.8.8.8', 1080);
        $this->assertFalse($prot['ok']);

        PortalViews::setCspNonce('testnonce1234567890abcdef');
        $html = PortalViews::renderStatusPage($this->store, 'https://trapguardfirewall.com', 'TrapGuard');
        $this->assertStringContainsString('Anonymous Global Fleet Telemetry', $html);
        $this->assertStringContainsString('Core Web Vitals (RUM P75)', $html);
        $this->assertStringContainsString('nonce="testnonce1234567890abcdef"', $html);
        $this->assertStringContainsString('/api/rum', $html);
    }
}
