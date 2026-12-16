# TrapGuard Firewall — Ruby Rack Middleware (#915)
require 'net/http'
require 'set'

module TrapGuard
  class RackMiddleware
    def initialize(app, feed_url: 'https://trapguardfirewall.com/feeds/blocklist.txt', ttl: 300)
      @app = app
      @feed_url = feed_url
      @ttl = ttl
      @ips = Set.new
      @loaded_at = 0
    end

    def call(env)
      refresh_if_stale
      ip = env['HTTP_CF_CONNECTING_IP'] || env['REMOTE_ADDR'].to_s
      return [403, { 'Content-Type' => 'text/plain' }, ["Blocked by TrapGuard Firewall\n"]] if @ips.include?(ip)
      @app.call(env)
    end

    private
    def refresh_if_stale
      return if (Time.now.to_i - @loaded_at) < @ttl
      body = Net::HTTP.get(URI(@feed_url))
      @ips = body.lines.map(&:strip).reject { |l| l.empty? || l.start_with?('#') }.to_set
      @loaded_at = Time.now.to_i
    rescue StandardError
      @loaded_at = Time.now.to_i
    end
  end
end
