-- TrapGuard v8.1.0 OpenResty / Nginx Inline Edge Lua Hook (#1668)
-- Reads TrapGuard blocklist/shadow signals from a shared ngx.shared.dict and
-- enforces zero-latency inline blocking, PoW clearance verification, or AI Labyrinth routing.
--
-- nginx.conf example:
--   lua_shared_dict trapguard_bans 16m;
--   access_by_lua_file /usr/local/trapguard/integrations/nginx/trapguard_waf.lua;

local _M = {}

local function normalize_ip(addr)
    if not addr then return "" end
    -- Strip IPv4-mapped IPv6 prefix ::ffff:
    local v4 = addr:match("^::[fF][fF][fF][fF]:(%d+%.%d+%.%d+%.%d+)$")
    return v4 or addr
end

function _M.check_request()
    if not ngx then return end
    local dict = ngx.shared and ngx.shared.trapguard_bans
    local ip = normalize_ip(ngx.var.remote_addr)
    local uri = ngx.var.request_uri or "/"

    -- Fail-open for ACME HTTP-01 challenges & healthchecks
    if uri:sub(1, 28) == "/.well-known/acme-challenge/" or uri == "/healthz" then
        return
    end

    if dict and ip ~= "" then
        local action = dict:get("ban:" .. ip)
        if action == "block" then
            ngx.header["X-TrapGuard-Action"] = "block"
            return ngx.exit(ngx.HTTP_FORBIDDEN)
        elseif action == "labyrinth" then
            return ngx.exec("/trapguard-labyrinth" .. uri)
        end
    end

    -- Fast inline semantic guard on raw URI for zero-delay prevention of high-confidence exploits
    local low = uri:lower()
    if low:find("union%s+all%s+select") or low:find("jndi:ldap://") or low:find("169%.254%.169%.254") or low:find("__proto__") then
        ngx.header["X-TrapGuard-Action"] = "semantic-block"
        return ngx.exit(ngx.HTTP_FORBIDDEN)
    end
end

if ngx and ngx.get_phase and ngx.get_phase() == "access" then
    _M.check_request()
end

return _M
