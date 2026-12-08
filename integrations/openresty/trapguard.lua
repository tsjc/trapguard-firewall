-- OpenResty / NGINX Lua shared-dict real-time TrapGuard blocker
-- Usage in nginx.conf:
--   lua_shared_dict trapguard_ips 20m;
--   access_by_lua_file /etc/nginx/lua/trapguard.lua;
local dict = ngx.shared.trapguard_ips
if not dict then
    return
end

local ip = ngx.var.remote_addr
if ip and dict:get(ip) then
    ngx.header["X-TrapGuard-Action"] = "blocked"
    return ngx.exit(ngx.HTTP_FORBIDDEN)
end
