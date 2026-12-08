# ADR 0004: Single-File Symlink-Safe Decoy Login Honeypot

- **Status:** Accepted
- **Context:** Shared hosting docroots are multi-tenant and owned by untrusted local accounts; planting directories or following symlinks risks privilege escalation or breaking real CMS admin panels.
- **Decision:** Plant only a single flat file (`/login.php`) strictly using `O_NOFOLLOW`, skip any docroot containing WordPress or an existing admin/login surface, inherit parent UID/GID, embed a per-server random marker (`tgdecoy...`), and redact the live marker from all public logs and feeds.
- **Consequences:** Zero collision with legitimate applications, symlink-attack immune, and near-100% precision instant attacker trapping.
