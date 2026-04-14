# Workspace Admin Auditor MCP

Audit Google Workspace roles, groups, OAuth grants, and user hygiene risks from one read-first MCP server.

## Tools

| Tool | Description |
|------|-------------|
| `audit_admin_roles` | Reviews high-privilege Workspace role assignments |
| `audit_oauth_grants` | Flags risky third-party OAuth app scopes |
| `audit_group_exposure` | Finds broad or admin-adjacent groups |
| `audit_user_hygiene` | Flags suspended or long-inactive users |

## Quick Start

```bash
npm install
npm test
npm run build
node dist/index.js
```

## Required credentials

| Variable | Required | Description |
|----------|----------|-------------|
| `GOOGLE_CLIENT_ID` | Yes | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | Yes | Google OAuth client secret |
| `GOOGLE_REFRESH_TOKEN` | Yes | Refresh token for the Workspace admin account |

## Notes

- This server is read-only.
- This server is read-only and designed for auditing, not mutation.
- Live API verification still requires real Google credentials.

## Contact

- Website: https://www.salmanizhar.com
- LinkedIn: https://www.linkedin.com/in/salman-izhar/
- WhatsApp: +8801690181508
- Instagram: https://www.instagram.com/mdsalmanizhar/
- GitHub: https://github.com/salman679
