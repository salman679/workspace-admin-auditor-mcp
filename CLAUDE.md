# Workspace Admin Auditor MCP

## Project Structure
- `src/index.ts`: MCP server, HTTP transport, OAuth setup, tool registration
- `src/tools.ts`: Pure Workspace audit logic
- `tests/tools.test.mjs`: Unit and in-memory MCP smoke tests

## Commands
- `npm install`
- `npm test`
- `npm run build`
- `node dist/index.js`

## Environment Variables
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `GOOGLE_REFRESH_TOKEN`
- `PORT`
