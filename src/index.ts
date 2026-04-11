#!/usr/bin/env node
import express, { type Request, type Response } from "express";
import { pathToFileURL } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { google } from "googleapis";
import { z } from "zod";
import {
  MISSING_WORKSPACE_CREDENTIALS_MESSAGE,
  auditAdminRoles,
  auditGroupExposure,
  auditOauthGrants,
  auditUserHygiene,
  formatAdminRoleAuditText,
  formatGroupExposureAuditText,
  formatOAuthGrantAuditText,
  formatUserHygieneAuditText,
  type AdminRoleAssignment,
  type OAuthGrant,
  type WorkspaceAdminClientLike,
  type WorkspaceGroup,
  type WorkspaceUser,
} from "./tools.js";
import { registerContext } from "./context.js";

export type WorkspaceFactory = () => WorkspaceAdminClientLike;

function createGoogleAuthClient() {
  const clientId = process.env.GOOGLE_CLIENT_ID;
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const refreshToken = process.env.GOOGLE_REFRESH_TOKEN;

  if (!clientId || !clientSecret || !refreshToken) {
    throw new Error(MISSING_WORKSPACE_CREDENTIALS_MESSAGE);
  }

  const auth = new google.auth.OAuth2(clientId, clientSecret);
  auth.setCredentials({ refresh_token: refreshToken });
  return auth;
}

function createWorkspaceFactory(): WorkspaceFactory {
  let client: WorkspaceAdminClientLike | null = null;

  return () => {
    if (!client) {
      const auth = createGoogleAuthClient();
      const api = google.admin({
        version: "directory_v1",
        auth,
      });

      client = {
        async listUsers(): Promise<WorkspaceUser[]> {
          const response = await api.users.list({
            customer: "my_customer",
            maxResults: 100,
            orderBy: "email",
          });

          return (response.data.users ?? []).map((user) => ({
            id: user.id ?? "",
            primaryEmail: user.primaryEmail ?? "",
            name: user.name?.fullName ?? null,
            suspended: Boolean(user.suspended),
            isAdmin: Boolean(user.isAdmin),
            lastLoginTime: user.lastLoginTime ?? null,
            orgUnitPath: user.orgUnitPath ?? null,
          }));
        },
        async listGroups(): Promise<WorkspaceGroup[]> {
          const response = await api.groups.list({
            customer: "my_customer",
            maxResults: 100,
          });

          return (response.data.groups ?? []).map((group) => ({
            email: group.email ?? "",
            name: group.name ?? null,
            description: group.description ?? null,
            directMembersCount: Number.parseInt(group.directMembersCount ?? "0", 10) || 0,
            adminCreated: group.adminCreated ?? null,
          }));
        },
        async listAdminRoles(): Promise<AdminRoleAssignment[]> {
          const [rolesResponse, assignmentsResponse, users] = await Promise.all([
            api.roles.list({ customer: "my_customer", maxResults: 100 }),
            api.roleAssignments.list({ customer: "my_customer", maxResults: 100 }),
            api.users.list({ customer: "my_customer", maxResults: 100, orderBy: "email" }),
          ]);

          const roleMap = new Map(
            (rolesResponse.data.items ?? []).map((role) => [role.roleId ?? "", role.roleName ?? null])
          );
          const userMap = new Map(
            (users.data.users ?? []).map((user) => [user.id ?? "", user.primaryEmail ?? null])
          );

          return (assignmentsResponse.data.items ?? []).map((assignment) => ({
            roleId: assignment.roleId ?? "",
            roleName: roleMap.get(assignment.roleId ?? "") ?? null,
            userId: assignment.assignedTo ?? null,
            userEmail: userMap.get(assignment.assignedTo ?? "") ?? null,
            scopeType: assignment.scopeType ?? null,
          }));
        },
        async listOAuthGrantsForUser(userId: string, userEmail: string): Promise<OAuthGrant[]> {
          const response = await api.tokens.list({
            userKey: userId,
          });

          return (response.data.items ?? []).map((token) => ({
            userEmail,
            clientId: token.clientId ?? "",
            appName: token.displayText ?? token.clientId ?? "Unknown app",
            scopes: token.scopes ?? [],
            anonymous: Boolean(token.anonymous),
            nativeApp: Boolean(token.nativeApp),
          }));
        },
      };
    }

    return client;
  };
}

function toToolErrorResult(action: string, error: unknown) {
  const message =
    error instanceof Error && error.message
      ? error.message
      : `Unknown error while ${action.toLowerCase()}.`;

  return {
    isError: true,
    content: [
      {
        type: "text" as const,
        text: `${action} failed.\n${message}`,
      },
    ],
  };
}

function createHttpApp(serverFactory: () => McpServer) {
  const app = express();
  app.use(express.json());

  app.get("/health", (_req: Request, res: Response) => {
    res.json({ status: "healthy" });
  });

  app.all("/mcp", async (req: Request, res: Response) => {
    const server = serverFactory();

    try {
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });

      res.on("close", () => {
        void transport.close();
        void server.close();
      });

      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      const message =
        error instanceof Error ? error.message : "Unknown MCP transport error.";
      res.status(500).json({ error: message });
    }
  });

  return app;
}

export function createServer(options: { workspaceFactory?: WorkspaceFactory } = {}) {
  const workspaceFactory = options.workspaceFactory ?? createWorkspaceFactory();
  const server = new McpServer({
    name: "workspace-admin-auditor-mcp",
    version: "1.0.0",
  });

  server.registerTool(
    "audit_admin_roles",
    {
      description:
        "Audit high-privilege Workspace roles and identify the riskiest assignments.",
      annotations: {
        readOnlyHint: true,
      },
    },
    async () => {
      try {
        const result = await auditAdminRoles(workspaceFactory());
        return {
          content: [{ type: "text" as const, text: formatAdminRoleAuditText(result) }],
          structuredContent: result,
        };
      } catch (error) {
        return toToolErrorResult("Admin role audit", error);
      }
    }
  );

  server.registerTool(
    "audit_oauth_grants",
    {
      description:
        "Review third-party OAuth grants and highlight risky app scopes across Workspace users.",
      inputSchema: {
        user_filter: z.string().min(1).optional().describe("Optional email substring filter for the users to inspect."),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({ user_filter }) => {
      try {
        const result = await auditOauthGrants(workspaceFactory(), {
          userFilter: user_filter,
        });

        return {
          content: [{ type: "text" as const, text: formatOAuthGrantAuditText(result) }],
          structuredContent: result,
        };
      } catch (error) {
        return toToolErrorResult("OAuth grant audit", error);
      }
    }
  );

  server.registerTool(
    "audit_group_exposure",
    {
      description:
        "Review Workspace groups for risky breadth, especially large or admin-adjacent groups.",
      inputSchema: {
        group_filter: z.string().min(1).optional().describe("Optional group name or email filter."),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({ group_filter }) => {
      try {
        const result = await auditGroupExposure(workspaceFactory(), {
          groupFilter: group_filter,
        });

        return {
          content: [
            { type: "text" as const, text: formatGroupExposureAuditText(result) },
          ],
          structuredContent: result,
        };
      } catch (error) {
        return toToolErrorResult("Group exposure audit", error);
      }
    }
  );

  server.registerTool(
    "audit_user_hygiene",
    {
      description:
        "Find suspended or long-inactive Workspace users that deserve access review.",
      inputSchema: {
        ou_filter: z.string().min(1).optional().describe("Optional org unit filter."),
        include_suspended: z.boolean().default(true).describe("Whether suspended users should be included in the audit output."),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({ ou_filter, include_suspended }) => {
      try {
        const result = await auditUserHygiene(workspaceFactory(), {
          ouFilter: ou_filter,
          includeSuspended: include_suspended,
        });

        return {
          content: [{ type: "text" as const, text: formatUserHygieneAuditText(result) }],
          structuredContent: result,
        };
      } catch (error) {
        return toToolErrorResult("User hygiene audit", error);
      }
    }
  );

  registerContext(server);

  return server;
}

export async function main() {
  const workspaceFactory = createWorkspaceFactory();
  const portValue = process.env.PORT;
  const port =
    portValue && !Number.isNaN(Number.parseInt(portValue, 10))
      ? Number.parseInt(portValue, 10)
      : undefined;

  if (port) {
    const app = createHttpApp(() => createServer({ workspaceFactory }));

    await new Promise<void>((resolve) => {
      app.listen(port, () => {
        console.error(`workspace-admin-auditor-mcp listening on port ${port}`);
        resolve();
      });
    });

    return;
  }

  const server = createServer({ workspaceFactory });
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

const isMain =
  typeof process.argv[1] === "string" &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  main().catch((error) => {
    console.error("MCP server failed to start:", error);
    process.exit(1);
  });
}
