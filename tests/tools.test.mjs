import test from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "../dist/index.js";
import {
  auditAdminRoles,
  auditGroupExposure,
  auditOauthGrants,
  auditUserHygiene,
} from "../dist/tools.js";

function createFakeWorkspaceClient() {
  return {
    async listAdminRoles() {
      return [
        {
          roleId: "1",
          roleName: "Super Admin",
          userId: "u1",
          userEmail: "admin@example.com",
          scopeType: "CUSTOMER",
        },
      ];
    },
    async listUsers() {
      return [
        {
          id: "u1",
          primaryEmail: "admin@example.com",
          name: "Admin",
          suspended: false,
          isAdmin: true,
          lastLoginTime: "2025-12-01T00:00:00Z",
          orgUnitPath: "/Admins",
        },
        {
          id: "u2",
          primaryEmail: "former@example.com",
          name: "Former User",
          suspended: true,
          isAdmin: false,
          lastLoginTime: "2025-01-01T00:00:00Z",
          orgUnitPath: "/People",
        },
      ];
    },
    async listGroups() {
      return [
        {
          email: "admins@example.com",
          name: "Admins",
          description: null,
          directMembersCount: 5,
          adminCreated: true,
        },
        {
          email: "all@example.com",
          name: "All Hands",
          description: null,
          directMembersCount: 250,
          adminCreated: true,
        },
      ];
    },
    async listOAuthGrantsForUser(userId, userEmail) {
      if (userId !== "u1") {
        return [];
      }

      return [
        {
          userEmail,
          clientId: "client-1",
          appName: "Risky App",
          scopes: [
            "https://www.googleapis.com/auth/admin.directory.user.readonly",
            "https://www.googleapis.com/auth/drive",
          ],
          anonymous: false,
          nativeApp: false,
        },
      ];
    },
  };
}

test("auditAdminRoles flags privileged assignments", async () => {
  const result = await auditAdminRoles(createFakeWorkspaceClient());
  assert.equal(result.count, 1);
  assert.equal(result.findings[0].severity, "high");
});

test("auditOauthGrants finds risky third-party scopes", async () => {
  const result = await auditOauthGrants(createFakeWorkspaceClient());
  assert.equal(result.count, 1);
  assert.ok(result.findings[0].matchedScopes.length >= 1);
});

test("auditGroupExposure flags broad or admin-adjacent groups", async () => {
  const result = await auditGroupExposure(createFakeWorkspaceClient());
  assert.equal(result.count, 2);
});

test("auditUserHygiene flags suspended and inactive users", async () => {
  const result = await auditUserHygiene(createFakeWorkspaceClient(), {
    includeSuspended: true,
  });
  assert.equal(result.count, 2);
});

test("MCP server exposes workspace audit tools through in-memory transport", async () => {
  const server = createServer({
    workspaceFactory: () => createFakeWorkspaceClient(),
  });
  const client = new Client({
    name: "workspace-admin-auditor-test-client",
    version: "1.0.0",
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

  try {
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    const tools = await client.listTools();
    const toolNames = tools.tools.map((tool) => tool.name).sort();

    assert.deepEqual(toolNames, [
      "audit_admin_roles",
      "audit_group_exposure",
      "audit_oauth_grants",
      "audit_user_hygiene",
    ]);

    const prompts = await client.listPrompts();
    assert.deepEqual(
      prompts.prompts.map((prompt) => prompt.name).sort(),
      ["plan_workflow", "summarize_results"]
    );

    const resources = await client.listResources();
    assert.deepEqual(
      resources.resources.map((resource) => resource.name).sort(),
      ["usage-overview", "workflow-playbooks"]
    );

    const overview = await client.readResource({
      uri: "guide://workspace-admin-auditor-mcp/overview",
    });
    assert.match(overview.contents[0].text, /Workspace Admin Auditor/);

    const prompt = await client.getPrompt({
      name: "plan_workflow",
      arguments: {
        objective: "Review the highest-risk admin surface first.",
      },
    });
    assert.equal(prompt.messages.length > 0, true);

    const result = await client.callTool({
      name: "audit_admin_roles",
      arguments: {},
    });

    assert.equal(result.isError ?? false, false);
    assert.equal(result.structuredContent.count, 1);
  } finally {
    await client.close();
    await server.close();
  }
});
