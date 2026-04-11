import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const context = {
  slug: "workspace-admin-auditor-mcp",
  title: "Workspace Admin Auditor",
  summary:
    "Audit Google Workspace roles, OAuth grants, groups, and user hygiene to surface admin and identity risk.",
  credentials: [
    "Requires GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and GOOGLE_REFRESH_TOKEN with the Google Workspace scopes needed by the configured audits.",
    "Confirm whether the user wants role, OAuth, group, or user hygiene analysis before running a broad tenant review.",
  ],
  tools: [
    ["audit_admin_roles", "Review high-privilege Workspace role assignments."],
    ["audit_oauth_grants", "Flag risky third-party OAuth app scopes."],
    ["audit_group_exposure", "Find broad or admin-adjacent groups."],
    ["audit_user_hygiene", "Flag suspended or long-inactive users."],
  ],
  workflows: [
    "Use audit_admin_roles and audit_oauth_grants together when the user wants the highest-risk admin surface first.",
    "Use audit_group_exposure when the concern is delegated access or broad mailing-list style exposure.",
    "Use audit_user_hygiene to add lifecycle context before recommending cleanup or remediation priorities.",
  ],
  caveats: [
    "These audits surface operational risk but do not enforce policy changes automatically.",
    "Workspace posture changes over time, so findings should be treated as a point-in-time audit snapshot.",
  ],
} as const;

function bullets(items: readonly string[]) {
  return items.map((item) => `- ${item}`).join("\n");
}

function toolBullets(items: readonly (readonly [string, string])[]) {
  return items.map(([name, purpose]) => `- \`${name}\`: ${purpose}`).join("\n");
}

function buildOverviewMarkdown() {
  return [
    `# ${context.title}`,
    "",
    "## Overview",
    context.summary,
    "",
    "## Credentials",
    bullets(context.credentials),
    "",
    "## Tool Map",
    toolBullets(context.tools),
    "",
    "## Caveats",
    bullets(context.caveats),
  ].join("\n");
}

function buildWorkflowMarkdown() {
  return [
    `# ${context.title} Workflows`,
    "",
    "## Recommended Workflows",
    bullets(context.workflows),
    "",
    "## Output Expectations",
    "- Keep privileged roles, scopes, groups, and user counts explicit.",
    "- Separate audit findings from remediation recommendations.",
    "- Note any blind spots caused by missing scopes or limited tenant visibility.",
  ].join("\n");
}

export function registerContext(server: McpServer) {
  const overviewUri = `guide://${context.slug}/overview`;
  const workflowUri = `guide://${context.slug}/workflow-playbooks`;

  server.registerResource(
    "usage-overview",
    overviewUri,
    {
      title: `${context.title} Overview`,
      description: `Scope, credentials, and tool guide for ${context.title}.`,
      mimeType: "text/markdown",
    },
    async () => ({
      contents: [{ uri: overviewUri, mimeType: "text/markdown", text: buildOverviewMarkdown() }],
    })
  );

  server.registerResource(
    "workflow-playbooks",
    workflowUri,
    {
      title: `${context.title} Workflows`,
      description: `Recommended operator workflows for ${context.title}.`,
      mimeType: "text/markdown",
    },
    async () => ({
      contents: [{ uri: workflowUri, mimeType: "text/markdown", text: buildWorkflowMarkdown() }],
    })
  );

  server.registerPrompt(
    "plan_workflow",
    {
      title: "Plan Workflow",
      description: `Plan the best ${context.title} tool sequence before running calls.`,
      argsSchema: {
        objective: z.string().describe("The outcome the user wants from this server."),
        available_inputs: z.string().optional().describe("Known tenant, user, group, or audit-scope details already available."),
        constraints: z.string().optional().describe("Any reporting, policy, or scope constraints."),
      },
    },
    async ({ objective, available_inputs, constraints }) => ({
      messages: [{
        role: "user",
        content: {
          type: "text",
          text: [
            `You are preparing to use ${context.title}.`,
            `Objective: ${objective}`,
            `Available inputs: ${available_inputs ?? "not provided"}`,
            `Constraints: ${constraints ?? "none provided"}`,
            "",
            `Server scope: ${context.summary}`,
            "",
            "Relevant tools:",
            toolBullets(context.tools),
            "",
            "Recommended workflows:",
            bullets(context.workflows),
            "",
            "Caveats:",
            bullets(context.caveats),
            "",
            "Respond with:",
            "1. Missing inputs to request before running tools",
            "2. The best tool sequence to run",
            "3. What each tool should answer",
            "4. Caveats the operator should repeat in the final answer",
          ].join("\n"),
        },
      }],
    })
  );

  server.registerPrompt(
    "summarize_results",
    {
      title: "Summarize Results",
      description: `Turn raw ${context.title} output into an audit brief.`,
      argsSchema: {
        findings: z.string().describe("Raw tool output or analyst notes to summarize."),
        audience: z.string().default("IT or security lead").describe("Who the summary is for."),
        decision: z.string().optional().describe("Optional remediation or review decision the summary should support."),
      },
    },
    async ({ findings, audience, decision }) => ({
      messages: [{
        role: "user",
        content: {
          type: "text",
          text: [
            `Summarize ${context.title} results for ${audience}.`,
            `Decision to support: ${decision ?? "Prioritize the next admin-risk remediation steps."}`,
            "",
            "Interpretation caveats:",
            bullets(context.caveats),
            "",
            "Raw findings:",
            findings,
            "",
            "Write a concise brief with:",
            "- What the audit surfaced",
            "- Why it matters",
            "- Risks or uncertainty",
            "- Recommended next actions",
            "- The next tool call worth running, if any",
          ].join("\n"),
        },
      }],
    })
  );
}
