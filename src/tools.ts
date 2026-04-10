export const MISSING_WORKSPACE_CREDENTIALS_MESSAGE =
  "Google Workspace credentials are not configured. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and GOOGLE_REFRESH_TOKEN before running this server.";

export interface AdminRoleAssignment extends Record<string, unknown> {
  roleId: string;
  roleName: string | null;
  userId: string | null;
  userEmail: string | null;
  scopeType: string | null;
}

export interface WorkspaceUser extends Record<string, unknown> {
  id: string;
  primaryEmail: string;
  name: string | null;
  suspended: boolean;
  isAdmin: boolean;
  lastLoginTime: string | null;
  orgUnitPath: string | null;
}

export interface WorkspaceGroup extends Record<string, unknown> {
  email: string;
  name: string | null;
  description: string | null;
  directMembersCount: number;
  adminCreated: boolean | null;
}

export interface OAuthGrant extends Record<string, unknown> {
  userEmail: string;
  clientId: string;
  appName: string;
  scopes: string[];
  anonymous: boolean;
  nativeApp: boolean;
}

export interface WorkspaceAdminClientLike {
  listAdminRoles(): Promise<AdminRoleAssignment[]>;
  listUsers(): Promise<WorkspaceUser[]>;
  listGroups(): Promise<WorkspaceGroup[]>;
  listOAuthGrantsForUser(userId: string, userEmail: string): Promise<OAuthGrant[]>;
}

export interface AdminRoleFinding extends Record<string, unknown> {
  roleName: string;
  userEmail: string;
  severity: "high" | "medium";
  reason: string;
}

export interface AdminRoleAuditResult extends Record<string, unknown> {
  count: number;
  findings: AdminRoleFinding[];
}

export interface OAuthGrantFinding extends Record<string, unknown> {
  userEmail: string;
  appName: string;
  clientId: string;
  severity: "high" | "medium";
  matchedScopes: string[];
}

export interface OAuthGrantAuditResult extends Record<string, unknown> {
  count: number;
  findings: OAuthGrantFinding[];
}

export interface GroupExposureFinding extends Record<string, unknown> {
  groupEmail: string;
  groupName: string | null;
  directMembersCount: number;
  severity: "high" | "medium";
  reason: string;
}

export interface GroupExposureAuditResult extends Record<string, unknown> {
  count: number;
  findings: GroupExposureFinding[];
}

export interface UserHygieneFinding extends Record<string, unknown> {
  userEmail: string;
  suspended: boolean;
  isAdmin: boolean;
  orgUnitPath: string | null;
  severity: "high" | "medium";
  reason: string;
}

export interface UserHygieneAuditResult extends Record<string, unknown> {
  count: number;
  findings: UserHygieneFinding[];
}

function daysSince(dateString: string | null, now = Date.now()) {
  if (!dateString) {
    return Number.POSITIVE_INFINITY;
  }

  const parsed = Date.parse(dateString);
  if (Number.isNaN(parsed)) {
    return Number.POSITIVE_INFINITY;
  }

  return Math.floor((now - parsed) / 86400000);
}

function isHighPrivilegeRole(roleName: string) {
  const normalized = roleName.toLowerCase();
  return (
    normalized.includes("super admin") ||
    normalized.includes("admin") ||
    normalized.includes("security")
  );
}

function getRiskyScopes(scopes: string[]) {
  return scopes.filter((scope) => {
    const normalized = scope.toLowerCase();
    return (
      normalized.includes("admin") ||
      normalized.includes("mail.google.com") ||
      normalized.includes("/gmail") ||
      normalized.includes("/drive") ||
      normalized.includes("/auth/cloud-platform")
    );
  });
}

export function formatAdminRoleAuditText(result: AdminRoleAuditResult) {
  if (result.count === 0) {
    return "No risky admin roles found.";
  }

  const lines = [`Admin role findings: ${result.count}`];
  for (const finding of result.findings) {
    lines.push(`- ${finding.userEmail} | ${finding.roleName} | ${finding.severity}`);
  }
  return lines.join("\n");
}

export function formatOAuthGrantAuditText(result: OAuthGrantAuditResult) {
  if (result.count === 0) {
    return "No risky OAuth grants found.";
  }

  const lines = [`OAuth grant findings: ${result.count}`];
  for (const finding of result.findings) {
    lines.push(
      `- ${finding.userEmail} | ${finding.appName} | scopes: ${finding.matchedScopes.join(", ")}`
    );
  }
  return lines.join("\n");
}

export function formatGroupExposureAuditText(result: GroupExposureAuditResult) {
  if (result.count === 0) {
    return "No risky groups found.";
  }

  const lines = [`Group exposure findings: ${result.count}`];
  for (const finding of result.findings) {
    lines.push(
      `- ${finding.groupEmail} | ${finding.directMembersCount} members | ${finding.reason}`
    );
  }
  return lines.join("\n");
}

export function formatUserHygieneAuditText(result: UserHygieneAuditResult) {
  if (result.count === 0) {
    return "No user hygiene issues found.";
  }

  const lines = [`User hygiene findings: ${result.count}`];
  for (const finding of result.findings) {
    lines.push(`- ${finding.userEmail} | ${finding.reason} | ${finding.severity}`);
  }
  return lines.join("\n");
}

export async function auditAdminRoles(
  client: WorkspaceAdminClientLike
): Promise<AdminRoleAuditResult> {
  const findings = (await client.listAdminRoles())
    .filter((assignment) => assignment.roleName && isHighPrivilegeRole(assignment.roleName))
    .map<AdminRoleFinding>((assignment) => ({
      roleName: assignment.roleName ?? "Unknown role",
      userEmail: assignment.userEmail ?? "unknown user",
      severity:
        assignment.roleName?.toLowerCase().includes("super admin") ? "high" : "medium",
      reason:
        "Privileged Workspace roles should be reviewed regularly and limited to the smallest possible set of admins.",
    }))
    .sort((left, right) => left.userEmail.localeCompare(right.userEmail));

  return {
    count: findings.length,
    findings,
  };
}

export async function auditOauthGrants(
  client: WorkspaceAdminClientLike,
  options: {
    userFilter?: string;
  } = {}
): Promise<OAuthGrantAuditResult> {
  const users = await client.listUsers();
  const filteredUsers = options.userFilter
    ? users.filter((user) => user.primaryEmail.includes(options.userFilter ?? ""))
    : users.slice(0, 25);

  const findings: OAuthGrantFinding[] = [];

  for (const user of filteredUsers) {
    const grants = await client.listOAuthGrantsForUser(user.id, user.primaryEmail);
    for (const grant of grants) {
      const matchedScopes = getRiskyScopes(grant.scopes);
      if (matchedScopes.length === 0) {
        continue;
      }

      findings.push({
        userEmail: grant.userEmail,
        appName: grant.appName,
        clientId: grant.clientId,
        severity: matchedScopes.some((scope) => scope.toLowerCase().includes("admin"))
          ? "high"
          : "medium",
        matchedScopes,
      });
    }
  }

  return {
    count: findings.length,
    findings: findings.sort((left, right) => left.userEmail.localeCompare(right.userEmail)),
  };
}

export async function auditGroupExposure(
  client: WorkspaceAdminClientLike,
  options: {
    groupFilter?: string;
  } = {}
): Promise<GroupExposureAuditResult> {
  const normalizedFilter = options.groupFilter?.toLowerCase() ?? null;
  const findings = (await client.listGroups())
    .filter(
      (group) =>
        !normalizedFilter ||
        group.email.toLowerCase().includes(normalizedFilter) ||
        (group.name ?? "").toLowerCase().includes(normalizedFilter)
    )
    .filter((group) => group.directMembersCount >= 50 || group.email.startsWith("admins@"))
    .map<GroupExposureFinding>((group) => ({
      groupEmail: group.email,
      groupName: group.name,
      directMembersCount: group.directMembersCount,
      severity: group.directMembersCount >= 200 || group.email.startsWith("admins@") ? "high" : "medium",
      reason:
        group.email.startsWith("admins@")
          ? "Admin-adjacent groups deserve explicit membership review."
          : "Large groups should be reviewed for oversharing and unintended broad access.",
    }))
    .sort((left, right) => right.directMembersCount - left.directMembersCount);

  return {
    count: findings.length,
    findings,
  };
}

export async function auditUserHygiene(
  client: WorkspaceAdminClientLike,
  options: {
    ouFilter?: string;
    includeSuspended?: boolean;
  } = {}
): Promise<UserHygieneAuditResult> {
  const normalizedFilter = options.ouFilter?.toLowerCase() ?? null;
  const findings = (await client.listUsers())
    .filter(
      (user) =>
        !normalizedFilter ||
        (user.orgUnitPath ?? "").toLowerCase().includes(normalizedFilter)
    )
    .filter((user) => options.includeSuspended || !user.suspended)
    .flatMap<UserHygieneFinding>((user) => {
      const userFindings: UserHygieneFinding[] = [];
      const loginAge = daysSince(user.lastLoginTime);

      if (user.suspended) {
        userFindings.push({
          userEmail: user.primaryEmail,
          suspended: user.suspended,
          isAdmin: user.isAdmin,
          orgUnitPath: user.orgUnitPath,
          severity: user.isAdmin ? "high" : "medium",
          reason: "Suspended users should be checked for lingering high-risk access or stale group membership.",
        });
      }

      if (user.isAdmin && loginAge > 90) {
        userFindings.push({
          userEmail: user.primaryEmail,
          suspended: user.suspended,
          isAdmin: user.isAdmin,
          orgUnitPath: user.orgUnitPath,
          severity: "high",
          reason: "Privileged users with 90+ days of inactivity should be reviewed immediately.",
        });
      } else if (!user.suspended && loginAge > 180) {
        userFindings.push({
          userEmail: user.primaryEmail,
          suspended: user.suspended,
          isAdmin: user.isAdmin,
          orgUnitPath: user.orgUnitPath,
          severity: "medium",
          reason: "Long-inactive users can indicate stale or mismanaged accounts.",
        });
      }

      return userFindings;
    })
    .sort((left, right) => left.userEmail.localeCompare(right.userEmail));

  return {
    count: findings.length,
    findings,
  };
}
