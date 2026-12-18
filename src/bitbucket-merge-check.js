import api, { route } from '@forge/api';

const ISSUE_KEY_RE = /\b[A-Z][A-Z0-9]+-\d+\b/;
const GO_RE = /\bLandfall:\s*(GO|CONDITIONAL_GO)\b/i;
const NOGO_RE = /\bLandfall:\s*NO_GO\b/i;

export const run = async (event) => {
  const workspaceUuid = event?.workspace?.uuid;
  const repoUuid = event?.repository?.uuid;
  const prId = event?.pullrequest?.id;

  if (!workspaceUuid || !repoUuid || !prId) {
    return {
      success: false,
      message: 'Landfall pre-flight gate: missing pull request context.',
    };
  }

  const res = await api
    .asApp()
    .requestBitbucket(
      route`/2.0/repositories/${workspaceUuid}/${repoUuid}/pullrequests/${prId}`
    );

  if (!res.ok) {
    return {
      success: false,
      message: `Landfall pre-flight gate: could not read PR #${prId} (${res.status}).`,
    };
  }

  const pr = await res.json();
  const text = `${pr.title || ''}\n${pr.description || ''}`;
  const issueMatch = text.match(ISSUE_KEY_RE);

  if (!issueMatch) {
    return {
      success: false,
      message: 'Landfall pre-flight gate: NO_GO — reference a Jira issue key (e.g. LF-1) and run pre-flight.',
    };
  }

  if (NOGO_RE.test(text) || !GO_RE.test(text)) {
    return {
      success: false,
      message: `Landfall pre-flight gate: NO_GO for ${issueMatch[0]} — resolve pre-flight findings and add "Landfall: GO" to the PR description.`,
    };
  }

  return {
    success: true,
    message: `Landfall pre-flight gate: GO verified for ${issueMatch[0]}.`,
  };
};
