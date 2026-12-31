import { digest, enrollmentApprovalDigest, grantCreationDigest, grantDigest, routeDigest } from "./digest.js";

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').GrantSpec} grant
 * @param {import('./types').OwnerActions} actions
 */
export async function createGrant(
  enrollment,
  grant,
  { request, getAssertion },
) {
  if (enrollment.status !== "active") {
    throw Error("Only an active device can receive a grant.");
  }
  const subject = await grantCreationDigest(enrollment.id, grant);
  const authorization = await runSignedCommand({
    request,
    getAssertion,
    action: "grant.change",
    subject,
    expectedRevision: enrollment.revision,
    mismatchMessage: "Mismatched grant challenge. No grant was created.",
  });
  return await request(
    `/owner/enrollments/${encodeURIComponent(enrollment.id)}/grants`,
    {
      method: "POST",
      body: JSON.stringify({
        scope: grant.scope,
        consent: grant.consent,
        privateNetwork: grant.privateNetwork,
        persistent: grant.persistent,
        maxLifetimeSeconds: grant.maxLifetimeSeconds,
        quota: grant.quota,
        expiresAt: grant.expiresAt,
        authorization,
      }),
    },
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').Grant} grant
 * @param {import('./types').OwnerActions} actions
 */
export async function revokeGrant(
  enrollment,
  grant,
  { request, getAssertion },
) {
  if (
    enrollment.status !== "active" || grant.status !== "active" ||
    grant.enrollmentId !== enrollment.id
  ) {
    throw Error("Only an active grant on this active device can be revoked.");
  }
  const subject = await grantDigest(enrollment.id, grant);
  if (subject !== grant.digest) {
    throw Error("Grant details changed. Refresh before revoking.");
  }
  const action = "grant.change";
  return await signedDecision(
    enrollment,
    action,
    subject,
    `/owner/grants/${encodeURIComponent(grant.id)}/revoke`,
    request,
    getAssertion,
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').Route} route
 * @param {"confirm" | "deny"} choice
 * @param {import('./types').OwnerActions} actions
 */
export async function decideRoute(
  enrollment,
  route,
  choice,
  { request, getAssertion },
) {
  if (
    enrollment.status !== "active" || route.enrollmentId !== enrollment.id ||
    route.status !== "awaiting" || !["confirm", "deny"].includes(choice)
  ) throw Error("Refresh the request before deciding.");
  const subject = await routeDigest(route);
  if (subject !== route.digest) {
    throw Error("Route details changed. Refresh before deciding.");
  }
  return await signedDecision(
    enrollment,
    "request." + choice,
    subject,
    `/owner/route-requests/${encodeURIComponent(route.id)}/${choice}`,
    request,
    getAssertion,
  );
}

/**
 * Stop an awaiting or approved tunnel reservation using its immutable digest and enrollment revision.
 * @param {import('./types').Reservation} reservation
 * @param {import('./types').OwnerActions} actions
 */
export async function stopRoute(reservation, { request, getAssertion }) {
  if (
    !reservation.stoppable ||
    typeof reservation.requestId !== "string" ||
    !/^[0-9a-f]{64}$/.test(reservation.digest) ||
    !Number.isSafeInteger(reservation.revision) ||
    reservation.revision < 0
  ) {
    throw Error("Refresh tunnels before stopping this route.");
  }
  const authorization = await runSignedCommand({
    request,
    getAssertion,
    action: "route.stop",
    subject: reservation.digest,
    expectedRevision: reservation.revision,
    mismatchMessage: "Mismatched route stop challenge. No action was taken.",
  });
  return await request(
    `/owner/route-requests/${encodeURIComponent(reservation.requestId)}/stop`,
    {
      method: "POST",
      body: JSON.stringify(authorization),
    },
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').GrantSpec[]} initialGrants
 * @param {import('./types').OwnerActions & { signal?: AbortSignal, beforeSubmit?: () => void, extendAccess?: boolean, trustedHttp?: import('./types').TrustedHttp }} actions
 */
export async function approveEnrollment(
  enrollment,
  initialGrants,
  { request, getAssertion, signal, beforeSubmit, extendAccess = false, trustedHttp },
) {
  if (enrollment.status !== (extendAccess ? "active" : "pending") || (extendAccess && !initialGrants.length && !trustedHttp) || initialGrants.length > 16) {
    throw Error("Check device status and select up to 16 scopes.");
  }
  const subject = await enrollmentApprovalDigest(enrollment, initialGrants, extendAccess, trustedHttp);
  return await signedDecision(
    enrollment,
    "enrollment.approve",
    subject,
    `/owner/enrollments/${encodeURIComponent(enrollment.id)}/approve`,
    request,
    getAssertion,
    { signal, beforeSubmit, fields: {
      ...(extendAccess ? {extendAccess} : {}),
      ...(initialGrants.length ? {initialGrants} : {}),
      ...(trustedHttp ? {trustedHttp} : {}),
    } },
  );
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').OwnerActions} actions
 */
export async function revokeEnrollment(enrollment, { request, getAssertion }) {
  return await signedDecision(
    enrollment,
    "enrollment.revoke",
    await digest(enrollment),
    `/owner/enrollments/${encodeURIComponent(enrollment.id)}/revoke`,
    request,
    getAssertion,
  );
}

/**
 * @param {{
 *   request: import('./types').RequestFn,
 *   getAssertion: import('./types').OwnerActions["getAssertion"],
 *   action: string,
 *   subject: string,
 *   expectedRevision: number,
 *   mismatchMessage: string,
 *   signal?: AbortSignal,
 *   beforeSubmit?: () => void,
 * }} params
 */
async function runSignedCommand({
  request,
  getAssertion,
  action,
  subject,
  expectedRevision,
  mismatchMessage,
  signal,
  beforeSubmit,
}) {
  signal?.throwIfAborted();
  /** @type {import('./types').CommandChallenge} */
  const challenge = await request("/owner/commands/challenges", {
    method: "POST",
    signal,
    body: JSON.stringify({
      verifier: "passkey",
      action,
      subject,
      expectedRevision,
    }),
  });
  if (
    challenge.scope?.purpose !== "command" ||
    challenge.scope.action !== action ||
    challenge.scope.subject !== subject ||
    challenge.scope.expectedRevision !== expectedRevision ||
    challenge.options?.verifier !== "passkey"
  ) {
    throw Error(mismatchMessage);
  }
  signal?.throwIfAborted();
  const assertion = await getAssertion(challenge.options, signal);
  signal?.throwIfAborted();
  beforeSubmit?.();
  return {
    ceremony: challenge.options.ceremony,
    verifier: "passkey",
    action,
    subject,
    expectedRevision,
    assertion,
  };
}

/**
 * @param {import('./types').Enrollment} enrollment
 * @param {string} action
 * @param {string} subject
 * @param {string} path
 * @param {import('./types').RequestFn} request
 * @param {import('./types').OwnerActions["getAssertion"]} getAssertion
 * @param {{ signal?: AbortSignal, beforeSubmit?: () => void, fields?: { trustedHttp?: import('./types').TrustedHttp, extendAccess?: boolean, initialGrants?: import('./types').GrantSpec[] } }} [options]
 */
async function signedDecision(
  enrollment,
  action,
  subject,
  path,
  request,
  getAssertion,
  { signal, beforeSubmit, fields = {} } = {},
) {
  const authorization = await runSignedCommand({
    request,
    getAssertion,
    action,
    subject,
    expectedRevision: enrollment.revision,
    mismatchMessage: "Mismatched command challenge. No action was taken.",
    signal,
    beforeSubmit,
  });
  return await request(path, {
    method: "POST",
    body: JSON.stringify({
      ...authorization,
      ...fields,
    }),
  });
}

/**
 * @param {import('./types').RequestFn} request
 * @param {(state: import('./types').GrantListState) => void} publish
 */
export function createGrantListLoader(request, publish) {
  let generation = 0;
  const empty = (enrollmentId = "") => ({
    enrollmentId,
    grants: [],
    loading: false,
    error: "",
  });
  return {
    clear() {
      generation++;
      publish(empty());
    },
    /** @param {string} enrollmentId */
    async load(enrollmentId) {
      const current = ++generation;
      if (!enrollmentId) {
        publish(empty());
        return;
      }
      publish({ ...empty(enrollmentId), loading: true });
      try {
        const grants = await request(
          `/owner/enrollments/${encodeURIComponent(enrollmentId)}/grants?includeEnded=true`,
        );
        if (current !== generation) return;
        if (
          !Array.isArray(grants) ||
          grants.some((grant) =>
            grant.enrollmentId !== enrollmentId ||
            !["active", "expired", "revoked"].includes(grant.status)
          )
        ) {
          throw Error("Host returned an invalid grant list.");
        }
        publish({ enrollmentId, grants, loading: false, error: "" });
      } catch (error) {
        if (current !== generation) return;
        publish({
          ...empty(enrollmentId),
          error: (error instanceof Error && error.message) || "Could not load grants.",
        });
      }
    },
  };
}

/**
 * Authorize registering an additional owner passkey using an existing passkey.
 * @param {string} digest
 * @param {number} revision
 * @param {import('./types').OwnerActions} actions
 */
export async function requestAddPasskeyOptions(digest, revision, { request, getAssertion }) {
  const authorization = await runSignedCommand({
    request,
    getAssertion,
    action: "passkey.register",
    subject: digest,
    expectedRevision: revision,
    mismatchMessage: "Mismatched passkey registration challenge.",
  });
  return await request("/owner/passkeys/add/options", {
    method: "POST",
    body: JSON.stringify(authorization),
  });
}

/**
 * Remove an owner passkey using an existing passkey authorization.
 * @param {string} credentialId
 * @param {string} digest
 * @param {number} revision
 * @param {import('./types').OwnerActions} actions
 */
export async function removePasskey(credentialId, digest, revision, { request, getAssertion }) {
  const authorization = await runSignedCommand({
    request,
    getAssertion,
    action: "passkey.remove",
    subject: digest,
    expectedRevision: revision,
    mismatchMessage: "Mismatched passkey removal challenge.",
  });
  return await request(
    `/owner/passkeys/${encodeURIComponent(credentialId)}/remove`,
    {
      method: "POST",
      body: JSON.stringify(authorization),
    },
  );
}

/**
 * Archive or unarchive a revoked device (session auth).
 * @param {string} enrollmentId
 * @param {boolean} archived
 * @param {{ request: import('./types').RequestFn }} actions
 */
export async function archiveEnrollment(enrollmentId, archived, { request }) {
  return await request(
    `/owner/enrollments/${encodeURIComponent(enrollmentId)}/archive`,
    { method: "POST", body: JSON.stringify({ archived }) },
  );
}

/**
 * Archive or unarchive an ended grant (session auth).
 * @param {string} grantId
 * @param {boolean} archived
 * @param {{ request: import('./types').RequestFn }} actions
 */
export async function archiveGrant(grantId, archived, { request }) {
  return await request(
    `/owner/grants/${encodeURIComponent(grantId)}/archive`,
    { method: "POST", body: JSON.stringify({ archived }) },
  );
}

/**
 * Archive or unarchive an ended route request (session auth).
 * @param {string} requestId
 * @param {boolean} archived
 * @param {{ request: import('./types').RequestFn }} actions
 */
export async function archiveRoute(requestId, archived, { request }) {
  return await request(
    `/owner/route-requests/${encodeURIComponent(requestId)}/archive`,
    { method: "POST", body: JSON.stringify({ archived }) },
  );
}

/**
 * Archive or unarchive a revoked passkey (session auth).
 * @param {string} credentialId
 * @param {boolean} archived
 * @param {{ request: import('./types').RequestFn }} actions
 */
export async function archivePasskey(credentialId, archived, { request }) {
  return await request(
    `/owner/passkeys/${encodeURIComponent(credentialId)}/archive`,
    { method: "POST", body: JSON.stringify({ archived }) },
  );
}

/**
 * Permanently remove an archived revoked device (passkey-signed).
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').OwnerActions} actions
 */
export async function deleteEnrollment(enrollment, { request, getAssertion }) {
  return await signedDecision(
    enrollment,
    "enrollment.delete",
    await digest(enrollment),
    `/owner/enrollments/${encodeURIComponent(enrollment.id)}/delete`,
    request,
    getAssertion,
  );
}

/**
 * Permanently remove an archived ended grant (passkey-signed).
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').Grant} grant
 * @param {import('./types').OwnerActions} actions
 */
export async function deleteGrant(enrollment, grant, { request, getAssertion }) {
  const subject = await grantDigest(enrollment.id, grant);
  if (subject !== grant.digest) {
    throw Error("Grant details changed. Refresh before removing.");
  }
  return await signedDecision(
    enrollment,
    "grant.delete",
    subject,
    `/owner/grants/${encodeURIComponent(grant.id)}/delete`,
    request,
    getAssertion,
  );
}

/**
 * Permanently remove an archived ended route request (passkey-signed).
 * @param {import('./types').Enrollment} enrollment
 * @param {import('./types').Route} route
 * @param {import('./types').OwnerActions} actions
 */
export async function deleteRoute(enrollment, route, { request, getAssertion }) {
  const subject = await routeDigest(route);
  if (subject !== route.digest) {
    throw Error("Route details changed. Refresh before removing.");
  }
  return await signedDecision(
    enrollment,
    "request.delete",
    subject,
    `/owner/route-requests/${encodeURIComponent(route.id)}/delete`,
    request,
    getAssertion,
  );
}

/**
 * Permanently remove an archived revoked passkey (passkey-signed).
 * @param {string} credentialId
 * @param {string} digest
 * @param {number} revision
 * @param {import('./types').OwnerActions} actions
 */
export async function deletePasskey(credentialId, digest, revision, { request, getAssertion }) {
  const authorization = await runSignedCommand({
    request,
    getAssertion,
    action: "passkey.delete",
    subject: digest,
    expectedRevision: revision,
    mismatchMessage: "Mismatched passkey deletion challenge.",
  });
  return await request(
    `/owner/passkeys/${encodeURIComponent(credentialId)}/delete`,
    { method: "POST", body: JSON.stringify(authorization) },
  );
}
