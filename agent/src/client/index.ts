// The AAuth client (moved from @aauth/proxy, aauth-dev/proxy#40): one
// implementation of the agent side for every host — @aauth/proxy's MCP tools,
// a CLI, a script. Platform-neutral: no node:* imports.

export {
  adoptAccountConnect,
  adoptSettled,
  completeInvocation,
  connectAtResource,
  deleteAtAdmin,
  disconnectAll,
  flushTokens,
  forgetTokens,
  holdAccountToken,
  invokeOperation,
  invokeOperationComplete,
  listConnections,
  listTokens,
  makeAgentPoll,
  obtainPersonToken,
  parseBudget,
  pollConnection,
  pollUntilDone,
  safeBody,
  usesAccountAuthorization,
} from './client.js'
export type {
  AAuthClientConfig,
  AgentSigningKey,
  BudgetStatus,
  ConnectArgs,
  ConnectOutcome,
  DisconnectRow,
  Interaction,
  InteractionHandler,
  InvokeOptions,
  InvokeResult,
  PlannedOperation,
  PSMetadata,
  PSTokenHints,
} from './client.js'

export { isKnownAccessMode, KNOWN_ACCESS_MODES, planAccessMode, planReason } from './access-mode.js'
export type { AccessModePlan, AgentSetup, KnownAccessMode } from './access-mode.js'

export { agentTokenPs, decodeJwtHeader, decodeJwtPayload, jwkThumbprint, jwtExp } from './jwt.js'

export { callLogged } from './log.js'
export type { ClientLog, ClientLogFields } from './log.js'

export { accountDescriptionOf } from './resource.js'
export type {
  AAuthResource,
  AccessMode,
  ConnectionMetadata,
  ConnectionRow,
  ConnectionScope,
  OperationAnnotations,
  OperationKind,
  OperationSummary,
} from './resource.js'

export { minimalScope } from './scope.js'
export type { ScopePolicy, ScopeRequest } from './scope.js'

export { jsonRpcFromSse, parseSseMessages } from './sse.js'

export {
  ACTIVE_WITHIN_SECS,
  authTokenRecord,
  createLeaseTable,
  createMemoryTokenStore,
  EXPIRY_SKEW_SECS,
  grantsAtLeast,
  grantsOperation,
  isDueForRefresh,
  isLive,
  jtiOf,
  LEASE_MS,
  LEASE_WAIT_MS,
  NO_LEASE,
  operationName,
  REFRESH_MARGIN_SECS,
  sameOperation,
  tokenKeyOf,
  tokenKeyString,
  uniqueOperations,
  wasInUse,
} from './tokens.js'
export type { OperationSet, TokenBudget, TokenKey, TokenKind, TokenRecord, TokenStore } from './tokens.js'
