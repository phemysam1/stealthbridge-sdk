export const SDK_VERSION = "0.4.0-next.3";
export {
  StealthBridgeClient,
  ApiError,
  createBrowserBridgeClient,
  createSameOriginBridgeClient,
  createBridgeClient,
} from "./client.js";
export type { ClientConfig, BrowserBridgeOptions, FreshNetworkOptions, RequestOptions } from "./client.js";
export type { Readiness, Network, NetworkStatus, TransactionObservation } from "./types.js";
export type { ApiNetworkStatus, ApiReadiness, ApiTransactionObservation, ApiErrorEnvelope } from "./generated/api-wire.js";

export { AssetAmount, AmountError, assertAsset } from "./amount.js";
export type { AssetIdentity } from "./amount.js";
export {
  canonicalStellarAccountAddress, canonicalMuxedAccountAddress, canonicalMuxedContractAddress,
  parseStellarAddress, encodeContractAddress, strkeyPayload, isContractAddress,
} from "./wallet.js";
export type { StellarAddressKind, ParsedStellarAddress } from "./wallet.js";

export {
  PERSONAL_SHIELDED_POOL, BUSINESS_CONFIDENTIAL_TOKEN, assertRailEnabled, railEnabled,
  PrivacyRailUnavailableError, personalPool, disclosureFor,
} from "./privacy-rails-v2.js";
export type { PrivacyRailId, RailNetwork, RailRelease, Visibility, DisclosureModel, PersonalPool, StealthBridgePool, PersonalOperationState } from "./privacy-rails-v2.js";

export { validDependencyDiagnostics } from "./dependency-diagnostics.js";
export type { DependencyDiagnostics } from "./dependency-diagnostics.js";
export { validFeatureReadiness } from "./feature-readiness.js";
export type { FeatureReadiness, SchemaFeatureState, FlaggedFeatureState } from "./feature-readiness.js";

export { validRecipientPresence, currentRecipientContract } from "./recipient-presence.js";
export type { RecipientPresence } from "./recipient-presence.js";
export { validClassicRecipientPresence, currentClassicRecipient } from "./classic-recipient-presence.js";
export type { ClassicRecipientPresence } from "./classic-recipient-presence.js";

export { validAccountDirectory, readAccountDirectory } from "./account-directory.js";
export type { AccountDirectory, AccountOrganization, AccountMemberRole } from "./account-directory.js";
export { validProfilePreferences, validAccountProfileEnvelope, readCustomerProfile, saveCustomerPreferences } from "./account-profile.js";
export type { ProfileUseCase, ProfilePreferences, CustomerProfile, AccountProfileEnvelope } from "./account-profile.js";
export { validBusinessApplicationName, validBusinessOnboarding, listBusinessApplications, createBusinessApplication, amendBusinessApplication, withdrawBusinessApplication } from "./business-onboarding.js";
export type { BusinessOnboardingEnvelope, PendingBusinessApplication } from "./business-onboarding.js";
export { validOrganizationTeamSnapshot, readOrganizationTeam } from "./organization-team.js";
export type { OrganizationTeamRole, OrganizationTeamMember, OrganizationTeamAccount, OrganizationTeamSnapshot } from "./organization-team.js";
export { validTeamInvitationDirectory, validTeamInviteAction, loadTeamInvitations, submitTeamInviteAction } from "./team-invites.js";
export type { TeamInviteRecord, TeamInvitationDirectory, TeamInviteAction } from "./team-invites.js";
export { validBeneficiaryLabel, validUpsertBeneficiaryInput, validBeneficiaryRecord, validBeneficiaryDirectory, listAccountBeneficiaries, saveAccountBeneficiary, removeAccountBeneficiary } from "./account-beneficiaries.js";
export type { BeneficiaryFlow, BeneficiaryRecipientKind, UpsertBeneficiaryInput, AccountBeneficiary, BeneficiaryDirectory } from "./account-beneficiaries.js";

export { OZ_SMART_ACCOUNTS_TESTNET, passkeyKeyData, passkeyDeploySalt, walletAddressFromSalt, predictPasskeyWallet, validRelaySubmission, validRelayResponse } from "./oz-smart-accounts.js";
export type { RelaySubmission, RelayResponse } from "./oz-smart-accounts.js";
