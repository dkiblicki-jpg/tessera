import type { JWK } from 'jose';
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { AuthContext } from '../auth.js';
import type { AttestationVerifier } from './attestation.js';

export type Platform = 'android' | 'ios';

export interface DevicePreKeyInput {
  readonly id: number;
  readonly publicKey: string;
  readonly signature?: string;
}

export interface DeviceRegistrationInput {
  readonly name: string;
  readonly platform: Platform;
  readonly dpopJwk: JWK;
  readonly identityKey: string;
  readonly registrationId: number;
  readonly signedPreKey: DevicePreKeyInput & { signature: string };
  readonly kyberPreKey: DevicePreKeyInput & { signature: string };
  readonly oneTimePreKeys?: DevicePreKeyInput[];
  readonly attestationToken?: string;
}

export interface PreKeyBundleView {
  readonly device_id: number;
  readonly registration_id: number;
  readonly identity_key: string;
  readonly signed_prekey: {
    readonly id: number;
    readonly public_key: string;
    readonly signature: string;
  };
  readonly kyber_prekey: {
    readonly id: number;
    readonly public_key: string;
    readonly signature: string;
  };
  readonly one_time_prekey: {
    readonly id: number;
    readonly public_key: string;
  } | null;
}

export interface DeviceIdentityView {
  readonly account_id: string;
  readonly device_uuid: string;
  readonly routing_id: string;
  readonly signal_device_id: number;
  readonly identity_key: string;
}

export interface ResolvedDevice {
  readonly device_uuid: string;
  readonly routing_id: string;
  readonly signal_device_id: number;
}

export interface ResolvedPreKeyBundle extends PreKeyBundleView {
  readonly account_id: string;
  readonly device_uuid: string;
  readonly routing_id: string;
  readonly devices: readonly ResolvedDevice[];
}

export interface PreKeyUploadInput {
  readonly signed_prekeys?: DevicePreKeyInput[];
  readonly kyber_prekeys?: DevicePreKeyInput[];
  readonly one_time_prekeys?: DevicePreKeyInput[];
}

export interface RecoveryStartResult {
  readonly request_id: string;
  readonly claim_secret: string;
  readonly not_before: Date;
  readonly expires_at: Date;
}

export interface RecoveryClaimResult {
  readonly ticket: string;
}

export interface RecoveryRequestView {
  readonly request_id: string;
  readonly requested_at: Date;
  readonly not_before: Date;
  readonly expires_at: Date;
}

export interface SessionTokens {
  readonly access_token: string;
  readonly refresh_token: string;
  readonly expires_in: number;
  readonly token_type: 'DPoP';
  readonly device_status: 'pending' | 'active';
}

export interface DeviceView {
  readonly id: string;
  readonly routing_id: string;
  readonly signal_device_id: number;
  readonly platform: Platform;
  readonly status: 'pending' | 'active' | 'revoked';
  readonly device_name: string | null;
  readonly created_at: string;
  readonly trusted_at: string | null;
  readonly last_seen_at: string | null;
  readonly current: boolean;
}

export interface PasskeyView {
  readonly id: string;
  readonly label: string | null;
  readonly created_at: string;
  readonly last_used_at: string | null;
  readonly backed_up: boolean | null;
  readonly device_type: string | null;
  readonly transports: string[];
}

export interface PasskeyRegistrationOptions {
  readonly flow_id: string;
  readonly options: unknown;
}

export interface PasskeyLoginOptions {
  readonly flow_id: string;
  readonly options: unknown;
}

export interface SmsStartResult {
  readonly challenge_id: string;
  readonly expires_in: number;
}

export interface SmsVerifyResult {
  readonly mode: 'registration' | 'login_required';
  readonly ticket?: string;
}

export interface PasskeyRegistrationComplete {
  readonly credential_id: string;
  readonly verified: boolean;
}

export interface PasskeyLoginResult {
  readonly ticket: string;
  readonly suggested_signal_device_id: number;
}

export interface StepUpResult {
  readonly step_up_token: string;
  readonly expires_at: string;
}

export interface IdentityServiceDeps {
  readonly sql: import('../sql.js').Sql;
  readonly keys: import('./kms.js').KeyService;
  readonly sms: import('./sms.js').SmsSender;
  readonly replayStore: import('../auth.js').DpopReplayStore;
  readonly config: import('./config.js').IdentityConfig;
  readonly relayRevoker: import('./relay-revoker.js').RelayRevoker;
  readonly attestation?: AttestationVerifier;
  readonly now?: () => Date;
}

export interface PasskeyRegistrationInput {
  readonly flowId: string;
  readonly response: RegistrationResponseJSON;
}

export interface PasskeyLoginInput {
  readonly flowId: string;
  readonly response: AuthenticationResponseJSON;
}

export interface LoginTotpInput {
  readonly ticket: string;
  readonly code: string;
  readonly device: DeviceRegistrationInput;
}

export interface DeviceApprovalInput {
  readonly auth: AuthContext;
  readonly targetDeviceId: string;
  readonly stepUpToken: string;
}
