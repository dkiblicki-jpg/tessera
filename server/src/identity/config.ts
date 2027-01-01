export interface IdentityConfig {
  readonly rpName: string;
  readonly rpId: string;
  readonly expectedOrigin: string;
  readonly additionalOrigins: string[];
  readonly publicOrigin: string;
  readonly issuer: string;
  readonly audience: string;
  readonly smsCodeTtlSeconds: number;
  readonly challengeTtlSeconds: number;
  readonly flowTicketTtlSeconds: number;
  readonly recoveryTicketTtlSeconds: number;
  readonly accessTokenTtlSeconds: number;
  readonly refreshTokenTtlSeconds: number;
  readonly stepUpTtlSeconds: number;
  readonly maxDevicesPerAccount: number;
}

export const defaultIdentityConfig = (
  overrides: Partial<IdentityConfig> = {},
): IdentityConfig => ({
  rpName: 'Tessera',
  rpId: 'auth.tessera.example',
  expectedOrigin: 'https://auth.tessera.example',
  additionalOrigins: [],
  publicOrigin: 'https://auth.tessera.example',
  issuer: 'https://auth.tessera.example',
  audience: 'tessera-api',
  smsCodeTtlSeconds: 300,
  challengeTtlSeconds: 300,
  flowTicketTtlSeconds: 900,
  recoveryTicketTtlSeconds: 300,
  accessTokenTtlSeconds: 120,
  refreshTokenTtlSeconds: 30 * 24 * 60 * 60,
  stepUpTtlSeconds: 300,
  maxDevicesPerAccount: 10,
  ...overrides,
});
