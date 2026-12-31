import { describe, expect, it } from 'vitest';
import { generateRegistrationOptions, generateAuthenticationOptions, verifyRegistrationResponse, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { SoftwareAuthenticator } from './webauthn-test-support.js';

describe('software WebAuthn test harness', () => {
  it('produces responses accepted by SimpleWebAuthn', async () => {
    const rpId = 'auth.test';
    const origin = 'https://auth.test';
    const userID = '11111111-1111-4111-8111-111111111111';
    const auth = await SoftwareAuthenticator.create({ rpId, origin, userHandle: userID });

    const registrationOptions = await generateRegistrationOptions({
      rpName: 'Tessera',
      rpID: rpId,
      userName: userID,
      userID: Buffer.from(userID, 'utf8'),
      attestationType: 'none',
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: 'required',
      },
    });
    const registration = await verifyRegistrationResponse({
      response: auth.registration(registrationOptions.challenge),
      expectedChallenge: registrationOptions.challenge,
      expectedOrigin: origin,
      expectedRPID: rpId,
      requireUserVerification: true,
    });
    expect(registration.verified).toBe(true);
    expect(registration.registrationInfo).toBeDefined();

    const authenticationOptions = await generateAuthenticationOptions({
      rpID: rpId,
      userVerification: 'required',
    });
    const assertion = await verifyAuthenticationResponse({
      response: auth.assertion(authenticationOptions.challenge),
      expectedChallenge: authenticationOptions.challenge,
      expectedOrigin: origin,
      expectedRPID: rpId,
      credential: {
        id: registration.registrationInfo!.credential.id,
        publicKey: registration.registrationInfo!.credential.publicKey,
        counter: registration.registrationInfo!.credential.counter,
        transports: registration.registrationInfo!.credential.transports ?? [],
      },
      requireUserVerification: true,
    });
    expect(assertion.verified).toBe(true);
  });
});
