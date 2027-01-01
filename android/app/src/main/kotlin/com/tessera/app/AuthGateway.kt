package com.tessera.app

import com.tessera.core.auth.AuthTokens
import com.tessera.core.auth.DeviceRegistrationInput
import com.tessera.core.auth.DeviceView
import com.tessera.core.auth.PasskeyLoginResult
import com.tessera.core.auth.PasskeyOptions
import com.tessera.core.auth.PasskeyRegistrationComplete
import com.tessera.core.auth.PasskeyView
import com.tessera.core.auth.RecoveryRequest
import com.tessera.core.auth.RecoveryStart
import com.tessera.core.auth.SmsStart
import com.tessera.core.auth.SmsVerify
import com.tessera.core.auth.StepUpToken
import com.tessera.core.auth.TesseraAuthClient
import com.tessera.core.auth.TotpEnrollment

/**
 * UI-facing auth surface. Production implementation is a thin adapter over
 * [TesseraAuthClient]; tests replace it only at this seam.
 */
interface AuthGateway {
    suspend fun redeemInvite(code: String): String =
        error("invite registration is not supported by this auth gateway")

    suspend fun startSms(phone: String): SmsStart
    suspend fun verifySms(challengeId: String, code: String): SmsVerify
    suspend fun beginPasskeyRegistration(ticket: String): PasskeyOptions
    suspend fun completePasskeyRegistration(flowId: String, responseJson: String): PasskeyRegistrationComplete
    suspend fun enrollTotp(ticket: String, secretBase32: String): TotpEnrollment
    suspend fun confirmTotp(ticket: String, code: String): TotpEnrollment
    suspend fun storeRecoveryCodes(ticket: String, hashes: List<String>): Int
    suspend fun rotateRecoveryCodes(hashes: List<String>, stepUpToken: String): Int
    suspend fun resetTotp(secretBase32: String, code: String, stepUpToken: String)
    suspend fun renameDevice(id: String, name: String)
    suspend fun completeRegistration(ticket: String, device: DeviceRegistrationInput): AuthTokens
    suspend fun beginPasskeyLogin(): PasskeyOptions
    suspend fun completePasskeyLogin(flowId: String, responseJson: String): PasskeyLoginResult
    suspend fun verifyLoginTotp(ticket: String, code: String, device: DeviceRegistrationInput): AuthTokens
    suspend fun refresh(): AuthTokens
    suspend fun listPasskeys(): List<PasskeyView>
    suspend fun renamePasskey(id: String, label: String)
    suspend fun removePasskey(id: String, stepUpToken: String)
    suspend fun listDevices(): List<DeviceView>
    suspend fun approveDevice(id: String, stepUpToken: String)
    suspend fun revokeDevice(id: String, stepUpToken: String)
    suspend fun revokeAllDevices(stepUpToken: String, keepCurrent: Boolean = true): Int
    suspend fun logout()
    suspend fun deleteAccount(stepUpToken: String)
    suspend fun beginAddPasskey(stepUpToken: String): PasskeyOptions
    suspend fun completeAddPasskey(flowId: String, responseJson: String): PasskeyRegistrationComplete
    suspend fun beginStepUp(action: String): PasskeyOptions
    suspend fun verifyStepUp(flowId: String, webauthnResponseJson: String, totpCode: String): StepUpToken
    suspend fun recoverPasskeyWithTotp(phone: String, totpCode: String, recoveryCode: String): String
    suspend fun startRecoveryPasskeySms(phone: String, totpCode: String): SmsStart
    suspend fun verifyRecoveryPasskeySms(phone: String, challengeId: String, code: String): String
    suspend fun recoverTotpWithPasskey(loginTicket: String, recoveryCode: String): String
    suspend fun startRecoverySms(loginTicket: String, phone: String): SmsStart
    suspend fun verifyRecoverySms(
        loginTicket: String,
        phone: String,
        challengeId: String,
        code: String,
    ): String
    suspend fun startRecovery(phone: String, codes: List<String>): RecoveryStart
    suspend fun claimRecovery(requestId: String, claimSecret: String): String
    suspend fun cancelRecovery(requestId: String)
    suspend fun listRecoveryRequests(): List<RecoveryRequest>
}

class RealAuthGateway(private val client: TesseraAuthClient) : AuthGateway {
    override suspend fun redeemInvite(code: String): String = client.redeemInvite(code)
    override suspend fun startSms(phone: String): SmsStart = client.startSms(phone)
    override suspend fun verifySms(challengeId: String, code: String): SmsVerify =
        client.verifySms(challengeId, code)
    override suspend fun beginPasskeyRegistration(ticket: String): PasskeyOptions =
        client.beginPasskeyRegistration(ticket)
    override suspend fun completePasskeyRegistration(
        flowId: String,
        responseJson: String,
    ): PasskeyRegistrationComplete = client.completePasskeyRegistration(flowId, responseJson)
    override suspend fun enrollTotp(ticket: String, secretBase32: String): TotpEnrollment =
        client.enrollTotp(ticket, secretBase32)
    override suspend fun confirmTotp(ticket: String, code: String): TotpEnrollment =
        client.confirmTotp(ticket, code)
    override suspend fun storeRecoveryCodes(ticket: String, hashes: List<String>): Int =
        client.storeRecoveryCodes(ticket, hashes)
    override suspend fun rotateRecoveryCodes(hashes: List<String>, stepUpToken: String): Int =
        client.rotateRecoveryCodes(hashes, stepUpToken)
    override suspend fun resetTotp(secretBase32: String, code: String, stepUpToken: String) =
        client.resetTotp(secretBase32, code, stepUpToken)
    override suspend fun renameDevice(id: String, name: String) = client.renameDevice(id, name)
    override suspend fun completeRegistration(
        ticket: String,
        device: DeviceRegistrationInput,
    ): AuthTokens = client.completeRegistration(ticket, device)
    override suspend fun beginPasskeyLogin(): PasskeyOptions = client.beginPasskeyLogin()
    override suspend fun completePasskeyLogin(
        flowId: String,
        responseJson: String,
    ): PasskeyLoginResult = client.completePasskeyLogin(flowId, responseJson)
    override suspend fun verifyLoginTotp(
        ticket: String,
        code: String,
        device: DeviceRegistrationInput,
    ): AuthTokens = client.verifyLoginTotp(ticket, code, device)
    override suspend fun refresh(): AuthTokens = client.refresh()
    override suspend fun listPasskeys(): List<PasskeyView> = client.listPasskeys()
    override suspend fun renamePasskey(id: String, label: String) {
        client.renamePasskey(id, label)
    }
    override suspend fun removePasskey(id: String, stepUpToken: String) {
        client.removePasskey(id, stepUpToken)
    }
    override suspend fun listDevices(): List<DeviceView> = client.listDevices()
    override suspend fun approveDevice(id: String, stepUpToken: String) =
        client.approveDevice(id, stepUpToken)
    override suspend fun revokeDevice(id: String, stepUpToken: String) =
        client.revokeDevice(id, stepUpToken)
    override suspend fun revokeAllDevices(stepUpToken: String, keepCurrent: Boolean): Int =
        client.revokeAllDevices(stepUpToken, keepCurrent)
    override suspend fun logout() = client.logout()
    override suspend fun deleteAccount(stepUpToken: String) = client.deleteAccount(stepUpToken)
    override suspend fun beginAddPasskey(stepUpToken: String): PasskeyOptions =
        client.beginAddPasskey(stepUpToken)
    override suspend fun completeAddPasskey(
        flowId: String,
        responseJson: String,
    ): PasskeyRegistrationComplete = client.completeAddPasskey(flowId, responseJson)
    override suspend fun beginStepUp(action: String): PasskeyOptions = client.beginStepUp(action)
    override suspend fun verifyStepUp(
        flowId: String,
        webauthnResponseJson: String,
        totpCode: String,
    ): StepUpToken = client.verifyStepUp(flowId, webauthnResponseJson, totpCode)
    override suspend fun recoverPasskeyWithTotp(
        phone: String,
        totpCode: String,
        recoveryCode: String,
    ): String = client.recoverPasskeyWithTotp(phone, totpCode, recoveryCode)

    override suspend fun startRecoveryPasskeySms(
        phone: String,
        totpCode: String,
    ): SmsStart = client.startRecoveryPasskeySms(phone, totpCode)

    override suspend fun verifyRecoveryPasskeySms(
        phone: String,
        challengeId: String,
        code: String,
    ): String = client.verifyRecoveryPasskeySms(phone, challengeId, code)

    override suspend fun recoverTotpWithPasskey(
        loginTicket: String,
        recoveryCode: String,
    ): String = client.recoverTotpWithPasskey(loginTicket, recoveryCode)

    override suspend fun startRecoverySms(loginTicket: String, phone: String): SmsStart =
        client.startRecoverySms(loginTicket, phone)

    override suspend fun verifyRecoverySms(
        loginTicket: String,
        phone: String,
        challengeId: String,
        code: String,
    ): String = client.verifyRecoverySms(loginTicket, phone, challengeId, code)

    override suspend fun startRecovery(phone: String, codes: List<String>): RecoveryStart =
        client.startRecovery(phone, codes)
    override suspend fun claimRecovery(requestId: String, claimSecret: String): String =
        client.claimRecovery(requestId, claimSecret)
    override suspend fun cancelRecovery(requestId: String) = client.cancelRecovery(requestId)
    override suspend fun listRecoveryRequests(): List<RecoveryRequest> =
        client.listRecoveryRequests()
}
