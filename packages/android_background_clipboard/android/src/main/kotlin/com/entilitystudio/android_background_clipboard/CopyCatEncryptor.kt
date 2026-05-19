package com.entilitystudio.android_background_clipboard

import android.os.Build
import androidx.annotation.RequiresApi
import java.util.Base64
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec


@RequiresApi(Build.VERSION_CODES.O)
class CopyCatEncryptor(key: String, iv: String) {
    private val legacyCipher: Cipher
    private val secretKeySpec: SecretKeySpec
    private val ivParameterSpec: IvParameterSpec
    private val base64Encoder: Base64.Encoder = Base64.getEncoder()
    private val base64Decoder: Base64.Decoder = Base64.getDecoder()
    private val secureRandom = SecureRandom()

    companion object {
        private const val AEAD_PREFIX = "v2:"
        private const val AEAD_NONCE_LENGTH = 12
        private const val AEAD_TAG_LENGTH_BITS = 128
    }

    init {
        val keyBytes = key.toByteArray(Charsets.UTF_8)
        val ivBytes = base64Decoder.decode(iv)

        require(keyBytes.size == 32) {
            "Invalid AES key size. Key must 32 bytes."
        }

        legacyCipher = Cipher.getInstance("AES/CFB64/PKCS5Padding")
        secretKeySpec = SecretKeySpec(keyBytes, "AES")
        ivParameterSpec = IvParameterSpec(ivBytes)
    }

    fun encrypt(data: String): String {
        val nonce = ByteArray(AEAD_NONCE_LENGTH)
        secureRandom.nextBytes(nonce)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            secretKeySpec,
            GCMParameterSpec(AEAD_TAG_LENGTH_BITS, nonce),
        )
        val encryptedBytes = cipher.doFinal(data.toByteArray(Charsets.UTF_8))

        return AEAD_PREFIX + base64Encoder.encodeToString(nonce + encryptedBytes)
    }

    fun decrypt(encryptedData: String): String {
        if (!encryptedData.startsWith(AEAD_PREFIX)) {
            legacyCipher.init(Cipher.DECRYPT_MODE, secretKeySpec, ivParameterSpec)
            val encryptedBytes = base64Decoder.decode(encryptedData)

            val decryptedBytes = legacyCipher.doFinal(encryptedBytes)
            return String(decryptedBytes, Charsets.UTF_8)
        }

        val payload = base64Decoder.decode(encryptedData.substring(AEAD_PREFIX.length))
        require(payload.size > AEAD_NONCE_LENGTH) {
            "Invalid encrypted payload."
        }

        val nonce = payload.copyOfRange(0, AEAD_NONCE_LENGTH)
        val encryptedBytes = payload.copyOfRange(AEAD_NONCE_LENGTH, payload.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            secretKeySpec,
            GCMParameterSpec(AEAD_TAG_LENGTH_BITS, nonce),
        )

        val decryptedBytes = cipher.doFinal(encryptedBytes)
        return String(decryptedBytes, Charsets.UTF_8)
    }
}
