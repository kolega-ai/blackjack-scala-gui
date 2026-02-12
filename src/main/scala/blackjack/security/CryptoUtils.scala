package blackjack.security

import java.security.{MessageDigest, SecureRandom}
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import java.util.Base64
import scala.util.{Try, Success, Failure}

/**
 * Cryptographic utilities for authentication system.
 * 
 * SECURITY NOTES:
 * - Uses PBKDF2WithHmacSHA256 for password hashing (OWASP recommended)
 * - Uses SecureRandom for all random generation (CSPRNG)
 * - All sensitive operations return Try for proper error handling
 * - No secrets are logged or exposed in error messages
 */
object CryptoUtils {
  
  // Configuration Constants
  private val PBKDF2_ITERATIONS = 100000
  private val KEY_LENGTH_BITS = 256
  private val SALT_LENGTH_BYTES = 16
  private val TOKEN_LENGTH_BYTES = 32
  private val NONCE_LENGTH_BYTES = 16
  
  /** Thread-local SecureRandom for performance */
  private val secureRandom: ThreadLocal[SecureRandom] = 
    ThreadLocal.withInitial(() => new SecureRandom())
  
  /**
   * Hash a password for secure storage.
   */
  def hashPassword(password: String): Try[StoredCredential] = Try {
    require(password != null && password.nonEmpty, "Password cannot be empty")
    
    val salt = generateRandomBytes(SALT_LENGTH_BYTES)
    val hash = pbkdf2Hash(password.toCharArray, salt)
    
    StoredCredential(
      salt = Base64.getEncoder.encodeToString(salt),
      hash = Base64.getEncoder.encodeToString(hash),
      algorithm = "PBKDF2WithHmacSHA256",
      iterations = PBKDF2_ITERATIONS
    )
  }
  
  /**
   * Verify a password against stored credentials.
   * Uses constant-time comparison to prevent timing attacks.
   */
  def verifyPassword(password: String, stored: StoredCredential): Boolean = {
    if (password == null || password.isEmpty) return false
    
    Try {
      val salt = Base64.getDecoder.decode(stored.salt)
      val expectedHash = Base64.getDecoder.decode(stored.hash)
      val actualHash = pbkdf2Hash(password.toCharArray, salt, stored.iterations)
      
      // Constant-time comparison to prevent timing attacks
      MessageDigest.isEqual(expectedHash, actualHash)
    }.getOrElse(false)
  }
  
  private def pbkdf2Hash(
    password: Array[Char], 
    salt: Array[Byte], 
    iterations: Int = PBKDF2_ITERATIONS
  ): Array[Byte] = {
    val spec = new PBEKeySpec(password, salt, iterations, KEY_LENGTH_BITS)
    try {
      val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
      factory.generateSecret(spec).getEncoded
    } finally {
      spec.clearPassword() // Clear sensitive data from memory
    }
  }
  
  /**
   * Generate a cryptographically secure session token.
   */
  def generateSessionToken(): String = {
    val bytes = generateRandomBytes(TOKEN_LENGTH_BYTES)
    Base64.getUrlEncoder.withoutPadding().encodeToString(bytes)
  }
  
  /**
   * Generate a challenge nonce for authentication.
   */
  def generateNonce(): String = {
    val bytes = generateRandomBytes(NONCE_LENGTH_BYTES)
    Base64.getEncoder.encodeToString(bytes)
  }
  
  /**
   * Compute challenge response: SHA256(nonce + timestamp + password_hash)
   * This prevents replay attacks and provides proof of password knowledge.
   */
  def computeChallengeResponse(
    nonce: String, 
    timestamp: Long, 
    passwordHash: String
  ): String = {
    val data = s"$nonce:$timestamp:$passwordHash"
    val digest = MessageDigest.getInstance("SHA-256")
    val hash = digest.digest(data.getBytes("UTF-8"))
    Base64.getEncoder.encodeToString(hash)
  }
  
  /**
   * Verify a challenge response with timing tolerance.
   */
  def verifyChallengeResponse(
    nonce: String,
    timestamp: Long,
    passwordHash: String,
    providedResponse: String,
    maxAgeMs: Long = 30000 // 30 second window
  ): Boolean = {
    val now = System.currentTimeMillis()
    
    // Check timestamp is within acceptable window
    if (math.abs(now - timestamp) > maxAgeMs) {
      return false
    }
    
    val expectedResponse = computeChallengeResponse(nonce, timestamp, passwordHash)
    MessageDigest.isEqual(
      expectedResponse.getBytes("UTF-8"),
      providedResponse.getBytes("UTF-8")
    )
  }
  
  private def generateRandomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    secureRandom.get().nextBytes(bytes)
    bytes
  }
}

/**
 * Represents securely stored user credentials.
 * Never store plaintext passwords!
 */
case class StoredCredential(
  salt: String,           // Base64-encoded random salt
  hash: String,           // Base64-encoded PBKDF2 hash
  algorithm: String,      // Algorithm identifier for future-proofing
  iterations: Int         // Iteration count (allows gradual increase)
)