package blackjack.security

import akka.actor.typed.ActorRef
import blackjack.protocol.JsonSerializable
import blackjack.Client

/**
 * Base trait for all authentication-related messages.
 * Extends JsonSerializable for compatibility with existing serialization.
 */
sealed trait AuthMessage extends JsonSerializable

// ─────────────────────────────────────────────────────────────────────────────
// Registration Messages
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Request to register a new user account.
 * 
 * @param username Desired username (must be unique)
 * @param password Plaintext password (will be hashed server-side)
 * 
 * Security: Password transmitted over Akka Remoting (should use TLS in production)
 */
case class RegisterRequest(
  username: String,
  password: String
) extends AuthMessage {
  // Validation
  require(username != null && username.length >= 3, "Username must be at least 3 characters")
  require(username.matches("^[a-zA-Z0-9_]+$"), "Username must be alphanumeric")
  require(password != null && password.length >= 8, "Password must be at least 8 characters")
}

/**
 * Response to registration attempt.
 */
case class RegisterResponse(
  success: Boolean,
  message: String,
  username: Option[String] = None
) extends AuthMessage

// ─────────────────────────────────────────────────────────────────────────────
// Login Flow Messages
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Initial login request - triggers challenge-response flow.
 */
case class LoginRequest(
  username: String
) extends AuthMessage

/**
 * Server's challenge to the client.
 * Client must respond with proof of password knowledge.
 * 
 * @param nonce Random challenge value (single-use)
 * @param timestamp Server timestamp for response window validation
 * @param expiresAt When this challenge expires (ms since epoch)
 */
case class AuthChallenge(
  nonce: String,
  timestamp: Long,
  expiresAt: Long
) extends AuthMessage

/**
 * Client's response to authentication challenge.
 * 
 * @param username The username being authenticated
 * @param nonce The nonce from the challenge (echoed back)
 * @param timestamp Client's timestamp
 * @param response Computed response: SHA256(nonce + timestamp + SHA256(password))
 */
case class ChallengeResponse(
  username: String,
  nonce: String,
  timestamp: Long,
  response: String
) extends AuthMessage

/**
 * Successful login response with session token.
 * 
 * @param sessionToken Opaque token for subsequent requests
 * @param userId Internal user identifier
 * @param username Confirmed username
 * @param expiresAt Token expiration timestamp
 */
case class LoginSuccess(
  sessionToken: String,
  userId: String,
  username: String,
  expiresAt: Long
) extends AuthMessage

/**
 * Failed login response.
 * 
 * Security: Error messages should not reveal whether username exists
 */
case class LoginFailure(
  reason: LoginFailureReason,
  message: String,
  retryAfterMs: Option[Long] = None  // For rate limiting
) extends AuthMessage

sealed trait LoginFailureReason extends JsonSerializable
object LoginFailureReason {
  case object InvalidCredentials extends LoginFailureReason
  case object AccountLocked extends LoginFailureReason
  case object ChallengeExpired extends LoginFailureReason
  case object RateLimited extends LoginFailureReason
  case object ServerError extends LoginFailureReason
}

/**
 * Logout request to invalidate session.
 */
case class LogoutRequest(
  sessionToken: String
) extends AuthMessage

// ─────────────────────────────────────────────────────────────────────────────
// Session Validation Messages
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Internal message for validating session tokens.
 */
case class SessionValidation(
  sessionToken: String,
  replyTo: ActorRef[Client.Command]
) extends AuthMessage

case class SessionValidationResult(
  valid: Boolean,
  session: Option[UserSession]
) extends AuthMessage

// ─────────────────────────────────────────────────────────────────────────────
// Authenticated Message Wrapper
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Wrapper for any message that requires authentication.
 * All game operations should be wrapped in this.
 * 
 * @param sessionToken The user's session token
 * @param payload The actual message (game action, chat, etc.)
 * @param timestamp Message timestamp for replay protection
 * @param messageId Unique message ID for idempotency
 */
case class AuthenticatedMessage(
  sessionToken: String,
  payload: JsonSerializable,
  timestamp: Long = System.currentTimeMillis(),
  messageId: String = java.util.UUID.randomUUID().toString
) extends AuthMessage

// ─────────────────────────────────────────────────────────────────────────────
// Session Data Types
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Represents an authenticated user session.
 */
case class UserSession(
  sessionId: String,
  userId: String,
  username: String,
  createdAt: Long,
  expiresAt: Long,
  lastActivityAt: Long,
  clientRef: ActorRef[Client.Command],
  ipAddress: Option[String] = None  // For security logging
) extends JsonSerializable {
  def isExpired: Boolean = System.currentTimeMillis() > expiresAt
  
  def isActive(maxIdleMs: Long = 300000): Boolean = 
    !isExpired && (System.currentTimeMillis() - lastActivityAt) < maxIdleMs
}

/**
 * Represents a pending authentication challenge.
 */
case class PendingChallenge(
  username: String,
  nonce: String,
  createdAt: Long,
  expiresAt: Long,
  attempts: Int = 0
) extends JsonSerializable {
  def isExpired: Boolean = System.currentTimeMillis() > expiresAt
}