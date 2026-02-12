package blackjack.security

import scala.collection.concurrent.TrieMap
import scala.util.{Try, Success, Failure}
import java.util.UUID

/**
 * User account information.
 */
case class UserAccount(
  userId: String,
  username: String,
  credentials: StoredCredential,
  createdAt: Long,
  lastLoginAt: Option[Long] = None,
  failedLoginAttempts: Int = 0,
  lockedUntil: Option[Long] = None
) {
  def isLocked: Boolean = lockedUntil.exists(_ > System.currentTimeMillis())
}

/**
 * Repository for user accounts.
 * 
 * NOTE: This implementation uses in-memory storage for simplicity.
 * In production, replace with persistent storage (database).
 * 
 * Thread-safe using TrieMap for concurrent access.
 */
trait UserRepository {
  def createUser(username: String, password: String): Try[UserAccount]
  def findByUsername(username: String): Option[UserAccount]
  def findById(userId: String): Option[UserAccount]
  def updateUser(user: UserAccount): Try[UserAccount]
  def recordFailedLogin(username: String): Try[UserAccount]
  def recordSuccessfulLogin(username: String): Try[UserAccount]
  def usernameExists(username: String): Boolean
}

/**
 * In-memory implementation of UserRepository.
 * 
 * For production:
 * - Replace with database-backed implementation
 * - Add encryption at rest for credentials
 * - Implement proper backup/recovery
 */
class InMemoryUserRepository extends UserRepository {
  
  // Thread-safe concurrent maps
  private val usersByUsername = new TrieMap[String, UserAccount]()
  private val usersById = new TrieMap[String, UserAccount]()
  
  // Account lockout configuration
  private val MaxFailedAttempts = 5
  private val LockoutDurationMs = 15 * 60 * 1000L // 15 minutes
  
  override def createUser(username: String, password: String): Try[UserAccount] = {
    // Normalize username to lowercase for case-insensitive lookup
    val normalizedUsername = username.toLowerCase.trim
    
    // Check if username already exists
    if (usersByUsername.contains(normalizedUsername)) {
      return Failure(new IllegalArgumentException("Username already exists"))
    }
    
    // Hash the password
    CryptoUtils.hashPassword(password).map { credentials =>
      val userId = UUID.randomUUID().toString
      val account = UserAccount(
        userId = userId,
        username = username.trim, // Preserve original casing for display
        credentials = credentials,
        createdAt = System.currentTimeMillis()
      )
      
      // Atomic insert (check-then-act pattern with putIfAbsent)
      usersByUsername.putIfAbsent(normalizedUsername, account) match {
        case Some(_) => 
          throw new IllegalArgumentException("Username already exists (race condition)")
        case None =>
          usersById.put(userId, account)
          account
      }
    }
  }
  
  override def findByUsername(username: String): Option[UserAccount] = {
    usersByUsername.get(username.toLowerCase.trim)
  }
  
  override def findById(userId: String): Option[UserAccount] = {
    usersById.get(userId)
  }
  
  override def updateUser(user: UserAccount): Try[UserAccount] = Try {
    val normalizedUsername = user.username.toLowerCase
    usersByUsername.put(normalizedUsername, user)
    usersById.put(user.userId, user)
    user
  }
  
  override def recordFailedLogin(username: String): Try[UserAccount] = {
    findByUsername(username) match {
      case Some(user) =>
        val newAttempts = user.failedLoginAttempts + 1
        val lockedUntil = if (newAttempts >= MaxFailedAttempts) {
          Some(System.currentTimeMillis() + LockoutDurationMs)
        } else {
          user.lockedUntil
        }
        
        val updatedUser = user.copy(
          failedLoginAttempts = newAttempts,
          lockedUntil = lockedUntil
        )
        updateUser(updatedUser)
        
      case None =>
        Failure(new NoSuchElementException("User not found"))
    }
  }
  
  override def recordSuccessfulLogin(username: String): Try[UserAccount] = {
    findByUsername(username) match {
      case Some(user) =>
        val updatedUser = user.copy(
          failedLoginAttempts = 0,
          lockedUntil = None,
          lastLoginAt = Some(System.currentTimeMillis())
        )
        updateUser(updatedUser)
        
      case None =>
        Failure(new NoSuchElementException("User not found"))
    }
  }
  
  override def usernameExists(username: String): Boolean = {
    usersByUsername.contains(username.toLowerCase.trim)
  }
}

/**
 * Companion object with factory methods.
 */
object UserRepository {
  def inMemory(): UserRepository = new InMemoryUserRepository()
}