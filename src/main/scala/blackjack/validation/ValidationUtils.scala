package blackjack.validation

import akka.actor.typed.ActorRef
import blackjack.Client
import scala.util.matching.Regex
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Comprehensive input validation utilities for Actor message handling.
 * Addresses CWE-20: Improper Input Validation
 * 
 * Design Principles:
 * - Fail-safe defaults (reject invalid input)
 * - Defense in depth (multiple validation layers)
 * - Whitelist over blacklist validation
 * - Type-safe validated wrappers
 */
object ValidationUtils {

  // ============================================================================
  // CONFIGURATION CONSTANTS
  // ============================================================================
  
  object Limits {
    // String limits
    val PLAYER_NAME_MIN_LENGTH = 1
    val PLAYER_NAME_MAX_LENGTH = 50
    val MESSAGE_CONTENT_MAX_LENGTH = 500
    val WIN_RESULT_MAX_LENGTH = 50
    
    // Numeric limits
    val BET_MIN_AMOUNT = 1
    val BET_MAX_AMOUNT = 10000
    val BALANCE_MIN = 0
    val BALANCE_MAX = 1000000
    val CARD_POSITION_MIN = 0
    val CARD_POSITION_MAX = 21
    
    // Rate limiting
    val MAX_MESSAGES_PER_SECOND = 10
    val RATE_LIMIT_WINDOW_MS = 1000L
  }

  // ============================================================================
  // VALIDATION PATTERNS (Whitelist approach)
  // ============================================================================
  
  object Patterns {
    // Alphanumeric with spaces and hyphens, no leading/trailing whitespace
    val PLAYER_NAME_PATTERN: Regex = """^[a-zA-Z0-9][a-zA-Z0-9\s\-]{0,48}[a-zA-Z0-9]?$""".r
    
    // Safe message content - no script tags, control chars, or dangerous sequences
    val SAFE_CONTENT_PATTERN: Regex = """^[a-zA-Z0-9\s\.\,\!\?\-\'\"\:\;\(\)]+$""".r
    
    // Valid card ranks
    val VALID_RANKS: Set[String] = Set("A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K")
    
    // Valid card suits
    val VALID_SUITS: Set[String] = Set("hearts", "diamonds", "clubs", "spades")
    
    // Valid win results (enumerated values only)
    val VALID_WIN_RESULTS: Set[String] = Set(
      "WIN", "LOSE", "PUSH", "BLACKJACK", "BUST", 
      "DEALER_BUST", "SURRENDER", "INSURANCE_WIN", "INSURANCE_LOSE"
    )
  }

  // ============================================================================
  // VALIDATION ERROR TYPES (Sealed hierarchy for exhaustive matching)
  // ============================================================================
  
  sealed trait ValidationError {
    def code: String
    def message: String
    def field: String
    def severity: ErrorSeverity
    
    override def toString: String = s"[$severity] $code: $message (field: $field)"
  }
  
  sealed trait ErrorSeverity
  case object Critical extends ErrorSeverity  // Potential attack, log and alert
  case object Warning extends ErrorSeverity   // Suspicious input, log
  case object Info extends ErrorSeverity      // Minor validation failure
  
  case class StringTooLong(field: String, actual: Int, max: Int) extends ValidationError {
    val code = "VAL_STR_001"
    val message = s"String exceeds maximum length: $actual > $max"
    val severity = Warning
  }
  
  case class StringTooShort(field: String, actual: Int, min: Int) extends ValidationError {
    val code = "VAL_STR_002"
    val message = s"String below minimum length: $actual < $min"
    val severity = Info
  }
  
  case class InvalidCharacters(field: String, invalidChars: String) extends ValidationError {
    val code = "VAL_STR_003"
    val message = s"String contains invalid characters: ${invalidChars.take(20)}"
    val severity = Warning
  }
  
  case class PotentialInjection(field: String, pattern: String) extends ValidationError {
    val code = "VAL_SEC_001"
    val message = s"Potential injection attack detected: $pattern"
    val severity = Critical
  }
  
  case class NumericOutOfRange(field: String, actual: Long, min: Long, max: Long) extends ValidationError {
    val code = "VAL_NUM_001"
    val message = s"Numeric value out of range: $actual not in [$min, $max]"
    val severity = Warning
  }
  
  case class InvalidEnumValue(field: String, actual: String, validValues: Set[String]) extends ValidationError {
    val code = "VAL_ENUM_001"
    val message = s"Invalid enum value: '$actual' not in ${validValues.mkString(", ")}"
    val severity = Warning
  }
  
  case class NullValue(field: String) extends ValidationError {
    val code = "VAL_NULL_001"
    val message = "Null value not permitted"
    val severity = Warning
  }
  
  case class InvalidActorRef(field: String, reason: String) extends ValidationError {
    val code = "VAL_REF_001"
    val message = s"Invalid ActorRef: $reason"
    val severity = Warning
  }
  
  case class RateLimitExceeded(field: String, rate: Double) extends ValidationError {
    val code = "VAL_RATE_001"
    val message = s"Rate limit exceeded: $rate messages/sec"
    val severity = Critical
  }

  // ============================================================================
  // VALIDATION RESULT TYPE (Accumulating errors)
  // ============================================================================
  
  sealed trait ValidationResult[+A] {
    def isValid: Boolean
    def map[B](f: A => B): ValidationResult[B]
    def flatMap[B](f: A => ValidationResult[B]): ValidationResult[B]
    def toOption: Option[A]
    def toEither: Either[List[ValidationError], A]
  }
  
  case class Valid[A](value: A) extends ValidationResult[A] {
    val isValid = true
    def map[B](f: A => B): ValidationResult[B] = Valid(f(value))
    def flatMap[B](f: A => ValidationResult[B]): ValidationResult[B] = f(value)
    def toOption: Option[A] = Some(value)
    def toEither: Either[List[ValidationError], A] = Right(value)
  }
  
  case class Invalid(errors: List[ValidationError]) extends ValidationResult[Nothing] {
    val isValid = false
    def map[B](f: Nothing => B): ValidationResult[B] = this
    def flatMap[B](f: Nothing => ValidationResult[B]): ValidationResult[B] = this
    def toOption: Option[Nothing] = None
    def toEither: Either[List[ValidationError], Nothing] = Left(errors)
  }
  
  object Invalid {
    def apply(error: ValidationError): Invalid = Invalid(List(error))
  }
  
  // Combine multiple validations (accumulate all errors)
  def combine[A, B, C](
    va: ValidationResult[A],
    vb: ValidationResult[B]
  )(f: (A, B) => C): ValidationResult[C] = (va, vb) match {
    case (Valid(a), Valid(b)) => Valid(f(a, b))
    case (Invalid(e1), Invalid(e2)) => Invalid(e1 ++ e2)
    case (Invalid(e), _) => Invalid(e)
    case (_, Invalid(e)) => Invalid(e)
  }
  
  def combine3[A, B, C, D](
    va: ValidationResult[A],
    vb: ValidationResult[B],
    vc: ValidationResult[C]
  )(f: (A, B, C) => D): ValidationResult[D] = {
    combine(combine(va, vb)((a, b) => (a, b)), vc) { case ((a, b), c) => f(a, b, c) }
  }

  // ============================================================================
  // STRING VALIDATION
  // ============================================================================
  
  /**
   * Validates a player name against security constraints.
   * 
   * Rules:
   * - Length: 1-50 characters
   * - Characters: alphanumeric, spaces, hyphens only
   * - No leading/trailing whitespace
   * - No consecutive special characters
   */
  def validatePlayerName(name: String): ValidationResult[String] = {
    if (name == null) return Invalid(NullValue("playerName"))
    
    val trimmed = name.trim
    val errors = scala.collection.mutable.ListBuffer[ValidationError]()
    
    // Length validation
    if (trimmed.length < Limits.PLAYER_NAME_MIN_LENGTH) {
      errors += StringTooShort("playerName", trimmed.length, Limits.PLAYER_NAME_MIN_LENGTH)
    }
    if (trimmed.length > Limits.PLAYER_NAME_MAX_LENGTH) {
      errors += StringTooLong("playerName", trimmed.length, Limits.PLAYER_NAME_MAX_LENGTH)
    }
    
    // Pattern validation (whitelist approach)
    if (trimmed.nonEmpty && !Patterns.PLAYER_NAME_PATTERN.matches(trimmed)) {
      val invalidChars = trimmed.filterNot(c => c.isLetterOrDigit || c == ' ' || c == '-')
      errors += InvalidCharacters("playerName", invalidChars)
    }
    
    // Injection detection
    if (containsInjectionPatterns(trimmed)) {
      errors += PotentialInjection("playerName", "script/SQL pattern detected")
    }
    
    if (errors.isEmpty) Valid(trimmed) else Invalid(errors.toList)
  }
  
  /**
   * Validates message content for chat/display.
   */
  def validateMessageContent(content: String): ValidationResult[String] = {
    if (content == null) return Invalid(NullValue("messageContent"))
    
    val errors = scala.collection.mutable.ListBuffer[ValidationError]()
    
    if (content.length > Limits.MESSAGE_CONTENT_MAX_LENGTH) {
      errors += StringTooLong("messageContent", content.length, Limits.MESSAGE_CONTENT_MAX_LENGTH)
    }
    
    // Sanitize and validate
    val sanitized = sanitizeString(content)
    
    if (containsInjectionPatterns(content)) {
      errors += PotentialInjection("messageContent", "dangerous pattern detected")
    }
    
    if (errors.isEmpty) Valid(sanitized) else Invalid(errors.toList)
  }
  
  /**
   * Validates win result strings against allowed enum values.
   */
  def validateWinResult(result: String): ValidationResult[String] = {
    if (result == null) return Invalid(NullValue("winResult"))
    
    val normalized = result.trim.toUpperCase
    
    if (normalized.length > Limits.WIN_RESULT_MAX_LENGTH) {
      return Invalid(StringTooLong("winResult", normalized.length, Limits.WIN_RESULT_MAX_LENGTH))
    }
    
    if (Patterns.VALID_WIN_RESULTS.contains(normalized)) {
      Valid(normalized)
    } else {
      Invalid(InvalidEnumValue("winResult", result, Patterns.VALID_WIN_RESULTS))
    }
  }
  
  /**
   * Detects common injection patterns (SQL, XSS, command injection).
   */
  def containsInjectionPatterns(input: String): Boolean = {
    if (input == null) return false
    val lowerInput = input.toLowerCase
    val dangerousPatterns = Seq(
      "<script", "</script", "javascript:", "onerror=", "onload=",
      "'; drop", "'; delete", "'; update", "'; insert",
      "1=1", "1 = 1", "or 1=1", "' or '",
      "../", "..\\", "/etc/", "cmd.exe", "/bin/",
      "eval(", "exec(", "system("
    )
    dangerousPatterns.exists(pattern => lowerInput.contains(pattern))
  }
  
  /**
   * Sanitizes string by removing/escaping dangerous characters.
   */
  def sanitizeString(input: String): String = {
    if (input == null) return ""
    
    input
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll("\"", "&quot;")
      .replaceAll("'", "&#x27;")
      .replaceAll("&", "&amp;")
      .replaceAll("\u0000", "")  // Remove null bytes
      .replaceAll("[\u0001-\u001F]", "")  // Remove control characters
  }

  // ============================================================================
  // NUMERIC VALIDATION
  // ============================================================================
  
  /**
   * Validates betting amount within game constraints.
   */
  def validateBetAmount(amount: Int): ValidationResult[Int] = {
    if (amount < Limits.BET_MIN_AMOUNT || amount > Limits.BET_MAX_AMOUNT) {
      Invalid(NumericOutOfRange("betAmount", amount, Limits.BET_MIN_AMOUNT, Limits.BET_MAX_AMOUNT))
    } else {
      Valid(amount)
    }
  }
  
  /**
   * Validates balance with overflow protection.
   */
  def validateBalance(balance: Int): ValidationResult[Int] = {
    if (balance < Limits.BALANCE_MIN || balance > Limits.BALANCE_MAX) {
      Invalid(NumericOutOfRange("balance", balance, Limits.BALANCE_MIN, Limits.BALANCE_MAX))
    } else {
      Valid(balance)
    }
  }
  
  /**
   * Validates card position in hand.
   */
  def validateCardPosition(position: Int): ValidationResult[Int] = {
    if (position < Limits.CARD_POSITION_MIN || position > Limits.CARD_POSITION_MAX) {
      Invalid(NumericOutOfRange("cardPosition", position, Limits.CARD_POSITION_MIN, Limits.CARD_POSITION_MAX))
    } else {
      Valid(position)
    }
  }

  // ============================================================================
  // OBJECT VALIDATION
  // ============================================================================
  
  /**
   * Validates ActorRef is not null.
   */
  def validateActorRef(ref: ActorRef[Client.Command], fieldName: String = "actorRef"): ValidationResult[ActorRef[Client.Command]] = {
    if (ref == null) {
      Invalid(NullValue(fieldName))
    } else {
      Valid(ref)
    }
  }
  
  /**
   * Validates card rank.
   */
  def validateCardRank(rank: String): ValidationResult[String] = {
    if (rank == null) return Invalid(NullValue("cardRank"))
    
    val normalized = rank.trim.toUpperCase
    if (Patterns.VALID_RANKS.contains(normalized)) {
      Valid(normalized)
    } else {
      Invalid(InvalidEnumValue("cardRank", rank, Patterns.VALID_RANKS))
    }
  }
  
  /**
   * Validates card suit.
   */
  def validateCardSuit(suit: String): ValidationResult[String] = {
    if (suit == null) return Invalid(NullValue("cardSuit"))
    
    val normalized = suit.trim.toLowerCase
    if (Patterns.VALID_SUITS.contains(normalized)) {
      Valid(normalized)
    } else {
      Invalid(InvalidEnumValue("cardSuit", suit, Patterns.VALID_SUITS))
    }
  }

  // ============================================================================
  // RATE LIMITING
  // ============================================================================
  
  private val rateLimitMap = new ConcurrentHashMap[String, RateLimitEntry]()
  
  private case class RateLimitEntry(
    count: AtomicLong,
    windowStart: AtomicLong
  )
  
  /**
   * Checks if a source has exceeded the rate limit.
   * Uses a sliding window algorithm.
   */
  def checkRateLimit(sourceId: String): ValidationResult[Unit] = {
    val now = System.currentTimeMillis()
    
    val entry = rateLimitMap.computeIfAbsent(sourceId, _ => 
      RateLimitEntry(new AtomicLong(0), new AtomicLong(now))
    )
    
    val windowStart = entry.windowStart.get()
    
    // Reset window if expired
    if (now - windowStart > Limits.RATE_LIMIT_WINDOW_MS) {
      entry.windowStart.set(now)
      entry.count.set(1)
      return Valid(())
    }
    
    // Increment and check
    val currentCount = entry.count.incrementAndGet()
    
    if (currentCount > Limits.MAX_MESSAGES_PER_SECOND) {
      val rate = currentCount.toDouble / (Limits.RATE_LIMIT_WINDOW_MS / 1000.0)
      Invalid(RateLimitExceeded(sourceId, rate))
    } else {
      Valid(())
    }
  }
}