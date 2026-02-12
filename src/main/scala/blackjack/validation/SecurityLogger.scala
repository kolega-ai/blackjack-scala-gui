package blackjack.validation

import java.time.{Instant, ZoneId}
import java.time.format.DateTimeFormatter
import java.util.concurrent.ConcurrentLinkedQueue
import scala.jdk.CollectionConverters._

/**
 * Security-focused logger for validation events.
 * Logs security-related events including validation failures and potential attacks.
 */
object SecurityLogger {
  
  sealed trait LogLevel
  case object DEBUG extends LogLevel
  case object INFO extends LogLevel  
  case object WARN extends LogLevel
  case object ERROR extends LogLevel
  case object SECURITY extends LogLevel  // Special level for security events
  
  case class LogEntry(
    timestamp: Instant,
    level: LogLevel,
    message: String,
    context: Map[String, String]
  )
  
  // In-memory log buffer for recent events (would be replaced with real logging)
  private val recentLogs = new ConcurrentLinkedQueue[LogEntry]()
  private val MAX_LOG_ENTRIES = 1000
  
  private val formatter = DateTimeFormatter
    .ofPattern("yyyy-MM-dd HH:mm:ss.SSS")
    .withZone(ZoneId.systemDefault())
  
  def log(level: LogLevel, message: String, context: Map[String, String] = Map.empty): Unit = {
    val entry = LogEntry(Instant.now(), level, message, context)
    
    // Console output (replace with proper logging framework)
    val timestamp = formatter.format(entry.timestamp)
    val contextStr = if (context.nonEmpty) {
      context.map { case (k, v) => s"$k=$v" }.mkString(" [", ", ", "]")
    } else ""
    
    val logLine = s"[$timestamp] [$level] $message$contextStr"
    
    level match {
      case ERROR | SECURITY => System.err.println(logLine)
      case _ => println(logLine)
    }
    
    // Store in buffer
    recentLogs.add(entry)
    while (recentLogs.size() > MAX_LOG_ENTRIES) {
      recentLogs.poll()
    }
  }
  
  /**
   * Log a validation failure with full context.
   */
  def logValidationFailure(
    errors: List[ValidationUtils.ValidationError],
    messageType: String,
    sourceId: String
  ): Unit = {
    errors.foreach { error =>
      val level = error.severity match {
        case ValidationUtils.Critical => SECURITY
        case ValidationUtils.Warning => WARN
        case ValidationUtils.Info => INFO
      }
      
      log(level, s"Validation failed: ${error.message}", Map(
        "errorCode" -> error.code,
        "field" -> error.field,
        "messageType" -> messageType,
        "sourceId" -> sourceId
      ))
    }
  }
  
  /**
   * Log a security event (potential attack).
   */
  def logSecurityEvent(
    eventType: String,
    description: String,
    sourceId: String,
    additionalContext: Map[String, String] = Map.empty
  ): Unit = {
    log(SECURITY, s"SECURITY EVENT: $eventType - $description", 
      additionalContext + ("sourceId" -> sourceId))
  }
  
  /**
   * Get recent security-related logs.
   */
  def getRecentSecurityLogs(count: Int = 100): List[LogEntry] = {
    recentLogs.asScala.toList
      .filter(_.level == SECURITY)
      .takeRight(count)
  }
}