package blackjack.validation

import blackjack.validation.ValidationUtils._

/**
 * Basic test cases for validation functionality
 * (Note: This is a simple test structure since we don't have ScalaTest available)
 */
object ValidationUtilsTest {
  
  def testPlayerNameValidation(): Unit = {
    println("Testing player name validation...")
    
    // Valid names
    assert(validatePlayerName("John").isValid)
    assert(validatePlayerName("Player123").isValid)
    assert(validatePlayerName("John-Doe").isValid)
    
    // Invalid names
    assert(!validatePlayerName("").isValid)
    assert(!validatePlayerName(null).isValid)
    assert(!validatePlayerName("a" * 51).isValid) // Too long
    assert(!validatePlayerName("<script>").isValid) // XSS attempt
    assert(!validatePlayerName("'; DROP TABLE").isValid) // SQL injection
    
    println("✓ Player name validation tests passed")
  }
  
  def testBetAmountValidation(): Unit = {
    println("Testing bet amount validation...")
    
    // Valid amounts
    assert(validateBetAmount(1).isValid)
    assert(validateBetAmount(100).isValid)
    assert(validateBetAmount(10000).isValid)
    
    // Invalid amounts
    assert(!validateBetAmount(0).isValid)
    assert(!validateBetAmount(-100).isValid)
    assert(!validateBetAmount(10001).isValid)
    
    println("✓ Bet amount validation tests passed")
  }
  
  def testCardValidation(): Unit = {
    println("Testing card validation...")
    
    // Valid ranks and suits
    assert(validateCardRank("A").isValid)
    assert(validateCardRank("K").isValid)
    assert(validateCardRank("10").isValid)
    assert(validateCardSuit("hearts").isValid)
    assert(validateCardSuit("spades").isValid)
    
    // Invalid ranks and suits
    assert(!validateCardRank("X").isValid)
    assert(!validateCardRank("").isValid)
    assert(!validateCardSuit("invalid").isValid)
    assert(!validateCardSuit(null).isValid)
    
    println("✓ Card validation tests passed")
  }
  
  def testWinResultValidation(): Unit = {
    println("Testing win result validation...")
    
    // Valid results
    assert(validateWinResult("WIN").isValid)
    assert(validateWinResult("LOSE").isValid)
    assert(validateWinResult("BLACKJACK").isValid)
    assert(validateWinResult("win").isValid) // Case insensitive
    
    // Invalid results
    assert(!validateWinResult("MEGA_WIN").isValid)
    assert(!validateWinResult("").isValid)
    assert(!validateWinResult(null).isValid)
    
    println("✓ Win result validation tests passed")
  }
  
  def testInjectionDetection(): Unit = {
    println("Testing injection detection...")
    
    // SQL injection patterns
    assert(containsInjectionPatterns("'; DROP TABLE users;"))
    assert(containsInjectionPatterns("1' OR '1'='1"))
    
    // XSS patterns
    assert(containsInjectionPatterns("<script>alert('xss')</script>"))
    assert(containsInjectionPatterns("javascript:alert(1)"))
    
    // Path traversal
    assert(containsInjectionPatterns("../../../etc/passwd"))
    
    // Safe strings
    assert(!containsInjectionPatterns("Normal player name"))
    assert(!containsInjectionPatterns("Player123"))
    
    println("✓ Injection detection tests passed")
  }
  
  def testSanitization(): Unit = {
    println("Testing string sanitization...")
    
    assert(sanitizeString("<script>") == "&lt;script&gt;")
    assert(sanitizeString("\"test\"") == "&quot;test&quot;")
    assert(sanitizeString("'test'") == "&#x27;test&#x27;")
    assert(sanitizeString("test\u0000string") == "teststring") // Null byte removal
    
    println("✓ String sanitization tests passed")
  }
  
  def runAllTests(): Unit = {
    println("Running validation tests...")
    
    testPlayerNameValidation()
    testBetAmountValidation()
    testCardValidation()
    testWinResultValidation()
    testInjectionDetection()
    testSanitization()
    
    println("✅ All validation tests completed successfully!")
  }
  
  // Simple assertion for testing without ScalaTest
  def assert(condition: Boolean): Unit = {
    if (!condition) {
      throw new AssertionError("Test assertion failed")
    }
  }
  
  def main(args: Array[String]): Unit = {
    runAllTests()
  }
}