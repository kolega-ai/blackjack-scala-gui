package blackjack.validation

import akka.actor.typed.ActorRef
import blackjack.Client
import blackjack.model.{User, CardMeta}
import blackjack.validation.ValidationUtils._

/**
 * Centralized validators for all Actor message types.
 * Each message type has a dedicated validation method.
 */
object MessageValidators {

  /**
   * Validates StartJoin message parameters.
   */
  def validateStartJoin(name: String): ValidationResult[(String)] = {
    validatePlayerName(name)
  }
  
  /**
   * Validates SendMessageL parameters.
   */
  def validateSendMessageL(
    target: ActorRef[Client.Command], 
    content: String
  ): ValidationResult[(ActorRef[Client.Command], String)] = {
    combine(
      validateActorRef(target, "messageTarget"),
      validateMessageContent(content)
    )((t, c) => (t, c))
  }
  
  /**
   * Validates User object parameters.
   */
  def validateUser(name: String, ref: ActorRef[Client.Command]): ValidationResult[User] = {
    combine(
      validatePlayerName(name),
      validateActorRef(ref, "userActorRef")
    )((n, r) => User(n, r))
  }
  
  /**
   * Validates ReceiveInvitation message.
   */
  def validateReceiveInvitation(from: User): ValidationResult[User] = {
    validateUser(from.name, from.ref)
  }
  
  /**
   * Validates AcceptInvitation/RejectInvitation message.
   */
  def validateInvitationResponse(sender: User): ValidationResult[User] = {
    validateUser(sender.name, sender.ref)
  }
  
  /**
   * Validates GiveCard message parameters.
   */
  def validateGiveCard(
    cardMeta: CardMeta,
    target: User
  ): ValidationResult[(CardMeta, User)] = {
    val validCardMeta = validateCardMeta(cardMeta)
    val validTarget = validateUser(target.name, target.ref)
    
    combine(validCardMeta, validTarget)((cm, t) => (cm, t))
  }
  
  /**
   * Validates CardMeta object.
   */
  def validateCardMeta(cardMeta: CardMeta): ValidationResult[CardMeta] = {
    if (cardMeta == null) return Invalid(NullValue("cardMeta"))
    
    val validCard = combine(
      validateCardRank(cardMeta.card.rank),
      validateCardSuit(cardMeta.card.suit)
    )((r, s) => cardMeta.card.copy(rank = r, suit = s))
    
    val validPosition = validateCardPosition(cardMeta.cardPosition)
    val validUser = validateUser(cardMeta.user.name, cardMeta.user.ref)
    
    combine3(validCard, validPosition, validUser) { (card, pos, user) =>
      CardMeta(cardMeta.isPlayer, user, card, pos)
    }
  }
  
  /**
   * Validates AnnounceTurn message parameters.
   */
  def validateAnnounceTurn(
    currentUser: User,
    target: User
  ): ValidationResult[(User, User)] = {
    combine(
      validateUser(currentUser.name, currentUser.ref),
      validateUser(target.name, target.ref)
    )((c, t) => (c, t))
  }
  
  /**
   * Validates UpdateBet message parameters.
   */
  def validateUpdateBet(
    target: User,
    user: User,
    amt: Int
  ): ValidationResult[(User, User, Int)] = {
    combine3(
      validateUser(target.name, target.ref),
      validateUser(user.name, user.ref),
      validateBetAmount(amt)
    )((t, u, a) => (t, u, a))
  }
  
  /**
   * Validates UpdateBalAndBet message parameters.
   */
  def validateUpdateBalAndBet(
    target: User,
    player: User,
    bal: Int,
    bet: Int
  ): ValidationResult[(User, User, Int, Int)] = {
    val validTarget = validateUser(target.name, target.ref)
    val validPlayer = validateUser(player.name, player.ref)
    val validBalance = validateBalance(bal)
    val validBet = validateBetAmount(bet)
    
    (validTarget, validPlayer, validBalance, validBet) match {
      case (Valid(t), Valid(p), Valid(b), Valid(be)) => Valid((t, p, b, be))
      case _ =>
        val errors = List(validTarget, validPlayer, validBalance, validBet)
          .collect { case Invalid(e) => e }
          .flatten
        Invalid(errors)
    }
  }
  
  /**
   * Validates AnnounceWinResult message parameters.
   */
  def validateAnnounceWinResult(
    target: User,
    playerResult: String
  ): ValidationResult[(User, String)] = {
    combine(
      validateUser(target.name, target.ref),
      validateWinResult(playerResult)
    )((t, r) => (t, r))
  }
  
  /**
   * Validates IncreaseBetSend/DecreaseBetSend message parameters.
   */
  def validateBetAction(hostRef: ActorRef[Client.Command]): ValidationResult[ActorRef[Client.Command]] = {
    validateActorRef(hostRef, "hostRef")
  }
  
  /**
   * Validates IncreaseBetReceive/DecreaseBetReceive message parameters.
   */
  def validateBetActionReceive(from: User): ValidationResult[User] = {
    validateUser(from.name, from.ref)
  }
  
  /**
   * Validates ConfirmBetSend message parameters.
   */
  def validateConfirmBetSend(hostRef: ActorRef[Client.Command]): ValidationResult[ActorRef[Client.Command]] = {
    validateActorRef(hostRef, "hostRef")
  }
  
  /**
   * Validates ConfirmBetReceive message parameters.
   */
  def validateConfirmBetReceive(from: User): ValidationResult[User] = {
    validateUser(from.name, from.ref)
  }
  
  /**
   * Validates GameStart message parameters.
   */
  def validateGameStart(target: ActorRef[Client.Command]): ValidationResult[ActorRef[Client.Command]] = {
    validateActorRef(target, "gameStartTarget")
  }
  
  /**
   * Validates RoundStart message parameters.
   */
  def validateRoundStart(target: User): ValidationResult[User] = {
    validateUser(target.name, target.ref)
  }
  
  /**
   * Validates AnnounceHouseWin message parameters.
   */
  def validateAnnounceHouseWin(target: User): ValidationResult[User] = {
    validateUser(target.name, target.ref)
  }
  
  /**
   * Validates PlayerHit/PlayerStand message parameters.
   */
  def validatePlayerAction(currentUser: User): ValidationResult[User] = {
    validateUser(currentUser.name, currentUser.ref)
  }
}