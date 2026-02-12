package blackjack

import akka.actor.Address
import akka.actor.typed.receptionist.Receptionist
import akka.actor.typed.scaladsl.Behaviors
import akka.actor.typed.{ActorRef, Behavior, PostStop}
import akka.cluster.ClusterEvent.{MemberEvent, ReachabilityEvent, ReachableMember, UnreachableMember}
import akka.cluster.typed._
import blackjack.model.{CardMeta, User}
import blackjack.protocol.JsonSerializable
import blackjack.validation.{ValidationUtils, MessageValidators, SecurityLogger}
import blackjack.validation.ValidationUtils.{Valid, Invalid}
import scalafx.application.Platform
import scalafx.collections.ObservableHashSet

object Client {
  sealed trait Command extends JsonSerializable
  //-------------------//
  // Internal protocol //
  //-------------------//
  case object start extends Command
  case class StartJoin(name: String) extends Command
  final case class Joined(list: Iterable[User]) extends Command
  final case class SendMessageL(target: ActorRef[Client.Command], content: String) extends Command
  final case object FindTheServer extends Command
  private case class ListingResponse(listing: Receptionist.Listing) extends Command
  private final case class MemberChange(event: MemberEvent) extends Command
  private final case class ReachabilityChange(reachabilityEvent: ReachabilityEvent) extends Command

  val members = new ObservableHashSet[User]()
  val unreachables = new ObservableHashSet[Address]()
  var roomList = new ObservableHashSet[User]()

  members.onChange{(ns, _) =>
    Platform.runLater {
      Lobby.control.updateList(ns.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
    }
  }

  unreachables.onChange{(ns, _) =>
    Platform.runLater {
      Lobby.control.updateList(members.toList.filter(y => ! unreachables.contains(y.ref.path.address)))
      for (user <- roomList.toList.filter(y => unreachables.contains(y.ref.path.address))) {
        if (user.ref == ClientMem.hostRef.get) {
          ClientMem.ownRef.foreach(_ ! HostLeaveRoomReceive)
        } else {
          ClientMem.ownRef.foreach(_ ! ClientLeaveRoomReceive(user))
        }
        roomList -= user
      }
    }
  }

  roomList.onChange{(ns, _) =>
    ClientMem.roomList = roomList
    Platform.runLater {
      Lobby.control.updateRoomList(roomList)
    }
  }

  //----------------//
  // Lobby protocol //
  //----------------//
  final case class MemberList(list: Iterable[User]) extends Command
  final case class LobbyList(list: Iterable[User]) extends Command
  final case class RoomList(list: Iterable[User]) extends Command
  final case object NewRoom extends Command

  final case class IsInvitable(from: ActorRef[Client.Command]) extends Command
  final case class IsInvitableResponse(userTarget: User, result: Boolean) extends Command
  final case class SendInvitation(target: ActorRef[Client.Command]) extends Command
  final case class ReceiveInvitation(from: User) extends Command
  final case class AcceptInvitation(sender: User) extends Command
  final case class RejectInvitation(sender: User) extends Command
  final case class InvitationResponse(choice: Boolean, from: User) extends Command

  final case object ResetRoomList extends Command
  final case class AddToRoomList(from: User) extends Command
  final case class RemoveFromRoomList(from: User) extends Command
  final case class HostLeaveRoom(from: User) extends Command
  final case object HostLeaveRoomReceive extends Command
  final case class ClientLeaveRoom(from: User) extends Command
  final case class ClientLeaveRoomReceive(from: User) extends Command

  final case class GameStart(target: ActorRef[Client.Command]) extends Command
  final case object GameStartReceive extends Command

  //---------------//
  // Game protocol //
  //---------------//
  final case class  RoundStart(target: User) extends Command
  final case object RoundStartReceive extends Command

  final case class GiveCard(cardMeta: CardMeta, target: User) extends Command
  final case class ReceiveCard(cardMeta: CardMeta) extends Command

  final case class AnnounceTurn(currentUser: User, target: User) extends Command
  final case class AnnounceTurnReceive(currentUser: User) extends Command

  final case class PlayerHit(currentUser: User) extends Command
  final case class PlayerStand(currentUser: User) extends Command

  final case class IncreaseBetSend(hostRef: ActorRef[Client.Command]) extends Command
  final case class IncreaseBetReceive(from: User) extends Command

  final case class DecreaseBetSend(hostRef: ActorRef[Client.Command]) extends Command
  final case class DecreaseBetReceive(from: User) extends Command

  final case class UpdateBet(target: User, user: User, amt: Int) extends Command
  final case class UpdateBetReceive(user: User, amt: Int) extends Command

  final case class ConfirmBetSend(hostRef: ActorRef[Client.Command]) extends Command
  final case class ConfirmBetReceive(from: User) extends Command
  final case object ConfirmBetReceiveAck extends Command

  final case class UpdateBalAndBet(target: User, player: User, bal: Int, bet: Int) extends Command
  final case class UpdateBalAndBetReceive(player: User, bal: Int, bet: Int) extends Command

  final case class AnnounceHouseWin(target: User) extends Command
  final case object AnnounceHouseWinReceive extends Command

  final case class AnnounceWinResult(target: User, playerResult: String) extends Command
  final case class AnnounceWinResultReceive(playerResult: String) extends Command

  var defaultBehavior: Option[Behavior[Client.Command]] = None
  var remoteOpt: Option[ActorRef[Server.Command]] = None
  var nameOpt: Option[String] = None

  def messageStarted(): Behavior[Client.Command] =
    Behaviors.receive[Client.Command] { (context, message) =>
      
      // Rate limiting check for all incoming messages
      val sourceId = context.self.path.toString
      ValidationUtils.checkRateLimit(sourceId) match {
        case Invalid(errors) =>
          SecurityLogger.logValidationFailure(errors, message.getClass.getSimpleName, sourceId)
          return Behaviors.same
        case Valid(_) => // Continue processing
      }
      
      message match {
        case ReachabilityChange(reachabilityEvent) =>
          reachabilityEvent match {
            case UnreachableMember(member) =>
              unreachables += member.address
              Behaviors.same
            case ReachableMember(member) =>
              unreachables -= member.address
              Behaviors.same
          }

        case MemberList(list: Iterable[User]) =>
          members.clear()
          members ++= list
          Behaviors.same
        case NewRoom =>
          ClientMem.hostRef = Option(context.self)
          roomList += User(ClientMem.ownName, context.self)
          Behaviors.same
        case IsInvitable(from) =>
          if (roomList.size == 0) {
            from ! IsInvitableResponse(User(ClientMem.ownName, context.self), result = true)
          } else {
            from ! IsInvitableResponse(User(ClientMem.ownName, context.self), result = false)
          }
          Behaviors.same
        case IsInvitableResponse(from, result) =>
          Platform.runLater {
            Lobby.control.playerInviteResult(from, result)
          }
          Behaviors.same
        case SendInvitation(target) =>
          MessageValidators.validateBetAction(target) match {
            case Valid(validTarget) =>
              validTarget ! ReceiveInvitation(User(ClientMem.ownName, context.self))
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "SendInvitation", sourceId)
              Behaviors.same
          }
        case ReceiveInvitation(from) =>
          MessageValidators.validateReceiveInvitation(from) match {
            case Valid(validUser) =>
              Platform.runLater {
                Lobby.control.playerInvited(validUser)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "ReceiveInvitation", sourceId)
              if (errors.exists(_.severity == ValidationUtils.Critical)) {
                SecurityLogger.logSecurityEvent(
                  "MALICIOUS_INVITATION",
                  s"Potential attack via invitation from user: ${from.name}",
                  sourceId
                )
              }
              Behaviors.same
          }
        case AcceptInvitation(sender) =>
          MessageValidators.validateInvitationResponse(sender) match {
            case Valid(validSender) =>
              roomList += User(ClientMem.ownName, context.self)
              ClientMem.hostRef = Option(validSender.ref)
              validSender.ref ! InvitationResponse(choice = true, User(ClientMem.ownName, context.self))
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "AcceptInvitation", sourceId)
              Behaviors.same
          }
        case RejectInvitation(sender) =>
          MessageValidators.validateInvitationResponse(sender) match {
            case Valid(validSender) =>
              validSender.ref ! InvitationResponse(choice = false, User(ClientMem.ownName, context.self))
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "RejectInvitation", sourceId)
              Behaviors.same
          }
        case InvitationResponse(choice, from) =>
          if (choice) { //If accepted invitation
            roomList += from
            for(outerUser <- roomList) { //For each players in the room
              if (outerUser.ref != ClientApp.ownRef) { //Except itself (the host)
                for(user <- roomList) {  //Send each player info about all players in the room
                  outerUser.ref ! Client.AddToRoomList(user)
                }
              }
            }
          }
          Platform.runLater {
            Lobby.control.showInvitationResponse(choice, from)
          }
          Behaviors.same
        case AddToRoomList(from) =>
          MessageValidators.validateUser(from.name, from.ref) match {
            case Valid(validUser) =>
              roomList += validUser
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "AddToRoomList", sourceId)
              Behaviors.same
          }
        case RemoveFromRoomList(from) =>
          MessageValidators.validateUser(from.name, from.ref) match {
            case Valid(validUser) =>
              roomList -= validUser
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "RemoveFromRoomList", sourceId)
              Behaviors.same
          }
        case ResetRoomList =>
          roomList.clear()
          ClientMem.hostRef = None
          Behaviors.same
        case HostLeaveRoom(target) =>
          MessageValidators.validateUser(target.name, target.ref) match {
            case Valid(validTarget) =>
              validTarget.ref ! Client.HostLeaveRoomReceive
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "HostLeaveRoom", sourceId)
              Behaviors.same
          }
        case HostLeaveRoomReceive =>
          Platform.runLater {
            Lobby.control.hostLeft()
          }
          Behaviors.same
        case ClientLeaveRoom(target) =>
          MessageValidators.validateUser(target.name, target.ref) match {
            case Valid(validTarget) =>
              validTarget.ref ! Client.ClientLeaveRoomReceive(User(ClientMem.ownName, context.self)) //Announce leaving
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "ClientLeaveRoom", sourceId)
              Behaviors.same
          }
        case ClientLeaveRoomReceive(from) =>
          MessageValidators.validateUser(from.name, from.ref) match {
            case Valid(validUser) =>
              ClientMem.ownRef.foreach(_ ! Client.RemoveFromRoomList(validUser))
              Platform.runLater {
                if (ClientMem.isPlaying)
                Board.control.clientSuddenLeft(validUser)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "ClientLeaveRoomReceive", sourceId)
              Behaviors.same
          }

        case GameStart(target) =>
          MessageValidators.validateGameStart(target) match {
            case Valid(validTarget) =>
              validTarget ! Client.GameStartReceive
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "GameStart", sourceId)
              Behaviors.same
          }
        case GameStartReceive =>
          Platform.runLater {
            Lobby.control.gameLoad()
          }
          Behaviors.same

        case RoundStart(target) =>
          MessageValidators.validateRoundStart(target) match {
            case Valid(validTarget) =>
              validTarget.ref ! Client.RoundStartReceive
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "RoundStart", sourceId)
              Behaviors.same
          }
        case RoundStartReceive =>
          Platform.runLater {
            Board.control.roundStartReceive()
          }
          Behaviors.same

        case GiveCard(cardMeta, target) =>
          MessageValidators.validateGiveCard(cardMeta, target) match {
            case Valid((validCardMeta, validTarget)) =>
              validTarget.ref ! Client.ReceiveCard(validCardMeta)
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "GiveCard", sourceId)
              if (errors.exists(_.severity == ValidationUtils.Critical)) {
                SecurityLogger.logSecurityEvent(
                  "MALICIOUS_CARD_DEAL",
                  s"Invalid card data detected: ${cardMeta}",
                  sourceId
                )
              }
              Behaviors.same
          }
        case ReceiveCard(cardMeta) =>
          MessageValidators.validateCardMeta(cardMeta) match {
            case Valid(validCardMeta) =>
              Platform.runLater {
                Board.control.updateCard(validCardMeta)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "ReceiveCard", sourceId)
              Behaviors.same
          }

        case AnnounceTurn(currentUser, target) =>
          MessageValidators.validateAnnounceTurn(currentUser, target) match {
            case Valid((validCurrentUser, validTarget)) =>
              validTarget.ref ! Client.AnnounceTurnReceive(validCurrentUser)
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "AnnounceTurn", sourceId)
              Behaviors.same
          }
        case AnnounceTurnReceive(currentUser) =>
          MessageValidators.validatePlayerAction(currentUser) match {
            case Valid(validUser) =>
              Platform.runLater {
                Board.control.announceTurnReceive(validUser)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "AnnounceTurnReceive", sourceId)
              Behaviors.same
          }
        case PlayerHit(currentUser) =>
          MessageValidators.validatePlayerAction(currentUser) match {
            case Valid(validUser) =>
              Platform.runLater {
                Board.control.playerHitReceive(validUser)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "PlayerHit", sourceId)
              Behaviors.same
          }
        case PlayerStand(currentUser) =>
          MessageValidators.validatePlayerAction(currentUser) match {
            case Valid(validUser) =>
              Platform.runLater {
                Board.control.playerStandReceive(validUser)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "PlayerStand", sourceId)
              Behaviors.same
          }

        case IncreaseBetSend(hostRef) =>
          MessageValidators.validateBetAction(hostRef) match {
            case Valid(validHostRef) =>
              validHostRef ! Client.IncreaseBetReceive(User(ClientMem.ownName, context.self))
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "IncreaseBetSend", sourceId)
              Behaviors.same
          }
        case IncreaseBetReceive(from) =>
          MessageValidators.validateBetActionReceive(from) match {
            case Valid(validUser) =>
              Platform.runLater {
                Board.control.increaseBetReceive(validUser)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "IncreaseBetReceive", sourceId)
              Behaviors.same
          }

        case DecreaseBetSend(hostRef) =>
          MessageValidators.validateBetAction(hostRef) match {
            case Valid(validHostRef) =>
              validHostRef ! Client.DecreaseBetReceive(User(ClientMem.ownName, context.self))
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "DecreaseBetSend", sourceId)
              Behaviors.same
          }
        case DecreaseBetReceive(from) =>
          MessageValidators.validateBetActionReceive(from) match {
            case Valid(validUser) =>
              Platform.runLater {
                Board.control.decreaseBetReceive(validUser)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "DecreaseBetReceive", sourceId)
              Behaviors.same
          }

        case UpdateBet(target, user, amt) =>
          MessageValidators.validateUpdateBet(target, user, amt) match {
            case Valid((validTarget, validUser, validAmt)) =>
              validTarget.ref ! Client.UpdateBetReceive(validUser, validAmt)
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "UpdateBet", sourceId)
              if (errors.exists(_.severity == ValidationUtils.Critical)) {
                SecurityLogger.logSecurityEvent(
                  "MALICIOUS_BET_UPDATE",
                  s"Invalid bet amount detected: $amt",
                  sourceId
                )
              }
              Behaviors.same
          }
        case UpdateBetReceive(user, amt) =>
          ValidationUtils.combine(
            MessageValidators.validateUser(user.name, user.ref),
            ValidationUtils.validateBetAmount(amt)
          )((validUser, validAmt) => (validUser, validAmt)) match {
            case Valid((validUser, validAmt)) =>
              Platform.runLater {
                Board.control.updateBetReceive(validUser, validAmt)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "UpdateBetReceive", sourceId)
              Behaviors.same
          }

        case ConfirmBetSend(hostRef) =>
          MessageValidators.validateConfirmBetSend(hostRef) match {
            case Valid(validHostRef) =>
              validHostRef ! Client.ConfirmBetReceive(User(ClientMem.ownName, context.self))
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "ConfirmBetSend", sourceId)
              Behaviors.same
          }
        case ConfirmBetReceive(from) =>
          MessageValidators.validateConfirmBetReceive(from) match {
            case Valid(validUser) =>
              Platform.runLater {
                Board.control.confirmBetReceive(validUser)
              }
              validUser.ref ! ConfirmBetReceiveAck
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "ConfirmBetReceive", sourceId)
              Behaviors.same
          }
        case ConfirmBetReceiveAck =>
          Platform.runLater {
            Board.control.confirmBetReceiveAck()
          }
          Behaviors.same

        case UpdateBalAndBet(target, player, bal, bet) =>
          MessageValidators.validateUpdateBalAndBet(target, player, bal, bet) match {
            case Valid((validTarget, validPlayer, validBal, validBet)) =>
              validTarget.ref ! Client.UpdateBalAndBetReceive(validPlayer, validBal, validBet)
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "UpdateBalAndBet", sourceId)
              if (errors.exists(_.severity == ValidationUtils.Critical)) {
                SecurityLogger.logSecurityEvent(
                  "MALICIOUS_BALANCE_UPDATE",
                  s"Invalid balance/bet values: bal=$bal, bet=$bet",
                  sourceId
                )
              }
              Behaviors.same
          }
        case UpdateBalAndBetReceive(player, bal, bet) =>
          MessageValidators.validateUpdateBalAndBet(User("", context.self), player, bal, bet) match {
            case Valid((_, validPlayer, validBal, validBet)) =>
              Platform.runLater {
                Board.control.updateBalAndBetReceive(validPlayer, validBal, validBet)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "UpdateBalAndBetReceive", sourceId)
              Behaviors.same
          }

        case AnnounceHouseWin(target) =>
          MessageValidators.validateAnnounceHouseWin(target) match {
            case Valid(validTarget) =>
              validTarget.ref ! Client.AnnounceHouseWinReceive
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "AnnounceHouseWin", sourceId)
              Behaviors.same
          }
        case AnnounceHouseWinReceive =>
          Platform.runLater {
            Board.control.announceHouseWin()
          }
          Behaviors.same

        case AnnounceWinResult(target, playerResult) =>
          MessageValidators.validateAnnounceWinResult(target, playerResult) match {
            case Valid((validTarget, validResult)) =>
              validTarget.ref ! Client.AnnounceWinResultReceive(validResult)
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "AnnounceWinResult", sourceId)
              if (errors.exists(_.severity == ValidationUtils.Critical)) {
                SecurityLogger.logSecurityEvent(
                  "MALICIOUS_WIN_RESULT",
                  s"Invalid win result detected: $playerResult",
                  sourceId
                )
              }
              Behaviors.same
          }
        case AnnounceWinResultReceive(playerResult) =>
          ValidationUtils.validateWinResult(playerResult) match {
            case Valid(validResult) =>
              Platform.runLater {
                Board.control.announceWinResult(validResult)
              }
              Behaviors.same
            case Invalid(errors) =>
              SecurityLogger.logValidationFailure(errors, "AnnounceWinResultReceive", sourceId)
              Behaviors.same
          }
        case unknown =>
          SecurityLogger.logSecurityEvent(
            "UNKNOWN_MESSAGE_TYPE",
            s"Received unexpected message type: ${unknown.getClass.getSimpleName}",
            sourceId,
            Map("messageContent" -> unknown.toString.take(200))
          )
          Behaviors.unhandled
      }
    }.receiveSignal {
      case (context, PostStop) =>
        for (name <- nameOpt; remote <- remoteOpt){
          remote ! Server.Leave(name, context.self)
        }
        defaultBehavior.getOrElse(Behaviors.same)
    }

  def apply(): Behavior[Client.Command] =
    Behaviors.setup { context =>
      var counter = 0
      // (1) a ServiceKey is a unique identifier for this actor
      Upnp.bindPort(context)

      val reachabilityAdapter = context.messageAdapter(ReachabilityChange)
      Cluster(context.system).subscriptions ! Subscribe(reachabilityAdapter, classOf[ReachabilityEvent])

      // (2) Create an ActorRef, AKA Receptionist Listing “adapter.”
      val listingAdapter: ActorRef[Receptionist.Listing] = context.messageAdapter { listing =>
        println(s"listingAdapter:listing: ${listing.toString}")
        Client.ListingResponse(listing) //To tell receptionist how to reply us after contacting it in step 4
      }
      // (3) Tell Receptionist we want to subscribe to events related to Server.ServerKey (Server actor)
      context.system.receptionist ! Receptionist.Subscribe(Server.ServerKey, listingAdapter)

      defaultBehavior = Some(Behaviors.receiveMessage { message =>
        message match {
          case Client.start =>
            context.self ! FindTheServer
            Behaviors.same
          // (4) Ask Receptionist to find listings of Server.ServerKey (Server actor)
          case FindTheServer =>
            println(s"Client received FindTheServer message")
            context.system.receptionist ! Receptionist.Find(Server.ServerKey, listingAdapter)
            Behaviors.same
          // (5) Receptionist sends us set of ActorRef[Server.Command], only 1 for now
          case ListingResponse(Server.ServerKey.Listing(listings)) =>
            val xs: Set[ActorRef[Server.Command]] = listings
            for (x <- xs) {
              remoteOpt = Some(x)
            }
            Behaviors.same
          case StartJoin(name) =>
            MessageValidators.validateStartJoin(name) match {
              case Valid(validName) =>
                nameOpt = Option(validName)
                remoteOpt.foreach (_ ! Server.JoinChat(validName, context.self))
                Behaviors.same
              case Invalid(errors) =>
                SecurityLogger.logValidationFailure(errors, "StartJoin", context.self.path.toString)
                if (errors.exists(_.severity == ValidationUtils.Critical)) {
                  SecurityLogger.logSecurityEvent(
                    "MALICIOUS_JOIN_ATTEMPT",
                    s"Potential attack via player name: $name",
                    context.self.path.toString
                  )
                }
                Behaviors.same
            }
          case Client.Joined(x) =>
            Platform.runLater {
              Lobby.control.playerJoined()
              ClientApp.stage.setTitle(s"Blackjack | ${nameOpt.get}")
            }
            members.clear()
            members ++= x
            messageStarted()
          case _=>
            Behaviors.unhandled
        }
      })
      defaultBehavior.get
      }
}
